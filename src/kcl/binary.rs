// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The `kcl` binary a writer runs: the release remoteconf pins, fetched once into the user's cache
//! and checked against its published sha256. Another release on PATH is never used, since the type
//! mapping and the diagnostics this module reads change between releases.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

pub const KCL_VERSION: &str = "0.13.3";
/// A `kcl` binary to run instead of the cached one, held to [`KCL_VERSION`] too.
pub const KCL_ENV: &str = "REMOTECONF_KCL";

/// Each platform's release asset and its sha256, from the release's checksums.txt.
const ASSETS: [(&str, &str, &str, &str); 4] = [
    ("macos", "aarch64", "darwin-arm64", "df663e05e53d09373d6cd34fe198626565804b4c9001e0da4b7c1e55a3506d77"),
    ("macos", "x86_64", "darwin-amd64", "619e07eae8647c31e7d4187eeeacc8d76b8c10a6c37ddbcfa7d0d618abee9f43"),
    ("linux", "x86_64", "linux-amd64", "37c8bf8e965f3f04f512a46fdb1ba471174d7d4592a831123115bcedb77d2633"),
    ("linux", "aarch64", "linux-arm64", "f9275285bfe7fb8e6911a7459dd4a81305ff176fac68455431c10de50aff36ff"),
];

/// The path of the pinned `kcl`, fetched on the first call of the process.
pub(super) fn path() -> Result<PathBuf, String> {
    static PATH: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    PATH.get_or_init(resolve).clone()
}

fn resolve() -> Result<PathBuf, String> {
    if let Some(given) = std::env::var_os(KCL_ENV) {
        if given.is_empty() {
            return Err(format!("{KCL_ENV} is set but empty"));
        }
        let given = PathBuf::from(given);
        check_version(&given)?;
        return Ok(given);
    }
    let Some(&(_, _, asset, sha256)) =
        ASSETS.iter().find(|(os, arch, _, _)| *os == std::env::consts::OS && *arch == std::env::consts::ARCH)
    else {
        return Err(unsupported());
    };
    // The linux releases link glibc.
    if cfg!(target_env = "musl") {
        return Err(unsupported());
    }
    let dir = cache_dir()?.join("remoteconf").join("kcl").join(KCL_VERSION);
    let bin = dir.join("kcl");
    if !bin.is_file() {
        fetch(asset, sha256, &dir, &bin)?;
    }
    check_version(&bin)?;
    Ok(bin)
}

fn unsupported() -> String {
    format!(
        "remoteconf fetches kcl {KCL_VERSION} for macOS and glibc Linux only; on {} {}, set {KCL_ENV} to a kcl {KCL_VERSION} binary",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

fn cache_dir() -> Result<PathBuf, String> {
    let home = || std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from);
    let dir = if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library").join("Caches"))
    } else {
        std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()).map(PathBuf::from).or_else(|| home().map(|h| h.join(".cache")))
    };
    dir.ok_or_else(|| format!("no cache directory to fetch kcl into: HOME is unset; set {KCL_ENV} to a kcl {KCL_VERSION} binary"))
}

fn check_version(bin: &Path) -> Result<(), String> {
    let output = std::process::Command::new(bin).arg("version").output().map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
    let printed = String::from_utf8_lossy(&output.stdout);
    // `kcl version` prints `<version>-<os>-<arch>`.
    if !output.status.success() || printed.trim().split('-').next() != Some(KCL_VERSION) {
        return Err(format!("{} is kcl {}, not {KCL_VERSION}", bin.display(), printed.trim()));
    }
    Ok(())
}

fn fetch(asset: &str, sha256: &str, dir: &Path, bin: &Path) -> Result<(), String> {
    let url = format!("https://github.com/kcl-lang/cli/releases/download/v{KCL_VERSION}/kcl-v{KCL_VERSION}-{asset}.tar.gz");
    let archive = download(&url)?;
    let digest = hex::encode(Sha256::digest(&archive));
    if digest != sha256 {
        return Err(format!("{url} has sha256 {digest}, not the pinned {sha256}"));
    }
    let cannot = |e: std::io::Error| format!("cannot unpack kcl into {}: {e}", dir.display());
    std::fs::create_dir_all(dir).map_err(cannot)?;
    // Written beside its place and renamed, so a process stopped halfway leaves no partial kcl.
    let partial = dir.join(format!(".kcl.{}", std::process::id()));
    let mut entries = tar::Archive::new(flate2::read::GzDecoder::new(archive.as_slice()));
    let mut found = false;
    for entry in entries.entries().map_err(cannot)? {
        let mut entry = entry.map_err(cannot)?;
        if entry.header().entry_type().is_file() && entry.path().map_err(cannot)?.as_os_str() == "kcl" {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).map_err(cannot)?;
            std::fs::write(&partial, bytes).map_err(cannot)?;
            found = true;
            break;
        }
    }
    if !found {
        return Err(format!("{url} holds no kcl"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o755)).map_err(cannot)?;
    }
    std::fs::rename(&partial, bin).map_err(cannot)
}

/// On a thread of its own, so a caller inside a tokio runtime can block on it.
fn download(url: &str) -> Result<Vec<u8>, String> {
    let url = url.to_owned();
    let fetched = std::thread::spawn(move || -> Result<Vec<u8>, String> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        runtime.block_on(async {
            let client = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(30))
                .timeout(Duration::from_secs(600))
                .build()
                .map_err(|e| e.to_string())?;
            let response = client.get(&url).send().await.and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
            Ok(response.bytes().await.map_err(|e| e.to_string())?.to_vec())
        })
    })
    .join()
    .map_err(|_| "the kcl download panicked".to_string())?;
    fetched.map_err(|e| format!("cannot download kcl {KCL_VERSION}: {e}"))
}
