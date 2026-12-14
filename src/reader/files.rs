// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use crate::form::Problem;
use crate::rt;
use serde_json::Value;
#[cfg(feature = "kubernetes")]
use std::sync::Arc;
use std::time::Duration;

pub(super) fn problems_text(problems: Vec<Problem>) -> String {
    problems.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

pub(super) fn pointer_mut<'v>(root: &'v mut Value, path: &str) -> Option<&'v mut Value> {
    path.split('/').try_fold(root, |node, s| node.get_mut(s))
}

pub(super) async fn with_timeout<F: std::future::Future>(d: Duration, f: F) -> Option<F::Output> {
    use futures::future::{Either, select};
    let f = std::pin::pin!(f);
    let t = std::pin::pin!(rt::sleep(d));
    match select(f, t).await {
        Either::Left((out, _)) => Some(out),
        Either::Right(_) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn read_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(target_arch = "wasm32")]
pub(super) fn read_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    Err(format!("{}: a browser keeps no file", path.display()))
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn write_file_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp-{}", crate::part::nonce()));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

#[cfg(target_arch = "wasm32")]
pub(super) fn write_file_atomic(_: &std::path::Path, _: &[u8]) -> Result<(), String> {
    Err("a browser keeps no file".into())
}

#[cfg(not(target_arch = "wasm32"))]
fn remove_file(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

#[cfg(target_arch = "wasm32")]
fn remove_file(_: &std::path::Path) -> Result<(), String> {
    Ok(())
}

/// Where a reader keeps its local copy.
#[derive(Debug, Clone)]
pub enum LocalCopy {
    /// A file, written whole then renamed over the one before.
    File(std::path::PathBuf),
    /// A ConfigMap its group's replicas share ([`crate::kube`]).
    #[cfg(feature = "kubernetes")]
    ConfigMap { copy: Arc<crate::kube::ConfigMapCopy>, pacing: crate::kube::Pacing },
}

pub(super) enum CopySink {
    File(std::path::PathBuf),
    #[cfg(feature = "kubernetes")]
    ConfigMap {
        copy: Arc<crate::kube::ConfigMapCopy>,
        writer: crate::kube::CopyWriter,
    },
}

impl CopySink {
    pub(super) fn open(at: &LocalCopy) -> Result<Self, String> {
        Ok(match at {
            LocalCopy::File(path) => CopySink::File(path.clone()),
            #[cfg(feature = "kubernetes")]
            LocalCopy::ConfigMap { copy, pacing } => {
                CopySink::ConfigMap { copy: copy.clone(), writer: crate::kube::CopyWriter::spawn(copy.clone(), *pacing) }
            }
        })
    }

    /// The bytes of the copy, an error naming why there is none.
    pub(super) async fn load(&self) -> Result<Vec<u8>, String> {
        match self {
            CopySink::File(path) => read_file(path),
            #[cfg(feature = "kubernetes")]
            CopySink::ConfigMap { copy, .. } => {
                let stored =
                    copy.load().await.map_err(|e| e.to_string())?.ok_or_else(|| format!("the ConfigMap {} holds none yet", copy.name()))?;
                Ok(stored.payload)
            }
        }
    }

    pub(super) fn write(&self, kept: &super::Kept) {
        match self {
            CopySink::File(path) => {
                if let Err(e) = write_file_atomic(path, &kept.to_bytes()) {
                    tracing::warn!(error = %e, "cannot write the local copy");
                }
            }
            #[cfg(feature = "kubernetes")]
            CopySink::ConfigMap { writer, .. } => {
                crate::kube::CopyWriter::offer(writer, kept.to_bytes(), kept.state.clone(), kept.confirmed_ms);
            }
        }
    }

    /// Withdraws a copy of `refused` a ConfigMap's writer has not written yet; a file was written at once.
    #[cfg(feature = "kubernetes")]
    pub(super) fn withdraw(&self, refused: &super::Kept) {
        if let CopySink::ConfigMap { writer, .. } = self {
            writer.withdraw(&refused.state);
        }
    }

    /// Writes back a copy in a file its program refused the next of. A ConfigMap stays: its replicas share it,
    /// so another may run what it holds, and the older copy would replace a newer one.
    pub(super) fn give_back(&self, before: &super::Kept) {
        match self {
            CopySink::File(_) => self.write(before),
            #[cfg(feature = "kubernetes")]
            CopySink::ConfigMap { copy, .. } => {
                tracing::warn!(configmap = copy.name(), "the ConfigMap copy holds a configuration its program refused")
            }
        }
    }

    /// Removes a copy in a file. A ConfigMap stays: its role may only get and update it, and the replicas of its
    /// group share it, so another replica may run what it holds.
    pub(super) fn remove(&self) {
        match self {
            CopySink::File(path) => {
                if let Err(e) = remove_file(path) {
                    tracing::warn!(error = %e, "cannot remove the local copy");
                }
            }
            #[cfg(feature = "kubernetes")]
            CopySink::ConfigMap { copy, .. } => {
                tracing::warn!(
                    configmap = copy.name(),
                    "the ConfigMap copy holds a configuration its program refused, and no copy before it"
                )
            }
        }
    }
}
