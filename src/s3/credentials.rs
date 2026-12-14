// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Where the keys a request is signed with come from. The caller picks the provider: none is assumed.

use super::ConfigError;
use super::http::{Http, Request};
use super::sigv4::{Clock, Keys, encode_component};
use super::xml;
use crate::store::StoreError;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Assumed keys are renewed this long before they expire, so no request is signed with keys about to lapse.
const REFRESH_BEFORE_EXPIRY_MS: u64 = 5 * 60 * 1000;

pub enum Provider {
    /// No signature at all: a reader in a browser reads `conf/` and `blobs/` as the bucket's policy allows.
    Anonymous,
    Static(Keys),
    WebIdentity(WebIdentity),
}

impl Provider {
    /// Keys from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with `AWS_SESSION_TOKEN` when it is set.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(lookup_env)
    }

    fn from_lookup(lookup: impl Fn(&'static str) -> Result<Option<String>, ConfigError>) -> Result<Self, ConfigError> {
        Ok(Self::Static(Keys {
            access_key_id: required(&lookup, "AWS_ACCESS_KEY_ID")?,
            secret_access_key: required(&lookup, "AWS_SECRET_ACCESS_KEY")?,
            session_token: lookup("AWS_SESSION_TOKEN")?,
        }))
    }

    /// The keys to sign with, none for anonymous requests.
    pub async fn keys(&self) -> Result<Option<Keys>, StoreError> {
        match self {
            Self::Anonymous => Ok(None),
            Self::Static(keys) => Ok(Some(keys.clone())),
            Self::WebIdentity(identity) => identity.keys().await.map(Some),
        }
    }
}

/// The address `REMOTECONF_VIA` names, `http://` or `https://`, which requests go to while they are signed
/// for the location's endpoint ([`super::S3Store`]); none when it is unset.
pub fn via_from_env() -> Result<Option<String>, ConfigError> {
    via_from_lookup(lookup_env)
}

fn via_from_lookup(lookup: impl Fn(&'static str) -> Result<Option<String>, ConfigError>) -> Result<Option<String>, ConfigError> {
    let Some(via) = lookup("REMOTECONF_VIA")? else { return Ok(None) };
    super::parse_endpoint(&via).map(|(url, _)| Some(url))
}

/// A variable that is unset or empty is absent.
fn lookup_env(name: &'static str) -> Result<Option<String>, ConfigError> {
    match std::env::var(name) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ConfigError::InvalidVariable(name)),
    }
}

fn required(lookup: &impl Fn(&'static str) -> Result<Option<String>, ConfigError>, name: &'static str) -> Result<String, ConfigError> {
    lookup(name)?.ok_or(ConfigError::MissingVariable(name))
}

/// Keys assumed with STS `AssumeRoleWithWebIdentity`, the token read again from its file at each renewal
/// since the platform rotates it.
pub struct WebIdentity {
    role_arn: String,
    token_file: PathBuf,
    session_name: String,
    sts_endpoint: String,
    http: Arc<dyn Http>,
    clock: Arc<dyn Clock>,
    cached: Mutex<Option<(Keys, u64)>>,
}

impl WebIdentity {
    pub fn new(
        role_arn: String,
        token_file: PathBuf,
        session_name: String,
        sts_endpoint: String,
        http: Arc<dyn Http>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ConfigError> {
        if !(sts_endpoint.starts_with("https://") || sts_endpoint.starts_with("http://")) {
            return Err(ConfigError::InvalidEndpoint(sts_endpoint, "it is not an http or https URL"));
        }
        if session_name.is_empty() {
            return Err(ConfigError::EmptySessionName);
        }
        Ok(Self { role_arn, token_file, session_name, sts_endpoint, http, clock, cached: Mutex::new(None) })
    }

    /// The role from `AWS_ROLE_ARN` and the token file from `AWS_WEB_IDENTITY_TOKEN_FILE`.
    pub fn from_env(session_name: String, sts_endpoint: String, http: Arc<dyn Http>, clock: Arc<dyn Clock>) -> Result<Self, ConfigError> {
        let role_arn = required(&lookup_env, "AWS_ROLE_ARN")?;
        let token_file = required(&lookup_env, "AWS_WEB_IDENTITY_TOKEN_FILE")?;
        Self::new(role_arn, token_file.into(), session_name, sts_endpoint, http, clock)
    }

    async fn keys(&self) -> Result<Keys, StoreError> {
        let now = self.clock.now_ms();
        if let Some((keys, expiration)) = &*self.cached.lock().unwrap()
            && now + REFRESH_BEFORE_EXPIRY_MS < *expiration
        {
            return Ok(keys.clone());
        }
        // Two requests that find the keys stale both renew them: harmless, and no lock is held across the call.
        let (keys, expiration) = self.assume().await?;
        *self.cached.lock().unwrap() = Some((keys.clone(), expiration));
        Ok(keys)
    }

    async fn assume(&self) -> Result<(Keys, u64), StoreError> {
        let token = std::fs::read_to_string(&self.token_file)
            .map_err(|e| StoreError::Transport(format!("reading the web identity token {}: {e}", self.token_file.display())))?;
        let form = [
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", self.role_arn.as_str()),
            ("RoleSessionName", self.session_name.as_str()),
            ("WebIdentityToken", token.trim()),
        ];
        let body = form.iter().map(|(k, v)| format!("{k}={}", encode_component(v))).collect::<Vec<_>>().join("&");
        let response = self
            .http
            .send(Request {
                method: "POST",
                url: self.sts_endpoint.clone(),
                headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
                body: body.into_bytes(),
            })
            .await?;
        if response.status != 200 {
            let (code, message) = xml::error(&response.body).unwrap_or_default();
            return Err(StoreError::Http { status: response.status, code, message });
        }
        xml::assumed_role(&response.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3::http::Response;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    fn lookup<'a>(vars: &'a [(&'static str, &'a str)]) -> impl Fn(&'static str) -> Result<Option<String>, ConfigError> + 'a {
        move |name| Ok(vars.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn keys_from_the_environment() {
        let provider =
            Provider::from_lookup(lookup(&[("AWS_ACCESS_KEY_ID", "dixtest-id"), ("AWS_SECRET_ACCESS_KEY", "dixtest-secret")])).unwrap();
        let Provider::Static(keys) = provider else { panic!("static keys") };
        assert_eq!(keys.access_key_id, "dixtest-id");
        assert_eq!(keys.session_token, None);
    }

    #[test]
    fn the_via_is_an_http_or_https_url() {
        assert_eq!(via_from_lookup(lookup(&[])).unwrap(), None);
        assert_eq!(
            via_from_lookup(lookup(&[("REMOTECONF_VIA", "http://remoteconf-proxy.remoteconf.svc:8080")])).unwrap().as_deref(),
            Some("http://remoteconf-proxy.remoteconf.svc:8080")
        );
        assert!(matches!(via_from_lookup(lookup(&[("REMOTECONF_VIA", "remoteconf-proxy:8080")])), Err(ConfigError::InvalidEndpoint(..))));
        assert!(matches!(via_from_lookup(lookup(&[("REMOTECONF_VIA", "ftp://proxy")])), Err(ConfigError::InvalidEndpoint(..))));
    }

    #[test]
    fn a_missing_variable_is_named() {
        let err = Provider::from_lookup(lookup(&[("AWS_ACCESS_KEY_ID", "dixtest-id")])).err().unwrap();
        assert_eq!(err, ConfigError::MissingVariable("AWS_SECRET_ACCESS_KEY"));
        assert_eq!(err.to_string(), "the environment variable AWS_SECRET_ACCESS_KEY is not set");
    }

    struct FakeSts {
        calls: AtomicUsize,
        expiration: &'static str,
    }

    #[async_trait::async_trait]
    impl Http for FakeSts {
        async fn send(&self, request: Request) -> Result<Response, StoreError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let body = String::from_utf8(request.body).unwrap();
            assert!(body.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A000000000000%3Arole%2Freader"), "{body}");
            assert!(body.contains("WebIdentityToken=dixtest.token"), "{body}");
            let xml = format!(
                "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                 <AccessKeyId>dixtest-assumed-{n}</AccessKeyId><SecretAccessKey>s</SecretAccessKey>\
                 <SessionToken>t</SessionToken><Expiration>{}</Expiration></Credentials>\
                 </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",
                self.expiration
            );
            Ok(Response { status: 200, headers: vec![], body: xml.into_bytes() })
        }
        fn timeout(&self) -> std::time::Duration {
            std::time::Duration::from_secs(30)
        }
    }

    struct FixedClock(AtomicU64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn web_identity_renews_before_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "dixtest.token\n").unwrap();
        let sts = Arc::new(FakeSts { calls: AtomicUsize::new(0), expiration: "2026-01-01T01:00:00Z" });
        let expiration = timestamp(2026, 1, 1, 1);
        let clock = Arc::new(FixedClock(AtomicU64::new(expiration - 3_600_000)));
        let provider = Provider::WebIdentity(
            WebIdentity::new(
                "arn:aws:iam::000000000000:role/reader".into(),
                token_file,
                "remoteconf-test".into(),
                "http://127.0.0.1:1/".into(),
                sts.clone(),
                clock.clone(),
            )
            .unwrap(),
        );
        assert_eq!(provider.keys().await.unwrap().unwrap().access_key_id, "dixtest-assumed-0");
        assert_eq!(provider.keys().await.unwrap().unwrap().access_key_id, "dixtest-assumed-0");
        clock.0.store(expiration - REFRESH_BEFORE_EXPIRY_MS, Ordering::SeqCst);
        assert_eq!(provider.keys().await.unwrap().unwrap().access_key_id, "dixtest-assumed-1");
        assert_eq!(sts.calls.load(Ordering::SeqCst), 2);
    }

    fn timestamp(year: i64, month: u32, day: u32, hour: u64) -> u64 {
        (crate::s3::sigv4::days_from_civil(year, month, day) as u64 * 86_400 + hour * 3600) * 1000
    }

    #[test]
    fn web_identity_wants_an_explicit_endpoint() {
        let sts = Arc::new(FakeSts { calls: AtomicUsize::new(0), expiration: "" });
        let clock = Arc::new(FixedClock(AtomicU64::new(0)));
        let err = WebIdentity::new("r".into(), "f".into(), "s".into(), "sts.amazonaws.com".into(), sts, clock).err().unwrap();
        assert!(matches!(err, ConfigError::InvalidEndpoint(..)));
    }
}
