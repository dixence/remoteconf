// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! AWS Signature Version 4 in the Authorization header, the payload's sha256 always signed.

use super::http::MaybeSync;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;

/// The keys a request is signed with.
#[derive(Clone, PartialEq, Eq)]
pub struct Keys {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("session_token", &self.session_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The time a signature and an expiry are reckoned in, handed in so a browser and a test give theirs.
pub trait Clock: MaybeSync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// The system's clock: `SystemTime` natively, `Date.now()` in a browser.
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
#[derive(Debug, Clone, Copy)]
pub struct SystemClock;

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm"))]
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        #[cfg(target_arch = "wasm32")]
        {
            js_sys::Date::now() as u64
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the system clock is before 1970").as_millis() as u64
        }
    }
}

/// The parts of one signature, kept apart so each step checks against the published vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
    pub authorization: String,
}

pub struct Scope<'a> {
    pub keys: &'a Keys,
    pub region: &'a str,
    pub service: &'a str,
    /// `YYYYMMDDTHHMMSSZ`.
    pub amz_date: &'a str,
}

/// Signs `headers` as given, `host` among them: the low-level step, with no header added.
/// `path` is the encoded path as sent, which S3 signs without encoding it again.
pub fn signature(
    scope: &Scope<'_>,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload_sha256: &str,
) -> Signature {
    let mut canonical: Vec<(String, String)> =
        headers.iter().map(|(name, value)| (name.to_ascii_lowercase(), normalize_value(value))).collect();
    canonical.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(String, String)> = Vec::with_capacity(canonical.len());
    for (name, value) in canonical {
        match merged.last_mut() {
            Some((last, joined)) if *last == name => {
                joined.push(',');
                joined.push_str(&value);
            }
            _ => merged.push((name, value)),
        }
    }
    let signed_headers = merged.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(";");
    let mut canonical_request = format!("{method}\n{path}\n{}\n", canonical_query(query));
    for (name, value) in &merged {
        canonical_request.push_str(&format!("{name}:{value}\n"));
    }
    canonical_request.push_str(&format!("\n{signed_headers}\n{payload_sha256}"));

    let date = &scope.amz_date[..8];
    let credential_scope = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{}\n{credential_scope}\n{}", scope.amz_date, hex::encode(Sha256::digest(canonical_request.as_bytes())));
    let key = [date, scope.region, scope.service, "aws4_request"]
        .iter()
        .fold(format!("AWS4{}", scope.keys.secret_access_key).into_bytes(), |key, part| hmac(&key, part.as_bytes()));
    let signature = hex::encode(hmac(&key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        scope.keys.access_key_id
    );
    Signature { canonical_request, string_to_sign, signature, authorization }
}

/// Signs a request to S3: adds `x-amz-date`, `x-amz-content-sha256`, `x-amz-security-token` when the keys
/// hold one, and `authorization` to `headers`. `host` is signed but not added, since every client sends
/// the one of the URL.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    keys: &Keys,
    region: &str,
    service: &str,
    now_ms: u64,
    method: &str,
    host: &str,
    path: &str,
    query: &[(String, String)],
    headers: &mut Vec<(String, String)>,
    payload: &[u8],
) {
    let amz_date = format_amz_date(now_ms);
    let payload_sha256 = hex::encode(Sha256::digest(payload));
    headers.push(("x-amz-date".to_string(), amz_date.clone()));
    headers.push(("x-amz-content-sha256".to_string(), payload_sha256.clone()));
    if let Some(token) = &keys.session_token {
        headers.push(("x-amz-security-token".to_string(), token.clone()));
    }
    let mut signed = headers.clone();
    signed.push(("host".to_string(), host.to_string()));
    let scope = Scope { keys, region, service, amz_date: &amz_date };
    let signature = signature(&scope, method, path, query, &signed, &payload_sha256);
    headers.push(("authorization".to_string(), signature.authorization));
}

/// The query as signed and as sent: names and values encoded, sorted.
pub fn canonical_query(query: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = query.iter().map(|(k, v)| (encode(k, false), encode(v, false))).collect();
    encoded.sort();
    encoded.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// A key as it goes into a path: every byte but the unreserved ones and `/` percent-encoded.
pub fn encode_path(path: &str) -> String {
    encode(path, true)
}

/// A query or form value: every byte but the unreserved ones percent-encoded.
pub fn encode_component(text: &str) -> String {
    encode(text, false)
}

fn encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn normalize_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `YYYYMMDDTHHMMSSZ` of a time in milliseconds since the epoch.
pub fn format_amz_date(ms: u64) -> String {
    let secs = ms / 1000;
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}

/// The date of a day count since 1970-01-01 (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The day count since 1970-01-01 of a date, the inverse of [`civil_from_days`].
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
#[path = "sigv4_tests.rs"]
mod tests;
