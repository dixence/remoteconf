// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The S3 store: path-style requests signed with SigV4, and on `h3://` listings held until their page changes.

pub mod credentials;
pub mod http;
pub mod sigv4;
pub mod xml;

use crate::store::{Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use credentials::Provider;
use http::{Http, Request, Response};
use sigv4::Clock;
use std::sync::Arc;
use std::time::Duration;

/// A configuration that cannot work, refused when the store or its credentials are built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("the environment variable {0} is not set")]
    MissingVariable(&'static str),
    #[error("the environment variable {0} is not valid unicode")]
    InvalidVariable(&'static str),
    #[error("the endpoint {0:?} is invalid: {1}")]
    InvalidEndpoint(String, &'static str),
    #[error("the bucket name is empty")]
    EmptyBucket,
    #[error("the region is empty")]
    EmptyRegion,
    #[error("the web identity session name is empty")]
    EmptySessionName,
    #[error("the HTTP timeout {0:?} does not outlast the longest held listing")]
    TimeoutWithinHold(Duration),
    #[error("the HTTP client: {0}")]
    HttpClient(String),
}

/// Where the store is: every field is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// `http://host[:port]` or `https://host[:port]`, with no path: requests are path style.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Whether the store holds listings, as `h3://` declares.
    pub holds_listings: bool,
}

pub struct S3Store {
    endpoint: String,
    /// Where requests go when not to the endpoint itself: a proxy that forwards them as signed.
    via: Option<String>,
    host: String,
    region: String,
    bucket: String,
    holds_listings: bool,
    credentials: Provider,
    http: Arc<dyn Http>,
    clock: Arc<dyn Clock>,
}

/// The most keys one page of a listing holds.
const PAGE_KEYS: &str = "1000";

impl S3Store {
    /// Sends its requests through `REMOTECONF_VIA` when the environment sets it.
    pub fn new(location: Location, credentials: Provider, http: Arc<dyn Http>, clock: Arc<dyn Clock>) -> Result<Self, ConfigError> {
        let via = credentials::via_from_env()?;
        Self::new_via(location, via.as_deref(), credentials, http, clock)
    }

    /// A writer's store: it sends its requests to the endpoint whatever the environment sets, so what it
    /// reads back is the store's own answer.
    pub fn direct(location: Location, credentials: Provider, http: Arc<dyn Http>, clock: Arc<dyn Clock>) -> Result<Self, ConfigError> {
        Self::new_via(location, None, credentials, http, clock)
    }

    /// `via`, `http://` or `https://host[:port]`, is where requests go, signed for the endpoint all the same.
    pub fn new_via(
        location: Location,
        via: Option<&str>,
        credentials: Provider,
        http: Arc<dyn Http>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ConfigError> {
        let Location { endpoint, region, bucket, holds_listings } = location;
        let via = via.map(|v| parse_endpoint(v).map(|(url, _)| url)).transpose()?;
        let (endpoint, host) = parse_endpoint(&endpoint)?;
        if bucket.is_empty() {
            return Err(ConfigError::EmptyBucket);
        }
        if region.is_empty() {
            return Err(ConfigError::EmptyRegion);
        }
        Ok(Self { endpoint, via, host, region, bucket, holds_listings, credentials, http, clock })
    }

    async fn send(
        &self,
        method: &'static str,
        key: Option<&str>,
        query: &[(&str, &str)],
        mut headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<Response, StoreError> {
        let path = match key {
            Some(key) => format!("/{}/{}", sigv4::encode_path(&self.bucket), sigv4::encode_path(key)),
            None => format!("/{}", sigv4::encode_path(&self.bucket)),
        };
        let query: Vec<(String, String)> = query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if let Some(keys) = self.credentials.keys().await? {
            let now = self.clock.now_ms();
            sigv4::sign(&keys, &self.region, "s3", now, method, &self.host, &path, &query, &mut headers, &body);
        }
        let base = match &self.via {
            Some(via) => {
                headers.push(("host".to_string(), self.host.clone()));
                via
            }
            None => &self.endpoint,
        };
        let query = sigv4::canonical_query(&query);
        let url = if query.is_empty() { format!("{base}{path}") } else { format!("{base}{path}?{query}") };
        let response = self.http.send(Request { method, url, headers, body }).await?;
        if response.status == 503 {
            return Err(StoreError::SlowDown);
        }
        Ok(response)
    }
}

pub fn parse_endpoint(endpoint: &str) -> Result<(String, String), ConfigError> {
    let invalid = |why| ConfigError::InvalidEndpoint(endpoint.to_string(), why);
    let (scheme, rest) = endpoint.split_once("://").ok_or_else(|| invalid("it has no scheme"))?;
    let default_port = match scheme {
        "http" => ":80",
        "https" => ":443",
        _ => return Err(invalid("its scheme is neither http nor https")),
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() {
        return Err(invalid("it has no host"));
    }
    if authority.contains(['/', '?', '#', '@']) {
        return Err(invalid("it has a path, a query or user info, which a path-style endpoint has not"));
    }
    // Clients send Host without a default port, and the signature must name the same one.
    let host = authority.strip_suffix(default_port).unwrap_or(authority).to_ascii_lowercase();
    Ok((format!("{scheme}://{host}"), host))
}

/// The header a proxy marks an answer with when it serves a state it could not confirm with the store.
pub const STALE_HEADER: &str = "x-remoteconf-stale";

/// The time a proxy's mark names, in milliseconds since the epoch.
fn stale_mark(response: &Response) -> Result<Option<u64>, StoreError> {
    response
        .header(STALE_HEADER)
        .map(|v| v.parse::<u64>().map_err(|_| StoreError::Transport(format!("the {STALE_HEADER} header {v:?} is no time"))))
        .transpose()
}

fn failure(response: &Response) -> StoreError {
    let (code, message) = xml::error(&response.body).unwrap_or_default();
    StoreError::Http { status: response.status, code, message }
}

fn required_header<'a>(response: &'a Response, name: &str) -> Result<&'a str, StoreError> {
    response.header(name).ok_or_else(|| StoreError::Transport(format!("the answer has no {name} header")))
}

/// An IMF-fixdate, `Wed, 12 Oct 2009 17:50:00 GMT`, in milliseconds since the epoch.
fn http_date_ms(text: &str) -> Result<u64, StoreError> {
    let bad = || StoreError::Transport(format!("the date {text:?}"));
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = parts.as_slice() else { return Err(bad()) };
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS.iter().position(|m| m == month).ok_or_else(bad)? as u32 + 1;
    let iso = format!("{year}-{month:02}-{day}T{time}Z");
    xml::timestamp_ms(&iso).map_err(|_| bad())
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Store for S3Store {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        let mut headers = Vec::new();
        if let (true, Some(hold)) = (self.holds_listings, hold) {
            headers.push(("x-herald-wait-seconds".to_string(), hold.seconds.to_string()));
            if let Some(etag) = hold.wait_etag {
                headers.push(("x-herald-wait-etag".to_string(), etag));
            }
        }
        let query = [("list-type", "2"), ("max-keys", PAGE_KEYS), ("prefix", prefix)];
        let response = self.send("GET", None, &query, headers, Vec::new()).await?;
        if response.status != 200 {
            return Err(failure(&response));
        }
        let (entries, truncated) = xml::list_objects(&response.body)?;
        let listing_etag = response.header("x-herald-listing-etag").map(String::from);
        Ok(Page { entries, truncated, listing_etag, stale_confirmed_ms: stale_mark(&response)? })
    }

    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        let query = [("list-type", "2"), ("max-keys", PAGE_KEYS), ("prefix", prefix), ("start-after", after)];
        let response = self.send("GET", None, &query, Vec::new(), Vec::new()).await?;
        if response.status != 200 {
            return Err(failure(&response));
        }
        let (entries, truncated) = xml::list_objects(&response.body)?;
        Ok(Page { entries, truncated, listing_etag: None, stale_confirmed_ms: stale_mark(&response)? })
    }

    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        let (query, headers) = match &get {
            Get::Current => (vec![], vec![]),
            Get::IfMatch(etag) => (vec![], vec![("if-match".to_string(), etag.clone())]),
            Get::Version(id) => (vec![("versionId", id.as_str())], vec![]),
        };
        let response = self.send("GET", Some(key), &query, headers, Vec::new()).await?;
        match response.status {
            200 => {}
            404 => return Err(StoreError::NotFound),
            // A version that is a delete marker answers 405 to a GET.
            405 if response.header("x-amz-delete-marker") == Some("true") => return Err(StoreError::NotFound),
            412 => return Err(StoreError::PreconditionFailed),
            _ => return Err(failure(&response)),
        }
        Ok(Object {
            etag: required_header(&response, "etag")?.to_string(),
            version_id: response.header("x-amz-version-id").map(String::from),
            last_modified_ms: http_date_ms(required_header(&response, "last-modified")?)?,
            body: response.body,
        })
    }

    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        let headers = match &put {
            Put::Any => vec![],
            Put::IfAbsent => vec![("if-none-match".to_string(), "*".to_string())],
            Put::IfMatch(etag) => vec![("if-match".to_string(), etag.clone())],
        };
        let response = self.send("PUT", Some(key), &[], headers, body).await?;
        match response.status {
            200 => Ok(required_header(&response, "etag")?.to_string()),
            412 => Err(StoreError::PreconditionFailed),
            // A write naming an ETag finds no current object to match.
            404 if matches!(put, Put::IfMatch(_)) => Err(StoreError::PreconditionFailed),
            409 => match failure(&response) {
                StoreError::Http { code, .. } if code == "ConditionalRequestConflict" => Err(StoreError::PreconditionFailed),
                other => Err(other),
            },
            _ => Err(failure(&response)),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        let response = self.send("DELETE", Some(key), &[], Vec::new(), Vec::new()).await?;
        match response.status {
            200 | 204 => Ok(()),
            _ => Err(failure(&response)),
        }
    }

    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        let mut versions = Vec::new();
        let mut markers: Option<(String, String)> = None;
        loop {
            let mut query = vec![("versions", ""), ("prefix", key), ("max-keys", PAGE_KEYS)];
            if let Some((key_marker, version_marker)) = &markers {
                query.push(("key-marker", key_marker));
                query.push(("version-id-marker", version_marker));
            }
            let response = self.send("GET", None, &query, Vec::new(), Vec::new()).await?;
            if response.status != 200 {
                return Err(failure(&response));
            }
            let page = xml::list_versions(&response.body)?;
            // Keys come in order: once one sorts after `key`, its versions are all listed.
            let past = page.versions.iter().any(|v| v.key.as_str() > key);
            versions.extend(page.versions.into_iter().filter(|v| v.key == key));
            if past || !page.truncated {
                break;
            }
            match (page.next_key_marker, page.next_version_id_marker) {
                (Some(k), Some(v)) => markers = Some((k, v)),
                _ => return Err(StoreError::Transport("a truncated version listing has no next markers".into())),
            }
        }
        // S3 lists a key's versions newest first; a store that groups delete markers apart is put in order here.
        versions.sort_by(|a, b| b.is_latest.cmp(&a.is_latest).then(b.version.last_modified_ms.cmp(&a.version.last_modified_ms)));
        Ok(versions.into_iter().map(|v| v.version).collect())
    }

    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        let response = self.send("GET", None, &[("versioning", "")], Vec::new(), Vec::new()).await?;
        if response.status != 200 {
            return Err(failure(&response));
        }
        Ok(xml::versioning_status(&response.body)?.as_deref() == Some("Enabled"))
    }

    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError> {
        let response = self.send("GET", None, &[("lifecycle", "")], Vec::new(), Vec::new()).await?;
        let rules = match response.status {
            200 => xml::lifecycle_rules(&response.body)?,
            404 => match failure(&response) {
                StoreError::Http { code, .. } if code == "NoSuchLifecycleConfiguration" => vec![],
                other => return Err(other),
            },
            _ => return Err(failure(&response)),
        };
        let mut merged = Lifecycle::default();
        for rule in rules {
            // A rule filtered on tags or sizes may cover any object under the prefix: it counts as covering.
            let covers = rule.prefix.as_deref().is_none_or(|p| prefix.starts_with(p));
            if rule.enabled && covers {
                merged = merged.worst(rule.lifecycle);
            }
        }
        Ok(merged)
    }

    fn request_timeout(&self) -> Duration {
        self.http.timeout()
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
