// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The store contract: the operations remoteconf asks of an S3 store, and an in-memory one with S3's semantics.

pub mod memory;

use std::time::Duration;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("no such key")]
    NotFound,
    #[error("a condition of the request failed")]
    PreconditionFailed,
    #[error("the store asks to slow down")]
    SlowDown,
    #[error("the store answered {status}: {code} {message}")]
    Http { status: u16, code: String, message: String },
    #[error("transport: {0}")]
    Transport(String),
}

/// One key of a listing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub etag: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub truncated: bool,
    /// The hash a store that holds listings answers with, absent on a plain store.
    pub listing_etag: Option<String>,
    /// When a proxy that could not reach the store last confirmed the page it answered from, none from
    /// the store itself ([`crate::s3`], `x-remoteconf-stale`).
    pub stale_confirmed_ms: Option<u64>,
}

/// A listing held until its page hashes to something else than `wait_etag`, or `seconds` pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub wait_etag: Option<String>,
    pub seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Get {
    Current,
    IfMatch(String),
    Version(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Put {
    Any,
    IfAbsent,
    IfMatch(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub body: Vec<u8>,
    pub etag: String,
    pub version_id: Option<String>,
    pub last_modified_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub version_id: String,
    pub etag: String,
    pub delete_marker: bool,
    pub last_modified_ms: u64,
}

/// What a writer probes of a bucket's lifecycle for one prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lifecycle {
    /// The number of noncurrent versions kept whatever their age (`NewerNoncurrentVersions`).
    pub newer_noncurrent_versions: Option<u32>,
    /// Current objects expire after this many days.
    pub expiration_days: Option<u32>,
    /// Noncurrent versions expire after this many days.
    pub noncurrent_days: Option<u32>,
    /// Delete markers with no version left behind them are removed.
    pub expired_delete_markers: bool,
}

impl Lifecycle {
    /// The rules that cover a prefix taken together at their worst: what the fewest kept versions and the
    /// earliest expiries leave. A rule that expires noncurrent versions with no count kept keeps none.
    pub fn worst(self, rule: Lifecycle) -> Lifecycle {
        let min = |a: Option<u32>, b: Option<u32>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        let keeps_none = |l: &Lifecycle| l.noncurrent_days.is_some() && l.newer_noncurrent_versions.is_none();
        let newer =
            if keeps_none(&self) || keeps_none(&rule) { None } else { min(self.newer_noncurrent_versions, rule.newer_noncurrent_versions) };
        Lifecycle {
            newer_noncurrent_versions: newer,
            expiration_days: min(self.expiration_days, rule.expiration_days),
            noncurrent_days: min(self.noncurrent_days, rule.noncurrent_days),
            expired_delete_markers: self.expired_delete_markers || rule.expired_delete_markers,
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait Store {
    /// One page of keys under `prefix`, in key order, held when `hold` is set and the store holds listings.
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError>;
    /// One page of keys under `prefix` that sort after `after`, in key order.
    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError>;
    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError>;
    /// Writes `body` and answers the new ETag.
    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError>;
    async fn delete(&self, key: &str) -> Result<(), StoreError>;
    /// The versions of one key, newest first, delete markers included.
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError>;
    async fn versioning_enabled(&self) -> Result<bool, StoreError>;
    /// The lifecycle rule that applies to `prefix`, merged from every rule whose filter covers it.
    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError>;
    /// The longest a request takes before its answer or its failure. The writer assumes a write sent
    /// lands within it or never (kr90hvcvx.d).
    fn request_timeout(&self) -> Duration;
}

/// The longest a listing is held, the bound of the `h3://` extension.
pub const MAX_HOLD: Duration = Duration::from_secs(20);
