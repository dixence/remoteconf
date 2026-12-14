// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! An in-memory store with the semantics remoteconf relies on from S3: conditional writes, versions with
//! delete markers, ETags derived from the bytes, listings current per key, and optionally held listings.

use super::{Entry, Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use crate::canon::sha256_hex;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
struct Stored {
    version_id: String,
    body: Option<Vec<u8>>, // None is a delete marker
    etag: String,
    last_modified_ms: u64,
}

#[derive(Default)]
struct State {
    keys: BTreeMap<String, Vec<Stored>>, // oldest first
    next_version: u64,
    clock_ms: u64,
    lifecycles: Vec<(String, Lifecycle)>,
}

/// Cloning shares the store.
#[derive(Clone)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
    holds: bool,
    versioning: bool,
    page_size: usize,
    #[cfg(feature = "native")]
    changed: Arc<tokio::sync::Notify>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    /// A plain S3 store: listings answer at once.
    pub fn new() -> Self {
        Self {
            state: Arc::default(),
            holds: false,
            versioning: true,
            page_size: 1000,
            #[cfg(feature = "native")]
            changed: Arc::default(),
        }
    }

    /// A store that holds listings until their page changes, as `h3://` expects.
    pub fn holding() -> Self {
        Self { holds: true, ..Self::new() }
    }

    pub fn without_versioning(mut self) -> Self {
        self.versioning = false;
        self
    }

    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size;
        self
    }

    pub fn set_lifecycle(&self, prefix: &str, lifecycle: Lifecycle) {
        let mut state = self.state.lock().unwrap();
        state.lifecycles.retain(|(p, _)| p != prefix);
        state.lifecycles.push((prefix.to_string(), lifecycle));
    }

    /// Expires noncurrent versions past `keep` for every key, as a lifecycle run would.
    pub fn expire_noncurrent(&self, keep: usize) {
        let mut state = self.state.lock().unwrap();
        for versions in state.keys.values_mut() {
            let noncurrent = versions.len().saturating_sub(1);
            if noncurrent > keep {
                versions.drain(0..noncurrent - keep);
            }
        }
    }

    /// Moves every version's last-modified time back by `by`, as time passing would.
    pub fn age(&self, by: std::time::Duration) {
        let mut state = self.state.lock().unwrap();
        for versions in state.keys.values_mut() {
            for v in versions.iter_mut() {
                v.last_modified_ms = v.last_modified_ms.saturating_sub(by.as_millis() as u64);
            }
        }
    }

    /// Removes one version, as an operator's delete by version would.
    pub fn delete_version(&self, key: &str, version_id: &str) {
        let mut state = self.state.lock().unwrap();
        if let Some(versions) = state.keys.get_mut(key) {
            versions.retain(|v| v.version_id != version_id);
        }
    }

    pub fn keys(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        state.keys.iter().filter(|(_, v)| v.last().is_some_and(|s| s.body.is_some())).map(|(k, _)| k.clone()).collect()
    }

    fn etag_of(body: &[u8]) -> String {
        // S3 derives a single-part ETag from the bytes: the same bytes give the same ETag again.
        format!("\"{}\"", &sha256_hex(body)[..32])
    }

    fn page(&self, state: &State, prefix: &str, after: Option<&str>) -> Page {
        let mut entries = Vec::new();
        let mut truncated = false;
        let mut version_ids = Vec::new();
        for (key, versions) in state.keys.range(prefix.to_string()..) {
            if after.is_some_and(|a| key.as_str() <= a) {
                continue;
            }
            if !key.starts_with(prefix) {
                break;
            }
            let Some(current) = versions.last() else { continue };
            let Some(body) = &current.body else { continue };
            if entries.len() == self.page_size {
                truncated = true;
                break;
            }
            entries.push(Entry { key: key.clone(), etag: current.etag.clone(), size: body.len() as u64 });
            version_ids.push(current.version_id.clone());
        }
        let listing_etag = self.holds.then(|| {
            let mut text = String::new();
            for (entry, version) in entries.iter().zip(&version_ids) {
                text.push_str(&entry.key);
                text.push('\n');
                text.push_str(version);
                text.push('\n');
            }
            text.push_str(if truncated { "truncated" } else { "complete" });
            format!("\"{}\"", sha256_hex(text.as_bytes()))
        });
        Page { entries, truncated, listing_etag, stale_confirmed_ms: None }
    }

    fn write(&self, key: &str, body: Option<Vec<u8>>) -> String {
        let mut state = self.state.lock().unwrap();
        state.next_version += 1;
        // Wall time as S3 stamps it, kept increasing so that versions stay ordered by it.
        state.clock_ms = (state.clock_ms + 1).max(crate::rt::wall_ms());
        let etag = body.as_deref().map(Self::etag_of).unwrap_or_default();
        let stored =
            Stored { version_id: format!("v{:012}", state.next_version), body, etag: etag.clone(), last_modified_ms: state.clock_ms };
        let versions = state.keys.entry(key.to_string()).or_default();
        if !self.versioning {
            versions.clear();
        }
        versions.push(stored);
        drop(state);
        #[cfg(feature = "native")]
        self.changed.notify_waiters();
        etag
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Store for MemoryStore {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        #[cfg(feature = "native")]
        if self.holds
            && let Some(Hold { wait_etag: Some(wait), seconds }) = hold
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(seconds.into());
            loop {
                let notified = self.changed.notified();
                let page = self.page(&self.state.lock().unwrap(), prefix, None);
                if page.listing_etag.as_deref() != Some(wait.as_str()) {
                    return Ok(page);
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    return Ok(page);
                }
            }
        }
        // As Herald: a listing names its ETag only when it was asked to hold, by a store that holds.
        let mut page = self.page(&self.state.lock().unwrap(), prefix, None);
        if !(self.holds && hold.is_some()) {
            page.listing_etag = None;
        }
        Ok(page)
    }

    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        let mut page = self.page(&self.state.lock().unwrap(), prefix, Some(after));
        page.listing_etag = None;
        Ok(page)
    }

    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        let state = self.state.lock().unwrap();
        let versions = state.keys.get(key).ok_or(StoreError::NotFound)?;
        let stored = match &get {
            Get::Version(id) => versions.iter().find(|v| &v.version_id == id).ok_or(StoreError::NotFound)?,
            Get::Current | Get::IfMatch(_) => versions.last().ok_or(StoreError::NotFound)?,
        };
        let Some(body) = &stored.body else {
            return Err(StoreError::NotFound);
        };
        if let Get::IfMatch(etag) = &get
            && &stored.etag != etag
        {
            return Err(StoreError::PreconditionFailed);
        }
        Ok(Object {
            body: body.clone(),
            etag: stored.etag.clone(),
            version_id: Some(stored.version_id.clone()),
            last_modified_ms: stored.last_modified_ms,
        })
    }

    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        {
            let state = self.state.lock().unwrap();
            let current = state.keys.get(key).and_then(|v| v.last()).filter(|s| s.body.is_some());
            match (&put, current) {
                (Put::IfAbsent, Some(_)) => return Err(StoreError::PreconditionFailed),
                (Put::IfMatch(_), None) => return Err(StoreError::PreconditionFailed),
                (Put::IfMatch(etag), Some(c)) if &c.etag != etag => return Err(StoreError::PreconditionFailed),
                _ => {}
            }
        }
        // The check and the write are two locks: a test that needs them atomic runs one writer per key,
        // which is what remoteconf promises; the S3 store's conditions are atomic.
        Ok(self.write(key, Some(body)))
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        let exists = {
            let state = self.state.lock().unwrap();
            state.keys.get(key).and_then(|v| v.last()).is_some_and(|s| s.body.is_some())
        };
        if exists {
            self.write(key, None);
        }
        Ok(())
    }

    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        let state = self.state.lock().unwrap();
        Ok(state
            .keys
            .get(key)
            .map(|versions| {
                versions
                    .iter()
                    .rev()
                    .map(|v| Version {
                        version_id: v.version_id.clone(),
                        etag: v.etag.clone(),
                        delete_marker: v.body.is_none(),
                        last_modified_ms: v.last_modified_ms,
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        Ok(self.versioning)
    }

    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError> {
        let state = self.state.lock().unwrap();
        let mut merged = Lifecycle::default();
        for (rule_prefix, rule) in &state.lifecycles {
            if prefix.starts_with(rule_prefix.as_str()) {
                merged = merged.worst(rule.clone());
            }
        }
        Ok(merged)
    }

    /// A write lands when it is made.
    fn request_timeout(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}
