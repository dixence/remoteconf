// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A write and an expiry between a reader's second listing and its read-back through the history: the
//! reader lists again before it runs what it read back, so it never runs a verdict another reader of the
//! same state would not reach ([s80cg5gmp]).

use super::common;

use common::{ROOT, base, options, put_raw};
use remoteconf::reader::Follower;
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A store whose first read of a part's versions lets a writer land a valid part, then the lifecycle run.
struct Racing {
    inner: MemoryStore,
    raced: AtomicBool,
}

#[async_trait::async_trait]
impl Store for Racing {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        self.inner.list(prefix, hold).await
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        self.inner.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        self.inner.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        self.inner.put(key, body, put).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        if !self.raced.swap(true, Ordering::SeqCst) {
            let body = remoteconf::part::Envelope::new(json!({"rate": 20})).to_bytes();
            self.inner.put(key, body, Put::Any).await.unwrap();
            self.inner.expire_noncurrent(2);
        }
        self.inner.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        self.inner.versioning_enabled().await
    }
    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError> {
        self.inner.lifecycle(prefix).await
    }
    fn request_timeout(&self) -> std::time::Duration {
        self.inner.request_timeout()
    }
}

#[tokio::test]
async fn a_read_back_raced_by_a_write_and_an_expiry_is_read_again() {
    let inner = MemoryStore::new();
    base(&inner).await;
    put_raw(&inner, "limits.json", b"not json").await;
    put_raw(&inner, "limits.json", b"not json").await;
    // Read back from the listed version, {"rate": 10} is two versions back: the race expires it.
    let calm = Follower::<Value, MemoryStore>::open(Arc::new(inner.clone()), options("s3"), None).await.unwrap().0;
    assert_eq!(calm.get().unwrap().config["limits"], json!({"rate": 10}));

    let store = Racing { inner: inner.clone(), raced: AtomicBool::new(false) };
    let (reader, _) = Follower::<Value, Racing>::open(Arc::new(store), options("s3"), None).await.unwrap();
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["limits"], json!({"rate": 20}), "the state after the write, not a restrictive verdict of the one before");
    assert!(snap.restrictive.is_empty() && snap.from_history.is_empty(), "{:?} {:?}", snap.restrictive, snap.from_history);
    assert_eq!(inner.versions(&format!("{ROOT}/conf/limits.json")).await.unwrap().len(), 3);
}
