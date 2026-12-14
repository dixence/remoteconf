// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader against the in-memory store while it holds a listing: what a held listing confirms.

use super::common;

use common::{ROOT, base, eventually, open, options, put_part};
use remoteconf::location::Location;
use remoteconf::reader::{Acks, Follower, Seed, SeedAge, Source, Staleness, seed_from_store};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, MAX_HOLD, Store};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// Counts the listings a reader makes of the store it wraps.
#[derive(Clone)]
struct Counted {
    inner: MemoryStore,
    lists: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl Store for Counted {
    async fn list(
        &self,
        prefix: &str,
        hold: Option<remoteconf::store::Hold>,
    ) -> Result<remoteconf::store::Page, remoteconf::store::StoreError> {
        self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.list(prefix, hold).await
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<remoteconf::store::Page, remoteconf::store::StoreError> {
        self.inner.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<remoteconf::store::Object, remoteconf::store::StoreError> {
        self.inner.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, put: remoteconf::store::Put) -> Result<String, remoteconf::store::StoreError> {
        self.inner.put(key, body, put).await
    }
    async fn delete(&self, key: &str) -> Result<(), remoteconf::store::StoreError> {
        self.inner.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<remoteconf::store::Version>, remoteconf::store::StoreError> {
        self.inner.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, remoteconf::store::StoreError> {
        self.inner.versioning_enabled().await
    }
    async fn lifecycle(&self, prefix: &str) -> Result<remoteconf::store::Lifecycle, remoteconf::store::StoreError> {
        self.inner.lifecycle(prefix).await
    }
    fn request_timeout(&self) -> std::time::Duration {
        self.inner.request_timeout()
    }
}

/// A held listing that comes back on a page the reader did not read whole as one state confirms
/// nothing: here a `conf/` with no `_schema.json`, whose page stays as it is past the hold.
#[tokio::test(start_paused = true)]
async fn a_held_listing_of_no_configuration_confirms_nothing() {
    let store = MemoryStore::holding();
    base(&store).await;
    let (reader, follower) = open(&store, options("h3")).await;
    let mut events = reader.subscribe();
    tokio::spawn(follower.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    store.delete(&format!("{ROOT}/conf/_schema.json")).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    events.borrow_and_update();
    let confirmed = tokio::time::timeout(MAX_HOLD * 3, events.changed()).await;
    assert!(confirmed.is_err(), "a held listing of a conf/ with no _schema.json confirmed the store");
}

#[derive(Debug, serde::Deserialize)]
struct Narrow {
    limits: NarrowLimits,
}

#[derive(Debug, serde::Deserialize)]
struct NarrowLimits {
    rate: u8,
}

/// A configuration the reader read whole but cannot run confirms nothing either, when its held listing
/// comes back unchanged.
#[tokio::test(start_paused = true)]
async fn a_held_listing_of_a_configuration_that_does_not_decode_confirms_nothing() {
    let store = MemoryStore::holding();
    base(&store).await;
    let (reader, follower) = Follower::<Narrow, MemoryStore>::open(Arc::new(store.clone()), options("h3"), None).await.unwrap();
    assert_eq!(reader.get().unwrap().config.limits.rate, 10);
    let mut events = reader.subscribe();
    tokio::spawn(follower.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    put_part(&store, "limits.json", json!({"rate": 1000})).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    events.borrow_and_update();
    let confirmed = tokio::time::timeout(MAX_HOLD * 3, events.changed()).await;
    assert!(confirmed.is_err(), "a held listing of a configuration that does not decode confirmed the store");
    assert_eq!(reader.get().unwrap().config.limits.rate, 10);
}

/// A held listing that comes back unchanged confirms the state, and the reader writes that confirmation
/// to its local copy.
#[tokio::test(start_paused = true)]
async fn a_held_confirmation_writes_the_local_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::holding();
    base(&store).await;
    let mut o = options("h3");
    let path = dir.path().join("copy.json");
    o.copy = Some(remoteconf::reader::LocalCopy::File(path.clone()));
    let (_reader, follower) = open(&store, o).await;
    tokio::spawn(follower.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::remove_file(&path).unwrap();
    tokio::time::sleep(MAX_HOLD + Duration::from_secs(1)).await;
    assert!(path.exists(), "the confirmation of a held listing left no local copy");
}

/// A reader renews its acknowledgement within its interval while its listing is held with nothing
/// changing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acknowledges_again_within_its_interval_while_its_listing_is_held() {
    let store = MemoryStore::holding();
    base(&store).await;
    let var = "REMOTECONF_TEST_POD_NAME_RENEWAL";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "pod-2") };
    let interval = Duration::from_millis(200);
    let mut o = options("h3");
    o.acks = Some(Acks { group: "api".into(), instance_env: var.into(), interval, code_version: "1.0.0".into() });
    let (_reader, follower) = open(&store, o).await;
    tokio::spawn(follower.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let key = format!("{ROOT}/acks/live/api/pod-2.json");
    let mut written: Vec<u64> = store.versions(&key).await.unwrap().iter().map(|v| v.last_modified_ms).collect();
    written.sort();
    written.push(remoteconf::rt::wall_ms());
    assert!(written.len() > 2, "{written:?}");
    for pair in written.windows(2) {
        assert!(pair[1] - pair[0] <= interval.as_millis() as u64, "an acknowledgement went unrenewed past its interval: {written:?}");
    }
}

/// A store that answers a held listing with no listing ETag is refused when the reader follows it, as
/// at open: a reader that opened while the store was out of reach confirms nothing from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_ignores_holds_is_refused_while_following() {
    let inner = MemoryStore::new();
    base(&inner).await;
    let location = Location::parse(&format!("s3://bucket/{ROOT}")).unwrap();
    let mut o = options("h3");
    o.seed =
        Some(Seed { bytes: seed_from_store(&inner, &location).await.unwrap(), max_age: SeedAge::Any, staleness: Staleness::Unbounded });
    let store = Unreachable { inner, down: Arc::new(std::sync::atomic::AtomicBool::new(true)) };
    let (reader, follower) = Follower::<Value, Unreachable>::open(Arc::new(store.clone()), o, None).await.unwrap();
    assert_eq!(reader.get().unwrap().source, Source::Seed);
    store.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut events = reader.subscribe();
    events.borrow_and_update();
    tokio::spawn(follower.run());
    let confirmed = tokio::time::timeout(Duration::from_millis(500), events.changed()).await;
    assert!(confirmed.is_err(), "a store that ignores holds confirmed the reader");
}

/// A store whose listings fail while it is down.
#[derive(Clone)]
struct Unreachable {
    inner: MemoryStore,
    down: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl Store for Unreachable {
    async fn list(
        &self,
        prefix: &str,
        hold: Option<remoteconf::store::Hold>,
    ) -> Result<remoteconf::store::Page, remoteconf::store::StoreError> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(remoteconf::store::StoreError::Transport("unreachable".into()));
        }
        self.inner.list(prefix, hold).await
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<remoteconf::store::Page, remoteconf::store::StoreError> {
        self.inner.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<remoteconf::store::Object, remoteconf::store::StoreError> {
        self.inner.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, put: remoteconf::store::Put) -> Result<String, remoteconf::store::StoreError> {
        self.inner.put(key, body, put).await
    }
    async fn delete(&self, key: &str) -> Result<(), remoteconf::store::StoreError> {
        self.inner.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<remoteconf::store::Version>, remoteconf::store::StoreError> {
        self.inner.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, remoteconf::store::StoreError> {
        self.inner.versioning_enabled().await
    }
    async fn lifecycle(&self, prefix: &str) -> Result<remoteconf::store::Lifecycle, remoteconf::store::StoreError> {
        self.inner.lifecycle(prefix).await
    }
    fn request_timeout(&self) -> std::time::Duration {
        self.inner.request_timeout()
    }
}

/// A plain listing names no ETag on Herald: a reader holds its listing on the one a held listing
/// named, rather than list again at once, and still follows the next change.
// Multi-threaded: a reader that lists again at once never yields on one thread, and the test would
// wait forever rather than fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_h3_reader_with_nothing_changing_holds_its_listing() {
    let inner = MemoryStore::holding();
    base(&inner).await;
    let store = Counted { inner: inner.clone(), lists: Arc::default() };
    let (reader, follower) = Follower::<Value, Counted>::open(Arc::new(store.clone()), options("h3"), None).await.unwrap();
    tokio::spawn(follower.run());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let settled = store.lists.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let idle = store.lists.load(std::sync::atomic::Ordering::SeqCst) - settled;
    assert!(idle <= 1, "{idle} listings in half a second with nothing changing");
    put_part(&inner, "limits.json", json!({"rate": 40})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 40).await;
}
