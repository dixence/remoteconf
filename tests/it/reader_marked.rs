// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What a reader keeps of a state a proxy marked `x-remoteconf-stale`, and the copy of a configuration
//! its program refused.

use super::common::{base, eventually, options, put_part};
use remoteconf::reader::{Acks, Follower, LocalCopy, Reader, Source};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A store whose listings carry a proxy's mark while `mark` is not zero, that refuses as many writes of
/// a live acknowledgement as `failing_acks` says, and every listing while `failing_lists` is set.
#[derive(Clone)]
struct Marked {
    inner: MemoryStore,
    mark: Arc<AtomicU64>,
    failing_acks: Arc<AtomicU64>,
    failing_lists: Arc<AtomicBool>,
    acks_written: Arc<AtomicU64>,
    lists: Arc<AtomicU64>,
}

fn marked() -> Marked {
    Marked {
        inner: MemoryStore::new(),
        mark: Arc::new(AtomicU64::new(0)),
        failing_acks: Arc::new(AtomicU64::new(0)),
        failing_lists: Arc::new(AtomicBool::new(false)),
        acks_written: Arc::new(AtomicU64::new(0)),
        lists: Arc::new(AtomicU64::new(0)),
    }
}

#[async_trait::async_trait]
impl Store for Marked {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        if self.failing_lists.load(Ordering::SeqCst) {
            return Err(StoreError::Transport("the store is cut off".into()));
        }
        let mut page = self.inner.list(prefix, hold).await?;
        page.stale_confirmed_ms = Some(self.mark.load(Ordering::SeqCst)).filter(|m| *m != 0);
        Ok(page)
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        self.inner.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        self.inner.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        if key.contains("/acks/live/") {
            if self.failing_acks.load(Ordering::SeqCst) > 0 {
                self.failing_acks.fetch_sub(1, Ordering::SeqCst);
                return Err(StoreError::Transport("SlowDown".into()));
            }
            self.acks_written.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.put(key, body, put).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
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

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn kept(path: &Path) -> Value {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

async fn copy_until(path: &Path, pred: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    loop {
        let k = kept(path);
        if pred(&k) {
            return k;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "the copy never got there: {k}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn open(store: &Marked, copy: &Path) -> Reader<Value> {
    let mut o = options("s3");
    o.copy = Some(LocalCopy::File(copy.to_path_buf()));
    let (reader, follower) = Follower::open(Arc::new(store.clone()), o, None).await.unwrap();
    tokio::spawn(follower.run());
    reader
}

#[tokio::test]
async fn a_copy_carries_the_time_a_proxy_marked_its_state_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = marked();
    base(&store.inner).await;
    let _reader = open(&store, &copy).await;
    let marked = now_ms() + 60_000;
    store.mark.store(marked, Ordering::SeqCst);
    copy_until(&copy, |k| k["confirmed_ms"] == json!(marked)).await;
}

/// A mark older than the reader's own confirmation moves neither its confirmation nor its copy's date back.
#[tokio::test]
async fn a_mark_older_than_its_own_confirmation_never_dates_the_copy_back() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = marked();
    base(&store.inner).await;
    let _reader = open(&store, &copy).await;
    let own = copy_until(&copy, |k| k["confirmed_ms"].is_u64()).await["confirmed_ms"].as_u64().unwrap();
    store.mark.store(own - 3_600_000, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(kept(&copy)["confirmed_ms"].as_u64().unwrap() >= own, "the copy was dated back to an older mark");
}

/// Opens a reader that acknowledges every `interval`, with an error backoff up to `backoff_cap`.
async fn open_acking(store: &Marked, var: &str, interval: Duration, backoff_cap: Duration) -> Reader<Value> {
    // SAFETY: each test names its own variable, which nothing else reads or writes.
    unsafe { std::env::set_var(var, "api-1") };
    let mut o = options("s3");
    o.backoff_cap = backoff_cap;
    o.acks = Some(Acks { group: "api".into(), instance_env: var.into(), interval, code_version: "1".into() });
    let (reader, follower) = Follower::open(Arc::new(store.clone()), o, None).await.unwrap();
    tokio::spawn(follower.run());
    reader
}

/// A failed write of the live acknowledgement is tried again within seconds, not half an interval later.
#[tokio::test]
async fn a_failed_acknowledgement_is_written_again_within_seconds() {
    let store = marked();
    base(&store.inner).await;
    store.failing_acks.store(1, Ordering::SeqCst);
    let _reader = open_acking(&store, "REMOTECONF_TEST_ACK_RETRY", Duration::from_secs(60), Duration::from_millis(200)).await;
    let started = Instant::now();
    while store.acks_written.load(Ordering::SeqCst) == 0 {
        assert!(started.elapsed() < Duration::from_secs(8), "the acknowledgement was not tried again in time");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// While its listings fail and it backs off for longer than its acknowledgement interval, a reader still
/// acknowledges what it runs.
#[tokio::test]
async fn a_reader_backing_off_from_failed_listings_still_acknowledges() {
    let store = marked();
    base(&store.inner).await;
    let _reader = open_acking(&store, "REMOTECONF_TEST_ACK_BACKOFF", Duration::from_millis(400), Duration::from_secs(10)).await;
    store.failing_lists.store(true, Ordering::SeqCst);
    // The backoff doubles from 100 ms: past three seconds each sleep outlasts the interval, due every 200 ms.
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    let before = store.acks_written.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert!(store.acks_written.load(Ordering::SeqCst) >= before + 3, "the acknowledgements stopped while the reader backed off");
}

/// A store that answers errors at first, as one restarting does, is asked again within the time the
/// program waits for it.
#[tokio::test]
async fn a_reader_waiting_for_the_store_asks_again_after_an_error() {
    let store = marked();
    base(&store.inner).await;
    store.failing_lists.store(true, Ordering::SeqCst);
    let opening = tokio::spawn({
        let store = store.clone();
        async move { Follower::<Value, Marked>::open(Arc::new(store), options("s3"), None).await.map(|(r, _)| r.get().unwrap().source) }
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while store.lists.load(Ordering::SeqCst) < 2 {
        if opening.is_finished() {
            panic!("the reader gave up after one error: {:?}", opening.await.unwrap());
        }
        assert!(Instant::now() < deadline, "the reader asked the store once in 2 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    store.failing_lists.store(false, Ordering::SeqCst);
    assert_eq!(opening.await.unwrap().unwrap(), Source::Store);
}

#[tokio::test]
async fn a_reader_runs_on_over_a_state_a_proxy_confirmed_before_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = marked();
    base(&store.inner).await;
    let reader = open(&store, &copy).await;
    store.mark.store(now_ms() - 3_600_000, Ordering::SeqCst);
    put_part(&store.inner, "limits.json", json!({"rate": 11})).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(reader.get().unwrap().config["limits"]["rate"], 10);
    store.mark.store(0, Ordering::SeqCst);
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
}

#[tokio::test]
async fn a_refused_configuration_gives_the_copy_back_to_the_one_before() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = marked();
    base(&store.inner).await;
    let reader = open(&store, &copy).await;
    copy_until(&copy, |k| k["raw"]["limits"]["rate"] == 10).await;
    put_part(&store.inner, "limits.json", json!({"rate": 11})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
    copy_until(&copy, |k| k["raw"]["limits"]["rate"] == 11).await;
    reader.refuse(&reader.get().unwrap().hash, vec!["rate 11 is past what this program serves".into()]);
    assert_eq!(kept(&copy)["raw"]["limits"]["rate"], 10);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(kept(&copy)["raw"]["limits"]["rate"], 10, "a confirmation wrote the refused one back");
}

#[tokio::test]
async fn a_refused_configuration_with_no_copy_before_it_leaves_no_copy() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = marked();
    base(&store.inner).await;
    let reader = open(&store, &copy).await;
    copy_until(&copy, |k| k["raw"]["limits"]["rate"] == 10).await;
    reader.refuse(&reader.get().unwrap().hash, vec!["rate 10 is past what this program serves".into()]);
    assert!(!copy.exists(), "the copy still holds the refused configuration");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!copy.exists(), "a confirmation wrote the refused one back");
}
