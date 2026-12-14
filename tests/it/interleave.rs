// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A listing on a plain S3 store is current per key, not a snapshot: a write can land between two keys of
//! one listing. This replays the interleaving where a reader that compares two listings takes a state the
//! store never held when a value written back brings back its old ETag, and shows the nonce of every part
//! closes it.

use remoteconf::collect::{Outcome, collect};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Entry, Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::Notify;

const A: &str = "app/conf/a.json";
const B: &str = "app/conf/b.json";

/// A store whose listing reads key by key, and that runs the writer's steps at fixed points of the read.
struct Scripted {
    inner: MemoryStore,
    nonce: bool,
    lists: Mutex<u32>,
    b_got: Notify,
    held: Mutex<Vec<(String, String)>>,
}

impl Scripted {
    async fn write(&self, key: &str, value: &str) {
        let body = if self.nonce {
            remoteconf::part::Envelope::new(serde_json::json!(value)).to_bytes()
        } else {
            serde_json::to_vec(&serde_json::json!({"value": value, "nonce": "fixed"})).unwrap()
        };
        self.inner.put(key, body, Put::Any).await.unwrap();
        let a = self.value(A).await;
        let b = self.value(B).await;
        self.held.lock().unwrap().push((a, b));
    }

    async fn value(&self, key: &str) -> String {
        match self.inner.get(key, Get::Current).await {
            Ok(o) => serde_json::from_slice::<serde_json::Value>(&o.body).unwrap()["value"].as_str().unwrap().to_string(),
            Err(_) => "-".into(),
        }
    }

    async fn entry(&self, key: &str) -> Option<Entry> {
        self.inner.list(key, None).await.unwrap().entries.into_iter().find(|e| e.key == key)
    }
}

#[async_trait::async_trait]
impl Store for Scripted {
    async fn list(&self, prefix: &str, _: Option<Hold>) -> Result<Page, StoreError> {
        let n = {
            let mut l = self.lists.lock().unwrap();
            *l += 1;
            *l
        };
        let mut entries = Vec::new();
        entries.extend(self.inner.list(&format!("{prefix}_schema.json"), None).await?.entries);
        entries.extend(self.entry(A).await);
        if n == 1 || n == 2 {
            // Between the two keys of the first and of the second listing, the writer applies A:=a1, B:=b1.
            self.write(A, "a1").await;
            self.write(B, "b1").await;
        }
        entries.extend(self.entry(B).await);
        Ok(Page { entries, truncated: false, listing_etag: None, stale_confirmed_ms: None })
    }

    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        self.inner.list_after(prefix, after).await
    }

    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        let first_round = *self.lists.lock().unwrap() == 1;
        if key == A && first_round {
            // B is got first, then the writer reverts B:=b0, A:=a0, then A is got.
            self.b_got.notified().await;
            self.write(B, "b0").await;
            self.write(A, "a0").await;
        }
        let out = self.inner.get(key, get).await;
        if key == B && first_round {
            self.b_got.notify_one();
        }
        out
    }

    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        self.inner.put(key, body, put).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        self.inner.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        Ok(true)
    }
    async fn lifecycle(&self, _: &str) -> Result<Lifecycle, StoreError> {
        Ok(Lifecycle::default())
    }
    fn request_timeout(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

async fn run(nonce: bool) -> ((String, String), Vec<(String, String)>) {
    let store = Scripted { inner: MemoryStore::new(), nonce, lists: Mutex::new(0), b_got: Notify::new(), held: Mutex::new(Vec::new()) };
    store.inner.put("app/conf/_schema.json", b"{}".to_vec(), Put::Any).await.unwrap();
    store.write(A, "a0").await;
    store.write(B, "b0").await;
    let Outcome::State(c) = collect(&store, "app/conf/", &BTreeMap::new(), 10).await.unwrap() else { panic!() };
    let read = |k: &str| serde_json::from_slice::<serde_json::Value>(&c.objects[k].body).unwrap()["value"].as_str().unwrap().to_string();
    let got = (read("a.json"), read("b.json"));
    let held = store.held.lock().unwrap().clone();
    (got, held)
}

#[tokio::test]
async fn without_a_nonce_two_equal_listings_can_name_a_state_never_held() {
    let (got, held) = run(false).await;
    assert_eq!(got, ("a0".to_string(), "b1".to_string()));
    assert!(!held.contains(&got), "the strawman: {got:?} was never held, yet both listings named it");
}

#[tokio::test]
async fn with_a_nonce_per_write_the_reader_takes_only_a_state_the_store_held() {
    let (got, held) = run(true).await;
    assert!(held.contains(&got), "{got:?} not among {held:?}");
}
