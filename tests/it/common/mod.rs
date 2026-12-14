// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

// Each test module uses a subset of these helpers.
#![allow(dead_code)]

use remoteconf::form::ReaderForm;
use remoteconf::location::Location;
use remoteconf::part::Envelope;
use remoteconf::reader::{Follower, Reader, ReaderOptions, Staleness, Start, schema_bytes};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Put, Store};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

pub fn form() -> ReaderForm {
    serde_json::from_value(json!({
        "noncurrent_versions": 2,
        "writers": {"security": {"budget": 100}, "teams": {"budget": 200}},
        "recipients": {},
        "mounts": [
            {
                "path": "grants", "kind": "map", "writer": "security", "polarity": "widen",
                "type": {"kind": "object", "fields": {
                    "teams": {"type": {"kind": "list", "items": {"kind": "ref", "target": "teams"}}, "polarity": "widen", "required": true},
                    "actions": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "denies", "kind": "map", "writer": "security", "polarity": "narrow",
                "type": {"kind": "object", "fields": {
                    "teams": {"type": {"kind": "list", "items": {"kind": "ref", "target": "teams"}}, "polarity": "widen", "required": true}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "teams", "kind": "map", "writer": "teams", "polarity": "widen", "compact_after": 10,
                "type": {"kind": "object", "fields": {
                    "members": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
                }},
                "empty": {},
                "restrictive": "keep_last"
            },
            {
                "path": "limits", "kind": "single", "writer": "security", "polarity": "widen", "required": true,
                "type": {"kind": "object", "fields": {
                    "rate": {"type": {"kind": "int"}, "polarity": "widen", "order": "ascending", "required": true}
                }},
                "empty": null,
                "restrictive": "keep_last"
            }
        ]
    }))
    .unwrap()
}

pub const ROOT: &str = "app/prod";

pub async fn put_schema(store: &MemoryStore, form: &ReaderForm) {
    store.put(&format!("{ROOT}/conf/_schema.json"), schema_bytes(form, None), Put::Any).await.unwrap();
}

pub async fn put_part(store: &MemoryStore, key: &str, value: Value) {
    store.put(&format!("{ROOT}/conf/{key}"), Envelope::new(value).to_bytes(), Put::Any).await.unwrap();
}

pub async fn put_raw(store: &MemoryStore, key: &str, bytes: &[u8]) {
    store.put(&format!("{ROOT}/conf/{key}"), bytes.to_vec(), Put::Any).await.unwrap();
}

pub async fn base(store: &MemoryStore) {
    put_schema(store, &form()).await;
    put_part(store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(store, "grants/read.json", json!({"teams": ["ops"], "actions": ["read"]})).await;
    put_part(store, "limits.json", json!({"rate": 10})).await;
}

pub fn options(scheme: &str) -> ReaderOptions {
    ReaderOptions {
        location: Location::parse(&format!("{scheme}://bucket/{ROOT}")).unwrap(),
        interval: (scheme == "s3").then_some(Duration::from_millis(20)),
        staleness: Staleness::Bound(Duration::from_secs(60)),
        backoff_cap: Duration::from_millis(200),
        start: Start::WaitForStore(Duration::from_secs(2)),
        copy: None,
        seed: None,
        identity_env: None,
        acks: None,
        program_checks: false,
    }
}

/// Why a reader with no copy and no seed does not start: a state it refuses, for one.
pub async fn not_started(store: &MemoryStore, options: ReaderOptions, compiled: Option<ReaderForm>) -> String {
    match Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), options, compiled).await {
        Ok(_) => panic!("the reader started"),
        Err(e) => e.to_string(),
    }
}

pub async fn open(store: &MemoryStore, options: ReaderOptions) -> (Reader<Value>, Follower<Value, MemoryStore>) {
    Follower::open(Arc::new(store.clone()), options, None).await.unwrap()
}

pub async fn eventually(reader: &Reader<Value>, pred: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..200 {
        let c = reader.get().unwrap().config.clone();
        if pred(&c) {
            return c;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never reached: {:?}", reader.get().unwrap().config);
}
#[cfg(feature = "writer")]
pub mod write;
