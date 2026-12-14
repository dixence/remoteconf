// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Helpers of the writer's tests.

use super::{ROOT, form, put_part, put_schema};
use remoteconf::collect::{Outcome, collect};
use remoteconf::location::Location;
use remoteconf::resolve::{PackCache, Resolver};
use remoteconf::store::Store;
use remoteconf::store::memory::MemoryStore;
use remoteconf::writer::{Desired, Writer, WriterOptions};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub fn location() -> Location {
    Location::parse(&format!("s3://bucket/{ROOT}")).unwrap()
}

pub fn writer<S: Store + 'static>(store: S, name: &str) -> Writer<S> {
    Writer::new(
        Arc::new(store),
        WriterOptions { name: name.into(), location: location(), lease_ttl: Duration::from_secs(30), hmac_key_env: None },
    )
    .unwrap()
}

pub fn map(entries: Value) -> Desired {
    Desired::Map(entries.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

pub fn want(pairs: &[(&str, Desired)]) -> BTreeMap<String, Desired> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

pub async fn resolved(store: &impl Store) -> Value {
    let conf = location().conf();
    let blobs = location().blobs();
    let Outcome::State(c) = collect(store, &conf, &BTreeMap::new(), 5).await.unwrap() else { panic!("no state") };
    let r =
        Resolver { store, conf: &conf, blobs: &blobs, compiled: None, identity: None }.resolve(&c, &mut PackCache::new()).await.unwrap();
    assert!(r.refused.is_empty(), "readers refuse parts the writer wrote: {:?}", r.refused);
    r.raw
}

pub async fn seeded() -> MemoryStore {
    let store = MemoryStore::new();
    put_schema(&store, &form()).await;
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "teams/dev.json", json!({"members": ["svc-b"]})).await;
    put_part(&store, "grants/reports.json", json!({"teams": ["ops"], "actions": ["read", "write"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    store
}
