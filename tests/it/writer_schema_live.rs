// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A new schema against the schemas its live readers run.
#![cfg(feature = "writer")]

use super::common;

use common::write::location;
use common::{ROOT, form};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Put, Store};
use remoteconf::writer::WriteError;
use serde_json::json;

async fn live_reader(store: &MemoryStore, compiled: &str) {
    let ack = json!({"compiled": compiled, "interval_ms": 10_000});
    store.put(&format!("{ROOT}/acks/live/api/api-0.json"), serde_json::to_vec(&ack).unwrap(), Put::Any).await.unwrap();
}

/// A release rolls before its writer pushes the schema it was compiled for: its readers already run the
/// schema the push writes, and need no field that schema drops.
#[tokio::test]
async fn a_live_reader_on_the_schema_being_pushed_lets_it_through() {
    let store = MemoryStore::new();
    remoteconf::writer::schema::push(&store, &location(), &form()).await.unwrap();
    let mut next = form();
    next.noncurrent_versions = 3;
    live_reader(&store, &next.name()).await;
    remoteconf::writer::schema::push(&store, &location(), &next).await.unwrap();
}

#[tokio::test]
async fn a_live_reader_on_a_schema_no_one_stored_refuses_the_push() {
    let store = MemoryStore::new();
    remoteconf::writer::schema::push(&store, &location(), &form()).await.unwrap();
    live_reader(&store, "a-schema-no-one-stored").await;
    let mut next = form();
    next.noncurrent_versions = 3;
    let refused = remoteconf::writer::schema::push(&store, &location(), &next).await;
    assert!(matches!(&refused, Err(WriteError::Refused(p)) if p[0].reason.contains("schemas/ does not hold")), "{refused:?}");
}
