// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The status against an in-memory store: a reader's acknowledgement read back as current, and a listing
//! of acknowledgements too long for one page refused rather than reported in part.
#![cfg(feature = "writer")]

use super::common;

use common::write::location;
use common::{ROOT, form, options, put_part};
use remoteconf::reader::{Acks, Follower};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Lifecycle, Put, Store};
use remoteconf::writer::WriteError;
use remoteconf::writer::status::{Drift, status};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn stored(page_size: usize) -> MemoryStore {
    let store = MemoryStore::new().with_page_size(page_size);
    for index in ["live/", "seen/"] {
        let rule = Lifecycle { expiration_days: Some(7), noncurrent_days: Some(1), expired_delete_markers: true, ..Lifecycle::default() };
        store.set_lifecycle(&format!("{ROOT}/acks/{index}"), rule);
    }
    remoteconf::writer::schema::push(&store, &location(), &form()).await.unwrap();
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "grants/read.json", json!({"teams": ["ops"], "actions": ["read"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    store
}

#[tokio::test]
async fn a_following_reader_reports_current() {
    let store = stored(1000).await;
    let var = "REMOTECONF_TEST_STATUS_INSTANCE";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-0") };
    let mut o = options("s3");
    o.acks = Some(Acks { group: "api".into(), instance_env: var.into(), interval: Duration::from_secs(10), code_version: "1".into() });
    let (_reader, follower) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o, Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    let key = format!("{ROOT}/acks/live/api/api-0.json");
    let started = Instant::now();
    while !store.keys().contains(&key) {
        assert!(started.elapsed() < Duration::from_secs(5), "the reader never acknowledged");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers.len(), 1);
    let r = &s.readers[0];
    assert_eq!((r.group.as_str(), r.instance.as_str(), r.drift), ("api", "api-0", Drift::Current), "{r:?}");
    assert_eq!(r.state.as_deref(), Some(s.state.as_str()));
}

/// A reader acknowledges at once when it starts, not after its first wait on the store.
#[tokio::test]
async fn a_reader_acknowledges_at_once_when_it_starts() {
    let store = stored(1000).await;
    let var = "REMOTECONF_TEST_STATUS_FIRST_ACK";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-1") };
    let mut o = options("s3");
    o.interval = Some(Duration::from_secs(60));
    o.acks = Some(Acks { group: "api".into(), instance_env: var.into(), interval: Duration::from_secs(60), code_version: "1".into() });
    let (_reader, follower) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o, Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    let key = format!("{ROOT}/acks/live/api/api-1.json");
    let started = Instant::now();
    while !store.keys().contains(&key) {
        assert!(started.elapsed() < Duration::from_secs(5), "the first acknowledgement waited on the listing");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A reader whose program refused a configuration read from the latest state, other than the one the status
/// computes for its schema, is diverging though it runs an earlier one.
#[tokio::test]
async fn a_refusal_of_a_wrong_configuration_of_the_latest_state_is_diverging() {
    let store = stored(1000).await;
    let latest = status(&store, &location()).await.unwrap().state;
    let ack = json!({
        "state": "an-earlier-state",
        "hash": "the-hash-it-runs",
        "refused": {"hash": "a-hash-nobody-computes", "reasons": ["a defect"], "state": latest},
        "compiled": form().name(),
        "interval_ms": 10_000,
    });
    let key = format!("{ROOT}/acks/live/api/api-0.json");
    store.put(&key, serde_json::to_vec(&ack).unwrap(), Put::Any).await.unwrap();
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers[0].drift, Drift::Diverging, "{:?}", s.readers);
}

#[tokio::test]
async fn acknowledgements_past_one_page_are_refused() {
    // conf/ holds four objects and fits the page; five acknowledgements do not.
    let store = stored(4).await;
    for i in 0..5 {
        let key = format!("{ROOT}/acks/live/api/api-{i}.json");
        store.put(&key, serde_json::to_vec(&json!({"interval_ms": 10_000})).unwrap(), Put::Any).await.unwrap();
    }
    let refused = status(&store, &location()).await;
    assert!(matches!(&refused, Err(WriteError::Refused(p)) if p[0].reason.contains("listing page")), "{refused:?}");
}
