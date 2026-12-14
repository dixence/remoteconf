// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader against the in-memory store: starting, following, keeping a copy, acknowledging.

use super::common;

use common::{ROOT, base, eventually, open, options, put_part};
use remoteconf::location::Location;
use remoteconf::reader::{Acks, Follower, Seed, SeedAge, Source, Staleness, StartError, seed_from_store};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Store};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn starts_from_the_store_and_follows_a_held_listing() {
    let store = MemoryStore::holding();
    base(&store).await;
    let (reader, follower) = open(&store, options("h3")).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.source, Source::Store);
    assert_eq!(snap.config["limits"]["rate"], 10);
    assert_eq!(snap.config["grants"]["read"]["teams"], json!(["ops"]));
    tokio::spawn(follower.run());
    put_part(&store, "limits.json", json!({"rate": 20})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 20).await;
}

#[tokio::test]
async fn follows_at_an_interval_on_s3() {
    let store = MemoryStore::new();
    base(&store).await;
    let (reader, follower) = open(&store, options("s3")).await;
    let mut events = reader.subscribe();
    tokio::spawn(follower.run());
    put_part(&store, "limits.json", json!({"rate": 30})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 30).await;
    // Each listing at the interval confirms the state, changed or not, and says so: the event after the
    // state stopped changing is a confirmation made since. A bound on wall time failed on a loaded runner
    // (pipeline 7060); the millisecond is the wall clock's resolution, by which confirm_store dates it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let asked = std::time::Instant::now();
    events.borrow_and_update();
    tokio::time::timeout(Duration::from_secs(1), events.changed()).await.unwrap().unwrap();
    let since = reader.since_confirmed();
    assert!(since <= asked.elapsed() + Duration::from_millis(1), "{since:?}");
}

#[tokio::test]
async fn an_s3_location_takes_an_interval() {
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.interval = None;
    assert!(Follower::<Value, MemoryStore>::open(Arc::new(store), o, None).await.is_err());
}

#[tokio::test]
async fn a_conf_without_schema_gives_nothing_to_start_on() {
    let store = MemoryStore::new();
    put_part(&store, "limits.json", json!({"rate": 1})).await;
    let err = Follower::<Value, MemoryStore>::open(Arc::new(store), options("s3"), None).await.err().unwrap();
    let text = err.to_string();
    assert!(
        text.contains("store: conf/ holds no _schema.json") && text.contains("copy: none declared") && text.contains("seed: none declared"),
        "{text}"
    );
}

#[tokio::test]
async fn restarts_offline_from_its_local_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.copy = Some(remoteconf::reader::LocalCopy::File(dir.path().join("copy.json")));
    let (reader, _) = open(&store, o.clone()).await;
    assert_eq!(reader.get().unwrap().source, Source::Store);
    let empty = MemoryStore::new();
    let (reader, _) = open(&empty, o.clone()).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.source, Source::Copy);
    assert_eq!(snap.config["limits"]["rate"], 10);
}

#[tokio::test]
async fn a_tampered_copy_reads_as_absent() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    let path = dir.path().join("copy.json");
    o.copy = Some(remoteconf::reader::LocalCopy::File(path.clone()));
    open(&store, o.clone()).await;
    let text = std::fs::read_to_string(&path).unwrap().replace("\"rate\":10", "\"rate\":99");
    std::fs::write(&path, text).unwrap();
    let err = Follower::<Value, MemoryStore>::open(Arc::new(MemoryStore::new()), o, None).await.err().unwrap();
    assert!(err.to_string().contains("copy: its hash does not match"), "{err}");
}

#[tokio::test]
async fn a_seed_starts_a_reader_with_no_store_and_its_own_bound() {
    let store = MemoryStore::new();
    base(&store).await;
    let location = Location::parse(&format!("s3://bucket/{ROOT}")).unwrap();
    let bytes = seed_from_store(&store, &location).await.unwrap();
    let mut o = options("s3");
    o.seed = Some(Seed { bytes: bytes.clone(), max_age: SeedAge::Any, staleness: Staleness::Unbounded });
    let (reader, _) = open(&MemoryStore::new(), o.clone()).await;
    assert_eq!(reader.get().unwrap().source, Source::Seed);
    o.seed = Some(Seed { bytes, max_age: SeedAge::AtMost(Duration::ZERO), staleness: Staleness::Unbounded });
    tokio::time::sleep(Duration::from_millis(5)).await;
    let err = Follower::<Value, MemoryStore>::open(Arc::new(MemoryStore::new()), o, None).await.err().unwrap();
    assert!(err.to_string().contains("past the age its program takes"), "{err}");
}

#[tokio::test]
async fn a_reader_cut_off_past_its_bound_fails_closed() {
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.staleness = Staleness::Bound(Duration::from_millis(50));
    let (reader, _) = open(&store, o).await;
    assert!(reader.get().is_ok());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(reader.get().is_err());
}

#[tokio::test]
async fn acknowledges_what_it_runs() {
    let store = MemoryStore::holding();
    base(&store).await;
    let var = "REMOTECONF_TEST_POD_NAME";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "pod-1") };
    let mut o = options("h3");
    o.acks =
        Some(Acks { group: "api".into(), instance_env: var.into(), interval: Duration::from_millis(50), code_version: "1.0.0".into() });
    let (reader, follower) = open(&store, o).await;
    tokio::spawn(follower.run());
    put_part(&store, "limits.json", json!({"rate": 11})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
    let hash = reader.get().unwrap().hash.clone();
    for _ in 0..100 {
        if store.keys().iter().any(|k| k.contains("/acks/seen/api/") && k.ends_with(&format!("{hash}.json"))) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let live = store.get(&format!("{ROOT}/acks/live/api/pod-1.json"), Get::Current).await.unwrap();
    let live: Value = serde_json::from_slice(&live.body).unwrap();
    assert_eq!(live["code_version"], "1.0.0");
    assert!(store.keys().iter().any(|k| k.contains("/acks/seen/api/") && k.ends_with(&format!("{hash}.json"))));
}

#[tokio::test]
async fn an_h3_location_on_a_store_that_ignores_holds_is_refused() {
    let store = MemoryStore::new();
    base(&store).await;
    let result = Follower::<Value, MemoryStore>::open(Arc::new(store), options("h3"), None).await;
    assert!(matches!(result, Err(StartError::Options(reason)) if reason.contains("not an h3:// store")));
}
