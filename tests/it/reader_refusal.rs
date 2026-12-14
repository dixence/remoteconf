// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! States a reader refuses and configurations its program refuses: the reader keeps what it runs, keeps
//! its copy, and acknowledges the refusal, which the status names as refusing.
#![cfg(feature = "writer")]

use super::common;

use common::write::location;
use common::{ROOT, eventually, form, put_part, put_raw};
use remoteconf::reader::{Acks, Follower, Reader, Source, Staleness};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Lifecycle, Store};
use remoteconf::writer::status::{Drift, status};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

async fn stored() -> MemoryStore {
    let store = MemoryStore::new();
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

fn options(copy: &Path, instance_env: &str, program_checks: bool) -> remoteconf::reader::ReaderOptions {
    let mut o = common::options("s3");
    o.staleness = Staleness::default();
    o.copy = Some(remoteconf::reader::LocalCopy::File(copy.to_path_buf()));
    o.acks = Some(Acks {
        group: "api".into(),
        instance_env: instance_env.into(),
        interval: Duration::from_millis(30),
        code_version: "1".into(),
    });
    o.program_checks = program_checks;
    o
}

/// Every limits.json version the history reads back through is invalid: the part resolves on the
/// restrictive side.
async fn break_limits(store: &MemoryStore) {
    for _ in 0..3 {
        put_raw(store, "limits.json", b"not json").await;
    }
}

async fn ack_until(store: &MemoryStore, instance: &str, pred: impl Fn(&Value) -> bool) -> Value {
    let key = format!("{ROOT}/acks/live/api/{instance}.json");
    let started = Instant::now();
    loop {
        if let Ok(o) = store.get(&key, Get::Current).await {
            let ack: Value = serde_json::from_slice(&o.body).unwrap();
            if pred(&ack) {
                return ack;
            }
        }
        assert!(started.elapsed() < Duration::from_secs(5), "no such acknowledgement");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn copy_rate(path: &Path) -> Value {
    let kept: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    kept["raw"]["limits"]["rate"].clone()
}

async fn wait_for_copy(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(started.elapsed() < Duration::from_secs(5), "no copy written");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_running_reader_keeps_its_configuration_through_a_refused_state() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = stored().await;
    let var = "REMOTECONF_TEST_REFUSAL_RUNNING";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-0") };
    let (reader, follower): (Reader<Value>, _) =
        Follower::open(Arc::new(store.clone()), options(&copy, var, false), Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    break_limits(&store).await;
    let ack = ack_until(&store, "api-0", |a| a["restrictive"].to_string().contains("limits.json")).await;
    assert_eq!(ack["hash"], json!(reader.get().unwrap().hash));
    let before = reader.since_confirmed();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(reader.since_confirmed() >= before + Duration::from_millis(150), "a refused state confirmed the store");
    assert_eq!(Staleness::default(), Staleness::Unbounded);
    assert_eq!(reader.get().unwrap().config["limits"]["rate"], 10);
    assert_eq!(copy_rate(&copy), 10);
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers[0].drift, Drift::Refusing, "{:?}", s.readers);
}

#[tokio::test]
async fn a_reader_with_no_configuration_starts_from_its_copy_on_a_refused_state() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = stored().await;
    let mut o = common::options("s3");
    o.copy = Some(remoteconf::reader::LocalCopy::File(copy.clone()));
    common::open(&store, o.clone()).await;
    break_limits(&store).await;
    let (reader, _) = common::open(&store, o).await;
    let snap = reader.get().unwrap();
    assert_eq!((snap.source, &snap.config["limits"]["rate"]), (Source::Copy, &json!(10)));
}

#[tokio::test]
async fn a_configuration_the_program_refuses_is_acknowledged_and_never_copied() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = stored().await;
    let var = "REMOTECONF_TEST_REFUSAL_PROGRAM";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-1") };
    let (reader, follower): (Reader<Value>, _) =
        Follower::open(Arc::new(store.clone()), options(&copy, var, true), Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    let taken = reader.get().unwrap().hash.clone();
    assert!(!copy.exists(), "a configuration the program has not taken was copied");
    reader.take(&taken);
    wait_for_copy(&copy).await;
    put_part(&store, "limits.json", json!({"rate": 11})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
    let handed = reader.get().unwrap().hash.clone();
    reader.refuse(&handed, vec!["rate 11 is past what this node serves".into()]);
    let ack = ack_until(&store, "api-1", |a| a["refused"]["hash"] == json!(handed)).await;
    assert_eq!(ack["hash"], json!(taken));
    assert_eq!(ack["refused"]["reasons"], json!(["rate 11 is past what this node serves"]));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(copy_rate(&copy), 10);
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers[0].drift, Drift::Refusing, "{:?}", s.readers);
}

#[tokio::test]
async fn a_program_that_does_not_check_runs_the_configuration_before_the_one_it_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let store = stored().await;
    let var = "REMOTECONF_TEST_REFUSAL_UNCHECKED";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-3") };
    let (reader, follower): (Reader<Value>, _) =
        Follower::open(Arc::new(store.clone()), options(&dir.path().join("copy.json"), var, false), Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    let ran = reader.get().unwrap().hash.clone();
    put_part(&store, "limits.json", json!({"rate": 11})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
    let handed = reader.get().unwrap().hash.clone();
    reader.refuse(&handed, vec!["rate 11 is past what this node serves".into()]);
    let ack = ack_until(&store, "api-3", |a| a["refused"]["hash"] == json!(handed)).await;
    assert_eq!(ack["hash"], json!(ran));
}

#[tokio::test]
async fn a_seed_is_refused_from_a_state_readers_refuse() {
    let store = stored().await;
    assert!(remoteconf::reader::seed_from_store(&store, &location()).await.is_ok());
    break_limits(&store).await;
    let err = remoteconf::reader::seed_from_store(&store, &location()).await.unwrap_err();
    assert!(err.contains("limits.json"), "{err}");
}

#[tokio::test]
async fn a_seed_is_refused_from_a_state_that_resolves_a_part_on_the_restrictive_side() {
    let store = stored().await;
    put_part(&store, "dropped.json", json!({"rate": 1})).await;
    let err = remoteconf::reader::seed_from_store(&store, &location()).await.unwrap_err();
    assert!(err.contains("dropped.json"), "{err}");
}

#[tokio::test]
async fn a_reader_whose_program_has_not_taken_the_latest_is_behind() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = stored().await;
    let var = "REMOTECONF_TEST_REFUSAL_BEHIND";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, "api-2") };
    let (reader, follower): (Reader<Value>, _) =
        Follower::open(Arc::new(store.clone()), options(&copy, var, true), Some(form())).await.unwrap();
    tokio::spawn(follower.run());
    let first = reader.get().unwrap().clone();
    reader.take(&first.hash);
    put_part(&store, "limits.json", json!({"rate": 11})).await;
    eventually(&reader, |c| c["limits"]["rate"] == 11).await;
    let ack = ack_until(&store, "api-2", |a| a["hash"] == json!(first.hash)).await;
    assert_eq!(ack["state"], json!(first.state));
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers[0].drift, Drift::Behind, "{:?}", s.readers);
    let handed = reader.get().unwrap().hash.clone();
    reader.take(&handed);
    ack_until(&store, "api-2", |a| a["hash"] == json!(handed)).await;
    let s = status(&store, &location()).await.unwrap();
    assert_eq!(s.readers[0].drift, Drift::Current, "{:?}", s.readers);
}
