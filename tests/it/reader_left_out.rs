// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A part of a `program` mount that cannot be read: left out of the configuration and named to the
//! program, and so kept in the local copy.

use super::common;

use common::{ROOT, form, put_part, put_raw, put_schema};
use remoteconf::form::{ReaderForm, Restrictive};
use remoteconf::reader::{Follower, LocalCopy, Reader, Source};
use remoteconf::store::Store;
use remoteconf::store::memory::MemoryStore;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn program_form() -> ReaderForm {
    let mut form = form();
    for mount in form.mounts.iter_mut().filter(|m| m.path == "denies") {
        mount.restrictive = Restrictive::Program;
    }
    form
}

/// A store whose `denies/bad.json` has no version that validates.
async fn stored() -> MemoryStore {
    let store = MemoryStore::new();
    put_schema(&store, &program_form()).await;
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    put_part(&store, "denies/ok.json", json!({"teams": ["ops"]})).await;
    for _ in 0..3 {
        put_raw(&store, "denies/bad.json", b"not json").await;
    }
    store
}

async fn open(store: &MemoryStore, copy: &Path, program_checks: bool) -> Result<(Reader<Value>, Follower<Value, MemoryStore>), String> {
    let mut o = common::options("s3");
    o.copy = Some(LocalCopy::File(copy.to_path_buf()));
    o.program_checks = program_checks;
    Follower::open(Arc::new(store.clone()), o, None).await.map_err(|e| e.to_string())
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "{what}: not within 5 s");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_part_of_a_program_mount_is_left_out_and_named() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.json");
    let store = stored().await;
    let (reader, follower) = open(&store, &copy, true).await.unwrap();
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["denies"], json!({"ok": {"teams": ["ops"]}}), "the part left out, the others read");
    let left: Vec<&str> = snap.left_out.iter().map(|r| r.at.as_str()).collect();
    assert_eq!(left, ["denies/bad.json"]);
    assert!(!snap.versions.contains_key("denies/bad.json"));

    // (b) The copy of a configuration the program took names the part it left out, and a reader started
    // from it names it again under the same hash.
    tokio::spawn(follower.run());
    reader.take(&snap.hash);
    until("the copy is written", || copy.exists()).await;
    let (offline, _) = open(&MemoryStore::new(), &copy, true).await.unwrap();
    let restarted = offline.get().unwrap();
    assert_eq!(restarted.source, Source::Copy);
    assert_eq!((restarted.left_out.len(), restarted.hash.as_str()), (1, snap.hash.as_str()));

    // (a) Deleting the part left out is another configuration, with the same value.
    store.delete(&format!("{ROOT}/conf/denies/bad.json")).await.unwrap();
    until("the reader reads the state without it", || reader.get().unwrap().left_out.is_empty()).await;
    let after = reader.get().unwrap();
    assert_eq!(after.config, snap.config);
    assert_ne!(after.hash, snap.hash);
}

#[tokio::test]
async fn a_reader_whose_program_does_not_check_refuses_a_state_that_leaves_a_part_out() {
    let dir = tempfile::tempdir().unwrap();
    let store = stored().await;
    let error = open(&store, &dir.path().join("copy.json"), false).await.err().expect("the reader started");
    assert!(error.contains("denies/bad.json"), "{error}");
}
