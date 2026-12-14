// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The copy in a ConfigMap, against a fake API server that keeps one ConfigMap and every request.

use crate::common::{ROOT, base, options};
use crate::kube_fake::{Fake, PATH, empty_configmap};
use remoteconf::kube::{CopyWriter, KubeError, Pacing, Written};
use remoteconf::reader::{Follower, LocalCopy, Source};
use remoteconf::store::memory::MemoryStore;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "{what}: not within 10 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_copy_is_written_by_a_conditional_update_and_read_back_whole() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    assert_eq!(copy.load().await.unwrap(), None);
    assert_eq!(copy.write(b"the copy", "s1", 10).await.unwrap(), Written::Written);
    let again = fake.copy().load().await.unwrap().unwrap();
    assert_eq!((again.payload.as_slice(), again.order), (&b"the copy"[..], 10));
    let st = fake.state.lock().unwrap();
    assert_eq!(
        st.object.as_ref().unwrap()["metadata"]["labels"]["app.kubernetes.io/name"],
        "reader",
        "the update keeps the object's other fields"
    );
    assert!(st.requests.iter().all(|(m, p)| (m == "GET" || m == "PUT") && p == PATH), "{:?}", st.requests);
}

#[tokio::test]
async fn a_refused_update_is_dropped_when_another_replica_wrote_a_newer_copy() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    copy.load().await.unwrap();
    fake.written_by_another(20);
    assert_eq!(copy.write(b"older", "s1", 10).await.unwrap(), Written::Dropped);
    assert_eq!(fake.stored_order(), Some(20));
    let methods: Vec<_> = fake.requests().into_iter().map(|(m, _)| m).collect();
    assert_eq!(methods, ["GET", "PUT", "GET"]);
}

#[tokio::test]
async fn a_replica_that_never_read_writes_no_copy_older_than_the_one_held() {
    let fake = Fake::start(Some(empty_configmap())).await;
    fake.written_by_another(20);
    assert_eq!(fake.copy().write(b"older", "s1", 10).await.unwrap(), Written::Dropped);
    assert_eq!(fake.stored_order(), Some(20));
    assert_eq!(fake.puts(), 0);
}

#[tokio::test]
async fn a_refused_update_over_an_older_copy_is_tried_once_more() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    copy.load().await.unwrap();
    fake.written_by_another(5);
    assert_eq!(copy.write(b"newer", "s1", 10).await.unwrap(), Written::Written);
    assert_eq!(fake.stored_order(), Some(10));
    let methods: Vec<_> = fake.requests().into_iter().map(|(m, _)| m).collect();
    assert_eq!(methods, ["GET", "PUT", "GET", "PUT"]);
}

#[tokio::test]
async fn two_refusals_in_a_row_drop_the_write_with_no_loop() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    copy.load().await.unwrap();
    fake.state.lock().unwrap().race_with = vec![5, 6, 7, 8];
    assert_eq!(copy.write(b"mine", "s1", 10).await.unwrap(), Written::Dropped);
    let methods: Vec<_> = fake.requests().into_iter().map(|(m, _)| m).collect();
    assert_eq!(methods, ["GET", "PUT", "GET", "PUT", "GET"]);
}

#[tokio::test]
async fn a_failed_update_reads_the_configmap_only_once_its_condition_fails() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    fake.state.lock().unwrap().failing_puts = 1;
    assert!(matches!(copy.write(b"mine", "s1", 10).await, Err(KubeError::Http(_))));
    assert_eq!(copy.write(b"mine", "s1", 11).await.unwrap(), Written::Written);
    let methods: Vec<_> = fake.requests().into_iter().map(|(m, _)| m).collect();
    assert_eq!(methods, ["GET", "PUT", "PUT"], "read once before the first write, never after an error");
}

#[tokio::test]
async fn a_copy_past_what_a_configmap_holds_is_refused_before_any_request() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let copy = fake.copy();
    let mut noise = vec![0u8; 1_200_000];
    getrandom::fill(&mut noise).unwrap();
    assert!(matches!(copy.write(&noise, "s1", 1).await, Err(KubeError::TooLarge(_))));
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_copy_whose_bytes_do_not_hash_to_its_sha256_reads_as_corrupt() {
    let fake = Fake::start(Some(empty_configmap())).await;
    fake.copy().write(b"the copy", "s1", 10).await.unwrap();
    fake.state.lock().unwrap().object.as_mut().unwrap()["data"]["sha256"] = json!("00");
    assert!(matches!(fake.copy().load().await, Err(KubeError::Corrupt(..))));
}

#[tokio::test]
async fn a_corrupt_copy_is_written_over_whatever_order_it_names() {
    let fake = Fake::start(Some(empty_configmap())).await;
    fake.copy().write(b"the copy", "s1", 10).await.unwrap();
    fake.state.lock().unwrap().object.as_mut().unwrap()["data"]["sha256"] = json!("00");
    assert!(matches!(fake.copy().write(b"a later reader's copy", "s2", 5).await, Ok(Written::Written)));
    assert_eq!(fake.stored_order(), Some(5));
}

#[tokio::test]
async fn a_configmap_the_deployment_did_not_create_is_named() {
    let fake = Fake::start(None).await;
    assert!(matches!(fake.copy().load().await, Err(KubeError::Missing(_))));
}

#[tokio::test]
async fn confirmations_are_written_once_per_interval_and_a_change_at_once() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let pacing = Pacing { change_delay: Duration::from_millis(20), confirm_every: Duration::from_millis(600) };
    let writer = CopyWriter::spawn(fake.copy(), pacing);
    writer.offer(b"state a".to_vec(), "a".into(), 1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(fake.puts(), 1, "the change is written within its delay");
    for order in 2..40 {
        writer.offer(b"state a".to_vec(), "a".into(), order);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fake.puts(), 1, "confirmations within the interval are not written");
    writer.offer(b"state b".to_vec(), "b".into(), 50);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(fake.puts(), 2, "a change is written within its delay, not at the confirmation's turn");
    assert_eq!(fake.stored_order(), Some(50));
    writer.offer(b"state b".to_vec(), "b".into(), 51);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(fake.puts(), 3, "a confirmation is written once its interval passed");
    assert_eq!(fake.stored_order(), Some(51));
}

/// A refusal leaves the ConfigMap as it is: writing back the copy before it would replace what another
/// replica may run, and a newer copy, with an older one.
#[tokio::test]
async fn a_refused_configuration_leaves_the_configmap_as_it_is() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.copy = Some(LocalCopy::ConfigMap {
        copy: fake.copy(),
        pacing: Pacing { change_delay: Duration::from_millis(10), confirm_every: Duration::from_secs(60) },
    });
    let (reader, follower) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o, None).await.unwrap();
    tokio::spawn(follower.run());
    let first = reader.get().unwrap().hash.clone();
    crate::common::put_part(&store, "limits.json", json!({"rate": 20})).await;
    for _ in 0..200 {
        if reader.get().unwrap().hash != first && fake.puts() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(fake.puts(), 2, "each configuration is copied");
    reader.refuse(&reader.get().unwrap().hash, vec!["the program refuses it".into()]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.puts(), 2, "a refusal writes no older copy over the ConfigMap");
}

#[tokio::test]
async fn a_refusal_withdraws_the_copy_its_writer_has_not_written_yet() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    fake.state.lock().unwrap().put_gate = Some(gate.clone());
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.copy = Some(LocalCopy::ConfigMap {
        copy: fake.copy(),
        pacing: Pacing { change_delay: Duration::from_millis(10), confirm_every: Duration::from_secs(60) },
    });
    let (reader, follower) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o, None).await.unwrap();
    tokio::spawn(follower.run());
    let first = reader.get().unwrap().hash.clone();
    // The first copy's write is held in flight: the next one waits behind it.
    until("the first copy's write reached the server", || fake.state.lock().unwrap().puts_started == 1).await;
    crate::common::put_part(&store, "limits.json", json!({"rate": 20})).await;
    until("the reader runs the new configuration", || reader.get().unwrap().hash != first).await;
    reader.refuse(&reader.get().unwrap().hash, vec!["the program refuses it".into()]);
    gate.add_permits(16);
    until("the first copy's write was answered", || fake.puts() >= 1).await;
    // A withdrawn write would have followed within its change delay, 10 ms.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.state.lock().unwrap().puts_started, 1, "the refused configuration's copy is never written");
}

#[tokio::test]
async fn a_reader_restarts_offline_from_its_group_s_configmap() {
    let fake = Fake::start(Some(empty_configmap())).await;
    let store = MemoryStore::new();
    base(&store).await;
    let mut o = options("s3");
    o.copy = Some(LocalCopy::ConfigMap {
        copy: fake.copy(),
        pacing: Pacing { change_delay: Duration::from_millis(10), confirm_every: Duration::from_secs(60) },
    });
    let (reader, follower) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o.clone(), None).await.unwrap();
    assert_eq!(reader.get().unwrap().source, Source::Store);
    for _ in 0..100 {
        if fake.puts() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(fake.puts(), 1);
    drop(follower);
    let (reader, _) = Follower::<Value, MemoryStore>::open(Arc::new(MemoryStore::new()), o, None).await.unwrap();
    let snap = reader.get().unwrap();
    assert_eq!(snap.source, Source::Copy);
    assert_eq!(snap.config["limits"]["rate"], 10);
    assert!(fake.requests().iter().all(|(m, p)| (m == "GET" || m == "PUT") && p == PATH));
    let _ = ROOT;
}
