// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader against the in-memory store: history, restrictive resolution, references, packs, secrets.

use super::common;

use common::{ROOT, base, form, not_started, open, options, put_part, put_raw, put_schema};
use remoteconf::reader::Follower;
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Put, Store};
use serde_json::{Value, json};
use std::sync::Arc;

#[tokio::test]
async fn an_invalid_part_reads_back_through_its_history() {
    let store = MemoryStore::new();
    base(&store).await;
    put_part(&store, "limits.json", json!({"rate": "fast"})).await;
    let (reader, _) = open(&store, options("s3")).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["limits"]["rate"], 10);
    assert_eq!(snap.from_history.len(), 1);
    // Each part is dated by the version it was read from: the one read back, not the one listed.
    let versions = store.versions(&format!("{ROOT}/conf/limits.json")).await.unwrap();
    assert_eq!(snap.versions["limits.json"], versions[1].version_id);
    let grants = store.versions(&format!("{ROOT}/conf/grants/read.json")).await.unwrap();
    assert_eq!(snap.versions["grants/read.json"], grants[0].version_id);
}

#[tokio::test]
async fn history_is_read_no_further_back_than_the_schema_declares() {
    let store = MemoryStore::new();
    base(&store).await;
    for _ in 0..3 {
        put_raw(&store, "limits.json", b"not json").await;
    }
    let why = not_started(&store, options("s3"), None).await;
    assert!(why.contains("limits.json"), "refused, not version 1 three versions back: {why}");
}

#[tokio::test]
async fn an_unwritten_required_part_refuses_the_state_and_an_optional_map_is_empty() {
    let store = MemoryStore::new();
    put_schema(&store, &form()).await;
    let why = not_started(&store, options("s3"), None).await;
    assert!(why.contains("limits.json"), "{why}");
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    let (reader, _) = open(&store, options("s3")).await;
    assert_eq!(reader.get().unwrap().config["denies"], json!({}));
}

#[tokio::test]
async fn a_widening_reference_to_a_missing_team_is_dropped() {
    let store = MemoryStore::new();
    base(&store).await;
    put_part(&store, "grants/read.json", json!({"teams": ["ops", "ghost"], "actions": ["read"]})).await;
    let (reader, _) = open(&store, options("s3")).await;
    assert_eq!(reader.get().unwrap().config["grants"]["read"]["teams"], json!(["ops"]));
}

#[tokio::test]
async fn a_narrowing_reference_keeps_a_deleted_team_from_its_history() {
    let store = MemoryStore::new();
    base(&store).await;
    put_part(&store, "teams/contractors.json", json!({"members": ["svc-x"]})).await;
    put_part(&store, "denies/contractors.json", json!({"teams": ["contractors"]})).await;
    store.delete(&format!("{ROOT}/conf/teams/contractors.json")).await.unwrap();
    let (reader, _) = open(&store, options("s3")).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["teams"]["contractors"], json!({"members": ["svc-x"]}));
    assert_eq!(snap.config["denies"]["contractors"]["teams"], json!(["contractors"]));
}

#[tokio::test]
async fn a_narrowing_reference_to_a_team_never_kept_refuses_the_state() {
    let store = MemoryStore::new();
    base(&store).await;
    put_part(&store, "denies/ghost.json", json!({"teams": ["ghost"]})).await;
    let why = not_started(&store, options("s3"), None).await;
    assert!(why.contains("denies/ghost.json"), "{why}");
}

#[tokio::test]
async fn a_key_no_mount_takes_is_ignored_and_logged() {
    let store = MemoryStore::new();
    base(&store).await;
    put_part(&store, "stray.json", json!(1)).await;
    let (reader, _) = open(&store, options("s3")).await;
    let snap = reader.get().unwrap();
    assert!(snap.config.get("stray").is_none());
    assert!(snap.restrictive.iter().any(|r| r.at == "stray.json"));
}

#[tokio::test]
async fn a_widening_field_the_reader_lacks_is_left_out_and_a_narrowing_one_refuses_the_state() {
    let store = MemoryStore::new();
    let compiled = form();
    let mut stored = form();
    let grants = stored.mounts.iter_mut().find(|m| m.path == "grants").unwrap();
    let remoteconf::form::Type::Object { fields } = &mut grants.field.ty else { panic!() };
    fields.insert(
        "extra_actions".into(),
        serde_json::from_value(json!({"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen"})).unwrap(),
    );
    fields.insert(
        "except".into(),
        serde_json::from_value(json!({"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "narrow"})).unwrap(),
    );
    put_schema(&store, &stored).await;
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    put_part(&store, "grants/wide.json", json!({"teams": ["ops"], "actions": ["read"], "extra_actions": ["list"]})).await;
    let (reader, _) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), options("s3"), Some(compiled.clone())).await.unwrap();
    assert_eq!(reader.get().unwrap().config["grants"]["wide"], json!({"teams": ["ops"], "actions": ["read"]}));
    put_part(&store, "grants/narrow.json", json!({"teams": ["ops"], "actions": ["read"], "except": ["svc-a"]})).await;
    let why = not_started(&store, options("s3"), Some(compiled)).await;
    assert!(why.contains("grants/narrow.json"), "{why}");
}

/// A list of objects is projected item by item. A field an item sets that the reader lacks refuses the
/// state: a list changes by whole items, so a field inside one carries no polarity of its own.
#[tokio::test]
async fn a_list_of_objects_is_projected_item_by_item() {
    let store = MemoryStore::new();
    let with_rules = |extra: Option<(&str, &str)>| {
        let mut f = form();
        let grants = f.mounts.iter_mut().find(|m| m.path == "grants").unwrap();
        let remoteconf::form::Type::Object { fields } = &mut grants.field.ty else { panic!() };
        let mut item = json!({"kind": "object", "fields": {"name": {"type": {"kind": "string"}, "polarity": "widen", "required": true}}});
        if let Some((name, polarity)) = extra {
            item["fields"][name] = json!({"type": {"kind": "string"}, "polarity": polarity});
        }
        fields
            .insert("rules".into(), serde_json::from_value(json!({"type": {"kind": "list", "items": item}, "polarity": "widen"})).unwrap());
        f
    };
    put_schema(&store, &with_rules(Some(("note", "widen")))).await;
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    put_part(&store, "grants/read.json", json!({"teams": ["ops"], "actions": ["read"], "rules": [{"name": "a", "note": "n"}]})).await;
    let (reader, _) =
        Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), options("s3"), Some(with_rules(Some(("note", "widen")))))
            .await
            .unwrap();
    let snap = reader.get().unwrap();
    assert!(snap.restrictive.is_empty(), "{:?}", snap.restrictive);
    assert_eq!(snap.config["grants"]["read"]["rules"], json!([{"name": "a", "note": "n"}]));
    let why = not_started(&store, options("s3"), Some(with_rules(None))).await;
    assert!(why.contains("rules.*.note"), "{why}");
}

#[tokio::test]
async fn reads_a_packed_mount_and_its_newer_entries() {
    let store = MemoryStore::new();
    base(&store).await;
    let pack = serde_json::to_vec(&json!({"dev": {"members": ["svc-d"]}, "ops": {"members": ["old"]}})).unwrap();
    let name = remoteconf::canon::sha256_hex(&pack);
    store.put(&format!("{ROOT}/blobs/teams/{name}"), pack, Put::IfAbsent).await.unwrap();
    put_part(&store, "teams/_base.json", json!({"packs": [name]})).await;
    let (reader, _) = open(&store, options("s3")).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["teams"]["dev"], json!({"members": ["svc-d"]}));
    assert_eq!(snap.config["teams"]["ops"], json!({"members": ["svc-a"]}), "the entry written since replaces the packed one");
}

#[tokio::test]
async fn a_pack_with_the_wrong_bytes_makes_its_base_fall_back() {
    let store = MemoryStore::new();
    base(&store).await;
    let good = serde_json::to_vec(&json!({"dev": {"members": ["svc-d"]}})).unwrap();
    let good_name = remoteconf::canon::sha256_hex(&good);
    store.put(&format!("{ROOT}/blobs/teams/{good_name}"), good, Put::IfAbsent).await.unwrap();
    put_part(&store, "teams/_base.json", json!({"packs": [good_name]})).await;
    let bad_name = "0".repeat(64);
    store.put(&format!("{ROOT}/blobs/teams/{bad_name}"), b"{}".to_vec(), Put::IfAbsent).await.unwrap();
    put_part(&store, "teams/_base.json", json!({"packs": [bad_name]})).await;
    let (reader, _) = open(&store, options("s3")).await;
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["teams"]["dev"], json!({"members": ["svc-d"]}));
}

/// A narrowing mount the reader's schema lacks refuses the state.
#[tokio::test]
async fn an_unknown_narrowing_mount_refuses_the_state() {
    let store = MemoryStore::new();
    let compiled = form();
    let mut stored = form();
    stored.mounts.push(
        serde_json::from_value(json!({
            "path": "blocks", "kind": "single", "writer": "security", "polarity": "narrow",
            "type": {"kind": "object", "fields": {"ips": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}}},
            "empty": {"ips": []}, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    put_schema(&store, &stored).await;
    put_part(&store, "teams/ops.json", json!({"members": ["svc-a"]})).await;
    put_part(&store, "limits.json", json!({"rate": 10})).await;
    put_part(&store, "denies/ops.json", json!({"teams": ["ops"]})).await;
    put_part(&store, "blocks.json", json!({"ips": ["192.0.2.1"]})).await;
    let why = not_started(&store, options("s3"), Some(compiled)).await;
    assert!(why.contains("blocks"), "{why}");
}

fn with_secret(recipient: &str) -> remoteconf::form::ReaderForm {
    let mut f = form();
    f.recipients.insert("db".into(), vec![recipient.to_string()]);
    f.mounts.push(
        serde_json::from_value(json!({
            "path": "db", "kind": "single", "writer": "security", "polarity": "neutral", "secret": true,
            "type": {"kind": "object", "fields": {"password": {"type": {"kind": "secret"}, "polarity": "neutral", "required": true}}},
            "empty": null, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    f
}

/// A secret the reader cannot decrypt makes its part invalid, which reads back through its history,
/// and the rest of the configuration runs.
#[tokio::test]
async fn a_secret_that_does_not_decrypt_reads_its_part_back_through_its_history() {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    let f = with_secret(&recipient);
    let store = MemoryStore::new();
    base(&store).await;
    put_schema(&store, &f).await;
    let key = b"0123456789abcdef0123456789abcdef";
    put_part(&store, "db.json", json!({"password": remoteconf::secret::seal("hunter2", &[recipient], key).unwrap()})).await;
    let stranger = age::pq::Identity::generate().to_public().to_string();
    put_part(&store, "db.json", json!({"password": remoteconf::secret::seal("hunter3", &[stranger], key).unwrap()})).await;
    let var = "REMOTECONF_TEST_IDENTITY_UNDECRYPTABLE";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, age::secrecy::ExposeSecret::expose_secret(&identity.to_string())) };
    let mut o = options("s3");
    o.identity_env = Some(var.into());
    let (reader, _) = Follower::<Value, MemoryStore>::open(Arc::new(store), o, Some(f)).await.unwrap();
    let snap = reader.get().unwrap();
    assert_eq!(snap.config["db"]["password"], "hunter2");
    assert_eq!(snap.config["limits"]["rate"], 10);
    assert!(snap.from_history.iter().any(|r| r.at == "db.json"), "{:?}", snap.from_history);
}

#[tokio::test]
async fn secrets_are_unsealed_for_a_reader_with_an_identity() {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    let f = with_secret(&recipient);
    let store = MemoryStore::new();
    base(&store).await;
    put_schema(&store, &f).await;
    let sealed = remoteconf::secret::seal("hunter2", &[recipient], b"0123456789abcdef0123456789abcdef").unwrap();
    put_part(&store, "db.json", json!({"password": sealed})).await;
    let var = "REMOTECONF_TEST_IDENTITY_SECRETS";
    // SAFETY: this test alone reads or writes this variable.
    unsafe { std::env::set_var(var, age::secrecy::ExposeSecret::expose_secret(&identity.to_string())) };
    let mut o = options("s3");
    o.identity_env = Some(var.into());
    let (reader, _) = Follower::<Value, MemoryStore>::open(Arc::new(store.clone()), o, Some(f.clone())).await.unwrap();
    assert_eq!(reader.get().unwrap().config["db"]["password"], "hunter2");
    let mut without = f.clone();
    without.mounts.retain(|m| m.path != "db");
    let (browser, _) = Follower::<Value, MemoryStore>::open(Arc::new(store), options("s3"), Some(without)).await.unwrap();
    let a = reader.get().unwrap();
    let b = browser.get().unwrap();
    assert!(b.config.get("db").is_none());
    assert_eq!(a.hash, b.hash, "a reader without the secret mount acknowledges the same hash");
}
