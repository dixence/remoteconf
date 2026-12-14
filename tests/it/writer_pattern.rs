// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Writers by pattern against an in-memory store: each key of a two-level mount written by its own writer,
//! packed under that key, and a plan applied only under the digest its operator read.
#![cfg(feature = "writer")]

use super::common;

use common::write::{location, map, resolved, seeded, want, writer};
use common::{open, options};
use remoteconf::collect::DELETE_AGE;
use remoteconf::form::ReaderForm;
use remoteconf::store::memory::MemoryStore;
use remoteconf::writer::plan::plan;
use remoteconf::writer::{Desired, Source, WriteError};
use serde_json::json;

fn pattern_form(max_writers: u32) -> ReaderForm {
    serde_json::from_value(json!({
        "noncurrent_versions": 2,
        "writers": {"network": {"budget": 99}},
        "pattern": {"placeholder": "team", "budget": 4, "max_writers": max_writers},
        "recipients": {},
        "mounts": [
            {
                "path": "vnets", "kind": "map", "depth": 2, "writer": "{team}", "polarity": "widen",
                "type": {"kind": "list", "items": {"kind": "string"}},
                "empty": {}, "restrictive": "keep_last"
            },
            {
                "path": "network", "kind": "single", "writer": "network", "polarity": "neutral",
                "type": {"kind": "string"}, "empty": null, "restrictive": "keep_last"
            }
        ]
    }))
    .unwrap()
}

async fn pattern_store(max_writers: u32) -> MemoryStore {
    let store = MemoryStore::new();
    remoteconf::writer::schema::push(&store, &location(), &pattern_form(max_writers)).await.unwrap();
    store
}

fn vnets(entries: serde_json::Value) -> std::collections::BTreeMap<String, Desired> {
    want(&[("vnets", map(entries))])
}

fn refused(result: Result<remoteconf::writer::apply::Report, WriteError>) -> String {
    match result {
        Err(WriteError::Refused(p)) => remoteconf::writer::problems_text(&p),
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test]
async fn a_pattern_writer_writes_its_own_key_alone() {
    let store = pattern_store(50).await;
    writer(store.clone(), "blue").write(&vnets(json!({"blue": {"a": ["10.0.0.0/24"]}})), None, None).await.unwrap();
    assert!(store.keys().iter().any(|k| k.ends_with("/conf/vnets/blue/a.json")), "{:?}", store.keys());
    assert_eq!(resolved(&store).await["vnets"], json!({"blue": {"a": ["10.0.0.0/24"]}}));
    let why = refused(writer(store.clone(), "blue").write(&vnets(json!({"red": {"a": []}})), None, None).await);
    assert!(why.contains("written by red, not blue"), "{why}");
    let (reader, _) = open(&store, options("s3")).await;
    assert_eq!(reader.get().unwrap().config["vnets"], json!({"blue": {"a": ["10.0.0.0/24"]}}));
    // A key its writer leaves out has its entries deleted.
    writer(store.clone(), "blue").write(&vnets(json!({})), None, None).await.unwrap();
    assert_eq!(resolved(&store).await.get("vnets").cloned().unwrap_or(json!({})), json!({}));
}

#[tokio::test]
async fn a_pattern_writer_past_its_budget_packs_its_entries_under_its_key() {
    let store = pattern_store(50).await;
    let entries = json!({"blue": {"a": [], "b": [], "c": [], "d": [], "e": []}});
    writer(store.clone(), "blue").write(&vnets(entries.clone()), None, None).await.unwrap();
    let keys = store.keys();
    assert!(keys.iter().any(|k| k.ends_with("/conf/vnets/blue/_base.json")), "{keys:?}");
    assert!(keys.iter().any(|k| k.contains("/blobs/vnets/blue/")), "{keys:?}");
    assert!(!keys.iter().any(|k| k.ends_with("/conf/vnets/blue/a.json")), "{keys:?}");
    assert_eq!(resolved(&store).await["vnets"], entries);
}

#[tokio::test]
async fn a_pattern_holding_as_many_writers_as_it_admits_refuses_a_new_one() {
    let store = pattern_store(2).await;
    for team in ["blue", "red"] {
        writer(store.clone(), team).write(&vnets(json!({team: {"a": []}})), None, None).await.unwrap();
    }
    let why = refused(writer(store.clone(), "green").write(&vnets(json!({"green": {"a": []}})), None, None).await);
    assert!(why.contains("the pattern {team} holds 2 writers"), "{why}");
    writer(store.clone(), "blue").write(&vnets(json!({"blue": {"b": []}})), None, None).await.unwrap();
}

#[tokio::test]
async fn a_key_naming_a_fixed_writer_is_refused() {
    let store = pattern_store(50).await;
    for name in ["network", "blue"] {
        let why = refused(writer(store.clone(), name).write(&vnets(json!({"network": {"a": []}})), None, None).await);
        assert!(why.contains("the key network names a fixed writer"), "{why}");
    }
}

#[tokio::test]
async fn an_apply_refuses_a_plan_other_than_the_one_its_operator_read() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let read = plan(&w, &desired, None, None).await.unwrap().digest();
    let other = want(&[("limits", Desired::Single(Some(json!({"rate": 6}))))]);
    let why = match w.write_expected(&other, None, None, Some(&read)).await {
        Err(WriteError::Refused(p)) => remoteconf::writer::problems_text(&p),
        r => panic!("not refused: {r:?}"),
    };
    assert!(why.contains("no longer the one of digest"), "{why}");
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 10}));
    w.write_expected(&desired, None, None, Some(&read)).await.unwrap();
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 5}));
}

#[tokio::test]
async fn a_fixed_writer_of_two_levels_deletes_the_keys_it_leaves_out() {
    let mut form = pattern_form(50);
    form.mounts.push(
        serde_json::from_value(json!({
            "path": "routes", "kind": "map", "depth": 2, "writer": "network", "polarity": "widen",
            "type": {"kind": "string"}, "empty": {}, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    let store = MemoryStore::new();
    remoteconf::writer::schema::push(&store, &location(), &form).await.unwrap();
    let w = writer(store.clone(), "network");
    w.write(&want(&[("routes", map(json!({"a": {"x": "1"}, "b": {"y": "2"}})))]), None, None).await.unwrap();
    assert_eq!(resolved(&store).await["routes"], json!({"a": {"x": "1"}, "b": {"y": "2"}}));
    w.write(&want(&[("routes", map(json!({"a": {"x": "1"}})))]), None, None).await.unwrap();
    assert_eq!(resolved(&store).await["routes"], json!({"a": {"x": "1"}}));
}

#[tokio::test]
async fn a_widening_write_under_the_pattern_schema_its_writer_compiled_is_not_stale() {
    let store = pattern_store(50).await;
    let compiled = pattern_form(50);
    let blue = writer(store.clone(), "blue");
    let p = plan(&blue, &vnets(json!({"blue": {"a": ["10.0.0.0/24"]}})), Some(Source::Compiled(&compiled)), None).await.unwrap();
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
}

#[tokio::test]
async fn a_plan_lists_its_key_problems_with_its_invalid_parts() {
    let store = pattern_store(50).await;
    let why = refused(writer(store.clone(), "blue").write(&vnets(json!({"network": {"a": []}, "blue": {"a": [1]}})), None, None).await);
    assert!(why.contains("the key network names a fixed writer"), "{why}");
    assert!(why.contains("vnets/blue/a.json"), "{why}");
}

#[tokio::test]
async fn a_pattern_writer_one_key_short_of_its_budget_compacts_before_its_base_has_no_room() {
    let store = pattern_store(50).await;
    let blue = writer(store.clone(), "blue");
    blue.write(&vnets(json!({"blue": {"a": [], "b": [], "c": []}})), None, None).await.unwrap();
    blue.write(&vnets(json!({"blue": {"a": [], "b": [], "c": [], "d": []}})), None, None).await.unwrap();
    let keys = store.keys();
    assert!(keys.iter().any(|k| k.ends_with("/conf/vnets/blue/_base.json")), "{keys:?}");
    let all = json!({"blue": {"a": [], "b": [], "c": [], "d": [], "e": []}});
    blue.write(&vnets(all.clone()), None, None).await.unwrap();
    assert_eq!(resolved(&store).await["vnets"], all);
}

#[tokio::test]
async fn a_pattern_writer_that_leaves_its_key_no_entry_frees_its_place() {
    let store = pattern_store(1).await;
    let blue = writer(store.clone(), "blue");
    blue.write(&vnets(json!({"blue": {"a": [], "b": [], "c": [], "d": [], "e": []}})), None, None).await.unwrap();
    store.age(DELETE_AGE);
    blue.write(&vnets(json!({})), None, None).await.unwrap();
    assert!(!store.keys().iter().any(|k| k.contains("/conf/vnets/blue/")), "{:?}", store.keys());
    writer(store.clone(), "red").write(&vnets(json!({"red": {"a": []}})), None, None).await.unwrap();
}
