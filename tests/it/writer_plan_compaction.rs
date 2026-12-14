// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer's plans over compacted mounts: the meet of a change, and a new team written empty first.
#![cfg(feature = "writer")]

use super::common;
use super::writer_plan::{Moments, bounded};

use common::write::{map, resolved, seeded, want, writer};
use common::{form, put_part, put_schema};
use remoteconf::writer::plan::{Phase, plan};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn a_compaction_keeps_the_meet_of_a_change_that_narrows_and_widens() {
    let store = seeded().await;
    let mut f = form();
    f.mounts.iter_mut().find(|m| m.path == "grants").unwrap().compact_after = Some(2);
    put_schema(&store, &f).await;
    put_part(&store, "grants/a.json", json!({"teams": ["dev"], "actions": ["read"]})).await;
    put_part(&store, "grants/b.json", json!({"teams": ["dev"], "actions": ["read"]})).await;
    let moments = Moments { inner: store.clone(), seen: Arc::default() };
    let w = writer(moments.clone(), "security");
    let desired = want(&[(
        "grants",
        map(json!({
            "reports": {"teams": ["ops"], "actions": ["read", "list"]},
            "a": {"teams": ["dev"], "actions": ["read", "list"]},
            "b": {"teams": ["dev"], "actions": ["read"]}
        })),
    )]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    assert!(p.writes.iter().any(|w| w.what == "update (1 of 2)"), "the meet is written: {:#?}", p.writes);
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    let new = resolved(&store).await;
    assert_eq!(new["grants"]["reports"]["actions"], json!(["read", "list"]));
    bounded(&old, &new, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn a_new_team_a_deny_names_is_written_empty_first_though_its_mount_is_compacted() {
    let store = seeded().await;
    let mut f = form();
    let teams = f.mounts.iter_mut().find(|m| m.path == "teams").unwrap();
    teams.writer = "security".into();
    teams.compact_after = Some(0);
    // Only the denies name a team, so creating one narrows and the compaction takes one phase.
    let grants = f.mounts.iter_mut().find(|m| m.path == "grants").unwrap();
    grants.field = serde_json::from_value(json!({"polarity": "widen", "required": true, "type": {"kind": "object", "fields": {
        "teams": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true},
        "actions": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
    }}}))
    .unwrap();
    f.writers.remove("teams");
    f.writers.get_mut("security").unwrap().budget = 300;
    put_schema(&store, &f).await;
    let moments = Moments { inner: store.clone(), seen: Arc::default() };
    let w = writer(moments.clone(), "security");
    let desired = want(&[
        ("denies", map(json!({"contractors": {"teams": ["contractors"]}}))),
        ("teams", map(json!({"ops": {"members": ["svc-a"]}, "dev": {"members": ["svc-b"]}, "contractors": {"members": ["svc-x"]}}))),
    ]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    let order: Vec<(Phase, String, &str)> =
        p.writes.iter().map(|w| (w.phase, w.key.rsplit("/conf/").next().unwrap().to_string(), w.what.as_str())).collect();
    assert_eq!(order[0], (Phase::Narrow, "teams/contractors.json".into(), "created empty first"), "{order:#?}");
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    let new = resolved(&store).await;
    assert_eq!(new["teams"]["contractors"]["members"], json!(["svc-x"]));
    bounded(&old, &new, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn a_new_team_a_deny_folded_into_a_pack_names_is_written_empty_first() {
    let store = seeded().await;
    let mut f = form();
    f.mounts.iter_mut().find(|m| m.path == "teams").unwrap().writer = "security".into();
    f.mounts.iter_mut().find(|m| m.path == "denies").unwrap().compact_after = Some(0);
    f.writers.remove("teams");
    f.writers.get_mut("security").unwrap().budget = 300;
    put_schema(&store, &f).await;
    let moments = Moments { inner: store.clone(), seen: Arc::default() };
    let w = writer(moments.clone(), "security");
    let desired = want(&[
        ("denies", map(json!({"contractors": {"teams": ["contractors"]}}))),
        ("teams", map(json!({"ops": {"members": ["svc-a"]}, "dev": {"members": ["svc-b"]}, "contractors": {"members": ["svc-x"]}}))),
    ]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    let order: Vec<(Phase, String, &str)> =
        p.writes.iter().map(|w| (w.phase, w.key.rsplit("/conf/").next().unwrap().to_string(), w.what.as_str())).collect();
    assert_eq!(order[0], (Phase::Narrow, "teams/contractors.json".into(), "created empty first"), "{order:#?}");
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    bounded(&old, &resolved(&store).await, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn a_narrowing_folded_into_a_pack_lands_though_its_entry_object_is_too_young_to_delete() {
    let store = seeded().await;
    let mut f = form();
    f.mounts.iter_mut().find(|m| m.path == "grants").unwrap().compact_after = Some(1);
    put_schema(&store, &f).await;
    put_part(&store, "grants/a.json", json!({"teams": ["dev"], "actions": ["read", "list"]})).await;
    let w = writer(store.clone(), "security");
    let desired = want(&[(
        "grants",
        map(json!({
            "reports": {"teams": ["ops"], "actions": ["read", "write"]},
            "a": {"teams": ["dev"], "actions": ["read"]}
        })),
    )]);
    w.write(&desired, None, None).await.unwrap();
    assert_eq!(resolved(&store).await["grants"]["a"]["actions"], json!(["read"]), "the narrowing did not land");
}
