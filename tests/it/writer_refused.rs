// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Plans the writer refuses before its first write: an entry written empty that its type does not take, and
//! a narrowing reference to an entry no part holds.
#![cfg(feature = "writer")]

use super::common;

use common::write::{map, seeded, want, writer};
use common::{form, put_schema};
use remoteconf::writer::plan::plan;
use remoteconf::writer::{Desired, WriteError, problems_text};
use serde_json::json;

#[tokio::test]
async fn a_target_whose_type_has_no_empty_value_refuses_the_plan_that_creates_it_empty_first() {
    let store = seeded().await;
    let mut f = form();
    let teams = f.mounts.iter_mut().find(|m| m.path == "teams").unwrap();
    teams.writer = "security".into();
    teams.field = serde_json::from_value(json!({"polarity": "widen", "required": true, "type": {"kind": "object", "fields": {
        "members": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true},
        "lead": {"type": {"kind": "string"}, "polarity": "neutral", "required": true}
    }}}))
    .unwrap();
    f.writers.remove("teams");
    f.writers.get_mut("security").unwrap().budget = 300;
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let desired = want(&[
        ("denies", map(json!({"contractors": {"teams": ["contractors"]}}))),
        ("teams", map(json!({"contractors": {"members": ["svc-x"], "lead": "svc-x"}}))),
        ("limits", Desired::Single(Some(json!({"rate": "fast"})))),
    ]);
    let Err(WriteError::Refused(p)) = plan(&w, &desired, None, None).await else { panic!("not refused") };
    let why = problems_text(&p);
    assert!(why.contains("teams/contractors.json: a narrowing write names it") && why.contains("lead has no empty value"), "{why}");
    assert!(why.contains("limits.json.rate"), "a plan names every problem at once: {why}");
}

#[tokio::test]
async fn a_required_widening_reference_to_an_entry_no_part_holds_is_refused() {
    let store = seeded().await;
    let mut f = form();
    let grants = f.mounts.iter_mut().find(|m| m.path == "grants").unwrap();
    grants.field = serde_json::from_value(json!({"polarity": "widen", "required": true, "type": {"kind": "object", "fields": {
        "team": {"type": {"kind": "ref", "target": "teams"}, "polarity": "widen", "required": true},
        "actions": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
    }}}))
    .unwrap();
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let grant = |team: &str| want(&[("grants", map(json!({"x": {"team": team, "actions": ["read"]}})))]);
    let Err(WriteError::Refused(p)) = plan(&w, &grant("ghost"), None, None).await else { panic!("not refused") };
    assert!(problems_text(&p).contains("grants/x.json: a required reference names teams/ghost"), "{p:?}");
    plan(&w, &grant("ops"), None, None).await.unwrap();
}

#[tokio::test]
async fn a_deletion_that_leaves_another_writers_required_reference_dangling_is_refused() {
    let store = seeded().await;
    let mut f = form();
    let grants = f.mounts.iter_mut().find(|m| m.path == "grants").unwrap();
    grants.field = serde_json::from_value(json!({"polarity": "widen", "required": true, "type": {"kind": "object", "fields": {
        "team": {"type": {"kind": "ref", "target": "teams"}, "polarity": "widen", "required": true},
        "actions": {"type": {"kind": "list", "items": {"kind": "string"}}, "polarity": "widen", "required": true}
    }}}))
    .unwrap();
    put_schema(&store, &f).await;
    let security = writer(store.clone(), "security");
    security.write(&want(&[("grants", map(json!({"x": {"team": "dev", "actions": ["read"]}})))]), None, None).await.unwrap();
    let teams = writer(store.clone(), "teams");
    let without_dev = want(&[("teams", map(json!({"ops": {"members": ["svc-a"]}})))]);
    let Err(WriteError::Refused(p)) = plan(&teams, &without_dev, None, None).await else { panic!("not refused") };
    assert!(problems_text(&p).contains("teams/dev.json: deleting it leaves grants/x.json"), "{p:?}");
    let with_dev = want(&[("teams", map(json!({"ops": {"members": ["svc-a"]}, "dev": {"members": ["svc-c"]}})))]);
    plan(&teams, &with_dev, None, None).await.unwrap();
}

#[tokio::test]
async fn a_narrowing_reference_to_an_entry_no_part_holds_is_refused() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let deny = want(&[("denies", map(json!({"x": {"teams": ["ghost"]}})))]);
    let Err(WriteError::Refused(p)) = plan(&w, &deny, None, None).await else { panic!("not refused") };
    assert!(problems_text(&p).contains("denies/x.json: a narrowing reference names teams/ghost"), "{p:?}");
    plan(&w, &want(&[("denies", map(json!({"x": {"teams": ["ops"]}})))]), None, None).await.unwrap();
    let grant = json!({"reports": {"teams": ["ops"], "actions": ["read", "write"]}, "x": {"teams": ["ghost"], "actions": ["read"]}});
    plan(&w, &want(&[("grants", map(grant))]), None, None).await.unwrap();
}
