// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer's plans against an in-memory store: the order of its writes and the moments between them.
#![cfg(feature = "writer")]

use super::common;

use common::write::{map, resolved, seeded, want, writer};
use common::{form, put_part, put_schema};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use remoteconf::writer::plan::{Phase, plan};
use remoteconf::writer::{Desired, Source, WriteError};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// What a configuration of the common form allows: (member, action) for each grant, less denied teams.
fn allowed(config: &Value) -> BTreeSet<(String, String)> {
    let teams = &config["teams"];
    let denied: BTreeSet<&str> = config["denies"]
        .as_object()
        .into_iter()
        .flat_map(|d| d.values())
        .flat_map(|d| d["teams"].as_array().unwrap())
        .filter_map(Value::as_str)
        .collect();
    let mut out = BTreeSet::new();
    for grant in config["grants"].as_object().into_iter().flat_map(|g| g.values()) {
        for team in grant["teams"].as_array().unwrap().iter().filter_map(Value::as_str) {
            if denied.contains(team) {
                continue;
            }
            for member in teams[team]["members"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                for action in grant["actions"].as_array().unwrap().iter().filter_map(Value::as_str) {
                    out.insert((member.to_string(), action.to_string()));
                }
            }
        }
    }
    out
}

/// A store that resolves the configuration after each write under `conf/`, to check every moment.
#[derive(Clone)]
pub(crate) struct Moments {
    pub(crate) inner: MemoryStore,
    pub(crate) seen: Arc<Mutex<Vec<Value>>>,
}

#[async_trait::async_trait]
impl Store for Moments {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        self.inner.list(prefix, hold).await
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        self.inner.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        self.inner.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, put: Put) -> Result<String, StoreError> {
        let etag = self.inner.put(key, body, put).await?;
        if key.contains("/conf/") {
            let now = resolved(&self.inner).await;
            self.seen.lock().unwrap().push(now);
        }
        Ok(etag)
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete(key).await?;
        if key.contains("/conf/") {
            let now = resolved(&self.inner).await;
            self.seen.lock().unwrap().push(now);
        }
        Ok(())
    }
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        self.inner.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        self.inner.versioning_enabled().await
    }
    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError> {
        self.inner.lifecycle(prefix).await
    }
    fn request_timeout(&self) -> std::time::Duration {
        self.inner.request_timeout()
    }
}

/// Every moment allows no more than the old configuration or no more than the new one.
pub(crate) fn bounded(old: &Value, new: &Value, seen: &[Value]) {
    let (a, b) = (allowed(old), allowed(new));
    for (i, moment) in seen.iter().enumerate() {
        let m = allowed(moment);
        assert!(m.is_subset(&a) || m.is_subset(&b), "moment {i} allows {m:?}, more than both {a:?} and {b:?}");
    }
}

#[tokio::test]
async fn a_swap_of_actions_is_narrowed_to_its_meet_then_widened() {
    let store = seeded().await;
    let moments = Moments { inner: store.clone(), seen: Arc::default() };
    let w = writer(moments.clone(), "security");
    let desired = want(&[
        ("grants", map(json!({"reports": {"teams": ["ops"], "actions": ["read", "list"]}}))),
        ("denies", map(json!({}))),
        ("limits", Desired::Single(Some(json!({"rate": 10})))),
    ]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    let phases: Vec<(Phase, &str)> = p.writes.iter().map(|w| (w.phase, w.what.as_str())).collect();
    assert_eq!(phases, vec![(Phase::Narrow, "update (1 of 2)"), (Phase::Widen, "update (2 of 2)")]);
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    let new = resolved(&store).await;
    assert_eq!(new["grants"]["reports"]["actions"], json!(["read", "list"]));
    bounded(&old, &new, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn a_revocation_and_a_grant_are_ordered_narrow_then_widen() {
    let store = seeded().await;
    let moments = Moments { inner: store.clone(), seen: Arc::default() };
    let w = writer(moments.clone(), "security");
    let desired = want(&[
        (
            "grants",
            map(json!({"reports": {"teams": ["ops"], "actions": ["read", "write"]}, "exports": {"teams": ["dev"], "actions": ["read"]}})),
        ),
        ("denies", map(json!({"ops": {"teams": ["ops"]}}))),
        ("limits", Desired::Single(Some(json!({"rate": 5})))),
    ]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    let order: Vec<(Phase, String)> = p.writes.iter().map(|w| (w.phase, w.key.rsplit("/conf/").next().unwrap().to_string())).collect();
    assert_eq!(
        order,
        vec![
            (Phase::Narrow, "denies/ops.json".into()),
            (Phase::Narrow, "limits.json".into()),
            (Phase::Widen, "grants/exports.json".into())
        ]
    );
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    bounded(&old, &resolved(&store).await, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn two_mixed_writes_are_refused_each_named() {
    let store = seeded().await;
    put_part(&store, "denies/dev.json", json!({"teams": ["dev"]})).await;
    let w = writer(store.clone(), "teams");
    let desired = want(&[("teams", map(json!({"ops": {"members": ["svc-a", "svc-c"]}, "dev": {"members": []}})))]);
    let Err(WriteError::Refused(problems)) = plan(&w, &desired, None, None).await else { panic!("not refused") };
    let keys: Vec<&str> = problems.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(keys, vec!["teams/dev.json", "teams/ops.json"]);
    // One of them alone is the plan's one mixed write.
    let one = want(&[("teams", map(json!({"ops": {"members": ["svc-a", "svc-c"]}, "dev": {"members": ["svc-b"]}})))]);
    let p = plan(&w, &one, None, None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| w.phase).collect::<Vec<_>>(), vec![Phase::Mixed]);
}

/// A required part never written reads as its most restrictive value, which allows the least: its
/// first value widens, even through a string that has no order.
#[tokio::test]
async fn a_part_read_as_its_most_restrictive_value_changes_by_widening() {
    let mut f = form();
    let limits = f.mounts.iter_mut().find(|m| m.path == "limits").unwrap();
    let remoteconf::form::Type::Object { fields } = &mut limits.field.ty else { panic!("limits is an object") };
    let mut owner = fields["rate"].clone();
    owner.ty = remoteconf::form::Type::String;
    owner.order = None;
    fields.insert("owner".into(), owner);
    limits.empty = json!({"rate": 0, "owner": ""});
    let store = MemoryStore::new();
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let desired = want(&[
        ("grants", map(json!({}))),
        ("denies", map(json!({}))),
        ("limits", Desired::Single(Some(json!({"rate": 5, "owner": "ops"})))),
    ]);
    let p = plan(&w, &desired, Some(Source::Compiled(&f)), None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| w.phase).collect::<Vec<_>>(), vec![Phase::Widen], "{:#?}", p.writes);
}

#[tokio::test]
async fn an_invalid_part_refuses_the_plan_listing_every_problem() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let desired = want(&[
        ("grants", map(json!({"reports": {"teams": "ops"}, "bad/name": {"teams": [], "actions": []}}))),
        ("limits", Desired::Single(Some(json!({"rate": "fast"})))),
        ("teams", map(json!({}))),
    ]);
    let Err(WriteError::Refused(problems)) = w.write(&desired, None, None).await else { panic!("not refused") };
    let text = remoteconf::writer::problems_text(&problems);
    for needle in ["grants/bad/name.json", "grants/reports.json", "limits.json", "teams: this mount is written by teams"] {
        assert!(text.contains(needle), "{needle} not in {text}");
    }
}

#[tokio::test]
async fn the_whole_check_refuses_own_parts_warns_on_others_and_passes_a_narrowing_plan() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let check: remoteconf::writer::WholeCheck = Box::new(|whole: &Value| {
        let mut p = Vec::new();
        if whole["limits"]["rate"].as_i64().unwrap() > 100 {
            p.push(remoteconf::form::Problem::new("limits.json", "a rate is at most 100"));
        }
        p.push(remoteconf::form::Problem::new("teams/ops.json", "a team has two members"));
        p
    });
    let widen = want(&[("limits", Desired::Single(Some(json!({"rate": 500}))))]);
    let Err(WriteError::Refused(problems)) = plan(&w, &widen, None, Some(&check)).await else { panic!("not refused") };
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].path, "limits.json");
    let fine = want(&[("limits", Desired::Single(Some(json!({"rate": 50}))))]);
    let p = plan(&w, &fine, None, Some(&check)).await.unwrap();
    assert_eq!(p.warnings.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), vec!["teams/ops.json"]);

    // A rate already past the bound, lowered but still past it: a narrowing plan lands.
    put_part(&store, "limits.json", json!({"rate": 900})).await;
    let lower = want(&[("limits", Desired::Single(Some(json!({"rate": 800}))))]);
    let p = plan(&w, &lower, None, Some(&check)).await.unwrap();
    assert!(p.warnings.iter().any(|p| p.path == "limits.json"));
}

#[tokio::test]
async fn a_new_team_a_deny_names_is_written_empty_first() {
    let store = seeded().await;
    let mut f = form();
    f.mounts.iter_mut().find(|m| m.path == "teams").unwrap().writer = "security".into();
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
    assert_eq!(
        order,
        vec![
            (Phase::Narrow, "teams/contractors.json".into(), "created empty first"),
            (Phase::Narrow, "denies/contractors.json".into(), "create"),
            (Phase::Mixed, "teams/contractors.json".into(), "update"),
        ]
    );
    let remoteconf::writer::plan::Op::Put(empty) = &p.writes[0].op else { panic!("not a put") };
    assert_eq!(remoteconf::part::Envelope::parse(empty).unwrap().value, json!({"members": []}));
    let old = resolved(&store).await;
    w.write(&desired, None, None).await.unwrap();
    bounded(&old, &resolved(&store).await, &moments.seen.lock().unwrap());
}

#[tokio::test]
async fn a_writer_whose_schema_source_differs_writes_only_narrowing_plans() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let mut source = form();
    source.noncurrent_versions = 3;
    let widen = want(&[("limits", Desired::Single(Some(json!({"rate": 50}))))]);
    let Err(WriteError::Refused(p)) = plan(&w, &widen, Some(Source::Compiled(&source)), None).await else { panic!("not refused") };
    assert!(p[0].reason.contains("push it before a widening or a mixed write"), "{p:?}");
    let narrow = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let p = plan(&w, &narrow, Some(Source::Compiled(&source)), None).await.unwrap();
    assert_eq!(p.warnings.len(), 1);
    assert!(plan(&w, &widen, Some(Source::Compiled(&form())), None).await.is_ok());
}

#[tokio::test]
async fn an_entry_added_to_a_map_that_states_no_polarity_takes_its_fields_signs() {
    let store = seeded().await;
    let mut f = form();
    let denies = f.mounts.iter_mut().find(|m| m.path == "denies").unwrap();
    denies.field = serde_json::from_value(json!({"type": {"kind": "object", "fields": {
        "teams": {"type": {"kind": "list", "items": {"kind": "ref", "target": "teams"}}, "polarity": "narrow", "required": true}
    }}, "polarity": "neutral"}))
    .unwrap();
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let mut source = f.clone();
    source.noncurrent_versions = 3;
    let deny = want(&[("denies", map(json!({"ops": {"teams": ["ops"]}})))]);
    let p = plan(&w, &deny, Some(Source::Compiled(&source)), None).await.unwrap();
    assert_eq!(p.writes[0].phase, Phase::Narrow, "{:?}", p.writes);
    let none = want(&[("denies", map(json!({})))]);
    w.write(&deny, None, None).await.unwrap();
    let Err(WriteError::Refused(p)) = plan(&w, &none, Some(Source::Compiled(&source)), None).await else { panic!("not refused") };
    assert!(p[0].reason.contains("push it before a widening or a mixed write"), "{p:?}");
}

#[tokio::test]
async fn an_optional_part_is_diffed_against_the_empty_value_readers_read() {
    let store = MemoryStore::new();
    let mut f = form();
    let limits = f.mounts.iter_mut().find(|m| m.path == "limits").unwrap();
    limits.field.required = false;
    limits.empty = json!({"rate": 100});
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let create = want(&[("limits", Desired::Single(Some(json!({"rate": 10}))))]);
    let p = plan(&w, &create, None, None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| (w.phase, w.what.as_str())).collect::<Vec<_>>(), vec![(Phase::Narrow, "create")]);
    w.write(&create, None, None).await.unwrap();
    let delete = want(&[("limits", Desired::Single(None))]);
    let p = plan(&w, &delete, None, None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| (w.phase, w.what.as_str())).collect::<Vec<_>>(), vec![(Phase::Widen, "delete")]);
}

#[tokio::test]
async fn a_neutral_plan_gets_no_pass_from_the_whole_check() {
    let store = seeded().await;
    let w = writer(store.clone(), "teams");
    let check: remoteconf::writer::WholeCheck =
        Box::new(|_: &Value| vec![remoteconf::form::Problem::new("teams/new.json", "a team has an owner")]);
    let desired = want(&[("teams", map(json!({"ops": {"members": ["svc-a"]}, "dev": {"members": ["svc-b"]}, "new": {"members": []}})))]);
    let Err(WriteError::Refused(p)) = plan(&w, &desired, None, Some(&check)).await else { panic!("not refused") };
    assert_eq!(p[0].path, "teams/new.json");
}

#[tokio::test]
async fn a_part_read_back_from_history_is_rewritten_when_its_value_is_wanted() {
    let store = seeded().await;
    common::put_raw(&store, "limits.json", br#"{"value": {"rate": "fast"}, "nonce": "n"}"#).await;
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 10}));
    let w = writer(store.clone(), "security");
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 10}))))]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    assert_eq!(p.writes.len(), 1);
    w.write(&desired, None, None).await.unwrap();
    let stored = store.get(&format!("{}/conf/limits.json", common::ROOT), Get::Current).await.unwrap();
    assert_eq!(remoteconf::part::Envelope::parse(&stored.body).unwrap().value, json!({"rate": 10}));
}
