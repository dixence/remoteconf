// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer's plans and applies under a schema source: the stored form, and a form it pushes.
#![cfg(feature = "writer")]

use super::common;

use common::write::{resolved, seeded, want, writer};
use common::{ROOT, form};
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Store};
use remoteconf::writer::plan::{Phase, plan};
use remoteconf::writer::{Desired, Source};
use serde_json::json;

async fn stored_name(store: &MemoryStore) -> String {
    let schema = store.get(&format!("{ROOT}/conf/_schema.json"), Get::Current).await.unwrap();
    remoteconf::form::SchemaObject::parse(&schema.body).unwrap().form.name()
}

#[tokio::test]
async fn a_narrowing_plan_of_a_writer_of_the_schema_is_made_under_the_stored_form_and_pushes_none() {
    let store = seeded().await;
    let mut older = form();
    older.noncurrent_versions = 3;
    let w = writer(store.clone(), "security");
    let narrow = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let p = plan(&w, &narrow, Some(Source::Pushed(&older)), None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| w.phase).collect::<Vec<_>>(), vec![Phase::Narrow]);
    w.write_expected(&narrow, Some(Source::Pushed(&older)), None, Some(&p.digest())).await.unwrap();
    assert_eq!(stored_name(&store).await, form().name(), "a revocation pushed the writer's schema");
}

#[tokio::test]
async fn a_writer_of_the_schema_pushes_its_form_as_the_first_write_of_the_plan_it_applies() {
    let store = seeded().await;
    let mut pushed = form();
    pushed.noncurrent_versions = 3;
    let w = writer(store.clone(), "security");
    let widen = want(&[("limits", Desired::Single(Some(json!({"rate": 50}))))]);
    let p = plan(&w, &widen, Some(Source::Pushed(&pushed)), None).await.unwrap();
    assert_eq!(p.writes.iter().map(|w| w.phase).collect::<Vec<_>>(), vec![Phase::Schema, Phase::Widen]);
    assert_eq!(stored_name(&store).await, form().name(), "a plan writes nothing");
    w.write_expected(&widen, Some(Source::Pushed(&pushed)), None, Some(&p.digest())).await.unwrap();
    assert_eq!(stored_name(&store).await, pushed.name());
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 50}));
    let again = plan(&w, &widen, Some(Source::Pushed(&pushed)), None).await.unwrap();
    assert!(again.writes.is_empty(), "{:#?}", again.writes);
}

#[tokio::test]
async fn a_writer_of_the_schema_plans_on_an_empty_location() {
    let store = MemoryStore::new();
    let w = writer(store.clone(), "security");
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    assert!(plan(&w, &desired, None, None).await.is_err());
    let p = plan(&w, &desired, Some(Source::Pushed(&form())), None).await.unwrap();
    assert_eq!(p.writes[0].phase, Phase::Schema);
    w.write_expected(&desired, Some(Source::Pushed(&form())), None, Some(&p.digest())).await.unwrap();
    assert_eq!(stored_name(&store).await, form().name());
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 5}));
}
