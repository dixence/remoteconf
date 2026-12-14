// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A part deleted while a reader's collection may still span its write: the writer writes a tombstone,
//! which reads as absent, writes over it on its ETag, and deletes it once it is old enough.
#![cfg(feature = "writer")]

use super::common;

use common::ROOT;
use common::write::{location, map, resolved, seeded, want, writer};
use remoteconf::collect::{DELETE_AGE, Outcome, collect};
use remoteconf::part::Tombstone;
use remoteconf::store::{Get, Store};
use serde_json::json;
use std::collections::BTreeMap;

#[tokio::test]
async fn a_young_part_is_deleted_by_a_tombstone_then_for_good() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let key = format!("{ROOT}/conf/grants/reports.json");
    let none = want(&[("grants", map(json!({})))]);

    let report = w.write(&none, None, None).await.unwrap();
    assert_eq!(report.tombstones, vec![key.clone()]);
    assert!(Tombstone::is(&store.get(&key, Get::Current).await.unwrap().body));
    assert_eq!(resolved(&store).await["grants"], json!({}));
    let Outcome::State(c) = collect(&store, &location().conf(), &BTreeMap::new(), 3).await.unwrap() else { panic!() };
    assert!(c.tombstones.contains_key("grants/reports.json") && !c.objects.contains_key("grants/reports.json"));

    // Written again over its tombstone, on the tombstone's ETag.
    let back = want(&[("grants", map(json!({"reports": {"teams": ["ops"], "actions": ["read"]}})))]);
    w.write(&back, None, None).await.unwrap();
    assert_eq!(resolved(&store).await["grants"]["reports"]["actions"], json!(["read"]));

    // Deleted again, then collected by an apply once the tombstone is old enough.
    w.write(&none, None, None).await.unwrap();
    let young = w.write(&none, None, None).await.unwrap();
    assert_eq!(young.left, vec![key.clone()], "a young tombstone stays");
    store.age(DELETE_AGE);
    w.write(&none, None, None).await.unwrap();
    assert!(!store.keys().contains(&key));
    assert_eq!(resolved(&store).await["grants"], json!({}));
}

#[tokio::test]
async fn an_old_part_is_deleted_at_once() {
    let store = seeded().await;
    store.age(DELETE_AGE);
    let report = writer(store.clone(), "security").write(&want(&[("grants", map(json!({})))]), None, None).await.unwrap();
    assert!(report.tombstones.is_empty());
    assert!(!store.keys().contains(&format!("{ROOT}/conf/grants/reports.json")));
}
