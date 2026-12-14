// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer's applies against an in-memory store: its lease, its probes, its compaction, its conflicts,
//! its secrets and the schema push.
#![cfg(feature = "writer")]

use super::common;

use common::write::{location, map, resolved, seeded, want, writer};
use common::{ROOT, form, put_part, put_schema};
use remoteconf::form::ReaderForm;
use remoteconf::store::memory::MemoryStore;
use remoteconf::store::{Get, Hold, Lifecycle, Object, Page, Put, Store, StoreError, Version};
use remoteconf::writer::plan::{Phase, plan};
use remoteconf::writer::{Desired, WriteError, Writer, WriterOptions};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn a_held_lease_makes_a_second_apply_busy_until_it_expires() {
    let store = seeded().await;
    let key = format!("{ROOT}/leases/security.json");
    let far = remoteconf::rt::wall_ms() + 60_000;
    store.put(&key, serde_json::to_vec(&json!({"holder": "other", "expires_ms": far})).unwrap(), Put::IfAbsent).await.unwrap();
    let w = writer(store.clone(), "security");
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    assert!(matches!(w.write(&desired, None, None).await, Err(WriteError::Busy(at)) if at == far));
    store.put(&key, serde_json::to_vec(&json!({"holder": "other", "expires_ms": 1})).unwrap(), Put::Any).await.unwrap();
    w.write(&desired, None, None).await.unwrap();
    let left: Value = serde_json::from_slice(&store.get(&key, Get::Current).await.unwrap().body).unwrap();
    assert_eq!(left["expires_ms"], 0, "the lease is expired when the apply ends");
    w.write(&desired, None, None).await.unwrap();
}

#[test]
fn a_lease_shorter_than_four_request_timeouts_is_refused() {
    use remoteconf::s3::{self, S3Store, credentials::Provider, http::ReqwestHttp, sigv4};
    let at =
        s3::Location { endpoint: "http://127.0.0.1:9".into(), region: "us-east-1".into(), bucket: "conf".into(), holds_listings: false };
    let keys = Provider::Static(sigv4::Keys {
        access_key_id: "dixtest-id".into(),
        secret_access_key: "dixtest-secret".into(),
        session_token: None,
    });
    let http = Arc::new(ReqwestHttp::new(Duration::from_secs(30)).unwrap());
    let store = Arc::new(S3Store::direct(at, keys, http, Arc::new(sigv4::SystemClock)).unwrap());
    let options =
        |secs| WriterOptions { name: "security".into(), location: location(), lease_ttl: Duration::from_secs(secs), hmac_key_env: None };
    let short = Writer::new(store.clone(), options(119));
    assert!(matches!(short, Err(WriteError::Other(ref m)) if m.contains("four times")), "a 119 s lease over a 30 s timeout");
    assert!(Writer::new(store, options(120)).is_ok());
}

/// A store that ignores every write condition.
#[derive(Clone)]
struct Careless(MemoryStore);

#[async_trait::async_trait]
impl Store for Careless {
    async fn list(&self, prefix: &str, hold: Option<Hold>) -> Result<Page, StoreError> {
        self.0.list(prefix, hold).await
    }
    async fn list_after(&self, prefix: &str, after: &str) -> Result<Page, StoreError> {
        self.0.list_after(prefix, after).await
    }
    async fn get(&self, key: &str, get: Get) -> Result<Object, StoreError> {
        self.0.get(key, get).await
    }
    async fn put(&self, key: &str, body: Vec<u8>, _: Put) -> Result<String, StoreError> {
        self.0.put(key, body, Put::Any).await
    }
    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.0.delete(key).await
    }
    async fn versions(&self, key: &str) -> Result<Vec<Version>, StoreError> {
        self.0.versions(key).await
    }
    async fn versioning_enabled(&self) -> Result<bool, StoreError> {
        self.0.versioning_enabled().await
    }
    async fn lifecycle(&self, prefix: &str) -> Result<Lifecycle, StoreError> {
        self.0.lifecycle(prefix).await
    }
    fn request_timeout(&self) -> std::time::Duration {
        self.0.request_timeout()
    }
}

#[tokio::test]
async fn a_store_that_ignores_conditions_or_versions_is_refused() {
    let store = seeded().await;
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let Err(WriteError::Refused(problems)) = writer(Careless(store.clone()), "security").write(&desired, None, None).await else {
        panic!("a careless store was not refused")
    };
    assert_eq!(problems.len(), 2, "{problems:?}");

    let unversioned = MemoryStore::new().without_versioning();
    put_schema(&unversioned, &form()).await;
    let Err(WriteError::Refused(p)) = writer(unversioned, "security").write(&desired, None, None).await else { panic!() };
    assert!(p[0].reason.contains("keeps no versions"));

    store.set_lifecycle(&format!("{ROOT}/conf/"), Lifecycle { newer_noncurrent_versions: Some(1), ..Default::default() });
    let Err(WriteError::Refused(p)) = writer(store, "security").write(&desired, None, None).await else { panic!() };
    assert!(p[0].reason.contains("keeps 1 noncurrent versions"), "{p:?}");
}

#[tokio::test]
async fn unreferenced_entries_past_the_bound_go_into_one_pack() {
    let store = seeded().await;
    let w = writer(store.clone(), "teams");
    let mut teams: serde_json::Map<String, Value> = (0..15).map(|i| (format!("t{i:02}"), json!({"members": [format!("m{i}")]}))).collect();
    teams.insert("ops".into(), json!({"members": ["svc-a"]}));
    teams.insert("dev".into(), json!({"members": ["svc-b"]}));
    let desired = want(&[("teams", map(Value::Object(teams.clone())))]);
    let report = w.write(&desired, None, None).await.unwrap();
    assert!(report.writes.iter().all(|w| w.phase == Phase::Narrow), "{:?}", report.writes);
    assert_eq!(resolved(&store).await["teams"], Value::Object(teams.clone()));
    // The seeded entry objects are too young to delete: they stay, the same as the pack, until an apply
    // finds them old enough.
    let teams_keys = |s: &MemoryStore| s.keys().into_iter().filter(|k| k.contains("/conf/teams/")).collect::<Vec<String>>();
    assert_eq!(report.left, vec![format!("{ROOT}/conf/teams/dev.json"), format!("{ROOT}/conf/teams/ops.json")]);
    assert_eq!(teams_keys(&store).len(), 3);
    let again = w.write(&desired, None, None).await.unwrap();
    assert_eq!(again.left.len(), 2, "still young, and no base written again: {:?}", again.writes);
    assert!(again.writes.is_empty());
    store.age(remoteconf::collect::DELETE_AGE);
    w.write(&desired, None, None).await.unwrap();
    assert_eq!(teams_keys(&store), vec![format!("{ROOT}/conf/teams/_base.json")]);
    assert_eq!(resolved(&store).await["teams"], Value::Object(teams.clone()));

    // One change is one entry object; deleting a packed entry rewrites the base without it.
    teams.insert("t00".into(), json!({"members": ["m0", "x"]}));
    teams.remove("t01");
    w.write(&want(&[("teams", map(Value::Object(teams.clone())))]), None, None).await.unwrap();
    assert_eq!(resolved(&store).await["teams"], Value::Object(teams.clone()));
    let keys: BTreeSet<String> = store.keys().into_iter().filter(|k| k.contains("/conf/teams/")).collect();
    assert!(keys.contains(&format!("{ROOT}/conf/teams/t00.json")));

    // The first pack stays while a kept version of the base names it, and goes once none does.
    let packs = |s: &MemoryStore| s.keys().into_iter().filter(|k| k.contains("/blobs/teams/")).count();
    assert_eq!(packs(&store), 2);
    store.expire_noncurrent(0);
    w.write(&want(&[("teams", map(Value::Object(teams.clone())))]), None, None).await.unwrap();
    let report = w.write(&want(&[("teams", map(Value::Object(teams.clone())))]), None, None).await.unwrap();
    assert!(report.writes.is_empty());
    assert_eq!(packs(&store), 1);
}

/// A page of packs that kept bases name does not end the collection: the packs past it go too.
#[tokio::test]
async fn packs_past_a_page_of_named_ones_are_collected() {
    let store = seeded().await.with_page_size(2);
    let w = writer(store.clone(), "teams");
    let (first, second, unnamed) = ("0".repeat(64), "1".repeat(64), "f".repeat(64));
    put_part(&store, "teams/_base.json", json!({"packs": [first, second]})).await;
    let blobs = location().blobs();
    for name in [&first, &second, &unnamed] {
        store.put(&format!("{blobs}teams/{name}"), b"{}".to_vec(), Put::IfAbsent).await.unwrap();
    }
    let mount = form().mount("teams").unwrap().clone();
    let mut lease = remoteconf::writer::lease::Lease::acquire(&store, &w.options).await.unwrap();
    let deleted = remoteconf::writer::compact::collect_packs(&store, &location(), &mount, &mut lease).await.unwrap();
    lease.release(&store).await;
    assert_eq!(deleted, vec![unnamed]);
}

#[tokio::test]
async fn a_condition_that_fails_is_planned_again() {
    let store = seeded().await;
    let w = writer(store.clone(), "security");
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let p = plan(&w, &desired, None, None).await.unwrap();
    put_part(&store, "limits.json", json!({"rate": 7})).await;
    let mut lease = remoteconf::writer::lease::Lease::acquire(&store, &w.options).await.unwrap();
    let r = remoteconf::writer::apply::apply(&w, &p, &mut lease).await;
    assert!(matches!(r, Err(WriteError::Store(StoreError::PreconditionFailed))));
    lease.release(&store).await;
    w.write(&desired, None, None).await.unwrap();
    assert_eq!(resolved(&store).await["limits"], json!({"rate": 5}));
}

fn secret_form(recipient: &str) -> ReaderForm {
    let mut f = form();
    f.mounts.push(
        serde_json::from_value(json!({
            "path": "db", "kind": "single", "writer": "security", "polarity": "neutral", "secret": true,
            "type": {"kind": "object", "fields": {"password": {"type": {"kind": "secret"}, "polarity": "neutral", "required": true}}},
            "empty": null, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    f.recipients.insert("db".into(), vec![recipient.to_string()]);
    f
}

#[tokio::test]
async fn a_secret_reference_is_sealed_and_kept_while_its_plaintext_holds() {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    let store = seeded().await;
    put_schema(&store, &secret_form(&recipient)).await;
    // SAFETY: the variables are this test's own, read by no other test.
    unsafe {
        std::env::set_var("REMOTECONF_TEST_HMAC", "k".repeat(32));
        std::env::set_var("REMOTECONF_TEST_DB", "hunter2");
    }
    let w = Writer::new(
        Arc::new(store.clone()),
        WriterOptions {
            name: "security".into(),
            location: location(),
            lease_ttl: Duration::from_secs(30),
            hmac_key_env: Some("REMOTECONF_TEST_HMAC".into()),
        },
    )
    .unwrap();
    let desired = want(&[("db", Desired::Single(Some(json!({"password": {"env": "REMOTECONF_TEST_DB"}}))))]);
    w.write(&desired, None, None).await.unwrap();
    let sealed = resolved(&store).await["db"]["password"].clone();
    assert!(!sealed.to_string().contains("hunter2"));
    assert_eq!(remoteconf::secret::unseal(&sealed, &identity).unwrap(), "hunter2");
    let again = w.write(&desired, None, None).await.unwrap();
    assert!(again.writes.is_empty(), "an unchanged secret writes nothing: {:?}", again.writes);
}

#[tokio::test]
async fn a_pack_of_secrets_sealed_again_keeps_the_plans_digest() {
    let identity = age::pq::Identity::generate();
    let store = seeded().await;
    let mut f = form();
    f.mounts.push(
        serde_json::from_value(json!({
            "path": "dbs", "kind": "map", "writer": "security", "polarity": "neutral", "secret": true, "compact_after": 0,
            "type": {"kind": "object", "fields": {"password": {"type": {"kind": "secret"}, "polarity": "neutral", "required": true}}},
            "empty": {}, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    f.recipients.insert("dbs".into(), vec![identity.to_public().to_string()]);
    put_schema(&store, &f).await;
    // SAFETY: the variables are this test's own, read by no other test.
    unsafe {
        std::env::set_var("REMOTECONF_TEST_PACK_HMAC", "p".repeat(32));
        std::env::set_var("REMOTECONF_TEST_PACK_DB", "hunter3");
    }
    let w = Writer::new(
        Arc::new(store.clone()),
        WriterOptions {
            name: "security".into(),
            location: location(),
            lease_ttl: Duration::from_secs(30),
            hmac_key_env: Some("REMOTECONF_TEST_PACK_HMAC".into()),
        },
    )
    .unwrap();
    let desired = want(&[("dbs", Desired::Map([("main".to_string(), json!({"password": {"env": "REMOTECONF_TEST_PACK_DB"}}))].into()))]);
    let first = plan(&w, &desired, None, None).await.unwrap();
    assert!(first.writes.iter().any(|w| matches!(w.op, remoteconf::writer::plan::Op::Pack(_))), "no pack: {:#?}", first.writes);
    let second = plan(&w, &desired, None, None).await.unwrap();
    assert_eq!(first.digest(), second.digest());
}

#[tokio::test]
async fn a_field_named_age_beside_hmac_and_recipients_that_is_no_secret_enters_the_digest() {
    let store = seeded().await;
    let mut f = form();
    f.mounts.push(
        serde_json::from_value(json!({
            "path": "keys", "kind": "map", "writer": "security", "polarity": "neutral",
            "type": {"kind": "object", "fields": {
                "hmac": {"type": {"kind": "string"}, "polarity": "neutral", "required": true},
                "recipients": {"type": {"kind": "string"}, "polarity": "neutral", "required": true},
                "age": {"type": {"kind": "string"}, "polarity": "neutral", "required": true}
            }},
            "empty": {}, "restrictive": "keep_last"
        }))
        .unwrap(),
    );
    put_schema(&store, &f).await;
    let w = writer(store.clone(), "security");
    let key = |age: &str| want(&[("keys", map(json!({"main": {"hmac": "h", "recipients": "r", "age": age}})))]);
    let young = plan(&w, &key("young"), None, None).await.unwrap();
    let old = plan(&w, &key("old"), None, None).await.unwrap();
    assert_ne!(young.digest(), old.digest());
}

#[tokio::test]
async fn a_schema_is_accepted_only_when_every_stored_part_validates() {
    let store = seeded().await;
    let mut stricter = form();
    let limits = stricter.mounts.iter_mut().find(|m| m.path == "limits").unwrap();
    let remoteconf::form::Type::Object { fields } = &mut limits.field.ty else { panic!() };
    fields.insert(
        "burst".into(),
        serde_json::from_value(json!({"type": {"kind": "int"}, "polarity": "widen", "order": "ascending", "required": true})).unwrap(),
    );
    let Err(WriteError::Refused(p)) = remoteconf::writer::schema::push(&store, &location(), &stricter).await else { panic!() };
    assert_eq!(p[0].path, "limits.json.burst");

    put_part(&store, "limits.json", json!({"rate": 10, "burst": 2})).await;
    let pushed = remoteconf::writer::schema::push(&store, &location(), &stricter).await.unwrap();
    assert_eq!(pushed.previous, Some(form().name()));
    assert!(store.get(&format!("{ROOT}/schemas/{}.json", stricter.name()), Get::Current).await.is_ok());
    assert!(pushed.invalid_after.is_empty());
}

#[tokio::test]
async fn rules_that_cover_conf_together_are_probed_at_their_worst() {
    let store = seeded().await;
    store.set_lifecycle("", Lifecycle { noncurrent_days: Some(7), ..Default::default() });
    store.set_lifecycle(
        &format!("{ROOT}/conf/"),
        Lifecycle { newer_noncurrent_versions: Some(5), noncurrent_days: Some(30), ..Default::default() },
    );
    let desired = want(&[("limits", Desired::Single(Some(json!({"rate": 5}))))]);
    let Err(WriteError::Refused(p)) = writer(store, "security").write(&desired, None, None).await else { panic!("not refused") };
    assert!(p[0].reason.contains("expires every noncurrent version"), "{p:?}");
}

#[tokio::test]
async fn a_schema_pushed_where_none_is_stored_is_checked_against_the_listed_parts() {
    let store = seeded().await;
    store.delete(&format!("{ROOT}/conf/_schema.json")).await.unwrap();
    put_part(&store, "limits.json", json!({"rate": "fast"})).await;
    let Err(WriteError::Refused(p)) = remoteconf::writer::schema::push(&store, &location(), &form()).await else { panic!("not refused") };
    assert_eq!(p[0].path, "limits.json.rate");
}
