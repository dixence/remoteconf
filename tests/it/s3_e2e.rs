// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The S3 store against any S3 store with versioning and lifecycle rules: `tests/e2e/s3.sh start` prints
//! the environment this test reads. Skipped when REMOTECONF_E2E_ENDPOINT is unset.

use remoteconf::s3::credentials::Provider;
use remoteconf::s3::http::ReqwestHttp;
use remoteconf::s3::sigv4::{Clock, Keys, SystemClock};
use remoteconf::s3::{Location, S3Store};
use remoteconf::store::{Get, Lifecycle, Put, Store, StoreError};
use std::sync::Arc;
use std::time::Duration;

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set: tests/e2e/s3.sh start prints it"))
}

fn store(credentials: Provider) -> S3Store {
    let location = Location {
        endpoint: var("REMOTECONF_E2E_ENDPOINT"),
        region: var("REMOTECONF_E2E_REGION"),
        bucket: var("REMOTECONF_E2E_BUCKET"),
        holds_listings: false,
    };
    let http = Arc::new(ReqwestHttp::new(Duration::from_secs(30)).unwrap());
    S3Store::new(location, credentials, http, Arc::new(SystemClock)).unwrap()
}

fn keys() -> Provider {
    Provider::Static(Keys {
        access_key_id: var("REMOTECONF_E2E_ACCESS_KEY_ID"),
        secret_access_key: var("REMOTECONF_E2E_SECRET_ACCESS_KEY"),
        session_token: None,
    })
}

/// A prefix of this run alone, so runs against one store never meet.
fn run_prefix(name: &str) -> String {
    format!("e2e/{}-{name}/", SystemClock.now_ms())
}

fn skip() -> bool {
    if std::env::var_os("REMOTECONF_E2E_ENDPOINT").is_none() {
        println!("skipped: REMOTECONF_E2E_ENDPOINT is unset (tests/e2e/s3.sh start)");
        return true;
    }
    false
}

#[tokio::test]
async fn every_store_operation() {
    if skip() {
        return;
    }
    let store = store(keys());
    let root = run_prefix("ops");
    let key = format!("{root}conf/a.json");

    assert!(store.versioning_enabled().await.unwrap());
    assert_eq!(
        store.lifecycle(&format!("{root}conf/")).await.unwrap(),
        Lifecycle { newer_noncurrent_versions: Some(3), noncurrent_days: Some(30), ..Lifecycle::default() }
    );
    assert_eq!(store.lifecycle("nowhere/").await.unwrap(), Lifecycle::default());
    assert_eq!(store.lifecycle("elsewhere/x/").await.unwrap().expiration_days, Some(7));

    let first = store.put(&key, b"one".to_vec(), Put::IfAbsent).await.unwrap();
    assert_eq!(store.put(&key, b"again".to_vec(), Put::IfAbsent).await, Err(StoreError::PreconditionFailed));
    assert_eq!(store.put(&key, b"two".to_vec(), Put::IfMatch("\"not-current\"".into())).await, Err(StoreError::PreconditionFailed));
    assert_eq!(
        store.put(&format!("{root}conf/absent.json"), b"x".to_vec(), Put::IfMatch(first.clone())).await,
        Err(StoreError::PreconditionFailed)
    );
    let second = store.put(&key, b"two".to_vec(), Put::IfMatch(first.clone())).await.unwrap();
    assert_ne!(first, second);
    let other = format!("{root}conf/b &+ c.json");
    store.put(&other, b"bee".to_vec(), Put::Any).await.unwrap();

    let current = store.get(&key, Get::Current).await.unwrap();
    assert_eq!(current.body, b"two");
    assert_eq!(current.etag, second);
    assert!(current.last_modified_ms > 0);
    assert_eq!(store.get(&key, Get::IfMatch(second.clone())).await.unwrap().body, b"two");
    assert_eq!(store.get(&key, Get::IfMatch(first.clone())).await, Err(StoreError::PreconditionFailed));
    assert_eq!(store.get(&format!("{root}conf/absent.json"), Get::Current).await, Err(StoreError::NotFound));
    assert_eq!(store.get(&other, Get::Current).await.unwrap().body, b"bee");

    let page = store.list(&format!("{root}conf/"), None).await.unwrap();
    assert!(!page.truncated);
    let listed: Vec<_> = page.entries.iter().map(|e| (e.key.as_str(), e.etag.as_str(), e.size)).collect();
    let other_etag = store.get(&other, Get::Current).await.unwrap().etag;
    assert_eq!(listed, vec![(key.as_str(), second.as_str(), 3), (other.as_str(), other_etag.as_str(), 3)]);

    store.delete(&key).await.unwrap();
    assert_eq!(store.get(&key, Get::Current).await, Err(StoreError::NotFound));
    let versions = store.versions(&key).await.unwrap();
    let shape: Vec<_> = versions.iter().map(|v| (v.delete_marker, v.etag.as_str())).collect();
    assert_eq!(shape, vec![(true, ""), (false, second.as_str()), (false, first.as_str())]);
    assert!(versions.windows(2).all(|w| w[0].last_modified_ms >= w[1].last_modified_ms));
    assert_eq!(store.get(&key, Get::Version(versions[2].version_id.clone())).await.unwrap().body, b"one");
    assert_eq!(store.get(&key, Get::Version(versions[0].version_id.clone())).await, Err(StoreError::NotFound));
    assert_eq!(store.versions(&format!("{root}conf/a")).await.unwrap(), vec![], "a prefix of a key is no key");

    let page = store.list(&format!("{root}conf/"), None).await.unwrap();
    assert_eq!(page.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(), vec![other.as_str()]);
}

#[tokio::test]
async fn anonymous_requests_are_refused_without_a_policy() {
    if skip() {
        return;
    }
    let store = store(Provider::Anonymous);
    match store.list("e2e/", None).await {
        Err(StoreError::Http { status: 403, code, .. }) => assert_eq!(code, "AccessDenied"),
        other => panic!("expected AccessDenied, got {other:?}"),
    }
}
