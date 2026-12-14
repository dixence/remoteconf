// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The proxy between readers and a store that speaks S3 over HTTP: an in-memory store with Herald's held
//! listings, which can refuse a token, go down, and count what reaches it.

use super::*;
use crate::collect::{Outcome, collect};
use crate::s3::credentials::Provider;
use crate::s3::http::ReqwestHttp;
use crate::s3::sigv4::{Keys, SystemClock};
use crate::s3::{Location as S3Location, S3Store};
use crate::store::memory::MemoryStore;
use crate::store::{Get, Hold, Put, Store, StoreError};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const BUCKET: &str = "remoteconf";
const CONF: &str = "app/conf/";
const DENIED: &str = "dixtest-denied-token";

mod grants;
mod holds;
mod outage;
#[cfg(remoteconf_specs)]
mod spec;
mod upstream;
use upstream::Upstream;

const TIMING: Timing = Timing { grant_ttl: GRANT_TTL, retry_down: Duration::from_millis(100) };

fn options(upstreams: &[&str], dir: &std::path::Path) -> Options {
    Options {
        listen: "127.0.0.1:0".parse().unwrap(),
        endpoints: upstreams.iter().map(|u| u.to_string()).collect(),
        state_dir: dir.to_path_buf(),
    }
}

async fn proxy(upstream: &str, dir: &std::path::Path, timing: &Timing) -> Running {
    let options = options(&[upstream], dir);
    serve(Proxy::new(&options, *timing).unwrap(), options.listen).await.unwrap()
}

/// A reader's store, through the proxy when `via` is set, with a session token as the store's STS gives.
fn reader(upstream: &str, via: Option<&Running>, token: &str) -> S3Store {
    let location = S3Location { endpoint: upstream.into(), region: "us-east-1".into(), bucket: BUCKET.into(), holds_listings: true };
    let keys =
        Keys { access_key_id: "ASIAdixtestreader".into(), secret_access_key: "dixtest-secret".into(), session_token: Some(token.into()) };
    let via = via.map(|r| format!("http://{}", r.addr));
    let http = Arc::new(ReqwestHttp::new(Duration::from_secs(30)).unwrap());
    S3Store::new_via(location, via.as_deref(), Provider::Static(keys), http, Arc::new(SystemClock)).unwrap()
}

async fn state(store: &S3Store) -> crate::collect::Collected {
    match collect(store, CONF, &BTreeMap::new(), 5).await.unwrap() {
        Outcome::State(c) => c,
        other => panic!("{other:?}"),
    }
}

async fn seeded() -> (Arc<Upstream>, String) {
    let (upstream, url) = Upstream::start().await;
    upstream.write("_schema.json", "schema").await;
    upstream.write("a.json", "one").await;
    (upstream, url)
}

#[tokio::test]
async fn a_reader_through_the_proxy_reads_the_states_a_reader_of_the_store_reads() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let direct = reader(&url, None, "dixtest-token-a");
    let through = reader(&url, Some(&running), "dixtest-token-a");
    let first = state(&through).await;
    assert_eq!(first, state(&direct).await);
    upstream.write("a.json", "two").await;
    // A reader not told of the change through the proxy may be served the state it confirmed just before.
    tokio::time::sleep(FRESH + Duration::from_millis(100)).await;
    let second = state(&through).await;
    assert_ne!(second.state, first.state);
    assert_eq!(second.objects["a.json"].body, b"two");
    assert_eq!(second, state(&direct).await);
    // Writes go through as signed.
    through.put(&format!("{CONF}b.json"), b"bee".to_vec(), Put::IfAbsent).await.unwrap();
    assert_eq!(state(&direct).await.objects["b.json"].body, b"bee");
}

#[tokio::test]
async fn readers_of_a_confirmed_state_are_served_it_and_hold_one_listing_on_the_store() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let first = reader(&url, Some(&running), "dixtest-token-a");
    state(&first).await;
    // A first hold learns the store's listing ETag of the confirmed state.
    let etag = first.list(CONF, Some(Hold { wait_etag: None, seconds: 1 })).await.unwrap().listing_etag.unwrap();

    let readers: Vec<S3Store> = (0..8).map(|i| reader(&url, Some(&running), &format!("dixtest-token-{i}"))).collect();
    // Each reader's first listing and get go to the store, which grants them.
    for r in &readers {
        state(r).await;
    }
    let holds_before = upstream.counts.holds.load(Ordering::SeqCst);
    let held = futures::future::join_all(readers.iter().map(|r| r.list(CONF, Some(Hold { wait_etag: Some(etag.clone()), seconds: 10 }))));
    let write = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        upstream.write("a.json", "two").await;
    };
    let (pages, ()) = tokio::join!(held, write);
    let new_etags: std::collections::BTreeSet<_> = pages.into_iter().map(|p| p.unwrap().listing_etag.unwrap()).collect();
    assert_eq!(new_etags.len(), 1);
    assert!(!new_etags.contains(&etag));
    assert_eq!(upstream.counts.holds.load(Ordering::SeqCst) - holds_before, 1, "one listing held on the store for every reader");

    // Once a reader collected the new state, the others are served it without the store.
    state(&readers[0]).await;
    let (lists, gets) = (upstream.counts.lists.load(Ordering::SeqCst), upstream.counts.gets.load(Ordering::SeqCst));
    for r in &readers[1..] {
        assert_eq!(state(r).await.objects["a.json"].body, b"two");
    }
    assert_eq!(upstream.counts.lists.load(Ordering::SeqCst), lists);
    assert_eq!(upstream.counts.gets.load(Ordering::SeqCst), gets);
}

#[tokio::test]
async fn a_token_the_store_refuses_is_refused_and_granted_nothing() {
    let (_upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    state(&reader(&url, Some(&running), "dixtest-token-a")).await;
    let denied = reader(&url, Some(&running), DENIED);
    for _ in 0..2 {
        assert!(matches!(denied.list(CONF, None).await, Err(StoreError::Http { status: 403, .. })));
        assert!(matches!(denied.get(&format!("{CONF}a.json"), Get::Current).await, Err(StoreError::Http { status: 403, .. })));
    }
}

#[tokio::test]
async fn a_request_with_no_session_token_goes_to_the_store() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let location = S3Location { endpoint: url.clone(), region: "us-east-1".into(), bucket: BUCKET.into(), holds_listings: true };
    let keys = Keys { access_key_id: "dixtest-static".into(), secret_access_key: "dixtest-secret".into(), session_token: None };
    let http = Arc::new(ReqwestHttp::new(Duration::from_secs(30)).unwrap());
    let via = format!("http://{}", running.addr);
    let store = S3Store::new_via(location, Some(&via), Provider::Static(keys), http, Arc::new(SystemClock)).unwrap();
    state(&store).await;
    let lists = upstream.counts.lists.load(Ordering::SeqCst);
    state(&store).await;
    assert_eq!(upstream.counts.lists.load(Ordering::SeqCst), lists + 2);
}

#[tokio::test]
async fn a_long_term_key_carrying_a_token_goes_to_the_store() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let location = S3Location { endpoint: url.clone(), region: "us-east-1".into(), bucket: BUCKET.into(), holds_listings: true };
    let keys = Keys {
        access_key_id: "dixtest-static".into(),
        secret_access_key: "dixtest-secret".into(),
        session_token: Some("a-token-of-its-choosing".into()),
    };
    let http = Arc::new(ReqwestHttp::new(Duration::from_secs(30)).unwrap());
    let via = format!("http://{}", running.addr);
    let store = S3Store::new_via(location, Some(&via), Provider::Static(keys), http, Arc::new(SystemClock)).unwrap();
    state(&store).await;
    let lists = upstream.counts.lists.load(Ordering::SeqCst);
    state(&store).await;
    assert_eq!(upstream.counts.lists.load(Ordering::SeqCst), lists + 2);
}

#[tokio::test]
async fn while_the_store_is_down_a_granted_reader_is_served_the_confirmed_state_marked_stale() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let granted = reader(&url, Some(&running), "dixtest-token-a");
    let confirmed = state(&granted).await;
    assert_eq!(confirmed.stale_confirmed_ms, None);
    let etag = granted.list(CONF, Some(Hold { wait_etag: None, seconds: 1 })).await.unwrap().listing_etag.unwrap();
    tokio::time::sleep(FRESH + Duration::from_millis(100)).await;
    upstream.down.store(true, Ordering::SeqCst);
    let served = state(&granted).await;
    assert_eq!(served.state, confirmed.state);
    assert_eq!(served.objects, confirmed.objects);
    let mark = served.stale_confirmed_ms.expect("marked stale");
    assert!(mark <= now_ms());
    // A held listing on the state the proxy holds waits as the store would, then answers it marked.
    let started = Instant::now();
    let held = granted.list(CONF, Some(Hold { wait_etag: Some(etag.clone()), seconds: 1 })).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(held.listing_etag.as_deref(), Some(etag.as_str()));
    assert!(held.stale_confirmed_ms.is_some());
    // A token the store never granted gets no state.
    let stranger = reader(&url, Some(&running), "dixtest-token-stranger");
    assert_eq!(stranger.list(CONF, None).await, Err(StoreError::SlowDown));
    upstream.down.store(false, Ordering::SeqCst);
    tokio::time::sleep(TIMING.retry_down * 2).await;
    assert_eq!(state(&granted).await.stale_confirmed_ms, None);
}

#[tokio::test]
async fn a_grant_past_its_time_goes_to_the_store_again_and_still_serves_while_it_is_down() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let timing = Timing { grant_ttl: Duration::from_millis(200), retry_down: Duration::from_millis(100) };
    let running = proxy(&url, dir.path(), &timing).await;
    let r = reader(&url, Some(&running), "dixtest-token-a");
    state(&r).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let gets = upstream.counts.gets.load(Ordering::SeqCst);
    r.get(&format!("{CONF}a.json"), Get::Current).await.unwrap();
    assert_eq!(upstream.counts.gets.load(Ordering::SeqCst), gets + 1, "an old grant asks the store again");
    tokio::time::sleep(Duration::from_millis(300)).await;
    upstream.down.store(true, Ordering::SeqCst);
    assert_eq!(state(&r).await.objects["a.json"].body, b"one");
}

#[tokio::test]
async fn kept_grants_and_states_survive_a_restart() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let confirmed = state(&reader(&url, Some(&running), "dixtest-token-a")).await;
    // The grants are written every SAVE_GRANTS_EVERY: wait for one round.
    tokio::time::sleep(SAVE_GRANTS_EVERY + Duration::from_millis(500)).await;
    running.task.abort();
    let _ = running.task.await;
    upstream.down.store(true, Ordering::SeqCst);
    let restarted = proxy(&url, dir.path(), &TIMING).await;
    let served = state(&reader(&url, Some(&restarted), "dixtest-token-a")).await;
    assert_eq!(served.state, confirmed.state);
    assert_eq!(served.objects, confirmed.objects);
    assert!(served.stale_confirmed_ms.is_some());
}

#[tokio::test]
async fn a_second_proxy_forwards_what_it_does_not_hold() {
    let (upstream, url) = seeded().await;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (proxy(&url, dir_a.path(), &TIMING).await, proxy(&url, dir_b.path(), &TIMING).await);
    let through_a = reader(&url, Some(&a), "dixtest-token-a");
    let through_b = reader(&url, Some(&b), "dixtest-token-a");
    let page = through_a.list(CONF, None).await.unwrap();
    let entry = page.entries.iter().find(|e| e.key == format!("{CONF}a.json")).unwrap();
    // b has seen no listing of this location: the get goes to the store.
    let gets = upstream.counts.gets.load(Ordering::SeqCst);
    let object = through_b.get(&entry.key, Get::IfMatch(entry.etag.clone())).await.unwrap();
    assert_eq!(object.body, b"one");
    assert_eq!(upstream.counts.gets.load(Ordering::SeqCst), gets + 1);
    assert_eq!(state(&through_b).await, state(&through_a).await);
}

#[tokio::test]
async fn a_request_for_another_host_is_refused() {
    let (_upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let elsewhere = reader("http://elsewhere.example:9000", Some(&running), "dixtest-token-a");
    assert!(matches!(elsewhere.list(CONF, None).await, Err(StoreError::Http { status: 421, .. })));
}
