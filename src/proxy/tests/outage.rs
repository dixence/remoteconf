// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! While a store is unreachable: one request tries it at a time, and another store is not held back.

use super::*;

#[tokio::test]
async fn while_the_store_is_down_one_request_tries_it_and_the_others_are_served_at_once() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let granted = reader(&url, Some(&running), "dixtest-token-a");
    state(&granted).await;
    tokio::time::sleep(FRESH + Duration::from_millis(100)).await;
    upstream.down.store(true, Ordering::SeqCst);
    assert!(granted.list(CONF, None).await.unwrap().stale_confirmed_ms.is_some());
    upstream.slow.store(true, Ordering::SeqCst);
    tokio::time::sleep(TIMING.retry_down * 2).await;
    let before = upstream.counts.all.load(Ordering::SeqCst);
    let started = Instant::now();
    let pages = futures::future::join_all((0..10).map(|_| granted.list(CONF, None))).await;
    assert!(pages.iter().all(|p| p.as_ref().unwrap().stale_confirmed_ms.is_some()));
    assert_eq!(upstream.counts.all.load(Ordering::SeqCst) - before, 1, "one request tries the store");
    assert!(started.elapsed() >= upstream::SLOW, "the one that tried waited on the store");
}

#[tokio::test]
async fn while_the_store_is_down_a_held_listing_of_a_state_with_no_listing_etag_is_answered_503() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let granted = reader(&url, Some(&running), "dixtest-token-a");
    state(&granted).await;
    upstream.down.store(true, Ordering::SeqCst);
    let held = granted.list(CONF, Some(crate::store::Hold { wait_etag: None, seconds: 1 })).await;
    assert_eq!(held, Err(StoreError::SlowDown), "a held listing answered with no listing ETag reads as no h3:// store");
}

#[tokio::test]
async fn a_store_that_is_down_holds_back_no_other_store() {
    let (down, down_url) = seeded().await;
    let (_up, up_url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let timing = Timing { grant_ttl: GRANT_TTL, retry_down: Duration::from_secs(60) };
    let options = options(&[&down_url, &up_url], dir.path());
    let running = serve(Proxy::new(&options, timing).unwrap(), options.listen).await.unwrap();
    down.down.store(true, Ordering::SeqCst);
    assert_eq!(reader(&down_url, Some(&running), "dixtest-token-a").list(CONF, None).await, Err(StoreError::SlowDown));
    let served = state(&reader(&up_url, Some(&running), "dixtest-token-a")).await;
    assert_eq!(served.stale_confirmed_ms, None);
    assert_eq!(served.objects["a.json"].body, b"one");
}
