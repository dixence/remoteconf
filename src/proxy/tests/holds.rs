// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Held listings: one on the store for every reader holding on the same ETag, and none left behind by a
//! reader gone before the store answered.

use super::*;

#[tokio::test]
async fn readers_holding_on_a_state_the_proxy_did_not_confirm_hold_one_listing_on_the_store() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let readers: Vec<S3Store> = (0..4).map(|i| reader(&url, Some(&running), &format!("dixtest-token-{i}"))).collect();
    for r in &readers {
        state(r).await;
    }
    // A state the proxy never saw: a reader of the store itself learns its listing ETag.
    upstream.write("a.json", "two").await;
    let etag = reader(&url, None, "dixtest-token-direct")
        .list(CONF, Some(Hold { wait_etag: None, seconds: 1 }))
        .await
        .unwrap()
        .listing_etag
        .unwrap();
    let holds_before = upstream.counts.holds.load(Ordering::SeqCst);
    let held = futures::future::join_all(readers.iter().map(|r| r.list(CONF, Some(Hold { wait_etag: Some(etag.clone()), seconds: 10 }))));
    let write = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        upstream.write("a.json", "three").await;
    };
    let (pages, ()) = tokio::join!(held, write);
    assert!(pages.iter().all(|p| p.as_ref().unwrap().listing_etag.as_deref() != Some(etag.as_str())));
    assert_eq!(upstream.counts.holds.load(Ordering::SeqCst) - holds_before, 1, "one listing held on the store for every reader");
}

/// A store that answers the shared held listing SlowDown answers every reader joined on it with that
/// SlowDown, so none goes to the store on its own.
#[tokio::test]
async fn readers_joined_on_a_held_listing_the_store_slows_down_are_answered_its_slow_down() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    let readers: Vec<S3Store> = (0..4).map(|i| reader(&url, Some(&running), &format!("dixtest-token-{i}"))).collect();
    for r in &readers {
        state(r).await;
    }
    upstream.write("a.json", "two").await;
    let etag = reader(&url, None, "dixtest-token-direct")
        .list(CONF, Some(Hold { wait_etag: None, seconds: 1 }))
        .await
        .unwrap()
        .listing_etag
        .unwrap();
    upstream.slow_down_holds.store(true, Ordering::SeqCst);
    let holds_before = upstream.counts.holds.load(Ordering::SeqCst);
    let held = futures::future::join_all(readers.iter().map(|r| r.list(CONF, Some(Hold { wait_etag: Some(etag.clone()), seconds: 10 }))));
    let pages = held.await;
    assert!(pages.iter().all(|p| matches!(p, Err(StoreError::SlowDown))), "every reader is answered the SlowDown: {pages:?}");
    assert_eq!(upstream.counts.holds.load(Ordering::SeqCst) - holds_before, 1, "one listing held on the store for every reader");
}

#[tokio::test]
async fn a_held_listing_whose_reader_is_gone_leaves_no_slot() {
    let (_upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let options = options(&[&url], dir.path());
    let proxy = Proxy::new(&options, TIMING).unwrap();
    let etag =
        reader(&url, None, "dixtest-token-a").list(CONF, Some(Hold { wait_etag: None, seconds: 1 })).await.unwrap().listing_etag.unwrap();
    let host = url.strip_prefix("http://").unwrap().to_string();
    let location = LocId { host: host.clone(), bucket: BUCKET.into(), root: "app/".into() };
    let grant = GrantKey { token: "a".into(), action: Action::List, location: location.clone(), area: Area::Conf };
    let received = Received {
        method: hyper::Method::GET,
        path_and_query: format!("/{BUCKET}?list-type=2&prefix=app%2Fconf%2F"),
        headers: vec![
            ("host".into(), host),
            ("x-amz-date".into(), "20261203T000000Z".into()),
            ("x-herald-wait-etag".into(), etag.clone()),
            ("x-herald-wait-seconds".into(), "10".into()),
        ],
        body: Bytes::new(),
        host: String::new(),
    };
    let holding = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.join_hold(&url, &received, &grant, &etag).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(proxy.holds.lock().unwrap().len(), 1, "the listing is held on the store");
    holding.abort();
    let _ = holding.await;
    assert!(proxy.holds.lock().unwrap().is_empty());
    assert!(!proxy.confirmed_is_held(&location));
}
