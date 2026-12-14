// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What the store's answers grant: only an answer that serves the request, never a refusal before it is
//! authorised.

use super::*;

const EXPIRED: &str = "dixtest-expired-token";

#[tokio::test]
async fn a_token_the_store_answers_400_is_granted_nothing() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    state(&reader(&url, Some(&running), "dixtest-token-a")).await;
    upstream.expired.lock().unwrap().push(EXPIRED.into());
    let expired = reader(&url, Some(&running), EXPIRED);
    let before = upstream.counts.all.load(Ordering::SeqCst);
    for _ in 0..2 {
        assert!(matches!(expired.list(CONF, None).await, Err(StoreError::Http { status: 400, .. })));
        assert!(matches!(expired.get(&format!("{CONF}a.json"), Get::Current).await, Err(StoreError::Http { status: 400, .. })));
    }
    assert_eq!(upstream.counts.all.load(Ordering::SeqCst) - before, 4, "every request of the expired token reaches the store");
}

#[tokio::test]
async fn a_token_that_expired_loses_its_grant_and_reads_nothing_while_the_store_is_down() {
    let (upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let timing = Timing { grant_ttl: Duration::from_millis(200), retry_down: Duration::from_millis(100) };
    let running = proxy(&url, dir.path(), &timing).await;
    let r = reader(&url, Some(&running), EXPIRED);
    state(&r).await;
    upstream.expired.lock().unwrap().push(EXPIRED.into());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(r.list(CONF, None).await, Err(StoreError::Http { status: 400, .. })));
    upstream.down.store(true, Ordering::SeqCst);
    assert_eq!(r.list(CONF, None).await, Err(StoreError::SlowDown));
}

#[tokio::test]
async fn a_forged_session_request_reads_no_state() {
    let (_upstream, url) = seeded().await;
    let dir = tempfile::tempdir().unwrap();
    let running = proxy(&url, dir.path(), &TIMING).await;
    // A reader of the location confirms its state, which the proxy then holds.
    state(&reader(&url, Some(&running), "dixtest-token-a")).await;
    let host = url.strip_prefix("http://").unwrap();
    let client = reqwest::Client::new();
    // No x-amz-date, so the store refuses it before it checks a signature the forger could not make.
    let forged = || {
        client
            .get(format!("http://{}/{BUCKET}?list-type=2&prefix=app%2Fconf%2F", running.addr))
            .header("host", host)
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=ASIAFORGED/20261203/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00",
            )
            .header("x-amz-security-token", "a-token-of-its-choosing")
            .send()
    };
    for _ in 0..2 {
        let answer = forged().await.unwrap();
        assert_eq!(answer.status().as_u16(), 400);
        assert!(!answer.text().await.unwrap().contains("a.json"));
    }
}
