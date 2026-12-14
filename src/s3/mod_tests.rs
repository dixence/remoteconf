// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::*;
use std::sync::Mutex;

#[test]
fn endpoints() {
    assert_eq!(parse_endpoint("https://S3.example.com:443/").unwrap(), ("https://s3.example.com".into(), "s3.example.com".into()));
    assert_eq!(parse_endpoint("http://127.0.0.1:9180").unwrap(), ("http://127.0.0.1:9180".into(), "127.0.0.1:9180".into()));
    for bad in ["s3.example.com", "ftp://h", "https://", "https://h/bucket", "https://u@h"] {
        assert!(matches!(parse_endpoint(bad), Err(ConfigError::InvalidEndpoint(..))), "{bad}");
    }
}

#[test]
fn http_dates() {
    assert_eq!(http_date_ms("Wed, 12 Oct 2009 17:50:00 GMT").unwrap(), 1_255_369_800_000);
    assert!(http_date_ms("Wed, 12 Oct 2009 17:50:00 CET").is_err());
    assert!(http_date_ms("yesterday").is_err());
}

/// Answers each request with the next canned response and keeps the requests.
struct Canned {
    responses: Mutex<Vec<Response>>,
    requests: Mutex<Vec<Request>>,
}

#[async_trait::async_trait]
impl Http for Canned {
    async fn send(&self, request: Request) -> Result<Response, StoreError> {
        self.requests.lock().unwrap().push(request);
        Ok(self.responses.lock().unwrap().remove(0))
    }
    fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(30)
    }
}

struct Fixed;
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_369_353_600_000
    }
}

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
    Response { status, headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body: body.as_bytes().to_vec() }
}

fn store(holds_listings: bool, credentials: Provider, responses: Vec<Response>) -> (S3Store, Arc<Canned>) {
    let http = Arc::new(Canned { responses: Mutex::new(responses), requests: Mutex::new(vec![]) });
    let location =
        Location { endpoint: "http://127.0.0.1:9180".into(), region: "us-east-1".into(), bucket: "configs".into(), holds_listings };
    (S3Store::new(location, credentials, http.clone(), Arc::new(Fixed)).unwrap(), http)
}

fn keys() -> Provider {
    Provider::Static(sigv4::Keys { access_key_id: "dixtest-id".into(), secret_access_key: "dixtest-secret".into(), session_token: None })
}

const EMPTY_LIST: &str = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";

#[tokio::test]
async fn a_held_listing_signs_its_wait_headers() {
    let (store, http) = store(true, keys(), vec![answer(200, &[("x-herald-listing-etag", "\"e2\"")], EMPTY_LIST)]);
    let hold = Hold { wait_etag: Some("\"e1\"".into()), seconds: 20 };
    let page = store.list("app/conf/", Some(hold)).await.unwrap();
    assert_eq!(page.listing_etag.as_deref(), Some("\"e2\""));
    let request = &http.requests.lock().unwrap()[0];
    assert_eq!(request.url, "http://127.0.0.1:9180/configs?list-type=2&max-keys=1000&prefix=app%2Fconf%2F");
    let authorization = &request.headers.iter().find(|(n, _)| n == "authorization").unwrap().1;
    assert!(authorization.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-herald-wait-etag;x-herald-wait-seconds,"));
}

#[tokio::test]
async fn a_plain_store_sends_no_wait() {
    let (store, http) = store(false, Provider::Anonymous, vec![answer(200, &[], EMPTY_LIST)]);
    let page = store.list("p/", Some(Hold { wait_etag: None, seconds: 5 })).await.unwrap();
    assert_eq!(page.listing_etag, None);
    assert!(http.requests.lock().unwrap()[0].headers.is_empty(), "anonymous and unheld");
}

#[tokio::test]
async fn statuses_map_to_store_errors() {
    let error = "<Error><Code>ConditionalRequestConflict</Code><Message>m</Message></Error>";
    let denied = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
    let (store, _) = store(
        false,
        keys(),
        vec![
            answer(412, &[], ""),
            answer(409, &[], error),
            answer(404, &[], ""),
            answer(503, &[], ""),
            answer(403, &[], denied),
            answer(404, &[], "<Error><Code>NoSuchKey</Code></Error>"),
            answer(405, &[("x-amz-delete-marker", "true")], ""),
            answer(404, &[], "<Error><Code>NoSuchLifecycleConfiguration</Code></Error>"),
        ],
    );
    assert_eq!(store.put("k", vec![], Put::IfAbsent).await, Err(StoreError::PreconditionFailed));
    assert_eq!(store.put("k", vec![], Put::IfMatch("\"e\"".into())).await, Err(StoreError::PreconditionFailed));
    assert_eq!(store.put("k", vec![], Put::IfMatch("\"e\"".into())).await, Err(StoreError::PreconditionFailed));
    assert_eq!(store.get("k", Get::Current).await, Err(StoreError::SlowDown));
    assert_eq!(
        store.get("k", Get::Current).await,
        Err(StoreError::Http { status: 403, code: "AccessDenied".into(), message: "Access Denied".into() })
    );
    assert_eq!(store.get("k", Get::Current).await, Err(StoreError::NotFound));
    assert_eq!(store.get("k", Get::Version("v".into())).await, Err(StoreError::NotFound));
    assert_eq!(store.lifecycle("p/").await, Ok(Lifecycle::default()));
}

#[tokio::test]
async fn versions_follow_pages_and_keep_one_key() {
    let page1 = r#"<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker><NextVersionIdMarker>2</NextVersionIdMarker>
<DeleteMarker><Key>k</Key><VersionId>3</VersionId><IsLatest>true</IsLatest><LastModified>2026-01-01T00:00:03Z</LastModified></DeleteMarker>
<Version><Key>k</Key><VersionId>2</VersionId><IsLatest>false</IsLatest><LastModified>2026-01-01T00:00:02Z</LastModified><ETag>"b"</ETag><Size>1</Size></Version>
</ListVersionsResult>"#;
    let page2 = r#"<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>k/x</NextKeyMarker><NextVersionIdMarker>9</NextVersionIdMarker>
<Version><Key>k</Key><VersionId>1</VersionId><IsLatest>false</IsLatest><LastModified>2026-01-01T00:00:01Z</LastModified><ETag>"a"</ETag><Size>1</Size></Version>
<Version><Key>k/x</Key><VersionId>9</VersionId><IsLatest>true</IsLatest><LastModified>2026-01-01T00:00:09Z</LastModified><ETag>"x"</ETag><Size>1</Size></Version>
</ListVersionsResult>"#;
    let (store, http) = store(false, keys(), vec![answer(200, &[], page1), answer(200, &[], page2)]);
    let versions = store.versions("k").await.unwrap();
    let ids: Vec<_> = versions.iter().map(|v| (v.version_id.as_str(), v.delete_marker)).collect();
    assert_eq!(ids, vec![("3", true), ("2", false), ("1", false)]);
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].url.contains("key-marker=k&max-keys=1000&prefix=k&version-id-marker=2&versions="));
}

#[tokio::test]
async fn lifecycle_merges_the_rules_that_cover_a_prefix() {
    let rules = r#"<LifecycleConfiguration>
<Rule><Filter><Prefix>app/</Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NewerNoncurrentVersions>4</NewerNoncurrentVersions><NoncurrentDays>10</NoncurrentDays></NoncurrentVersionExpiration></Rule>
<Rule><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule>
<Rule><Filter><Prefix>app/conf/</Prefix></Filter><Status>Disabled</Status><Expiration><Days>1</Days></Expiration></Rule>
<Rule><Filter><Prefix>other/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>2</Days></Expiration></Rule>
</LifecycleConfiguration>"#;
    let (store, _) = store(false, keys(), vec![answer(200, &[], rules)]);
    assert_eq!(
        store.lifecycle("app/conf/").await.unwrap(),
        Lifecycle { newer_noncurrent_versions: Some(4), expiration_days: None, noncurrent_days: Some(10), expired_delete_markers: true }
    );
}
