// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A store over HTTP, as Herald answers: an in-memory store with held listings, which can refuse a
//! token, go down, and count what reaches it.

use super::*;
use crate::proxy::request::decode;

/// How long a slow store takes to answer while down.
pub(super) const SLOW: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(super) struct Counts {
    /// Every request that reached the store, down or not.
    pub(super) all: AtomicUsize,
    pub(super) lists: AtomicUsize,
    pub(super) holds: AtomicUsize,
    pub(super) gets: AtomicUsize,
}

/// A store over HTTP, as Herald answers: path style, signatures taken on trust.
pub(super) struct Upstream {
    pub(super) store: MemoryStore,
    pub(super) down: AtomicBool,
    /// While down, it answers only after this long, as a store that hangs.
    pub(super) slow: AtomicBool,
    /// Session tokens the store answers `ExpiredToken`, with a 400 as Herald does.
    pub(super) expired: std::sync::Mutex<Vec<String>>,
    /// While set, it answers a held listing 503 SlowDown after a moment, as a store under load.
    pub(super) slow_down_holds: AtomicBool,
    pub(super) counts: Counts,
}

impl Upstream {
    pub(super) async fn start() -> (Arc<Upstream>, String) {
        let upstream = Arc::new(Upstream {
            store: MemoryStore::holding(),
            down: AtomicBool::new(false),
            slow: AtomicBool::new(false),
            expired: std::sync::Mutex::new(vec![]),
            slow_down_holds: AtomicBool::new(false),
            counts: Counts::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = upstream.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let upstream = serving.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let upstream = upstream.clone();
                        async move { Ok::<_, Infallible>(respond(upstream.answer(request).await)) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                });
            }
        });
        (upstream, url)
    }

    pub(super) async fn answer(&self, request: Request<Incoming>) -> Answer {
        self.counts.all.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            if self.slow.load(Ordering::SeqCst) {
                tokio::time::sleep(SLOW).await;
            }
            return Answer { status: 502, headers: vec![], body: vec![] };
        }
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes().to_vec();
        let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok()).map(String::from);
        // Refused before any signature is checked, as s3s refuses a request with no date.
        if header("x-amz-date").is_none() {
            return xml_error(400, "InvalidRequest");
        }
        let token = header("x-amz-security-token");
        if token.as_deref() == Some(DENIED) {
            return xml_error(403, "AccessDenied");
        }
        if token.is_some_and(|t| self.expired.lock().unwrap().contains(&t)) {
            return xml_error(400, "ExpiredToken");
        }
        let path = parts.uri.path().strip_prefix(&format!("/{BUCKET}")).unwrap().to_string();
        let query: Vec<(String, String)> = parts
            .uri
            .query()
            .unwrap_or("")
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect();
        let key = decode(path.strip_prefix('/').unwrap_or(""));
        match (parts.method.as_str(), key.is_empty()) {
            ("GET", true) => {
                let prefix = query.iter().find(|(k, _)| k == "prefix").map(|(_, v)| v.clone()).unwrap_or_default();
                let hold =
                    header("x-herald-wait-seconds").map(|s| Hold { wait_etag: header("x-herald-wait-etag"), seconds: s.parse().unwrap() });
                if hold.is_some() { &self.counts.holds } else { &self.counts.lists }.fetch_add(1, Ordering::SeqCst);
                if hold.is_some() && self.slow_down_holds.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    return xml_error(503, "SlowDown");
                }
                let page = self.store.list(&prefix, hold).await.unwrap();
                let mut xml = String::from("<ListBucketResult>");
                xml.push_str(&format!("<IsTruncated>{}</IsTruncated>", page.truncated));
                for e in &page.entries {
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><ETag>{}</ETag><Size>{}</Size></Contents>",
                        escape(&e.key),
                        escape(&e.etag),
                        e.size
                    ));
                }
                xml.push_str("</ListBucketResult>");
                let mut headers = vec![];
                if let Some(etag) = page.listing_etag {
                    headers.push(("x-herald-listing-etag".to_string(), etag));
                }
                Answer { status: 200, headers, body: xml.into_bytes() }
            }
            ("GET", false) => {
                self.counts.gets.fetch_add(1, Ordering::SeqCst);
                let get = match header("if-match") {
                    Some(etag) => Get::IfMatch(etag),
                    None => Get::Current,
                };
                match self.store.get(&key, get).await {
                    Ok(o) => Answer {
                        status: 200,
                        headers: vec![
                            ("etag".into(), o.etag),
                            ("last-modified".into(), http_date(o.last_modified_ms)),
                            ("x-amz-version-id".into(), o.version_id.unwrap_or_default()),
                        ],
                        body: o.body,
                    },
                    Err(StoreError::NotFound) => xml_error(404, "NoSuchKey"),
                    Err(StoreError::PreconditionFailed) => xml_error(412, "PreconditionFailed"),
                    Err(e) => panic!("{e}"),
                }
            }
            ("PUT", false) => {
                let put = match (header("if-match"), header("if-none-match")) {
                    (Some(etag), _) => Put::IfMatch(etag),
                    (None, Some(_)) => Put::IfAbsent,
                    (None, None) => Put::Any,
                };
                match self.store.put(&key, body, put).await {
                    Ok(etag) => Answer { status: 200, headers: vec![("etag".into(), etag)], body: vec![] },
                    Err(StoreError::PreconditionFailed) => xml_error(412, "PreconditionFailed"),
                    Err(e) => panic!("{e}"),
                }
            }
            _ => xml_error(405, "MethodNotAllowed"),
        }
    }

    pub(super) async fn write(&self, key: &str, body: &str) {
        self.store.put(&format!("{CONF}{key}"), body.as_bytes().to_vec(), Put::Any).await.unwrap();
    }
}

pub(super) fn xml_error(status: u16, code: &str) -> Answer {
    Answer { status, headers: vec![], body: format!("<Error><Code>{code}</Code><Message>x</Message></Error>").into_bytes() }
}

pub(super) fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub(super) fn http_date(ms: u64) -> String {
    let secs = ms / 1000;
    let (y, m, d) = crate::s3::sigv4::civil_from_days((secs / 86_400) as i64);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let rem = secs % 86_400;
    format!("Thu, {d:02} {} {y} {:02}:{:02}:{:02} GMT", MONTHS[m as usize - 1], rem / 3600, rem / 60 % 60, rem % 60)
}
