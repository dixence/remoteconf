// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! `remoteconf proxy`: serves the readers of a cluster the listings and gets of `conf/` and `blobs/` from
//! the states it confirmed, and forwards every other request to the store as it was signed.

mod grants;
mod listing;
mod objects;
mod request;
pub mod state;
mod upstream;

use grants::outage_reason;

use crate::canon::sha256_hex;
use crate::s3::STALE_HEADER;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use state::{Action, Answer, Area, GrantKey, LocId, Location, Page, Volume};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// How long a grant serves while the store answers, before the token's next request goes to the store
/// again: the proxy cannot read when a token lapses.
pub const GRANT_TTL: Duration = Duration::from_secs(5 * 60);
/// How long after the store last showed a state the proxy serves it with no listing waiting on it.
pub const FRESH: Duration = Duration::from_secs(2);
/// How often the proxy tries the store again while it cannot reach it.
pub const RETRY_DOWN: Duration = Duration::from_secs(5);
/// Grants older than this are dropped while every store answers: no session lasts that long.
const GRANT_KEPT: Duration = Duration::from_secs(24 * 3600);
/// How often the grants are written to the volume when they changed.
const SAVE_GRANTS_EVERY: Duration = Duration::from_secs(10);
/// The prefix of an STS session's access key id, on AWS as on Herald.
const STS_SESSION_PREFIX: &str = "ASIA";
/// A request to the store outlasts the longest held listing.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Options {
    pub listen: SocketAddr,
    /// The stores requests may be forwarded to, `https://host[:port]`, each answering for its host.
    pub endpoints: Vec<String>,
    pub state_dir: PathBuf,
}

/// A proxy serving on its address until its task is dropped or aborted.
pub struct Running {
    pub addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
}

/// The times a test shortens.
#[derive(Clone, Copy)]
struct Timing {
    grant_ttl: Duration,
    retry_down: Duration,
}

/// Binds the address and serves, after loading what the volume kept.
pub async fn start(options: Options) -> Result<Running, String> {
    let timing = Timing {
        grant_ttl: GRANT_TTL,
        retry_down: RETRY_DOWN,
    };
    serve(Proxy::new(&options, timing)?, options.listen).await
}

impl Proxy {
    fn new(options: &Options, timing: Timing) -> Result<Arc<Proxy>, String> {
        let mut endpoints = BTreeMap::new();
        for endpoint in &options.endpoints {
            let (url, host) = crate::s3::parse_endpoint(endpoint).map_err(|e| e.to_string())?;
            endpoints.insert(host, url);
        }
        if endpoints.is_empty() {
            return Err("the proxy forwards to no endpoint: name one at least".into());
        }
        let volume = Volume::open(&options.state_dir)?;
        let (locations, grants) = volume.load();
        let client = reqwest::Client::builder()
            .timeout(UPSTREAM_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(Proxy {
            grant_ttl: timing.grant_ttl,
            retry_down: timing.retry_down,
            endpoints,
            client,
            volume,
            inner: Mutex::new(Inner { locations, grants, grants_dirty: false, down: BTreeMap::new() }),
            holds: Mutex::new(BTreeMap::new()),
        }))
    }
}

async fn serve(proxy: Arc<Proxy>, listen: SocketAddr) -> Result<Running, String> {
    let listener = TcpListener::bind(listen).await.map_err(|e| format!("{listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    tracing::info!(%addr, endpoints = ?proxy.endpoints.values().collect::<Vec<_>>(), "remoteconf proxy serving");
    let task = tokio::spawn(async move {
        // Connections live in the set, so aborting the task ends every one of them with it.
        let mut connections = tokio::task::JoinSet::new();
        let mut save = tokio::time::interval(SAVE_GRANTS_EVERY);
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let stream = match accepted {
                        Ok((s, _)) => s,
                        Err(e) => {
                            tracing::warn!(error = %e, "accepting a connection failed");
                            continue;
                        }
                    };
                    let proxy = proxy.clone();
                    connections.spawn(async move {
                        let service = service_fn(move |request| {
                            let proxy = proxy.clone();
                            async move { Ok::<_, Infallible>(proxy.handle(request).await) }
                        });
                        if let Err(e) = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service).await {
                            tracing::debug!(error = %e, "a connection ended");
                        }
                    });
                }
                _ = save.tick() => proxy.save_grants(),
                Some(_) = connections.join_next() => {}
            }
        }
    });
    Ok(Running { addr, task })
}

/// An endpoint the proxy cannot reach.
struct Down {
    since: Instant,
    /// When the next request may go to it.
    retry_at: Instant,
    /// Whether a request is on its way to it now.
    trying: bool,
}

struct Inner {
    locations: BTreeMap<LocId, Location>,
    /// When the store granted each, in wall milliseconds.
    grants: BTreeMap<GrantKey, u64>,
    grants_dirty: bool,
    /// The endpoints that cannot be reached, by their URL.
    down: BTreeMap<String, Down>,
}

/// One listing held on the store, shared by every reader holding on the same ETag.
type HoldSlot = watch::Receiver<Option<Result<Answer, ()>>>;

struct Proxy {
    grant_ttl: Duration,
    retry_down: Duration,
    /// Endpoint URL by the host requests are signed for.
    endpoints: BTreeMap<String, String>,
    client: reqwest::Client,
    volume: Volume,
    inner: Mutex<Inner>,
    holds: Mutex<BTreeMap<(LocId, String), HoldSlot>>,
}

/// A request as it reached the proxy, its path and query as they were signed.
struct Received {
    method: hyper::Method,
    path_and_query: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    host: String,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The access key id the request is signed with, for the log.
    fn access_key_id(&self) -> String {
        self.header("authorization")
            .and_then(|a| a.split("Credential=").nth(1))
            .and_then(|c| c.split('/').next())
            .unwrap_or("anonymous")
            .to_string()
    }
}

/// What the proxy may serve a request from.
enum Kind {
    List { location: LocId, hold: Option<(Option<String>, u64)> },
    Get { location: LocId, area: Area, key: String, if_match: Option<String> },
    Other,
}

enum Forwarded {
    Answer(Answer),
    /// The store gave no answer, or one that says it is down.
    Down,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock after 1970").as_millis() as u64
}

impl Proxy {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let body = match body.collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => return error(400, "IncompleteBody", &e.to_string()),
        };
        let headers: Vec<(String, String)> =
            parts.headers.iter().filter_map(|(n, v)| Some((n.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_string()))).collect();
        let host = headers.iter().find(|(n, _)| n == "host").map(|(_, v)| v.to_ascii_lowercase()).unwrap_or_default();
        let Some(base) = self.endpoints.get(&host).cloned() else {
            return error(421, "MisdirectedRequest", &format!("the proxy forwards to none of {host:?}"));
        };
        let received = Received {
            method: parts.method,
            path_and_query: parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()),
            headers,
            body,
            host,
        };
        let answer = self.answer(&base, &received).await;
        respond(answer)
    }

    async fn answer(&self, base: &str, request: &Received) -> Answer {
        let kind = self.classify(request);
        // A store may admit a long-term key whatever token rides along, so a grant keyed by that token
        // would be seeded by the key's holder: only an STS session's key binds the token.
        let session = request.access_key_id().starts_with(STS_SESSION_PREFIX);
        let Some(token) = request.header("x-amz-security-token").filter(|_| session).map(|t| sha256_hex(t.as_bytes())) else {
            return self.forward_plain(base, request).await;
        };
        match kind {
            Kind::Other => self.forward_plain(base, request).await,
            Kind::List { location, hold } => {
                let grant = GrantKey { token, action: Action::List, location: location.clone(), area: Area::Conf };
                self.list(base, request, grant, hold).await
            }
            Kind::Get { location, area, key, if_match } => {
                let grant = GrantKey { token, action: Action::Get, location, area };
                self.get(base, request, grant, &key, if_match).await
            }
        }
    }
}

fn unavailable() -> Answer {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>ServiceUnavailable</Code><Message>the store is unreachable and the proxy holds no answer for this request</Message></Error>";
    Answer { status: 503, headers: vec![("content-type".into(), "application/xml".into())], body: body.as_bytes().to_vec() }
}

fn error(status: u16, code: &str, message: &str) -> Response<Full<Bytes>> {
    let body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{message}</Message></Error>");
    respond(Answer { status, headers: vec![("content-type".into(), "application/xml".into())], body: body.into_bytes() })
}

fn respond(answer: Answer) -> Response<Full<Bytes>> {
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(name, value);
    }
    response.body(Full::new(Bytes::from(answer.body))).unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
mod tests;
