// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A copy kept in a Kubernetes ConfigMap: read once at start, written by updates conditional on its
//! resourceVersion, coalesced so the replicas of a group cost the API server a few requests an interval.
//!
//! The only requests are a GET and a PUT of one ConfigMap by name, so the role a reader needs is `get`
//! and `update` of that name ([`ConfigMapCopy`]); the deployment creates the ConfigMap empty.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

mod writer;
pub use writer::{CopyWriter, Pacing};

const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const COPY_KEY: &str = "copy.gz";
const SHA_KEY: &str = "sha256";
const ORDER_KEY: &str = "order";
/// The configuration state the copy holds, which tells a new configuration from a confirmation.
const STATE_KEY: &str = "state";
/// What the API server takes of a ConfigMap's data and binaryData together.
pub const MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum KubeError {
    #[error("{0}")]
    Setup(String),
    #[error("the API server: {0}")]
    Http(String),
    #[error("the ConfigMap {0} does not exist: its deployment creates it")]
    Missing(String),
    #[error("the copy is {0} bytes compressed, past the {MAX_BYTES} a ConfigMap holds")]
    TooLarge(usize),
    #[error("the ConfigMap {0} holds a copy that is not one: {1}")]
    Corrupt(String, String),
}

/// The API server, reached with the pod's service account.
pub struct KubeApi {
    client: reqwest::Client,
    base: String,
    namespace: String,
    token: PathBuf,
}

impl KubeApi {
    /// The API server of the pod's cluster, with the token, CA and namespace the pod mounts.
    pub fn in_cluster() -> Result<Self, KubeError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| KubeError::Setup("KUBERNETES_SERVICE_HOST is unset: not in a pod".into()))?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT")
            .map_err(|_| KubeError::Setup("KUBERNETES_SERVICE_PORT is unset: not in a pod".into()))?;
        let read = |f: &str| std::fs::read(format!("{SA_DIR}/{f}")).map_err(|e| KubeError::Setup(format!("{SA_DIR}/{f}: {e}")));
        let ca = reqwest::Certificate::from_pem(&read("ca.crt")?).map_err(|e| KubeError::Setup(format!("the cluster's CA: {e}")))?;
        let namespace = String::from_utf8(read("namespace")?).map_err(|e| KubeError::Setup(format!("the pod's namespace: {e}")))?;
        let client = reqwest::Client::builder().tls_certs_only([ca]).build().map_err(|e| KubeError::Setup(e.to_string()))?;
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        Ok(Self {
            client,
            base: format!("https://{host}:{port}"),
            namespace: namespace.trim().into(),
            token: format!("{SA_DIR}/token").into(),
        })
    }

    /// An API server at `base` whose CA the system trusts, with the token held in a file: an
    /// out-of-cluster client.
    pub fn with_token_file(base: impl Into<String>, namespace: impl Into<String>, token: PathBuf) -> Result<Self, KubeError> {
        let client = reqwest::Client::builder().build().map_err(|e| KubeError::Setup(e.to_string()))?;
        Ok(Self { client, base: base.into(), namespace: namespace.into(), token })
    }

    fn token(&self) -> Result<String, KubeError> {
        // Kubernetes rotates the projected token in place.
        std::fs::read_to_string(&self.token)
            .map(|t| t.trim().to_string())
            .map_err(|e| KubeError::Setup(format!("{}: {e}", self.token.display())))
    }

    fn url(&self, name: &str) -> String {
        format!("{}/api/v1/namespaces/{}/configmaps/{name}", self.base, self.namespace)
    }

    async fn get(&self, name: &str) -> Result<Value, KubeError> {
        let res = self.client.get(self.url(name)).bearer_auth(self.token()?).send().await.map_err(|e| KubeError::Http(e.to_string()))?;
        match res.status().as_u16() {
            200 => body_json(res).await,
            404 => Err(KubeError::Missing(name.into())),
            s => Err(KubeError::Http(format!("GET {name}: {s} {}", res.text().await.unwrap_or_default()))),
        }
    }

    async fn put(&self, name: &str, object: &Value) -> Result<Put, KubeError> {
        let res = self
            .client
            .put(self.url(name))
            .bearer_auth(self.token()?)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(object.to_string())
            .send()
            .await
            .map_err(|e| KubeError::Http(e.to_string()))?;
        match res.status().as_u16() {
            200 | 201 => Ok(Put::Done(body_json(res).await?)),
            409 => Ok(Put::Conflict),
            404 => Err(KubeError::Missing(name.into())),
            s => Err(KubeError::Http(format!("PUT {name}: {s} {}", res.text().await.unwrap_or_default()))),
        }
    }
}

async fn body_json(res: reqwest::Response) -> Result<Value, KubeError> {
    let bytes = res.bytes().await.map_err(|e| KubeError::Http(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| KubeError::Http(format!("an answer that is no JSON: {e}")))
}

enum Put {
    Done(Value),
    Conflict,
}

/// A copy as a ConfigMap holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub payload: Vec<u8>,
    /// What orders two copies: a reader's is the wall time of its last confirmation.
    pub order: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Written,
    /// The ConfigMap held a copy ordered no earlier than this one.
    Dropped,
}

/// One ConfigMap that holds a copy, shared by the replicas of a group.
pub struct ConfigMapCopy {
    api: Arc<KubeApi>,
    name: String,
    /// The object as last read or written: its resourceVersion is the condition of the next update.
    last: Mutex<Option<Value>>,
}

impl std::fmt::Debug for ConfigMapCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigMapCopy").field("name", &self.name).finish_non_exhaustive()
    }
}

impl ConfigMapCopy {
    pub fn new(api: Arc<KubeApi>, name: impl Into<String>) -> Self {
        Self { api, name: name.into(), last: Mutex::new(None) }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The copy the ConfigMap holds, none when it holds none yet.
    pub async fn load(&self) -> Result<Option<Stored>, KubeError> {
        let object = self.api.get(&self.name).await?;
        let stored = decode(&self.name, &object);
        *self.last.lock().await = Some(object);
        stored
    }

    /// The state the ConfigMap held when it was last read or written, none when it was never read or holds
    /// no state.
    async fn held_state(&self) -> Option<String> {
        self.last.lock().await.as_ref()?.pointer(&format!("/data/{STATE_KEY}"))?.as_str().map(String::from)
    }

    /// Writes `payload`, a copy of `state`, unless the ConfigMap holds a copy ordered no earlier, retrying
    /// once at most.
    pub async fn write(&self, payload: &[u8], state: &str, order: u64) -> Result<Written, KubeError> {
        let (gz, sha) = encode(payload)?;
        let mut last = self.last.lock().await;
        // A failed request leaves the object as it was last read or written: an update it no longer
        // matches fails on its condition, which reads it again.
        let mut object = match last.as_ref() {
            Some(o) => o.clone(),
            None => {
                let read = self.api.get(&self.name).await?;
                *last = Some(read.clone());
                read
            }
        };
        if held_order(&self.name, &object).is_some_and(|held| held >= order) {
            return Ok(Written::Dropped);
        }
        for attempt in 0..2 {
            let body = with_copy(object.clone(), &gz, &sha, state, order);
            match self.api.put(&self.name, &body).await? {
                Put::Done(written) => {
                    *last = Some(written);
                    return Ok(Written::Written);
                }
                Put::Conflict => {
                    object = self.api.get(&self.name).await?;
                    *last = Some(object.clone());
                    let held = held_order(&self.name, &object);
                    if held.is_some_and(|h| h >= order) || attempt == 1 {
                        if attempt == 1 && held.is_none_or(|h| h < order) {
                            tracing::warn!(configmap = %self.name, "the copy's update failed on its condition twice: dropped");
                        }
                        return Ok(Written::Dropped);
                    }
                }
            }
        }
        unreachable!("the loop returns on its second attempt")
    }
}

/// The order of the copy `object` holds, none for a copy that reads as absent or corrupt.
fn held_order(name: &str, object: &Value) -> Option<u64> {
    decode(name, object).ok().flatten().map(|stored| stored.order)
}

fn order_of(object: &Value) -> Option<u64> {
    object.pointer(&format!("/data/{ORDER_KEY}"))?.as_str()?.parse().ok()
}

fn decode(name: &str, object: &Value) -> Result<Option<Stored>, KubeError> {
    let corrupt = |why: &str| KubeError::Corrupt(name.into(), why.into());
    let Some(gz) = object.pointer(&format!("/binaryData/{COPY_KEY}")).and_then(Value::as_str) else {
        return Ok(None);
    };
    let gz = STANDARD.decode(gz).map_err(|_| corrupt("its copy is not base64"))?;
    let mut payload = Vec::new();
    flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut payload).map_err(|_| corrupt("its copy is not gzip"))?;
    let sha = object.pointer(&format!("/data/{SHA_KEY}")).and_then(Value::as_str).ok_or_else(|| corrupt("it names no sha256"))?;
    if hex::encode(Sha256::digest(&payload)) != sha {
        return Err(corrupt("its bytes do not hash to its sha256"));
    }
    let order = order_of(object).ok_or_else(|| corrupt("it names no order"))?;
    Ok(Some(Stored { payload, order }))
}

fn encode(payload: &[u8]) -> Result<(String, String), KubeError> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(payload).map_err(|e| KubeError::Setup(e.to_string()))?;
    let gz = enc.finish().map_err(|e| KubeError::Setup(e.to_string()))?;
    // The API server counts binaryData's bytes, not their base64; a margin covers the two short keys.
    if gz.len() + 256 > MAX_BYTES {
        return Err(KubeError::TooLarge(gz.len()));
    }
    Ok((STANDARD.encode(&gz), hex::encode(Sha256::digest(payload))))
}

fn with_copy(mut object: Value, gz: &str, sha: &str, state: &str, order: u64) -> Value {
    let o = object.as_object_mut().expect("a ConfigMap is an object");
    o.entry("binaryData").or_insert_with(|| json!({}))[COPY_KEY] = json!(gz);
    let data = o.entry("data").or_insert_with(|| json!({}));
    if data.is_null() {
        *data = json!({});
    }
    data[SHA_KEY] = json!(sha);
    data[STATE_KEY] = json!(state);
    data[ORDER_KEY] = json!(order.to_string());
    object
}
