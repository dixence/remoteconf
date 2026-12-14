// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The fake API server of the ConfigMap copy tests: it keeps one ConfigMap and every request.

use remoteconf::kube::{ConfigMapCopy, KubeApi};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const NS: &str = "apps";
pub const NAME: &str = "reader-copy";
pub const PATH: &str = "/api/v1/namespaces/apps/configmaps/reader-copy";

#[derive(Default)]
pub struct State {
    pub object: Option<Value>,
    pub rv: u64,
    pub requests: Vec<(String, String)>,
    /// Written by "another replica" just before each of the next PUTs, with this order.
    pub race_with: Vec<u64>,
    /// How many of the next PUTs fail with a 500.
    pub failing_puts: usize,
    /// When set, each PUT waits for a permit before it is answered.
    pub put_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// How many PUTs reached the server, answered or not.
    pub puts_started: usize,
}

pub struct Fake {
    pub state: Arc<Mutex<State>>,
    base: String,
    /// The service account token, in a file as Kubernetes mounts it.
    token: tempfile::NamedTempFile,
}

impl Fake {
    pub async fn start(object: Option<Value>) -> Self {
        let state = Arc::new(Mutex::new(State { object, rv: 1, ..Default::default() }));
        if let Some(o) = state.lock().unwrap().object.as_mut() {
            o["metadata"]["resourceVersion"] = json!("1");
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let s = s.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let head_end = loop {
                        let mut chunk = [0u8; 4096];
                        let n = sock.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let mut chunk = [0u8; 65536];
                        let n = sock.read(&mut chunk).await.unwrap();
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let mut first = head.lines().next().unwrap().split(' ');
                    let (method, path) = (first.next().unwrap().to_string(), first.next().unwrap().to_string());
                    assert!(head.contains("authorization: Bearer the-token") || head.contains("Authorization: Bearer the-token"), "{head}");
                    if method == "PUT" {
                        let gate = {
                            let mut st = s.lock().unwrap();
                            st.puts_started += 1;
                            st.put_gate.clone()
                        };
                        if let Some(gate) = gate {
                            gate.acquire().await.unwrap().forget();
                        }
                    }
                    let (status, body) = answer(&s, &method, &path, &buf[head_end..head_end + len]);
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                });
            }
        });
        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "the-token\n").unwrap();
        Fake { state, base, token }
    }

    pub fn copy(&self) -> Arc<ConfigMapCopy> {
        Arc::new(ConfigMapCopy::new(Arc::new(KubeApi::with_token_file(&self.base, NS, self.token.path().to_path_buf()).unwrap()), NAME))
    }

    pub fn requests(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn puts(&self) -> usize {
        self.requests().iter().filter(|(m, _)| m == "PUT").count()
    }

    pub fn stored_order(&self) -> Option<u64> {
        self.state.lock().unwrap().object.as_ref()?.pointer("/data/order")?.as_str()?.parse().ok()
    }

    /// Writes a copy as another replica would, bumping the resourceVersion.
    pub fn written_by_another(&self, order: u64) {
        let mut st = self.state.lock().unwrap();
        bump(&mut st, order);
    }
}

fn bump(st: &mut State, order: u64) {
    st.rv += 1;
    let rv = st.rv;
    let o = st.object.as_mut().unwrap();
    o["metadata"]["resourceVersion"] = json!(rv.to_string());
    let payload = format!("another replica's copy {order}");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, payload.as_bytes()).unwrap();
    let gz = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, gz.finish().unwrap());
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(payload.as_bytes()));
    o["data"] = json!({"order": order.to_string(), "sha256": sha});
    o["binaryData"] = json!({"copy.gz": gz});
}

pub fn answer(s: &Mutex<State>, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut st = s.lock().unwrap();
    st.requests.push((method.into(), path.into()));
    if path != PATH {
        return (403, "{}".into());
    }
    let Some(current) = st.object.clone() else { return (404, "{}".into()) };
    match method {
        "GET" => (200, current.to_string()),
        "PUT" => {
            if st.failing_puts > 0 {
                st.failing_puts -= 1;
                return (500, "{}".into());
            }
            if !st.race_with.is_empty() {
                let order = st.race_with.remove(0);
                bump(&mut st, order);
            }
            let mut put: Value = serde_json::from_slice(body).unwrap();
            if put["metadata"]["resourceVersion"] != st.object.as_ref().unwrap()["metadata"]["resourceVersion"] {
                return (409, "{}".into());
            }
            st.rv += 1;
            put["metadata"]["resourceVersion"] = json!(st.rv.to_string());
            st.object = Some(put.clone());
            (200, put.to_string())
        }
        _ => (405, "{}".into()),
    }
}

pub fn empty_configmap() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": NAME, "namespace": NS, "labels": {"app.kubernetes.io/name": "reader"}},
    })
}
