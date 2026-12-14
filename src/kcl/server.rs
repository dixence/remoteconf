// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A `kcl server` on loopback for the life of a [`Module`](super::Module): one process answers the
//! type mapping and every part's check, where `kcl run` took 0.4 s a call. Its JSON is KCL's protobuf
//! messages, empty fields left out.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const START_TIMEOUT: Duration = Duration::from_secs(20);
const CALL_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Serialize, Default)]
pub(super) struct ExecProgramArgs {
    pub(super) work_dir: String,
    pub(super) k_filename_list: Vec<String>,
    pub(super) k_code_list: Vec<String>,
    pub(super) args: Vec<Argument>,
    pub(super) disable_none: bool,
}

#[derive(Serialize)]
pub(super) struct Argument {
    pub(super) name: String,
    pub(super) value: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct ExecProgramResult {
    pub(super) json_result: String,
    pub(super) err_message: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct SchemaTypeMapping {
    pub(super) schema_type_mapping: BTreeMap<String, KclType>,
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(default)]
pub(super) struct KclType {
    pub(super) r#type: String,
    pub(super) schema_name: String,
    pub(super) pkg_path: String,
    pub(super) properties: BTreeMap<String, KclType>,
    pub(super) required: Vec<String>,
    pub(super) item: Option<Box<KclType>>,
    pub(super) key: Option<Box<KclType>>,
    pub(super) union_types: Vec<KclType>,
    pub(super) decorators: Vec<Decorator>,
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(default)]
pub(super) struct Decorator {
    pub(super) name: String,
    pub(super) arguments: Vec<String>,
    pub(super) keywords: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    error: String,
    result: Option<T>,
}

pub(super) struct Server {
    child: Child,
    port: u16,
}

impl Server {
    pub(super) fn start() -> Result<Self, String> {
        let kcl = super::binary::path()?;
        // kcl names no port it bound itself, so one is drawn here and handed to it.
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| l.local_addr())
            .map_err(|e| format!("cannot draw a loopback port for kcl: {e}"))?
            .port();
        let child = Command::new(&kcl)
            .args(["server", "--http", &format!("127.0.0.1:{port}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", kcl.display()))?;
        let mut server = Self { child, port };
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            let ping = server.call::<serde_json::Value>("BuiltinService.Ping", &serde_json::json!({}));
            match ping {
                Ok(_) => return Ok(server),
                Err(e) => {
                    if let Ok(Some(status)) = server.child.try_wait() {
                        return Err(format!("kcl server exited with {status}"));
                    }
                    if Instant::now() > deadline {
                        return Err(format!("kcl server did not answer within {START_TIMEOUT:?}: {e}"));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    /// One call of KCL's REST API, over HTTP/1.0 so the answer comes whole and ends with the connection.
    pub(super) fn call<T: DeserializeOwned>(&self, method: &str, args: &impl Serialize) -> Result<T, String> {
        let body = serde_json::to_vec(args).map_err(|e| e.to_string())?;
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(CALL_TIMEOUT)).map_err(|e| e.to_string())?;
        let head = format!(
            "POST /api:protorpc/{method} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body)).map_err(|e| e.to_string())?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).map_err(|e| format!("kcl server: {e}"))?;
        let split = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or("kcl server: an answer with no body")?;
        let status = String::from_utf8_lossy(&answer[..split]);
        if status.split_whitespace().nth(1) != Some("200") {
            return Err(format!("kcl server: {}", status.lines().next().unwrap_or_default()));
        }
        let envelope: Envelope<T> =
            serde_json::from_slice(&answer[split + 4..]).map_err(|e| format!("kcl server: an answer that is no {method} result: {e}"))?;
        if !envelope.error.is_empty() {
            return Err(envelope.error);
        }
        envelope.result.ok_or_else(|| format!("kcl server: {method} gave no result"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
