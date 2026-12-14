// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Forwarding a request to the store as it was signed, and telling an answer from an outage.

use super::*;

impl Proxy {
    /// Forwards a request the proxy serves nothing from, and answers the store's answer, or 503.
    pub(super) async fn forward_plain(&self, base: &str, request: &Received) -> Answer {
        match self.forward(base, request).await {
            Forwarded::Answer(a) => a,
            Forwarded::Down => unavailable(),
        }
    }

    /// Whether the proxy reaches the store at `base`.
    pub(super) fn reachable(&self, base: &str) -> bool {
        !self.inner.lock().unwrap().down.contains_key(base)
    }

    /// Sends a request to the store as it was signed, and tracks whether the store answers.
    pub(super) async fn forward(&self, base: &str, request: &Received) -> Forwarded {
        let now = Instant::now();
        let trying = {
            let mut inner = self.inner.lock().unwrap();
            match inner.down.get_mut(base) {
                Some(down) if down.trying || now < down.retry_at => return Forwarded::Down,
                Some(down) => {
                    down.trying = true;
                    Some(Trying { proxy: self, base })
                }
                None => None,
            }
        };
        let url = format!("{base}{}", request.path_and_query);
        let method = reqwest::Method::from_bytes(request.method.as_str().as_bytes()).expect("a method hyper parsed");
        let mut builder = self.client.request(method, &url);
        for (name, value) in &request.headers {
            if !HOP_BY_HOP.contains(&name.as_str()) && name != "content-length" {
                builder = builder.header(name, value);
            }
        }
        let sent = builder.body(request.body.to_vec()).send().await;
        let answer = match sent {
            Ok(response) => {
                let status = response.status().as_u16();
                let headers = response
                    .headers()
                    .iter()
                    .filter(|(n, _)| !HOP_BY_HOP.contains(&n.as_str()) && n.as_str() != "content-length")
                    .filter_map(|(n, v)| Some((n.as_str().to_string(), v.to_str().ok()?.to_string())))
                    .collect();
                match response.bytes().await {
                    Ok(body) => Some(Answer { status, headers, body: body.to_vec() }),
                    Err(e) => {
                        tracing::debug!(error = %e, "the store's answer broke off");
                        None
                    }
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "no answer from the store");
                None
            }
        };
        let down = answer.as_ref().is_none_or(|a| matches!(a.status, 500 | 502 | 504));
        // Answered: what follows sets the endpoint's state, which the guard's drop would race.
        std::mem::forget(trying);
        let mut inner = self.inner.lock().unwrap();
        if down {
            let retry_at = Instant::now() + self.retry_down;
            let entry = inner.down.entry(base.to_string()).or_insert_with(|| {
                tracing::warn!(endpoint = base, "the store is unreachable: serving the states confirmed before");
                Down { since: now, retry_at, trying: false }
            });
            entry.retry_at = retry_at;
            entry.trying = false;
            return Forwarded::Down;
        }
        if let Some(down) = inner.down.remove(base) {
            tracing::warn!(endpoint = base, unreachable_for = ?down.since.elapsed(), "the store answers again");
        }
        Forwarded::Answer(answer.expect("an answer when the store is not down"))
    }
}

/// The one request on its way to a store that was down: should it be dropped before an answer, the next
/// request tries in its place.
struct Trying<'a> {
    proxy: &'a Proxy,
    base: &'a str,
}

impl Drop for Trying<'_> {
    fn drop(&mut self) {
        if let Some(down) = self.proxy.inner.lock().unwrap().down.get_mut(self.base) {
            down.trying = false;
        }
    }
}

pub(super) const HOP_BY_HOP: [&str; 8] =
    ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];
