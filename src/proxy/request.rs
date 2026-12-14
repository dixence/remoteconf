// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What a request asks: a listing or a get of a location's `conf/` or `blobs/`, or anything else.

use super::*;

impl Proxy {
    pub(super) fn classify(&self, request: &Received) -> Kind {
        if request.method != hyper::Method::GET {
            return Kind::Other;
        }
        let (path, query) = request.path_and_query.split_once('?').unwrap_or((&request.path_and_query, ""));
        let path = path.strip_prefix('/').unwrap_or(path);
        let (bucket, key) = match path.split_once('/') {
            Some((b, k)) => (decode(b), Some(decode(k))),
            None => (decode(path), None),
        };
        let pairs: Vec<(String, String)> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect();
        let param = |name: &str| pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        match key {
            None => {
                let known = pairs.iter().all(|(k, _)| matches!(k.as_str(), "list-type" | "prefix" | "max-keys"));
                if !known || param("list-type") != Some("2") || param("max-keys").is_some_and(|m| m != "1000") {
                    return Kind::Other;
                }
                let Some(prefix) = param("prefix") else { return Kind::Other };
                let Some(root) = prefix.strip_suffix("conf/").filter(|r| r.is_empty() || r.ends_with('/')) else {
                    return Kind::Other;
                };
                let hold = request.header("x-herald-wait-seconds").map(|s| {
                    (
                        request.header("x-herald-wait-etag").map(String::from),
                        s.parse::<u64>().unwrap_or(0).min(crate::store::MAX_HOLD.as_secs()),
                    )
                });
                Kind::List { location: LocId { host: request.host.clone(), bucket, root: root.to_string() }, hold }
            }
            Some(key) => {
                if !pairs.is_empty() || request.header("range").is_some() || request.header("if-none-match").is_some() {
                    return Kind::Other;
                }
                let inner = self.inner.lock().unwrap();
                let found = inner
                    .locations
                    .keys()
                    .filter(|l| l.host == request.host && l.bucket == bucket)
                    .filter_map(|l| {
                        if key.starts_with(&l.conf()) {
                            Some((l.clone(), Area::Conf))
                        } else if key.starts_with(&l.blobs()) {
                            Some((l.clone(), Area::Blobs))
                        } else {
                            None
                        }
                    })
                    .max_by_key(|(l, _)| l.root.len());
                match found {
                    Some((location, area)) => Kind::Get { location, area, key, if_match: request.header("if-match").map(String::from) },
                    None => Kind::Other,
                }
            }
        }
    }
}

/// Percent-decoding of a path segment or a query component, `+` left as it is, as S3 signs it.
pub(super) fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
