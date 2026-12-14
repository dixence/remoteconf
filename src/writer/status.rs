// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The status: who runs what, from the acknowledgements, the store's state and the reader forms under
//! `schemas/`.

use super::WriteError;
use crate::collect::{Outcome, collect};
use crate::form::{Problem, ReaderForm};
use crate::location::Location;
use crate::resolve::{PackCache, Resolver};
use crate::store::{Get, Store, StoreError};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Drift {
    Current,
    Behind,
    Disconnected,
    Refusing,
    Diverging,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ReaderStatus {
    pub group: String,
    pub instance: String,
    pub drift: Drift,
    pub state: Option<String>,
    pub hash: Option<String>,
    pub compiled: Option<String>,
    pub code_version: Option<String>,
    /// The age of the acknowledgement, by the store's last-modified time of its object.
    pub age_ms: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct Status {
    /// The state of `conf/` the store holds now.
    pub state: String,
    pub readers: Vec<ReaderStatus>,
}

/// Refuses a bucket whose lifecycle does not expire acknowledgements, their noncurrent versions and their
/// delete markers.
pub async fn probe_expiry<S: Store + ?Sized>(store: &S, location: &Location) -> Result<(), WriteError> {
    let mut problems = Vec::new();
    for index in ["live/", "seen/"] {
        let prefix = format!("{}{index}", location.acks());
        let rule = store.lifecycle(&prefix).await?;
        if rule.expiration_days.is_none() || rule.noncurrent_days.is_none() || !rule.expired_delete_markers {
            problems.push(Problem::new(
                &prefix,
                "the lifecycle does not expire these objects, their noncurrent versions and their delete markers",
            ));
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(WriteError::Refused(problems)) }
}

pub async fn status<S: Store + ?Sized>(store: &S, location: &Location) -> Result<Status, WriteError> {
    probe_expiry(store, location).await?;
    let conf = location.conf();
    let blobs = location.blobs();
    let collected = match collect(store, &conf, &BTreeMap::new(), 8).await.map_err(|e| WriteError::Other(e.to_string()))? {
        Outcome::State(c) => c,
        Outcome::Unconfirmed { reason, .. } => return Err(WriteError::Other(format!("no state of conf/: {reason}"))),
    };
    let mut hashes: BTreeMap<String, Option<String>> = BTreeMap::new();
    let live = format!("{}live/", location.acks());
    let mut readers = Vec::new();
    let now = crate::rt::wall_ms();
    let page = store.list(&live, None).await?;
    if page.truncated {
        return Err(WriteError::Refused(vec![Problem::new(
            &live,
            "more live acknowledgements than one listing page: the status cannot read them all",
        )]));
    }
    for entry in page.entries {
        let object = match store.get(&entry.key, Get::Current).await {
            Ok(o) => o,
            Err(StoreError::NotFound) => continue,
            Err(e) => return Err(e.into()),
        };
        let rel = entry.key.strip_prefix(&live).unwrap_or(&entry.key);
        let (group, instance) = rel.strip_suffix(".json").unwrap_or(rel).split_once('/').unwrap_or(("", rel));
        let ack: Value = serde_json::from_slice(&object.body).unwrap_or(Value::Null);
        let text = |k: &str| ack.get(k).and_then(Value::as_str).map(str::to_string);
        let compiled = text("compiled");
        let interval_ms = ack.get("interval_ms").and_then(Value::as_u64).unwrap_or(0);
        let age_ms = now.saturating_sub(object.last_modified_ms);
        let expected = match &compiled {
            Some(name) => match hashes.get(name) {
                Some(h) => h.clone(),
                None => {
                    let h = compiled_hash(store, location, &conf, &blobs, &collected, name).await?;
                    hashes.insert(name.clone(), h.clone());
                    h
                }
            },
            None => None,
        };
        let restrictive = ack.get("restrictive").and_then(Value::as_array).is_some_and(|r| !r.is_empty());
        // A program that refused what it was handed runs an older hash: the handed one is the refused.
        let refused = ack.get("refused").and_then(|r| r.get("hash")).and_then(Value::as_str).map(str::to_string);
        let handed = refused.clone().or_else(|| text("hash"));
        let latest = text("state").as_deref() == Some(collected.state.as_str());
        // A refusal names the state the refused configuration was read from, which may be the latest while
        // the configuration it runs is an earlier one.
        let refused_state = ack.get("refused").and_then(|r| r.get("state")).and_then(Value::as_str);
        let handed_latest = refused_state.map_or(latest, |s| s == collected.state);
        let drift = if age_ms > 2 * interval_ms {
            Drift::Disconnected
        } else if handed_latest && expected.is_some() && handed != expected {
            Drift::Diverging
        } else if restrictive || refused.is_some() {
            Drift::Refusing
        } else if !latest {
            Drift::Behind
        } else {
            Drift::Current
        };
        readers.push(ReaderStatus {
            group: group.to_string(),
            instance: instance.to_string(),
            drift,
            state: text("state"),
            hash: text("hash"),
            compiled,
            code_version: text("code_version"),
            age_ms,
        });
    }
    Ok(Status { state: collected.state, readers })
}

/// The hash of the configuration the store's state resolves to for a reader compiled for `name`.
async fn compiled_hash<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    conf: &str,
    blobs: &str,
    collected: &crate::collect::Collected,
    name: &str,
) -> Result<Option<String>, WriteError> {
    let Ok(object) = store.get(&format!("{}{name}.json", location.schemas()), Get::Current).await else { return Ok(None) };
    let Ok(form) = ReaderForm::parse(&object.body) else { return Ok(None) };
    // The status holds no identity: a reader's hash covers its secrets as the ciphertexts the store holds.
    let resolved = Resolver { store, conf, blobs, compiled: Some(&form), identity: None }
        .resolve(collected, &mut PackCache::new())
        .await
        .map_err(|e| WriteError::Other(e.to_string()))?;
    Ok(Some(resolved.hash))
}
