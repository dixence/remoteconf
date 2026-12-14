// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use crate::canon;
use crate::collect::{COLLECT_ATTEMPTS, CollectError, Outcome, collect};
use crate::form::{ReaderForm, SchemaObject};
use crate::location::Location;
use crate::resolve::{PackCache, Resolution, Resolved, Resolver};
use crate::rt;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// What a local copy and a seed hold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub form: ReaderForm,
    pub raw: Value,
    pub state: String,
    pub versions: BTreeMap<String, String>,
    /// The wall time the store's state was last confirmed, or the seed was built.
    pub confirmed_ms: u64,
    /// The parts of `program` mounts the configuration left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<Resolution>,
    pub sha256: String,
}

impl Kept {
    fn digest(&self) -> String {
        let mut kept =
            json!({"form": self.form, "raw": self.raw, "state": self.state, "versions": self.versions, "confirmed_ms": self.confirmed_ms});
        // A copy written before parts could be left out hashes as it did.
        if !self.left_out.is_empty() {
            kept["left_out"] = json!(self.left_out);
        }
        canon::hash(&kept)
    }

    pub fn new(resolved: &Resolved, confirmed_ms: u64) -> Self {
        let mut kept = Self {
            form: resolved.form.clone(),
            raw: resolved.raw.clone(),
            state: resolved.state.clone(),
            versions: resolved.versions.clone(),
            confirmed_ms,
            left_out: resolved.left_out.clone(),
            sha256: String::new(),
        };
        kept.sha256 = kept.digest();
        kept
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let kept: Kept = serde_json::from_slice(bytes).map_err(|e| format!("does not parse: {e}"))?;
        if kept.digest() != kept.sha256 {
            return Err("its hash does not match".into());
        }
        Ok(kept)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a kept configuration serialises")
    }
}

/// The bytes of a seed: a configuration as the store holds it now, for a program to ship.
pub async fn seed_from_store<S: Store + ?Sized>(store: &S, location: &Location) -> Result<Vec<u8>, String> {
    let conf = location.conf();
    let collected = match collect(store, &conf, &BTreeMap::new(), COLLECT_ATTEMPTS).await.map_err(|e: CollectError| e.to_string())? {
        Outcome::State(c) => c,
        Outcome::Unconfirmed { reason, .. } => return Err(reason.to_string()),
    };
    let resolver = Resolver { store, conf: &conf, blobs: &location.blobs(), compiled: None, identity: None };
    let resolved = resolver.resolve(&collected, &mut PackCache::new()).await.map_err(|e| e.to_string())?;
    let parts: Vec<String> =
        resolved.refused.iter().chain(&resolved.left_out).chain(&resolved.restrictive).map(|r| format!("{}: {}", r.at, r.reason)).collect();
    if !parts.is_empty() {
        return Err(format!("the store's state resolves parts on the restrictive side, so it seeds none:\n{}", parts.join("\n")));
    }
    Ok(Kept::new(&resolved, rt::wall_ms()).to_bytes())
}

/// The schema object `conf/_schema.json` holds, for tests and tools.
pub fn schema_bytes(form: &ReaderForm, previous: Option<String>) -> Vec<u8> {
    serde_json::to_vec(&SchemaObject { form: form.clone(), previous, nonce: crate::part::nonce() }).expect("json")
}
