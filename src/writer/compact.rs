// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A packed mount's base and packs as its writer reads and writes them.

use super::WriteError;
use crate::canon;
use crate::collect::Collected;
use crate::form::Mount;
use crate::location::Location;
use crate::part::Envelope;
use crate::resolve::BASE_KEY;
use crate::store::{Get, Store, StoreError};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub fn base_key(mount: &Mount) -> String {
    format!("{}/{BASE_KEY}.json", mount.path)
}

pub fn pack_key(location: &Location, mount: &Mount, name: &str) -> String {
    format!("{}{}/{name}", location.blobs(), mount.path)
}

/// A pack's bytes and its name, the sha256 of those bytes.
pub fn pack(entries: &Map<String, Value>) -> (String, Vec<u8>) {
    let bytes = canon::to_vec(&Value::Object(entries.clone()));
    (canon::sha256_hex(&bytes), bytes)
}

pub fn base_body(packs: &[String]) -> Vec<u8> {
    Envelope::new(json!({ "packs": packs })).to_bytes()
}

fn names(body: &[u8]) -> Option<Vec<String>> {
    let envelope = Envelope::parse(body)?;
    envelope.value.get("packs")?.as_array()?.iter().map(|n| n.as_str().map(str::to_string)).collect()
}

/// The entries the listed base's packs hold, empty when the mount has no base.
pub async fn packed<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    mount: &Mount,
    collected: &Collected,
) -> Result<Map<String, Value>, WriteError> {
    let mut entries = Map::new();
    let Some(base) = collected.objects.get(&base_key(mount)) else { return Ok(entries) };
    let names = names(&base.body).ok_or_else(|| WriteError::Other(format!("{}: the base does not parse", base_key(mount))))?;
    for name in names {
        let object = match store.get(&pack_key(location, mount, &name), Get::Current).await {
            Ok(o) => o,
            // The base moved on since the listing: plan again on the newer state.
            Err(StoreError::NotFound) => return Err(StoreError::PreconditionFailed.into()),
            Err(e) => return Err(e.into()),
        };
        if canon::sha256_hex(&object.body) != name {
            return Err(WriteError::Other(format!("{}: pack {name} does not hash to its name", mount.path)));
        }
        let Ok(Value::Object(pack)) = serde_json::from_slice::<Value>(&object.body) else {
            return Err(WriteError::Other(format!("{}: pack {name} is not an object", mount.path)));
        };
        entries.extend(pack);
    }
    Ok(entries)
}

/// Deletes the packs of a mount that no kept version of its base names.
pub async fn collect_packs<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    mount: &Mount,
    lease: &mut super::lease::Lease,
) -> Result<Vec<String>, WriteError> {
    let base = format!("{}{}", location.conf(), base_key(mount));
    let mut named = BTreeSet::new();
    for version in store.versions(&base).await? {
        if version.delete_marker {
            continue;
        }
        let object = match store.get(&base, Get::Version(version.version_id)).await {
            Ok(o) => o,
            Err(StoreError::NotFound) => continue,
            Err(e) => return Err(e.into()),
        };
        // A kept version that does not parse names nothing a reader could read back to.
        named.extend(names(&object.body).unwrap_or_default());
    }
    let prefix = format!("{}{}/", location.blobs(), mount.path);
    let mut deleted = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = match &after {
            None => store.list(&prefix, None).await?,
            Some(key) => store.list_after(&prefix, key).await?,
        };
        for entry in &page.entries {
            let name = entry.key.strip_prefix(&prefix).unwrap_or(&entry.key);
            if !named.contains(name) {
                // A lease taken over meanwhile may have written a base naming this pack.
                lease.renew(store).await?;
                store.delete(&entry.key).await?;
                deleted.push(name.to_string());
            }
        }
        // A page of packs every kept base names leaves the next page to list after it.
        match page.entries.last() {
            Some(last) if page.truncated => after = Some(last.key.clone()),
            _ => break,
        }
    }
    Ok(deleted)
}
