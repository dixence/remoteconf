// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The whole configuration a plan's KCL checks read: the store's parts with the writer's own laid over
//! them, and the entries its references name.

use super::get_at;
use crate::form::{Mount, MountKind, ReaderForm};
use crate::writer::{Desired, seal};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The whole configuration the checks run on, by mount path of the stored schema, with this writer's mounts
/// as it wants them.
pub(super) fn whole(stored: &ReaderForm, raw: &Value, sealed: &BTreeMap<String, (&Mount, Desired)>) -> Value {
    let wanted = |(m, d): &(&Mount, Desired)| match d {
        Desired::Single(Some(v)) => v.clone(),
        Desired::Single(None) => m.empty.clone(),
        Desired::Map(entries) => Value::Object(entries.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
    };
    let mut out = Map::new();
    for mount in &stored.mounts {
        let current = get_at(raw, &mount.path).cloned().unwrap_or_else(|| mount.empty.clone());
        let value = if mount.depth == 2 {
            let mut keys = current.as_object().cloned().unwrap_or_default();
            let prefix = format!("{}/", mount.path);
            for (path, one) in sealed {
                let Some(key) = path.strip_prefix(&prefix) else { continue };
                match wanted(one) {
                    Value::Object(entries) if entries.is_empty() => keys.remove(key),
                    entries => keys.insert(key.to_string(), entries),
                };
            }
            Value::Object(keys)
        } else {
            sealed.get(&mount.path).map_or(current, wanted)
        };
        out.insert(mount.path.clone(), value);
    }
    Value::Object(out)
}

/// Every entry a reference of the configuration names, as (target mount, entry).
pub(super) fn references(stored: &ReaderForm, config: &Value, out: &mut BTreeSet<(String, String)>) {
    let values = |v: &Value| v.as_object().into_iter().flat_map(|m| m.values().cloned()).collect::<Vec<Value>>();
    for mount in &stored.mounts {
        let Some(value) = config.get(&mount.path) else { continue };
        match (mount.kind, mount.depth) {
            (MountKind::Single, _) => seal::named(&mount.field, value, out),
            (MountKind::Map, 2) => values(value).iter().flat_map(values).for_each(|v| seal::named(&mount.field, &v, out)),
            (MountKind::Map, _) => values(value).iter().for_each(|v| seal::named(&mount.field, v, out)),
        }
    }
}
