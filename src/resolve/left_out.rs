// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The parts of `program` mounts a state leaves out of the configuration, and the hash that names them.

use super::Resolution;
use crate::canon;
use crate::form::{MountKind, ReaderForm, Restrictive};
use serde_json::Value;
use std::collections::BTreeMap;

/// Moves the parts of `program` mounts out of `refused`, each left out of the configuration and named.
pub(super) fn leave_out(
    form: &ReaderForm,
    mounts: &mut BTreeMap<String, Value>,
    refused: &mut Vec<Resolution>,
    versions: &mut BTreeMap<String, String>,
) -> Vec<Resolution> {
    let program = |r: &Resolution| form.mount_of_key(&r.at).is_some_and(|(m, _)| m.restrictive == Restrictive::Program);
    let (left_out, kept): (Vec<Resolution>, Vec<Resolution>) = refused.drain(..).partition(program);
    *refused = kept;
    for r in &left_out {
        let Some((mount, entry)) = form.mount_of_key(&r.at) else { continue };
        versions.remove(&r.at);
        match (mount.kind, entry, mounts.get_mut(&mount.path)) {
            (MountKind::Map, Some(entry), Some(Value::Object(entries))) => {
                entries.remove(&entry);
            }
            _ => {
                mounts.insert(mount.path.clone(), mount.empty.clone());
            }
        }
    }
    left_out
}

/// The hash of a configuration, and of the parts left out of it when there are some: a state that
/// deletes a part left out is another configuration than the one that held it.
pub(crate) fn configuration_hash(hashed: &Value, left_out: &[Resolution]) -> String {
    if left_out.is_empty() {
        return canon::hash(hashed);
    }
    let keys: Vec<&str> = left_out.iter().map(|r| r.at.as_str()).collect();
    canon::hash(&serde_json::json!({"configuration": hashed, "left_out": keys}))
}
