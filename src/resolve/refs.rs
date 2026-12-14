// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::project::check_part;
use super::{BASE_KEY, Check, Ctx, PackCache, Resolution, ResolveError, Resolver};
use crate::form::{Field, MountKind, Polarity, Type, validate_field};
use crate::store::{Get, Store};
use serde_json::Value;
use std::collections::BTreeMap;

impl<S: Store + ?Sized> Resolver<'_, S> {
    /// Dangling references: dropped where they widen, else the target from its history, else the part
    /// on the restrictive side.
    pub(super) async fn resolve_refs(
        &self,
        ctx: &Ctx<'_>,
        mounts: &mut BTreeMap<String, Value>,
        restrictive: &mut Vec<Resolution>,
        refused: &mut Vec<Resolution>,
        versions: &mut BTreeMap<String, String>,
    ) -> Result<(), ResolveError> {
        let mut revived: BTreeMap<(String, String), Option<(Value, String)>> = BTreeMap::new();
        for mount in &ctx.form.mounts {
            let parts: Vec<(Option<String>, Value)> = match (&mount.kind, mounts.get(&mount.path)) {
                (MountKind::Single, Some(v)) => vec![(None, v.clone())],
                (MountKind::Map, Some(Value::Object(m))) => m.iter().map(|(k, v)| (Some(k.clone()), v.clone())).collect(),
                _ => continue,
            };
            for (entry, mut value) in parts {
                let mut dangling = Vec::new();
                find_refs(&mount.field, &mut value, &mut Vec::new(), mounts, &mut dangling);
                if dangling.is_empty() {
                    continue;
                }
                let at = match &entry {
                    Some(e) => format!("{}/{e}.json", mount.path),
                    None => format!("{}.json", mount.path),
                };
                let mut part_restrictive = None;
                let mut drops = Vec::new();
                for d in &dangling {
                    match ctx.pols.get(&mount.path, &d.field) {
                        Polarity::Widen | Polarity::Neutral => drops.push(d.clone()),
                        Polarity::Narrow | Polarity::Mixed => {
                            let slot = (d.target.clone(), d.name.clone());
                            if !revived.contains_key(&slot) {
                                let found = self.revive(ctx, &d.target, &d.name).await?;
                                revived.insert(slot.clone(), found);
                            }
                            if revived[&slot].is_none() {
                                part_restrictive = Some(format!(
                                    "{} names {}/{}, missing and absent from its kept history",
                                    path_text(&d.field),
                                    d.target,
                                    d.name
                                ));
                            }
                        }
                    }
                }
                let new_value = if let Some(reason) = part_restrictive {
                    refused.push(Resolution { at: at.clone(), reason });
                    value
                } else {
                    for d in &drops {
                        restrictive.push(Resolution {
                            at: at.clone(),
                            reason: format!("{} names {}/{}, missing: dropped", path_text(&d.field), d.target, d.name),
                        });
                    }
                    let dropped = drop_refs(&mount.field, &mut value, &drops);
                    if dropped.is_null() {
                        refused.push(Resolution { at: at.clone(), reason: "a required reference was dropped".into() });
                        value
                    } else {
                        dropped
                    }
                };
                match (&entry, mounts.get_mut(&mount.path)) {
                    (Some(e), Some(Value::Object(m))) => {
                        m.insert(e.clone(), new_value);
                    }
                    (None, Some(slot)) => *slot = new_value,
                    _ => {}
                }
            }
        }
        for ((target, name), value) in revived {
            if let (Some((v, version)), Some(Value::Object(m))) = (value, mounts.get_mut(&target)) {
                let at = format!("{target}/{name}.json");
                versions.insert(at.clone(), version);
                restrictive
                    .push(Resolution { at, reason: "deleted but named by a narrowing reference: its last kept version stays".into() });
                m.entry(name).or_insert(v);
            }
        }
        Ok(())
    }

    /// The newest version of a deleted entry among those a reader reads back through, with the id of the
    /// version of the object it was read from.
    async fn revive(&self, ctx: &Ctx<'_>, target: &str, name: &str) -> Result<Option<(Value, String)>, ResolveError> {
        let Some(mount) = ctx.form.mount(target) else { return Ok(None) };
        let full = format!("{}{target}/{name}.json", self.conf);
        let versions = self.store.versions(&full).await?;
        let skip = usize::from(versions.first().is_some_and(|v| v.delete_marker));
        for version in versions.iter().skip(skip).take(ctx.form.noncurrent_versions as usize) {
            if version.delete_marker {
                continue;
            }
            let Ok(object) = self.store.get(&full, Get::Version(version.version_id.clone())).await else { continue };
            if let Check::Ok(v) = check_part(ctx, mount, &object.body) {
                return Ok(Some((v, version.version_id.clone())));
            }
        }
        // A packed entry may live only in an older base.
        let base = format!("{}{target}/{BASE_KEY}.json", self.conf);
        let versions = self.store.versions(&base).await?;
        let mut cache = PackCache::new();
        for version in versions.iter().skip(1).take(ctx.form.noncurrent_versions as usize) {
            if version.delete_marker {
                continue;
            }
            let Ok(object) = self.store.get(&base, Get::Version(version.version_id.clone())).await else { continue };
            match self.base_entries(ctx, mount, &object.body, &mut cache).await {
                Ok(Some(entries)) => {
                    if let Some(v) = entries.get(name) {
                        return Ok(Some((v.clone(), version.version_id.clone())));
                    }
                }
                Ok(None) | Err(ResolveError::Relist) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
}

fn path_text(path: &[String]) -> String {
    if path.is_empty() { "the part".into() } else { path.join(".") }
}

/// A reference whose target the configuration does not hold: the path of its field in the part, the
/// target mount and the entry it names.
#[derive(Debug, Clone, PartialEq)]
pub struct Dangling {
    pub field: Vec<String>,
    pub target: String,
    pub name: String,
}

/// The references of `value`, a part of a mount of type `field`, whose target `mounts` does not hold.
pub fn dangling(field: &Field, value: &Value, mounts: &BTreeMap<String, Value>) -> Vec<Dangling> {
    let mut out = Vec::new();
    find_refs(field, &mut value.clone(), &mut Vec::new(), mounts, &mut out);
    out
}

fn find_refs(field: &Field, value: &mut Value, path: &mut Vec<String>, mounts: &BTreeMap<String, Value>, out: &mut Vec<Dangling>) {
    let exists = |target: &str, name: &str| mounts.get(target).and_then(|m| m.get(name)).is_some();
    match (&field.ty, value) {
        (Type::Ref { target }, Value::String(name)) => {
            if !exists(target, name) {
                out.push(Dangling { field: path.clone(), target: target.clone(), name: name.clone() });
            }
        }
        (Type::List { items }, Value::Array(array)) => {
            if let Type::Ref { target } = items.as_ref() {
                for item in array {
                    if let Some(name) = item.as_str()
                        && !exists(target, name)
                    {
                        out.push(Dangling { field: path.clone(), target: target.clone(), name: name.to_string() });
                    }
                }
            }
        }
        (Type::Map { values }, Value::Object(map)) => {
            for v in map.values_mut() {
                path.push("*".into());
                find_refs(values, v, path, mounts, out);
                path.pop();
            }
        }
        (Type::Object { fields }, Value::Object(map)) => {
            for (name, f) in fields {
                if let Some(v) = map.get_mut(name) {
                    path.push(name.clone());
                    find_refs(f, v, path, mounts, out);
                    path.pop();
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn drop_refs(field: &Field, value: &mut Value, drops: &[Dangling]) -> Value {
    fn walk(field: &Field, value: &mut Value, path: &mut Vec<String>, drops: &[Dangling]) {
        match (&field.ty, value) {
            (Type::List { items }, Value::Array(array)) if matches!(items.as_ref(), Type::Ref { .. }) => {
                array.retain(|item| !drops.iter().any(|d| &d.field == path && item.as_str() == Some(d.name.as_str())));
            }
            (Type::Map { values }, Value::Object(map)) => {
                for v in map.values_mut() {
                    path.push("*".into());
                    walk(values, v, path, drops);
                    path.pop();
                }
            }
            (Type::Object { fields }, Value::Object(map)) => {
                let names: Vec<String> = map.keys().cloned().collect();
                for name in names {
                    let Some(f) = fields.get(&name) else { continue };
                    path.push(name.clone());
                    let single_dropped = matches!(f.ty, Type::Ref { .. })
                        && drops.iter().any(|d| &d.field == path && map.get(&name).and_then(Value::as_str) == Some(d.name.as_str()));
                    if single_dropped {
                        map.remove(&name);
                    } else if let Some(v) = map.get_mut(&name) {
                        walk(f, v, path, drops);
                    }
                    path.pop();
                }
            }
            _ => {}
        }
    }
    let mut v = value.clone();
    walk(field, &mut v, &mut Vec::new(), drops);
    let mut problems = Vec::new();
    validate_field(field, Some(&v), "", &mut problems);
    if problems.is_empty() { v } else { Value::Null }
}
