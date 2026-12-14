// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! What a plan starts from: the store's state, the schema it stores, and what its readers read; and the
//! narrowing references a plan would leave dangling.

use super::{Desired, WriteError};
use crate::collect::{COLLECT_ATTEMPTS, Collected, Outcome, collect};
use crate::form::{Mount, MountKind, Polarity, Problem, ReaderForm, SCHEMA_KEY, SchemaObject};
use crate::location::Location;
use crate::resolve::{Dangling, PackCache, ResolveError, Resolver, dangling};
use crate::store::{Store, StoreError};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone)]
pub(super) struct Before {
    pub collected: Collected,
    /// None while `conf/` holds no schema yet.
    pub stored: Option<ReaderForm>,
    pub raw: Value,
}

/// The store's state to plan on. A writer that pushes its schema first plans on a `conf/` that holds
/// nothing yet as on an empty configuration.
pub(super) async fn before<S: Store + ?Sized>(store: &S, location: &Location, pushes: bool) -> Result<Before, WriteError> {
    let conf = location.conf();
    let collected = match collect(store, &conf, &BTreeMap::new(), COLLECT_ATTEMPTS).await {
        Ok(Outcome::State(c)) => c,
        Ok(Outcome::Unconfirmed { reason, .. }) => {
            let page = store.list(&conf, None).await?;
            if !pushes || !page.entries.is_empty() {
                return Err(WriteError::Other(format!("no state of conf/ to plan on: {reason}")));
            }
            let collected = Collected {
                objects: BTreeMap::new(),
                tombstones: BTreeMap::new(),
                state: String::new(),
                listing_etag: None,
                stale_confirmed_ms: None,
            };
            return Ok(Before { collected, stored: None, raw: json!({}) });
        }
        Err(crate::collect::CollectError::Store(e)) => return Err(e.into()),
        Err(e) => return Err(WriteError::Other(e.to_string())),
    };
    let stored = SchemaObject::parse(&collected.objects[SCHEMA_KEY].body).map_err(|p| WriteError::Refused(vec![p]))?.form;
    let resolved = Resolver { store, conf: &conf, blobs: &location.blobs(), compiled: None, identity: None }
        .resolve(&collected, &mut PackCache::new())
        .await
        .map_err(|e| match e {
            ResolveError::Store(e) => e.into(),
            ResolveError::Relist => WriteError::Store(StoreError::PreconditionFailed),
            ResolveError::Schema(p) => WriteError::Refused(vec![p]),
        })?;
    Ok(Before { collected, stored: Some(stored), raw: resolved.raw })
}

/// Each narrowing or mixed reference of the writer's parts whose target the whole configuration after the
/// plan does not hold.
pub(super) fn dangling_narrowing(
    form: &ReaderForm,
    whole: &Value,
    sealed: &BTreeMap<String, (&Mount, Desired)>,
    problems: &mut Vec<Problem>,
) {
    let pols = form.polarities();
    let mounts: BTreeMap<String, Value> = whole.as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (path, (mount, want)) in sealed {
        let parts: Vec<(String, &Value)> = match want {
            Desired::Single(Some(v)) => vec![(format!("{path}.json"), v)],
            Desired::Single(None) => Vec::new(),
            Desired::Map(entries) => entries.iter().map(|(e, v)| (format!("{path}/{e}.json"), v)).collect(),
        };
        for (key, value) in parts {
            let mut drops = Vec::new();
            for d in dangling(&mount.field, value, &mounts) {
                if matches!(pols.get(&mount.path, &d.field), Polarity::Narrow | Polarity::Mixed) {
                    problems.push(Problem::new(&key, format!("a narrowing reference names {}/{}, which no part holds", d.target, d.name)));
                } else {
                    drops.push(d);
                }
            }
            // Readers drop a widening reference whose entry is missing, and refuse the state when that leaves the
            // part without a required field.
            if !drops.is_empty() && crate::resolve::drop_refs(&mount.field, &mut value.clone(), &drops).is_null() {
                let names: Vec<String> = drops.iter().map(|d| format!("{}/{}", d.target, d.name)).collect();
                problems.push(Problem::new(&key, format!("a required reference names {}, which no part holds", names.join(", "))));
            }
        }
    }
}

/// Each entry the plan deletes that another writer's part names by a required reference of any polarity:
/// once its history is gone, readers drop that reference or refuse it, and the part is left invalid.
pub(super) fn dangling_left(
    form: &ReaderForm,
    old_whole: &Value,
    new_whole: &Value,
    sealed: &BTreeMap<String, (&Mount, Desired)>,
    problems: &mut Vec<Problem>,
) {
    let mounts: BTreeMap<String, Value> = new_whole.as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
    let deleted = |target: &str, name: &str| old_whole.get(target).and_then(|m| m.get(name)).is_some();
    for mount in &form.mounts {
        let Some(value) = new_whole.get(&mount.path) else { continue };
        let entries = |v: &Value| v.as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>();
        let parts: Vec<(String, Value)> = match (mount.kind, mount.depth) {
            (_, _) if sealed.contains_key(&mount.path) => Vec::new(),
            (MountKind::Single, _) => vec![(format!("{}.json", mount.path), value.clone())],
            (MountKind::Map, 2) => entries(value)
                .into_iter()
                .filter(|(key, _)| !sealed.contains_key(&format!("{}/{key}", mount.path)))
                .flat_map(|(key, v)| entries(&v).into_iter().map(move |(e, v)| (format!("{key}/{e}"), v)))
                .map(|(e, v)| (format!("{}/{e}.json", mount.path), v))
                .collect(),
            (MountKind::Map, _) => entries(value).into_iter().map(|(e, v)| (format!("{}/{e}.json", mount.path), v)).collect(),
        };
        for (key, value) in parts {
            let drops: Vec<Dangling> =
                dangling(&mount.field, &value, &mounts).into_iter().filter(|d| deleted(&d.target, &d.name)).collect();
            if !drops.is_empty() && crate::resolve::drop_refs(&mount.field, &mut value.clone(), &drops).is_null() {
                for d in &drops {
                    problems.push(Problem::new(
                        format!("{}/{}.json", d.target, d.name),
                        format!("deleting it leaves {key} without a required field, which its readers refuse"),
                    ));
                }
            }
        }
    }
}
