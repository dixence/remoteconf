// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Applying a plan: one write at a time, each conditional on the ETag the plan read or the write before
//! it returned, the schema read again after each.

use super::lease::Lease;
use super::plan::{Op, Plan, Write};
use super::{WriteError, Writer, compact};
use crate::collect::DELETE_AGE;
use crate::form::{Problem, SCHEMA_KEY, SchemaObject, validate_field};
use crate::part::{Envelope, Tombstone};
use crate::store::{Get, Put, Store, StoreError};

#[derive(Debug, Default)]
pub struct Report {
    pub writes: Vec<Write>,
    pub warnings: Vec<Problem>,
    /// Parts this apply wrote that do not validate under a schema written during it.
    pub invalid_after_schema: Vec<Problem>,
    /// Packs deleted once no kept base named them.
    pub collected_packs: Vec<String>,
    /// Parts removed by a tombstone, too young to delete.
    pub tombstones: Vec<String>,
    /// Objects the packs hold, too young to delete, left for a later apply.
    pub left: Vec<String>,
}

pub async fn apply<S: Store + 'static>(w: &Writer<S>, plan: &Plan, lease: &mut Lease) -> Result<Report, WriteError> {
    let store = w.store.as_ref();
    let schema_key = format!("{}{SCHEMA_KEY}", w.options.location.conf());
    let mut etags = plan.etags.clone();
    let mut schema_etag = plan.schema_etag.clone();
    let mut report = Report { warnings: plan.warnings.clone(), ..Default::default() };
    let mut written = std::collections::BTreeMap::new();
    let mut packs = std::collections::BTreeMap::new();
    let mut newer: Option<SchemaObject> = None;
    let outcome: Result<(), WriteError> = async {
        for write in &plan.writes {
            lease.renew(store).await?;
            match &write.op {
                Op::Put(body) => {
                    let condition = match etags.get(&write.key).cloned().flatten() {
                        Some(etag) => Put::IfMatch(etag),
                        None => Put::IfAbsent,
                    };
                    let etag = store.put(&write.key, body.clone(), condition).await?;
                    etags.insert(write.key.clone(), Some(etag));
                    written.insert(write.key.clone(), body.clone());
                }
                Op::Pack(body) => {
                    match store.put(&write.key, body.clone(), Put::IfAbsent).await {
                        Ok(_) => {}
                        // A pack already there is used only when its bytes are the ones its name fixes.
                        Err(StoreError::PreconditionFailed) => {
                            let there = store.get(&write.key, Get::Current).await?;
                            if &there.body != body {
                                return Err(WriteError::Other(format!("{}: a pack of that name holds other bytes", write.key)));
                            }
                        }
                        Err(e) => return Err(e.into()),
                    }
                    packs.insert(write.key.clone(), body.clone());
                }
                Op::Schema(form) => {
                    let pushed = super::schema::push_on(store, &w.options.location, form, Some(schema_etag.clone())).await?;
                    report.invalid_after_schema.extend(pushed.invalid_after);
                    schema_etag = Some(pushed.etag);
                }
                Op::Delete | Op::Drop => {
                    let current = match store.get(&write.key, Get::Current).await {
                        Ok(o) => Some(o),
                        Err(StoreError::NotFound) => None,
                        Err(e) => return Err(e.into()),
                    };
                    let young = current
                        .as_ref()
                        .is_some_and(|o| lease.store_now_ms().saturating_sub(o.last_modified_ms) < DELETE_AGE.as_millis() as u64);
                    match (&write.op, young) {
                        (_, false) => {
                            match store.delete(&write.key).await {
                                Ok(()) | Err(StoreError::NotFound) => {}
                                Err(e) => return Err(e.into()),
                            }
                            etags.insert(write.key.clone(), None);
                            written.remove(&write.key);
                        }
                        (Op::Delete, true) => {
                            let condition = match etags.get(&write.key).cloned().flatten() {
                                Some(etag) => Put::IfMatch(etag),
                                None => Put::IfAbsent,
                            };
                            let etag = store.put(&write.key, Tombstone::to_bytes(), condition).await?;
                            etags.insert(write.key.clone(), Some(etag));
                            written.remove(&write.key);
                            report.tombstones.push(write.key.clone());
                        }
                        _ => {
                            report.left.push(write.key.clone());
                            continue;
                        }
                    }
                }
            }
            report.writes.push(write.clone());
            let schema = store.get(&schema_key, Get::Current).await?;
            if Some(&schema.etag) != schema_etag.as_ref() {
                schema_etag = Some(schema.etag.clone());
                match SchemaObject::parse(&schema.body) {
                    Ok(s) => newer = Some(s),
                    Err(p) => report.warnings.push(p),
                }
            }
        }
        Ok(())
    }
    .await;
    // Every part the apply wrote, before and after the schema changed, under the newest schema it read.
    if let Some(schema) = &newer {
        report.invalid_after_schema.extend(invalid_under(schema, &written, &packs, &w.options.location));
    }
    if let Err(e) = outcome {
        // An apply that stops after the schema changed names the parts it wrote that the new one refuses.
        if !report.invalid_after_schema.is_empty() {
            let named: Vec<String> = report.invalid_after_schema.iter().map(ToString::to_string).collect();
            tracing::warn!(error = %e, invalid = named.join("; "), "the apply stopped after the schema changed");
        }
        return Err(e);
    }
    for path in &plan.compacted {
        let Some(mount) = plan.form.mount(path) else { continue };
        lease.renew(store).await?;
        report.collected_packs.extend(compact::collect_packs(store, &w.options.location, mount, lease).await?);
    }
    Ok(report)
}

/// The parts and packs among those written that do not validate under `schema`, each problem naming its key.
fn invalid_under(
    schema: &SchemaObject,
    written: &std::collections::BTreeMap<String, Vec<u8>>,
    packs: &std::collections::BTreeMap<String, Vec<u8>>,
    location: &crate::location::Location,
) -> Vec<Problem> {
    let conf = location.conf();
    let blobs = location.blobs();
    let rels: Vec<String> = written
        .keys()
        .map(|k| k.strip_prefix(&conf).unwrap_or(k).to_string())
        .chain(packs.keys().map(|k| k.strip_prefix(&blobs).unwrap_or(k).to_string()))
        .collect();
    let form = schema.form.expand_on(rels.iter());
    let mut problems = Vec::new();
    for (key, body) in written {
        let rel = key.strip_prefix(&conf).unwrap_or(key);
        if form.mounts.iter().any(|m| m.kind == crate::form::MountKind::Map && rel == compact::base_key(m)) {
            continue;
        }
        let Some((mount, _)) = form.mount_of_key(rel) else {
            problems.push(Problem::new(rel, "no mount of the new schema takes this key"));
            continue;
        };
        match Envelope::parse(body) {
            Some(e) => validate_field(&mount.field, Some(&e.value), rel, &mut problems),
            None => problems.push(Problem::new(rel, "not a part")),
        }
    }
    for (key, body) in packs {
        let rel = key.strip_prefix(&blobs).unwrap_or(key);
        let Some(mount) = form.mounts.iter().find(|m| rel.starts_with(&format!("{}/", m.path))) else {
            problems.push(Problem::new(rel, "no mount of the new schema takes this pack"));
            continue;
        };
        match serde_json::from_slice::<serde_json::Value>(body) {
            Ok(serde_json::Value::Object(entries)) => {
                for (entry, v) in entries {
                    validate_field(&mount.field, Some(&v), &format!("{rel} {entry}"), &mut problems);
                }
            }
            _ => problems.push(Problem::new(rel, "a pack is an object of entries")),
        }
    }
    problems
}
