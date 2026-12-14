// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Writing a new schema: accepted only once every stored part validates under it.

use super::WriteError;
use crate::collect::{Collected, Outcome, collect};
use crate::form::{Field, MountKind, Problem, ReaderForm, SCHEMA_KEY, SchemaObject, Type, validate_field};
use crate::location::Location;
use crate::part::{Envelope, Tombstone};
use crate::resolve::BASE_KEY;
use crate::store::{Get, Put, Store, StoreError};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct Pushed {
    pub name: String,
    pub previous: Option<String>,
    /// Parts written meanwhile that do not validate under the new schema.
    pub invalid_after: Vec<Problem>,
    /// The ETag of `_schema.json` once pushed.
    pub etag: String,
}

pub async fn push<S: Store + ?Sized>(store: &S, location: &Location, form: &ReaderForm) -> Result<Pushed, WriteError> {
    push_on(store, location, form, None).await
}

/// Pushes `form` only while `_schema.json` has the ETag `expected` names, none for no schema, when one is given.
pub async fn push_on<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    form: &ReaderForm,
    expected: Option<Option<String>>,
) -> Result<Pushed, WriteError> {
    let mut problems = form.check();
    if !problems.is_empty() {
        return Err(WriteError::Refused(problems));
    }
    let conf = location.conf();
    let (collected, current) = match collect(store, &conf, &Default::default(), 8).await.map_err(|e| WriteError::Other(e.to_string()))? {
        Outcome::State(c) => {
            let current = c.objects[SCHEMA_KEY].clone();
            (Some(c), Some(current))
        }
        Outcome::Unconfirmed { reason, .. } => {
            // With no schema, the parts are checked as listed: a schema deleted by mistake is replaced only by
            // one they validate under. Any other unconfirmed state is no state to check.
            let page = store.list(&conf, None).await?;
            if page.truncated || page.entries.iter().any(|e| e.key.ends_with(SCHEMA_KEY)) {
                return Err(WriteError::Other(format!("no state of conf/ to check the schema on: {reason}")));
            }
            let (mut objects, mut tombstones) = (BTreeMap::new(), BTreeMap::new());
            for entry in page.entries {
                let object = store.get(&entry.key, Get::Current).await?;
                let rel = entry.key.strip_prefix(&conf).unwrap_or(&entry.key).to_string();
                let into = if Tombstone::is(&object.body) { &mut tombstones } else { &mut objects };
                into.insert(rel, crate::collect::Fetched { etag: object.etag, body: object.body, version_id: object.version_id });
            }
            (Some(Collected { objects, tombstones, state: String::new(), listing_etag: None, stale_confirmed_ms: None }), None)
        }
    };
    if expected.is_some_and(|e| e != current.as_ref().map(|c| c.etag.clone())) {
        return Err(StoreError::PreconditionFailed.into());
    }
    let previous = match &current {
        Some(c) => Some(SchemaObject::parse(&c.body).map_err(|p| WriteError::Refused(vec![p]))?.form.name()),
        None => None,
    };
    if let (Some(c), true) = (&current, previous.as_deref() == Some(form.name().as_str())) {
        return Ok(Pushed { name: form.name(), previous, invalid_after: Vec::new(), etag: c.etag.clone() });
    }
    if let Some(c) = &collected {
        problems.extend(invalid_parts(store, location, form, c).await?);
    }
    problems.extend(needed_by_live_readers(store, location, form).await?);
    if !problems.is_empty() {
        return Err(WriteError::Refused(problems));
    }
    let canonical = form.canonical();
    store.put(&format!("{}{}.json", location.schemas(), form.name()), canonical, Put::Any).await?;
    let body = crate::reader::schema_bytes(form, previous.clone());
    let condition = match &current {
        Some(c) => Put::IfMatch(c.etag.clone()),
        None => Put::IfAbsent,
    };
    let etag = store.put(&format!("{conf}{SCHEMA_KEY}"), body, condition).await?;
    let invalid_after = match collect(store, &conf, &Default::default(), 8).await.map_err(|e| WriteError::Other(e.to_string()))? {
        Outcome::State(c) => invalid_parts(store, location, form, &c).await?,
        Outcome::Unconfirmed { reason, .. } => vec![Problem::new(&conf, format!("listed again with no state: {reason}"))],
    };
    Ok(Pushed { name: form.name(), previous, invalid_after, etag })
}

/// Every stored part that does not validate under `form`, packs included.
pub async fn invalid_parts<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    form: &ReaderForm,
    collected: &Collected,
) -> Result<Vec<Problem>, WriteError> {
    let mut problems = Vec::new();
    let form = &form.expand_on(collected.objects.keys());
    for (key, fetched) in &collected.objects {
        if key == SCHEMA_KEY {
            continue;
        }
        let base_of = form.mounts.iter().find(|m| m.kind == MountKind::Map && *key == format!("{}/{BASE_KEY}.json", m.path));
        if let Some(mount) = base_of {
            let Some(envelope) = Envelope::parse(&fetched.body) else {
                problems.push(Problem::new(key, "not a part"));
                continue;
            };
            let names = envelope.value.get("packs").and_then(Value::as_array).cloned().unwrap_or_default();
            for name in names.iter().filter_map(Value::as_str) {
                let pack = match store.get(&format!("{}{}/{name}", location.blobs(), mount.path), Get::Current).await {
                    Ok(o) => o.body,
                    Err(StoreError::NotFound) => return Err(StoreError::PreconditionFailed.into()),
                    Err(e) => return Err(e.into()),
                };
                match serde_json::from_slice::<Value>(&pack) {
                    Ok(Value::Object(entries)) => {
                        for (entry, v) in entries {
                            validate_field(&mount.field, Some(&v), &format!("{}/{entry} in pack {name}", mount.path), &mut problems);
                        }
                    }
                    _ => problems.push(Problem::new(key, format!("pack {name} is not an object"))),
                }
            }
            continue;
        }
        let Some((mount, _)) = form.mount_of_key(key) else {
            problems.push(Problem::new(key, "no mount of the new schema takes this key"));
            continue;
        };
        match Envelope::parse(&fetched.body) {
            Some(e) => validate_field(&mount.field, Some(&e.value), key, &mut problems),
            None => problems.push(Problem::new(key, "not a part")),
        }
    }
    Ok(problems)
}

/// Fields a live reader's compiled schema requires that the new schema drops.
pub(crate) async fn needed_by_live_readers<S: Store + ?Sized>(
    store: &S,
    location: &Location,
    form: &ReaderForm,
) -> Result<Vec<Problem>, WriteError> {
    let new_fields = required_paths(form, false);
    let new_name = form.name();
    let prefix = format!("{}live/", location.acks());
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let page = store.list(&prefix, None).await?;
    if page.truncated {
        return Ok(vec![Problem::new(&prefix, "more live acknowledgements than one listing page: the push cannot read them all")]);
    }
    for entry in page.entries {
        let ack = match store.get(&entry.key, Get::Current).await {
            Ok(o) => o,
            Err(StoreError::NotFound) => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok(body) = serde_json::from_slice::<Value>(&ack.body) else {
            problems.push(Problem::new(&entry.key, "an acknowledgement that does not parse"));
            continue;
        };
        let Some(interval) = body.get("interval_ms").and_then(Value::as_u64).map(Duration::from_millis) else {
            problems.push(Problem::new(&entry.key, "an acknowledgement with no interval_ms"));
            continue;
        };
        // A reader whose acknowledgement is two intervals old is disconnected, not live.
        if crate::rt::wall_ms().saturating_sub(ack.last_modified_ms) > 2 * interval.as_millis() as u64 {
            continue;
        }
        // A reader with no compiled schema reads the stored one as it is: no field of its own to lose.
        let Some(compiled) = body.get("compiled").and_then(Value::as_str) else { continue };
        // A release rolls before its writer pushes the schema it was compiled for: that schema is the
        // new one, not yet under schemas/, and drops nothing its readers need.
        if !seen.insert(compiled.to_string()) || compiled == new_name {
            continue;
        }
        let Ok(object) = store.get(&format!("{}{compiled}.json", location.schemas()), Get::Current).await else {
            problems.push(Problem::new(&entry.key, format!("a live reader runs schema {compiled}, which schemas/ does not hold")));
            continue;
        };
        let Ok(theirs) = ReaderForm::parse(&object.body) else {
            problems.push(Problem::new(&entry.key, format!("schemas/{compiled}.json does not parse")));
            continue;
        };
        for path in required_paths(&theirs, true).difference(&new_fields) {
            problems.push(Problem::new(path, format!("live readers on schema {compiled} need this field, which the new schema drops")));
        }
    }
    Ok(problems)
}

/// The paths of a form's fields, the required ones only when `required`.
fn required_paths(form: &ReaderForm, required: bool) -> BTreeSet<String> {
    fn walk(field: &Field, path: String, required: bool, out: &mut BTreeSet<String>) {
        if !required || field.required {
            out.insert(path.clone());
        }
        match &field.ty {
            Type::Object { fields } => fields.iter().for_each(|(n, f)| walk(f, format!("{path}.{n}"), required, out)),
            Type::Map { values } => walk(values, format!("{path}.*"), required, out),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    for m in &form.mounts {
        out.insert(m.path.clone());
        match &m.field.ty {
            Type::Object { fields } => fields.iter().for_each(|(n, f)| walk(f, format!("{}.{n}", m.path), required, &mut out)),
            Type::Map { values } => walk(values, format!("{}.*", m.path), required, &mut out),
            _ => {}
        }
    }
    out
}
