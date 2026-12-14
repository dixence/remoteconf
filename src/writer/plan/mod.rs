// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! A writer's plan: its writes, each with its phase, from what the store holds to what it wants.

use super::changes::{Change, Changes};
use super::{Desired, Source, WholeCheck, WriteError, Writer, schema, seal};
use crate::collect::Collected;
use crate::form::{Mount, MountKind, Pattern, Problem, ReaderForm, SCHEMA_KEY, validate_field};
use crate::store::Store;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod before;
mod model;
mod whole;
pub use model::{Op, Phase, Plan, Write};
use whole::{references, whole};

pub async fn plan<S: Store + 'static>(
    w: &Writer<S>,
    desired: &BTreeMap<String, Desired>,
    source: Option<Source<'_>>,
    check: Option<&WholeCheck>,
) -> Result<Plan, WriteError> {
    let pushes = matches!(source, Some(Source::Pushed(_)));
    let before = before::before(w.store.as_ref(), &w.options.location, pushes).await?;
    // A plan that only narrows is made under the stored form, so a revocation never waits on a checkout's
    // schema; a later plan that widens pushes it.
    if let Some(Source::Pushed(f)) = source
        && before.stored.is_some()
    {
        match plan_on(w, desired, Some(Source::Compiled(f)), check, before.clone()).await {
            Ok(stored_plan)
                if stored_plan.writes.iter().any(|w| w.phase != Phase::Fold)
                    && stored_plan.writes.iter().all(|w| matches!(w.phase, Phase::Narrow | Phase::Fold)) =>
            {
                return Ok(stored_plan);
            }
            // Only a plan the stored form refuses or one that widens goes on to push the schema: a store's
            // failure fails the plan.
            Ok(_) | Err(WriteError::Refused(_)) => {}
            Err(e) => return Err(e),
        }
    }
    plan_on(w, desired, source, check, before).await
}

async fn plan_on<S: Store + 'static>(
    w: &Writer<S>,
    desired: &BTreeMap<String, Desired>,
    source: Option<Source<'_>>,
    check: Option<&WholeCheck>,
    before: before::Before,
) -> Result<Plan, WriteError> {
    let store = w.store.as_ref();
    let location = &w.options.location;
    let to_push = match source {
        Some(Source::Pushed(f)) => Some(f),
        _ => None,
    };
    let before::Before { collected, stored, raw } = before;
    let pushed = to_push.filter(|f| stored.as_ref().is_none_or(|s| s.name() != f.name()));
    let Some(base) = pushed.or(stored.as_ref()) else {
        return Err(WriteError::Other("no schema to plan under".into()));
    };

    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    if let Some(f) = pushed {
        let broken = f.check();
        if !broken.is_empty() {
            return Err(WriteError::Refused(broken));
        }
        if stored.is_some() {
            problems.extend(schema::invalid_parts(store, location, f, &collected).await?);
        }
        problems.extend(schema::needed_by_live_readers(store, location, f).await?);
    }
    let name = &w.options.name;
    let present = base.first_level_keys(collected.objects.keys().chain(collected.tombstones.keys()));
    let (desired, first) = two_levels(base, &present, name, desired, &mut problems);
    let form = base.expand(|m| first.get(&m.path).cloned().unwrap_or_default());
    let desired = &desired;
    let Some(decl) = form.writers.get(name) else {
        problems.push(Problem::new(SCHEMA_KEY, format!("the schema declares no writer {name}")));
        return Err(WriteError::Refused(problems));
    };
    let hmac_key = match &w.options.hmac_key_env {
        Some(var) => Some(crate::secret::hmac_key_from_env(var).map_err(|e| WriteError::Other(e.to_string()))?),
        None => None,
    };

    let mut sealed = BTreeMap::new();
    for (path, want) in desired {
        let Some(mount) = form.mount(path) else {
            problems.push(Problem::new(path, "no such mount in the schema"));
            continue;
        };
        if &mount.writer != name {
            problems.push(Problem::new(path, format!("this mount is written by {}, not {name}", mount.writer)));
            continue;
        }
        let recipients = form.recipients.get(path).cloned().unwrap_or_default();
        let old = get_at(&raw, path);
        let want = match (mount.kind, want) {
            (MountKind::Single, Desired::Single(v)) => {
                let mut v = v.clone();
                if let Some(v) = v.as_mut() {
                    seal::seal_tree(&mount.field, v, old, &recipients, hmac_key.as_deref(), &format!("{path}.json"), &mut problems);
                }
                validate_field(&mount.field, v.as_ref(), &format!("{path}.json"), &mut problems);
                Desired::Single(v)
            }
            (MountKind::Map, Desired::Map(entries)) => {
                let mut out = BTreeMap::new();
                for (entry, v) in entries {
                    let key = format!("{path}/{entry}.json");
                    if entry.is_empty() || entry.contains('/') || entry == crate::resolve::BASE_KEY {
                        problems.push(Problem::new(&key, "an entry's name is non-empty, holds no '/' and is not _base"));
                        continue;
                    }
                    let mut v = v.clone();
                    seal::seal_tree(
                        &mount.field,
                        &mut v,
                        old.and_then(|o| o.get(entry)),
                        &recipients,
                        hmac_key.as_deref(),
                        &key,
                        &mut problems,
                    );
                    validate_field(&mount.field, Some(&v), &key, &mut problems);
                    out.insert(entry.clone(), v);
                }
                Desired::Map(out)
            }
            _ => {
                problems.push(Problem::new(path, "a single mount takes a value, a map mount its entries"));
                continue;
            }
        };
        sealed.insert(path.clone(), (mount, want));
    }
    let new_whole = whole(base, &raw, &sealed);
    before::dangling_narrowing(&form, &new_whole, &sealed, &mut problems);
    let old_whole = whole(base, &raw, &BTreeMap::new());
    before::dangling_left(base, &old_whole, &new_whole, &sealed, &mut problems);
    let mut referenced = BTreeSet::new();
    for config in [&old_whole, &new_whole] {
        references(base, config, &mut referenced);
    }
    // A tombstone holds a key of the listing page until it is deleted.
    let own = |k: &&String| form.mount_of_key(k).is_some_and(|(m, _)| &m.writer == name) || is_own_base(&form, k, name);
    let own_now = collected.objects.keys().chain(collected.tombstones.keys()).filter(own).count();
    let mut changes = Changes::new(location, &form, &collected, &raw, referenced.clone());
    for (mount, want) in sealed.values() {
        changes.mount(store, mount, want).await?;
    }
    if own_now + changes.created() >= decl.budget as usize {
        changes = Changes::new(location, &form, &collected, &raw, referenced);
        changes.compact_unbounded = true;
        for (mount, want) in sealed.values() {
            changes.mount(store, mount, want).await?;
        }
    }
    changes.empty_targets_first(&mut problems);
    changes.invalid_puts(&mut problems);
    if !problems.is_empty() {
        // A desired part that does not validate is named again by the check of the puts.
        let mut seen = BTreeSet::new();
        problems.retain(|p| seen.insert(p.to_string()));
        return Err(WriteError::Refused(problems));
    }
    changes.drop_tombstones(collected.tombstones.keys().filter(own));
    let mixed: Vec<&Change> = changes.list.iter().filter(|c| c.phase() == Some(Phase::Mixed)).collect();
    if mixed.len() > 1 {
        let named =
            mixed.iter().map(|c| Problem::new(&c.key, format!("{}: a second mixed write; apply the changes one by one", c.what))).collect();
        return Err(WriteError::Refused(named));
    }
    let only_narrowing = changes.list.iter().all(|c| c.narrowing);

    if let (Some(Source::Compiled(compiled)), Some(stored)) = (source, &stored)
        && compiled.name() != stored.name()
    {
        let stale = Problem::new(
            SCHEMA_KEY,
            format!(
                "the writer's KCL schema {} is not the stored one {}: push it before a widening or a mixed write",
                compiled.name(),
                stored.name()
            ),
        );
        if !only_narrowing {
            return Err(WriteError::Refused(vec![stale]));
        }
        warnings.push(stale);
    }

    if let Some(pattern) = base.pattern.as_ref().filter(|_| !base.writers.contains_key(name)) {
        let writers: BTreeSet<&String> =
            base.mounts.iter().filter(|m| m.writer == pattern.writer()).flat_map(|m| present.get(&m.path).into_iter().flatten()).collect();
        if !writers.contains(name) && writers.len() >= pattern.max_writers as usize && changes.created() > 0 {
            return Err(WriteError::Refused(vec![Problem::new(
                pattern.writer(),
                format!("the pattern {} holds {} writers, as many as it admits", pattern.writer(), writers.len()),
            )]));
        }
    }
    let peak = own_now + changes.created();
    if peak > decl.budget as usize {
        return Err(WriteError::Refused(vec![Problem::new(
            name.to_string(),
            format!("the plan holds up to {peak} keys under conf/, past the writer's budget of {}", decl.budget),
        )]));
    }

    if let Some(check) = check {
        for p in check(&new_whole) {
            // A problem naming no part of another writer is this writer's: a module that does not open is.
            let other = form.mount_of_key(&p.path).map(|(m, _)| &m.writer).or_else(|| form.mount(&p.path).map(|m| &m.writer));
            let own = other.is_none_or(|w| w == name);
            if own && !only_narrowing {
                problems.push(p);
            } else {
                warnings.push(p);
            }
        }
        if !problems.is_empty() {
            return Err(WriteError::Refused(problems));
        }
    }

    let (mut writes, etags, mut compacted) = changes.into_writes();
    // Every map mount of the writer, its base deleted included: the packs its kept versions named outlive it.
    for mount in form.mounts.iter().filter(|m| &m.writer == name && m.kind == MountKind::Map) {
        if !compacted.contains(&mount.path) {
            compacted.push(mount.path.clone());
        }
    }
    let schema_etag = collected.objects.get(SCHEMA_KEY).map(|f| f.etag.clone());
    if let Some(f) = pushed {
        let from = stored.as_ref().map_or("none".to_string(), |s| s.name()[..12].to_string());
        let what = format!("schema {from} -> {}", &f.name()[..12]);
        let key = format!("{}{SCHEMA_KEY}", location.conf());
        writes.insert(0, Write { phase: Phase::Schema, key, op: Op::Schema(Box::new(f.clone())), what });
    }
    Ok(Plan { writes, etags, warnings, schema_etag, form, location: location.clone(), compacted })
}

fn is_own_base(form: &ReaderForm, key: &str, name: &str) -> bool {
    form.mounts.iter().any(|m| m.kind == MountKind::Map && m.writer == name && key == super::compact::base_key(m))
}

pub fn get_at<'v>(root: &'v Value, path: &str) -> Option<&'v Value> {
    path.split('/').try_fold(root, |node, s| node.get(s))
}

/// The desired values of the mounts of two levels, one map mount per key of their first level, with the
/// keys of each mount after the plan.
fn two_levels(
    stored: &ReaderForm,
    present: &BTreeMap<String, BTreeSet<String>>,
    name: &str,
    desired: &BTreeMap<String, Desired>,
    problems: &mut Vec<Problem>,
) -> (BTreeMap<String, Desired>, BTreeMap<String, BTreeSet<String>>) {
    let pattern_writer = stored.pattern.as_ref().map(Pattern::writer);
    let by_pattern = |m: &Mount| pattern_writer.as_deref() == Some(m.writer.as_str());
    let mut first = present.clone();
    if !stored.writers.contains_key(name) {
        for mount in stored.mounts.iter().filter(|m| by_pattern(m)) {
            first.entry(mount.path.clone()).or_default().insert(name.to_string());
        }
    }
    let mut out = BTreeMap::new();
    for (path, want) in desired {
        let mount = match stored.mount(path) {
            Some(m) if m.depth == 2 => m,
            _ => {
                out.insert(path.clone(), want.clone());
                continue;
            }
        };
        let Desired::Map(keys) = want else {
            problems.push(Problem::new(path, "a mount of two levels takes its entries by key"));
            continue;
        };
        for (key, entries) in keys {
            let at = format!("{path}/{key}");
            if key.is_empty() || key.contains('/') || key == crate::resolve::BASE_KEY {
                problems.push(Problem::new(&at, "a key is non-empty, holds no '/' and is not _base"));
                continue;
            }
            if by_pattern(mount) && stored.writers.contains_key(key) {
                problems.push(Problem::new(&at, format!("the key {key} names a fixed writer of the schema")));
                continue;
            }
            let Some(entries) = entries.as_object() else {
                problems.push(Problem::new(&at, "a key of a mount of two levels holds its entries by name"));
                continue;
            };
            first.entry(path.clone()).or_default().insert(key.clone());
            out.insert(at, Desired::Map(entries.iter().map(|(k, v)| (k.clone(), v.clone())).collect()));
        }
        // A key the writer owns and leaves out has its entries deleted.
        let owned: Vec<String> = match &mount.writer {
            w if w == name => first.get(path).into_iter().flatten().cloned().collect(),
            _ if by_pattern(mount) && !stored.writers.contains_key(name) => vec![name.to_string()],
            _ => Vec::new(),
        };
        for key in owned.into_iter().filter(|k| !keys.contains_key(k)) {
            out.insert(format!("{path}/{key}"), Desired::Map(BTreeMap::new()));
        }
    }
    (out, first)
}

pub(super) fn collected_has(collected: &Collected, key: &str) -> Option<String> {
    collected.objects.get(key).or_else(|| collected.tombstones.get(key)).map(|f| f.etag.clone())
}
