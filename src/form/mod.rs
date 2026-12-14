// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader form of a schema, what `conf/_schema.json` holds: every mount with its type, polarity,
//! empty and most restrictive value, the writers' key budgets and the secret recipients.

mod field;
mod polarity;
mod restrictive;
#[cfg(test)]
pub(crate) mod tests;
mod validate;

pub use field::{Field, Order, Polarity, Type};
pub use polarity::{FieldPath, Polarities};
pub use restrictive::Restrictive;
pub use validate::{validate_field, validate_type};

use crate::canon;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use validate::{check_orders, check_refs, check_secret_polarity, contains_secret, only_secrets};

/// The key of the schema under `conf/`.
pub const SCHEMA_KEY: &str = "_schema.json";
/// One listing page.
pub const PAGE_KEYS: u32 = 1000;

/// What `conf/_schema.json` holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaObject {
    pub form: ReaderForm,
    /// The name of the schema this one replaced, none for the first.
    pub previous: Option<String>,
    /// Drawn for each write, so a schema written back gets an ETag of its own.
    pub nonce: String,
}

impl SchemaObject {
    pub fn parse(bytes: &[u8]) -> Result<Self, Problem> {
        serde_json::from_slice(bytes).map_err(|e| Problem::new(SCHEMA_KEY, format!("not a schema object: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderForm {
    /// The noncurrent versions of each part a reader reads back through, and the lifecycle keeps.
    pub noncurrent_versions: u32,
    /// The fixed writers, by name.
    pub writers: BTreeMap<String, WriterDecl>,
    /// The writer pattern the mounts written `{<placeholder>}` share, a schema having one at most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<Pattern>,
    pub mounts: Vec<Mount>,
    /// Age recipients of each secret mount, by mount path.
    #[serde(default)]
    pub recipients: BTreeMap<String, Vec<String>>,
}

/// A writer per key of the first level of the mounts that name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    /// The placeholder, without its braces.
    pub placeholder: String,
    /// The keys of `conf/` each of its writers may hold.
    pub budget: u32,
    /// The writers it admits.
    pub max_writers: u32,
}

impl Pattern {
    /// How a mount names this pattern as its writer.
    pub fn writer(&self) -> String {
        format!("{{{}}}", self.placeholder)
    }

    /// The keys of `conf/` the pattern reserves of the page.
    pub fn reserved(&self) -> u64 {
        u64::from(self.budget) * u64::from(self.max_writers)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriterDecl {
    /// The keys of `conf/` this writer's mounts may hold.
    pub budget: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountKind {
    /// One part at `conf/<path>.json`.
    Single,
    /// One part per entry at `conf/<path>/<entry>.json`, and packs named by `conf/<path>/_base.json`.
    Map,
}

fn one() -> u8 {
    1
}

fn is_one(depth: &u8) -> bool {
    *depth == 1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub path: String,
    pub kind: MountKind,
    /// The levels of a map mount: 2 for a map of maps, one part per entry of the second level.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub depth: u8,
    /// A fixed writer's name, or a pattern's `{<placeholder>}`.
    pub writer: String,
    #[serde(flatten)]
    pub field: Field,
    #[serde(default)]
    pub secret: bool,
    /// What an unwritten optional part reads as.
    pub empty: Value,
    pub restrictive: Restrictive,
    /// A map mount is compacted once it holds more entry objects than this.
    #[serde(default)]
    pub compact_after: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {reason}")]
pub struct Problem {
    pub path: String,
    pub reason: String,
}

impl Problem {
    pub fn new(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self { path: path.into(), reason: reason.into() }
    }
}

impl ReaderForm {
    pub fn parse(bytes: &[u8]) -> Result<Self, Problem> {
        let form: ReaderForm = serde_json::from_slice(bytes).map_err(|e| Problem::new(SCHEMA_KEY, format!("not a reader form: {e}")))?;
        Ok(form)
    }

    /// The canonical JSON of the form.
    pub fn canonical(&self) -> Vec<u8> {
        canon::to_vec(&serde_json::to_value(self).expect("a form serialises"))
    }

    /// The schema's name: the sha256 of its canonical reader form.
    pub fn name(&self) -> String {
        canon::sha256_hex(&self.canonical())
    }

    pub fn mount(&self, path: &str) -> Option<&Mount> {
        self.mounts.iter().find(|m| m.path == path)
    }

    /// The mount a key of `conf/` belongs to, with the entry name for a map mount.
    pub fn mount_of_key(&self, key: &str) -> Option<(&Mount, Option<String>)> {
        let stem = key.strip_suffix(".json")?;
        for mount in &self.mounts {
            match mount.kind {
                MountKind::Single if stem == mount.path => return Some((mount, None)),
                MountKind::Map => {
                    if let Some(entry) = stem.strip_prefix(&format!("{}/", mount.path))
                        && entry.split('/').count() == usize::from(mount.depth)
                        && entry.split('/').all(|s| !s.is_empty())
                    {
                        return Some((mount, Some(entry.to_string())));
                    }
                }
                MountKind::Single => {}
            }
        }
        None
    }

    /// The checks a schema passes before it is written.
    pub fn check(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let paths: Vec<&str> = self.mounts.iter().map(|m| m.path.as_str()).collect();
        let mut seen = BTreeSet::new();
        let pattern_writer = self.pattern.as_ref().map(Pattern::writer);
        for mount in &self.mounts {
            let p = mount.path.as_str();
            if !seen.insert(p) {
                problems.push(Problem::new(p, "mount declared twice"));
            }
            if p.is_empty() || p.starts_with('/') || p.ends_with('/') || p.split('/').any(|s| s.is_empty() || s.starts_with('_')) {
                problems.push(Problem::new(p, "a mount path is non-empty segments separated by '/', none starting with '_'"));
            }
            for other in &paths {
                if *other != p && other.starts_with(&format!("{p}/")) {
                    problems.push(Problem::new(p, format!("mount nests {other}")));
                }
            }
            let by_pattern = pattern_writer.as_deref() == Some(mount.writer.as_str());
            if !self.writers.contains_key(&mount.writer) && !by_pattern {
                problems.push(Problem::new(p, format!("writer {} is not declared", mount.writer)));
            }
            match (mount.kind, mount.depth) {
                (MountKind::Map, 1 | 2) | (MountKind::Single, 1) => {}
                _ => problems.push(Problem::new(p, "a map mount has one or two levels, a single mount one")),
            }
            if by_pattern && mount.depth != 2 {
                problems.push(Problem::new(p, "a mount of a writer pattern is a map of two levels"));
            }
            if mount.kind == MountKind::Map && mount.field.required {
                problems.push(Problem::new(p, "a map mount is never required: its empty value is no entry"));
            }
            if mount.secret != contains_secret(&mount.field.ty) || (mount.secret && !only_secrets(&mount.field.ty)) {
                problems.push(Problem::new(p, "a mount that holds a secret holds secrets alone, and is marked secret"));
            }
            if mount.secret && self.recipients.get(p).is_none_or(|r| r.is_empty()) {
                problems.push(Problem::new(p, "a secret mount lists its recipients"));
            }
            match mount.kind {
                MountKind::Map if mount.empty != Value::Object(serde_json::Map::new()) => {
                    problems.push(Problem::new(p, "a map mount's empty value is no entry, {}"));
                }
                MountKind::Single if !mount.secret => {
                    let mut sub = Vec::new();
                    let empty = Field { required: false, ..mount.field.clone() };
                    validate_field(&empty, Some(&mount.empty), &format!("{p}#empty"), &mut sub);
                    problems.extend(sub);
                }
                _ => {}
            }
            check_refs(&mount.field.ty, self, p, &mut problems);
            check_orders(&mount.field, p, &mut problems);
            check_secret_polarity(&mount.field, p, &mut problems);
        }
        for path in self.recipients.keys() {
            if !self.mount(path).is_some_and(|m| m.secret) {
                problems.push(Problem::new(path, "recipients are for a secret mount"));
            }
        }
        if let Some(pattern) = &self.pattern {
            if self.writers.contains_key(&pattern.placeholder) {
                problems.push(Problem::new(&pattern.placeholder, "a pattern's placeholder names no fixed writer"));
            }
            if pattern.budget == 0 || pattern.max_writers == 0 {
                problems.push(Problem::new(pattern.writer(), "a pattern admits writers, each with a budget"));
            }
        }
        let fixed: u64 = self.writers.values().map(|w| u64::from(w.budget)).sum();
        let reserved = self.pattern.as_ref().map_or(0, Pattern::reserved);
        let total = fixed + reserved;
        if total + 1 > u64::from(PAGE_KEYS) {
            problems.push(Problem::new(SCHEMA_KEY, format!("writers' budgets sum to {total} keys, past {} with {SCHEMA_KEY}", PAGE_KEYS)));
        }
        problems
    }

    /// The form a state is read with: each map mount of two levels becomes one map mount per key of its
    /// first level, `<path>/<key>`, written by that key's writer under a pattern. `keys` gives the keys
    /// of the first level of a mount of two levels.
    pub fn expand(&self, keys: impl Fn(&Mount) -> BTreeSet<String>) -> ReaderForm {
        let mut form = self.clone();
        let pattern_writer = self.pattern.as_ref().map(Pattern::writer);
        form.mounts.clear();
        for mount in &self.mounts {
            if mount.depth != 2 {
                form.mounts.push(mount.clone());
                continue;
            }
            for key in keys(mount) {
                let mut one = mount.clone();
                one.path = format!("{}/{key}", mount.path);
                one.depth = 1;
                if pattern_writer.as_deref() == Some(mount.writer.as_str()) {
                    one.writer = key.clone();
                    let budget = self.pattern.as_ref().map_or(0, |p| p.budget);
                    form.writers.entry(key.clone()).or_insert(WriterDecl { budget });
                }
                if let Some(r) = self.recipients.get(&mount.path) {
                    form.recipients.insert(one.path.clone(), r.clone());
                }
                form.mounts.push(one);
            }
            form.recipients.remove(&mount.path);
        }
        form
    }

    /// The form a state of these keys of `conf/` is read with ([`ReaderForm::expand`]).
    pub fn expand_on<'k>(&self, conf_keys: impl Iterator<Item = &'k String> + Clone) -> ReaderForm {
        let first = self.first_level_keys(conf_keys);
        self.expand(|m| first.get(&m.path).cloned().unwrap_or_default())
    }

    /// The keys of the first level of each map mount of two levels, from keys of `conf/`.
    pub fn first_level_keys<'k>(&self, conf_keys: impl Iterator<Item = &'k String> + Clone) -> BTreeMap<String, BTreeSet<String>> {
        let mut out = BTreeMap::new();
        for mount in self.mounts.iter().filter(|m| m.depth == 2) {
            let prefix = format!("{}/", mount.path);
            let keys: BTreeSet<String> = conf_keys
                .clone()
                .filter_map(|k| k.strip_prefix(&prefix))
                .filter_map(|rest| rest.split_once('/').map(|(key, _)| key.to_string()))
                .filter(|k| !k.is_empty())
                .collect();
            out.insert(mount.path.clone(), keys);
        }
        out
    }

    /// The paths of the map mounts of two levels, which read as `{}` before any key is written.
    pub fn two_level_paths(&self) -> impl Iterator<Item = &str> {
        self.mounts.iter().filter(|m| m.depth == 2).map(|m| m.path.as_str())
    }

    /// The effective polarity of every field, derived along references from each mount.
    pub fn polarities(&self) -> Polarities {
        Polarities::derive(self)
    }
}
