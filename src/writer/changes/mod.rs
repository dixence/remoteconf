// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The change of each part a plan writes, and the phase each of its writes takes by what it does to what
//! the configuration allows.

use super::diff::{Effect, diff, meet};
use super::helpers::{describe, empty_entry, entry_of, names_target, same, valid};
use super::plan::{Op, Phase, Write, collected_has, get_at};
use super::{Desired, WriteError, seal};
use crate::collect::Collected;
use crate::form::{Mount, MountKind, Polarities, Problem, ReaderForm, validate_field};
use crate::location::Location;
use crate::part::Envelope;
use crate::store::Store;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod map;

pub struct Change {
    /// The key under `conf/` of the part, or of the base for a change of a packed mount's base.
    pub key: String,
    pub what: String,
    pub writes: Vec<Write>,
    /// A part's change, as its mount, the value readers read and the value it writes, so an empty target
    /// written first can replan it.
    part: Option<(String, Option<Value>, Option<Value>)>,
    /// Whether every write of the change only narrows what the configuration allows.
    pub narrowing: bool,
}

impl Change {
    /// The phase the change counts in: mixed when any write is, else the widest of its writes.
    pub fn phase(&self) -> Option<Phase> {
        let phases: BTreeSet<Phase> = self.writes.iter().map(|w| w.phase).filter(|p| *p != Phase::Fold).collect();
        if phases.contains(&Phase::Mixed) { Some(Phase::Mixed) } else { phases.last().copied() }
    }
}

pub struct Changes<'a> {
    location: &'a Location,
    form: &'a ReaderForm,
    collected: &'a Collected,
    raw: &'a Value,
    pols: Polarities,
    pub list: Vec<Change>,
    empties: Vec<Write>,
    folds: Vec<Write>,
    compacted: Vec<String>,
    /// Entries a compaction creates in its pack, by key: the index of its change and the entry's value.
    created_in_pack: BTreeMap<String, (usize, Value)>,
    /// Entries a narrowing compaction writes in its pack, as their mount, name and value: their references
    /// name targets as a narrowing write's do.
    folded_narrowing: Vec<(String, String, Value)>,
    /// Entries some reference names, in the old configuration or the new one.
    referenced: BTreeSet<(String, String)>,
    /// Whether the map mounts the schema bounds by no `compact_after` are compacted in this plan.
    pub compact_unbounded: bool,
}

impl<'a> Changes<'a> {
    pub fn new(
        location: &'a Location,
        form: &'a ReaderForm,
        collected: &'a Collected,
        raw: &'a Value,
        referenced: BTreeSet<(String, String)>,
    ) -> Self {
        Self {
            location,
            form,
            collected,
            raw,
            pols: form.polarities(),
            list: Vec::new(),
            empties: Vec::new(),
            folds: Vec::new(),
            compacted: Vec::new(),
            created_in_pack: BTreeMap::new(),
            folded_narrowing: Vec::new(),
            referenced,
            compact_unbounded: false,
        }
    }

    fn full(&self, key: &str) -> String {
        format!("{}{key}", self.location.conf())
    }

    fn write(&self, phase: Phase, key: &str, value: Option<&Value>, what: &str) -> Write {
        let op = match value {
            Some(v) => Op::Put(Envelope::new(v.clone()).to_bytes()),
            None => Op::Delete,
        };
        Write { phase, key: self.full(key), op, what: what.to_string() }
    }

    /// An object the packs hold the same, deleted once old enough ([`Op::Drop`]).
    fn drop(&self, phase: Phase, key: &str, what: &str) -> Write {
        Write { phase, key: self.full(key), op: Op::Drop, what: what.to_string() }
    }

    /// The writes of one part's change, ordered by its effect.
    /// `old` is what readers read now, `new` what the part is to hold, none to delete it.
    fn part(&self, mount: &Mount, key: &str, old: Option<Value>, new: Option<Value>, existed: bool) -> Change {
        // A single mount with no part reads as its empty value.
        let read = match mount.kind {
            MountKind::Single => Some(new.clone().unwrap_or_else(|| mount.empty.clone())),
            MountKind::Map => new.clone(),
        };
        let effect = if self.unreferenced(mount, key) {
            // A map mount that references name takes its sign from them alone: an entry none names, before
            // or after, changes nothing a reader allows.
            Effect::none()
        } else if mount.kind == MountKind::Single && mount.field.required && !existed && !same(read.as_ref(), old.as_ref()) {
            // Readers read the unwritten part as the mount's most restrictive value, which allows the least.
            Effect { widens: true, ..Effect::none() }
        } else {
            diff(&mount.field, old.as_ref(), read.as_ref(), &self.pols, &mount.path, &mut Vec::new())
        };
        let what = describe(existed, new.as_ref());
        let one = |phase| vec![self.write(phase, key, new.as_ref(), &what)];
        let writes = match effect {
            Effect { unordered: true, .. } => one(Phase::Mixed),
            Effect { narrows: true, widens: true, .. } => {
                match meet(&mount.field, old.as_ref(), read.as_ref(), &self.pols, &mount.path, &mut Vec::new()) {
                    Some(m) if valid(&mount.field, m.as_ref()) && same(m.as_ref(), old.as_ref()) => one(Phase::Widen),
                    Some(m) if valid(&mount.field, m.as_ref()) && same(m.as_ref(), read.as_ref()) => one(Phase::Narrow),
                    Some(m) if valid(&mount.field, m.as_ref()) => vec![
                        self.write(Phase::Narrow, key, m.as_ref(), &format!("{what} (1 of 2)")),
                        self.write(Phase::Widen, key, new.as_ref(), &format!("{what} (2 of 2)")),
                    ],
                    _ => one(Phase::Mixed),
                }
            }
            Effect { narrows: true, .. } => one(Phase::Narrow),
            Effect { widens: true, .. } => one(Phase::Widen),
            _ => one(Phase::Narrow),
        };
        let narrowing = effect.narrows && !effect.widens && !effect.unordered;
        Change { key: key.to_string(), what, writes, part: Some((mount.path.clone(), old, new)), narrowing }
    }

    fn unreferenced(&self, mount: &Mount, key: &str) -> bool {
        let prefix = format!("{}/", mount.path);
        mount.kind == MountKind::Map
            && self.form.mounts.iter().any(|m| names_target(&m.field.ty, &mount.path))
            && !self.referenced.contains(&(mount.path.clone(), entry_of(key, &prefix).to_string()))
    }

    pub async fn mount<S: Store + ?Sized>(&mut self, store: &S, mount: &Mount, want: &Desired) -> Result<(), WriteError> {
        match want {
            Desired::Single(new) => {
                let key = format!("{}.json", mount.path);
                if !self.unchanged(&key, None, new.as_ref()) {
                    let old = get_at(self.raw, &mount.path).cloned();
                    let existed = self.collected.objects.contains_key(&key);
                    let change = self.part(mount, &key, old, new.clone(), existed);
                    self.list.push(change);
                }
            }
            Desired::Map(want) => self.map(store, mount, want).await?,
        }
        Ok(())
    }

    /// A target a narrowing write names and the plan creates is first written empty.
    pub fn empty_targets_first(&mut self, problems: &mut Vec<Problem>) {
        let mut named = BTreeSet::new();
        for change in &self.list {
            let Some((mount, _, _)) = &change.part else { continue };
            let Some(field) = self.form.mount(mount).map(|m| &m.field) else { continue };
            for w in change.writes.iter().filter(|w| w.phase == Phase::Narrow) {
                if let Op::Put(body) = &w.op
                    && let Some(e) = Envelope::parse(body)
                {
                    seal::named(field, &e.value, &mut named);
                }
            }
        }
        for (mount, _, value) in &self.folded_narrowing {
            if let Some(m) = self.form.mount(mount) {
                seal::named(&m.field, value, &mut named);
            }
        }
        for (target, entry) in named {
            let Some(mount) = self.form.mount(&target).filter(|m| m.kind == MountKind::Map) else { continue };
            let key = format!("{target}/{entry}.json");
            let at = self.list.iter().position(|c| c.key == key && matches!(&c.part, Some((_, None, Some(_)))));
            let in_pack = self.created_in_pack.get(&key).cloned();
            if at.is_none() && in_pack.is_none() {
                continue;
            }
            let empty = match empty_entry(&mount.field) {
                Ok(v) => v,
                Err(at) => {
                    let field = if at.is_empty() { "the entry".to_string() } else { format!("its required field {at}") };
                    problems.push(Problem::new(
                        &key,
                        format!("a narrowing write names it, so it is written empty first, but {field} has no empty value"),
                    ));
                    continue;
                }
            };
            self.empties.push(self.write(Phase::Narrow, &key, Some(&empty), "created empty first"));
            match (at, in_pack) {
                (Some(at), _) => {
                    let Some((_, _, new)) = self.list[at].part.clone() else { continue };
                    self.list[at] = self.part(mount, &key, Some(empty), new, true);
                }
                // The compaction's pack holds the entry, which readers read under the empty object: the change
                // writes the object its value once its base is written.
                (None, Some((change, value))) => {
                    let phase = self.list[change].writes.first().map_or(Phase::Narrow, |w| w.phase);
                    let write = self.write(phase, &key, Some(&value), "the pack's value over its empty first");
                    self.list[change].writes.push(write);
                }
                (None, None) => {}
            }
        }
    }

    /// Every part the plan writes that does not validate under its mount's type.
    pub fn invalid_puts(&self, problems: &mut Vec<Problem>) {
        for w in self.empties.iter().chain(self.list.iter().flat_map(|c| &c.writes)) {
            let rel = w.key.strip_prefix(&self.location.conf()).unwrap_or(&w.key);
            let base = rel.ends_with(&format!("/{}.json", crate::resolve::BASE_KEY));
            if let (Op::Put(body), Some((mount, _)), false) = (&w.op, self.form.mount_of_key(rel), base) {
                validate_field(&mount.field, Envelope::parse(body).map(|e| e.value).as_ref(), rel, problems);
            }
        }
    }

    /// Whether the part at `key` already holds `new`: its object's value, else the pack's for an entry with no
    /// object. A part read back from history holds what it holds, not what readers read.
    fn unchanged(&self, key: &str, packed: Option<&Value>, new: Option<&Value>) -> bool {
        match self.collected.objects.get(key) {
            Some(listed) => Envelope::parse(&listed.body).is_some_and(|e| same(Some(&e.value), new)),
            None => same(packed, new),
        }
    }

    /// Deletes the tombstones among `own` that no write of the plan replaces, once old enough.
    pub fn drop_tombstones<'k>(&mut self, own: impl Iterator<Item = &'k String>) {
        let written: BTreeSet<String> =
            self.empties.iter().chain(self.list.iter().flat_map(|c| &c.writes)).chain(&self.folds).map(|w| w.key.clone()).collect();
        let drops: Vec<Write> = own.filter(|k| !written.contains(&self.full(k))).map(|k| self.drop(Phase::Fold, k, "tombstone")).collect();
        self.folds.extend(drops);
    }

    /// Keys of `conf/` the plan creates.
    pub fn created(&self) -> usize {
        let mut keys = BTreeSet::new();
        for w in self.empties.iter().chain(self.list.iter().flat_map(|c| &c.writes)).chain(&self.folds) {
            if let Op::Put(_) = w.op {
                let rel = w.key.strip_prefix(&self.location.conf()).unwrap_or(&w.key);
                if collected_has(self.collected, rel).is_none() {
                    keys.insert(rel.to_string());
                }
            }
        }
        keys.len()
    }

    pub fn into_writes(self) -> (Vec<Write>, BTreeMap<String, Option<String>>, Vec<String>) {
        let mut ordered: Vec<Write> = self.list.into_iter().flat_map(|c| c.writes).collect();
        ordered.sort_by_key(|w| w.phase);
        let writes: Vec<Write> = self.empties.into_iter().chain(ordered).chain(self.folds).collect();
        let conf = self.location.conf();
        let etags = writes
            .iter()
            .filter_map(|w| w.key.strip_prefix(&conf))
            .map(|rel| (format!("{conf}{rel}"), collected_has(self.collected, rel)))
            .collect();
        (writes, etags, self.compacted)
    }
}
