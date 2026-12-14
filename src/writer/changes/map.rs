// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The changes of a map mount: its entry objects, its packs and its base, compacted when due.

use super::{Change, Changes};
use crate::form::Mount;
use crate::part::Envelope;
use crate::store::Store;
use crate::writer::WriteError;
use crate::writer::compact;
use crate::writer::diff::{Effect, diff};
use crate::writer::helpers::{entry_of, phase_of, same};
use crate::writer::plan::{Op, Phase, Write, get_at};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

impl Changes<'_> {
    pub(super) async fn map<S: Store + ?Sized>(
        &mut self,
        store: &S,
        mount: &Mount,
        want: &BTreeMap<String, Value>,
    ) -> Result<(), WriteError> {
        let empty = Map::new();
        let old_map = get_at(self.raw, &mount.path).and_then(Value::as_object).unwrap_or(&empty).clone();
        let prefix = format!("{}/", mount.path);
        let base_key = compact::base_key(mount);
        let objects: BTreeSet<String> = self
            .collected
            .objects
            .keys()
            .filter(|k| k.starts_with(&prefix) && **k != base_key)
            .filter_map(|k| k.strip_prefix(&prefix)?.strip_suffix(".json").map(str::to_string))
            .collect();
        let packed = compact::packed(store, self.location, mount, self.collected).await?;

        let names: BTreeSet<&String> = old_map.keys().chain(want.keys()).collect();
        let mut parts = Vec::new();
        let mut drops = Vec::new();
        for entry in names {
            let (old, new) = (old_map.get(entry), want.get(entry));
            let key = format!("{prefix}{entry}.json");
            if self.unchanged(&key, packed.get(entry), new) {
                continue;
            }
            if new.is_none() && packed.contains_key(entry) {
                let effect = if self.unreferenced(mount, &key) {
                    Effect::none()
                } else {
                    diff(&mount.field, old, None, &self.pols, &mount.path, &mut Vec::new())
                };
                drops.push((entry.clone(), effect));
            } else if new.is_some() || objects.contains(entry) {
                parts.push(self.part(mount, &key, old.cloned(), new.cloned(), objects.contains(entry) || packed.contains_key(entry)));
            }
        }
        let deleted: usize = parts.iter().filter(|c| matches!(c.part, Some((_, _, None)))).count();
        let created = parts.iter().filter(|c| !objects.contains(entry_of(&c.key, &prefix))).count();
        // Objects a compaction left while too young to delete: the packs hold them the same, and the plan
        // keeps them.
        let dups: BTreeSet<String> = objects
            .iter()
            .filter(|e| {
                let listed = self.collected.objects.get(&format!("{prefix}{e}.json")).and_then(|f| Envelope::parse(&f.body));
                listed.is_some_and(|l| same(packed.get(e.as_str()), Some(&l.value)) && same(want.get(e.as_str()), Some(&l.value)))
            })
            .cloned()
            .collect();
        let outstanding = objects.len() - dups.len() + created - deleted;
        let due = match mount.compact_after {
            Some(n) => outstanding > n as usize,
            None => self.compact_unbounded && outstanding > 0,
        };
        let final_map: Map<String, Value> = want.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

        // A change written twice, its meet then its new value, takes both phases.
        let phases: BTreeSet<Phase> =
            parts.iter().flat_map(|c| c.writes.iter().map(|w| w.phase)).chain(drops.iter().map(|(_, e)| phase_of(*e))).collect();
        let narrowing = parts.iter().all(|c| c.narrowing) && drops.iter().all(|(_, e)| e.narrows && !e.widens && !e.unordered);
        let one_phase = match (phases.contains(&Phase::Mixed), phases.contains(&Phase::Narrow), phases.contains(&Phase::Widen)) {
            (false, _, false) => Some(Phase::Narrow),
            (false, false, true) => Some(Phase::Widen),
            _ => None,
        };
        if let (true, Some(phase)) = (due, one_phase) {
            // Every change of the mount goes one way: one base names the whole new value, in that phase, and
            // each entry object then reads the same as its pack.
            let mut writes = self.base_writes(mount, phase, &final_map, "base of every entry");
            writes.extend(objects.iter().map(|e| {
                let key = format!("{prefix}{e}.json");
                match final_map.get(e) {
                    Some(v) if self.unchanged(&key, None, Some(v)) => self.drop(phase, &key, "folded into the pack"),
                    // A drop leaves an object too young to delete, which readers read over the pack.
                    Some(v) => self.write(phase, &key, Some(v), "the pack's value, folded once old enough"),
                    None => self.write(phase, &key, None, "delete"),
                }
            }));
            for (e, v) in final_map.iter().filter(|(e, _)| !old_map.contains_key(*e) && !objects.contains(*e)) {
                self.created_in_pack.insert(format!("{prefix}{e}.json"), (self.list.len(), v.clone()));
            }
            if phase == Phase::Narrow {
                for (e, v) in final_map.iter().filter(|(e, v)| old_map.get(*e) != Some(*v)) {
                    self.folded_narrowing.push((mount.path.clone(), e.clone(), v.clone()));
                }
            }
            self.list.push(Change {
                key: base_key,
                what: format!("{} entries in one pack", final_map.len()),
                writes,
                part: None,
                narrowing,
            });
            self.compacted.push(mount.path.clone());
            return Ok(());
        }
        let written: BTreeSet<String> =
            parts.iter().filter(|c| matches!(c.part, Some((_, _, Some(_))))).map(|c| entry_of(&c.key, &prefix).to_string()).collect();
        let removed: BTreeSet<String> = parts
            .iter()
            .filter(|c| matches!(c.part, Some((_, _, None))))
            .map(|c| entry_of(&c.key, &prefix).to_string())
            .chain(drops.iter().map(|(e, _)| e.clone()))
            .collect();
        self.list.extend(parts);
        if !drops.is_empty() {
            let effect = drops.iter().fold(Effect::none(), |mut a, (_, e)| {
                a.narrows |= e.narrows;
                a.widens |= e.widens;
                a.unordered |= e.unordered;
                a
            });
            let phase = phase_of(effect);
            let mut kept = packed.clone();
            for (entry, _) in &drops {
                kept.remove(entry);
            }
            let names: Vec<&str> = drops.iter().map(|(e, _)| e.as_str()).collect();
            let mut writes = self.base_writes(mount, phase, &kept, &format!("drops {}", names.join(", ")));
            writes.extend(
                drops
                    .iter()
                    .filter(|(e, _)| objects.contains(e))
                    .map(|(e, _)| self.write(phase, &format!("{prefix}{e}.json"), None, "delete")),
            );
            let narrowing = effect.narrows && !effect.widens && !effect.unordered;
            self.list.push(Change { key: base_key, what: format!("drops {}", names.join(", ")), writes, part: None, narrowing });
            self.compacted.push(mount.path.clone());
        }
        if due {
            let mut folds = self.base_writes(mount, Phase::Fold, &final_map, "fold");
            for e in objects.union(&written).filter(|e| !removed.contains(*e)) {
                folds.push(self.drop(Phase::Fold, &format!("{prefix}{e}.json"), "folded into the pack"));
            }
            self.folds.extend(folds);
            if !self.compacted.contains(&mount.path) {
                self.compacted.push(mount.path.clone());
            }
        } else {
            let left: Vec<Write> =
                dups.iter().map(|e| self.drop(Phase::Fold, &format!("{prefix}{e}.json"), "already in the pack")).collect();
            self.folds.extend(left);
        }
        Ok(())
    }

    fn base_writes(&self, mount: &Mount, phase: Phase, entries: &Map<String, Value>, what: &str) -> Vec<Write> {
        if entries.is_empty() {
            let key = compact::base_key(mount);
            return match self.collected.objects.contains_key(&key) {
                true => vec![self.write(phase, &key, None, "delete: no entry left")],
                false => Vec::new(),
            };
        }
        let (name, bytes) = compact::pack(entries);
        vec![
            Write {
                phase,
                key: compact::pack_key(self.location, mount, &name),
                op: Op::Pack(bytes),
                what: format!("pack of {} entries", entries.len()),
            },
            Write { phase, key: self.full(&compact::base_key(mount)), op: Op::Put(compact::base_body(&[name])), what: what.to_string() },
        ]
    }
}
