// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Resolving a collected state into the configuration a reader runs: parts validated under the stored
//! schema, read back through their history when invalid, resolved on the restrictive side when nothing
//! can be read, references checked, packs read, and the value projected onto the reader's own schema.

mod left_out;
mod project;
mod refs;

pub(crate) use left_out::configuration_hash;
pub use project::offline;
#[cfg(feature = "writer")]
pub(crate) use refs::drop_refs;
pub use refs::{Dangling, dangling};

use crate::canon;
use crate::collect::{Collected, Fetched};
use crate::form::{Mount, MountKind, Polarities, Problem, ReaderForm, SCHEMA_KEY, SchemaObject};
use crate::part::{Envelope, Tombstone};
use crate::store::{Get, Store, StoreError};
use left_out::leave_out;
use project::{check_part, check_value, insert_at, project_mounts};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const BASE_KEY: &str = "_base";

/// Why a part, a field or a reference was resolved on the restrictive side, or read from history.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Resolution {
    /// The key under `conf/`, or a mount path.
    pub at: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    /// Every mount as the stored schema reads it, before the reader's schema: what a local copy keeps.
    pub raw: Value,
    /// The configuration in the reader's schema, secrets sealed, secret mounts the reader lacks left out.
    pub value: Value,
    /// The hash of the configuration, secret mounts included as their ciphertexts.
    pub hash: String,
    pub state: String,
    pub schema: String,
    pub form: ReaderForm,
    /// Parts, fields and references resolved on the restrictive side.
    pub restrictive: Vec<Resolution>,
    /// The parts of `keep_last` mounts that resolved on the restrictive side: a reader runs no state
    /// that holds one.
    pub refused: Vec<Resolution>,
    /// The parts of `program` mounts that resolved on the restrictive side: left out of the
    /// configuration, for its program to refuse.
    pub left_out: Vec<Resolution>,
    /// Parts read from an older version.
    pub from_history: Vec<Resolution>,
    /// The store's version id of each part and base the configuration was read from, by its key under
    /// `conf/`: the listed version, or the older one read back.
    pub versions: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResolveError {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A pack named by the base is gone: the base moved on since the listing.
    #[error("a pack the base names is gone, list again")]
    Relist,
    #[error("the schema object does not parse: {0}")]
    Schema(Problem),
}

/// Packs a reader got, by name.
pub type PackCache = BTreeMap<String, Vec<u8>>;

pub struct Resolver<'a, S: Store + ?Sized> {
    pub store: &'a S,
    /// `<root>/conf/`
    pub conf: &'a str,
    /// `<root>/blobs/`
    pub blobs: &'a str,
    /// The schema the reader's code was compiled for, none to read the stored one as it is.
    pub compiled: Option<&'a ReaderForm>,
    /// The identity a reader decrypts its secret mounts with, none for a reader that holds none.
    pub identity: Option<&'a age::pq::Identity>,
}

enum Read {
    /// The value, and the version it was read from.
    Value(Value, Option<String>),
    Restrictive(String),
}

enum Check {
    Ok(Value),
    Restrictive(String),
    Invalid(String),
}

struct Ctx<'a> {
    form: &'a ReaderForm,
    /// The map mounts of two levels of the schema the reader reads in, `{}` before any key.
    roots: Vec<String>,
    pols: Polarities,
    compiled: Option<&'a ReaderForm>,
    compiled_pols: Option<Polarities>,
    identity: Option<&'a age::pq::Identity>,
}

impl<'a, S: Store + ?Sized> Resolver<'a, S> {
    pub async fn resolve(&self, collected: &Collected, packs: &mut PackCache) -> Result<Resolved, ResolveError> {
        let schema_obj = collected.objects.get(SCHEMA_KEY).expect("collect returns a state with its schema");
        let schema = SchemaObject::parse(&schema_obj.body).map_err(ResolveError::Schema)?;
        let stored = schema.form;
        let form = stored.expand_on(collected.objects.keys());
        let compiled = self.compiled.map(|c| c.expand_on(collected.objects.keys()));
        let ctx = Ctx {
            pols: form.polarities(),
            form: &form,
            roots: self.compiled.unwrap_or(&stored).two_level_paths().map(str::to_string).collect(),
            compiled: compiled.as_ref(),
            compiled_pols: compiled.as_ref().map(ReaderForm::polarities),
            identity: self.identity,
        };
        let mut restrictive = Vec::new();
        let mut refused = Vec::new();
        let mut from_history = Vec::new();
        let mut versions = BTreeMap::new();
        let mut mounts: BTreeMap<String, Value> = BTreeMap::new();

        for key in collected.objects.keys() {
            if key == SCHEMA_KEY {
                continue;
            }
            let known = ctx.form.mount_of_key(key).is_some()
                || ctx.form.mounts.iter().any(|m| m.kind == MountKind::Map && key == &format!("{}/{BASE_KEY}.json", m.path));
            if !known {
                restrictive.push(Resolution { at: key.clone(), reason: "no mount of the schema takes this key: read as absent".into() });
            }
        }

        for mount in &form.mounts {
            let value = match mount.kind {
                MountKind::Single => {
                    let key = format!("{}.json", mount.path);
                    match collected.objects.get(&key) {
                        Some(listed) => match self.read_part(&ctx, mount, &key, listed, &mut from_history).await? {
                            Read::Value(v, version) => {
                                versions.extend(version.map(|id| (key, id)));
                                v
                            }
                            Read::Restrictive(reason) => {
                                refused.push(Resolution { at: key, reason });
                                mount.empty.clone()
                            }
                        },
                        None if !mount.field.required => mount.empty.clone(),
                        None => {
                            refused.push(Resolution { at: key, reason: "a required part is not written".into() });
                            mount.empty.clone()
                        }
                    }
                }
                MountKind::Map => {
                    let (entries, read) = self.read_map(&ctx, mount, collected, packs, &mut refused, &mut from_history).await?;
                    versions.extend(read);
                    Value::Object(entries)
                }
            };
            mounts.insert(mount.path.clone(), value);
        }

        self.resolve_refs(&ctx, &mut mounts, &mut restrictive, &mut refused, &mut versions).await?;
        let left_out = leave_out(&form, &mut mounts, &mut refused, &mut versions);

        let mut raw = Map::new();
        for path in stored.two_level_paths() {
            insert_at(&mut raw, path, Value::Object(Map::new()));
        }
        for (path, v) in &mounts {
            insert_at(&mut raw, path, v.clone());
        }
        let (value, hashed) = project_mounts(&ctx, mounts, &mut refused);
        let hash = configuration_hash(&hashed, &left_out);
        Ok(Resolved {
            raw: Value::Object(raw),
            value,
            hash,
            state: collected.state.clone(),
            schema: stored.name(),
            form: stored.clone(),
            restrictive,
            refused,
            left_out,
            from_history,
            versions,
        })
    }

    /// A part as listed, else from its history; the restrictive side when no version can be read.
    async fn read_part(
        &self,
        ctx: &Ctx<'_>,
        mount: &Mount,
        key: &str,
        listed: &Fetched,
        from_history: &mut Vec<Resolution>,
    ) -> Result<Read, ResolveError> {
        let first = check_part(ctx, mount, &listed.body);
        let reason = match first {
            Check::Ok(v) => return Ok(Read::Value(v, listed.version_id.clone())),
            Check::Restrictive(reason) => return Ok(Read::Restrictive(reason)),
            Check::Invalid(reason) => reason,
        };
        let full = format!("{}{key}", self.conf);
        let versions = self.store.versions(&full).await?;
        let Some(at) = versions.iter().position(|v| !v.delete_marker && v.etag == listed.etag) else {
            return Ok(Read::Restrictive(format!("{reason}; the listed version is not in the history")));
        };
        for version in versions.iter().skip(at + 1).take(ctx.form.noncurrent_versions as usize) {
            if version.delete_marker {
                break;
            }
            let object = match self.store.get(&full, Get::Version(version.version_id.clone())).await {
                Ok(o) => o,
                Err(StoreError::NotFound) => continue,
                Err(e) => return Err(e.into()),
            };
            // A tombstone deletes as a marker does (ng20yfxt4.a): past it runs a part its writer deleted.
            if Tombstone::is(&object.body) {
                break;
            }
            match check_part(ctx, mount, &object.body) {
                Check::Ok(v) => {
                    from_history.push(Resolution { at: key.to_string(), reason: format!("{reason}: read version {}", version.version_id) });
                    return Ok(Read::Value(v, Some(version.version_id.clone())));
                }
                Check::Restrictive(r) => return Ok(Read::Restrictive(r)),
                Check::Invalid(_) => {}
            }
        }
        Ok(Read::Restrictive(format!("{reason}; no kept version validates")))
    }

    async fn read_map(
        &self,
        ctx: &Ctx<'_>,
        mount: &Mount,
        collected: &Collected,
        packs: &mut PackCache,
        refused: &mut Vec<Resolution>,
        from_history: &mut Vec<Resolution>,
    ) -> Result<(Map<String, Value>, BTreeMap<String, String>), ResolveError> {
        let mut entries = Map::new();
        let mut versions = BTreeMap::new();
        let base_key = format!("{}/{BASE_KEY}.json", mount.path);
        if let Some(listed) = collected.objects.get(&base_key) {
            match self.read_base(ctx, mount, &base_key, listed, packs, from_history).await? {
                Some((base, version)) => {
                    entries = base;
                    versions.extend(version.map(|id| (base_key.clone(), id)));
                }
                None => refused.push(Resolution { at: base_key.clone(), reason: "no kept version of the base can be read".into() }),
            }
        }
        let prefix = format!("{}/", mount.path);
        for (key, listed) in collected.objects.range(prefix.clone()..) {
            if !key.starts_with(&prefix) {
                break;
            }
            let Some((m, Some(entry))) = ctx.form.mount_of_key(key) else { continue };
            if m.path != mount.path || entry == BASE_KEY {
                continue;
            }
            match self.read_part(ctx, mount, key, listed, from_history).await? {
                Read::Value(v, version) => {
                    versions.extend(version.map(|id| (key.clone(), id)));
                    entries.insert(entry, v);
                }
                Read::Restrictive(reason) => refused.push(Resolution { at: key.clone(), reason }),
            }
        }
        Ok((entries, versions))
    }

    /// The entries of a base's packs, the base read back through its history when it cannot be read.
    async fn read_base(
        &self,
        ctx: &Ctx<'_>,
        mount: &Mount,
        key: &str,
        listed: &Fetched,
        packs: &mut PackCache,
        from_history: &mut Vec<Resolution>,
    ) -> Result<Option<(Map<String, Value>, Option<String>)>, ResolveError> {
        if let Some(entries) = self.base_entries(ctx, mount, &listed.body, packs).await? {
            return Ok(Some((entries, listed.version_id.clone())));
        }
        let full = format!("{}{key}", self.conf);
        let versions = self.store.versions(&full).await?;
        let Some(at) = versions.iter().position(|v| !v.delete_marker && v.etag == listed.etag) else { return Ok(None) };
        for version in versions.iter().skip(at + 1).take(ctx.form.noncurrent_versions as usize) {
            if version.delete_marker {
                break;
            }
            let Ok(object) = self.store.get(&full, Get::Version(version.version_id.clone())).await else { continue };
            if let Some(entries) = self.base_entries(ctx, mount, &object.body, packs).await? {
                from_history.push(Resolution { at: key.to_string(), reason: format!("the base read from version {}", version.version_id) });
                return Ok(Some((entries, Some(version.version_id.clone()))));
            }
        }
        Ok(None)
    }

    async fn base_entries(
        &self,
        ctx: &Ctx<'_>,
        mount: &Mount,
        body: &[u8],
        packs: &mut PackCache,
    ) -> Result<Option<Map<String, Value>>, ResolveError> {
        let Some(envelope) = Envelope::parse(body) else { return Ok(None) };
        let Some(names) = envelope.value.get("packs").and_then(Value::as_array) else { return Ok(None) };
        let mut entries = Map::new();
        for name in names {
            let Some(name) = name.as_str() else { return Ok(None) };
            let bytes = match packs.get(name) {
                Some(b) => b.clone(),
                None => match self.store.get(&format!("{}{}/{name}", self.blobs, mount.path), Get::Current).await {
                    Ok(o) => o.body,
                    Err(StoreError::NotFound) => return Err(ResolveError::Relist),
                    Err(e) => return Err(e.into()),
                },
            };
            if canon::sha256_hex(&bytes) != name {
                return Ok(None);
            }
            packs.insert(name.to_string(), bytes.clone());
            let Ok(Value::Object(pack)) = serde_json::from_slice::<Value>(&bytes) else { return Ok(None) };
            for (entry, value) in pack {
                match check_value(ctx, mount, value) {
                    Check::Ok(v) => {
                        entries.insert(entry, v);
                    }
                    _ => return Ok(None),
                }
            }
        }
        Ok(Some(entries))
    }
}
