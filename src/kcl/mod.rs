// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer's side of a schema written in KCL: the module evaluated by the pinned `kcl` binary
//! ([`KCL_VERSION`], fetched once into the user's cache, or [`KCL_ENV`]), the reader form generated
//! from it, and its checks run on a whole configuration.
//!
//! # The convention
//!
//! A schema is a directory of `.k` files, KCL's main package, of plain KCL: it imports nothing of
//! remoteconf.
//!
//! - `schema Config` is the configuration's root, each of its attributes a mount. A `{str:T}` is a map
//!   mount, one part per entry; any other type a single mount; a `{str:{str:T}}` with `depth=2` or a
//!   writer pattern a map mount of two levels; a `{str:T}` with `whole=True` a single mount.
//!   `name?: T` is optional, `name: T` required; a map mount is never required.
//! - `@info` states what a type cannot, with the keywords of: `polarity`, `order`, `ref`,
//!   `values_polarity`, `values_order` on any attribute; `writer`, `depth`, `whole`, `budget`,
//!   `max_writers`, `compact_after`, `recipients` on a mount; `noncurrent_versions` and `budgets` on
//!   `Config`. Values are KCL literals. An attribute that states no polarity is neutral.
//! - Types: `str`, `int`, `float`, `bool`, a union of string literals (an enum), `[T]` (a set),
//!   `{str:T}`, a schema (an object), and the module's own `schema Secret`, recognised by its name,
//!   which declares the optional `str` attributes `env`, `age`, `recipients` and `hmac`. A secret is
//!   written `Secret {env = "NAME"}`; the store holds it sealed, `{age, recipients, hmac}`.
//! - `check:` blocks are the schema's checks; `option("remoteconf_configuration")` is the whole
//!   configuration they run on, by mount path, a map mount as its entries by name.
//!
//! `tests/kcl/access/schema.k` is the example.

use crate::form::{Field, Mount, MountKind, Order, PAGE_KEYS, Pattern, Polarity, Problem, ReaderForm, Restrictive, Type, WriterDecl};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub type Problems = Vec<Problem>;

const MAIN_PKG: &str = "__main__";
/// The option a schema's checks read the whole configuration from.
pub const CONFIGURATION_OPTION: &str = "remoteconf_configuration";
const PART_OPTION: &str = "remoteconf_part";

/// The reader form of the KCL module in `module_dir`.
pub fn generate(module_dir: &Path) -> Result<ReaderForm, Problems> {
    let module = Module::open(module_dir).map_err(|p| vec![p])?;
    generated(&module).map(|(form, _)| form)
}

/// Runs the schema's KCL checks on a whole configuration: an object by mount path, a map mount as an
/// object of its entries by name. Each problem names the key of its part under `conf/`.
pub fn check(module_dir: &Path, configuration: &Value) -> Problems {
    let module = match Module::open(module_dir) {
        Ok(m) => m,
        Err(p) => return vec![p],
    };
    let (form, holds) = match generated(&module) {
        Ok(x) => x,
        Err(problems) => return problems,
    };
    let Some(given) = configuration.as_object() else {
        return vec![Problem::new("", "a configuration is an object of parts by mount path")];
    };
    let mut problems = Vec::new();
    for path in given.keys() {
        if form.mount(path).is_none() {
            problems.push(Problem::new(path, "no such mount in the schema"));
        }
    }
    // A mount no part is written for reads as its empty value, so the checks see what readers see.
    let mut whole = Map::new();
    let mut parts = Vec::new();
    for (mount, holds) in form.mounts.iter().zip(&holds) {
        let key = format!("{}.json", mount.path);
        match (mount.kind, given.get(&mount.path)) {
            (MountKind::Single, Some(part)) => {
                parts.push((key, holds, part));
                whole.insert(mount.path.clone(), part.clone());
            }
            (MountKind::Single, None) if mount.field.required => problems.push(Problem::new(key, "required")),
            (MountKind::Single, None) => {
                whole.insert(mount.path.clone(), mount.empty.clone());
            }
            (MountKind::Map, Some(Value::Object(entries))) if mount.depth == 2 => {
                for (first, inner) in entries {
                    match inner.as_object() {
                        Some(inner) => {
                            for (entry, part) in inner {
                                parts.push((format!("{}/{first}/{entry}.json", mount.path), holds, part));
                            }
                        }
                        None => problems.push(Problem::new(format!("{}/{first}", mount.path), "a map of two levels holds maps")),
                    }
                }
                whole.insert(mount.path.clone(), Value::Object(entries.clone()));
            }
            (MountKind::Map, Some(Value::Object(entries))) => {
                for (entry, part) in entries {
                    parts.push((format!("{}/{entry}.json", mount.path), holds, part));
                }
                whole.insert(mount.path.clone(), Value::Object(entries.clone()));
            }
            (MountKind::Map, Some(_)) => problems.push(Problem::new(&mount.path, "a map mount's parts are an object by entry name")),
            (MountKind::Map, None) => {
                whole.insert(mount.path.clone(), Value::Object(Map::new()));
            }
        }
    }
    let whole = Value::Object(whole).to_string();
    for (key, holds, part) in parts {
        let code = format!("_remoteconf_part: {holds} = option(\"{PART_OPTION}\", required=True)\n");
        let options = vec![(CONFIGURATION_OPTION, whole.clone()), (PART_OPTION, part.to_string())];
        if let Err(reason) = module.run(Some(&code), options) {
            problems.push(Problem::new(key, reason));
        }
    }
    problems
}

mod binary;
mod fields;
mod generate;
mod info;
mod module;
mod server;
#[cfg(test)]
mod tests;

pub use binary::{KCL_ENV, KCL_VERSION};
use generate::generated;
use module::Module;
use server::KclType;
