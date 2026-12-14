// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::fields::*;
use super::info::*;
use super::module::Module;
use super::*;
use std::collections::BTreeSet;

/// The schema every configuration's schema roots in.
pub(super) const ROOT: &str = "Config";
/// The schema a module declares for its secrets, recognised by its name.
pub(super) const SECRET: &str = "Secret";
pub(super) const SECRET_FIELDS: [&str; 4] = ["env", "age", "recipients", "hmac"];

pub(super) const DEFAULT_WRITER: &str = "default";
pub(super) const DEFAULT_NONCURRENT: u32 = 5;
pub(super) const DEFAULT_PATTERN_BUDGET: u32 = 10;
pub(super) const DEFAULT_MAX_WRITERS: u32 = 50;

/// The keywords of an attribute inside a part.
pub(super) const FIELD_KEYWORDS: [&str; 5] = ["polarity", "order", "ref", "values_polarity", "values_order"];
/// The keywords a mount takes beside those of a field.
pub(super) const MOUNT_KEYWORDS: [&str; 8] =
    ["writer", "depth", "whole", "budget", "max_writers", "compact_after", "recipients", "restrictive"];
/// The keywords of `Config` itself.
pub(super) const ROOT_KEYWORDS: [&str; 2] = ["noncurrent_versions", "budgets"];

/// The reader form, and for each mount the KCL type of its parts.
pub(super) fn generated(module: &Module) -> Result<(ReaderForm, Vec<String>), Problems> {
    let at = module.dir.as_str();
    module.run(None, vec![]).map_err(|r| vec![Problem::new(at, r)])?;
    let mapping = module.schema_types().map_err(|r| vec![Problem::new(at, r)])?;
    let mut problems = Vec::new();
    let Some(root) = mapping.get(ROOT).filter(|t| t.r#type == "schema" && t.schema_name == ROOT && t.pkg_path == MAIN_PKG) else {
        return Err(vec![Problem::new(at, format!("the module declares no schema {ROOT}, the configuration's root"))]);
    };
    if let Some(secret) = mapping.get(SECRET).filter(|t| t.pkg_path == MAIN_PKG) {
        check_secret_schema(secret, &mut problems);
    }
    let root_info = keywords(root, ROOT, &ROOT_KEYWORDS, &mut problems).unwrap_or_default();
    let noncurrent_versions = match root_info.get("noncurrent_versions") {
        None => DEFAULT_NONCURRENT,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push(Problem::new(ROOT, "@info noncurrent_versions is a number"));
                DEFAULT_NONCURRENT
            }
        },
    };
    let budgets = match root_info.get("budgets") {
        None => None,
        Some(v) => budgets_of(v, &mut problems),
    };

    let mut mounts = Vec::new();
    let mut types = Vec::new();
    let mut recipients = BTreeMap::new();
    let mut patterns: Vec<(String, Option<u32>, Option<u32>, String)> = Vec::new();
    let mut names: Vec<&String> = root.properties.keys().collect();
    names.sort();
    for name in names {
        let attr = &root.properties[name];
        if let Some(decl) = mount(name, attr, root.required.contains(name), &mut problems) {
            if let Some(r) = decl.recipients {
                recipients.insert(name.clone(), r);
            }
            if let Some((placeholder, budget, max_writers)) = decl.pattern {
                patterns.push((placeholder, budget, max_writers, name.clone()));
            }
            mounts.push(decl.mount);
            types.push(decl.part_type);
        }
    }

    let pattern = pattern_of(&patterns, &mut problems);
    let reserved = pattern.as_ref().map_or(0, Pattern::reserved);
    let fixed: BTreeSet<String> = mounts.iter().filter(|m| !m.writer.starts_with('{')).map(|m| m.writer.clone()).collect();
    let mut writers = BTreeMap::new();
    match budgets {
        Some(budgets) => {
            for writer in &fixed {
                match budgets.get(writer) {
                    Some(budget) => {
                        writers.insert(writer.clone(), WriterDecl { budget: *budget });
                    }
                    None => problems.push(Problem::new(ROOT, format!("@info budgets states no budget for the writer {writer}"))),
                }
            }
            for writer in budgets.keys().filter(|w| !fixed.contains(*w)) {
                problems.push(Problem::new(ROOT, format!("@info budgets names {writer}, which writes no mount")));
            }
        }
        None if fixed.len() > 1 => {
            problems.push(Problem::new(ROOT, "a schema of several fixed writers states each one's budget in @info budgets"));
        }
        None => {
            let page = u64::from(PAGE_KEYS) - 1;
            match u32::try_from(page.saturating_sub(reserved)) {
                Ok(budget) if budget > 0 || fixed.is_empty() => {
                    writers.extend(fixed.iter().map(|w| (w.clone(), WriterDecl { budget })));
                }
                _ => problems.push(Problem::new(ROOT, "the writer patterns reserve the whole page")),
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let form = ReaderForm { noncurrent_versions, writers, pattern, mounts, recipients };
    let problems = form.check();
    if problems.is_empty() { Ok((form, types)) } else { Err(problems) }
}

struct MountDecl {
    mount: Mount,
    part_type: String,
    recipients: Option<Vec<String>>,
    pattern: Option<(String, Option<u32>, Option<u32>)>,
}

/// A mount from an attribute of `Config`: its kind from its type, the rest from its `@info`.
fn mount(name: &str, attr: &KclType, required: bool, problems: &mut Problems) -> Option<MountDecl> {
    let allowed: Vec<&str> = FIELD_KEYWORDS.iter().chain(MOUNT_KEYWORDS.iter()).copied().collect();
    let mut info = keywords(attr, name, &allowed, problems)?;
    let before = problems.len();
    let writer = match info.remove("writer") {
        None => DEFAULT_WRITER.to_string(),
        Some(Value::String(w)) if is_writer_name(&w) || pattern_placeholder(&w).is_some() => w,
        Some(other) => {
            problems.push(Problem::new(name, format!("@info writer={other}: a writer's name, or a pattern {{<placeholder>}}")));
            return None;
        }
    };
    let placeholder = pattern_placeholder(&writer);
    let whole = flag(&mut info, "whole", name, problems);
    let depth = match info.remove("depth") {
        None => 1,
        Some(v) => match v.as_u64() {
            Some(d @ 1..=2) => d as u8,
            _ => {
                problems.push(Problem::new(name, format!("@info depth={v}: a map mount has one or two levels")));
                return None;
            }
        },
    };
    let depth = if placeholder.is_some() { 2 } else { depth };
    let budget = number(&mut info, "budget", name, problems);
    let max_writers = number(&mut info, "max_writers", name, problems);
    let compact_after = number(&mut info, "compact_after", name, problems);
    let recipients = match info.remove("recipients") {
        None => None,
        Some(Value::String(list)) => Some(list.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect()),
        Some(other) => {
            problems.push(Problem::new(name, format!("@info recipients={other}: age recipients separated by commas")));
            None
        }
    };
    let restrictive = match info.remove("restrictive") {
        None => Restrictive::KeepLast,
        Some(Value::String(r)) if r == "keep_last" => Restrictive::KeepLast,
        Some(Value::String(r)) if r == "program" => Restrictive::Program,
        Some(other) => {
            problems.push(Problem::new(name, format!("@info restrictive={other}: \"keep_last\" or \"program\"")));
            return None;
        }
    };
    if placeholder.is_none() && (budget.is_some() || max_writers.is_some()) {
        problems.push(Problem::new(name, "budget and max_writers are for a mount of a writer pattern"));
    }
    if problems.len() > before {
        return None;
    }

    let is_dict = attr.r#type == "dict";
    let (kind, item, part_type) = match (is_dict, whole, depth) {
        (true, true, 1) => (MountKind::Single, attr, kcl_expr(attr)),
        (true, false, 1) => {
            let item = attr.item.as_deref()?;
            (MountKind::Map, item, kcl_expr(item))
        }
        (true, false, 2) => match attr.item.as_deref().filter(|i| i.r#type == "dict") {
            Some(inner) => {
                let item = inner.item.as_deref()?;
                (MountKind::Map, item, kcl_expr(item))
            }
            None => {
                problems.push(Problem::new(name, "a map mount of two levels is a {str:{str:T}}"));
                return None;
            }
        },
        (false, false, 1) => (MountKind::Single, attr, kcl_expr(attr)),
        (_, true, _) if !is_dict => {
            problems.push(Problem::new(name, "whole=True is for a {str:T}"));
            return None;
        }
        _ => {
            problems.push(Problem::new(name, "a map mount of two levels is a {str:{str:T}} and is not whole"));
            return None;
        }
    };
    if is_dict && attr.key.as_deref().is_none_or(|k| k.r#type != "str") {
        problems.push(Problem::new(name, "a map's keys are str"));
        return None;
    }
    if compact_after.is_some() && kind != MountKind::Map {
        problems.push(Problem::new(name, "compact_after is for a map mount"));
        return None;
    }
    let required = kind == MountKind::Single && required;
    let field = field_with(item, info, required, name, problems)?;
    let secret = contains_secret(&field.ty);
    let empty = match kind {
        MountKind::Map => Value::Object(Map::new()),
        MountKind::Single => Value::Null,
    };
    if recipients.is_some() && !secret {
        problems.push(Problem::new(name, "recipients are for a secret mount"));
        return None;
    }
    let pattern = placeholder.map(|p| (p, budget, max_writers));
    Some(MountDecl {
        mount: Mount {
            path: name.to_string(),
            kind,
            depth: if kind == MountKind::Map { depth } else { 1 },
            writer,
            field,
            secret,
            empty,
            restrictive,
            compact_after,
        },
        part_type,
        recipients,
        pattern,
    })
}

/// The one pattern of a schema, with its budget and its writers.
fn pattern_of(patterns: &[(String, Option<u32>, Option<u32>, String)], problems: &mut Problems) -> Option<Pattern> {
    let (first, ..) = patterns.first()?;
    if patterns.iter().any(|(p, ..)| p != first) {
        problems.push(Problem::new(ROOT, "a schema has one writer placeholder"));
        return None;
    }
    let one = |values: Vec<Option<u32>>, what: &str, default: u32, problems: &mut Problems| {
        let stated: BTreeSet<u32> = values.into_iter().flatten().collect();
        match stated.len() {
            0 => default,
            1 => *stated.iter().next().expect("one"),
            _ => {
                problems.push(Problem::new(ROOT, format!("the mounts of {{{first}}} state different {what}")));
                default
            }
        }
    };
    let budget = one(patterns.iter().map(|p| p.1).collect(), "budgets", DEFAULT_PATTERN_BUDGET, problems);
    let max_writers = one(patterns.iter().map(|p| p.2).collect(), "max_writers", DEFAULT_MAX_WRITERS, problems);
    Some(Pattern { placeholder: first.clone(), budget, max_writers })
}

fn budgets_of(value: &Value, problems: &mut Problems) -> Option<BTreeMap<String, u32>> {
    let text = value.as_str().filter(|s| !s.trim().is_empty());
    let parsed: Option<BTreeMap<String, u32>> = text.and_then(|t| {
        t.split(',')
            .map(|pair| {
                let (w, b) = pair.split_once('=')?;
                let w = w.trim();
                is_writer_name(w).then_some(())?;
                Some((w.to_string(), b.trim().parse().ok()?))
            })
            .collect()
    });
    if parsed.is_none() {
        problems.push(Problem::new(ROOT, format!("@info budgets={value}: written \"network=500,people=400\"")));
    }
    parsed
}

fn is_writer_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn pattern_placeholder(writer: &str) -> Option<String> {
    let inner = writer.strip_prefix('{')?.strip_suffix('}')?;
    is_writer_name(inner).then(|| inner.to_string())
}

/// The module's `schema Secret`: the reference a writer seals, and the sealed form the store holds.
fn check_secret_schema(secret: &KclType, problems: &mut Problems) {
    let mut fields: Vec<&String> = secret.properties.keys().collect();
    fields.sort();
    let mut expected = SECRET_FIELDS.to_vec();
    expected.sort();
    let all_str = secret.properties.values().all(|t| t.r#type == "str");
    if fields != expected || !secret.required.is_empty() || !all_str {
        problems.push(Problem::new(
            SECRET,
            "schema Secret declares the optional attributes env, age, recipients and hmac, all str, and no other",
        ));
    }
}

/// The KCL type of a part, as `_remoteconf_part: <type>` reads it.
pub(super) fn kcl_expr(t: &KclType) -> String {
    match t.r#type.as_str() {
        "schema" => t.schema_name.clone(),
        "list" => format!("[{}]", t.item.as_deref().map_or("any".into(), kcl_expr)),
        "dict" => format!("{{str:{}}}", t.item.as_deref().map_or("any".into(), kcl_expr)),
        "union" => t.union_types.iter().map(kcl_expr).collect::<Vec<_>>().join(" | "),
        other => match string_literal(other) {
            Some(v) => format!("{v:?}"),
            None => other.to_string(),
        },
    }
}
