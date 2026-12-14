// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::server::{Argument, ExecProgramArgs, ExecProgramResult, SchemaTypeMapping, Server};
use super::*;

pub(super) struct Module {
    pub(super) dir: String,
    pub(super) files: Vec<String>,
    pub(super) codes: Vec<String>,
    server: Server,
}

impl Module {
    pub(super) fn open(module_dir: &Path) -> Result<Self, Problem> {
        let at = module_dir.display().to_string();
        let cannot = |e: std::io::Error| Problem::new(&at, format!("cannot read the KCL module: {e}"));
        let dir = module_dir.canonicalize().map_err(cannot)?;
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(cannot)? {
            let path = entry.map_err(cannot)?.path();
            if path.extension().is_some_and(|e| e == "k") {
                files.push(path.display().to_string());
            }
        }
        if files.is_empty() {
            return Err(Problem::new(&at, "a KCL module holds .k files"));
        }
        files.sort();
        let codes = files.iter().map(std::fs::read_to_string).collect::<Result<Vec<_>, _>>().map_err(cannot)?;
        let server = Server::start().map_err(|e| Problem::new(&at, e))?;
        Ok(Self { dir: dir.display().to_string(), files, codes, server })
    }

    /// `extra` is code evaluated as one more file of the main package.
    fn args(&self, extra: Option<&str>, options: Vec<(&str, String)>) -> ExecProgramArgs {
        let k_filename_list = self.files.clone();
        let mut k_code_list = Vec::new();
        // A code list pairs with the file list from its start; the extra code goes at the end of the last
        // file, which sees every schema of the package.
        if let Some(code) = extra {
            k_code_list = self.codes.clone();
            let last = k_code_list.last_mut().expect("a module holds .k files");
            last.push('\n');
            last.push_str(code);
        }
        ExecProgramArgs {
            work_dir: self.dir.clone(),
            k_filename_list,
            k_code_list,
            args: options.into_iter().map(|(name, value)| Argument { name: name.into(), value }).collect(),
            disable_none: true,
        }
    }

    pub(super) fn run(&self, extra: Option<&str>, options: Vec<(&str, String)>) -> Result<Map<String, Value>, String> {
        let result: ExecProgramResult =
            self.server.call("KclService.ExecProgram", &self.args(extra, options)).map_err(|e| kcl_reason(&e))?;
        if !result.err_message.is_empty() {
            return Err(kcl_reason(&result.err_message));
        }
        match serde_json::from_str(&result.json_result) {
            Ok(Value::Object(output)) => Ok(output),
            _ => Err(format!("KCL gave no object: {}", result.json_result)),
        }
    }

    /// The module's schemas by name, with their attributes and decorators.
    pub(super) fn schema_types(&self) -> Result<BTreeMap<String, KclType>, String> {
        let args = serde_json::json!({ "exec_args": self.args(None, vec![]) });
        let mapping: SchemaTypeMapping = self.server.call("KclService.GetSchemaTypeMapping", &args).map_err(|e| kcl_reason(&e))?;
        Ok(mapping.schema_type_mapping)
    }
}

/// The messages of a KCL diagnostic, without its colours and source excerpts.
pub(super) fn kcl_reason(text: &str) -> String {
    let plain = strip_ansi(text);
    let mut messages: Vec<String> = Vec::new();
    let mut in_label = false;
    for line in plain.lines() {
        let trimmed = line.trim();
        match line.split_once('|') {
            // A label line: no line number before the bar, the message after the carets.
            Some((before, after)) if before.trim().is_empty() => {
                let message = after.trim().trim_start_matches('^').trim();
                in_label = !message.is_empty();
                if in_label {
                    messages.push(message.to_string());
                }
            }
            Some(_) => in_label = false,
            None if trimmed.is_empty() || trimmed.starts_with("-->") => in_label = false,
            // The rest of a message that spans lines.
            None if in_label => {
                let last = messages.last_mut().expect("a label line came first");
                last.push(' ');
                last.push_str(trimmed);
            }
            None => {}
        }
    }
    if messages.is_empty() { plain.trim().to_string() } else { messages.join(": ") }
}

pub(super) fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
