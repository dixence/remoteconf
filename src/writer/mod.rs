// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The writer: plans a change of its parts in the order that keeps every moment safe, applies it under a
//! lease by conditional writes, compacts packed mounts, writes schemas and probes the store.

pub mod apply;
pub mod changes;
pub mod compact;
pub mod diff;
mod helpers;
pub mod lease;
pub mod plan;
pub mod probe;
pub mod schema;
pub mod seal;
pub mod status;

use crate::form::{Problem, ReaderForm};
use crate::location::Location;
use crate::store::Store;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// What a writer wants one of its mounts to hold.
#[derive(Debug, Clone, PartialEq)]
pub enum Desired {
    /// A single mount's value, or none to delete its part.
    Single(Option<Value>),
    /// Every entry a map mount holds; an entry left out is deleted.
    Map(BTreeMap<String, Value>),
}

/// A whole-configuration check the writer runs before its first write, the schema's KCL checks.
pub type WholeCheck = Box<dyn Fn(&Value) -> Vec<Problem> + Send + Sync>;

/// The reader form the writer's code was generated with.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    /// The writer writes a widening or a mixed part only while the store holds this form.
    Compiled(&'a ReaderForm),
    /// The writer also holds the schema's role: a plan pushes this form first when the store
    /// holds another, and plans its parts under it.
    Pushed(&'a ReaderForm),
}

/// Plans tried again after a condition failed, before the apply gives up.
pub const REPLANS: u32 = 3;

pub struct WriterOptions {
    /// The writer's name in the schema.
    pub name: String,
    pub location: Location,
    pub lease_ttl: Duration,
    /// The environment variable that holds the HMAC key of secrets, for a writer of secret mounts.
    pub hmac_key_env: Option<String>,
}

/// A writer's parts from its configuration as JSON: an object by mount path, a map mount as its entries
/// by name, a single mount's null deleting its part.
pub fn desired(form: &ReaderForm, config: &Value) -> Result<BTreeMap<String, Desired>, String> {
    let object = config.as_object().ok_or("the configuration is an object by mount path")?;
    let mut out = BTreeMap::new();
    for (path, value) in object {
        let mount = form.mount(path).ok_or_else(|| format!("{path}: no such mount in the schema"))?;
        let want = match mount.kind {
            crate::form::MountKind::Single if value.is_null() => Desired::Single(None),
            crate::form::MountKind::Single => Desired::Single(Some(value.clone())),
            crate::form::MountKind::Map => {
                let entries = value.as_object().ok_or_else(|| format!("{path}: a map mount's parts are an object by entry name"))?;
                Desired::Map(entries.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            }
        };
        out.insert(path.clone(), want);
    }
    Ok(out)
}

pub struct Writer<S> {
    pub store: Arc<S>,
    pub options: WriterOptions,
    probed: std::sync::atomic::AtomicBool,
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("{}", problems_text(.0))]
    Refused(Vec<Problem>),
    #[error("another apply of this writer holds the lease until {0} ms")]
    Busy(u64),
    #[error("the lease was lost: {0}")]
    LeaseLost(String),
    #[error("a write's condition failed {0} times in a row")]
    Conflicts(u32),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error("{0}")]
    Other(String),
}

pub fn problems_text(problems: &[Problem]) -> String {
    problems.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
}

impl<S: Store + 'static> Writer<S> {
    pub fn new(store: Arc<S>, options: WriterOptions) -> Result<Self, WriteError> {
        if options.name.is_empty() || options.name.contains('/') {
            return Err(WriteError::Other("a writer's name is non-empty and holds no '/'".into()));
        }
        if options.lease_ttl < Duration::from_secs(1) {
            return Err(WriteError::Other("a lease lasts at least a second".into()));
        }
        // A lease is renewed once half of it is spent, and a write and the read after it each take up to
        // the timeout: half a lease covers both, so no write of this runner lands once it expired.
        let least = store.request_timeout().saturating_mul(4);
        if options.lease_ttl < least {
            return Err(WriteError::Other(format!("a lease lasts at least {}s, four times the store's request timeout", least.as_secs())));
        }
        Ok(Self { store, options, probed: std::sync::atomic::AtomicBool::new(false) })
    }

    /// Plans and applies a change, planning again when a condition fails.
    pub async fn write(
        &self,
        desired: &BTreeMap<String, Desired>,
        source: Option<Source<'_>>,
        check: Option<&WholeCheck>,
    ) -> Result<apply::Report, WriteError> {
        self.write_expected(desired, source, check, None).await
    }

    /// Plans and applies a change as [`Writer::write`] does, refusing a plan whose [`plan::Plan::digest`] is
    /// not `expect`: the one its operator read.
    pub async fn write_expected(
        &self,
        desired: &BTreeMap<String, Desired>,
        source: Option<Source<'_>>,
        check: Option<&WholeCheck>,
        expect: Option<&str>,
    ) -> Result<apply::Report, WriteError> {
        if !self.probed.load(std::sync::atomic::Ordering::Relaxed) {
            probe::conditions(self.store.as_ref(), &self.options.location).await?;
            self.probed.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let mut lease = lease::Lease::acquire(self.store.as_ref(), &self.options).await?;
        let mut attempts = 0;
        let result = loop {
            // A plan whose reads met a write in flight is planned again, as an apply whose condition failed.
            let plan = match plan::plan(self, desired, source, check).await {
                Ok(p) => p,
                Err(WriteError::Store(crate::store::StoreError::PreconditionFailed)) if attempts < REPLANS => {
                    attempts += 1;
                    continue;
                }
                Err(WriteError::Store(crate::store::StoreError::PreconditionFailed)) => break Err(WriteError::Conflicts(attempts + 1)),
                Err(e) => break Err(e),
            };
            if let Some(expect) = expect.filter(|e| *e != plan.digest()) {
                break Err(WriteError::Refused(vec![Problem::new(
                    &self.options.name,
                    format!("the plan is no longer the one of digest {expect}: plan again"),
                )]));
            }
            if let Err(e) = probe::versions(self.store.as_ref(), &self.options.location, &plan.form).await {
                break Err(e);
            }
            match apply::apply(self, &plan, &mut lease).await {
                Err(WriteError::Store(crate::store::StoreError::PreconditionFailed)) if attempts < REPLANS => attempts += 1,
                Err(WriteError::Store(crate::store::StoreError::PreconditionFailed)) => break Err(WriteError::Conflicts(attempts + 1)),
                other => break other,
            }
        };
        lease.release(self.store.as_ref()).await;
        result
    }
}
