// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The probes a writer runs on its store before it applies.

use super::WriteError;
use crate::form::{Problem, ReaderForm};
use crate::location::Location;
use crate::store::{Put, Store, StoreError};

/// Refuses a store that accepts a second create of one key or a write naming an ETag that is not current.
pub async fn conditions<S: Store + ?Sized>(store: &S, location: &Location) -> Result<(), WriteError> {
    let key = format!("{}{}", location.probes(), crate::part::nonce());
    let first = store.put(&key, b"1".to_vec(), Put::IfAbsent).await?;
    let mut problems = Vec::new();
    match store.put(&key, b"2".to_vec(), Put::IfAbsent).await {
        Err(StoreError::PreconditionFailed) => {}
        Ok(_) => problems.push(Problem::new(&key, "the store accepted a second create of one key")),
        Err(e) => problems.push(Problem::new(&key, format!("a second create failed otherwise than on its condition: {e}"))),
    }
    let stale = format!("\"{}\"", "0".repeat(32));
    let stale = if stale == first { format!("\"{}\"", "1".repeat(32)) } else { stale };
    match store.put(&key, b"3".to_vec(), Put::IfMatch(stale)).await {
        Err(StoreError::PreconditionFailed) => {}
        Ok(_) => problems.push(Problem::new(&key, "the store accepted a write naming an ETag that is not current")),
        Err(e) => problems.push(Problem::new(&key, format!("a write on a stale ETag failed otherwise than on its condition: {e}"))),
    }
    store.delete(&key).await?;
    if problems.is_empty() { Ok(()) } else { Err(WriteError::Refused(problems)) }
}

/// Refuses a bucket that keeps no versions, or whose lifecycle keeps fewer noncurrent versions of `conf/`
/// than the schema declares.
pub async fn versions<S: Store + ?Sized>(store: &S, location: &Location, form: &ReaderForm) -> Result<(), WriteError> {
    let conf = location.conf();
    if !store.versioning_enabled().await? {
        return Err(WriteError::Refused(vec![Problem::new(&location.bucket, "the bucket keeps no versions")]));
    }
    let rules = store.lifecycle(&conf).await?;
    let wanted = form.noncurrent_versions;
    let problem = match (rules.noncurrent_days, rules.newer_noncurrent_versions) {
        _ if rules.expiration_days.is_some() => Some(format!("the lifecycle expires the current parts of {conf}")),
        (_, Some(kept)) if kept < wanted => {
            Some(format!("the lifecycle keeps {kept} noncurrent versions of {conf}, the schema reads {wanted}"))
        }
        (Some(days), None) if wanted > 0 => Some(format!("the lifecycle expires every noncurrent version of {conf} after {days} days")),
        _ => None,
    };
    match problem {
        Some(reason) => Err(WriteError::Refused(vec![Problem::new(&location.bucket, reason)])),
        None => Ok(()),
    }
}
