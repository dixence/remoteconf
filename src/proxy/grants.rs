// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Grants: what the store allowed a session token, kept five minutes while it answers, and the answers served past it while it is down.

use super::*;

impl Proxy {
    /// Whether the store granted this token the request's action within the grant's time, and whether the
    /// grant exists at all.
    pub(super) fn grant_state(&self, grant: &GrantKey) -> (bool, bool) {
        let inner = self.inner.lock().unwrap();
        match inner.grants.get(grant) {
            Some(at) => (now_ms().saturating_sub(*at) < self.grant_ttl.as_millis() as u64, true),
            None => (false, false),
        }
    }

    /// Takes the store's answer to a forwarded request as a grant, or a refusal.
    pub(super) fn take_grant(&self, grant: &GrantKey, answer: &Answer) {
        let mut inner = self.inner.lock().unwrap();
        match answer.status {
            200 | 206 | 304 => {
                inner.grants.insert(grant.clone(), now_ms());
                inner.grants_dirty = true;
            }
            // A store answers 400 to a request it refuses before it authorises it, an expired token among
            // them, so such an answer says nothing of what the token may read.
            400 | 401 | 403 if inner.grants.remove(grant).is_some() => inner.grants_dirty = true,
            _ => {}
        }
    }

    pub(super) fn save_grants(&self) {
        let grants = {
            let mut inner = self.inner.lock().unwrap();
            if inner.down.is_empty() {
                let oldest = now_ms().saturating_sub(GRANT_KEPT.as_millis() as u64);
                let before = inner.grants.len();
                inner.grants.retain(|_, at| *at >= oldest);
                inner.grants_dirty |= inner.grants.len() != before;
            }
            if !inner.grants_dirty {
                return;
            }
            inner.grants_dirty = false;
            inner.grants.clone()
        };
        if let Err(e) = self.volume.save_grants(&grants) {
            tracing::warn!(error = %e, "cannot keep the grants on the volume");
        }
    }

    pub(super) fn degraded(&self, request: &Received, location: &LocId, reason: &str, served: Option<Answer>) -> Answer {
        let inner = self.inner.lock().unwrap();
        let confirmed = inner.locations.get(location).and_then(|l| l.confirmed.as_ref());
        let Some(mut answer) = served else { return unavailable() };
        let Some(confirmed) = confirmed else { return unavailable() };
        answer.headers.push((STALE_HEADER.to_string(), confirmed.confirmed_ms.to_string()));
        tracing::warn!(
            access_key_id = %request.access_key_id(),
            prefix = %location.conf(),
            state = %confirmed.page.state,
            confirmed_ms = confirmed.confirmed_ms,
            reason,
            "served a state the store could not confirm"
        );
        answer
    }
}

pub(super) fn outage_reason(grant_valid: bool) -> &'static str {
    if grant_valid { "the store is unreachable" } else { "the store is unreachable, and the grant is past its five minutes" }
}
