// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The task that writes a reader's copy to its ConfigMap, coalescing the copies offered to it.

use super::ConfigMapCopy;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// How often a [`CopyWriter`] writes.
#[derive(Debug, Clone, Copy)]
pub struct Pacing {
    /// A new copy is written after a random delay below this, so the replicas that read it at once
    /// do not all write it.
    pub change_delay: Duration,
    /// A copy whose content did not change, only its order, is written at most this often, with a
    /// random part of up to a tenth of it.
    pub confirm_every: Duration,
}

struct Offer {
    payload: Arc<Vec<u8>>,
    state: String,
    order: u64,
}

/// Writes the latest copy it is offered, one write at a time, paced by [`Pacing`].
pub struct CopyWriter {
    tx: watch::Sender<Option<Offer>>,
}

impl CopyWriter {
    /// Spawns the task that writes; it ends once the writer is dropped.
    pub fn spawn(copy: Arc<ConfigMapCopy>, pacing: Pacing) -> Self {
        let (tx, rx) = watch::channel(None);
        tokio::spawn(run(copy, pacing, rx));
        Self { tx }
    }

    /// Offers a copy of the configuration state `state`, ordered by `order`.
    pub fn offer(&self, payload: Vec<u8>, state: String, order: u64) {
        self.tx.send_replace(Some(Offer { payload: Arc::new(payload), state, order }));
    }

    /// Withdraws the copy of `state` offered and not taken yet.
    pub fn withdraw(&self, state: &str) {
        self.tx.send_if_modified(|offer| {
            let pending = offer.as_ref().is_some_and(|o| o.state == state);
            if pending {
                *offer = None;
            }
            pending
        });
    }
}

/// Whether the copy offered holds another state than the ConfigMap's, rather than a confirmation of it.
fn offers_new(rx: &watch::Receiver<Option<Offer>>, held: Option<&str>) -> bool {
    rx.borrow().as_ref().is_some_and(|o| Some(o.state.as_str()) != held)
}

async fn run(copy: Arc<ConfigMapCopy>, pacing: Pacing, mut rx: watch::Receiver<Option<Offer>>) {
    use tokio::time::{Instant, sleep_until};
    let mut last_write: Option<Instant> = None;
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        let held = copy.held_state().await;
        let due = |changed_now: bool, last: Option<Instant>| -> Instant {
            let now = Instant::now();
            if changed_now {
                now + crate::rt::jitter(pacing.change_delay)
            } else {
                match last {
                    Some(t) => (t + pacing.confirm_every + crate::rt::jitter(pacing.confirm_every / 10)).max(now),
                    None => now + crate::rt::jitter(pacing.confirm_every / 10),
                }
            }
        };
        let mut at = due(offers_new(&rx, held.as_deref()), last_write);
        // A change offered while waiting on a confirmation's turn brings the write forward.
        loop {
            tokio::select! {
                _ = sleep_until(at) => break,
                r = rx.changed() => {
                    if r.is_err() {
                        return;
                    }
                    if offers_new(&rx, held.as_deref()) {
                        at = at.min(due(true, last_write));
                    }
                }
            }
        }
        let (payload, state, order) = match rx.borrow_and_update().as_ref() {
            Some(o) => (o.payload.clone(), o.state.clone(), o.order),
            None => continue,
        };
        match copy.write(&payload, &state, order).await {
            Ok(_) => {}
            Err(e) => tracing::error!(configmap = %copy.name(), error = %e, "cannot write the copy to its ConfigMap"),
        }
        last_write = Some(Instant::now());
    }
}
