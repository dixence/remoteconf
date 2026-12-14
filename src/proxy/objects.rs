// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! Gets of `conf/` and `blobs/`: answered from the objects a confirmed state names, and kept as the store answers them.

use super::*;

impl Proxy {
    pub(super) async fn get(&self, base: &str, request: &Received, grant: GrantKey, key: &str, if_match: Option<String>) -> Answer {
        let (valid, granted) = self.grant_state(&grant);
        let healthy = self.reachable(base);
        let kept = self.kept_object(&grant, key, if_match.as_deref(), healthy);
        if valid
            && healthy
            && let Some(answer) = kept.clone()
        {
            return answer;
        }
        match self.forward(base, request).await {
            Forwarded::Answer(answer) => {
                self.take_grant(&grant, &answer);
                if answer.status == 200 {
                    self.keep_object(&grant, key, &answer);
                }
                answer
            }
            Forwarded::Down => {
                if !granted {
                    return unavailable();
                }
                let kept = self.kept_object(&grant, key, if_match.as_deref(), false);
                self.degraded(request, &grant.location, outage_reason(valid), kept)
            }
        }
    }

    /// An object the proxy holds for a get: by its ETag, a pack by its key, or the confirmed state's
    /// object for a get on no ETag while the state is the store's or the store is down.
    pub(super) fn kept_object(&self, grant: &GrantKey, key: &str, if_match: Option<&str>, healthy: bool) -> Option<Answer> {
        let held = healthy && self.confirmed_is_held(&grant.location);
        let inner = self.inner.lock().unwrap();
        let loc = inner.locations.get(&grant.location)?;
        match (grant.area, if_match) {
            (Area::Blobs, _) => loc.blobs.get(key).cloned(),
            (Area::Conf, Some(etag)) => loc.objects.get(&(key.to_string(), etag.to_string())).cloned(),
            (Area::Conf, None) => {
                if healthy && loc.current(Instant::now(), held).is_none() {
                    return None;
                }
                loc.confirmed_object(key).cloned()
            }
        }
    }

    pub(super) fn keep_object(&self, grant: &GrantKey, key: &str, answer: &Answer) {
        let mut inner = self.inner.lock().unwrap();
        let Some(loc) = inner.locations.get_mut(&grant.location) else { return };
        let kept = Answer { status: 200, headers: kept_headers(answer), body: answer.body.clone() };
        match grant.area {
            Area::Blobs => {
                loc.blobs.insert(key.to_string(), kept);
            }
            Area::Conf => {
                if let Some(etag) = answer.header("etag") {
                    loc.objects.insert((key.to_string(), etag.to_string()), kept);
                }
            }
        }
    }
}

/// The headers of an object a get answers with again.
pub(super) fn kept_headers(answer: &Answer) -> Vec<(String, String)> {
    answer
        .headers
        .iter()
        .filter(|(n, _)| matches!(n.as_str(), "etag" | "last-modified" | "x-amz-version-id" | "content-type"))
        .cloned()
        .collect()
}
