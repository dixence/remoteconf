// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The reader in a browser or a worker: it reads `conf/` and `blobs/` anonymously, as the bucket's policy
//! allows, follows the store in the page's event loop, and hands the configuration over as JSON.

use crate::location::Location;
use crate::location::Scheme;
use crate::reader::{Follower, Reader, ReaderOptions, Seed, SeedAge, Staleness, Start};
use crate::s3::credentials::Provider;
use crate::s3::http::FetchHttp;
use crate::s3::sigv4::SystemClock;
use crate::s3::{self, S3Store};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct RemoteConf {
    reader: Reader<Value>,
}

fn ms(v: Option<u32>) -> Option<Duration> {
    v.map(|n| Duration::from_millis(u64::from(n)))
}

#[wasm_bindgen]
impl RemoteConf {
    /// Opens a reader. Every argument is the program's declaration: `interval_ms` for an `s3://` location
    /// and none for `h3://`, `staleness_ms` none for no bound, `wait_ms` none to start at once on the seed,
    /// `seed` the JSON a `remoteconf seed` wrote with `seed_max_age_ms` none to take it at any age and
    /// `seed_staleness_ms` none for no bound.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        location: String,
        endpoint: String,
        region: String,
        interval_ms: Option<u32>,
        staleness_ms: Option<u32>,
        backoff_cap_ms: u32,
        wait_ms: Option<u32>,
        seed: Option<String>,
        seed_max_age_ms: Option<u32>,
        seed_staleness_ms: Option<u32>,
    ) -> Result<RemoteConf, JsError> {
        let location = Location::parse(&location).map_err(|e| JsError::new(&e.0))?;
        let store = S3Store::new(
            s3::Location { endpoint, region, bucket: location.bucket.clone(), holds_listings: location.scheme == Scheme::H3 },
            Provider::Anonymous,
            Arc::new(FetchHttp),
            Arc::new(SystemClock),
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        let bound = |v: Option<u32>| ms(v).map_or(Staleness::Unbounded, Staleness::Bound);
        let options = ReaderOptions {
            location,
            interval: ms(interval_ms),
            staleness: bound(staleness_ms),
            backoff_cap: Duration::from_millis(u64::from(backoff_cap_ms)),
            start: ms(wait_ms).map_or(Start::Immediate, Start::WaitForStore),
            copy: None,
            seed: seed.map(|s| Seed {
                bytes: s.into_bytes(),
                max_age: ms(seed_max_age_ms).map_or(SeedAge::Any, SeedAge::AtMost),
                staleness: bound(seed_staleness_ms),
            }),
            identity_env: None,
            acks: None,
            program_checks: false,
        };
        // The follower takes an Arc for native threads; a page runs it on its one thread.
        #[allow(clippy::arc_with_non_send_sync)]
        let (reader, follower) =
            Follower::<Value, S3Store>::open(Arc::new(store), options, None).await.map_err(|e| JsError::new(&e.to_string()))?;
        wasm_bindgen_futures::spawn_local(follower.run());
        Ok(RemoteConf { reader })
    }

    /// The configuration as JSON, or an error once it is older than its staleness bound.
    pub fn get(&self) -> Result<String, JsError> {
        let snapshot = self.reader.get().map_err(|e| JsError::new(&e.to_string()))?;
        serde_json::to_string(&snapshot.config).map_err(|e| JsError::new(&e.to_string()))
    }

    /// The hash of the configuration [`get`](Self::get) returns.
    pub fn hash(&self) -> Result<String, JsError> {
        Ok(self.reader.get().map_err(|e| JsError::new(&e.to_string()))?.hash.clone())
    }
}
