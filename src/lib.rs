// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! remoteconf: typed remote configuration on an object store.

pub mod canon;
pub mod collect;
pub mod form;
#[cfg(feature = "kcl")]
pub mod kcl;
#[cfg(feature = "kubernetes")]
pub mod kube;
pub mod location;
pub mod part;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "python")]
mod python;
pub mod reader;
pub mod resolve;
pub mod rt;
pub mod s3;
pub mod secret;
pub mod store;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;
#[cfg(feature = "writer")]
pub mod writer;
