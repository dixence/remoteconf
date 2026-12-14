// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The integration tests, one binary: the reader, the store, the writer and the end-to-end runs.

mod common;
mod interleave;
#[cfg(feature = "kubernetes")]
mod kube_copy;
#[cfg(feature = "kubernetes")]
mod kube_fake;
// Runs against Herald, built only where the remoteconf_herald cfg is set.
#[cfg(remoteconf_herald)]
mod herald;
mod reader_held;
mod reader_history_race;
mod reader_left_out;
mod reader_marked;
mod reader_refusal;
mod reader_resolve;
mod reader_start;
mod s3_e2e;
// Replays the Quint models, built only where the remoteconf_specs cfg is set.
#[cfg(remoteconf_specs)]
mod spec;
mod writer_apply;
mod writer_lattice;
mod writer_pattern;
mod writer_plan;
mod writer_plan_compaction;
mod writer_refused;
mod writer_schema_live;
mod writer_schema_source;
mod writer_status;
mod writer_tombstone;
