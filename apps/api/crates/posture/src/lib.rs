//! The judgements of cloud settings that a connector makes about a running account and `oc` makes
//! about infrastructure code: what counts as open to the internet, public, encrypted at rest or
//! backed up. Each takes plain values and answers without a network, a clock or a database, so
//! both sides give the same answer for the same setting. A value that is not known is never
//! judged as good: the function says that it cannot tell.
//!
//! The crate uses no other crate of ours and no cloud SDK, so the command line client can link it.

pub mod code_tests;
pub mod database;
pub mod encryption_keys;
pub mod identity_policy;
pub mod network;
pub mod object_storage;
pub mod resource_policy;
pub mod rule_set;
pub mod servers;
pub mod web;
