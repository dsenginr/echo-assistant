//! Muse Gadget client, ported from Meta's Muse Gadget SDK (Apache-2.0).
//!
//! Each submodule names the SDK file it ports. All ports track the SDK commit
//! in [`MUSE_SDK_COMMIT`]; golden vectors under `tests/vectors/muse/` are
//! generated from that commit and checked byte-for-byte by the unit tests.

pub mod api;
pub mod ask;
pub mod ble;
pub mod cli;
pub mod commands;
pub mod connection;
pub mod envelope;
pub mod framing;
pub mod link;
pub mod noise;
pub mod proto;
pub mod service;
pub mod state;
pub mod transport;
pub mod turn;
pub mod voice_call;

/// The `facebookincubator/muse-gadget-sdk` commit this port follows.
pub const MUSE_SDK_COMMIT: &str = "32258a9ad96e25523be1d6b36817df13ce5606a6";
