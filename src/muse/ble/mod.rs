//! Native pairing over Bluetooth LE (milestone M4): the Muse app finds the
//! Dot, runs the v5 pairing handshake over a GATT service and hands over the
//! device tokens.
//!
//! - [`crypto`]: pairing v5 (P-256 ECDH, HKDF, AES-GCM records).
//! - [`framing`]: the `0xFE` chunk framing for messages larger than a packet.
//! - [`setup`]: the setup-command state machine (device info, hello, records,
//!   client-finished, wifi scan, provision, unpair).
//! - [`gatt`]: BlueZ over D-Bus: the GATT application and LE advertisement.

use std::time::Duration;

pub mod crypto;
#[cfg(test)]
mod e2e;
pub mod framing;
pub mod gatt;
pub mod setup;

/// What the radio side hands to the setup controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleEvent {
    /// One write to the RX characteristic, unframed.
    Write(Vec<u8>),
    /// The phone disconnected.
    Disconnected,
}

/// The radio side as the setup controller sees it (SDK `ble_setup.Transport`).
pub trait BleTransport: Send + Sync {
    /// Notify each packet on the TX characteristic, in order, staggered.
    fn send_packets(&self, packets: Vec<Vec<u8>>);
    /// The negotiated ATT MTU (23 until the phone negotiates more).
    fn mtu(&self) -> u16;
    /// Disconnect the phone after `delay`.
    fn disconnect(&self, delay: Duration);
}
