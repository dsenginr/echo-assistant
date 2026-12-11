// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/ble_framing.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Chunked framing for messages larger than one BLE packet.
//!
//! Both directions use the same frame: `0xFE`, chunk index, total chunks, then
//! a payload fragment. A write or notification that does not start with
//! `0xFE` is a complete, unchunked message.
//!
//! One deviation from `ble_framing.py`: [`encode_chunks`] always leaves room
//! for at least one payload byte per packet. The SDK computes a zero or
//! negative fragment size for an MTU of 4 to 6, which no real ATT link has
//! (the minimum is 23).

use std::time::Duration;

pub const CHUNK_MAGIC: u8 = 0xFE;
pub const HEADER_BYTES: usize = 3;
pub const MAX_PACKET_BYTES: usize = 160;
pub const MAX_CHUNKS: usize = 255;
pub const MAX_MESSAGE_BYTES: usize = 8192;
pub const DEFAULT_ATT_MTU: u16 = 23;
/// The pause between notifications (`CHUNK_STAGGER_S`).
pub const CHUNK_STAGGER: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    #[error("message needs {0} chunks (max {MAX_CHUNKS})")]
    TooManyChunks(usize),
}

/// Split `data` into framed packets that fit one notification at `mtu`.
pub fn encode_chunks(data: &[u8], mtu: u16) -> Result<Vec<Vec<u8>>, FramingError> {
    let mtu = usize::from(mtu);
    let notify_max = (if mtu > 3 { mtu - 3 } else { 20 }).min(MAX_PACKET_BYTES);
    let usable = notify_max.saturating_sub(HEADER_BYTES).max(1);
    let fragments: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(usable).collect()
    };
    if fragments.len() > MAX_CHUNKS {
        return Err(FramingError::TooManyChunks(fragments.len()));
    }
    let total = fragments.len() as u8;
    Ok(fragments
        .into_iter()
        .enumerate()
        .map(|(i, frag)| {
            let mut packet = Vec::with_capacity(HEADER_BYTES + frag.len());
            packet.extend_from_slice(&[CHUNK_MAGIC, i as u8, total]);
            packet.extend_from_slice(frag);
            packet
        })
        .collect())
}

/// Reassemble chunked writes, strictly in order.
///
/// Index 0, or a change in the total, starts a new message. An out-of-order
/// chunk or an oversize message discards what has been collected.
#[derive(Debug, Clone)]
pub struct ChunkAssembler {
    max_bytes: usize,
    buf: Vec<u8>,
    total: u8,
    next: u8,
}

impl Default for ChunkAssembler {
    fn default() -> Self {
        Self::new(MAX_MESSAGE_BYTES)
    }
}

impl ChunkAssembler {
    pub fn new(max_bytes: usize) -> Self {
        ChunkAssembler {
            max_bytes,
            buf: Vec::new(),
            total: 0,
            next: 0,
        }
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.total = 0;
        self.next = 0;
    }

    /// Add one write; returns a complete message once one is available.
    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < HEADER_BYTES || packet[0] != CHUNK_MAGIC {
            return Some(packet.to_vec());
        }
        let (index, total, fragment) = (packet[1], packet[2], &packet[HEADER_BYTES..]);
        if total == 0 {
            self.reset();
            return None;
        }
        if index == 0 || total != self.total {
            self.reset();
            self.total = total;
        }
        if index != self.next || index >= self.total {
            self.reset();
            return None;
        }
        if self.buf.len() + fragment.len() > self.max_bytes {
            self.reset();
            return None;
        }
        self.buf.extend_from_slice(fragment);
        self.next = index + 1;
        if self.next < self.total {
            return None;
        }
        let message = std::mem::take(&mut self.buf);
        self.reset();
        Some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_payload_follows_mtu() {
        for (mtu, per_chunk) in [(23u16, 17usize), (185, 157), (256, 157), (3, 17)] {
            let chunks = encode_chunks(&[b'x'; 1000], mtu).unwrap();
            assert!(
                chunks[..chunks.len() - 1]
                    .iter()
                    .all(|c| c.len() - 3 == per_chunk),
                "mtu {mtu}"
            );
            let joined: Vec<u8> = chunks.iter().flat_map(|c| c[3..].to_vec()).collect();
            assert_eq!(joined, vec![b'x'; 1000]);
        }
    }

    #[test]
    fn chunk_headers() {
        let chunks = encode_chunks(&[b'a'; 40], 23).unwrap();
        let heads: Vec<&[u8]> = chunks.iter().map(|c| &c[..3]).collect();
        assert_eq!(
            heads,
            [&[0xfe, 0, 3][..], &[0xfe, 1, 3][..], &[0xfe, 2, 3][..]]
        );
    }

    #[test]
    fn empty_message_is_one_chunk() {
        assert_eq!(
            encode_chunks(b"", DEFAULT_ATT_MTU).unwrap(),
            [vec![0xfe, 0, 1]]
        );
    }

    #[test]
    fn too_many_chunks_is_an_error() {
        assert_eq!(
            encode_chunks(&vec![b'x'; 17 * 255 + 1], 23),
            Err(FramingError::TooManyChunks(256))
        );
        assert_eq!(encode_chunks(&vec![b'x'; 17 * 255], 23).unwrap().len(), 255);
    }

    #[test]
    fn tiny_mtu_still_makes_progress() {
        for mtu in 0..7 {
            let chunks = encode_chunks(b"abcdef", mtu).unwrap();
            assert!(chunks.iter().all(|c| c.len() > 3), "mtu {mtu}");
        }
    }

    #[test]
    fn packets_never_exceed_the_limit() {
        let chunks = encode_chunks(&vec![0u8; 5000], 517).unwrap();
        assert!(chunks.iter().all(|c| c.len() <= MAX_PACKET_BYTES));
    }

    #[test]
    fn round_trip() {
        let message: Vec<u8> = (0..=255u8).cycle().take(2560).collect();
        let mut assembler = ChunkAssembler::default();
        let results: Vec<_> = encode_chunks(&message, 185)
            .unwrap()
            .iter()
            .map(|c| assembler.feed(c))
            .collect();
        assert_eq!(results.last().unwrap().as_deref(), Some(&message[..]));
        assert!(results[..results.len() - 1].iter().all(Option::is_none));
    }

    #[test]
    fn plain_write_passes_through() {
        let plain = br#"{"action":"get_device_info"}"#;
        assert_eq!(ChunkAssembler::default().feed(plain).unwrap(), plain);
        // Short writes are never chunks, even starting with the magic byte.
        assert_eq!(
            ChunkAssembler::default().feed(&[0xfe, 0]),
            Some(vec![0xfe, 0])
        );
        assert_eq!(ChunkAssembler::default().feed(b""), Some(vec![]));
    }

    #[test]
    fn out_of_order_chunk_discards_the_message() {
        let chunks = encode_chunks(&[b'y'; 60], 23).unwrap();
        let mut assembler = ChunkAssembler::default();
        assert_eq!(assembler.feed(&chunks[0]), None);
        assert_eq!(assembler.feed(&chunks[2]), None);
        assert_eq!(assembler.feed(&chunks[1]), None);
        assert_eq!(assembler.feed(&chunks[3]), None);
    }

    #[test]
    fn index_zero_restarts_the_message() {
        let old = encode_chunks(&[b'o'; 60], 23).unwrap();
        let new = encode_chunks(&[b'n'; 30], 23).unwrap();
        let mut assembler = ChunkAssembler::default();
        assembler.feed(&old[0]);
        assembler.feed(&old[1]);
        let last = new.iter().map(|c| assembler.feed(c)).last().unwrap();
        assert_eq!(last, Some(vec![b'n'; 30]));
    }

    #[test]
    fn changed_total_mid_message_discards_it() {
        let mut assembler = ChunkAssembler::default();
        assembler.feed(b"\xfe\x00\x03abc");
        assert_eq!(assembler.feed(b"\xfe\x01\x02def"), None);
        assert_eq!(assembler.feed(b"\xfe\x02\x03ghi"), None);
    }

    #[test]
    fn zero_total_is_ignored() {
        assert_eq!(ChunkAssembler::default().feed(b"\xfe\x00\x00abc"), None);
    }

    #[test]
    fn index_beyond_total_is_ignored() {
        assert_eq!(ChunkAssembler::default().feed(b"\xfe\x05\x02abc"), None);
    }

    #[test]
    fn oversize_message_is_discarded() {
        let mut assembler = ChunkAssembler::new(20);
        let chunks = encode_chunks(&[b'z'; 30], 23).unwrap();
        let results: Vec<_> = chunks.iter().map(|c| assembler.feed(c)).collect();
        assert_eq!(results, [None, None]);
    }

    #[test]
    fn a_message_at_the_limit_is_kept() {
        let mut assembler = ChunkAssembler::new(34);
        let chunks = encode_chunks(&[b'z'; 34], 23).unwrap();
        let last = chunks.iter().map(|c| assembler.feed(c)).last().unwrap();
        assert_eq!(last, Some(vec![b'z'; 34]));
    }

    #[test]
    fn the_assembler_is_reusable_after_a_message() {
        let mut assembler = ChunkAssembler::default();
        for _ in 0..3 {
            let chunks = encode_chunks(&[b'q'; 50], 23).unwrap();
            let last = chunks.iter().map(|c| assembler.feed(c)).last().unwrap();
            assert_eq!(last, Some(vec![b'q'; 50]));
        }
    }
}
