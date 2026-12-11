// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/noise/framing.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! `NoiseTransportFrame` chunking and reassembly.
//!
//! A Noise plaintext (a service envelope) is split into at most
//! [`MAX_TOTAL_CHUNKS`] chunks of at most [`MAX_CHUNK_PAYLOAD`] bytes. Each
//! chunk is a protobuf `NoiseTransportFrame`. [`NoiseFrameDecoder`] puts them
//! back together, with the same limits and rejection rules as the SDK.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use thiserror::Error;

use super::proto::{
    ProtoError, WIRE_DELIMITED, WIRE_VARINT, decode_int64, decode_uint32, put_delimited_field,
    put_varint_field, read_delimited, read_key, read_varint, signed_int64_value, skip_field,
};

pub const MAX_CHUNK_PAYLOAD: usize = 65489;
pub const MAX_PENDING_ASSEMBLIES: usize = 16;
pub const MAX_TOTAL_CHUNKS: usize = 256;
pub const MAX_ASSEMBLY_BYTES: usize = 16 * 1024 * 1024;
pub const ASSEMBLY_TTL: Duration = Duration::from_secs(60);

/// Errors from encoding or reassembling frames. Texts match the SDK's.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FramingError {
    /// Malformed protobuf in a frame.
    #[error(transparent)]
    Proto(#[from] ProtoError),
    /// A frame broke a limit or reassembly rule (the SDK's `ValueError`).
    #[error("{0}")]
    Invalid(String),
    /// The decoder failed earlier and refuses all further input (the SDK's
    /// `RuntimeError`). The caller must drop the connection.
    #[error("NoiseFrameDecoder: poisoned after prior failure")]
    Poisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseTransportFrame {
    pub chunk_id: i64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub payload: Vec<u8>,
}

impl Default for NoiseTransportFrame {
    fn default() -> Self {
        Self {
            chunk_id: 0,
            chunk_index: 0,
            total_chunks: 1,
            payload: Vec::new(),
        }
    }
}

/// Zero-valued fields are omitted, as in proto3.
pub fn encode_noise_frame(frame: &NoiseTransportFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.payload.len() + 32);
    if frame.chunk_id != 0 {
        put_varint_field(&mut out, 1, signed_int64_value(frame.chunk_id));
    }
    if frame.chunk_index != 0 {
        put_varint_field(&mut out, 2, u64::from(frame.chunk_index));
    }
    if frame.total_chunks != 0 {
        put_varint_field(&mut out, 3, u64::from(frame.total_chunks));
    }
    if !frame.payload.is_empty() {
        put_delimited_field(&mut out, 4, &frame.payload);
    }
    out
}

pub fn decode_noise_frame(data: &[u8]) -> Result<NoiseTransportFrame, ProtoError> {
    let mut frame = NoiseTransportFrame::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError("NoiseTransportFrame.chunk_id wrong wire type"));
                }
                let (raw, next) = read_varint(data, offset)?;
                offset = next;
                frame.chunk_id = decode_int64(raw);
            }
            2 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError(
                        "NoiseTransportFrame.chunk_index wrong wire type",
                    ));
                }
                let (raw, next) = read_varint(data, offset)?;
                offset = next;
                frame.chunk_index = decode_uint32(raw)?;
            }
            3 => {
                if wire != WIRE_VARINT {
                    return Err(ProtoError(
                        "NoiseTransportFrame.total_chunks wrong wire type",
                    ));
                }
                let (raw, next) = read_varint(data, offset)?;
                offset = next;
                frame.total_chunks = decode_uint32(raw)?;
            }
            4 => {
                if wire != WIRE_DELIMITED {
                    return Err(ProtoError("NoiseTransportFrame.payload wrong wire type"));
                }
                let (raw, next) = read_delimited(data, offset)?;
                offset = next;
                frame.payload = raw.to_vec();
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(frame)
}

/// Split `data` into encoded `NoiseTransportFrame`s with a random chunk id.
pub fn encode_noise_frames(data: &[u8]) -> Result<Vec<Vec<u8>>, FramingError> {
    encode_noise_frames_with_id(data, rand::random::<u64>() as i64)
}

/// Like [`encode_noise_frames`] with a caller-chosen chunk id (for tests).
pub fn encode_noise_frames_with_id(
    data: &[u8],
    chunk_id: i64,
) -> Result<Vec<Vec<u8>>, FramingError> {
    let total_chunks = data.len().div_ceil(MAX_CHUNK_PAYLOAD).max(1);
    if total_chunks > MAX_TOTAL_CHUNKS {
        return Err(FramingError::Invalid(format!(
            "payload too large for noise framing ({} bytes, {} chunks > {})",
            data.len(),
            total_chunks,
            MAX_TOTAL_CHUNKS
        )));
    }
    if data.is_empty() {
        return Ok(vec![encode_noise_frame(&NoiseTransportFrame {
            chunk_id,
            chunk_index: 0,
            total_chunks: 1,
            payload: Vec::new(),
        })]);
    }
    Ok(data
        .chunks(MAX_CHUNK_PAYLOAD)
        .enumerate()
        .map(|(index, chunk)| {
            encode_noise_frame(&NoiseTransportFrame {
                chunk_id,
                chunk_index: index as u32,
                total_chunks: total_chunks as u32,
                payload: chunk.to_vec(),
            })
        })
        .collect())
}

#[derive(Debug)]
struct Assembly {
    chunks: HashMap<u32, Vec<u8>>,
    total: u32,
    total_bytes: usize,
    created_at: Instant,
}

/// Reassembles chunked frames.
///
/// Like the SDK's decoder it is *poisoned* by any failure: every later call
/// returns [`FramingError::Poisoned`], and the connection should be dropped.
/// Assemblies expire [`ASSEMBLY_TTL`] after their first chunk (not their last
/// update), checked whenever a frame arrives.
#[derive(Default, Debug)]
pub struct NoiseFrameDecoder {
    pending: HashMap<i64, Assembly>,
    poisoned: bool,
}

impl NoiseFrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of assemblies still waiting for chunks.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Feed one frame, using the real clock. `Ok(None)` means more chunks are
    /// needed.
    pub fn decode(&mut self, frame_bytes: &[u8]) -> Result<Option<Vec<u8>>, FramingError> {
        self.decode_at(frame_bytes, Instant::now())
    }

    /// Feed one frame at an explicit time (injectable clock for tests).
    pub fn decode_at(
        &mut self,
        frame_bytes: &[u8],
        now: Instant,
    ) -> Result<Option<Vec<u8>>, FramingError> {
        if self.poisoned {
            return Err(FramingError::Poisoned);
        }
        let result = self.decode_inner(frame_bytes, now);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn decode_inner(
        &mut self,
        frame_bytes: &[u8],
        now: Instant,
    ) -> Result<Option<Vec<u8>>, FramingError> {
        let frame = decode_noise_frame(frame_bytes)?;
        if frame.total_chunks < 1 || frame.total_chunks as usize > MAX_TOTAL_CHUNKS {
            return Err(FramingError::Invalid(format!(
                "invalid totalChunks: {}",
                frame.total_chunks
            )));
        }
        if frame.chunk_index >= frame.total_chunks {
            return Err(FramingError::Invalid(format!(
                "chunkIndex {} out of range [0, {})",
                frame.chunk_index, frame.total_chunks
            )));
        }
        if frame.payload.len() > MAX_CHUNK_PAYLOAD {
            return Err(FramingError::Invalid(format!(
                "payload too large for noise frame ({} bytes)",
                frame.payload.len()
            )));
        }

        self.evict_expired(now);

        if !self.pending.contains_key(&frame.chunk_id) {
            if self.pending.len() >= MAX_PENDING_ASSEMBLIES {
                return Err(FramingError::Invalid(
                    "too many pending noise frame assemblies".into(),
                ));
            }
            self.pending.insert(
                frame.chunk_id,
                Assembly {
                    chunks: HashMap::new(),
                    total: frame.total_chunks,
                    total_bytes: 0,
                    created_at: now,
                },
            );
        }
        let assembly = self
            .pending
            .get_mut(&frame.chunk_id)
            .expect("assembly inserted above");

        if assembly.total != frame.total_chunks {
            let expected = assembly.total;
            self.pending.remove(&frame.chunk_id);
            return Err(FramingError::Invalid(format!(
                "inconsistent totalChunks for chunkId: expected {}, got {}",
                expected, frame.total_chunks
            )));
        }
        if assembly.chunks.contains_key(&frame.chunk_index) {
            self.pending.remove(&frame.chunk_id);
            return Err(FramingError::Invalid(format!(
                "duplicate chunkIndex {}",
                frame.chunk_index
            )));
        }
        assembly.total_bytes += frame.payload.len();
        if assembly.total_bytes > MAX_ASSEMBLY_BYTES {
            self.pending.remove(&frame.chunk_id);
            return Err(FramingError::Invalid(
                "assembly exceeded byte budget".into(),
            ));
        }
        assembly.chunks.insert(frame.chunk_index, frame.payload);
        if assembly.chunks.len() < assembly.total as usize {
            return Ok(None);
        }

        let mut assembly = self
            .pending
            .remove(&frame.chunk_id)
            .expect("assembly present");
        if assembly.total == 1 {
            return Ok(assembly.chunks.remove(&0));
        }
        let mut out = Vec::with_capacity(assembly.total_bytes);
        for i in 0..assembly.total {
            out.extend_from_slice(&assembly.chunks[&i]);
        }
        Ok(Some(out))
    }

    fn evict_expired(&mut self, now: Instant) {
        self.pending
            .retain(|_, a| now.saturating_duration_since(a.created_at) <= ASSEMBLY_TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::proto::tests::{sha256_hex, unhex, vectors};
    use serde_json::Value;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 131 + 7) % 251) as u8).collect()
    }

    fn sha(b: &[u8]) -> String {
        sha256_hex(b)
    }

    fn fh(id: i64, index: u32, total: u32, payload: &[u8]) -> Vec<u8> {
        encode_noise_frame(&NoiseTransportFrame {
            chunk_id: id,
            chunk_index: index,
            total_chunks: total,
            payload: payload.to_vec(),
        })
    }

    #[test]
    fn golden_vectors() {
        let v = vectors();
        let base = Instant::now();
        for c in v["framing"].as_array().unwrap() {
            let op = c["op"].as_str().unwrap();
            let ctx = format!(
                "{op}: {}",
                c.to_string().chars().take(200).collect::<String>()
            );
            match op {
                "frame" | "frame_decode_only" => {
                    let frame = NoiseTransportFrame {
                        chunk_id: c["chunk_id"].as_i64().unwrap(),
                        chunk_index: c["chunk_index"].as_u64().unwrap() as u32,
                        total_chunks: c["total_chunks"].as_u64().unwrap() as u32,
                        payload: unhex(c["payload_hex"].as_str().unwrap()),
                    };
                    let bytes = unhex(c["hex"].as_str().unwrap());
                    if op == "frame" {
                        assert_eq!(hex(&encode_noise_frame(&frame)), c["hex"].as_str().unwrap());
                    }
                    let mut expected = frame.clone();
                    if op == "frame" && expected.total_chunks == 0 {
                        // Zero is omitted on the wire; the decoder default is 1.
                        expected.total_chunks = 1;
                    }
                    assert_eq!(decode_noise_frame(&bytes).unwrap(), expected, "{ctx}");
                }
                "frame_decode_error" => {
                    let e = decode_noise_frame(&unhex(c["hex"].as_str().unwrap())).unwrap_err();
                    assert_eq!(e.to_string(), c["error"].as_str().unwrap(), "{ctx}");
                }
                "chunking" => {
                    let n = c["payload_len"].as_u64().unwrap() as usize;
                    let id = c["chunk_id"].as_i64().unwrap();
                    let data = pattern(n);
                    assert_eq!(sha(&data), c["payload_sha256"].as_str().unwrap());
                    let frames = encode_noise_frames_with_id(&data, id).unwrap();
                    let want = c["chunks"].as_array().unwrap();
                    assert_eq!(frames.len(), want.len(), "{ctx}");
                    for (fb, w) in frames.iter().zip(want) {
                        assert_eq!(fb.len() as u64, w["frame_len"].as_u64().unwrap());
                        assert_eq!(sha(fb), w["frame_sha256"].as_str().unwrap(), "{ctx}");
                        if let Some(h) = w.get("frame_hex") {
                            assert_eq!(hex(fb), h.as_str().unwrap());
                        }
                        let fr = decode_noise_frame(fb).unwrap();
                        assert_eq!(fr.chunk_index as u64, w["chunk_index"].as_u64().unwrap());
                        assert_eq!(fr.total_chunks as u64, w["total_chunks"].as_u64().unwrap());
                        assert_eq!(fr.payload.len() as u64, w["payload_len"].as_u64().unwrap());
                        assert_eq!(
                            fr.payload.first().map(|b| u64::from(*b)),
                            w["first"].as_u64()
                        );
                        assert_eq!(fr.payload.last().map(|b| u64::from(*b)), w["last"].as_u64());
                    }
                    // Round trip through the decoder.
                    let mut dec = NoiseFrameDecoder::new();
                    let mut out = None;
                    for fb in &frames {
                        out = dec.decode_at(fb, base).unwrap();
                    }
                    assert_eq!(out.unwrap(), data, "{ctx}");
                }
                "chunking_error" => {
                    let n = c["payload_len"].as_u64().unwrap() as usize;
                    let e = encode_noise_frames_with_id(&pattern(n), 1).unwrap_err();
                    assert_eq!(e.to_string(), c["error"].as_str().unwrap());
                }
                "decoder" => run_decoder_case(c, base),
                other => panic!("unknown framing op {other}"),
            }
        }
    }

    fn run_decoder_case(c: &Value, base: Instant) {
        let name = c["name"].as_str().unwrap();
        let mut dec = NoiseFrameDecoder::new();
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            let now = base + Duration::from_secs_f64(st["now"].as_f64().unwrap());
            let raw = if let Some(h) = st.get("frame_hex") {
                unhex(h.as_str().unwrap())
            } else {
                let r = &st["frame_ref"];
                let frames = encode_noise_frames_with_id(
                    &pattern(r["len"].as_u64().unwrap() as usize),
                    r["chunk_id"].as_i64().unwrap(),
                )
                .unwrap();
                frames[r["index"].as_u64().unwrap() as usize].clone()
            };
            let got = dec.decode_at(&raw, now);
            let expect = &st["expect"];
            let ctx = format!("{name} step {i}");
            if expect.is_null() {
                assert_eq!(got.as_ref().unwrap(), &None, "{ctx}");
            } else if let Some(e) = expect.get("error") {
                assert_eq!(got.unwrap_err().to_string(), e.as_str().unwrap(), "{ctx}");
            } else {
                let out = got.unwrap().unwrap_or_else(|| panic!("{ctx}: incomplete"));
                assert_eq!(out.len() as u64, expect["len"].as_u64().unwrap(), "{ctx}");
                assert_eq!(sha(&out), expect["sha256"].as_str().unwrap(), "{ctx}");
            }
        }
    }

    #[test]
    fn random_chunk_ids_differ() {
        let a = decode_noise_frame(&encode_noise_frames(b"x").unwrap()[0]).unwrap();
        let b = decode_noise_frame(&encode_noise_frames(b"x").unwrap()[0]).unwrap();
        assert_ne!(a.chunk_id, b.chunk_id);
    }

    #[test]
    fn chunk_boundaries() {
        for (n, chunks) in [
            (0, 1),
            (1, 1),
            (MAX_CHUNK_PAYLOAD, 1),
            (MAX_CHUNK_PAYLOAD + 1, 2),
        ] {
            let frames = encode_noise_frames_with_id(&pattern(n), 9).unwrap();
            assert_eq!(frames.len(), chunks, "n={n}");
            for f in &frames {
                assert!(decode_noise_frame(f).unwrap().payload.len() <= MAX_CHUNK_PAYLOAD);
            }
        }
        assert!(encode_noise_frames_with_id(&vec![0; MAX_CHUNK_PAYLOAD * 256], 1).is_ok());
        assert!(encode_noise_frames_with_id(&vec![0; MAX_CHUNK_PAYLOAD * 256 + 1], 1).is_err());
    }

    #[test]
    fn ttl_expiry_with_injected_clock() {
        let t0 = Instant::now();
        let mut dec = NoiseFrameDecoder::new();
        assert_eq!(dec.decode_at(&fh(1, 0, 2, b"a"), t0).unwrap(), None);
        assert_eq!(dec.pending_len(), 1);
        // Exactly at the TTL the assembly is still alive.
        let out = dec
            .decode_at(&fh(1, 1, 2, b"b"), t0 + ASSEMBLY_TTL)
            .unwrap();
        assert_eq!(out.unwrap(), b"ab");

        // Just past the TTL it is dropped and the late chunk starts afresh.
        let mut dec = NoiseFrameDecoder::new();
        dec.decode_at(&fh(1, 0, 2, b"a"), t0).unwrap();
        let late = t0 + ASSEMBLY_TTL + Duration::from_millis(1);
        assert_eq!(dec.decode_at(&fh(1, 1, 2, b"b"), late).unwrap(), None);
        assert_eq!(dec.pending_len(), 1);
    }

    #[test]
    fn pending_limit_and_ttl_frees_slots() {
        let t0 = Instant::now();
        let mut dec = NoiseFrameDecoder::new();
        for id in 1..=MAX_PENDING_ASSEMBLIES as i64 {
            dec.decode_at(&fh(id, 0, 2, b"a"), t0).unwrap();
        }
        let err = dec.decode_at(&fh(99, 0, 2, b"a"), t0).unwrap_err();
        assert_eq!(err.to_string(), "too many pending noise frame assemblies");
        assert_eq!(
            dec.decode_at(&fh(1, 1, 2, b"b"), t0).unwrap_err(),
            FramingError::Poisoned
        );

        let mut dec = NoiseFrameDecoder::new();
        for id in 1..=MAX_PENDING_ASSEMBLIES as i64 {
            dec.decode_at(&fh(id, 0, 2, b"a"), t0).unwrap();
        }
        let later = t0 + ASSEMBLY_TTL + Duration::from_secs(1);
        dec.decode_at(&fh(99, 0, 2, b"a"), later).unwrap();
        assert_eq!(dec.pending_len(), 1);
    }

    #[test]
    fn existing_assembly_continues_when_full() {
        let t0 = Instant::now();
        let mut dec = NoiseFrameDecoder::new();
        for id in 1..=MAX_PENDING_ASSEMBLIES as i64 {
            dec.decode_at(&fh(id, 0, 2, b"a"), t0).unwrap();
        }
        assert_eq!(
            dec.decode_at(&fh(5, 1, 2, b"b"), t0).unwrap().unwrap(),
            b"ab"
        );
    }

    #[test]
    fn failure_poisons_decoder_even_for_garbage() {
        let mut dec = NoiseFrameDecoder::new();
        assert!(matches!(
            dec.decode(&[0x0a, 0x00]),
            Err(FramingError::Proto(_))
        ));
        assert_eq!(dec.decode(&fh(1, 0, 1, b"x")), Err(FramingError::Poisoned));
    }

    #[test]
    fn mismatch_and_duplicate_drop_assembly() {
        let t0 = Instant::now();
        let mut dec = NoiseFrameDecoder::new();
        dec.decode_at(&fh(3, 0, 3, b"a"), t0).unwrap();
        assert!(dec.decode_at(&fh(3, 0, 3, b"a"), t0).is_err());
        assert_eq!(dec.pending_len(), 0);
    }

    #[test]
    fn assembly_budget_is_unreachable_with_valid_limits() {
        // 256 chunks of at most 65489 bytes stay below 16 MiB, as in the SDK.
        const { assert!(MAX_TOTAL_CHUNKS * MAX_CHUNK_PAYLOAD <= MAX_ASSEMBLY_BYTES) };
    }
}
