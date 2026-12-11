// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/noise/transport.py,
// linux/src/musegadget/streaming.py and linux/src/musegadget/link_client.py (framing helpers).
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! The synchronous Noise transport and the pure framing helpers around it.
//!
//! * [`NoiseTransport`] (SDK `noise/transport.py`): turns requests, body
//!   chunks and resets into encrypted WebSocket messages, and decrypts and
//!   reassembles the server's frames. Every WebSocket binary message after the
//!   handshake is exactly one `CipherState::encrypt(b"", NoiseTransportFrame)`;
//!   one `ServiceRequest` / `ServiceResponse` may span several of them.
//! * [`encode_control_message`] / [`ControlMessageDecoder`] (SDK
//!   `link_client.encode_message` / `MessageDecoder`): the control stream's
//!   little-endian `u32` length-prefixed JSON messages.
//! * [`NdjsonDecoder`] (SDK `streaming.read_ndjson`) and [`ChatEventDecoder`]
//!   (the line handling in SDK `LinkSession.subscribe_chat`): NDJSON line
//!   splitters with the SDK's size bounds.
//!
//! Nothing here does I/O; [`crate::muse::connection`] drives it.
//!
//! One deliberate difference from the SDK: JSON objects keep serde_json's
//! sorted key order (the SDK keeps insertion order). Both are valid JSON to the
//! VM; the byte-exact vectors use alphabetically ordered keys.

use serde_json::{Map, Value};
use thiserror::Error;

use super::envelope::{
    ApplicationRequest, ApplicationResponse, BodyChunk, Header, Reset, ResetCode, ServiceFrame,
    ServiceFrameBody, ServiceRequest, ServiceResponse, ServiceType, decode_service_frame,
    decode_service_request, decode_service_response, encode_service_frame, encode_service_request,
    encode_service_response,
};
use super::framing::{
    FramingError, NoiseFrameDecoder, encode_noise_frames, encode_noise_frames_with_id,
};
use super::noise::{CipherState, NoiseError};
use super::proto::ProtoError;

/// Empty associated data for transport frames.
pub const EMPTY_AD: &[u8] = b"";

/// Control stream path and service (SDK `link_client.CONTROL_PATH` / `CONTROL_SERVICE`).
pub const CONTROL_PATH: &str = "/api/gadget/control";
pub const CONTROL_SERVICE: ServiceType = ServiceType::Gadget;

/// Largest inbound control message (4 MiB).
pub const MAX_INBOUND_MESSAGE: usize = 4 * 1024 * 1024;
/// The VM's documented limit for one device control message, length prefix
/// included (SDK `MAX_CONTROL_MESSAGE_BYTES`).
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 256 * 1024;

/// Streaming limits from SDK `streaming.py`.
pub const MAX_BUFFER_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUFFER_CHUNKS: usize = 256;
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
pub const MAX_ERROR_BYTES: usize = 64 * 1024;
pub const MAX_SEND_BYTES: usize = 64 * 1024;
/// Largest NDJSON chat event (SDK `link_client.MAX_CHAT_EVENT_BYTES`).
pub const MAX_CHAT_EVENT_BYTES: usize = 256 * 1024;

/// Errors from [`NoiseTransport`]. After any of them the transport is dead.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    /// A previous call failed (the SDK's `NoiseProtocolError`).
    #[error("NoiseTransport: dead after prior failure")]
    Dead,
    #[error("unknown noise service: {0}")]
    UnknownService(String),
    #[error("empty ServiceResponse payload")]
    EmptyPayload,
    /// The server sent a request frame, which only the client may.
    #[error("NoiseTransport: unexpected request frame from server")]
    UnexpectedRequest,
    #[error(transparent)]
    Noise(#[from] NoiseError),
    #[error(transparent)]
    Framing(#[from] FramingError),
    #[error(transparent)]
    Proto(#[from] ProtoError),
}

/// Look up a service by the SDK's name (`SERVICE_MAP`).
pub fn service_from_name(name: &str) -> Result<ServiceType, TransportError> {
    match name {
        "daemon" => Ok(ServiceType::Daemon),
        "sentinel" => Ok(ServiceType::Sentinel),
        "vault" => Ok(ServiceType::Vault),
        "authd" => Ok(ServiceType::Authd),
        "gadget" => Ok(ServiceType::Gadget),
        other => Err(TransportError::UnknownService(other.to_string())),
    }
}

/// The WebSocket messages for one request, and the stream they belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedFrames {
    pub stream_id: i64,
    pub frames: Vec<Vec<u8>>,
}

/// What the server's frame carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptedBody {
    Response(ApplicationResponse),
    BodyChunk(BodyChunk),
    Reset(Reset),
}

/// One reassembled, typed server frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedFrame {
    pub stream_id: i64,
    pub body: DecryptedBody,
}

impl DecryptedFrame {
    /// The SDK's `kind` string.
    pub fn kind(&self) -> &'static str {
        match self.body {
            DecryptedBody::Response(_) => "response",
            DecryptedBody::BodyChunk(_) => "body_chunk",
            DecryptedBody::Reset(_) => "reset",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ChunkIds {
    Random,
    Sequence(i64),
}

/// Client side of the encrypted frame layer (SDK `NoiseTransport`).
///
/// Failures are sticky, as in the SDK: once any call errors, every later call
/// returns [`TransportError::Dead`] and the connection must be dropped.
#[derive(Debug)]
pub struct NoiseTransport {
    send: CipherState,
    recv: CipherState,
    decoder: NoiseFrameDecoder,
    next_stream_id: i64,
    dead: bool,
    chunk_ids: ChunkIds,
}

impl NoiseTransport {
    pub fn new(send: CipherState, recv: CipherState) -> Self {
        Self {
            send,
            recv,
            decoder: NoiseFrameDecoder::new(),
            next_stream_id: 1,
            dead: false,
            chunk_ids: ChunkIds::Random,
        }
    }

    /// Test-only: use chunk ids `start`, `start + 1`, ... instead of random ones.
    #[doc(hidden)]
    pub fn use_sequential_chunk_ids_for_test(&mut self, start: i64) {
        self.chunk_ids = ChunkIds::Sequence(start);
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// The id the next request will get.
    pub fn next_stream_id(&self) -> i64 {
        self.next_stream_id
    }

    fn assert_alive(&self) -> Result<(), TransportError> {
        if self.dead {
            Err(TransportError::Dead)
        } else {
            Ok(())
        }
    }

    fn guard<T>(&mut self, r: Result<T, TransportError>) -> Result<T, TransportError> {
        if r.is_err() {
            self.dead = true;
        }
        r
    }

    /// A complete request (headers, body and end of body in one message).
    pub fn encrypt_http_request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
    ) -> Result<EncryptedFrames, TransportError> {
        self.send_application_request(method, path, body, service, headers, true)
    }

    /// The head of a request whose body follows as chunks.
    pub fn start_stream_request(
        &mut self,
        method: &str,
        path: &str,
        service: ServiceType,
        headers: &[Header],
    ) -> Result<EncryptedFrames, TransportError> {
        self.send_application_request(method, path, b"", service, headers, false)
    }

    fn send_application_request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
        end_body: bool,
    ) -> Result<EncryptedFrames, TransportError> {
        self.assert_alive()?;
        let stream_id = self.next_stream_id;
        self.next_stream_id += 1;
        let request = ApplicationRequest {
            verb: method.to_string(),
            path: path.to_string(),
            headers: headers.to_vec(),
            body: body.to_vec(),
            end_body,
        };
        let frame = ServiceFrame::request(stream_id, request);
        let r = self
            .encrypt_request(service, &frame)
            .map(|frames| EncryptedFrames { stream_id, frames });
        self.guard(r)
    }

    pub fn encrypt_body_chunk(
        &mut self,
        stream_id: i64,
        data: &[u8],
        service: ServiceType,
        end_body: bool,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.assert_alive()?;
        let frame = ServiceFrame::body_chunk(
            stream_id,
            BodyChunk {
                data: data.to_vec(),
                end_body,
            },
        );
        let r = self.encrypt_request(service, &frame);
        self.guard(r)
    }

    pub fn encrypt_reset(
        &mut self,
        stream_id: i64,
        service: ServiceType,
        reason: &str,
        code: ResetCode,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.assert_alive()?;
        let frame = ServiceFrame::reset(
            stream_id,
            Reset {
                code,
                reason: reason.to_string(),
            },
        );
        let r = self.encrypt_request(service, &frame);
        self.guard(r)
    }

    /// Decrypt one WebSocket binary message. `Ok(None)` means the message was
    /// one chunk of a larger frame (or carried no recognised frame body).
    pub fn decrypt_frame(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Option<DecryptedFrame>, TransportError> {
        self.assert_alive()?;
        let r = self.decrypt_inner(ciphertext);
        self.guard(r)
    }

    fn decrypt_inner(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Option<DecryptedFrame>, TransportError> {
        let plain = self.recv.decrypt_with_ad(EMPTY_AD, ciphertext)?;
        let Some(reassembled) = self.decoder.decode(&plain)? else {
            return Ok(None);
        };
        let response = decode_service_response(&reassembled)?;
        if response.payload.is_empty() {
            return Err(TransportError::EmptyPayload);
        }
        let frame = decode_service_frame(&response.payload)?;
        let stream_id = frame.stream_id;
        let body = match frame.body {
            Some(ServiceFrameBody::Response(r)) => DecryptedBody::Response(r),
            Some(ServiceFrameBody::BodyChunk(c)) => DecryptedBody::BodyChunk(c),
            Some(ServiceFrameBody::Reset(r)) => DecryptedBody::Reset(r),
            Some(ServiceFrameBody::Request(_)) => return Err(TransportError::UnexpectedRequest),
            None => return Ok(None),
        };
        Ok(Some(DecryptedFrame { stream_id, body }))
    }

    fn encrypt_request(
        &mut self,
        service: ServiceType,
        frame: &ServiceFrame,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let frame_bytes = encode_service_frame(frame);
        let request_bytes = encode_service_request(&ServiceRequest {
            service,
            payload: frame_bytes,
        });
        let proto_frames = match self.chunk_ids {
            ChunkIds::Random => encode_noise_frames(&request_bytes)?,
            ChunkIds::Sequence(next) => {
                self.chunk_ids = ChunkIds::Sequence(next + 1);
                encode_noise_frames_with_id(&request_bytes, next)?
            }
        };
        proto_frames
            .iter()
            .map(|f| self.send.encrypt_with_ad(EMPTY_AD, f).map_err(Into::into))
            .collect()
    }
}

/// Decode the `ServiceFrame` inside a reassembled `ServiceRequest` (the
/// server's view of what the device sent).
pub fn decode_request_envelope(data: &[u8]) -> Result<ServiceFrame, ProtoError> {
    let request = decode_service_request(data)?;
    decode_service_frame(&request.payload)
}

/// Wrap a server frame in a `ServiceResponse`, ready for noise framing.
pub fn encode_response_envelope(frame: &ServiceFrame) -> Vec<u8> {
    encode_service_response(&ServiceResponse {
        payload: encode_service_frame(frame),
    })
}

// ---------------------------------------------------------------------------
// Control stream messages
// ---------------------------------------------------------------------------

/// Errors from the control-message codec.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControlError {
    #[error("inbound message too large: {0}")]
    InboundTooLarge(u64),
    #[error("control message is {len} bytes; the VM accepts at most {max}")]
    OutboundTooLarge { len: usize, max: usize },
    #[error("control message is not serializable")]
    Unserializable,
}

/// Compact JSON with every non-ASCII character escaped, like Python's
/// `json.dumps(obj, separators=(",", ":"))`.
fn compact_ascii_json(value: &Value) -> Result<Vec<u8>, ControlError> {
    let text = serde_json::to_string(value).map_err(|_| ControlError::Unserializable)?;
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if (' '..='~').contains(&ch) {
            out.push(ch);
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(out.into_bytes())
}

/// Encode one control message: `u32` little-endian length, then compact JSON.
///
/// Fails when the result (prefix included) exceeds
/// [`MAX_CONTROL_MESSAGE_BYTES`], the VM's per-message limit.
pub fn encode_control_message(message: &Value) -> Result<Vec<u8>, ControlError> {
    let json = compact_ascii_json(message)?;
    let total = json.len() + 4;
    if total > MAX_CONTROL_MESSAGE_BYTES {
        return Err(ControlError::OutboundTooLarge {
            len: total,
            max: MAX_CONTROL_MESSAGE_BYTES,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Splits the control stream into length-prefixed JSON messages. A message may
/// span body chunks, so bytes are buffered until complete.
#[derive(Debug, Default)]
pub struct ControlMessageDecoder {
    buf: Vec<u8>,
}

impl ControlMessageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed bytes; returns every complete JSON-object message. Zero-length
    /// messages (keepalives), malformed JSON and non-object values are dropped.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Value>, ControlError> {
        self.buf.extend_from_slice(data);
        let mut messages = Vec::new();
        let mut offset = 0;
        while self.buf.len() - offset >= 4 {
            let length =
                u32::from_le_bytes(self.buf[offset..offset + 4].try_into().expect("4 bytes"))
                    as usize;
            if length > MAX_INBOUND_MESSAGE {
                self.buf.drain(..offset);
                return Err(ControlError::InboundTooLarge(length as u64));
            }
            if self.buf.len() - offset < 4 + length {
                break;
            }
            let raw = &self.buf[offset + 4..offset + 4 + length];
            offset += 4 + length;
            if raw.is_empty() {
                continue; // keepalive
            }
            match serde_json::from_slice::<Value>(raw) {
                Ok(v @ Value::Object(_)) => messages.push(v),
                Ok(_) => {}
                Err(_) => {
                    // Never log the content: it can carry tokens or user data.
                    tracing::warn!(len = length, "dropping malformed control message");
                }
            }
        }
        self.buf.drain(..offset);
        Ok(messages)
    }
}

// ---------------------------------------------------------------------------
// NDJSON
// ---------------------------------------------------------------------------

/// Errors from [`NdjsonDecoder`] and [`ChatEventDecoder`]; texts match the SDK.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NdjsonError {
    #[error("NDJSON line too large")]
    LineTooLarge,
    #[error("invalid NDJSON record")]
    InvalidRecord,
    #[error("NDJSON record must be an object")]
    NotAnObject,
    #[error("response ended within an NDJSON record")]
    Truncated,
    #[error("Muse chat event exceeds 256 KiB")]
    ChatEventTooLarge,
}

/// What a decoder produced from one chunk: every item completed before the
/// first error, and that error. (The SDK's decoders are generators, so items
/// ahead of a bad line are delivered before the failure is raised.)
#[derive(Debug, Clone, PartialEq)]
pub struct Batch<T> {
    pub items: Vec<T>,
    pub error: Option<NdjsonError>,
}

impl<T> Batch<T> {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            error: None,
        }
    }

    /// Drop the items when there was an error.
    pub fn into_result(self) -> Result<Vec<T>, NdjsonError> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(self.items),
        }
    }
}

/// Incremental splitter shared by both decoders: appends `chunk` to `pending`
/// and returns each complete (LF-terminated) line, bounded by `max`. On
/// overflow it returns the lines completed so far and the error.
fn split_lines(
    pending: &mut Vec<u8>,
    chunk: &[u8],
    max: usize,
    too_large: &NdjsonError,
) -> (Vec<Vec<u8>>, Option<NdjsonError>) {
    let mut lines = Vec::new();
    let mut offset = 0;
    while offset < chunk.len() {
        let newline = chunk[offset..].iter().position(|&b| b == b'\n');
        let end = newline.map_or(chunk.len(), |n| offset + n + 1);
        if pending.len() + end - offset > max {
            return (lines, Some(too_large.clone()));
        }
        pending.extend_from_slice(&chunk[offset..end]);
        offset = end;
        if newline.is_some() {
            lines.push(std::mem::take(pending));
        }
    }
    (lines, None)
}

fn is_blank(line: &[u8]) -> bool {
    line.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// Strict NDJSON reader (SDK `streaming.read_ndjson`): arbitrarily fragmented
/// UTF-8 input, bounded per line. LF is required even on the last record; CRLF
/// and blank lines are accepted. Malformed JSON, non-object records and a
/// truncated final line are errors. After an error the decoder is sticky: it
/// returns the same error and no items.
#[derive(Debug)]
pub struct NdjsonDecoder {
    pending: Vec<u8>,
    max_line_bytes: usize,
    failed: Option<NdjsonError>,
}

impl Default for NdjsonDecoder {
    fn default() -> Self {
        Self::new(MAX_LINE_BYTES)
    }
}

impl NdjsonDecoder {
    pub fn new(max_line_bytes: usize) -> Self {
        assert!(max_line_bytes >= 1, "line limit must be positive");
        Self {
            pending: Vec::new(),
            max_line_bytes,
            failed: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Batch<Map<String, Value>> {
        let mut batch = Batch::new();
        if let Some(e) = &self.failed {
            batch.error = Some(e.clone());
            return batch;
        }
        let (lines, mut error) = split_lines(
            &mut self.pending,
            chunk,
            self.max_line_bytes,
            &NdjsonError::LineTooLarge,
        );
        for line in lines {
            if is_blank(&line) {
                continue;
            }
            match serde_json::from_slice::<Value>(&line) {
                Ok(Value::Object(map)) => batch.items.push(map),
                Ok(_) => {
                    error = Some(NdjsonError::NotAnObject);
                    break;
                }
                Err(_) => {
                    error = Some(NdjsonError::InvalidRecord);
                    break;
                }
            }
        }
        self.failed = error.clone();
        batch.error = error;
        batch
    }

    /// Call at end of input: fails when the last line had no LF.
    pub fn finish(&self) -> Result<(), NdjsonError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(NdjsonError::Truncated)
        }
    }
}

/// Lenient chat-event splitter (SDK `LinkSession.subscribe_chat`): events are
/// objects with `"type": "event"`; malformed lines and other objects are
/// dropped; a final line without LF still counts; a line over 256 KiB is an
/// error (sticky, like [`NdjsonDecoder`]).
#[derive(Debug, Default)]
pub struct ChatEventDecoder {
    pending: Vec<u8>,
    failed: Option<NdjsonError>,
}

impl ChatEventDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    fn event(raw: &[u8]) -> Option<Value> {
        if is_blank(raw) {
            return None;
        }
        match serde_json::from_slice::<Value>(raw) {
            Ok(v) => {
                if v.get("type").and_then(Value::as_str) == Some("event") && v.is_object() {
                    Some(v)
                } else {
                    None
                }
            }
            Err(_) => {
                // Never log the content: it can carry user data.
                tracing::warn!(len = raw.len(), "dropping malformed chat event");
                None
            }
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Batch<Value> {
        let mut batch = Batch::new();
        if let Some(e) = &self.failed {
            batch.error = Some(e.clone());
            return batch;
        }
        let (lines, error) = split_lines(
            &mut self.pending,
            chunk,
            MAX_CHAT_EVENT_BYTES,
            &NdjsonError::ChatEventTooLarge,
        );
        batch.items = lines.iter().filter_map(|l| Self::event(l)).collect();
        self.failed = error.clone();
        batch.error = error;
        batch
    }

    /// End of input: the unterminated last line, if it is an event.
    pub fn finish(&mut self) -> Option<Value> {
        if self.failed.is_some() {
            return None;
        }
        let raw = std::mem::take(&mut self.pending);
        Self::event(&raw)
    }
}

/// A peer that plays the VM's side of the encrypted layer, for tests.
#[cfg(test)]
pub(crate) mod test_peer {
    use super::*;

    /// The responder's cipher states plus request reassembly.
    pub(crate) struct VmSide {
        pub send: CipherState,
        pub recv: CipherState,
        decoder: NoiseFrameDecoder,
    }

    impl VmSide {
        pub fn new(send: CipherState, recv: CipherState) -> Self {
            Self {
                send,
                recv,
                decoder: NoiseFrameDecoder::new(),
            }
        }

        /// Decrypt one device message; `Some` once a whole request is in.
        pub fn decode(&mut self, ciphertext: &[u8]) -> Option<(ServiceType, ServiceFrame)> {
            let plain = self.recv.decrypt(ciphertext).expect("vm decrypt");
            let assembled = self.decoder.decode(&plain).expect("vm reassemble")?;
            let request = decode_service_request(&assembled).expect("service request");
            let frame = decode_service_frame(&request.payload).expect("service frame");
            Some((request.service, frame))
        }

        /// Encrypted messages for one server frame.
        pub fn frames(&mut self, frame: &ServiceFrame) -> Vec<Vec<u8>> {
            encode_noise_frames(&encode_response_envelope(frame))
                .expect("frames")
                .iter()
                .map(|f| self.send.encrypt(f).expect("vm encrypt"))
                .collect()
        }
    }

    pub(crate) fn pair(key_a: u8, key_b: u8) -> (NoiseTransport, VmSide) {
        let ka = [key_a; 32];
        let kb = [key_b; 32];
        (
            NoiseTransport::new(
                CipherState::from_key_for_test(&ka),
                CipherState::from_key_for_test(&kb),
            ),
            VmSide::new(
                CipherState::from_key_for_test(&kb),
                CipherState::from_key_for_test(&ka),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_peer::pair;
    use super::*;
    use crate::muse::proto::tests::{sha256_hex, unhex};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 131 + 7) % 251) as u8).collect()
    }

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/muse/transport_v1.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(v["sdk_commit"], crate::muse::MUSE_SDK_COMMIT);
        v
    }

    fn key(v: &Value) -> [u8; 32] {
        unhex(v.as_str().unwrap()).try_into().unwrap()
    }

    fn check_ct(rec: &Value, ct: &[u8]) {
        assert_eq!(ct.len() as u64, rec["len"].as_u64().unwrap());
        assert_eq!(sha256_hex(ct), rec["sha256"].as_str().unwrap());
        if let Some(full) = rec.get("hex") {
            assert_eq!(hex(ct), full.as_str().unwrap());
        }
    }

    fn headers_of(v: &Value) -> Vec<Header> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|h| Header::new(h[0].as_str().unwrap(), h[1].as_str().unwrap()))
            .collect()
    }

    fn service_of(v: &Value) -> ServiceType {
        service_from_name(v.as_str().unwrap()).unwrap()
    }

    fn body_of(op: &Value) -> Vec<u8> {
        pattern(op["body_len"].as_u64().unwrap() as usize)
    }

    #[test]
    fn golden_encrypt_sequence() {
        let v = vectors();
        let k = &v["keys"];
        let mut t = NoiseTransport::new(
            CipherState::from_key_for_test(&key(&k["device_send"])),
            CipherState::from_key_for_test(&key(&k["device_recv"])),
        );
        t.use_sequential_chunk_ids_for_test(v["first_chunk_id"].as_i64().unwrap());
        for op in v["encrypt"].as_array().unwrap() {
            let (stream_id, frames) = match op["op"].as_str().unwrap() {
                "http_request" => {
                    let e = t
                        .encrypt_http_request(
                            op["method"].as_str().unwrap(),
                            op["path"].as_str().unwrap(),
                            &body_of(op),
                            service_of(&op["service"]),
                            &headers_of(&op["headers"]),
                        )
                        .unwrap();
                    (Some(e.stream_id), e.frames)
                }
                "start_stream" => {
                    let e = t
                        .start_stream_request(
                            op["method"].as_str().unwrap(),
                            op["path"].as_str().unwrap(),
                            service_of(&op["service"]),
                            &headers_of(&op["headers"]),
                        )
                        .unwrap();
                    (Some(e.stream_id), e.frames)
                }
                "body_chunk" => (
                    None,
                    t.encrypt_body_chunk(
                        op["stream_id"].as_i64().unwrap(),
                        &body_of(op),
                        service_of(&op["service"]),
                        op["end_body"].as_bool().unwrap(),
                    )
                    .unwrap(),
                ),
                "reset" => (
                    None,
                    t.encrypt_reset(
                        op["stream_id"].as_i64().unwrap(),
                        service_of(&op["service"]),
                        op["reason"].as_str().unwrap(),
                        ResetCode::from_i32(op["code"].as_i64().unwrap() as i32).unwrap(),
                    )
                    .unwrap(),
                ),
                other => panic!("unknown op {other}"),
            };
            if let Some(id) = stream_id {
                assert_eq!(id, op["expect_stream_id"].as_i64().unwrap(), "{op}");
            }
            let want = op["frames"].as_array().unwrap();
            assert_eq!(frames.len(), want.len(), "{op}");
            for (f, w) in frames.iter().zip(want) {
                check_ct(w, f);
            }
        }
    }

    fn describe(frame: &DecryptedFrame) -> Value {
        match &frame.body {
            DecryptedBody::Response(r) => serde_json::json!({
                "kind": "response", "stream_id": frame.stream_id, "status": r.status,
                "headers": r.headers.iter().map(|h| [h.key.clone(), h.value.clone()]).collect::<Vec<_>>(),
                "body_len": r.body.len(), "body_sha256": sha256_hex(&r.body),
                "end_body": r.end_body,
            }),
            DecryptedBody::BodyChunk(c) => serde_json::json!({
                "kind": "body_chunk", "stream_id": frame.stream_id,
                "body_len": c.data.len(), "body_sha256": sha256_hex(&c.data),
                "end_body": c.end_body,
            }),
            DecryptedBody::Reset(r) => serde_json::json!({
                "kind": "reset", "stream_id": frame.stream_id,
                "code": r.code.as_i32(), "reason": r.reason,
            }),
        }
    }

    #[test]
    fn golden_decrypt_sequences() {
        let v = vectors();
        let k = &v["keys"];
        for seq in v["decrypt"].as_array().unwrap() {
            let mut t = NoiseTransport::new(
                CipherState::from_key_for_test(&key(&k["device_send"])),
                CipherState::from_key_for_test(&key(&k["device_recv"])),
            );
            let id = seq["id"].as_str().unwrap();
            for step in seq["steps"].as_array().unwrap() {
                let ct = unhex(step["ciphertext"].as_str().unwrap());
                let got = t.decrypt_frame(&ct);
                match step["expect"].as_str().unwrap() {
                    "partial" => assert_eq!(got.unwrap(), None, "{id}"),
                    "frame" => {
                        let f = got.unwrap().expect("frame");
                        assert_eq!(describe(&f), step["frame"], "{id}");
                    }
                    "none" => assert_eq!(got.unwrap(), None, "{id}"),
                    "error" => {
                        let err = got.unwrap_err();
                        assert_eq!(err.to_string(), step["message"].as_str().unwrap(), "{id}");
                        assert!(t.is_dead());
                    }
                    other => panic!("unknown expectation {other}"),
                }
            }
        }
    }

    #[test]
    fn golden_control_encoding() {
        let v = vectors();
        for c in v["control_encode"].as_array().unwrap() {
            let got = encode_control_message(&c["message"]).unwrap();
            assert_eq!(hex(&got), c["hex"].as_str().unwrap(), "{}", c["message"]);
        }
    }

    #[test]
    fn golden_control_decoding() {
        let v = vectors();
        for c in v["control_decode"].as_array().unwrap() {
            let mut d = ControlMessageDecoder::new();
            let mut got = Vec::new();
            let mut error = None;
            for chunk in c["chunks"].as_array().unwrap() {
                match d.feed(&unhex(chunk.as_str().unwrap())) {
                    Ok(m) => got.extend(m),
                    Err(e) => {
                        error = Some(e.to_string());
                        break;
                    }
                }
            }
            assert_eq!(
                got,
                c["messages"].as_array().unwrap().clone(),
                "{}",
                c["id"]
            );
            assert_eq!(error.as_deref(), c["error"].as_str(), "{}", c["id"]);
        }
    }

    #[test]
    fn golden_ndjson() {
        let v = vectors();
        for c in v["ndjson"].as_array().unwrap() {
            let mut d = NdjsonDecoder::new(c["max_line_bytes"].as_u64().unwrap() as usize);
            let mut got = Vec::new();
            let mut error = None;
            for chunk in c["chunks"].as_array().unwrap() {
                let b = d.feed(&unhex(chunk.as_str().unwrap()));
                got.extend(b.items.into_iter().map(Value::Object));
                if let Some(e) = b.error {
                    error = Some(e.to_string());
                    break;
                }
            }
            if error.is_none() {
                error = d.finish().err().map(|e| e.to_string());
            }
            assert_eq!(got, c["records"].as_array().unwrap().clone(), "{}", c["id"]);
            assert_eq!(error.as_deref(), c["error"].as_str(), "{}", c["id"]);
        }
    }

    #[test]
    fn golden_chat_events() {
        fn chunk_bytes(v: &Value) -> Vec<u8> {
            match v {
                Value::String(s) => unhex(s),
                spec => {
                    let mut out = unhex(spec["prefix"].as_str().unwrap());
                    let fill = unhex(spec["fill"].as_str().unwrap())[0];
                    out.extend(std::iter::repeat_n(
                        fill,
                        spec["fill_len"].as_u64().unwrap() as usize,
                    ));
                    out.extend(unhex(spec["suffix"].as_str().unwrap()));
                    out
                }
            }
        }
        let v = vectors();
        for c in v["chat_events"].as_array().unwrap() {
            let mut d = ChatEventDecoder::new();
            let mut got = Vec::new();
            let mut error = None;
            for chunk in c["chunks"].as_array().unwrap() {
                let b = d.feed(&chunk_bytes(chunk));
                got.extend(b.items);
                if let Some(e) = b.error {
                    error = Some(e.to_string());
                    break;
                }
            }
            if error.is_none() {
                got.extend(d.finish());
            }
            assert_eq!(got, c["events"].as_array().unwrap().clone(), "{}", c["id"]);
            assert_eq!(error.as_deref(), c["error"].as_str(), "{}", c["id"]);
        }
    }

    #[test]
    fn stream_ids_count_from_one_and_round_trip() {
        let (mut t, mut vm) = pair(1, 2);
        let a = t
            .encrypt_http_request("GET", "/a", b"", ServiceType::Daemon, &[])
            .unwrap();
        let b = t
            .start_stream_request("POST", "/b", ServiceType::Gadget, &[Header::new("k", "v")])
            .unwrap();
        assert_eq!((a.stream_id, b.stream_id), (1, 2));
        let (svc, frame) = vm.decode(&a.frames[0]).unwrap();
        assert_eq!(svc, ServiceType::Daemon);
        assert_eq!(frame.stream_id, 1);
        let (svc, frame) = vm.decode(&b.frames[0]).unwrap();
        assert_eq!(svc, ServiceType::Gadget);
        match frame.body {
            Some(ServiceFrameBody::Request(r)) => {
                assert!(!r.end_body);
                assert_eq!(r.headers, vec![Header::new("k", "v")]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn large_body_spans_frames_and_reassembles() {
        let (mut t, mut vm) = pair(3, 4);
        let body = pattern(150_000);
        let e = t
            .encrypt_http_request("POST", "/big", &body, ServiceType::Daemon, &[])
            .unwrap();
        assert!(e.frames.len() >= 3);
        let mut done = None;
        for (i, f) in e.frames.iter().enumerate() {
            let r = vm.decode(f);
            assert_eq!(r.is_some(), i == e.frames.len() - 1);
            done = r.or(done);
        }
        match done.unwrap().1.body {
            Some(ServiceFrameBody::Request(r)) => assert_eq!(r.body, body),
            other => panic!("{other:?}"),
        }
        // And the other direction.
        let frame = ServiceFrame::response(
            1,
            ApplicationResponse {
                status: 200,
                body: pattern(200_000),
                end_body: true,
                ..Default::default()
            },
        );
        let frames = vm.frames(&frame);
        assert!(frames.len() > 1);
        let mut got = None;
        for f in &frames {
            got = t.decrypt_frame(f).unwrap().or(got);
        }
        let got = got.unwrap();
        assert_eq!(got.kind(), "response");
        assert_eq!(got.stream_id, 1);
    }

    #[test]
    fn server_request_frame_is_rejected_and_kills_transport() {
        let (mut t, mut vm) = pair(5, 6);
        let frame = ServiceFrame::request(
            9,
            ApplicationRequest {
                verb: "GET".into(),
                path: "/".into(),
                ..Default::default()
            },
        );
        let f = &vm.frames(&frame)[0];
        assert_eq!(
            t.decrypt_frame(f).unwrap_err(),
            TransportError::UnexpectedRequest
        );
        assert!(t.is_dead());
        assert_eq!(
            t.encrypt_http_request("GET", "/", b"", ServiceType::Daemon, &[])
                .unwrap_err(),
            TransportError::Dead
        );
    }

    #[test]
    fn empty_service_response_payload_is_rejected() {
        let (mut t, mut vm) = pair(7, 8);
        let empty = encode_service_response(&ServiceResponse::default());
        let f = encode_noise_frames(&empty).unwrap();
        let ct = vm.send.encrypt(&f[0]).unwrap();
        assert_eq!(
            t.decrypt_frame(&ct).unwrap_err(),
            TransportError::EmptyPayload
        );
    }

    #[test]
    fn tampered_ciphertext_kills_transport() {
        let (mut t, mut vm) = pair(9, 10);
        let frame = ServiceFrame::body_chunk(
            1,
            BodyChunk {
                data: b"x".to_vec(),
                end_body: false,
            },
        );
        let mut ct = vm.frames(&frame).remove(0);
        ct[0] ^= 1;
        assert_eq!(
            t.decrypt_frame(&ct).unwrap_err(),
            TransportError::Noise(NoiseError::DecryptFailed)
        );
        assert!(t.is_dead());
    }

    #[test]
    fn unknown_service_name() {
        assert_eq!(service_from_name("gadget").unwrap(), ServiceType::Gadget);
        assert_eq!(
            service_from_name("nope").unwrap_err().to_string(),
            "unknown noise service: nope"
        );
    }

    #[test]
    fn control_message_limits_and_escaping() {
        let big = serde_json::json!({"x": "a".repeat(MAX_CONTROL_MESSAGE_BYTES)});
        assert!(matches!(
            encode_control_message(&big),
            Err(ControlError::OutboundTooLarge { .. })
        ));
        let m = encode_control_message(&serde_json::json!({"s": "é😀\u{7f}"})).unwrap();
        assert_eq!(
            std::str::from_utf8(&m[4..]).unwrap(),
            "{\"s\":\"\\u00e9\\ud83d\\ude00\\u007f\"}"
        );
        // Exactly at the budget is allowed.
        let overhead = encode_control_message(&serde_json::json!({"x": ""}))
            .unwrap()
            .len();
        let fits = serde_json::json!({"x": "a".repeat(MAX_CONTROL_MESSAGE_BYTES - overhead)});
        assert_eq!(
            encode_control_message(&fits).unwrap().len(),
            MAX_CONTROL_MESSAGE_BYTES
        );
    }

    #[test]
    fn control_decoder_inbound_limit() {
        let mut d = ControlMessageDecoder::new();
        let too_big = ((MAX_INBOUND_MESSAGE + 1) as u32).to_le_bytes();
        assert_eq!(
            d.feed(&too_big).unwrap_err().to_string(),
            format!("inbound message too large: {}", MAX_INBOUND_MESSAGE + 1)
        );
    }
}
