// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/noise/envelope.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Muse service envelope: the protobuf messages carried inside Noise frames.
//!
//! There is no `.proto` file; the SDK's Python is the schema. Field numbers:
//!
//! * `Header`: key=1, value=2
//! * `ApplicationRequest`: verb=1, path=2, headers=3, body=4, end_body=5
//! * `ApplicationResponse`: status=1 (int32), headers=2, body=3, end_body=4
//! * `BodyChunk`: data=1, end_body=2
//! * `Reset`: code=1 (int32 enum), reason=2
//! * `ServiceFrame`: stream_id=1 (int64), oneof { request=2, response=3,
//!   body_chunk=4, reset=5 }
//! * `ServiceRequest`: service=1 (enum), payload=2
//! * `ServiceResponse`: payload=1
//!
//! Zero values are omitted when encoding. Decoding skips unknown fields; for
//! repeated scalars and the `ServiceFrame` oneof the last occurrence wins.

use super::proto::{
    ProtoError, WIRE_DELIMITED, WIRE_VARINT, decode_int32, decode_int64, put_delimited_field,
    put_varint_field, read_delimited, read_key, read_varint, signed_int32_value,
    signed_int64_value, skip_field,
};

type Result<T> = std::result::Result<T, ProtoError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ServiceType {
    #[default]
    Daemon = 0,
    Sentinel = 1,
    Vault = 2,
    Authd = 3,
    /// The VM's Gadget API, the surface meant for device credentials.
    Gadget = 6,
}

impl ServiceType {
    pub const SERVICE_DAEMON: ServiceType = ServiceType::Daemon;
    pub const SERVICE_SENTINEL: ServiceType = ServiceType::Sentinel;
    pub const SERVICE_VAULT: ServiceType = ServiceType::Vault;
    pub const SERVICE_AUTHD: ServiceType = ServiceType::Authd;
    pub const SERVICE_GADGET: ServiceType = ServiceType::Gadget;

    pub fn as_u64(self) -> u64 {
        self as u64
    }

    pub fn from_u64(value: u64) -> Result<Self> {
        match value {
            0 => Ok(Self::Daemon),
            1 => Ok(Self::Sentinel),
            2 => Ok(Self::Vault),
            3 => Ok(Self::Authd),
            6 => Ok(Self::Gadget),
            _ => Err(ProtoError("unknown service type")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ResetCode {
    #[default]
    CodeUnspecified = 0,
    Cancelled = 1,
    Timeout = 2,
    ProtocolError = 3,
    RefusedStream = 4,
    InternalError = 5,
    ServiceUnavailable = 6,
}

impl ResetCode {
    pub fn as_i32(self) -> i32 {
        i32::from(self as u8)
    }

    pub fn from_i32(value: i32) -> Result<Self> {
        match value {
            0 => Ok(Self::CodeUnspecified),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Timeout),
            3 => Ok(Self::ProtocolError),
            4 => Ok(Self::RefusedStream),
            5 => Ok(Self::InternalError),
            6 => Ok(Self::ServiceUnavailable),
            _ => Err(ProtoError("unknown reset code")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    pub key: String,
    pub value: String,
}

impl Header {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationRequest {
    pub verb: String,
    pub path: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationResponse {
    pub status: i32,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BodyChunk {
    pub data: Vec<u8>,
    pub end_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reset {
    pub code: ResetCode,
    pub reason: String,
}

/// The `ServiceFrame` oneof (the SDK's `kind` + `value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceFrameBody {
    Request(ApplicationRequest),
    Response(ApplicationResponse),
    BodyChunk(BodyChunk),
    Reset(Reset),
}

/// `body` is `None` when no oneof member is set (the SDK's `kind=None`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceFrame {
    pub stream_id: i64,
    pub body: Option<ServiceFrameBody>,
}

impl ServiceFrame {
    pub fn request(stream_id: i64, request: ApplicationRequest) -> Self {
        Self {
            stream_id,
            body: Some(ServiceFrameBody::Request(request)),
        }
    }
    pub fn response(stream_id: i64, response: ApplicationResponse) -> Self {
        Self {
            stream_id,
            body: Some(ServiceFrameBody::Response(response)),
        }
    }
    pub fn body_chunk(stream_id: i64, chunk: BodyChunk) -> Self {
        Self {
            stream_id,
            body: Some(ServiceFrameBody::BodyChunk(chunk)),
        }
    }
    pub fn reset(stream_id: i64, reset: Reset) -> Self {
        Self {
            stream_id,
            body: Some(ServiceFrameBody::Reset(reset)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceRequest {
    pub service: ServiceType,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceResponse {
    pub payload: Vec<u8>,
}

fn decode_string(raw: &[u8]) -> Result<String> {
    String::from_utf8(raw.to_vec()).map_err(|_| ProtoError("invalid utf-8 string"))
}

fn expect_wire(wire: u8, want: u8, msg: &'static str) -> Result<()> {
    if wire == want {
        Ok(())
    } else {
        Err(ProtoError(msg))
    }
}

/// Read one delimited value of `field` after its key, advancing `offset`.
fn delimited<'a>(
    data: &'a [u8],
    offset: &mut usize,
    wire: u8,
    msg: &'static str,
) -> Result<&'a [u8]> {
    expect_wire(wire, WIRE_DELIMITED, msg)?;
    let (raw, next) = read_delimited(data, *offset)?;
    *offset = next;
    Ok(raw)
}

fn varint(data: &[u8], offset: &mut usize, wire: u8, msg: &'static str) -> Result<u64> {
    expect_wire(wire, WIRE_VARINT, msg)?;
    let (raw, next) = read_varint(data, *offset)?;
    *offset = next;
    Ok(raw)
}

fn put_string(out: &mut Vec<u8>, field: u32, value: &str) {
    if !value.is_empty() {
        put_delimited_field(out, field, value.as_bytes());
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    if !value.is_empty() {
        put_delimited_field(out, field, value);
    }
}

fn put_bool(out: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        put_varint_field(out, field, 1);
    }
}

pub fn encode_header(header: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, 1, &header.key);
    put_string(&mut out, 2, &header.value);
    out
}

pub fn decode_header(data: &[u8]) -> Result<Header> {
    let mut h = Header::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                h.key = decode_string(delimited(
                    data,
                    &mut offset,
                    wire,
                    "Header.key wrong wire type",
                )?)?
            }
            2 => {
                h.value = decode_string(delimited(
                    data,
                    &mut offset,
                    wire,
                    "Header.value wrong wire type",
                )?)?
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(h)
}

pub fn encode_application_request(request: &ApplicationRequest) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, 1, &request.verb);
    put_string(&mut out, 2, &request.path);
    for header in &request.headers {
        put_delimited_field(&mut out, 3, &encode_header(header));
    }
    put_bytes(&mut out, 4, &request.body);
    put_bool(&mut out, 5, request.end_body);
    out
}

pub fn decode_application_request(data: &[u8]) -> Result<ApplicationRequest> {
    let mut r = ApplicationRequest::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationRequest.verb wrong wire type",
                )?;
                r.verb = decode_string(raw)?;
            }
            2 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationRequest.path wrong wire type",
                )?;
                r.path = decode_string(raw)?;
            }
            3 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationRequest.headers wrong wire type",
                )?;
                r.headers.push(decode_header(raw)?);
            }
            4 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationRequest.body wrong wire type",
                )?;
                r.body = raw.to_vec();
            }
            5 => {
                let raw = varint(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationRequest.end_body wrong wire type",
                )?;
                r.end_body = raw != 0;
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_application_response(response: &ApplicationResponse) -> Vec<u8> {
    let mut out = Vec::new();
    if response.status != 0 {
        put_varint_field(&mut out, 1, signed_int32_value(response.status));
    }
    for header in &response.headers {
        put_delimited_field(&mut out, 2, &encode_header(header));
    }
    put_bytes(&mut out, 3, &response.body);
    put_bool(&mut out, 4, response.end_body);
    out
}

pub fn decode_application_response(data: &[u8]) -> Result<ApplicationResponse> {
    let mut r = ApplicationResponse::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                let raw = varint(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationResponse.status wrong wire type",
                )?;
                r.status = decode_int32(raw)?;
            }
            2 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationResponse.headers wrong wire type",
                )?;
                r.headers.push(decode_header(raw)?);
            }
            3 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationResponse.body wrong wire type",
                )?;
                r.body = raw.to_vec();
            }
            4 => {
                let raw = varint(
                    data,
                    &mut offset,
                    wire,
                    "ApplicationResponse.end_body wrong wire type",
                )?;
                r.end_body = raw != 0;
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_body_chunk(chunk: &BodyChunk) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, &chunk.data);
    put_bool(&mut out, 2, chunk.end_body);
    out
}

pub fn decode_body_chunk(data: &[u8]) -> Result<BodyChunk> {
    let mut c = BodyChunk::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                c.data =
                    delimited(data, &mut offset, wire, "BodyChunk.data wrong wire type")?.to_vec()
            }
            2 => {
                c.end_body = varint(
                    data,
                    &mut offset,
                    wire,
                    "BodyChunk.end_body wrong wire type",
                )? != 0
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(c)
}

pub fn encode_reset(reset: &Reset) -> Vec<u8> {
    let mut out = Vec::new();
    if reset.code != ResetCode::CodeUnspecified {
        put_varint_field(&mut out, 1, signed_int32_value(reset.code.as_i32()));
    }
    put_string(&mut out, 2, &reset.reason);
    out
}

pub fn decode_reset(data: &[u8]) -> Result<Reset> {
    let mut r = Reset::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                let raw = varint(data, &mut offset, wire, "Reset.code wrong wire type")?;
                r.code = ResetCode::from_i32(decode_int32(raw)?)?;
            }
            2 => {
                let raw = delimited(data, &mut offset, wire, "Reset.reason wrong wire type")?;
                r.reason = decode_string(raw)?;
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_service_frame(frame: &ServiceFrame) -> Vec<u8> {
    let mut out = Vec::new();
    if frame.stream_id != 0 {
        put_varint_field(&mut out, 1, signed_int64_value(frame.stream_id));
    }
    match &frame.body {
        None => {}
        Some(ServiceFrameBody::Request(r)) => {
            put_delimited_field(&mut out, 2, &encode_application_request(r))
        }
        Some(ServiceFrameBody::Response(r)) => {
            put_delimited_field(&mut out, 3, &encode_application_response(r))
        }
        Some(ServiceFrameBody::BodyChunk(c)) => {
            put_delimited_field(&mut out, 4, &encode_body_chunk(c))
        }
        Some(ServiceFrameBody::Reset(r)) => put_delimited_field(&mut out, 5, &encode_reset(r)),
    }
    out
}

pub fn decode_service_frame(data: &[u8]) -> Result<ServiceFrame> {
    let mut f = ServiceFrame::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                let raw = varint(
                    data,
                    &mut offset,
                    wire,
                    "ServiceFrame.stream_id wrong wire type",
                )?;
                f.stream_id = decode_int64(raw);
            }
            2 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceFrame.request wrong wire type",
                )?;
                f.body = Some(ServiceFrameBody::Request(decode_application_request(raw)?));
            }
            3 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceFrame.response wrong wire type",
                )?;
                f.body = Some(ServiceFrameBody::Response(decode_application_response(
                    raw,
                )?));
            }
            4 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceFrame.body_chunk wrong wire type",
                )?;
                f.body = Some(ServiceFrameBody::BodyChunk(decode_body_chunk(raw)?));
            }
            5 => {
                let raw = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceFrame.reset wrong wire type",
                )?;
                f.body = Some(ServiceFrameBody::Reset(decode_reset(raw)?));
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(f)
}

pub fn encode_service_request(request: &ServiceRequest) -> Vec<u8> {
    let mut out = Vec::new();
    if request.service != ServiceType::Daemon {
        put_varint_field(&mut out, 1, request.service.as_u64());
    }
    put_bytes(&mut out, 2, &request.payload);
    out
}

pub fn decode_service_request(data: &[u8]) -> Result<ServiceRequest> {
    let mut r = ServiceRequest::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                let raw = varint(
                    data,
                    &mut offset,
                    wire,
                    "ServiceRequest.service wrong wire type",
                )?;
                r.service = ServiceType::from_u64(raw)?;
            }
            2 => {
                r.payload = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceRequest.payload wrong wire type",
                )?
                .to_vec()
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(r)
}

pub fn encode_service_response(response: &ServiceResponse) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, &response.payload);
    out
}

pub fn decode_service_response(data: &[u8]) -> Result<ServiceResponse> {
    let mut r = ServiceResponse::default();
    let mut offset = 0;
    while offset < data.len() {
        let (field, wire, next) = read_key(data, offset)?;
        offset = next;
        match field {
            1 => {
                r.payload = delimited(
                    data,
                    &mut offset,
                    wire,
                    "ServiceResponse.payload wrong wire type",
                )?
                .to_vec()
            }
            _ => offset = skip_field(data, offset, wire)?,
        }
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::proto::tests::{unhex, vectors};
    use serde_json::Value;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn headers(v: &Value) -> Vec<Header> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|h| Header::new(h["key"].as_str().unwrap(), h["value"].as_str().unwrap()))
            .collect()
    }
    fn bytes(v: &Value, k: &str) -> Vec<u8> {
        unhex(v[k].as_str().unwrap())
    }
    fn eb(v: &Value) -> bool {
        v["end_body"].as_bool().unwrap()
    }
    fn req(v: &Value) -> ApplicationRequest {
        ApplicationRequest {
            verb: v["verb"].as_str().unwrap().into(),
            path: v["path"].as_str().unwrap().into(),
            headers: headers(&v["headers"]),
            body: bytes(v, "body_hex"),
            end_body: eb(v),
        }
    }
    fn resp(v: &Value) -> ApplicationResponse {
        ApplicationResponse {
            status: v["status"].as_i64().unwrap() as i32,
            headers: headers(&v["headers"]),
            body: bytes(v, "body_hex"),
            end_body: eb(v),
        }
    }
    fn chunk(v: &Value) -> BodyChunk {
        BodyChunk {
            data: bytes(v, "data_hex"),
            end_body: eb(v),
        }
    }
    fn reset(v: &Value) -> Reset {
        Reset {
            code: ResetCode::from_i32(v["code"].as_i64().unwrap() as i32).unwrap(),
            reason: v["reason"].as_str().unwrap().into(),
        }
    }
    fn frame(v: &Value) -> ServiceFrame {
        let id = v["stream_id"].as_i64().unwrap();
        let val = &v["value"];
        match v["kind"].as_str() {
            None => ServiceFrame {
                stream_id: id,
                body: None,
            },
            Some("request") => ServiceFrame::request(id, req(val)),
            Some("response") => ServiceFrame::response(id, resp(val)),
            Some("body_chunk") => ServiceFrame::body_chunk(id, chunk(val)),
            Some("reset") => ServiceFrame::reset(id, reset(val)),
            Some(k) => panic!("kind {k}"),
        }
    }

    #[test]
    fn golden_vectors() {
        let v = vectors();
        let cases = v["envelope"].as_array().unwrap();
        let mut errors = 0;
        for c in cases {
            let ty = c["type"].as_str().unwrap();
            let data = unhex(c["hex"].as_str().unwrap());
            let ctx = format!("{ty} {}", c["hex"]);
            if let Some(want) = c.get("error") {
                let e = match ty {
                    "header" => decode_header(&data).err(),
                    "application_request" => decode_application_request(&data).err(),
                    "application_response" => decode_application_response(&data).err(),
                    "body_chunk" => decode_body_chunk(&data).err(),
                    "reset" => decode_reset(&data).err(),
                    "service_frame" => decode_service_frame(&data).err(),
                    "service_request" => decode_service_request(&data).err(),
                    "service_response" => decode_service_response(&data).err(),
                    _ => panic!("{ty}"),
                };
                assert_eq!(e.expect(&ctx).to_string(), want.as_str().unwrap(), "{ctx}");
                errors += 1;
                continue;
            }
            let val = &c["value"];
            let canonical = c.get("decode_only").is_none();
            macro_rules! check {
                ($value:expr, $enc:ident, $dec:ident) => {{
                    let value = $value;
                    if canonical {
                        assert_eq!(hex(&$enc(&value)), c["hex"].as_str().unwrap(), "{ctx}");
                    }
                    assert_eq!($dec(&data).unwrap(), value, "{ctx}");
                }};
            }
            match ty {
                "header" => check!(
                    Header::new(val["key"].as_str().unwrap(), val["value"].as_str().unwrap()),
                    encode_header,
                    decode_header
                ),
                "application_request" => check!(
                    req(val),
                    encode_application_request,
                    decode_application_request
                ),
                "application_response" => check!(
                    resp(val),
                    encode_application_response,
                    decode_application_response
                ),
                "body_chunk" => check!(chunk(val), encode_body_chunk, decode_body_chunk),
                "reset" => check!(reset(val), encode_reset, decode_reset),
                "service_frame" => check!(frame(val), encode_service_frame, decode_service_frame),
                "service_request" => check!(
                    ServiceRequest {
                        service: ServiceType::from_u64(val["service"].as_u64().unwrap()).unwrap(),
                        payload: bytes(val, "payload_hex"),
                    },
                    encode_service_request,
                    decode_service_request
                ),
                "service_response" => check!(
                    ServiceResponse {
                        payload: bytes(val, "payload_hex")
                    },
                    encode_service_response,
                    decode_service_response
                ),
                _ => panic!("{ty}"),
            }
        }
        assert!(cases.len() > 100 && errors > 30);
    }

    #[test]
    fn service_gadget_is_six() {
        assert_eq!(ServiceType::SERVICE_GADGET.as_u64(), 6);
        assert_eq!(
            encode_service_request(&ServiceRequest {
                service: ServiceType::Gadget,
                payload: vec![],
            }),
            vec![0x08, 0x06]
        );
        assert_eq!(
            decode_service_request(&[0x08, 0x04]),
            Err(ProtoError("unknown service type"))
        );
    }

    #[test]
    fn defaults_encode_empty() {
        assert!(encode_application_request(&Default::default()).is_empty());
        assert!(encode_application_response(&Default::default()).is_empty());
        assert!(encode_body_chunk(&Default::default()).is_empty());
        assert!(encode_reset(&Default::default()).is_empty());
        assert!(encode_service_frame(&Default::default()).is_empty());
        assert!(encode_service_request(&Default::default()).is_empty());
        assert!(encode_service_response(&Default::default()).is_empty());
        assert_eq!(decode_service_frame(&[]).unwrap(), ServiceFrame::default());
    }

    #[test]
    fn negative_status_is_ten_byte_varint() {
        let enc = encode_application_response(&ApplicationResponse {
            status: -1,
            ..Default::default()
        });
        assert_eq!(enc.len(), 11);
        assert_eq!(decode_application_response(&enc).unwrap().status, -1);
    }

    #[test]
    fn empty_frame_with_body_present_but_empty() {
        // A request with no fields still decodes as kind=request.
        let f = decode_service_frame(&[0x12, 0x00]).unwrap();
        assert_eq!(
            f.body,
            Some(ServiceFrameBody::Request(ApplicationRequest::default()))
        );
    }
}
