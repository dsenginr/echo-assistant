// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/noise/_proto.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Minimal protobuf wire codec used by the Muse Noise framing and envelope.
//!
//! Only the pieces Muse needs: varints, int32/int64/uint32/bool, and
//! length-delimited fields. Limits and error messages match the Python.

use thiserror::Error;

pub const WIRE_VARINT: u8 = 0;
pub const WIRE_FIXED64: u8 = 1;
pub const WIRE_DELIMITED: u8 = 2;
pub const WIRE_FIXED32: u8 = 5;

pub const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;
pub const FIRST_RESERVED_FIELD_NUMBER: u64 = 19000;
pub const LAST_RESERVED_FIELD_NUMBER: u64 = 19999;

/// A Muse Noise protobuf message is malformed. The text matches the SDK's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ProtoError(pub &'static str);

pub type Result<T> = std::result::Result<T, ProtoError>;

fn valid_field_number(field_number: u64) -> bool {
    field_number != 0
        && field_number <= MAX_FIELD_NUMBER
        && !(FIRST_RESERVED_FIELD_NUMBER..=LAST_RESERVED_FIELD_NUMBER).contains(&field_number)
}

fn valid_wire_type(wire_type: u8) -> bool {
    matches!(
        wire_type,
        WIRE_VARINT | WIRE_FIXED64 | WIRE_DELIMITED | WIRE_FIXED32
    )
}

/// Append a varint to `out`.
pub fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            return;
        }
    }
}

/// Encode `value` as a varint. (The Python's range errors cannot occur for `u64`.)
pub fn encode_varint(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    put_varint(&mut out, value);
    out
}

/// int64 as its two's-complement `u64` wire value (10 bytes when negative).
pub fn signed_int64_value(value: i64) -> u64 {
    value as u64
}

/// int32 as a sign-extended `u64` wire value (10 bytes when negative).
pub fn signed_int32_value(value: i32) -> u64 {
    value as i64 as u64
}

pub fn decode_int64(value: u64) -> i64 {
    value as i64
}

pub fn decode_int32(value: u64) -> Result<i32> {
    let signed = value as i64;
    i32::try_from(signed).map_err(|_| ProtoError("int32 value out of range"))
}

pub fn decode_uint32(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| ProtoError("uint32 value out of range"))
}

/// Encode a field key, validating the field number and wire type.
pub fn encode_key(field_number: u32, wire_type: u8) -> Result<Vec<u8>> {
    if !valid_field_number(u64::from(field_number)) {
        return Err(ProtoError("invalid field number"));
    }
    if !valid_wire_type(wire_type) {
        return Err(ProtoError("invalid wire type"));
    }
    Ok(encode_varint(
        (u64::from(field_number) << 3) | u64::from(wire_type),
    ))
}

/// Append a key for a compile-time-constant, known-valid field number.
pub(crate) fn put_key(out: &mut Vec<u8>, field_number: u32, wire_type: u8) {
    debug_assert!(valid_field_number(u64::from(field_number)) && valid_wire_type(wire_type));
    put_varint(out, (u64::from(field_number) << 3) | u64::from(wire_type));
}

pub(crate) fn put_varint_field(out: &mut Vec<u8>, field_number: u32, value: u64) {
    put_key(out, field_number, WIRE_VARINT);
    put_varint(out, value);
}

pub(crate) fn put_delimited_field(out: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
    put_key(out, field_number, WIRE_DELIMITED);
    put_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

pub fn varint_field(field_number: u32, value: u64) -> Result<Vec<u8>> {
    let mut out = encode_key(field_number, WIRE_VARINT)?;
    put_varint(&mut out, value);
    Ok(out)
}

pub fn int64_field(field_number: u32, value: i64) -> Result<Vec<u8>> {
    varint_field(field_number, signed_int64_value(value))
}

pub fn int32_field(field_number: u32, value: i32) -> Result<Vec<u8>> {
    varint_field(field_number, signed_int32_value(value))
}

pub fn uint32_field(field_number: u32, value: u32) -> Result<Vec<u8>> {
    varint_field(field_number, u64::from(value))
}

pub fn bool_field(field_number: u32, value: bool) -> Result<Vec<u8>> {
    varint_field(field_number, u64::from(value))
}

pub fn delimited_field(field_number: u32, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = encode_key(field_number, WIRE_DELIMITED)?;
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn string_field(field_number: u32, value: &str) -> Result<Vec<u8>> {
    delimited_field(field_number, value.as_bytes())
}

pub fn bytes_field(field_number: u32, value: &[u8]) -> Result<Vec<u8>> {
    delimited_field(field_number, value)
}

/// Read a varint at `offset`; returns `(value, next_offset)`.
///
/// Non-canonical (zero-padded) encodings are accepted, as in the Python.
pub fn read_varint(data: &[u8], mut offset: usize) -> Result<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    for i in 0..10 {
        let Some(&byte) = data.get(offset) else {
            return Err(ProtoError("truncated varint"));
        };
        offset += 1;
        if i == 9 && (byte & 0xFE) != 0 {
            return Err(ProtoError("malformed varint"));
        }
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, offset));
        }
        shift += 7;
    }
    Err(ProtoError("malformed varint"))
}

/// Read a field key; returns `(field_number, wire_type, next_offset)`.
pub fn read_key(data: &[u8], offset: usize) -> Result<(u32, u8, usize)> {
    let (key, offset) = read_varint(data, offset)?;
    let field_number = key >> 3;
    let wire_type = (key & 0x07) as u8;
    if !valid_field_number(field_number) {
        return Err(ProtoError("invalid field number"));
    }
    if !valid_wire_type(wire_type) {
        return Err(ProtoError("invalid wire type"));
    }
    Ok((field_number as u32, wire_type, offset))
}

/// Read a length-delimited value; returns `(bytes, next_offset)`.
pub fn read_delimited(data: &[u8], offset: usize) -> Result<(&[u8], usize)> {
    let (length, offset) = read_varint(data, offset)?;
    let remaining = data.len().saturating_sub(offset);
    if length > remaining as u64 {
        return Err(ProtoError("truncated delimited field"));
    }
    let end = offset + length as usize;
    Ok((&data[offset..end], end))
}

/// Skip one field value of `wire_type`; returns the next offset.
pub fn skip_field(data: &[u8], offset: usize, wire_type: u8) -> Result<usize> {
    match wire_type {
        WIRE_VARINT => Ok(read_varint(data, offset)?.1),
        WIRE_FIXED64 => {
            if data.len().saturating_sub(offset) < 8 {
                return Err(ProtoError("truncated fixed64 field"));
            }
            Ok(offset + 8)
        }
        WIRE_DELIMITED => Ok(read_delimited(data, offset)?.1),
        WIRE_FIXED32 => {
            if data.len().saturating_sub(offset) < 4 {
                return Err(ProtoError("truncated fixed32 field"));
            }
            Ok(offset + 4)
        }
        _ => Err(ProtoError("invalid wire type")),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Hex SHA-256 (test helper; avoids a dependency just for vectors).
    pub(crate) fn sha256_hex(data: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
        for block in msg.chunks(64) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *x = x.wrapping_add(y);
            }
        }
        h.iter().map(|x| format!("{x:08x}")).collect()
    }

    #[test]
    fn sha256_helper_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    pub(crate) fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/muse/codec_v1.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(v["sdk_commit"], crate::muse::MUSE_SDK_COMMIT);
        v
    }

    fn u(c: &Value, k: &str) -> u64 {
        c[k].as_u64().unwrap()
    }
    fn s<'a>(c: &'a Value, k: &str) -> &'a str {
        c[k].as_str().unwrap()
    }

    #[test]
    fn golden_vectors() {
        let v = vectors();
        let cases = v["proto"].as_array().unwrap();
        assert!(cases.len() > 100);
        for c in cases {
            let op = s(c, "op");
            let ctx = format!("{op}: {c}");
            match op {
                "varint" => {
                    let enc = encode_varint(u(c, "value"));
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                    assert_eq!(
                        read_varint(&enc, 0),
                        Ok((u(c, "value"), enc.len())),
                        "{ctx}"
                    );
                }
                "int64" => {
                    let val = c["value"].as_i64().unwrap();
                    let enc = int64_field(u(c, "field") as u32, val).unwrap();
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                    let (_, _, o) = read_key(&enc, 0).unwrap();
                    let (raw, _) = read_varint(&enc, o).unwrap();
                    assert_eq!(decode_int64(raw), val, "{ctx}");
                }
                "int32" => {
                    let val = c["value"].as_i64().unwrap() as i32;
                    let enc = int32_field(u(c, "field") as u32, val).unwrap();
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                    let (_, _, o) = read_key(&enc, 0).unwrap();
                    let (raw, _) = read_varint(&enc, o).unwrap();
                    assert_eq!(decode_int32(raw), Ok(val), "{ctx}");
                }
                "uint32" => {
                    let val = u(c, "value") as u32;
                    let enc = uint32_field(u(c, "field") as u32, val).unwrap();
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                    let (_, _, o) = read_key(&enc, 0).unwrap();
                    assert_eq!(decode_uint32(read_varint(&enc, o).unwrap().0), Ok(val));
                }
                "bool" => {
                    let enc = bool_field(u(c, "field") as u32, c["value"].as_bool().unwrap());
                    assert_eq!(hex(&enc.unwrap()), s(c, "hex"), "{ctx}");
                }
                "key" => {
                    let enc = encode_key(u(c, "field") as u32, u(c, "wire") as u8).unwrap();
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                    let got = read_key(&enc, 0).unwrap();
                    assert_eq!(got, (u(c, "field") as u32, u(c, "wire") as u8, enc.len()));
                }
                "string" => {
                    let enc = string_field(u(c, "field") as u32, s(c, "value")).unwrap();
                    assert_eq!(hex(&enc), s(c, "hex"), "{ctx}");
                }
                "bytes" | "delimited" => {
                    let val = unhex(s(c, "value_hex"));
                    let f = u(c, "field") as u32;
                    let enc = if op == "bytes" {
                        bytes_field(f, &val)
                    } else {
                        delimited_field(f, &val)
                    };
                    assert_eq!(hex(&enc.unwrap()), s(c, "hex"), "{ctx}");
                }
                "key_encode_error" => {
                    let e = encode_key(u(c, "field") as u32, u(c, "wire") as u8).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "read_varint_error" => {
                    let e = read_varint(&unhex(s(c, "hex")), 0).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "varint_read" => {
                    let got = read_varint(&unhex(s(c, "hex")), 0).unwrap();
                    assert_eq!(got, (u(c, "value"), u(c, "next") as usize), "{ctx}");
                }
                "read_key" => {
                    let got = read_key(&unhex(s(c, "hex")), 0).unwrap();
                    let want = (
                        u(c, "field") as u32,
                        u(c, "wire") as u8,
                        u(c, "next") as usize,
                    );
                    assert_eq!(got, want, "{ctx}");
                }
                "read_key_error" => {
                    let e = read_key(&unhex(s(c, "hex")), 0).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "read_delimited" => {
                    let data = unhex(s(c, "hex"));
                    let (val, next) = read_delimited(&data, 0).unwrap();
                    assert_eq!(hex(val), s(c, "value_hex"), "{ctx}");
                    assert_eq!(next, u(c, "next") as usize);
                }
                "read_delimited_error" => {
                    let e = read_delimited(&unhex(s(c, "hex")), 0).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "skip_field" => {
                    let got = skip_field(&unhex(s(c, "hex")), 0, u(c, "wire") as u8);
                    assert_eq!(got, Ok(u(c, "next") as usize), "{ctx}");
                }
                "skip_field_error" => {
                    let e = skip_field(&unhex(s(c, "hex")), 0, u(c, "wire") as u8).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "decode_int32" => {
                    let got = decode_int32(u(c, "value"));
                    assert_eq!(got, Ok(c["result"].as_i64().unwrap() as i32), "{ctx}");
                }
                "decode_int32_error" => {
                    let e = decode_int32(u(c, "value")).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                "decode_int64" => {
                    assert_eq!(decode_int64(u(c, "value")), c["result"].as_i64().unwrap());
                }
                "decode_uint32" => {
                    assert_eq!(decode_uint32(u(c, "value")), Ok(u(c, "result") as u32));
                }
                "decode_uint32_error" => {
                    let e = decode_uint32(u(c, "value")).unwrap_err();
                    assert_eq!(e.to_string(), s(c, "error"), "{ctx}");
                }
                other => panic!("unknown proto op {other}"),
            }
        }
    }

    #[test]
    fn negative_int_is_ten_bytes() {
        assert_eq!(encode_varint(signed_int64_value(-1)).len(), 10);
        assert_eq!(encode_varint(signed_int32_value(-1)).len(), 10);
        assert_eq!(
            encode_varint(signed_int32_value(-1)),
            encode_varint(u64::MAX)
        );
    }

    #[test]
    fn key_validation() {
        assert!(encode_key(1, WIRE_VARINT).is_ok());
        assert!(encode_key(0, WIRE_VARINT).is_err());
        assert!(encode_key(19000, WIRE_VARINT).is_err());
        assert!(encode_key(19999, WIRE_VARINT).is_err());
        assert!(encode_key(18999, WIRE_VARINT).is_ok());
        assert!(encode_key(20000, WIRE_VARINT).is_ok());
        assert!(encode_key(1 << 29, WIRE_VARINT).is_err());
        assert!(encode_key((1 << 29) - 1, WIRE_VARINT).is_ok());
        assert!(encode_key(1, 3).is_err());
    }

    #[test]
    fn huge_length_does_not_overflow() {
        let mut d = encode_varint(u64::MAX);
        d.push(0);
        assert_eq!(
            read_delimited(&d, 0),
            Err(ProtoError("truncated delimited field"))
        );
        assert_eq!(read_varint(&[], 5), Err(ProtoError("truncated varint")));
    }
}
