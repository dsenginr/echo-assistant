#!/usr/bin/env python3
"""Generate golden codec vectors (proto, framing, envelope) from the pinned
Muse Gadget SDK.

Usage:
    python3 tools/muse-vectors/gen_codec_vectors.py \
        --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/codec_v1.json

The SDK checkout must be at exactly PINNED_COMMIT. Only the SDK's pure codec
modules (noise._proto, noise.framing, noise.envelope) are imported.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"


def pattern(n: int) -> bytes:
    """Deterministic byte pattern; mirrored by the Rust tests."""
    return bytes((i * 131 + 7) % 251 for i in range(n))


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sdk = Path(args.sdk).resolve()

    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if head != PINNED_COMMIT:
        print(f"refusing: SDK is at {head}, expected {PINNED_COMMIT}", file=sys.stderr)
        return 1

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(sdk / "linux" / "src"))
    # Import the leaf modules directly, without running musegadget.noise's
    # __init__ (which pulls in the Noise handshake and `cryptography`).
    import importlib.util
    import types

    pkg = types.ModuleType("musegadget_noise_codec")
    pkg.__path__ = [str(sdk / "linux" / "src" / "musegadget" / "noise")]
    sys.modules["musegadget_noise_codec"] = pkg

    def load(name):
        full = f"musegadget_noise_codec.{name}"
        spec = importlib.util.spec_from_file_location(full, pkg.__path__[0] + f"/{name}.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full] = mod
        spec.loader.exec_module(mod)
        return mod

    P = load("_proto")
    F = load("framing")
    E = load("envelope")

    def err(fn):
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            return str(e)
        raise AssertionError("expected an error")

    # ------------------------------------------------------------------ proto
    proto = []
    for v in [0, 1, 127, 128, 255, 300, 16383, 16384, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1]:
        enc = P.encode_varint(v)
        assert P.read_varint(enc, 0) == (v, len(enc))
        proto.append({"op": "varint", "value": v, "hex": enc.hex()})
    for v in [0, 1, -1, 127, 128, 2**32, 2**63 - 1, -(2**63), -2, -(2**31), -(2**31) - 1]:
        proto.append({"op": "int64", "field": 1, "value": v, "hex": P.int64_field(1, v).hex()})
    for v in [0, 1, -1, 200, 2**31 - 1, -(2**31)]:
        proto.append({"op": "int32", "field": 1, "value": v, "hex": P.int32_field(1, v).hex()})
    for v in [0, 1, 2**31, 2**32 - 1]:
        proto.append({"op": "uint32", "field": 2, "value": v, "hex": P.uint32_field(2, v).hex()})
    for b in (False, True):
        proto.append({"op": "bool", "field": 5, "value": b, "hex": P.bool_field(5, b).hex()})
    for field in (1, 15, 16, 2047, 2048, 18999, 20000, 2**29 - 1):
        proto.append({"op": "key", "field": field, "wire": 2, "hex": P.encode_key(field, 2).hex()})
    for wire in (0, 1, 2, 5):
        proto.append({"op": "key", "field": 3, "wire": wire, "hex": P.encode_key(3, wire).hex()})
    for s in ["", "a", "héllo wörld", "日本語 \U0001F600", "x" * 200]:
        proto.append({"op": "string", "field": 1, "value": s, "hex": P.string_field(1, s).hex()})
    for b in [b"", b"\x00", bytes(range(256)), pattern(300)]:
        proto.append({"op": "bytes", "field": 4, "value_hex": b.hex(), "hex": P.bytes_field(4, b).hex()})
    proto.append({"op": "delimited", "field": 7, "value_hex": "0102", "hex": P.delimited_field(7, b"\x01\x02").hex()})

    for field, wire in [(0, 0), (19000, 0), (19999, 2), (2**29, 0), (1, 3), (1, 4), (1, 7)]:
        msg = err(lambda f=field, w=wire: P.encode_key(f, w))
        proto.append({"op": "key_encode_error", "field": field, "wire": wire, "error": msg})
    for hx in ["", "80", "8080", "ff" * 9, "ff" * 9 + "02", "ff" * 9 + "7f", "ff" * 10 + "01"]:
        proto.append({"op": "read_varint_error", "hex": hx, "error": err(lambda h=hx: P.read_varint(bytes.fromhex(h), 0))})
    proto.append({"op": "varint_read", "hex": "ff" * 9 + "01", "value": 2**64 - 1, "next": 10})
    proto.append({"op": "varint_read", "hex": "8000", "value": 0, "next": 2})  # non-canonical padding accepted
    proto.append({"op": "varint_read", "hex": "ac02" "ff", "value": 300, "next": 2})
    for hx in ["00", "01", "07", "0a", "d8a8" "01" "00", "ff" * 9 + "01"]:
        # key 0 invalid field; key 1 -> field 0 wire 1 ; 7 -> field 0; 0a -> field 1 wire 2
        try:
            f, w, nxt = P.read_key(bytes.fromhex(hx), 0)
            proto.append({"op": "read_key", "hex": hx, "field": f, "wire": w, "next": nxt})
        except Exception as e:  # noqa: BLE001
            proto.append({"op": "read_key_error", "hex": hx, "error": str(e)})
    # field number 19000 wire 0 -> key 152000
    proto.append({"op": "read_key_error", "hex": P.encode_varint((19000 << 3)).hex(), "error": err(lambda: P.read_key(P.encode_varint(19000 << 3), 0))})
    proto.append({"op": "read_key_error", "hex": P.encode_varint((1 << 3) | 3).hex(), "error": err(lambda: P.read_key(P.encode_varint((1 << 3) | 3), 0))})
    proto.append({"op": "read_key_error", "hex": P.encode_varint(2**29 << 3).hex(), "error": err(lambda: P.read_key(P.encode_varint(2**29 << 3), 0))})
    for hx in ["0568", "0a", "0a05616263", "0a00", "ff01"]:
        data = bytes.fromhex(hx)
        try:
            val, nxt = P.read_delimited(data, 0)
            proto.append({"op": "read_delimited", "hex": hx, "value_hex": val.hex(), "next": nxt})
        except Exception as e:  # noqa: BLE001
            proto.append({"op": "read_delimited_error", "hex": hx, "error": str(e)})
    skips = [
        ("ac02", 0), ("", 0), ("80", 0),
        ("00" * 8, 1), ("00" * 7, 1),
        ("0161", 2), ("05616263", 2), ("02aa", 2),
        ("00" * 4, 5), ("00" * 3, 5),
        ("00", 3), ("00", 4), ("00", 6), ("00", 7),
    ]
    for hx, wire in skips:
        try:
            nxt = P.skip_field(bytes.fromhex(hx), 0, wire)
            proto.append({"op": "skip_field", "hex": hx, "wire": wire, "next": nxt})
        except Exception as e:  # noqa: BLE001
            proto.append({"op": "skip_field_error", "hex": hx, "wire": wire, "error": str(e)})
    for v in [0, 5, 2**31 - 1, 2**64 - 2**31, 2**64 - 1, 2**31, 2**32 - 1, 2**32, 2**63, 2**64 - 2**31 - 1]:
        try:
            proto.append({"op": "decode_int32", "value": v, "result": P.decode_int32(v)})
        except Exception as e:  # noqa: BLE001
            proto.append({"op": "decode_int32_error", "value": v, "error": str(e)})
    for v in [0, 2**63 - 1, 2**63, 2**64 - 1]:
        proto.append({"op": "decode_int64", "value": v, "result": P.decode_int64(v)})
    for v in [0, 2**32 - 1, 2**32, 2**64 - 1]:
        try:
            proto.append({"op": "decode_uint32", "value": v, "result": P.decode_uint32(v)})
        except Exception as e:  # noqa: BLE001
            proto.append({"op": "decode_uint32_error", "value": v, "error": str(e)})

    # --------------------------------------------------------------- framing
    framing = []
    # single frame encode/decode
    frames = [
        F.NoiseTransportFrame(),
        F.NoiseTransportFrame(chunk_id=1, chunk_index=0, total_chunks=1, payload=b"hi"),
        F.NoiseTransportFrame(chunk_id=-1, chunk_index=2, total_chunks=3, payload=b"\x00\xff"),
        F.NoiseTransportFrame(chunk_id=2**63 - 1, chunk_index=255, total_chunks=256, payload=b"x" * 130),
        F.NoiseTransportFrame(chunk_id=-(2**63), chunk_index=0, total_chunks=0, payload=b""),
        F.NoiseTransportFrame(chunk_id=0, chunk_index=1, total_chunks=2, payload=pattern(1000)),
    ]
    for fr in frames:
        framing.append({
            "op": "frame",
            "chunk_id": fr.chunk_id, "chunk_index": fr.chunk_index,
            "total_chunks": fr.total_chunks, "payload_hex": fr.payload.hex(),
            "hex": F.encode_noise_frame(fr).hex(),
        })
    # decode-only frames
    for name, hx in [
        ("empty input uses defaults", ""),
        ("unknown fields skipped", "0801" "3001" "3a02aabb" "4d00000000" "51" "0000000000000000"),
        ("duplicate fields: last wins", "1001" "1002"),
        ("explicit zero total", "1800"),
        ("payload last wins", "22016122016 2".replace(" ", "")),
    ]:
        fr = F.decode_noise_frame(bytes.fromhex(hx))
        framing.append({
            "op": "frame_decode_only", "name": name, "hex": hx,
            "chunk_id": fr.chunk_id, "chunk_index": fr.chunk_index,
            "total_chunks": fr.total_chunks, "payload_hex": fr.payload.hex(),
        })
    bad = [
        "0802",  # chunk_id wrong wire type (field1 wire2? key 0x0a is wire 2) -> see below
        "0a00", "1202" "0000", "1a00", "2001",  # wrong wire types for fields 1..4
        "08", "1080", "220563", "ff", "00",  # truncated / invalid keys
        "1880808080" "10",  # total_chunks > uint32? (varint 2^32) -> built below
        "08" + "ff" * 10,  # malformed varint
        "0b",  # wire type 3
    ]
    bad.append("10" + P.encode_varint(2**32).hex())
    bad.append("18" + P.encode_varint(2**32).hex())
    for hx in bad:
        try:
            F.decode_noise_frame(bytes.fromhex(hx))
        except Exception as e:  # noqa: BLE001
            framing.append({"op": "frame_decode_error", "hex": hx, "error": str(e)})
        else:
            framing.append({"op": "frame_decode_ok_unexpected", "hex": hx})
    framing = [c for c in framing if c["op"] != "frame_decode_ok_unexpected"]

    # chunking
    MAXC = F.MAX_CHUNK_PAYLOAD
    for name, n, cid in [
        ("empty", 0, 7), ("one byte", 1, -7), ("exact chunk", MAXC, 123456789012345),
        ("chunk plus one", MAXC + 1, -99), ("three chunks", 3 * MAXC + 17, 42),
        ("exact two chunks", 2 * MAXC, 5), ("max chunks", MAXC * 256, 1),
        ("zero chunk id", 10, 0),
    ]:
        out = F.encode_noise_frames(pattern(n), cid)
        entry = {
            "op": "chunking", "name": name, "chunk_id": cid, "payload_len": n,
            "payload_sha256": sha(pattern(n)), "chunks": [],
        }
        for fb in out:
            fr = F.decode_noise_frame(fb)
            c = {
                "frame_len": len(fb), "frame_sha256": sha(fb),
                "chunk_index": fr.chunk_index, "total_chunks": fr.total_chunks,
                "payload_len": len(fr.payload),
                "first": fr.payload[0] if fr.payload else None,
                "last": fr.payload[-1] if fr.payload else None,
            }
            if len(fb) <= 64:
                c["frame_hex"] = fb.hex()
            entry["chunks"].append(c)
        framing.append(entry)
    n = MAXC * 256 + 1
    framing.append({
        "op": "chunking_error", "payload_len": n, "chunk_id": 1,
        "error": err(lambda: F.encode_noise_frames(pattern(n), 1)),
    })

    # decoder scenarios: steps each have either frame_hex or frame_ref
    # (regenerated with encode_noise_frames), a clock reading and an expectation.
    class Clock:
        t = 1_000_000.0

    F.time = types.SimpleNamespace(time=lambda: Clock.t)  # monkeypatch, generator only

    def fh(chunk_id, index, total, payload=b""):
        return F.encode_noise_frame(F.NoiseTransportFrame(chunk_id, index, total, payload)).hex()

    def run(name, steps):
        dec = F.NoiseFrameDecoder()
        base = 1_000_000.0
        out = []
        for st in steps:
            Clock.t = base + st["now"]
            if "frame_hex" in st:
                raw = bytes.fromhex(st["frame_hex"])
            else:
                r = st["frame_ref"]
                raw = F.encode_noise_frames(pattern(r["len"]), r["chunk_id"])[r["index"]]
            step = dict(st)
            try:
                res = dec.decode(raw)
                step["expect"] = None if res is None else {"len": len(res), "sha256": sha(res)}
            except Exception as e:  # noqa: BLE001
                step["expect"] = {"error": str(e)}
            out.append(step)
        framing.append({"op": "decoder", "name": name, "steps": out})

    run("single chunk", [{"now": 0, "frame_hex": fh(1, 0, 1, b"hello")}])
    run("single empty chunk", [{"now": 0, "frame_hex": fh(1, 0, 1)}])
    run("out of order three chunks", [
        {"now": 0, "frame_hex": fh(9, 2, 3, b"cc")},
        {"now": 1, "frame_hex": fh(9, 0, 3, b"aa")},
        {"now": 2, "frame_hex": fh(9, 1, 3, b"bb")},
    ])
    run("interleaved ids", [
        {"now": 0, "frame_hex": fh(1, 0, 2, b"a1")},
        {"now": 0, "frame_hex": fh(2, 0, 2, b"b1")},
        {"now": 0, "frame_hex": fh(2, 1, 2, b"b2")},
        {"now": 0, "frame_hex": fh(1, 1, 2, b"a2")},
    ])
    run("id reuse after completion", [
        {"now": 0, "frame_hex": fh(1, 0, 2, b"a")},
        {"now": 0, "frame_hex": fh(1, 1, 2, b"b")},
        {"now": 0, "frame_hex": fh(1, 0, 2, b"c")},
        {"now": 0, "frame_hex": fh(1, 1, 2, b"d")},
    ])
    run("large multi chunk", [
        {"now": 0, "frame_ref": {"len": 3 * MAXC + 17, "chunk_id": 77, "index": i}}
        for i in (3, 1, 0, 2)
    ])
    run("max total chunks", [{"now": 0, "frame_hex": fh(1, 255, 256, b"z")}])
    run("duplicate chunk index", [
        {"now": 0, "frame_hex": fh(3, 0, 3, b"a")},
        {"now": 0, "frame_hex": fh(3, 0, 3, b"a")},
    ])
    run("inconsistent total", [
        {"now": 0, "frame_hex": fh(3, 0, 3, b"a")},
        {"now": 0, "frame_hex": fh(3, 1, 4, b"a")},
    ])
    run("index out of range", [{"now": 0, "frame_hex": fh(3, 2, 2, b"a")}])
    run("zero total chunks", [{"now": 0, "frame_hex": fh(3, 0, 0, b"a")}])
    run("too many total chunks", [{"now": 0, "frame_hex": fh(3, 0, 257, b"a")}])
    run("oversize payload", [{"now": 0, "frame_hex": fh(3, 0, 1, b"x" * (MAXC + 1))}])
    run("max payload ok", [{"now": 0, "frame_hex": fh(3, 0, 1, b"x" * MAXC)}])
    run("malformed frame", [{"now": 0, "frame_hex": "0a00"}])
    run("poisoned after failure", [
        {"now": 0, "frame_hex": fh(3, 2, 2, b"a")},
        {"now": 0, "frame_hex": fh(4, 0, 1, b"fine")},
    ])
    run("pending limit", [
        {"now": 0, "frame_hex": fh(i + 1, 0, 2, b"a")} for i in range(16)
    ] + [
        {"now": 0, "frame_hex": fh(1, 1, 2, b"b")},       # completes id 1, frees a slot
        {"now": 0, "frame_hex": fh(100, 0, 2, b"a")},     # fits again
        {"now": 0, "frame_hex": fh(101, 0, 2, b"a")},     # 17 pending -> error
    ])
    run("pending limit exceeded", [
        {"now": 0, "frame_hex": fh(i + 1, 0, 2, b"a")} for i in range(17)
    ])
    run("ttl expiry frees slots", [
        {"now": 0, "frame_hex": fh(i + 1, 0, 2, b"a")} for i in range(16)
    ] + [
        {"now": 60.5, "frame_hex": fh(200, 0, 2, b"a")},  # all 16 expired (>60s)
    ])
    run("ttl boundary alive at exactly 60s", [
        {"now": 0, "frame_hex": fh(5, 0, 2, b"a")},
        {"now": 60, "frame_hex": fh(5, 1, 2, b"b")},
    ])
    run("ttl expired restarts assembly", [
        {"now": 0, "frame_hex": fh(5, 0, 2, b"a")},
        {"now": 60.001, "frame_hex": fh(5, 1, 2, b"b")},
        {"now": 61, "frame_hex": fh(5, 0, 2, b"c")},
    ])
    run("ttl counts from creation not last update", [
        {"now": 0, "frame_hex": fh(6, 0, 3, b"a")},
        {"now": 40, "frame_hex": fh(6, 1, 3, b"b")},
        {"now": 61, "frame_hex": fh(6, 2, 3, b"c")},
    ])

    # --------------------------------------------------------------- envelope
    def hx(b): return b.hex()
    def hdr(h): return {"key": h.key, "value": h.value}

    def j_header(o): return hdr(o)
    def j_req(o): return {"verb": o.verb, "path": o.path, "headers": [hdr(h) for h in o.headers], "body_hex": hx(o.body), "end_body": o.end_body}
    def j_resp(o): return {"status": o.status, "headers": [hdr(h) for h in o.headers], "body_hex": hx(o.body), "end_body": o.end_body}
    def j_chunk(o): return {"data_hex": hx(o.data), "end_body": o.end_body}
    def j_reset(o): return {"code": int(o.code), "reason": o.reason}
    def j_sreq(o): return {"service": int(o.service), "payload_hex": hx(o.payload)}
    def j_sresp(o): return {"payload_hex": hx(o.payload)}
    def j_frame(o):
        v = None
        if o.kind == "request": v = j_req(o.value)
        elif o.kind == "response": v = j_resp(o.value)
        elif o.kind == "body_chunk": v = j_chunk(o.value)
        elif o.kind == "reset": v = j_reset(o.value)
        return {"stream_id": o.stream_id, "kind": o.kind, "value": v}

    envelope = []

    def add(kind, enc, obj, tojson):
        b = enc(obj)
        envelope.append({"type": kind, "value": tojson(obj), "hex": hx(b)})

    Hd = E.Header
    for h in [Hd(), Hd("k", "v"), Hd("only-key", ""), Hd("", "only-value"), Hd("ключ", "значение \U0001F600")]:
        add("header", E.encode_header, h, j_header)
    reqs = [
        E.ApplicationRequest(),
        E.ApplicationRequest("GET", "/api/gadget/me"),
        E.ApplicationRequest("POST", "/api/gadget/control",
                             [Hd("content-type", "application/json"), Hd("x-empty", ""), Hd("x-app-id", "musegadget")],
                             b"\x00\x01{\"a\":1}", True),
        E.ApplicationRequest("POST", "/chat/stream?x=é", [], b"", True),
        E.ApplicationRequest(verb="PUT", path="/ü/日本", headers=[Hd("a", "b")], body=pattern(500), end_body=False),
    ]
    for r in reqs:
        add("application_request", E.encode_application_request, r, j_req)
    resps = [
        E.ApplicationResponse(),
        E.ApplicationResponse(200),
        E.ApplicationResponse(404, [Hd("content-type", "text/plain")], b"not found", True),
        E.ApplicationResponse(-1, [], b"", False),
        E.ApplicationResponse(2**31 - 1, [Hd("a", "b"), Hd("c", "d")], pattern(300), True),
        E.ApplicationResponse(-(2**31), [], b"", True),
    ]
    for r in resps:
        add("application_response", E.encode_application_response, r, j_resp)
    for c in [E.BodyChunk(), E.BodyChunk(b"abc"), E.BodyChunk(b"", True), E.BodyChunk(pattern(1000), True)]:
        add("body_chunk", E.encode_body_chunk, c, j_chunk)
    for code in E.ResetCode:
        add("reset", E.encode_reset, E.Reset(code, ""), j_reset)
        add("reset", E.encode_reset, E.Reset(code, "reason: ünïcode \U0001F600"), j_reset)
    frames_e = [
        E.ServiceFrame(),
        E.ServiceFrame(stream_id=5),
        E.ServiceFrame.request(1, reqs[2]),
        E.ServiceFrame.request(2, E.ApplicationRequest()),
        E.ServiceFrame.response(3, resps[2]),
        E.ServiceFrame.response(2**63 - 1, E.ApplicationResponse()),
        E.ServiceFrame.body_chunk(4, E.BodyChunk(b"data", True)),
        E.ServiceFrame.body_chunk(-1, E.BodyChunk()),
        E.ServiceFrame.reset(5, E.Reset(E.ResetCode.CANCELLED, "bye")),
        E.ServiceFrame.reset(-(2**63), E.Reset()),
    ]
    for f in frames_e:
        add("service_frame", E.encode_service_frame, f, j_frame)
    for st in E.ServiceType:
        add("service_request", E.encode_service_request, E.ServiceRequest(st, b""), j_sreq)
        add("service_request", E.encode_service_request, E.ServiceRequest(st, b"payload\x00"), j_sreq)
    add("service_request", E.encode_service_request, E.ServiceRequest(E.ServiceType.SERVICE_GADGET, pattern(2000)), j_sreq)
    for p in [b"", b"x", pattern(70000)[:1000]]:
        add("service_response", E.encode_service_response, E.ServiceResponse(p), j_sresp)

    # decode-only (non-canonical but accepted) cases
    decoders = {
        "header": (E.decode_header, j_header),
        "application_request": (E.decode_application_request, j_req),
        "application_response": (E.decode_application_response, j_resp),
        "body_chunk": (E.decode_body_chunk, j_chunk),
        "reset": (E.decode_reset, j_reset),
        "service_frame": (E.decode_service_frame, j_frame),
        "service_request": (E.decode_service_request, j_sreq),
        "service_response": (E.decode_service_response, j_sresp),
    }
    only = [
        ("header", "1200" "0a0161" "1801" "2d00000000"),
        ("header", "0a01610a0162"),
        ("application_request", "2802" "2801" "3a00".replace("3a00", "")),
        ("application_request", "2800"),
        ("application_request", "28ff01"),
        ("application_request", "0a03474554" "0a0450415354"),
        ("application_response", "0800"),
        ("application_response", "08c801" "2005"),
        ("application_response", "08ffffffffffffffffff01"),
        ("body_chunk", "1002"),
        ("body_chunk", "0a0161" "0a0162"),
        ("reset", "0800"),
        ("reset", "0803" "1000"),
        ("service_frame", "1a00" "2a00"),
        ("service_frame", "12020a00" "1a021005"),
        ("service_frame", "2000" "08ff"),
        ("service_frame", "0801" "31" "0000000000000000" "3a0161" "4d00000000"),
        ("service_request", "0800"),
        ("service_request", "0a0161" "1000"),
        ("service_response", "0a0161" "0a0162"),
        ("service_response", "1003"),
    ]
    for kind, h in only:
        dec, tj = decoders[kind]
        try:
            v = dec(bytes.fromhex(h))
        except Exception as e:  # noqa: BLE001
            envelope.append({"type": kind, "hex": h, "error": str(e)})
        else:
            envelope.append({"type": kind, "value": tj(v), "hex": h, "decode_only": True})

    bad_env = [
        ("header", "08"), ("header", "0a"), ("header", "0a05616263"), ("header", "0a02c328"),
        ("header", "1201"), ("header", "0a01ff"),
        ("application_request", "0801"), ("application_request", "1001"), ("application_request", "1a0100"),
        ("application_request", "2201"), ("application_request", "2a"), ("application_request", "28"),
        ("application_request", "1a020a0b"),
        ("application_response", "0a00"), ("application_response", "1001"), ("application_response", "1a00"),
        ("application_response", "2000".replace("2000", "2201")),
        ("application_response", "08" + P.encode_varint(2**31).hex()),
        ("application_response", "08" + P.encode_varint(2**32).hex()),
        ("application_response", "08" + "ff" * 10),
        ("body_chunk", "0801"), ("body_chunk", "1200"), ("body_chunk", "0a05"),
        ("reset", "0a00"), ("reset", "1001"), ("reset", "0807"), ("reset", "08" + P.encode_varint(2**64 - 1).hex()),
        ("reset", "0a" ), ("reset", "1202ff28"),
        ("service_frame", "0a00"), ("service_frame", "1001"), ("service_frame", "1a00".replace("1a00", "1801")),
        ("service_frame", "2001"), ("service_frame", "2a0100"), ("service_frame", "3201"),
        ("service_frame", "120a0100"),  # nested request header wire error
        ("service_frame", "1a03" "0a0c"),
        ("service_frame", "2a02" "0807"),
        ("service_request", "0807"), ("service_request", "0a00"), ("service_request", "1001"),
        ("service_request", "0864"), ("service_request", "08ffffffffffffffffff01"),
        ("service_response", "0801"), ("service_response", "0a05"),
        ("service_frame", "ff"), ("service_frame", "00"), ("service_frame", "07"),
    ]
    for kind, h in bad_env:
        dec, tj = decoders[kind]
        try:
            v = dec(bytes.fromhex(h))
        except Exception as e:  # noqa: BLE001
            envelope.append({"type": kind, "hex": h, "error": str(e)})
        else:
            envelope.append({"type": kind, "value": tj(v), "hex": h, "decode_only": True})

    doc = {"sdk_commit": PINNED_COMMIT, "proto": proto, "framing": framing, "envelope": envelope}
    text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(text)
    print(f"wrote {args.out}: proto={len(proto)} framing={len(framing)} envelope={len(envelope)} bytes={len(text)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
