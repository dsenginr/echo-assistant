#!/usr/bin/env python3
"""Generate golden transport vectors from Meta's Muse Gadget SDK.

Usage:
    python3 tools/muse-vectors/gen_transport_vectors.py \
        --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/transport_v1.json

Covers noise/transport.py (encrypt and decrypt through fixed AES-GCM keys, with
chunk ids made deterministic), link_client.encode_message / MessageDecoder,
streaming.read_ndjson and the chat-event line handling of
LinkSession.subscribe_chat. The SDK checkout must be at exactly PINNED_COMMIT.
All keys are throwaway test keys derived from public labels. Needs the
`cryptography` package (the SDK's Noise module imports it).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"
FIRST_CHUNK_ID = 1000
HEX_LIMIT = 512  # ciphertexts up to this size are stored whole


def pattern(n: int) -> bytes:
    """Deterministic byte pattern; mirrored by the Rust tests."""
    return bytes((i * 131 + 7) % 251 for i in range(n))


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ordered(obj):
    """Round-trip through sorted-key JSON so Python's insertion order equals
    serde_json's sorted order (see the transport.rs module docs)."""
    return json.loads(json.dumps(obj, sort_keys=True))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sdk = Path(args.sdk).resolve()

    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    if head.returncode != 0 or head.stdout.strip() != PINNED_COMMIT:
        print(
            f"refusing: SDK HEAD is {head.stdout.strip() or '?'}, expected {PINNED_COMMIT}",
            file=sys.stderr,
        )
        return 1

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(sdk / "linux" / "src"))
    from musegadget.link_client import LinkSession, MessageDecoder, encode_message
    from musegadget.noise import framing
    from musegadget.noise import noise_xx as nx
    from musegadget.noise.envelope import (
        ApplicationRequest, ApplicationResponse, BodyChunk, Header, Reset, ResetCode,
        ServiceFrame, ServiceResponse, encode_service_response,
    )
    from musegadget.noise.transport import NoiseTransport, encode_response_envelope
    from musegadget.streaming import read_ndjson

    chunk_ids = {"next": FIRST_CHUNK_ID}

    def fixed_chunk_id() -> int:
        v = chunk_ids["next"]
        chunk_ids["next"] += 1
        return v

    framing._random_int64 = fixed_chunk_id

    def derive(name: str) -> bytes:
        return hashlib.sha256(f"dotdot-muse-transport-vector/{name}".encode()).digest()

    def cipher(key: bytes):
        c = nx.CipherState()
        c.initialize_key(key)
        return c

    keys = {"device_send": derive("device_send"), "device_recv": derive("device_recv")}

    def device_transport() -> NoiseTransport:
        return NoiseTransport(cipher(keys["device_send"]), cipher(keys["device_recv"]))

    def ct_record(ct: bytes) -> dict:
        r = {"len": len(ct), "sha256": sha(ct)}
        if len(ct) <= HEX_LIMIT:
            r["hex"] = ct.hex()
        return r

    # --- encrypt ----------------------------------------------------------
    chunk_ids["next"] = FIRST_CHUNK_ID
    t = device_transport()
    encrypt = []
    json_headers = [("Content-Type", "application/json"),
                    ("x-request-id", "11111111-2222-4333-8444-555555555555"),
                    ("x-app-id", "musegadget")]

    def hdrs(pairs):
        return [Header(k, v) for k, v in pairs]

    def op_request(method, path, body_len, service, headers):
        e = t.encrypt_http_request(method, path, pattern(body_len), service=service,
                                   headers=hdrs(headers))
        encrypt.append({"op": "http_request", "method": method, "path": path,
                        "body_len": body_len, "service": service,
                        "headers": [list(h) for h in headers],
                        "expect_stream_id": e.stream_id,
                        "frames": [ct_record(f) for f in e.frames]})

    def op_start(method, path, service, headers):
        e = t.start_stream_request(method, path, service=service, headers=hdrs(headers))
        encrypt.append({"op": "start_stream", "method": method, "path": path,
                        "service": service, "headers": [list(h) for h in headers],
                        "expect_stream_id": e.stream_id,
                        "frames": [ct_record(f) for f in e.frames]})

    def op_chunk(stream_id, body_len, service, end_body):
        frames = t.encrypt_body_chunk(stream_id, pattern(body_len), service=service,
                                      end_body=end_body)
        encrypt.append({"op": "body_chunk", "stream_id": stream_id, "body_len": body_len,
                        "service": service, "end_body": end_body,
                        "frames": [ct_record(f) for f in frames]})

    def op_reset(stream_id, service, reason, code):
        frames = t.encrypt_reset(stream_id, service=service, reason=reason, code=code)
        encrypt.append({"op": "reset", "stream_id": stream_id, "service": service,
                        "reason": reason, "code": int(code),
                        "frames": [ct_record(f) for f in frames]})

    op_request("GET", "/api/gadget/me", 0, "gadget", [])
    op_request("POST", "/chat/stream", 300, "daemon", json_headers)
    op_start("POST", "/api/gadget/control", "gadget", [])
    op_chunk(3, 120, "gadget", False)
    op_chunk(3, 0, "gadget", True)
    op_request("POST", "/big", 150000, "daemon", [("Content-Type", "application/octet-stream")])
    op_reset(1, "daemon", "client closed stream", ResetCode.CANCELLED)
    op_reset(2, "daemon", "", ResetCode.CODE_UNSPECIFIED)
    op_chunk(3, 65400, "gadget", False)
    op_chunk(3, 65489, "gadget", False)
    op_request("PUT", "/edge", 65000, "vault", [])
    op_start("GET", "/api/voice/tts-stream?message_id=m%201", "daemon",
             [("Accept", "audio/mpeg")])

    # --- decrypt ----------------------------------------------------------
    decrypt = []

    def new_vm_cipher():
        return cipher(keys["device_recv"])

    def describe(frame) -> dict:
        v = frame.value
        if frame.kind == "response":
            return {"kind": "response", "stream_id": frame.stream_id, "status": v.status,
                    "headers": [[h.key, h.value] for h in v.headers],
                    "body_len": len(v.body), "body_sha256": sha(v.body),
                    "end_body": v.end_body}
        if frame.kind == "body_chunk":
            return {"kind": "body_chunk", "stream_id": frame.stream_id,
                    "body_len": len(v.data), "body_sha256": sha(v.data),
                    "end_body": v.end_body}
        return {"kind": "reset", "stream_id": frame.stream_id, "code": int(v.code),
                "reason": v.reason}

    def run_sequence(seq_id: str, items):
        """items: ("frame", ServiceFrame) | ("raw", bytes: ServiceResponse
        envelope) | ("tamper", ServiceFrame) | ("valid_after_error", ServiceFrame)."""
        chunk_ids["next"] = 5000
        vm = new_vm_cipher()
        dev = device_transport()
        steps = []
        for kind, item in items:
            if kind == "raw":
                envelope = item
            else:
                envelope = encode_response_envelope(item)
            cts = [vm.encrypt_with_ad(b"", f) for f in framing.encode_noise_frames(envelope)]
            if kind == "tamper":
                cts = [bytes([cts[0][0] ^ 1]) + cts[0][1:]] + cts[1:]
            for i, ct in enumerate(cts):
                step = {"ciphertext": ct.hex()}
                try:
                    out = dev.decrypt_frame(ct)
                except Exception as exc:  # noqa: BLE001 - recorded as an expectation
                    step["expect"] = "error"
                    step["message"] = str(exc)
                else:
                    if out is None:
                        step["expect"] = "partial" if i < len(cts) - 1 else "none"
                    else:
                        step["expect"] = "frame"
                        step["frame"] = describe(out)
                steps.append(step)
        decrypt.append({"id": seq_id, "steps": steps})

    def resp(stream_id, status, body=b"", headers=(), end=False):
        return ServiceFrame.response(stream_id, ApplicationResponse(
            status=status, headers=hdrs(headers), body=body, end_body=end))

    def chunk(stream_id, data=b"", end=False):
        return ServiceFrame.body_chunk(stream_id, BodyChunk(data=data, end_body=end))

    run_sequence("basic", [
        ("frame", resp(1, 200, pattern(50), [("content-type", "application/json")])),
        ("frame", chunk(1, pattern(20))),
        ("frame", chunk(1, b"", True)),
        ("frame", ServiceFrame.reset(2, Reset(code=ResetCode.REFUSED_STREAM, reason="boom"))),
        ("frame", resp(3, 404, b"", [], True)),
        ("frame", resp(4, 200, b"", [("a", "1"), ("a", "2"), ("x-empty", "")], False)),
    ])
    run_sequence("multi_chunk", [
        ("frame", resp(5, 200, pattern(70000), [], True)),
        ("frame", chunk(5, pattern(66000), True)),
    ])
    run_sequence("frame_without_body", [
        ("frame", ServiceFrame(stream_id=4)),
        ("frame", chunk(4, b"after")),
    ])
    run_sequence("server_request_frame", [
        ("frame", ServiceFrame.request(9, ApplicationRequest(verb="GET", path="/"))),
        ("frame", chunk(1, b"x")),
    ])
    run_sequence("empty_payload", [
        ("raw", encode_service_response(ServiceResponse(payload=b""))),
    ])
    run_sequence("tampered", [
        ("tamper", chunk(1, b"x")),
        ("frame", chunk(1, b"y")),
    ])
    run_sequence("garbage_envelope", [
        ("raw", b"\xff"),
    ])

    # --- control messages ---------------------------------------------------
    chunk_ids["next"] = FIRST_CHUNK_ID
    register = ordered({
        "type": "req", "id": "0f8fad5b-d9cb-469f-a165-70867728950e", "method": "link.register",
        "params": {"node_id": "gadget-abcdef", "display_name": "Echo Dot", "platform": "linux",
                   "version": "0.1.1", "device_family": "gadget", "model_id": "dotdot-echo-dot",
                   "metadata": {"model_name": "Echo Dot 2nd gen"}, "is_wakeup_supported": False,
                   "commands_v2": {"system.run": {"description": "run", "required": {},
                                                  "optional": {}}}},
    })
    messages = [
        register,
        ordered({"event": "link.unpaired"}),
        ordered({"method": "link.result", "id": "inv-1", "ok": True,
                 "payload": {"exit_code": 0, "stdout": "hi\n"}}),
        ordered({"method": "link.result", "id": "inv-2", "ok": False, "error": "command failed"}),
        ordered({"s": "héllo \U0001F600 \u007f tab\t quote\" back\\ ctl\u0001"}),
        ordered({"n": [1, -2, 3000000000, None, True, False, "x"], "o": {}}),
    ]
    control_encode = [{"message": m, "hex": encode_message(m).hex()} for m in messages]

    def frame_bytes(raw: bytes) -> bytes:
        return len(raw).to_bytes(4, "little") + raw

    def feed_all(chunks):
        d = MessageDecoder()
        got, error = [], None
        for c in chunks:
            try:
                got.extend(d.feed(c))
            except ValueError as exc:
                error = str(exc)
                break
        return got, error

    enc = [encode_message(m) for m in messages]
    control_cases = [
        ("single", [enc[0]]),
        ("two_in_one_chunk", [enc[1] + enc[2]]),
        ("byte_by_byte", [bytes([b]) for b in enc[3]]),
        ("split_in_header_and_body", [enc[2][:2], enc[2][2:7], enc[2][7:]]),
        ("keepalive_between", [frame_bytes(b"") + enc[1] + frame_bytes(b"") + frame_bytes(b"")]),
        ("malformed_json_dropped", [frame_bytes(b"{not json") + enc[1]]),
        ("invalid_utf8_dropped", [frame_bytes(b'{"a":"\xff"}') + enc[1]]),
        ("non_object_dropped", [frame_bytes(b"[1,2]") + frame_bytes(b"42") + frame_bytes(b'"s"')
                                + frame_bytes(b"null") + enc[1]]),
        ("trailing_partial_kept", [enc[1] + enc[2][:6]]),
        ("exactly_max_length_waits", [(4 * 1024 * 1024).to_bytes(4, "little")]),
        ("over_max_length_errors", [enc[1], (4 * 1024 * 1024 + 1).to_bytes(4, "little")]),
        ("leading_whitespace_ok", [frame_bytes(b'  {"a":1}\n')]),
    ]
    control_decode = []
    for cid, chunks in control_cases:
        got, error = feed_all(chunks)
        control_decode.append({"id": cid, "chunks": [c.hex() for c in chunks],
                               "messages": got, "error": error})

    # --- NDJSON -------------------------------------------------------------
    async def ndjson_run(chunks, max_line):
        async def gen():
            for c in chunks:
                yield c
        got, error = [], None
        try:
            async for rec in read_ndjson(gen(), max_line_bytes=max_line):
                got.append(rec)
        except ValueError as exc:
            error = str(exc)
        return got, error

    def bytewise(b: bytes):
        return [bytes([x]) for x in b]

    nd_cases = [
        ("two_records", [b'{"a":1}\n{"b":2}\n'], 1 << 20),
        ("fragmented", bytewise(b'{"a":"x y"}\n{"b":[1,2]}\n'), 1 << 20),
        ("crlf_and_blank_lines", [b'\r\n{"a":1}\r\n\n  \n{"b":2}\r\n'], 1 << 20),
        ("unicode", ['{"t":"hé \U0001F600"}\n'.encode()], 1 << 20),
        ("split_utf8", ['{"t":"é"}\n'.encode()[:7], '{"t":"é"}\n'.encode()[7:]], 1 << 20),
        ("non_object", [b'{"a":1}\n[1]\n{"b":2}\n'], 1 << 20),
        ("invalid_json", [b'{"a":1}\n{oops}\n'], 1 << 20),
        ("invalid_utf8", [b'{"a":"\xff"}\n'], 1 << 20),
        ("truncated_last", [b'{"a":1}\n{"b":2}'], 1 << 20),
        ("whitespace_only_tail", [b'{"a":1}\n   '], 1 << 20),
        ("line_at_limit", [b'{"a":"xxxxxx"}\n'], 15),
        ("line_over_limit", [b'{"a":1}\n{"a":"xxxxxx"}\n'], 13),
        ("limit_spans_chunks", [b'{"a":"xxx', b'xxxxxxxx"}\n'], 16),
        ("empty_input", [], 1 << 20),
    ]
    ndjson = []
    for cid, chunks, max_line in nd_cases:
        got, error = asyncio.run(ndjson_run(chunks, max_line))
        ndjson.append({"id": cid, "max_line_bytes": max_line,
                       "chunks": [c.hex() for c in chunks], "records": got, "error": error})

    # --- chat events (LinkSession.subscribe_chat's loop, copied) -------------
    def chat_events(chunks):
        """Mirrors the buffering loop in LinkSession.subscribe_chat."""
        out, error = [], None
        buffered = bytearray()
        try:
            for chunk_ in chunks:
                for part in chunk_.splitlines(keepends=True):
                    buffered += part
                    if len(buffered) > 256 * 1024:
                        raise ValueError("Muse chat event exceeds 256 KiB")
                    if not buffered.endswith(b"\n"):
                        continue
                    event = LinkSession._chat_event(bytes(buffered))
                    buffered.clear()
                    if event is not None:
                        out.append(event)
            if buffered:
                event = LinkSession._chat_event(bytes(buffered))
                if event is not None:
                    out.append(event)
        except ValueError as exc:
            error = str(exc)
        return out, error

    ev = b'{"type":"event","seq":1,"event":"delta.text_append","text":"hi"}\n'
    ev2 = b'{"type":"event","seq":2,"event":"message.assistant"}\n'
    chat_cases = [
        ("two_events", [ev + ev2]),
        ("fragmented", bytewise(ev + ev2)),
        ("other_types_dropped", [b'{"type":"ping"}\n[1]\n"x"\n{"seq":3}\n' + ev]),
        ("malformed_dropped", [b"{broken\n" + ev]),
        ("blank_lines", [b"\n \r\n" + ev + b"\n"]),
        ("unterminated_last_event", [ev + ev2.rstrip(b"\n")]),
        ("unterminated_last_garbage", [ev + b"{oops"]),
        ("crlf", [ev.rstrip(b"\n") + b"\r\n" + ev2]),
        ("too_large", [ev, b'{"type":"event","pad":"' + b"x" * (256 * 1024) + b'"}\n']),
        ("exactly_at_limit", [b'{"type":"event","pad":"' + b"x" * (256 * 1024 - 26) + b'"}\n']),
    ]
    def chunk_spec(c: bytes):
        """Hex, or a compact prefix/fill/suffix spec for long runs of 'x'."""
        if len(c) < 4096:
            return c.hex()
        start = c.index(b"x")
        end = c.rindex(b"x") + 1
        assert c[start:end] == b"x" * (end - start)
        return {"prefix": c[:start].hex(), "fill": "78", "fill_len": end - start,
                "suffix": c[end:].hex()}

    chat = []
    for cid, chunks in chat_cases:
        got, error = chat_events(chunks)
        chat.append({"id": cid, "chunks": [chunk_spec(c) for c in chunks],
                     "events": got, "error": error})

    out = {
        "sdk_commit": PINNED_COMMIT,
        "description": "Golden vectors for noise/transport.py, link_client control "
                       "messages and NDJSON line splitting.",
        "keys": {k: v.hex() for k, v in keys.items()},
        "first_chunk_id": FIRST_CHUNK_ID,
        "encrypt": encrypt,
        "decrypt": decrypt,
        "control_encode": control_encode,
        "control_decode": control_decode,
        "ndjson": ndjson,
        "chat_events": chat,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
