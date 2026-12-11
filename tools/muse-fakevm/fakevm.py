#!/usr/bin/env python3
# Adapted from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
# commit 32258a9ad96e25523be1d6b36817df13ce5606a6): the FakeVm class and Pipe
# idea of linux/tests/test_link_client.py, the real-WebSocket serving of
# linux/tests/test_link_transport.py and the response helpers of
# linux/tests/test_streaming.py.
# Copyright (c) Meta Platforms, Inc. and affiliates.
# Licensed under the Apache License, Version 2.0. See NOTICE.
"""A standalone fake Muse VM for conformance-testing the Rust client.

It serves the Noise-over-WebSocket endpoint on 127.0.0.1 with the SDK's own
Noise responder, framing and envelope code, runs one scripted scenario against
whatever client connects, and exits 0 only if every server-side assertion held.

Usage:
    fakevm.py --sdk /path/to/muse-gadget-sdk --scenario NAME [--timeout SECONDS]

Needs `websockets>=15` and `cryptography`. Prints one line on stdout as soon as
it listens:

    FAKEVM_PORT=<port>

then, at the end, `FAKEVM_OK scenario=NAME` (exit 0) or a diagnostic on stderr
(exit 1 for a failed assertion, 2 for a timeout). Every scenario is described
by its function's docstring; the client side lives in
tests/muse_conformance.rs.

The `svc_*` scenarios serve the whole account as well: a plain-http fake of the
account API (GET /fetch_vms, POST /device_token/refresh, with the SDK's own
response shapes) plus a Noise VM that accepts several connections one after
the other. They print `FAKEVM_API_PORT=<port>` before `FAKEVM_PORT=<port>`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import re
import subprocess
import sys
import traceback
import types
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"

TOKEN = "fakevm-test-token"
# The client connects with vm_id "vm/1 é" and app_id "hatch-web".
EXPECTED_TARGET = "/v1/noise?vm_id=vm%2F1%20%C3%A9&app_id=hatch-web"
NODE_ID = "gadget-abcdef"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class ScenarioFailure(Exception):
    pass


def expect(actual, wanted, what: str) -> None:
    if actual != wanted:
        raise ScenarioFailure(f"{what}: expected {wanted!r}, got {actual!r}")


def check(cond, what: str) -> None:
    if not cond:
        raise ScenarioFailure(what)


def pattern(n: int) -> bytes:
    """Deterministic byte pattern, mirrored by the Rust tests."""
    return bytes((i * 131 + 7) % 251 for i in range(n))


def load_sdk(sdk: Path):
    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    if head.returncode != 0 or head.stdout.strip() != PINNED_COMMIT:
        raise SystemExit(
            f"refusing: SDK HEAD is {head.stdout.strip() or '?'}, expected {PINNED_COMMIT}"
        )
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(sdk / "linux" / "src"))


class Closed(Exception):
    """The client closed the WebSocket."""


class FakeVm:
    """Just enough of the Muse VM: Noise responder plus the control stream.

    Adapted from the SDK's test double. ``ws`` is a websockets server
    connection (async ``send``/``recv``/``close``).
    """

    def __init__(self, ws, sdk) -> None:
        self.ws = ws
        self.sdk = sdk
        self.decoder = sdk.NoiseFrameDecoder()
        self.messages = sdk.MessageDecoder()
        self.stream_id = 0
        self.step = "starting"

    async def recv(self) -> bytes:
        from websockets.exceptions import ConnectionClosed

        try:
            data = await self.ws.recv()
        except ConnectionClosed as exc:
            raise Closed(str(exc)) from None
        check(isinstance(data, bytes), "client sent a text WebSocket message")
        return data

    async def handshake(self) -> None:
        responder = self.sdk.NoiseXXResponder()
        responder.initialize()
        await self.ws.send(responder.read_message1_and_write_message2(await self.recv()))
        responder.read_message3(await self.recv())
        self.send_cipher, self.recv_cipher = responder.split()

    async def next_request(self):
        """The next frame the device sent, with the service it addressed."""
        while True:
            plain = self.recv_cipher.decrypt_with_ad(b"", await self.recv())
            assembled = self.decoder.decode(plain)
            if assembled is not None:
                request = self.sdk.decode_service_request(assembled)
                return request.service, self.sdk.decode_service_frame(request.payload)

    async def send_frame(self, frame) -> None:
        for chunk in self.sdk.encode_noise_frames(self.sdk.encode_response_envelope(frame)):
            await self.ws.send(self.send_cipher.encrypt_with_ad(b"", chunk))

    async def response(self, stream_id, data=b"", *, status=200, end=False, headers=()) -> None:
        sdk = self.sdk
        await self.send_frame(sdk.ServiceFrame.response(stream_id, sdk.ApplicationResponse(
            status=status, headers=[sdk.Header(k, v) for k, v in headers],
            body=data, end_body=end)))

    async def chunk(self, stream_id, data=b"", *, end=False) -> None:
        sdk = self.sdk
        await self.send_frame(sdk.ServiceFrame.body_chunk(
            stream_id, sdk.BodyChunk(data=data, end_body=end)))

    async def reset(self, stream_id, reason="", code=None) -> None:
        sdk = self.sdk
        await self.send_frame(sdk.ServiceFrame.reset(stream_id, sdk.Reset(
            code=sdk.ResetCode.CANCELLED if code is None else code, reason=reason)))

    async def accept_control_stream(self, status: int = 200):
        service, request = await self.next_request()
        expect(service, self.sdk.ServiceType.SERVICE_GADGET, "control stream service")
        expect((request.kind, request.value.verb, request.value.path, request.value.end_body),
               ("request", "POST", "/api/gadget/control", False), "control stream request")
        expect(request.value.body, b"", "control stream request body")
        self.stream_id = request.stream_id
        await self.response(self.stream_id, status=status, end=status >= 400)
        return request

    async def next_message(self) -> dict:
        while True:
            service, frame = await self.next_request()
            expect(service, self.sdk.ServiceType.SERVICE_GADGET, "control body service")
            expect(frame.stream_id, self.stream_id, "control body stream id")
            check(frame.kind == "body_chunk", f"expected a control body chunk, got {frame.kind}")
            messages = self.messages.feed(frame.value.data)
            if messages:
                return messages[0]

    async def send_message(self, message: dict) -> None:
        await self.chunk(self.stream_id, self.sdk.encode_message(message))

    async def expect_closed(self, what: str = "end of the scenario") -> None:
        """The client must close the WebSocket without sending anything else."""
        try:
            while True:
                data = await self.recv()
                plain = self.recv_cipher.decrypt_with_ad(b"", data)
                assembled = self.decoder.decode(plain)
                if assembled is not None:
                    request = self.sdk.decode_service_request(assembled)
                    frame = self.sdk.decode_service_frame(request.payload)
                    raise ScenarioFailure(
                        f"unexpected {frame.kind} frame on stream {frame.stream_id} at {what}")
        except Closed:
            return


def headers_of(frame) -> dict:
    return {h.key.lower(): h.value for h in frame.value.headers}


def check_app_headers(frame, *, content_type=None, accept=None) -> None:
    """The SDK's _http_headers(): a fresh x-request-id and x-app-id."""
    h = headers_of(frame)
    check(UUID_RE.fullmatch(h.get("x-request-id", "")) is not None,
          f"x-request-id is not a UUID: {h.get('x-request-id')!r}")
    expect(h.get("x-app-id"), "musegadget", "x-app-id")
    if content_type is not None:
        expect(h.get("content-type"), content_type, "content-type")
    if accept is not None:
        expect(h.get("accept"), accept, "accept")


def expect_request(service, frame, sdk, want_service, verb, path, *, end_body=True) -> None:
    expect(service, want_service, f"service of {verb} {path}")
    expect(frame.kind, "request", f"frame kind of {verb} {path}")
    expect((frame.value.verb, frame.value.path), (verb, path), "request line")
    expect(frame.value.end_body, end_body, f"end_body of {verb} {path}")


def expect_reset(service, frame, sdk, want_service, stream_id, reason) -> None:
    expect(frame.kind, "reset", "frame kind")
    expect(frame.stream_id, stream_id, "reset stream id")
    expect(service, want_service, "reset service")
    expect(frame.value.reason, reason, "reset reason")
    expect(int(frame.value.code), int(sdk.ResetCode.CANCELLED), "reset code")


# ---------------------------------------------------------------------------
# Scenarios. Each takes (vm, sdk) after the upgrade and the Noise handshake.
# ---------------------------------------------------------------------------

async def sc_handshake(vm, sdk):
    """Handshake only. The client connects, then closes cleanly."""
    vm.step = "waiting for the client to close"
    await vm.expect_closed()


async def sc_keepalive(vm, sdk):
    """The server pings every 0.2 s (see serve options): the client must keep
    answering for the whole 1.5 s it holds the connection open."""
    vm.step = "client holding the connection"
    import time
    start = time.monotonic()
    try:
        await vm.expect_closed()
    finally:
        held = time.monotonic() - start
    check(held >= 1.4, f"the client dropped the connection after {held:.2f}s (ping not answered?)")


async def sc_control_register(vm, sdk):
    """Control stream, link.register answered ok, GET /api/gadget/me on the
    gadget service, a keepalive, a link.invoke answered with link.result, and a
    second invoke whose message spans two body chunks. The client then closes
    the control stream, which must reset it on the gadget service."""
    S = sdk.ServiceType
    vm.step = "control stream request"
    await vm.accept_control_stream()

    vm.step = "link.register"
    register = await vm.next_message()
    expect(register["type"], "req", "register type")
    expect(register["method"], "link.register", "register method")
    check(isinstance(register["id"], str) and register["id"], "register id")
    params = register["params"]
    expect(params["node_id"], NODE_ID, "node_id")
    expect((params["platform"], params["device_family"]), ("linux", "gadget"), "platform/family")
    expect(params["model_id"], "dotdot-echo-dot", "model_id")
    expect(params["metadata"], {"model_name": "Echo Dot 2nd gen"}, "metadata")
    expect(params["is_wakeup_supported"], False, "is_wakeup_supported")
    check("system.run" in params["commands_v2"], "commands_v2 lacks system.run")
    await vm.send_message({"type": "res", "id": register["id"], "ok": True})

    vm.step = "GET /api/gadget/me"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_GADGET, "GET", "/api/gadget/me")
    check_app_headers(frame)
    expect(frame.value.body, b"", "me body")
    await vm.response(frame.stream_id, json.dumps(
        {"ok": True, "result": {"api_version": 1, "device_node_id": NODE_ID,
                                "muse_name": "Muse of Tests"}}).encode(), end=True)

    vm.step = "invoke 1"
    await vm.chunk(vm.stream_id, b"\x00\x00\x00\x00")  # keepalive
    await vm.send_message({"method": "link.invoke", "id": "inv-1", "command": "system.run",
                           "params": {"argv": ["true"]}, "timeout_ms": 5000})
    result = await vm.next_message()
    expect(result, {"method": "link.result", "id": "inv-1", "ok": True,
                    "payload": {"exit_code": 0, "stdout": "hi\n"}}, "link.result 1")

    vm.step = "invoke 2 (split across body chunks)"
    raw = sdk.encode_message({"method": "link.invoke", "id": "inv-2", "command": "device.guide",
                              "params": {"text": "héllo \U0001F600"}})
    await vm.chunk(vm.stream_id, raw[:7])
    await asyncio.sleep(0.05)
    await vm.chunk(vm.stream_id, raw[7:])
    result = await vm.next_message()
    expect(result, {"method": "link.result", "id": "inv-2", "ok": False,
                    "error": "command failed"}, "link.result 2")

    vm.step = "control stream reset"
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, S.SERVICE_GADGET, vm.stream_id, "client closed stream")
    await vm.expect_closed()


async def sc_unpaired(vm, sdk):
    """link.register answered ok, then link.unpaired is pushed. The client must
    stop and reset the control stream (gadget service)."""
    S = sdk.ServiceType
    await vm.accept_control_stream()
    register = await vm.next_message()
    expect(register["method"], "link.register", "register method")
    await vm.send_message({"type": "res", "id": register["id"], "ok": True})
    await vm.send_message({"type": "evt", "event": "link.unpaired"})
    vm.step = "control stream reset after unpair"
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, S.SERVICE_GADGET, vm.stream_id, "client closed stream")
    await vm.expect_closed()


async def sc_chat(vm, sdk):
    """Buffered POST /chat/stream on the daemon service: a small JSON message
    answered in two response frames, then a 100 KB voice-style body that the
    client uploads in 16 KiB parts."""
    S = sdk.ServiceType
    vm.step = "small chat message"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_DAEMON, "POST", "/chat/stream")
    check_app_headers(frame, content_type="application/json")
    expect(json.loads(frame.value.body), {
        "message": "porch light on", "session_id": "side-1",
        "output_modality": "text", "device_id": NODE_ID}, "chat body")
    await vm.response(frame.stream_id, b'{"accepted":true,', end=False,
                      headers=[("content-type", "application/json")])
    await asyncio.sleep(0.02)
    await vm.chunk(frame.stream_id, b'"message_id":"m-1","is_thread":true}', end=True)

    vm.step = "voice-sized chat message"
    service, head = await vm.next_request()
    expect_request(service, head, sdk, S.SERVICE_DAEMON, "POST", "/chat/stream", end_body=False)
    check_app_headers(head, content_type="application/json")
    expect(head.value.body, b"", "upload head body")
    body = bytearray()
    parts = 0
    while True:
        service, part = await vm.next_request()
        expect(service, S.SERVICE_DAEMON, "upload part service")
        expect(part.stream_id, head.stream_id, "upload part stream")
        expect(part.kind, "body_chunk", "upload part kind")
        check(len(part.value.data) <= 16 * 1024, "upload part larger than 16 KiB")
        body += part.value.data
        parts += 1
        if part.value.end_body:
            break
    check(parts >= 8, f"expected the body in at least 8 parts, got {parts}")
    parsed = json.loads(body)
    item = parsed["items"][0]
    expect((item["type"], item["mime_type"]), ("file", "audio/wav"), "voice item")
    expect(base64.b64decode(item["data_base64"]), pattern(100_000), "voice bytes")
    expect(parsed["output_modality"], "voice", "output_modality")
    await vm.response(head.stream_id, b'{"ok":true,"message_id":"m-2"}', end=True)
    await vm.expect_closed("after the chat requests")


async def sc_subscribe(vm, sdk):
    """Streaming POST /chat/subscribe (daemon): NDJSON events fragmented across
    response frames, with a CRLF line, a malformed line, a non-event object and
    an unterminated final event; then a 404 for an unknown chat."""
    S = sdk.ServiceType
    vm.step = "subscribe request"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_DAEMON, "POST", "/chat/subscribe")
    check_app_headers(frame, content_type="application/json", accept="application/x-ndjson")
    expect(json.loads(frame.value.body), {"session_id": "dot-chat"}, "subscribe body")
    sid = frame.stream_id
    vm.step = "streaming events"
    e1 = b'{"type":"event","seq":1,"event":"delta.message_start"}\n'
    e2 = '{"type":"event","seq":2,"event":"delta.text_append","text":"héllo"}\r\n'.encode()
    e3 = b'{"type":"event","seq":3,"event":"message.assistant"}'
    await vm.response(sid, e1 + e2[:30], end=False,
                      headers=[("content-type", "application/x-ndjson")])
    await asyncio.sleep(0.02)
    await vm.chunk(sid, e2[30:] + b"this is not json\n")
    await asyncio.sleep(0.02)
    await vm.chunk(sid, b'{"type":"ping"}\n\n' + e3[:20])
    await asyncio.sleep(0.02)
    await vm.chunk(sid, e3[20:], end=True)

    vm.step = "subscribe to an unknown chat"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_DAEMON, "POST", "/chat/subscribe")
    expect(json.loads(frame.value.body), {"session_id": "no-such-chat"}, "subscribe body 2")
    await vm.response(frame.stream_id, b'{"error":"not found"}', status=404, end=True)
    await vm.expect_closed("after the subscriptions")


async def sc_resets(vm, sdk):
    """Resets in both directions, each on its own stream:
    1 server resets a streaming response; 2 the client drops an unfinished
    response stream (reset 'request ended'); 3 the client resets a duplex
    request explicitly (reason 'client reset'); 4 a buffered request times out
    on the client (reset 'request ended'); 5 the server resets a buffered
    request and the client must not answer with a reset."""
    S = sdk.ServiceType
    D = S.SERVICE_DAEMON

    vm.step = "1: server-initiated reset"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "GET", "/a")
    expect(frame.stream_id, 1, "stream id 1")
    await vm.response(1, b"partial", end=False)
    await vm.reset(1, "server says no", sdk.ResetCode.REFUSED_STREAM)

    vm.step = "2: client drops a response stream"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "GET", "/b")
    expect(frame.stream_id, 2, "stream id 2")
    await vm.response(2, b"", end=False)
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, D, 2, "request ended")

    vm.step = "3: client resets a duplex request"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/c", end_body=False)
    expect(frame.stream_id, 3, "stream id 3")
    await vm.response(3, b"", end=False)
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, D, 3, "client reset")

    vm.step = "4: buffered request times out"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "GET", "/d")
    expect(frame.stream_id, 4, "stream id 4")
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, D, 4, "request ended")

    vm.step = "5: server resets a buffered request"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "GET", "/e")
    expect(frame.stream_id, 5, "stream id 5")
    await vm.reset(5, "gone", sdk.ResetCode.INTERNAL_ERROR)
    await vm.expect_closed("after the resets (no reply to a server reset)")


async def sc_tts_fallback(vm, sdk):
    """GET /api/voice/tts-stream answered 404, then the fallback
    /voice/tts-stream answered 200 with 63 KB of audio in several frames."""
    S = sdk.ServiceType
    audio = pattern(63_005)
    vm.step = "first tts-stream path"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_DAEMON, "GET", "/api/voice/tts-stream?message_id=m%201")
    check_app_headers(frame, accept="audio/mpeg")
    expect(frame.stream_id, 1, "stream id 1")
    await vm.response(1, b'{"error":"nf"}', status=404, end=True)

    vm.step = "fallback tts-stream path"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, S.SERVICE_DAEMON, "GET", "/voice/tts-stream?message_id=m%201")
    check_app_headers(frame, accept="audio/mpeg")
    expect(frame.stream_id, 2, "stream id 2")
    await vm.response(2, audio[:3000], end=False, headers=[("content-type", "audio/mpeg")])
    await vm.chunk(2, audio[3000:23000])
    await vm.chunk(2, audio[23000:63000])
    await asyncio.sleep(0.02)
    await vm.chunk(2, audio[63000:], end=True)
    await vm.expect_closed("after the audio")


# ---------------------------------------------------------------------------
# Link-session scenarios: the client side is the real Rust `LinkSession`
# (tests/muse_conformance.rs, the `link_*` tests). They mirror
# linux/tests/test_link_client.py and test_spoken_turns.py.
# ---------------------------------------------------------------------------

LINK_GUIDE = "# Echo Dot\n\nTap to toggle.\n"
VERSION = "0.1.1"
CONTROL_RESET = "client closed stream"


def expected_register_params(sdk, pad: int = 0) -> dict:
    commands = {"system.run": {"description": "run", "required": {}, "optional": {}}}
    if pad:
        commands["fixture.pad"] = {"description": "p" * pad, "required": {}, "optional": {}}
    commands["device.guide"] = sdk.device_guide_spec
    return {
        "node_id": NODE_ID, "display_name": "Echo Dot", "platform": "linux",
        "version": VERSION, "device_family": "gadget", "model_id": "dotdot-echo-dot",
        "metadata": {"model_name": "Echo Dot 2nd gen"}, "is_wakeup_supported": False,
        "commands_v2": commands,
    }


async def link_register(vm, sdk, *, name="Muse of Tests", me_status=200, pad=0, ack=True):
    """The common head: control stream, link.register (exactly the SDK's
    params, with a uuid id) answered ok, then GET /api/gadget/me answered."""
    vm.step = "control stream request"
    await vm.accept_control_stream()
    vm.step = "link.register"
    register = await vm.next_message()
    expect(register["type"], "req", "register type")
    expect(register["method"], "link.register", "register method")
    check(UUID_RE.fullmatch(register["id"]) is not None, "register id is not a UUID")
    expect(register["params"], expected_register_params(sdk, pad), "register params")
    expect(set(register), {"type", "id", "method", "params"}, "register keys")
    if not ack:
        return register
    await vm.send_message({"type": "res", "id": register["id"], "ok": True})
    vm.step = "GET /api/gadget/me"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, sdk.ServiceType.SERVICE_GADGET, "GET", "/api/gadget/me")
    check_app_headers(frame)
    expect(frame.value.body, b"", "me body")
    if me_status == 200:
        body = json.dumps({"ok": True, "result": {"api_version": 1, "device_node_id": NODE_ID,
                                                  "muse_name": name}}).encode()
    else:
        body = b'{"ok":false}'
    await vm.response(frame.stream_id, body, status=me_status, end=True)
    return register


async def expect_control_reset(vm, sdk) -> None:
    """The link ended: the client resets the control stream, then closes."""
    vm.step = "control stream reset"
    service, frame = await vm.next_request()
    expect_reset(service, frame, sdk, sdk.ServiceType.SERVICE_GADGET, vm.stream_id, CONTROL_RESET)
    await vm.expect_closed()


async def drain_until_closed(vm) -> None:
    """Whatever the client still sends is fine; it must close the WebSocket."""
    try:
        while True:
            await vm.recv()
    except Closed:
        return


async def sc_link_session(vm, sdk):
    """link.register, GET /api/gadget/me, then invokes: device.guide answered
    locally (message split across body chunks), a command with params and
    timeout_ms, a non-string command, a panicking handler, a handler result
    that is not an object, and an invoke without an id (ignored). Ends with
    node.unpaired."""
    await link_register(vm, sdk)
    vm.step = "invokes"
    await vm.chunk(vm.stream_id, b"\x00\x00\x00\x00")  # keepalive
    raw = sdk.encode_message({"method": "link.invoke", "id": "inv-guide", "command": "device.guide"})
    await vm.chunk(vm.stream_id, raw[:7])
    await asyncio.sleep(0.05)
    await vm.chunk(vm.stream_id, raw[7:])
    await vm.send_message({"method": "link.invoke", "id": "inv-run", "command": "system.run",
                           "params": {"argv": ["true"], "text": "héllo \U0001F600"},
                           "timeout_ms": 5000})
    await vm.send_message({"method": "link.invoke", "id": "inv-num", "command": 42})
    await vm.send_message({"method": "link.invoke", "id": "inv-panic", "command": "fixture.panic",
                           "params": {"secret": "hunter2"}})
    await vm.send_message({"method": "link.invoke", "id": "inv-invalid",
                           "command": "fixture.invalid"})
    await vm.send_message({"method": "link.invoke", "command": "fixture.noid"})
    results = {}
    while len(results) < 5:
        message = await vm.next_message()
        results[message["id"]] = message
    expect(results, {
        "inv-guide": {"method": "link.result", "id": "inv-guide", "ok": True,
                      "payload": {"format": "markdown", "guide": LINK_GUIDE}},
        "inv-run": {"method": "link.result", "id": "inv-run", "ok": True,
                    "payload": {"exit_code": 0, "stdout": "hi\n"}},
        "inv-num": {"method": "link.result", "id": "inv-num", "ok": False,
                    "error": "command must be a string"},
        "inv-panic": {"method": "link.result", "id": "inv-panic", "ok": False,
                      "error": "command failed"},
        "inv-invalid": {"method": "link.result", "id": "inv-invalid", "ok": False,
                        "error": "command failed"},
    }, "link.results")
    vm.step = "node.unpaired"
    await vm.send_message({"event": "node.unpaired"})
    await expect_control_reset(vm, sdk)


async def sc_link_invoke_cap(vm, sdk):
    """Six slow invokes at once: the client runs at most four, so the last two
    results arrive about one command-duration after the first four."""
    import time
    await link_register(vm, sdk)
    vm.step = "six slow invokes"
    for i in range(6):
        await vm.send_message({"method": "link.invoke", "id": f"s{i}", "command": "slow.cmd"})
    stamps = []
    for _ in range(6):
        message = await vm.next_message()
        expect((message["method"], message["ok"]), ("link.result", True), "slow result")
        stamps.append(time.monotonic())
    first_four = stamps[3] - stamps[0]
    gap = stamps[4] - stamps[3]
    check(first_four < 0.3, f"the first four results spread over {first_four:.2f}s")
    check(gap >= 0.3, f"the fifth result came {gap:.2f}s after the fourth (cap not enforced?)")
    await vm.send_message({"event": "link.unpaired"})
    await expect_control_reset(vm, sdk)


async def sc_link_big(vm, sdk):
    """A register message of about 100 KB (uploaded in several body chunks), an
    invoke of exactly the 4 MiB inbound cap, and a command result over the
    256 KiB budget, which the client turns into 'command failed'."""
    await link_register(vm, sdk, pad=100_000)
    vm.step = "4 MiB invoke"
    limit = 4 * 1024 * 1024
    overhead = len(sdk.encode_message({"method": "link.invoke", "id": "big", "command": "fixture.big",
                                       "params": {"blob": ""}}))
    blob = "x" * (limit + 4 - overhead)
    raw = sdk.encode_message({"method": "link.invoke", "id": "big", "command": "fixture.big",
                              "params": {"blob": blob}})
    expect(len(raw), limit + 4, "invoke size")
    await vm.chunk(vm.stream_id, raw)
    result = await vm.next_message()
    expect(result, {"method": "link.result", "id": "big", "ok": True,
                    "payload": {"len": len(blob)}}, "big result")
    vm.step = "oversize result"
    await vm.send_message({"method": "link.invoke", "id": "huge", "command": "fixture.huge"})
    result = await vm.next_message()
    expect(result, {"method": "link.result", "id": "huge", "ok": False,
                    "error": "command failed"}, "huge result")
    await vm.send_message({"event": "link.unpaired"})
    await expect_control_reset(vm, sdk)


async def sc_link_rejected(vm, sdk):
    """link.register answered with an error: the session ends Forbidden and
    never reports ready."""
    register = await link_register(vm, sdk, ack=False)
    await vm.send_message({"type": "res", "id": register["id"], "ok": False, "error": "nope"})
    await expect_control_reset(vm, sdk)


async def sc_link_control_403(vm, sdk):
    """The control stream itself is refused with 403: Forbidden."""
    await vm.accept_control_stream(status=403)
    await drain_until_closed(vm)


async def sc_link_stop(vm, sdk):
    """Registered; the client then stops (or is dropped): control reset, close."""
    await link_register(vm, sdk)
    await expect_control_reset(vm, sdk)


async def sc_link_unpaired(vm, sdk):
    """link.unpaired pushed after registration: Unpaired."""
    await link_register(vm, sdk)
    await vm.send_message({"event": "link.unpaired"})
    await expect_control_reset(vm, sdk)


async def sc_link_no_name(vm, sdk):
    """GET /api/gadget/me answered 500: the session stays up with no name."""
    await link_register(vm, sdk, me_status=500)
    await expect_control_reset(vm, sdk)


async def sc_link_closed_ws(vm, sdk):
    """The VM closes the WebSocket after registration: Closed."""
    await link_register(vm, sdk)
    await vm.ws.close()
    await drain_until_closed(vm)


async def sc_link_closed_reset(vm, sdk):
    """The VM resets the control stream: Closed."""
    await link_register(vm, sdk)
    await vm.reset(vm.stream_id, "bye")
    await drain_until_closed(vm)


def voice_item(data: bytes) -> dict:
    return {"type": "file", "mime_type": "audio/wav", "filename": "voice_note.wav",
            "data_base64": base64.b64encode(data).decode()}


async def read_chat_post(vm, sdk):
    """One POST /chat/stream on the daemon (inline or uploaded in parts)."""
    D = sdk.ServiceType.SERVICE_DAEMON
    service, head = await vm.next_request()
    expect(service, D, "chat service")
    expect((head.kind, head.value.verb, head.value.path), ("request", "POST", "/chat/stream"),
           "chat request line")
    check_app_headers(head, content_type="application/json")
    body = bytearray(head.value.body)
    done = head.value.end_body
    while not done:
        service, part = await vm.next_request()
        expect((service, part.stream_id, part.kind), (D, head.stream_id, "body_chunk"), "part")
        body += part.value.data
        done = part.value.end_body
    return head, json.loads(body)


async def sc_link_chat(vm, sdk):
    """send_chat and send_voice bodies (the SDK's test_spoken_turns and
    test_link_client layouts, byte-for-byte JSON equal), their replies, and a
    voice note large enough to upload in parts."""
    wav = b"WAV"
    b64 = voice_item(wav)
    text = lambda t: {"type": "text", "text": t}  # noqa: E731
    dictation = {"message": "Hello", "device_id": NODE_ID, "session_id": "side-chat",
                 "output_modality": "text"}
    voice_note = {"message": "Describe the sound.", "device_id": NODE_ID,
                  "session_id": "side-chat", "output_modality": "text",
                  "items": [text("Describe the sound."), b64]}
    big = pattern(100_000)
    plan = [
        ({**dictation, "device": "mcu-wearable"}, 200, b'{"accepted":true}'),
        (dictation, 200, b'{"accepted":true}'),
        (dictation, 200, b'{"accepted":true}'),
        ({**voice_note, "device": "mcu-wearable"}, 200, b'{"accepted":true}'),
        (voice_note, 200, b'{"accepted":true}'),
        (voice_note, 200, b'{"accepted":true}'),
        ({"message": "Hello", "device_id": NODE_ID, "output_modality": "voice"}, 200, b"{}"),
        ({"message": "Use concise robot replies.", "device_id": NODE_ID,
          "session_id": "existing-chat", "output_modality": "voice",
          "items": [text("Use concise robot replies."), b64]}, 200, b"{}"),
        ({"message": "  \n", "device_id": NODE_ID, "items": [b64]}, 200, b"{}"),
        ({"message": "", "device_id": NODE_ID, "items": [b64]}, 200, b"{}"),
        ({"message": "refused", "device_id": NODE_ID, "output_modality": "text"}, 500,
         b'{"error":"secret"}'),
        ({"message": "silent", "device_id": NODE_ID, "output_modality": "text"}, 204, b""),
        ({"message": "", "device_id": NODE_ID, "output_modality": "voice",
          "items": [voice_item(big)]}, 200, b'{"ok":true,"message_id":"m-2"}'),
    ]
    await link_register(vm, sdk)
    request_ids = set()
    for index, (want, status, reply) in enumerate(plan):
        vm.step = f"chat request {index}"
        head, body = await read_chat_post(vm, sdk)
        expect(body, want, f"chat body {index}")
        request_ids.add(headers_of(head)["x-request-id"])
        await vm.response(head.stream_id, reply, status=status, end=True)
    expect(len(request_ids), len(plan), "x-request-id is fresh for every request")
    await expect_control_reset(vm, sdk)


async def sc_link_side_chat(vm, sdk):
    """open_side_chat: 200 (the unread stream is cancelled), 404, 500."""
    D = sdk.ServiceType.SERVICE_DAEMON
    await link_register(vm, sdk)

    async def lookup(session_id):
        service, frame = await vm.next_request()
        expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
        check_app_headers(frame, content_type="application/json", accept="application/x-ndjson")
        expect(json.loads(frame.value.body), {"session_id": session_id}, "subscribe body")
        return frame

    vm.step = "existing side chat"
    frame = await lookup("side-1")
    await vm.response(frame.stream_id, b'{"type":"event","seq":1}\n', end=False,
                      headers=[("content-type", "application/x-ndjson")])
    service, reset = await vm.next_request()
    expect_reset(service, reset, sdk, D, frame.stream_id, "request ended")
    vm.step = "missing side chat"
    frame = await lookup("side-2")
    await vm.response(frame.stream_id, b'{"error":"not found"}', status=404, end=True)
    vm.step = "refused side chat"
    frame = await lookup("side-3")
    await vm.response(frame.stream_id, b'{"error":"internal secret"}', status=500, end=True)
    await expect_control_reset(vm, sdk)


async def sc_link_subscribe(vm, sdk):
    """subscribe_chat: events split across chunks (CRLF, a malformed line, a
    non-event object, an unterminated last event); a refused subscription
    without a session id (body {}); an event line over 256 KiB, which ends the
    subscription and cancels the request."""
    D = sdk.ServiceType.SERVICE_DAEMON
    await link_register(vm, sdk)
    vm.step = "subscribe request"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
    check_app_headers(frame, content_type="application/json", accept="application/x-ndjson")
    expect(json.loads(frame.value.body), {"session_id": "dot-chat"}, "subscribe body")
    sid = frame.stream_id
    e1 = b'{"type":"event","seq":1,"event":"delta.message_start"}\n'
    e2 = '{"type":"event","seq":2,"event":"delta.text_append","text":"héllo"}\r\n'.encode()
    e3 = b'{"type":"event","seq":3,"event":"message.assistant"}'
    await vm.response(sid, e1 + e2[:30], end=False,
                      headers=[("content-type", "application/x-ndjson")])
    await asyncio.sleep(0.02)
    await vm.chunk(sid, e2[30:] + b"this is not json\n")
    await asyncio.sleep(0.02)
    await vm.chunk(sid, b'{"type":"ping"}\n\n' + e3[:20])
    await asyncio.sleep(0.02)
    await vm.chunk(sid, e3[20:], end=True)

    vm.step = "refused subscription"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
    expect(json.loads(frame.value.body), {}, "subscribe body without a session")
    await vm.response(frame.stream_id, b'{"error":"busy"}', status=503, end=True)

    vm.step = "oversize event"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
    sid = frame.stream_id
    await vm.response(sid, b'{"type":"event","seq":9}\n', end=False)
    for _ in range(5):
        await vm.chunk(sid, b"y" * (64 * 1024))  # one 320 KiB line, no newline
    service, reset = await vm.next_request()
    expect_reset(service, reset, sdk, D, sid, "request ended")
    await expect_control_reset(vm, sdk)


async def sc_link_tts(vm, sdk):
    """stream_tts: 404 on /api/voice/tts-stream then the fallback; the first
    path served with a URI-quoted id; HTTP 500 and a double 404 as errors; a
    consumer that stops reading cancels the request."""
    D = sdk.ServiceType.SERVICE_DAEMON
    await link_register(vm, sdk)

    async def tts(prefix, quoted, status, chunks=(), end=True):
        service, frame = await vm.next_request()
        expect_request(service, frame, sdk, D, "GET", f"{prefix}?message_id={quoted}")
        check_app_headers(frame, accept="audio/mpeg")
        await vm.response(frame.stream_id, chunks[0] if chunks else b"", status=status,
                          end=end and len(chunks) <= 1,
                          headers=[("content-type", "audio/mpeg")] if status == 200 else [])
        for i, data in enumerate(chunks[1:], 1):
            await vm.chunk(frame.stream_id, data, end=end and i == len(chunks) - 1)
        return frame

    audio = pattern(63_005)
    vm.step = "fallback"
    await tts("/api/voice/tts-stream", "m%201", 404)
    await tts("/voice/tts-stream", "m%201", 200,
              [audio[:3000], audio[3000:23000], audio[23000:63000], audio[63000:]])
    vm.step = "quoted id on the first path"
    await tts("/api/voice/tts-stream", "a%2Fb%3Fc%3D%C3%A9-_.!~*'()", 200, [pattern(20_000)])
    vm.step = "http error"
    await tts("/api/voice/tts-stream", "x", 500)
    vm.step = "both paths 404"
    await tts("/api/voice/tts-stream", "y", 404)
    await tts("/voice/tts-stream", "y", 404)
    vm.step = "consumer stops reading"
    frame = await tts("/api/voice/tts-stream", "z", 200, [pattern(3000)], end=False)
    service, reset = await vm.next_request()
    expect_reset(service, reset, sdk, D, frame.stream_id, "request ended")
    await expect_control_reset(vm, sdk)


SCENARIOS = {
    "handshake": sc_handshake,
    "keepalive": sc_keepalive,
    "control_register": sc_control_register,
    "unpaired": sc_unpaired,
    "chat": sc_chat,
    "subscribe": sc_subscribe,
    "resets": sc_resets,
    "tts_fallback": sc_tts_fallback,
    "link_session": sc_link_session,
    "link_invoke_cap": sc_link_invoke_cap,
    "link_big": sc_link_big,
    "link_rejected": sc_link_rejected,
    "link_control_403": sc_link_control_403,
    "link_stop": sc_link_stop,
    "link_unpaired": sc_link_unpaired,
    "link_no_name": sc_link_no_name,
    "link_closed_ws": sc_link_closed_ws,
    "link_closed_reset": sc_link_closed_reset,
    "link_chat": sc_link_chat,
    "link_side_chat": sc_link_side_chat,
    "link_subscribe": sc_link_subscribe,
    "link_tts": sc_link_tts,
}
# Scenarios decided entirely at the HTTP upgrade.
UPGRADE_SCENARIOS = {"auth_401", "auth_403", "redirect_same_origin", "redirect_cross_origin"}



# ---------------------------------------------------------------------------
# Service scenarios: the whole account (plain-http API + a VM that accepts
# several connections), driven by the Rust `Service` and `ask`.
# ---------------------------------------------------------------------------

SVC_VM_TOKEN = "svc-vm-token"
SVC_VM_ID = "vm-1"
SVC_SDK_TOKEN = "mgst_conformance_token"
SVC_TARGET = "/v1/noise?vm_id=vm-1"
SVC_MODEL_ID = "dotdot-echo-dot-2"
SVC_MODEL_NAME = "Echo Dot (2nd gen) running dotdot"
SVC_GUIDE_START = "# Echo Dot running dotdot"


class FakeAccount:
    """The account API as the SDK's muse_api.py sees it (response shapes from
    fetch_vms_with_status and _post_refresh). Tokens rotate on every refresh:
    access-N / refresh-N."""

    def __init__(self, ws_port: dict) -> None:
        self.ws_port = ws_port
        self.generation = 1
        self.access_ok = True
        self.revoked = False
        self.calls: list[tuple] = []

    @property
    def access(self) -> str:
        return f"access-{self.generation}"

    @property
    def refresh(self) -> str:
        return f"refresh-{self.generation}"

    def expire_access(self) -> None:
        """The current access token stops working; only a refresh helps."""
        self.access_ok = False

    def handle(self, method: str, path: str, headers: dict, body: bytes):
        check(headers.get("user-agent", "").startswith("dotdot/"),
              f"API User-Agent: {headers.get('user-agent')!r}")
        auth = headers.get("authorization", "")
        if method == "GET" and path == "/fetch_vms":
            expect(headers.get("x-api-version"), "1.0.0", "X-API-Version")
            self.calls.append(("fetch", auth))
            if not self.access_ok or auth != f"Bearer {self.access}":
                return 401, {"error_title": "unauthorized"}
            return 200, {"vm_list": [
                {"vm_ws_url": f"ws://127.0.0.1:{self.ws_port['port']}",
                 "vm_auth_token": SVC_VM_TOKEN, "vm_name": "Test VM",
                 "vm_id": SVC_VM_ID, "default": True},
                {"vm_ws_url": "ws://unused.invalid", "vm_auth_token": "other-token",
                 "vm_name": "Other", "vm_id": "vm-2", "default": False},
            ]}
        if method == "POST" and path == "/device_token/refresh":
            expect(headers.get("content-type"), "application/json", "refresh content-type")
            data = json.loads(body)
            self.calls.append(("refresh", auth))
            if self.revoked or auth != f"Bearer hatch_refresh:{self.refresh}":
                return 401, {"error_title": "revoked"}
            expect(data, {"device_id": NODE_ID, "sdk_token": SVC_SDK_TOKEN}, "refresh body")
            self.generation += 1
            self.access_ok = True
            return 200, {"payload": {"access_token": self.access, "refresh_token": self.refresh}}
        return 404, {"error_title": "not found"}


async def serve_account(account: FakeAccount, fail):
    async def handle(reader, writer):
        status, data = 500, {"error_title": "fake account failure"}
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ": " in line:
                    key, value = line.split(": ", 1)
                    headers[key.lower()] = value
            length = int(headers.get("content-length", "0"))
            body = await reader.readexactly(length) if length else b""
            status, data = account.handle(method, path, headers, body)
        except ScenarioFailure as exc:
            fail(f"account API: {exc}")
        except Exception:  # noqa: BLE001
            fail(f"account API error:\n{traceback.format_exc()}")
        try:
            payload = json.dumps(data).encode()
            writer.write(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
                         .encode() + payload)
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def svc_register(vm, sdk):
    """Control stream, link.register as the Rust service describes the device
    (node id from the pairing, the dotdot model, only device.guide as a
    command), answered ok, then GET /api/gadget/me."""
    vm.step = "control stream request"
    await vm.accept_control_stream()
    vm.step = "link.register"
    register = await vm.next_message()
    expect(register["method"], "link.register", "register method")
    p = register["params"]
    expect({k: p[k] for k in ("node_id", "display_name", "platform", "device_family",
                              "model_id", "metadata", "is_wakeup_supported")},
           {"node_id": NODE_ID, "display_name": "Echo Dot", "platform": "linux",
            "device_family": "gadget", "model_id": SVC_MODEL_ID,
            "metadata": {"model_name": SVC_MODEL_NAME}, "is_wakeup_supported": False},
           "register params")
    check(isinstance(p["version"], str) and p["version"], "register version")
    expect(list(p["commands_v2"]), ["device.guide"], "registered commands")
    await vm.send_message({"type": "res", "id": register["id"], "ok": True})
    vm.step = "GET /api/gadget/me"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, sdk.ServiceType.SERVICE_GADGET, "GET", "/api/gadget/me")
    body = json.dumps({"ok": True, "result": {"api_version": 1, "device_node_id": NODE_ID,
                                              "muse_name": "Muse of Tests"}}).encode()
    await vm.response(frame.stream_id, body, status=200, end=True)


async def svc_invokes(vm, sdk, ctx):
    """device.guide (answered by the client) and dot.ping (the test handler)."""
    await vm.send_message({"method": "link.invoke", "id": "inv-guide", "command": "device.guide"})
    await vm.send_message({"method": "link.invoke", "id": "inv-ping", "command": "dot.ping",
                           "params": {"n": ctx.index + 1}, "timeout_ms": 5000})
    results = {}
    while len(results) < 2:
        message = await vm.next_message()
        results[message["id"]] = message
    guide = results["inv-guide"]
    check(guide.get("ok") is True and guide["payload"]["format"] == "markdown"
          and guide["payload"]["guide"].startswith(SVC_GUIDE_START), f"guide result {guide!r}")
    expect(results["inv-ping"], {"method": "link.result", "id": "inv-ping", "ok": True,
                                 "payload": {"pong": {"n": ctx.index + 1}}}, "ping result")


async def sc_svc_lifecycle(vm, sdk, ctx):
    """Token rotation, reconnect after close, a 401 that forces a refresh,
    invokes, and unpaired. The pairing's token is 4 h old, so the service
    rotates it before the first fetch. Connection 0 serves invokes, the access
    token is then revoked and the VM closes the WebSocket; the service
    reconnects (after its 2 s backoff), meets a 401 on fetch_vms, rotates
    again and connects; connection 1 serves an invoke and pushes
    link.unpaired. The account must have seen exactly that sequence."""
    await svc_register(vm, sdk)
    await svc_invokes(vm, sdk, ctx)
    if ctx.index == 0:
        ctx.account.expire_access()
        await vm.ws.close()
        await drain_until_closed(vm)
    elif ctx.index == 1:
        await vm.send_message({"event": "link.unpaired"})
        await expect_control_reset(vm, sdk)
        expect(ctx.account.calls, [
            ("refresh", "Bearer hatch_refresh:refresh-1"),
            ("fetch", "Bearer access-2"),
            ("fetch", "Bearer access-2"),
            ("refresh", "Bearer hatch_refresh:refresh-2"),
            ("fetch", "Bearer access-3"),
        ], "account calls")
        ctx.finish()
    else:
        raise ScenarioFailure("unexpected third connection")


async def watch_svc_revoked(ctx):
    """The refresh token is revoked (401): the service forgets the pairing and
    contacts nothing else, the VM least of all."""
    ctx.account.revoked = True
    while not ctx.account.calls:
        await asyncio.sleep(0.02)
    await asyncio.sleep(0.6)
    expect(ctx.account.calls, [("refresh", "Bearer hatch_refresh:refresh-1")], "account calls")
    expect(ctx.connections, 0, "VM connections after a revoked refresh")
    ctx.finish()


async def sc_svc_revoked(vm, sdk, ctx):
    raise ScenarioFailure("a revoked pairing must not connect")


def answer_events(chat_id: str) -> list:
    def ev(name, message_id=None, parent=None, **extra):
        payload = {"session_id": chat_id, **extra}
        if message_id:
            payload["message_id"] = message_id
        if parent:
            payload["parent_message_id"] = parent
        return {"type": "event", "event": name, "payload": payload}

    return [
        ev("message.user", "u1", role="user", text="What is 2+2?"),
        ev("delta.message_start", "r1"),
        ev("delta.text_append", "r1", "r1", text="Four"),
        ev("delta.message_done", "r1", display_text="Four."),
        ev("task.status", status="completed"),
        ev("agent.status", activity_code="idle"),
    ]


async def sc_svc_ask(vm, sdk, ctx):
    """`dotdot muse ask "What is 2+2?" --out reply.mp3` end to end: the
    dedicated chat is unknown (404 on the subscription), so the message
    (voice modality) creates it; the chat is then followed, the answer read
    and its speech fetched from the tts-stream path."""
    D = sdk.ServiceType.SERVICE_DAEMON
    await svc_register(vm, sdk)

    vm.step = "first subscription"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
    chat_id = json.loads(frame.value.body)["session_id"]
    check(UUID_RE.fullmatch(chat_id) is not None, "the dedicated chat id is a UUID")
    await vm.response(frame.stream_id, b'{"error":"not found"}', status=404, end=True)

    vm.step = "chat post"
    head, body = await read_chat_post(vm, sdk)
    expect(body, {"message": "What is 2+2?", "output_modality": "voice",
                  "device_id": NODE_ID, "session_id": chat_id}, "chat body")
    await vm.response(head.stream_id, json.dumps(
        {"ok": True, "message_id": "u1", "session_id": chat_id}).encode(), end=True)

    vm.step = "second subscription"
    service, frame = await vm.next_request()
    expect_request(service, frame, sdk, D, "POST", "/chat/subscribe")
    expect(json.loads(frame.value.body), {"session_id": chat_id}, "second subscribe body")
    sid = frame.stream_id
    events = answer_events(chat_id)
    lines = b"".join(json.dumps(e).encode() + b"\n" for e in events)
    await vm.response(sid, lines[:40], end=False,
                      headers=[("content-type", "application/x-ndjson")])
    await vm.chunk(sid, lines[40:])  # the stream stays open

    vm.step = "subscription cancel and tts"
    audio = pattern(50_000)
    seen_reset = False
    seen_tts = False
    while not (seen_reset and seen_tts):
        service, frame = await vm.next_request()
        if frame.kind == "reset":
            expect_reset(service, frame, sdk, D, sid, "request ended")
            seen_reset = True
        else:
            expect_request(service, frame, sdk, D, "GET",
                           "/api/voice/tts-stream?message_id=r1")
            check_app_headers(frame, accept="audio/mpeg")
            await vm.response(frame.stream_id, audio[:20_000], end=False,
                              headers=[("content-type", "audio/mpeg")])
            await vm.chunk(frame.stream_id, audio[20_000:], end=True)
            seen_tts = True
    await expect_control_reset(vm, sdk)
    ctx.finish()


SERVICE_SCENARIOS = {
    "svc_lifecycle": (sc_svc_lifecycle, None),
    "svc_revoked": (sc_svc_revoked, watch_svc_revoked),
    "svc_ask": (sc_svc_ask, None),
}


async def run_service(args, sdk) -> int:
    from http import HTTPStatus

    from websockets.asyncio.server import serve

    scenario = args.scenario
    script, watcher = SERVICE_SCENARIOS[scenario]
    done = asyncio.Event()
    state = {"error": None}
    ws_port: dict = {}
    account = FakeAccount(ws_port)

    def fail(message: str) -> None:
        if state["error"] is None:
            state["error"] = message
        done.set()

    ctx = types.SimpleNamespace(account=account, index=-1, connections=0, finish=done.set)

    def process_request(connection, request):
        try:
            expect(request.headers.get("Authorization"), f"Bearer {SVC_VM_TOKEN}",
                   "Authorization header")
            expect(request.path, SVC_TARGET, "request target")
            check("Sec-WebSocket-Extensions" not in request.headers,
                  "the client offered a WebSocket extension")
            check(bool(request.headers.get("User-Agent")), "missing User-Agent")
        except ScenarioFailure as exc:
            fail(str(exc))
            return connection.respond(HTTPStatus.BAD_REQUEST, f"{exc}\n")
        return None

    async def handler(ws):
        ctx.connections += 1
        index = ctx.connections - 1
        view = types.SimpleNamespace(**{**ctx.__dict__, "index": index})
        vm = FakeVm(ws, sdk)
        try:
            await vm.handshake()
            await script(vm, sdk, view)
        except ScenarioFailure as exc:
            fail(f"{exc} (connection {index}, step: {vm.step})")
        except Closed as exc:
            fail(f"the client closed the connection early ({exc}) "
                 f"(connection {index}, step: {vm.step})")
        except Exception:  # noqa: BLE001
            fail(f"unexpected error (connection {index}, step: {vm.step}):\n"
                 f"{traceback.format_exc()}")

    api = await serve_account(account, fail)
    api_port = api.sockets[0].getsockname()[1]
    async with serve(handler, "127.0.0.1", 0, compression="deflate", max_size=None,
                     process_request=process_request) as server:
        ws_port["port"] = server.sockets[0].getsockname()[1]
        print(f"FAKEVM_API_PORT={api_port}", flush=True)
        print(f"FAKEVM_PORT={ws_port['port']}", flush=True)
        watching = asyncio.ensure_future(watcher(ctx)) if watcher else None
        try:
            await asyncio.wait_for(done.wait(), args.timeout)
        except asyncio.TimeoutError:
            print(f"FAKEVM_TIMEOUT scenario={scenario}: no completion within "
                  f"{args.timeout}s", file=sys.stderr, flush=True)
            return 2
        finally:
            if watching is not None:
                watching.cancel()
        await asyncio.sleep(0.05)
    api.close()
    if watching is not None and watching.done() and not watching.cancelled():
        exc = watching.exception()
        if exc is not None and state["error"] is None:
            state["error"] = f"watcher: {exc!r}"
    if state["error"] is not None:
        print(f"FAKEVM_FAIL scenario={scenario}: {state['error']}", file=sys.stderr, flush=True)
        return 1
    print(f"FAKEVM_OK scenario={scenario}", flush=True)
    return 0


async def run(args) -> int:
    from http import HTTPStatus

    from websockets.asyncio.server import serve

    import musegadget.noise as noise
    from musegadget.link_client import MessageDecoder, encode_message
    from musegadget.noise import envelope
    from musegadget.noise.transport import encode_response_envelope

    import types

    from musegadget import device_guide

    sdk = types.SimpleNamespace(  # everything the scenarios need from the SDK
        NoiseFrameDecoder=noise.NoiseFrameDecoder,
        NoiseXXResponder=noise.NoiseXXResponder,
        ServiceFrame=noise.ServiceFrame,
        ApplicationResponse=noise.ApplicationResponse,
        BodyChunk=noise.BodyChunk,
        Header=noise.Header,
        Reset=noise.Reset,
        ResetCode=noise.ResetCode,
        ServiceType=envelope.ServiceType,
        decode_service_frame=envelope.decode_service_frame,
        decode_service_request=envelope.decode_service_request,
        encode_noise_frames=noise.encode_noise_frames,
        encode_response_envelope=encode_response_envelope,
        MessageDecoder=MessageDecoder,
        encode_message=encode_message,
        device_guide_spec=device_guide.SPEC,
    )
    if args.scenario in SERVICE_SCENARIOS:
        return await run_service(args, sdk)
    scenario = args.scenario
    done = asyncio.Event()
    state = {"error": None, "attempts": 0, "step": "waiting for a client"}

    def fail(message: str) -> None:
        if state["error"] is None:
            state["error"] = message
        done.set()

    port_holder = {}

    def check_upgrade(request) -> None:
        auth = request.headers.get("Authorization")
        expect(auth, f"Bearer {TOKEN}", "Authorization header")
        check("Sec-WebSocket-Extensions" not in request.headers,
              "the client offered a WebSocket extension (compression must be off)")
        check(bool(request.headers.get("User-Agent")), "missing User-Agent")

    def process_request(connection, request):
        state["attempts"] += 1
        try:
            if scenario in ("auth_401", "auth_403"):
                check_upgrade(request)
                expect(request.path, EXPECTED_TARGET, "request target")
                status = HTTPStatus.UNAUTHORIZED if scenario == "auth_401" else HTTPStatus.FORBIDDEN
                done.set()
                return connection.respond(status, "refused\n")
            if scenario == "redirect_cross_origin":
                check_upgrade(request)
                expect(request.path, EXPECTED_TARGET, "request target")
                response = connection.respond(HTTPStatus.FOUND, "elsewhere\n")
                response.headers["Location"] = f"ws://127.0.0.1:{port_holder['port'] + 1}/v1/noise"
                done.set()
                return response
            if scenario == "redirect_same_origin" and state["attempts"] == 1:
                check_upgrade(request)
                expect(request.path, EXPECTED_TARGET, "request target")
                response = connection.respond(HTTPStatus.FOUND, "moved\n")
                response.headers["Location"] = EXPECTED_TARGET + "&r=1"
                return response
            check_upgrade(request)
            wanted = EXPECTED_TARGET + ("&r=1" if scenario == "redirect_same_origin" else "")
            expect(request.path, wanted, "request target")
        except ScenarioFailure as exc:
            fail(str(exc))
            return connection.respond(HTTPStatus.BAD_REQUEST, f"{exc}\n")
        return None

    async def handler(ws):
        vm = FakeVm(ws, sdk)
        try:
            await vm.handshake()
            if scenario == "redirect_same_origin":
                vm.step = "client closing"
                await vm.expect_closed()
            else:
                await SCENARIOS[scenario](vm, sdk)
        except ScenarioFailure as exc:
            fail(f"{exc} (step: {vm.step})")
        except Closed as exc:
            fail(f"the client closed the connection early ({exc}) (step: {vm.step})")
        except Exception:  # noqa: BLE001 - report any scenario bug
            fail(f"unexpected error (step: {vm.step}):\n{traceback.format_exc()}")
        else:
            done.set()

    serve_options = dict(compression="deflate", max_size=None,
                         process_request=process_request)
    if scenario == "keepalive":
        serve_options.update(ping_interval=0.2, ping_timeout=0.5)

    async with serve(handler, "127.0.0.1", 0, **serve_options) as server:
        port = server.sockets[0].getsockname()[1]
        port_holder["port"] = port
        print(f"FAKEVM_PORT={port}", flush=True)
        try:
            await asyncio.wait_for(done.wait(), args.timeout)
        except asyncio.TimeoutError:
            print(f"FAKEVM_TIMEOUT scenario={scenario}: no completion within "
                  f"{args.timeout}s", file=sys.stderr, flush=True)
            return 2
        # Let the client finish its side of the close handshake.
        await asyncio.sleep(0.05)
    if state["error"] is not None:
        print(f"FAKEVM_FAIL scenario={scenario}: {state['error']}", file=sys.stderr, flush=True)
        return 1
    print(f"FAKEVM_OK scenario={scenario}", flush=True)
    return 0


ALL_SCENARIOS = sorted(set(SCENARIOS) | UPGRADE_SCENARIOS | set(SERVICE_SCENARIOS))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sdk", required=True, help="path to a muse-gadget-sdk checkout at the pinned commit")
    ap.add_argument("--scenario", required=True, choices=ALL_SCENARIOS)
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for the client")
    args = ap.parse_args()
    load_sdk(Path(args.sdk).resolve())
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
