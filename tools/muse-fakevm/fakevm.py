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


SCENARIOS = {
    "handshake": sc_handshake,
    "keepalive": sc_keepalive,
    "control_register": sc_control_register,
    "unpaired": sc_unpaired,
    "chat": sc_chat,
    "subscribe": sc_subscribe,
    "resets": sc_resets,
    "tts_fallback": sc_tts_fallback,
}
# Scenarios decided entirely at the HTTP upgrade.
UPGRADE_SCENARIOS = {"auth_401", "auth_403", "redirect_same_origin", "redirect_cross_origin"}
ALL_SCENARIOS = sorted(set(SCENARIOS) | UPGRADE_SCENARIOS)


async def run(args) -> int:
    from http import HTTPStatus

    from websockets.asyncio.server import serve

    import musegadget.noise as noise
    from musegadget.link_client import MessageDecoder, encode_message
    from musegadget.noise import envelope
    from musegadget.noise.transport import encode_response_envelope

    import types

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
    )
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
