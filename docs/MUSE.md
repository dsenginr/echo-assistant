# Muse backend

This document covers the planned `muse` voice backend: running Meta's Muse on the Echo Dot with the Dot's own microphone and speaker. It is a skeleton; sections marked TODO are filled in as the milestones in `museplan.md` land.

## What it is

The Muse backend runs entirely on the Dot (`dotdot run`, one process). It speaks to Muse over the Muse Gadget protocol: a persistent, authenticated link to the user's Muse, a voice-note turn for each utterance (VAD, then WAV, then one text reply), and the backend's own text-to-speech for the answer. Muse does not speak gadget replies itself, so the voice you hear is the voice configured for dotdot, not a Muse-hosted voice.

The microphone stays closed unless a local trigger (Action button or on-device wake word) opened it. Muse commands cannot open the microphone or change mute.

## Pinned SDK commit

All ported code and test vectors are pinned to:

```
facebookincubator/muse-gadget-sdk @ 32258a9ad96e25523be1d6b36817df13ce5606a6
```

Ported files carry the header described in `CONTRIBUTING.md`; attribution is in `NOTICE`.

## Module map

Planned `src/muse/` layout (see `museplan.md`, Appendix B):

| SDK file | Rust module | Milestone |
|---|---|---|
| `noise/_proto.py` | `src/muse/proto.rs` | M2 |
| `noise/framing.py` | `src/muse/framing.rs` | M2 |
| `noise/envelope.py` | `src/muse/envelope.rs` | M2 |
| `noise/noise_xx.py` | `src/muse/noise.rs` | M2 |
| `noise/transport.py`, `streaming.py`, control/NDJSON framing of `link_client.py` | `src/muse/transport.rs` | M2 |
| `link_client.py` (connection, requests, streams) | `src/muse/connection.rs` | M2 |
| `link_client.py` | `src/muse/link.rs` | M3 |
| `muse_api.py`, `server_hosts.py`, `tls.py` | `src/muse/api.rs` | M3 |
| `service.py` | `src/muse/service.rs` | M3 |
| `identity.py`, `config.py` | `src/muse/state.rs` | M3 |
| `muse_turn.py` | `src/muse/turn.rs` | M3 |
| `device_guide.py`, `protocols/DEVICE.md` | `src/muse/commands.rs` | M3, M6 |
| `pairing.py` | `src/muse/pairing/crypto.rs` | M4 |
| `ble_setup.py`, `pair.py` | `src/muse/pairing/setup.rs` | M4 |
| `ble_framing.py` | `src/muse/pairing/framing.rs` | M4 |
| `ble_server.py` | `src/muse/pairing/gatt.rs` | M4 |
| ESP32 `muse_chat_session.cpp`, `muse_chat_link.c` | `src/backends/muse.rs` | M5 |
| `voice_call.py`, `voice_gate.py` | `src/muse/voice_call.rs` | M8 |
| `wakeword.py` (C API only) | `src/satellite/wakeword.rs` | M7 |

## Regenerating vectors

The golden vectors in `tests/vectors/muse/` are produced by the scripts in `tools/muse-vectors/`, run against a checkout of the SDK at the pinned commit above (each script refuses any other commit). They need `websockets>=15` and `cryptography`; `uv` supplies both. From the repository root, with `SDK=/path/to/muse-gadget-sdk`:

```
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_codec_vectors.py     --sdk $SDK --out tests/vectors/muse/codec_v1.json
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_noise_vectors.py     --sdk $SDK --out tests/vectors/muse/noise_v1.json
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_transport_vectors.py --sdk $SDK --out tests/vectors/muse/transport_v1.json
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_api_vectors.py       --sdk $SDK --out tests/vectors/muse/api_v1.json
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_turn_vectors.py      --sdk $SDK --out tests/vectors/muse/turn_v1.json
```

Output is deterministic: CI (`muse-conformance`) regenerates every `gen_*.py` into a temp directory and fails if it differs from the committed files. Rust unit tests check byte equality against them.

## Conformance tests

`tests/muse_conformance.rs` drives the Rust `connection` and `link` modules against `tools/muse-fakevm/fakevm.py`, a standalone fake Muse VM built from the SDK's own test double (real Noise responder, framing and envelope code) behind a real `websockets` server on `127.0.0.1`. Each test starts the VM for one scenario, runs the Rust client through it over `ws://` (plain `ws://` exists only via `Endpoint::insecure_ws`; production uses `wss://`), and requires both sides to succeed. The VM prints `FAKEVM_PORT=<port>`, asserts what it receives, and exits non-zero with a message on any failure.

The tests are `#[ignore]`d because they need the SDK checkout and Python. Run them with:

```
MUSE_SDK_PATH=/path/to/muse-gadget-sdk cargo test --test muse_conformance -- --ignored
```

Python is `uv run --no-project --with websockets --with cryptography python`; set `MUSE_FAKEVM_PYTHON` to use an interpreter that already has those packages.

| Scenario | Covers |
|---|---|
| `handshake` | Upgrade: `Authorization: Bearer`, exact path and query (`vm_id` percent-encoded, `app_id`), no WebSocket extension; Noise XX handshake; clean close |
| `keepalive` | Server pings every 0.2 s for 1.5 s; the client keeps answering |
| `control_register` | Control stream `POST /api/gadget/control` on service 6, `link.register` answered `ok`, `GET /api/gadget/me`, a keepalive, a `link.invoke` answered by `link.result`, a second invoke split across body chunks, reset on close |
| `unpaired` | `link.unpaired` pushed; client stops and resets the control stream |
| `chat` | Buffered `POST /chat/stream` on the daemon (headers, JSON body, response in two frames), and a 100 KB body uploaded in 16 KiB parts |
| `subscribe` | Streaming `POST /chat/subscribe`: NDJSON events fragmented across chunks, CRLF, malformed and non-event lines, an unterminated last event; a 404 for an unknown chat |
| `resets` | Server-initiated reset of a stream; client drop of an unfinished stream; explicit client reset; client timeout reset; server reset of a buffered request (no reply reset) |
| `tts_fallback` | `GET /api/voice/tts-stream` answered 404, then the fallback `/voice/tts-stream` streamed in several chunks |
| `link_session` | `LinkSession` end to end: `link.register` params byte-for-byte as the SDK builds them (with `device.guide`), `GET /api/gadget/me` and the Muse's name, a keepalive, `device.guide` answered locally from a split message, a command with params and `timeout_ms`, a non-string command, a panicking handler and a non-object result (both `command failed`, no details), an invoke without an id (ignored), `node.unpaired` |
| `link_invoke_cap` | Six slow invokes: at most four run at once (observed from the VM's side by result timing, and by the handler) |
| `link_big` | A 100 KB `link.register` sent in parts, an invoke of exactly the 4 MiB inbound cap, a result over the 256 KiB budget turned into `command failed` |
| `link_rejected`, `link_control_403` | Rejected register is `Forbidden` and never ready; a 403 on the control stream is `Forbidden` |
| `link_stop`, `link_unpaired`, `link_no_name`, `link_closed_ws`, `link_closed_reset` | `Stopped` (also when the last handle is dropped), `Unpaired`, a failed name lookup leaves no name, WebSocket close and stream reset are `Closed`; each ends with a reset of the control stream |
| `link_chat` | `send_chat` and `send_voice` bodies for every combination in the SDK's `test_spoken_turns.py` and `test_link_client.py` (device hint per turn, text item before audio, blank message, modality), headers, a refused and an unacknowledged reply, a 100 KB voice note uploaded in parts |
| `link_side_chat`, `link_subscribe`, `link_tts` | Side chat lookup 200/404/500 (the unread stream is cancelled); chat events split across chunks with non-event lines dropped, a refused subscription, a 256 KiB event limit that cancels; TTS with and without the 404 fallback, URI-quoted ids, HTTP errors, cancel when the consumer stops |
| `auth_401`, `auth_403` | Upgrade refused: distinct auth-rejected and forbidden outcomes |
| `redirect_same_origin`, `redirect_cross_origin` | A same-origin 302 is followed; a cross-origin one is refused and the bearer never leaves |

## Setup

TODO

## Pairing

TODO

## Troubleshooting

TODO
