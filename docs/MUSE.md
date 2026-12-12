# Muse backend

This document covers the `muse` voice backend: running Meta's Muse natively on an Echo Dot 2nd Gen (Nura / postmarketOS) using the Dot's own microphone, speaker, buttons, and LED ring.

## What it is

The Muse backend runs entirely on the Dot (`dotdot run`, one process). It speaks to Muse over the Muse Gadget protocol: a persistent, authenticated link to the user's Muse, a voice-note turn for each utterance (VAD, then WAV with `output_modality: "voice"`), and Muse's own spoken MP3 reply fetched from `/api/voice/tts-stream`.

The microphone stays closed unless a local trigger (Action button or on-device wake word) opened it. Muse commands cannot open the microphone or change mute.

## Pinned SDK commit

All ported code and test vectors are pinned to:

```
facebookincubator/muse-gadget-sdk @ 32258a9ad96e25523be1d6b36817df13ce5606a6
```

Ported files carry the header described in `CONTRIBUTING.md`; attribution is in `NOTICE`.

## Module map

`src/muse/` and related modules (see `museplan.md`, Appendix B):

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
| `service.py` (`run`, `Backoff`, `_maybe_refresh`) | `src/muse/service.rs` | M3 |
| `service.py` (`send_and_wait`, `_ReplyReader` use) | `src/muse/ask.rs` | M3 |
| `cli.py` (`info`, `unpair`, `send-user-msg`) | `src/muse/cli.rs` | M3 |
| `identity.py`, `config.py` | `src/muse/state.rs` | M3 |
| `muse_turn.py` | `src/muse/turn.rs` | M3 |
| `device_guide.py`, `protocols/DEVICE.md` | `src/muse/commands.rs` | M3, M6 |
| `pairing.py` | `src/muse/ble/crypto.rs` | M4 |
| `ble_setup.py`, `pair.py`, `network.py` (setup's checks) | `src/muse/ble/setup.rs` | M4 |
| `ble_framing.py` | `src/muse/ble/framing.rs` | M4 |
| `ble_server.py` | `src/muse/ble/gatt.rs` | M4 |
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
uv run --no-project --with websockets --with cryptography python tools/muse-vectors/gen_pairing_vectors.py   --sdk $SDK --out tests/vectors/muse/pairing_v1.json
```

Output is deterministic: CI (`muse-conformance`) regenerates every `gen_*.py` into a temp directory and fails if it differs from the committed files. Rust unit tests check byte equality against them. `tests/vectors/muse/link_pairing_v5.json` is not generated: it is Meta's own vector file, copied verbatim from `esp32/tests/vectors/link_pairing_v5.json` (Apache-2.0, see `NOTICE`); an ignored test compares the copy with the SDK checkout.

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
| `svc_lifecycle` | The whole service against a fake account API (plain http, the SDK's `fetch_vms` and `device_token/refresh` shapes) and a VM that takes several connections: a 4-hour-old token rotated before the first fetch (a `hatch_refresh:` prefix stripped, the SDK token in the body), `device.guide` and a handler command invoked, the access token then revoked and the WebSocket closed, the 2 s reconnect, a `401` on `fetch_vms` forcing a second rotation, `link.unpaired` removing the owner's state; the account must see exactly that call sequence |
| `svc_revoked` | A `401` on the refresh token: the owner's state is removed, nothing else (no fetch, no VM connection) is contacted |
| `svc_ask` | `dotdot muse ask ... --out` through the real CLI code: the dedicated chat is unknown (`404`), the message (voice modality) creates it, the chat is followed, the answer read and its MP3 fetched from `tts-stream` |
| `auth_401`, `auth_403` | Upgrade refused: distinct auth-rejected and forbidden outcomes |
| `redirect_same_origin`, `redirect_cross_origin` | A same-origin 302 is followed; a cross-origin one is refused and the bearer never leaves |

## The service (`src/muse/service.rs`)

`Service::run` keeps the Dot linked to Muse. One pass of its loop:

1. Load `pairing.json`. None, or an unusable record (`Pairing::problem`), polls every 30 s.
2. **Clock gate.** While the clock reads before 2026 (the Dot resets it to 2010 after a power loss), nothing is refreshed or connected; it logs once and polls every 5 s.
3. Rotate the device tokens when they are 3 h old, with a 300 s cooldown after a failed attempt. Rotation is a compare-and-swap under the owner lock (`StateStore::rotate_tokens`): a pairing changed meanwhile is never overwritten, the loop re-reads it. A transient failure of an age-based refresh keeps using the old token.
4. `GET /fetch_vms`; a `401` forces a refresh and an immediate retry, a second `401` in a row waits at least 15 s. Choose the VM: the pairing's `preferred_vm_id`, else the default, else the first.
5. Run a link session on it and act on how it ended:

| Outcome | Next |
|---|---|
| `Stopped` | `run` returns |
| `Unpaired` | the owner's state (`pairing.json`, `dot.json`) is removed unless the device was paired again meanwhile; no delay, the next pass polls as unpaired |
| `AuthRejected`, `Forbidden` | back off with a 15 s floor that stays until a healthy session |
| `Closed` after at least 30 s registered | reset the backoff, reconnect after 1 s |
| `Closed` otherwise, no VM | `min(2 * 2^failures, 60)` s, no jitter |

Every wait ends at once on `StopHandle::stop()`. The invoke slots (4) are shared by all sessions of a service, so a command still running when a session ends keeps its slot. Delays use `tokio::time`, and the wall clock behind the token age and the clock gate is injectable, so the unit tests run on paused time.

**Where dotdot differs from the SDK (decided):**

- A **revoked** refresh token (`401` on a refresh) removes the owner's state and goes straight to the unpaired poll. The SDK sleeps 300 s first when the `401` came from a forced refresh.
- The **clock gate** is new.
- Token rotation is one compare-and-swap under the lock, not a re-read followed by a save.
- Not ported: the crash report, the local message socket and the executor. Until M6 the device registers no commands but `device.guide`.
- As in the SDK, a session longer than 3 h keeps its token until it ends: tokens are checked at the top of the loop only.

`ask.rs` is the SDK's `send_and_wait`: the chat subscription opens before the message goes, the answer is what follows the message's own `message.user` event (a `ReplyReader` picks it out), a side chat Muse does not know (`404` on the subscription) is created by the message and followed after it, and the wait ends on the first of: the answer is complete, the stream ends, or the deadline (a partial answer is reported as such). It is generic over a `ChatPort` (implemented by `LinkSession`), so it is unit-tested on scripted streams.

## BLE pairing (`src/muse/ble/`)

M4's protocol half. The radio half (`gatt.rs`, BlueZ over D-Bus) only moves raw packets; everything else is here.

- `crypto.rs` ports `pairing.py`: pairing v5 community mode (P-256 ECDH, HKDF-SHA256, AES-256-GCM records with strictly sequential counters, the canonical transcript, generation tokens that stop work from an abandoned attempt acting on a newer one). `build_transcript` also builds the official (fleet-signed) transcripts so every vector in `link_pairing_v5.json` is checked; the test suite verifies the official vector's ECDSA proof too. Keys live in zeroizing buffers.
- `framing.rs` ports `ble_framing.py`: `0xFE | index | total | fragment`, at most 160 bytes per packet.
- `setup.rs` ports `ble_setup.py` (plus `pair.py`'s verify-and-save and `network.py`'s connectivity checks) as an async `SetupController`. It consumes `BleEvent`s and talks through `Arc<dyn BleTransport>`. `get_device_info` is plaintext at any time; `wifi_scan`, `provision_v2` and the rest need an encrypted, confirmed session. `provision_v2` checks the named servers against the allowlist, checks the device token with `fetch_vms`, then saves `pairing.json` under the owner lock, in the pairing lock, with the SDK's field names (including `preferred_vm_id`, `access_token_saved_at` and `sdk_token_hint`). The Dot never joins a Wi-Fi network: `wifi_scan` reports the one it is already on.

`SystemNetwork` checks connectivity with a TCP connect to the Muse API and reads the SSID, without root, from `nmcli`, `iw dev <if> link`, `iwgetid -r` or `wpa_cli status` (first to answer); when none does it offers "Use current connection" like the SDK.

### Running a pairing window

```rust
let Preflight::Ready(identity) = preflight(&store, sdk_token.as_deref(), force)? else { /* AlreadyPaired / InvalidSdkToken */ };
let mut config = SetupConfig::new(store, identity, env!("CARGO_PKG_VERSION"));
config.sdk_token = sdk_token;
let controller = SetupController::new(config, Arc::new(HttpAccount::new(ApiClient::new()?)),
                                      Arc::new(SystemNetwork::default()), transport /* Arc<dyn BleTransport> */);
let window = controller.window();            // BLE name, timeout, has_sdk_token: show these to the user
// start the radio; it feeds BleEvents into `events` and watches controller.paired() for the advertisement flag
let outcome = run_window(&controller, events).await;   // Paired | WindowClosed
```

### Where dotdot differs from the SDK (decided)

- `unpair` is a sensitive action (plaintext gets `error_encryption_required`) but, as in the Linux SDK, is not implemented over BLE; use `dotdot muse unpair`.
- `encode_chunks` always leaves room for one payload byte per packet (the SDK mis-computes an MTU of 4 to 6, which no ATT link has).
- JSON the device writes is compact UTF-8; Python's `json.dumps` escapes non-ASCII as `\uXXXX`. Same JSON to the phone.
- `Network::is_online` connects straight to the API host and does not honour `https_proxy`.
- Logs name actions and statuses, never message bodies.

### Not covered by tests

A real phone and a real BlueZ stack (the M4 gate), a radio with an MTU below 23, and `SystemNetwork` against real `nmcli`/`iw`/`wpa_cli` (only their output parsers are tested). The SDK's own `pair.py` flow end to end is covered by the fake-transport tests; cross-checking this controller against the SDK's Python controller over a live link is not done.

## CLI

```
dotdot muse [--state-dir DIR] [--config FILE] [--dotenv FILE] status [--live]
dotdot muse pair [--force] [--timeout SECONDS]
dotdot muse unpair
dotdot muse ask "<text>" [--wav q.wav] [--out reply.mp3] [--wait SECONDS]
dotdot muse ask --wav q.wav [--out reply.mp3]
```

The state directory is `--state-dir`, else `[backends.muse] state_dir`, else `/var/lib/dotdot/muse`; `./config.local.toml` is read when it exists, and the SDK token comes from the variable named by `sdk_token_env` (process environment, then `.env`). Nothing prints a token.

- `status` shows the version, state directory, node id, SDK token (length and hash prefix only), whether paired, the account (middle hidden), token age and when it rotates, the preferred VM, and whether the clock is set. `--live` also connects once and reports whether Muse accepted the registration, and the Muse's name.
- `pair` opens a Bluetooth LE setup window (default 10 minutes; `--timeout` accepts 1 to 3600 s), prints the BLE name (`MuseGadget` + 6 hex digits), plays the thinking animation on Nura's LED ring, and saves `pairing.json` once the Muse app finishes provisioning. Pass `--force` to re-pair over an existing pairing. Press Ctrl-C to cancel cleanly and restore the Bluetooth adapter.
- `unpair` removes the pairing and `dot.json` (the identity stays). It does not tell Muse (remove the device in the Muse app too) and does not signal a running service, as in the SDK.
- `ask` connects once, sends the text (or a WAV voice note of at most 2 MiB, with the text as a caption), waits up to `--wait` seconds (default 60, 1 to 600) and prints the answer. `--out` asks for a voice-modality reply and writes its MP3. The chat is the dedicated one (`dot.json`) unless `chat = "main"`.
- Exit codes follow the SDK's CLI: `0` answered, `1` not delivered or maybe not delivered (the message says which), `2` usage error, `3` sent but no complete answer (or no audio).

Do not run `status --live` or `ask` while `dotdot run` is linked: Muse knows the device by one node id, so the two links would take turns.

## Bluetooth LE peripheral (pairing)

`src/muse/ble/gatt.rs` is the BlueZ side of `dotdot muse pair`, a port of the SDK's `ble_server.py` on `zbus` (pure Rust, no libdbus). It registers one GATT application and one LE advertisement over the system bus.

| Item | Value |
|---|---|
| Service | `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c` (primary) |
| RX (phone writes) | `4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01`, flags `write`, `write-without-response` |
| TX (device notifies) | `d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c`, flags `read`, `notify` |
| Advertisement | peripheral, `LocalName` = BLE name (`MuseGadget` + 6 hex digits), the service UUID, manufacturer data `{0xFFFF: [flag]}` (1 = already paired; informational) |
| Paths | app `/org/musegadget/app0`, advertisement `/org/musegadget/advertisement0` |
| Notify pacing | 50 ms between packets; the packet size comes from the negotiated MTU (`mtu - 3`, at most 160) |

While the window is open the adapter is powered on, its alias is the BLE name and pairing is off; alias and pairable are put back when it closes. The MTU is assumed to be 163 (full 160-byte packets, as in the SDK) until the first write reports one.

BlueZ needs:

- `bluetoothd` running, with an adapter that offers `GattManager1` and `LEAdvertisingManager1` (LE advertising works on the Dot, see Nura's kernel patch 0089).
- `[GATT]` `ExchangeMTU = 256` (or more) in `/etc/bluetooth/main.conf`. The Muse app writes `MTU - 3` byte packets. `dotdot satellite check` reports this as `bluez_exchange_mtu` (`OK`, or `WARN` when the file is missing, unreadable, lacks the key or has a smaller value). It never changes the file; edit it yourself and restart bluetoothd.

Errors name what to check: bluetoothd not running, adapter powered off, no LE advertising support, another application already registered at the path.

Tests run a fake BlueZ on a private `dbus-daemon`; they are skipped when `dbus-daemon` is not installed. Real radio behaviour (a phone connecting, the negotiated MTU, notifications reaching the app) can only be checked on the Dot.

## Voice backend (`src/backends/muse.rs`)

Setting `backend = "muse"` under `[bridge]` runs `MuseBackend` (`VoiceBackend`), which keeps a persistent `MuseService` link alive in the background and reuses the registered `LinkSession` across voice turns (no Noise handshake per question).

### Q&A turn flow (`mode = "turns"`)

1. **Trigger (Action button or wake word):** fails visibly with an error earcon if Muse is not currently registered; otherwise plays the wake earcon, enters `Listening`, and arms the `no_speech_timeout_sec` (default 6 s) false-wake timer.
2. **Utterance capture:** `UtteranceVad` (RMS 450, 900 ms trailing silence, 30 s cap) frames the utterance and encodes a 16 kHz mono WAV voice note (<= 2 MiB).
3. **Thinking & per-message TTS:** enters `Thinking`, opens `/chat/subscribe` (handling `404` for a brand-new dedicated chat by subscribing right after the message creates it), posts `/chat/stream` with `output_modality: "voice"` and optional `device: spoken_hint` (`"mcu-wearable"` by default), and tracks events with `MuseTurn` (`owns_chat = true` for `chat = "dedicated"`) + `ReplayScope` + `ReplyReader`.
   - As soon as each reply message completes with non-empty text, its `message_id` is enqueued to a concurrent TTS worker that fetches MP3 from `/api/voice/tts-stream` (falling back to `/voice/tts-stream` on 404), decodes it with pure-Rust `symphonia`, resamples to 16 kHz mono via a Blackman-windowed sinc low-pass filter, switches to `Speaking` on the first audio frame, and paces 20 ms downlink frames through `PacedDownlink`.
   - If still `Thinking` past `still_working_after_sec` (default 20 s), emits the soft `"thinking"` earcon.
   - If `max_turn_sec` (default 90 s) elapses with no answer, emits the `"timeout"` earcon and returns to `Idle`.
4. **Follow-up window:** after all queued replies finish playing, returns to `Listening` for `follow_up_sec` (default 5 s). Speaking again starts another turn in the same chat; silence ends the session (`Idle`).
5. **Cancel & errors:** pressing the button during `Thinking` or `Speaking` (`stop_call`) aborts the turn and TTS tasks (dropping the `TtsStream` resets the HTTP-over-Noise stream), retires observed IDs into `ReplayScope` so late events are dropped, and returns to `Idle`. Errors emit `BackendEvent::Error`, the `"error"` earcon, and `SessionState::Error`, and log the failing step without logging tokens, audio, transcripts, or reply text.

### Realtime voice calls (`mode = "realtime"`, `src/muse/voice_call.rs`)

Setting `mode = "realtime"` under `[backends.muse]` runs a full-duplex-capable realtime voice call over `POST /voice/realtime?call_id=...` (NDJSON over Noise) and closes it cleanly via `POST /voice/end-call`:

- Sends `hatch.voice.call.start` (`screen: false`, `call_media_type: "audio"`, optional `thread_id`) and `hatch.voice.capability.offer` (`end_call_stop: 1`), then waits for `hatch.voice.session` readiness.
- Upsamples mic uplink 16 kHz -> 24 kHz in 960-sample (40 ms) `input_audio_buffer.append` frames and downsamples Muse's 24 kHz audio deltas (`continuous_audio_video.delta` / `response.output_audio.delta`) back to 16 kHz mono via the Blackman-windowed sinc resampler.
- Ports the SDK's `ReplyGate` (`voice_gate.py`) for interruption/barge-in fencing, half-duplex mic gating (`realtime_half_duplex = true` by default; `false` enables barge-in), `realtime_idle_timeout_sec` (45 s), and `realtime_overall_timeout_sec` (300 s).
- Checked against Meta's verbatim synthetic vector `tests/vectors/muse/realtime_voice.json` (verified in CI against the pinned SDK checkout).

## Allowlisted Dot commands (`src/muse/commands.rs`)

Muse's reach on the Dot is restricted to an explicit allowlist (`[backends.muse] commands`, defaulting to all 9 built-in `dot.*` commands; setting `commands = []` disables all commands except `device.guide`). Unknown commands are rejected at config load time and refused at runtime (`command not allowed`). There is no shell access, no arbitrary file access, and no command can open the microphone or override mute.

| Command | Parameters | Behaviour |
|---|---|---|
| `dot.stop` | none | Stops active speaking/thinking turn and silences any ringing timer or alarm |
| `dot.get_volume` | none | Reads current speaker volume (`0..10`, mapped from `/run/biscuit-audio/volume` `0..100`) |
| `dot.set_volume` | `volume` (`0..10`) | Scales `volume * 10` (`0..100`) and writes `volume N` to `/run/biscuit-audio/control` |
| `dot.timer_start` | `duration_sec` (`1..86400`), optional `label` | Persists a countdown timer in `schedules.json` (survives reboots); rings with the `"alarm"` earcon and ring animation (respecting mute LED) until silenced by the Action button or `dot.stop` |
| `dot.timer_list` | none | Lists active and ringing timers |
| `dot.timer_cancel` | `id`, `label`, or `all: true` | Cancels matching timers and clears ringing if none remain |
| `dot.alarm_set` | `time_unix` or local `hour` (`0..23`) + `minute` (`0..59`), optional `label` | Persists a wall-clock alarm in `schedules.json` (requires a synced clock >= 2026) |
| `dot.alarm_list` | none | Lists scheduled and ringing alarms |
| `dot.alarm_delete` | `id`, `label`, or `all: true` | Deletes matching alarms |

All commands run on the persistent Muse link whether or not a voice turn is active, so requests from the Muse phone app work too. Pressing the Action button while a timer or alarm is ringing silences the alert immediately without opening the microphone.

## On-device "Hey Muse" wake word (`src/satellite/wakeword.rs`)

Two wake-word engines are supported under `[satellite]`:

1. **`wake_word_engine = "sherpa"`** (default): open-vocabulary `sherpa-onnx` KWS (`libsherpa-onnx-c-api.so`) with `wake_word_phrase = "hey muse"` (or any phrase).
2. **`wake_word_engine = "muse"`**: Meta's native "Hey Muse" detector (`libmuse_wakeword.so`), dynamically loaded via `libloading` using the SDK's C ABI (`ww_runner_create`, `ww_runner_feed`, `ww_runner_ok`, `ww_runner_reset`, `ww_runner_destroy`).
   - Searches `$MUSE_WAKEWORD_LIBRARY`, `/var/lib/dotdot/lib/libmuse_wakeword.so`, `/usr/local/lib/libmuse_wakeword.so`, and `/usr/lib/libmuse_wakeword.so`.
   - `wake_word_sensitivity`: `"low"`, `"default"`, or `"high"`.
   - `wake_word_muse_model`: optional path to an external `.pte` model (<= 4 MiB regular file); leave empty to use the model embedded in `libmuse_wakeword.so`.
   - Note: `hey_muse.pte` carries CC-BY training data attributions (`esp32/components/muse_wakeword/models/ATTRIBUTION.md` in the SDK), so `libmuse_wakeword.so` is built separately rather than bundled in this repo's release artifacts.

### Local pre-roll (`wake_word_preroll_ms`)

The wake worker keeps a local RAM ring buffer of the last `wake_word_preroll_ms` milliseconds (default `1000` ms, `0..=3000`) of `assistant.sock` audio so one-breath utterances like *"Hey Muse, what time is it?"* keep their opening words. Privacy invariant: the ring buffer is cleared immediately on mute, active call, or socket disconnect, and is only flushed to the uplink after a verified local wake-word detection transitions the session to `Listening`.

## Setup

1. Pair the Dot (see **Pairing** below) and verify with `dotdot muse status --live`.
2. In `config.local.toml`, set:
   ```toml
   [bridge]
   backend = "muse"
   host = "127.0.0.1"

   [backends.muse]
   mode = "turns"
   chat = "dedicated"
   spoken_hint = "mcu-wearable"

   [deploy]
   mode = "standalone"
   ```
3. Deploy and start `dotdot run` (OpenRC service `dotdot`). Press the Action button (or say your wake word) to ask Muse a question.

## Pairing

1. In the Muse app on your phone, enable **Settings > Devices > Developer mode > Allow community devices**.
2. Create an SDK token (`mgst_…`) at <https://gadgets.muse.ai> and place `MUSE_SDK_TOKEN=mgst_…` in `.env` (mode `0600`).
3. Ensure BlueZ is running and `/etc/bluetooth/main.conf` contains `ExchangeMTU = 256` under `[GATT]` (`dotdot satellite check` verifies this as `bluez_exchange_mtu`). Restart `bluetoothd` if you changed the file.
4. On the Dot, run:
   ```
   dotdot muse pair
   ```
   Wait for the advertised `MuseGadgetXXXXXX` name, add that device in the Muse app, and confirm when prompted. Verify afterwards with `dotdot muse status --live`.

### Fallback: pairing on another Linux host

If the Dot's Bluetooth controller cannot serve the GATT peripheral, run the same command on any Linux machine with Bluetooth (the device token is not tied to the radio):

```
dotdot muse --state-dir ./muse-state --dotenv .env pair
```

Then set `muse_state_dir = "./muse-state"` under `[deploy]` in `config.local.toml` and run `dotdot deploy`. `dotdot deploy` streams `identity.json` and `pairing.json` over SSH stdin into `[backends.muse] state_dir` (directory mode `0700`, files `0600`, redacted from logs and `--dry-run`). Remove `muse_state_dir` once the Dot is paired so later deploys do not overwrite rotated tokens.

## Troubleshooting

### Service waits after power loss (`clock before 2026`)
The Echo Dot 2nd Gen has no battery-backed RTC and boots with its clock reset to 2010. `MuseService` intentionally refuses to refresh tokens or open TLS connections until system time reaches 2026 (`clock gate`), polling every 5 s. Verify NTP sync (`chronyc tracking` or `ntpq -p`) and network connectivity; once the clock steps forward, `dotdot` reconnects automatically without re-pairing.

### `dotdot muse pair` fails or the phone cannot see `MuseGadgetXXXXXX`
1. Confirm `bluetoothd` is running (`rc-service bluetooth status`) and the adapter is powered on (`bluetoothctl show`).
2. Check `/etc/bluetooth/main.conf` for `[GATT]` `ExchangeMTU = 256` (or higher), then restart `bluetoothd`. Run `dotdot satellite check` and look for `bluez_exchange_mtu: OK`.
3. Confirm **Settings > Devices > Developer mode > Allow community devices** is enabled in the Muse phone app and `MUSE_SDK_TOKEN` (`mgst_…`) is set in `.env` (`0600`).
4. If the Dot's Bluetooth hardware/kernel still cannot advertise or accept GATT writes, pair from another Linux machine with Bluetooth using the [Fallback: pairing on another Linux host](#fallback-pairing-on-another-linux-host) flow and deploy via `[deploy] muse_state_dir`.

### Repeated `401` / `403` or `needs pairing`
- `401` on `fetch_vms` triggers an automatic token refresh using `MUSE_SDK_TOKEN` and the saved `refresh_token`.
- `401` on the refresh endpoint (or a `link.unpaired` event after removing the device in the Muse app) means the device token was revoked: `dotdot` deletes `pairing.json` and `dot.json` (preserving `identity.json`) and polls as unpaired. Re-pair with `dotdot muse pair`.
- Check that `MUSE_SDK_TOKEN` in `/var/lib/dotdot/.env` has not been rotated or revoked at <https://gadgets.muse.ai>.

### `tts-stream` returns `404` or is unavailable for community gadgets
`LinkSession` automatically tries `/api/voice/tts-stream` and falls back to `/voice/tts-stream` on `404`. If both paths fail or Muse refuses voice-modality TTS for your account/device class, switch `[backends.muse]` to `mode = "realtime"` (uses `/voice/realtime` NDJSON audio streaming instead of per-message MP3 TTS).

### `dotdot muse status --live` or `dotdot muse ask` disconnects the running Dot
Muse identifies each gadget by a single `node_id`. Stop the `dotdot` OpenRC service (`rc-service dotdot stop`) before running `dotdot muse status --live` or `dotdot muse ask` from SSH, then start it again afterwards.

### Action button / wake word does not trigger, or ring stays red
- Check `/run/biscuit-audio/muted`: when the hardware mute button is active (`1`), Nura turns off the mic ADCs, the LED ring stays solid red, and `dotdot` hard-gates all uplink audio and clears any wake-word pre-roll buffer.
- Run `dotdot satellite check` to verify Nura's sockets (`/run/biscuit-mic/assistant.sock`, `/run/biscuit-mic/call.sock`), LED FIFO (`/run/biscuit-ring/control`), evdev keypad (`mt6779-keypad`), volume control, and wake-word library (`libsherpa-onnx-c-api.so` or `libmuse_wakeword.so`).

### Hardware verification & soak drills (A1–A11)
Before daily use on a newly flashed Dot, walk through the acceptance table in `museplan.md` §6:
- **Basic Q&A & follow-up (A1–A2):** 10 button-triggered questions plus follow-up within the 5 s window.
- **Wake word & mute privacy (A3–A4, A11):** 10 quiet + 10 noisy `"Hey Muse"` triggers; verify zero uplink frames while muted or during 1 idle hour.
- **Cancel & network recovery (A5–A6):** Action button mid-thinking / mid-speaking; drop Wi-Fi mid-turn and confirm automatic reconnect without restart.
- **Soak, power-loss, remote unpair, and commands (A7–A10):** 72 h soak (verify >= 20 token rotations and flat RSS), unplug power and confirm NTP clock-gate recovery without re-pairing, remove device in the Muse app and confirm clean state wipe + re-pair, and exercise all 9 allowlisted `dot.*` commands from both voice and the Muse phone app.
