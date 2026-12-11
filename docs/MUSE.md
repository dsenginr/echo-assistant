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
| `cli.py` (`pair`), `pair.py` (the window) | `src/muse/pair.rs` | M4 |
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
dotdot muse [--state-dir DIR] [--config FILE] [--dotenv FILE] pair [--force] [--window SECONDS]
dotdot muse [--state-dir DIR] [--config FILE] [--dotenv FILE] status [--live]
dotdot muse unpair
dotdot muse ask "<text>" [--wav q.wav] [--out reply.mp3] [--wait SECONDS]
dotdot muse ask --wav q.wav [--out reply.mp3]
```

The state directory is `--state-dir`, else `[backends.muse] state_dir`, else `/var/lib/dotdot/muse`; `./config.local.toml` is read when it exists, and the SDK token comes from the variable named by `sdk_token_env` (process environment, then `.env`). Nothing prints a token.

- `pair` opens Bluetooth setup (see [Pairing the Dot](#pairing-the-dot)).
- `status` shows the version, state directory, node id, SDK token (length and hash prefix only), whether paired, the account (middle hidden), token age and when it rotates, the preferred VM, and whether the clock is set. `--live` also connects once and reports whether Muse accepted the registration, and the Muse's name.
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

While the window is open the adapter is powered on, its alias is the BLE name and pairing is off; alias and pairable are put back when it closes. The MTU is 23 until the first write reports one.

BlueZ needs:

- `bluetoothd` running, with an adapter that offers `GattManager1` and `LEAdvertisingManager1` (LE advertising works on the Dot, see Nura's kernel patch 0089).
- `[GATT]` `ExchangeMTU = 256` (or more) in `/etc/bluetooth/main.conf`. The Muse app writes `MTU - 3` byte packets. `dotdot satellite check` reports this as `bluez_exchange_mtu` (`OK`, or `WARN` when the file is missing, unreadable, lacks the key or has a smaller value). It never changes the file; edit it yourself and restart bluetoothd.

Errors name what to check: bluetoothd not running, adapter powered off, no LE advertising support, another application already registered at the path.

Tests run a fake BlueZ on a private `dbus-daemon`; they are skipped when `dbus-daemon` is not installed. Real radio behaviour (a phone connecting, the negotiated MTU, notifications reaching the app) can only be checked on the Dot.

## Pairing the Dot

```
dotdot muse pair [--force] [--window SECONDS]
```

Run it on the Dot, as root (it talks to bluetoothd on the system bus). It makes the device identity if there is none, starts the BLE peripheral and prints the name to look for:

```
Setup open for 10 minutes. In the Muse app, add a device
and choose MuseGadgetA1B2C3.
```

In the Muse app, add a gadget and choose that name. Setup ends when the app finishes (`Paired.`), when the window passes, or on Ctrl-C/SIGTERM (the GATT application and advertisement are removed and the adapter's alias and pairable flag put back). `--window` is 30 to 3600 seconds (default 600, as the SDK). `--force` pairs again over an existing pairing.

The SDK token (`MUSE_SDK_TOKEN` in `.env`, from gadgets.muse.ai) is handed to the app during pairing and only its 12-character hint is kept. Without one the command warns that gadgets without a token will stop pairing; a malformed one is refused (and never printed).

**Exit codes** (the SDK's `pair` command): `0` paired; `1` anything else: already paired (pass `--force` or `dotdot muse unpair` first), invalid SDK token, no Bluetooth (bluetoothd down, adapter off, no LE advertising), window closed without pairing, or interrupted; `2` usage error.

**The service.** `dotdot run` does not need stopping: BLE is not used by the link, and the service polls for a pairing every 30 seconds while none is saved (`UNPAIRED_POLL`), so it links by itself a moment after `Paired.` The command says so. (With `--force` over a pairing the service is already using, restart the service so it takes the new tokens.)

**LED ring and sounds** (on the Dot only; every failure is ignored, and nothing happens when the ring FIFO or `biscuit-earcon` is missing, e.g. on a laptop): the `bt_pairing` earcon and `play act_bt_pairing <window>` while setup is open; on success `act_setup_success` and the `setup_success` earcon; on failure or timeout `act_setup_error` and `setup_error`; `stop act_bt_pairing` always. Ctrl-C only stops the animation. The ring and earcon paths come from `[satellite]` (`ring_control_fifo`, `pipewire_runtime_dir`, `play_earcons`). The Nura earcons and animations are silent no-ops until the owner's extracted assets are in place.

**The adapter.** `hci0` may appear late after boot: the command waits up to 20 s for it, then says what to check.

**MTU.** The Muse app writes packets of up to 160 bytes, so BlueZ must negotiate a large MTU. Set `[GATT] ExchangeMTU = 256` in `/etc/bluetooth/main.conf` and restart bluetoothd. `dotdot satellite check` shows `bluez_exchange_mtu` as `OK` or `WARN`; it never edits the file.

**State survives a reflash? No.** `/var/lib/dotdot` is not persisted across a Nura reflash (only `/var/lib/bluetooth` and `/etc/wpa_supplicant` are), so the identity and pairing are lost with it: pair again after a reflash. The storage location is deliberately not changed.

### Fallback: pair on another Linux machine

If Bluetooth on the Dot misbehaves, pair on any Linux machine with BlueZ (for example an x86_64 laptop; it has no ring, so nothing lights up) and copy the result:

```
dotdot muse pair --state-dir ./muse-state          # on the laptop, then add the gadget in the app
dotdot deploy --muse-state ./muse-state            # on the host with the deploy config
```

`deploy --muse-state DIR` adds steps to the normal deployment: it checks `DIR/identity.json` and `DIR/pairing.json` locally, creates `[backends.muse] state_dir` (default `/var/lib/dotdot/muse`) on the Dot with mode 0700 and installs both files with mode 0600, owned by root, before the service restarts. Contents travel on stdin and are never printed (the dry-run plan shows `<REDACTED>`). `dot.json` is never copied. Both files must come from the same pairing: the BLE name and node id come from `identity.json`, and the tokens are for the node id they were made under; a mismatch is refused. It replaces any pairing already on the Dot. The state directory must be an absolute path.

### Tests

`ble/e2e.rs` runs the real `pair` flow, `GattServer` and `SetupController` against a fake BlueZ on a private `dbus-daemon`, with a phone-side client writing the RX characteristic and reading TX notifications, through hello, the encrypted `pairing_client_finished`, `provision_v2` and `auth_ok`; it checks the saved pairing, the VM lookup, the indicator calls and that BlueZ is left as found. Skipped with a message when `dbus-daemon` is missing. Only a real phone and radio verify: advertising reaching the app, the negotiated MTU, notification pacing on the real stack, the ring and earcons.

## Setup

TODO

## Troubleshooting

TODO
