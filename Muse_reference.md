# Muse References — Documentation for the Echo Dot / Muse Build

**Companion to:** `museplan.md` in this repo (the plan; this file is the source list).
**Repo:** `dsenginr/echo-assistant` (fork of `buddyh/dotdot`)
**Date verified:** 2026-12-10 – 2026-12-11
**Scope:** every Muse document, source file, and independent reference needed to complete the build in `museplan.md` — nothing else. Dot / Nura / `dotdot` references are included only where they touch the Muse backend (§11–12). TTS, Rust crates, and other non-Muse tooling are in §13 and are marked as *not* Muse documentation.

## How to use this file

1. **Read in phase order (§16).** Each section says which `museplan.md` phase it serves and what to take from it.
2. **Pin the SDK snapshot.** The Muse Gadget SDK moves fast. Everything below was verified against `main` at commit `32258a9ad96e25523be1d6b36817df13ce5606a6` (2026-12-11). Before starting Phase 3, record the current `main` commit you actually build against, and re-check the files in §2–§4 against it. Do not port from memory of an older snapshot.
3. **Treat the SDK source as the authority, and the guides as commentary.** When a guide and a source file disagree, the source file wins. When two SDKs (Python Linux vs ESP32 C) disagree, note it as an open question — do not silently pick one.
4. **Do not copy constants by hand from a summary.** Copy them from the cited file, and check them against the test vectors in §4 / §8 before trusting them against a live Muse.

## Snapshot — official Muse Gadget SDK

| Field | Value (verified 2026-12-11) |
|---|---|
| Repo | `facebookincubator/muse-gadget-sdk` |
| URL | https://github.com/facebookincubator/muse-gadget-sdk |
| License | Apache-2.0 |
| Created | 2026-10-02 |
| Stars / forks at check | 3,127 / 755 |
| Commits at check | 501 |
| `main` commit at check | `32258a9ad96e25523be1d6b36817df13ce5606a6` |
| Default branch | `main` |
| Releases / tags | 1 release, 1 tag |

---

## 1. Official SDK — top level

### 1.1 Root README — start here

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/README.md
- **Use for:** the one-page map of the whole SDK — which SDK does what, where the token comes from, how pairing works in one paragraph, where the Web Flasher and the Discord community live.
- **Key facts in it:** ESP32 Device SDK, Linux Device SDK, Zephyr Device SDK (XIAO nRF54L15 Sense, push-to-talk), Muse Gadgets Test (iPhone, camera streaming). "Before you flash or pair a gadget, get an SDK token and review the Gadget SDK Terms. Every gadget needs a token to pair." Pairing: Muse app → Settings > Devices, turn on **Allow community devices** (under Developer mode), look for devices prefixed `MuseGadget`. `xplat/` holds shared C (codecs, device session library, Link setup and RNG libraries). Each SDK directory has a `README.md` and an `AGENTS.md`.
- **Phase:** all — orientation.

### 1.2 SDK token portal and Gadget SDK Terms

- **URL:** https://gadgets.muse.ai/ — Account → SDK tokens
- **Terms:** linked from the same site as "Gadget SDK Terms" (also linked from `linux/README.md`).
- **Use for:** creating the `mgst_…` token (format: `mgst_` + 43 base64url chars). Read the Terms before using a token — the token is personal, one token covers up to 50 devices (per hey-muse docs, §9), and Muse records a device's token only when it pairs, so changing it later means re-pairing.
- **Verification note:** a direct browser fetch of `gadgets.muse.ai` was blocked from this environment on 2026-12-11 (`control_plane_destination_blocked`); the URL and the token flow are as cited in the SDK README and `linux/README.md`, not as independently fetched. Open it in a normal browser / the Muse app to create a token.
- **Phase:** Phase 3 (spike / pairing). Never commit a token; see `museplan.md` §7.

### 1.3 Muse Gadget Web Flasher

- **URL:** https://facebookincubator.github.io/muse-gadget-sdk/ (linked from the root README as "Muse Gadget Web Flasher", Chrome or Edge on a desktop computer)
- **Use for:** installing supported *prebuilt ESP32 firmware* without setting up ESP-IDF.
- **Not for this build:** the Dot is not an ESP32 board and is not flashed from here. Included so nobody mistakes it for the Dot flashing route (that is §12).
- **Phase:** none for this build; reference only.

### 1.4 Community — Discord

- **URL:** linked from the root README as "Discord" (`discord.gg`, invite link in the README).
- **Use for:** asking other gadget builders when the SDK source does not answer a question, and for hearing about protocol changes before they are documented.
- **Phase:** all, as a fallback — not a primary source.

---

## 2. Official SDK — Linux Device SDK (Python) — the canonical reference for the Rust port

This is the most important section in this file. The Linux SDK is the only official SDK that runs on a Linux host, speaks the same pairing and control protocols as the ESP32 firmware, and is written in a language that can be read line-by-line and transliterated. **The Rust Muse backend in `museplan.md` Phase 4 is a port of this package.**

### 2.1 `linux/README.md` — the human overview

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/linux/README.md
- **Use for:** install, pairing, what Muse can do, realtime voice, wake word, history/files, and extending the SDK. Read it end-to-end before Phase 3.
- **Key sections (verified 2026-12-10/11):**
  - *What you need:* a Linux computer with Bluetooth LE, Raspberry Pi OS Bullseye+ / Debian 11+ / Ubuntu 22.04+ / Arch / Fedora / openSUSE / Gentoo / Chimera, Python 3.9+, an account with sudo, an SDK token, the Muse app.
  - *Install:* `curl -fsSL https://raw.githubusercontent.com/facebookincubator/muse-gadget-sdk/main/linux/install.sh -o install.sh` then `bash install.sh --sdk-token mgst_…`. Installer checks the system, installs into `/opt/musegadget`, starts the `musegadget` service, asks before giving Muse the install account, tells you if that account can use sudo, then opens Bluetooth pairing. Proxy flags: `--proxy`, `--no-proxy`, `--proxy none`.
  - *Set it up with Muse:* Settings > Devices > Developer mode → **Allow community devices** → Add Device → `MuseGadgetXXXXXX` → community-device warning → Wi-Fi (pick the network shown; no password needed, the machine is already online). Pairing open for 10 minutes; re-open with `sudo musegadget pair`. "Every setup creates a fresh encrypted session, and pairing only opens when you run the installer or `musegadget pair` on the machine itself. Because these are community devices, pairing has no manufacturer verification and can't prevent an active man-in-the-middle attack. Set it up on a network you trust."
  - *What Muse can do:* `system.run`, `file.read`, `file.write`, `device.health` — commands run as the install account, with exactly that account's permissions; at most four commands at once. **Do not offer `system.run` / `file.read` / `file.write` from the bridge host — see `museplan.md` §7.**
  - *Realtime voice (WAV first):* `musegadget voice-call --vm-id YOUR_VM_ID --in-wav question.wav --out-wav reply.wav`. Input is uncompressed PCM16LE, mono, **24 kHz**; up to 960 samples every 40 ms; initial all-zero keepalives omitted; input EOF continues a quiet mic stream so endpointing can finish; no manual commit or end-call sent. 45-second inactivity / 300-second overall timeout. Credentials come only from the existing host-local pairing store. The voice connection uses a **voice-only Noise transport**: it never opens the control stream or sends `link.register`. `--thread-id` targets a particular conversation. `--app-id` defaults to `hatch-web`. The server must admit paired devices to both `/voice/realtime` and `/voice/end-call`.
  - *Live voice:* `python -m pip install 'musegadget[voice]'` then `musegadget voice-call --vm-id YOUR_VM_ID --live`. Half-duplex by default; `--full-duplex` disables echo protection; `--mic-threshold 500` filters quiet input. `VoiceCall.barge_in()` flushes playback. `end_call_stop` capability offer. Server compatibility notes for `ui.set.voice.end_call` / `session_control` / `stop`.
  - *Video calls:* `--video-player` / `--video-out`, SRTP, Opus + H.264, ~1 Mbit/s. **Out of scope for the Dot — no screen.**
  - *Optional Hey Muse wake word:* off by default; native library `libmuse_wakeword.so` (~170 KB) built from the ESP32 firmware's wake-word runner and model; setup skill `gadget-linux-wakeword` (§6.1); `linux/wakeword/README.md` (§2.3). Detection admits the same realtime voice call, retaining up to 1 s of pre-roll at 24 kHz. False-wake / catch rates measured on synthetic voices: low ~0.3/hr and 71%, default ~0.4/hr and 74%, high ~1.4/hr and 80%; "real voices and Linux microphones haven't been measured."
  - *History and user-VM files:* `GET /chat/history?limit=1`, `GET /fs/raw/<path>`, `POST /fs/upload` (device credentials get 403 on `POST /fs/read` / `POST /fs/write`).
  - *Hack and extend:* `musegadget send-user-msg "…"`, `--session-id`, `--image`, `--wait SECONDS` (1–600, exit 3 if no answer in time); `musegadget chat`; gadgets can pass `device="mcu-wearable"` to `LinkSession.send_chat()` / `send_voice()` for short plain sentences. `examples/pebble_ring_bridge.py` is a complete webhook-listener example.
  - *Add your own commands:* JSON files in `/etc/musegadget/commands.d/`, named after the command; restart the service.
  - *Change the account / token:* `bash install.sh --run-as someone`; `bash install.sh --sdk-token mgst_…` (saved in `/var/lib/musegadget/sdk_token`, root-only; re-pair with `sudo musegadget pair --force` afterwards).
- **Phase:** Phase 2 (host choice), Phase 3 (spike — install and pair the SDK itself), Phase 4 (port reference), Phase 7 (realtime voice, if ever).

### 2.2 `linux/AGENTS.md` — the coding-agent guide to the Linux client (read this, not just the README)

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/linux/AGENTS.md
- **Use for:** the module table, test commands, deploy, run/debug, pairing rules, and the "Talking to the Muse" protocol notes. This is the single best orientation document for anyone porting the client.
- **Key contents (verified):**
  - Module table: `cli.py` (`pair`, `run`, `send-user-msg`, `chat`, `voice-call`, `info`, `unpair`, `doctor`); `pair.py`; `pairing.py` (community pairing v5: P-256 ECDH, HKDF-SHA256, AES-256-GCM, `confirm_app`); `ble_framing.py` (chunked BLE framing `0xFE`, index, total, payload); `ble_setup.py` (setup commands behind GATT, no BlueZ dependency); `ble_server.py` (BlueZ GATT peripheral/advertisement over D-Bus, GLib loop); `identity.py` (persistent identity, node id, `MuseGadgetXXXXXX` BLE name); `muse_api.py` (`fetch_vms`, device token refresh); `server_hosts.py` (only server hosts pairing may name); `tls.py` (TLS context, system trust store, refused while it has a compromised root CA); `link_client.py` (one session: `/v1/noise` upgrade, Noise XX, `/api/gadget/control`, `/chat/stream`, `/chat/subscribe`, TTS streams); `streaming.py` (bounded duplex bodies, NDJSON parsing); `voice_call.py`, `voice_audio.py`, `voice_gate.py` (realtime voice lifecycle, WAV I/O, live audio, reply-audio fencing after interruption); `video_call.py`, `voice_video.py`, `rtc/` (video calls); `wakeword.py`, `wakeword_input.py`, `wakeword_check.py` (Hey Muse detector); `service.py` (`musegadget run`: reconnect loop, token rotation, local socket); `reaper.py`; `error_report.py`; `terminal_chat.py`, `terminal_chat_ui.py`; `muse_turn.py` (follows one request through Muse's chat events to its replies); `executor.py`, `fileops.py` (commands Muse can run); `commands.py` (owner's own commands from `/etc/musegadget/commands.d/*.json`); `device_guide.py` (`device.guide`); `config.py` (state directory, JSON files, SDK token); `doctor.py`, `network.py`; `noise/` (Noise XX handshake, framing, service envelopes); `data/` (systemd unit, OpenRC script, dinit description, hash-pinned `requirements.lock`, default `guide.md`).
  - Tests: from `linux/`, `uv run --no-project --isolated --with pytest --with . python -m pytest -q` — no Bluetooth, device, or external network needed. Pairing tests check against `tests/vectors/link_pairing_v5.json`. `tests/test_link_client.py` runs the client against an in-process fake VM that does a real Noise handshake.
  - State: `/var/lib/musegadget` (mode 0700): `identity.json` survives unpairing, `pairing.json` holds the device tokens, `error_report.json` only while a crash report waits. Local socket `/run/musegadget/musegadget.sock`. Healthy start logs: `commands run as <user>`, `Noise session established`, `sent link.register`, `registered with the Muse`.
  - Pairing rules: community mode only (`pairing_auth: "none"`, epoch 0, policy `confirm_app`); BLE name `MuseGadget` + last six hex digits of the identity, **no hyphen**; `get_device_info` must report `model: "hatch_link"`; node ids — a new pairing offers `gadget-` + six digits, stored in `pairing.json`, never rename a stored id; `provision_v2` carries `api_url` (older firmware only) — this client ignores it and uses `api_url_v2` or `https://api.muse.ai`; setup takes only the hosts the Muse app sends (`server_hosts.py`); BlueZ needs `[GATT] ExchangeMTU = 256` in `/etc/bluetooth/main.conf` (installer sets it; symptom if missing: pairing works up to Wi-Fi, then "Couldn't connect" in the app); GATT status 133 on the phone is usually stale Bluetooth state — toggle the phone's Bluetooth.
  - Talking to the Muse: connect to `wss://<noise_host>/v1/noise?vm_id=<vm_id>` with the per-VM bearer <redacted> from `fetch_vms`; 401/403 on the upgrade means fetch fresh VM credentials, not retry the same bearer. After the Noise handshake, open `POST /api/gadget/control` on the VM's Gadget API service (`SERVICE_GADGET`, 6) and leave the body open; every other request goes to the daemon (`SERVICE_DAEMON`). Both directions carry JSON messages, each prefixed with a little-endian u32 length. The device sends `link.register`, then a `link.result` for each `link.invoke`. `link.unpaired` means Muse removed the device. Register as `platform: "linux"`, `device_family: "gadget"`, with `model_id` / `metadata.model_name` from `DeviceDescription` (`protocols/DEVICE.md`, §4.1).
- **Phase:** Phase 3–4 (the porting spec, alongside §8). Read the whole file once; keep it open while writing `backends/muse.rs`.

### 2.3 `linux/install.sh` — the installer (read before running)

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/linux/install.sh
- **Use for:** exactly what the installer does to a host (checks, `/opt/musegadget`, venv, service, BlueZ MTU, proxy handling, `--sdk-token` / `--run-as` / `--no-pair` / `--yes` / `--from` / `--uninstall` / `--purge`). The README says "read it first" — do.
- **Phase:** Phase 3 (spike install).

### 2.4 Linux source files — file-by-file map

All paths are under `linux/src/musegadget/` in the SDK repo unless noted. Read the files in the order listed for the piece you are building.

**Pairing & identity (Phase 3, Route A/A2 decision):**

| File | What it is — read it for |
|---|---|
| `pairing.py` | Community pairing v5: P-256 ECDH, HKDF-SHA256, AES-256-GCM, `confirm_app`. Transcript construction, session-key derivation, AES-GCM record encryption (sequential counters), `pairing_confirmed` (carries the `sdk_token`). The pairing crypto reference. |
| `ble_setup.py` | Setup commands behind the GATT characteristics: `get_device_info`, `pairing_client_hello`, `pairing_encrypted`, `provision_v2`, `wifi_scan`, `unpair`, `set_wifi`, `set_auth`. Sensitive actions require an encrypted, confirmed session. |
| `ble_framing.py` | Chunked BLE framing (`0xFE` \| chunk index \| total \| fragment), ≤160 bytes per packet, 0.05 s stagger, strict in-order reassembly, >8192 B discards. |
| `ble_server.py` | BlueZ GATT peripheral + advertisement over D-Bus (GLib loop). Service UUID `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c`, RX `4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01`, TX `d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c`. Manufacturer data company id `0xFFFF`, value `[0x00]`. |
| `pair.py` | `pair()`: opens BLE setup, checks and saves the pairing. |
| `identity.py` | Persistent identity: node id, `MuseGadgetXXXXXX` BLE name, `identity.json`. Node-id semantics in `linux/AGENTS.md` §2.2 (never rename a stored id). |
| `config.py` | Device state: state directory, its JSON files, SDK token. `save_json` (0600, atomic write), `pairing_problem()`, owner lock. |
| `server_hosts.py` | The only server hosts pairing may name: the Muse app's `api_url`, `api_url_v2`, `noise_host`. |

**Session & chat (Phase 4 core):**

| File | What it is — read it for |
|---|---|
| `muse_api.py` | `fetch_vms` (`GET https://api.muse.ai/fetch_vms`, `Authorization: Bearer <device access_token>`, `X-API-Version: 1.0.0`, 15 s timeout) and device token refresh. Response shape (`vm_list`, `vm_ws_url`/`vm_url`, `vm_auth_token`, `vm_id`, `default`). 401 = rotate the token, do not retry the fetch. |
| `link_client.py` | **The session.** `/v1/noise` upgrade, Noise XX handshake (20 s timeout), `POST /link-control` (in current code: `POST /api/gadget/control`, `SERVICE_GADGET` 6 — see `linux/AGENTS.md` §2.2 and check which path the snapshot you pin actually uses), `link.register`, `link.invoke` / `link.result`, `link.unpaired`, `POST /chat/stream` (`send_chat`, 60 s timeout, 1 MiB cap), `POST /chat/subscribe`, TTS streams, `send_voice()`. |
| `noise/noise_xx.py` | Noise XX initiator: `Noise_XX_25519_AESGCM_SHA256`, `-> e`, `<- e, ee, s, es`, `-> s, se`. Static keys freshly generated per handshake; empty handshake payloads; big-endian nonce construction (`build_nonce_iv` — reimplement exactly); low-order-point / all-zero-DH rejection; nonce poison past 2⁵³−1. |
| `noise/framing.py` | Chunking: protobuf `NoiseTransportFrame` (field 1 `chunk_id`, 2 `chunk_index`, 3 `total_chunks`, 4 `payload`), ≤65,489 bytes per chunk, ≤256 chunks, ≤16 MiB per reassembly, 60 s assembly TTL. |
| `noise/envelope.py` | Service envelope: `ServiceRequest` / `ServiceResponse`, `ServiceFrame` (`stream_id`, request / response / `BodyChunk` / `Reset`), `ApplicationRequest` / `ApplicationResponse`, `Header`, `ResetCode`. `ServiceType`: 0 daemon, 1 sentinel, 2 vault, 3 authd; the gadget uses `"daemon"`. |
| `noise/transport.py` | Multiplexing: client stream ids start at 1 and increment; `encrypt_http_request`, `start_stream_request`, `encrypt_body_chunk`, `encrypt_reset`. |
| `noise/_proto.py` | Hand-rolled protobuf codec (varint, int32/int64, uint32, bool, string/bytes/delimited). No `.proto` file ships — this file *is* the schema. |
| `streaming.py` | Bounded duplex request bodies, response chunks, NDJSON parsing. Response queue 2 MiB / 256 chunks, NDJSON line 1 MiB, one decoded audio event 4 s. |
| `muse_turn.py` | Follows one request through Muse's chat events to its replies — the turn-settling logic (there is no explicit end-of-turn event). |
| `service.py` | `musegadget run`: reconnect loop, token rotation (~4 h lifetime, rotate at ~3 h), exponential backoff (2 s → 60 s, healthy >30 s resets, auth failures floor 15 s), local socket. |
| `tls.py` | TLS context for every HTTPS and WSS connection: system trust store, refused while it has a compromised root CA. |

**Voice — realtime (Phase 7 only, plus the spike):**

| File | What it is — read it for |
|---|---|
| `voice_call.py` | Realtime voice-call lifecycle: WAV and live modes, timers, barge-in, `end_call_stop`, settlement / lineage tracking. |
| `voice_audio.py` | Audio I/O: 24 kHz PCM16LE mono, 960 samples / 40 ms, WAV read/write. |
| `voice_gate.py` | Half-duplex mic gating during playback, input-hold handling. |
| `voice_video.py`, `rtc/` (`join.py`, `media.py`, `opus.py`, `rtp.py`, `srtp.py`, `stun.py`) | Video calls (SRTP, ICE-lite, Opus, H.264). Out of scope for the Dot — listed so it is not mistaken for voice. |
| `video_call.py` | Video-call CLI wrapper. Out of scope for the Dot. |

**Wake word (Linux) — see also §6.1:**

| File | What it is |
|---|---|
| `linux/wakeword/README.md` | Building and checking the native detector library; `linux/wakeword/setup.sh` (`--dry-run` first), `linux/wakeword/build.sh` (three pinned, checksum-verified ESP Component Registry archives). |
| `wakeword.py`, `wakeword_input.py`, `wakeword_check.py` | Detector integration, input tap (24 → 16 kHz resample), local check without opening the mic / pairing / restarting the service. |
| `skills/gadget-linux-wakeword/SKILL.md` | The setup skill for the detector (see §6.1). |

**Commands, terminal, diagnostics:**

| File | What it is |
|---|---|
| `executor.py`, `fileops.py` | The commands Muse can run (`system.run` — `/bin/bash -c`, capped at 600 s, default 120 s — `file.read`, `file.write`, `device.health`). Read to understand the shape; **do not** expose these from the bridge host. |
| `commands.py` | Owner's own commands from `/etc/musegadget/commands.d/*.json`. |
| `device_guide.py` | `device.guide`'s spec and the Linux client's own guide. |
| `cli.py` | `musegadget pair`, `run`, `send-user-msg`, `chat`, `voice-call`, `info`, `unpair`, `doctor`. |
| `doctor.py`, `network.py` | `musegadget doctor`'s read-only checks, connectivity checks during setup. |
| `terminal_chat.py`, `terminal_chat_ui.py` | Interactive terminal chat over the service socket. |
| `error_report.py` | Crash reporting to Muse on next registration (`protocols/ERROR_REPORT.md`). |

**Tests (use them as vectors):**

- `linux/tests/` — in particular `tests/vectors/link_pairing_v5.json` (pairing fixtures) and `tests/test_link_client.py` (client against an in-process fake VM doing a real Noise handshake). Run with `uv run --no-project --isolated --with pytest --with . python -m pytest -q` from `linux/`. No Bluetooth, device, or external network needed.
- `esp32/tests/test_link_noise_session.py` — Noise session tests on the ESP32 side.


---

## 3. Official SDK — ESP32 Device SDK (C/C++) — the voice-turn reference

The ESP32 firmware is the only official SDK that implements **voice turns**. The Python Linux SDK is text-only for chat; the voice flows live here. Read these files for the voice-note and dictation flows, then graft them onto the Python session architecture (as lux-watch did, §8.1).

### 3.1 `esp32/README.md`

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/esp32/README.md
- **Use for:** ESP32 setup, boards, and the firmware's capabilities. Mostly out of scope for the Dot — included because it is the index into §3.2.
- **Phase:** reference only.

### 3.2 `esp32/AGENTS.md`

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/esp32/AGENTS.md
- **Use for:** how the ESP32 firmware is organised, including "Describe your device" (`CONFIG_MUSE_DEVICE_MODEL_ID`, `CONFIG_MUSE_DEVICE_MODEL_NAME`, `CONFIG_MUSE_DEVICE_GUIDE` in the board overlay).
- **Phase:** reference only (device-description contract, §4.1).

### 3.3 Voice files — read these

| File | What it is — read it for |
|---|---|
| `esp32/components/muse/muse_chat_session.cpp` | **The voice-turn implementation.** Header comment (~L22–42) states the flow. Dictation: `POST /api/voice/dictation?sample_rate_hz=24000`, mic streamed live as 24 kHz PCM16 mono in ~8 KiB chunks (~170 ms, `DICT_CHUNK_BYTES`) while talking, body half-closed, NDJSON replies (`partial` / `final` / `error`, 15 s final timeout). Chat: `POST /chat/stream` with the transcript; ack `{"result":{"message_id":"…","reply_to_message_id":"…"}}`. Subscribe: long-lived `POST /chat/subscribe` (body `{}`, NDJSON events — `delta.text_append`, `delta.message_start`, `delta.message_done`, `message.assistant`, `agent.status` / `task.status`; `seq` dedupe, drop `seq ≤ last seen`; **no explicit end-of-turn event** — a turn settles when every message is done and nothing arrives for a few seconds). TTS: the ESP32 decodes MP3 replies from *its own* TTS API via minimp3 and resamples to 16 kHz mono (cpp ~L1595–1625). **"Muse doesn't speak gadget replies"** (cpp ~L29–30) — TTS is the gadget builder's responsibility. |
| `esp32/components/muse/muse_chat_link.c` | Voice-note alternative (boards without PSRAM): `POST /chat/stream` with JSON `{"message":"","output_modality":"text","items":[{"type":"file","mime_type":"audio/wav","filename":"voice_note.wav","data_base64":"<base64 of WAV>"}]}`. WAV = 44-byte header + 16 kHz PCM16 mono, header uses streaming "unknown" lengths (`UINT32_MAX`) for RIFF/data sizes (`muse_chat_text.c`, `muse_hatch_wav_header` ~L40–62). **This is the flow the Rust backend should implement first.** |
| `esp32/components/muse/muse_chat_text.c`, `muse_chat_priv.h` | WAV header construction, chat-text helpers. |
| `esp32/components/muse/muse_chat.c`, `muse_chat.h` | Chat session plumbing around the above. |
| `esp32/components/muse/muse_voice_call.cpp`, `muse_voice_call.h`, `muse_voice_call_core.c` | Realtime voice calls on ESP32 (the C counterpart of Linux `voice_call.py`). Phase 7 only. |
| `esp32/components/muse/muse_voice.c`, `muse_voice.h` | Voice pipeline on ESP32. |
| `esp32/components/muse/muse_account_api.c`, `muse_account_api.h` | Account / VM API on ESP32 (`id_from_url`: `vm_id` is the first DNS label of the `wss://` URL — contrast with the Python client's `noise_host` + `vm_id` derivation; treat the pairing-supplied `noise_host` as authoritative, §8.1). |
| `esp32/components/muse/muse_link.c`, `muse_link.h` | Link (control) channel on ESP32. |
| `esp32/components/muse/muse_ble.c`, `muse_ble.h`, `esp32/main/link_pairing.c`, `esp32/main/pairing_transcript.c`, `esp32/main/ble_server.c` | BLE + pairing on ESP32. The reference implementation for the setup service; vectors in `esp32/tests/vectors/link_pairing_v5.json`. |
| `esp32/main/noise_control.cpp`, `esp32/main/noise_control.h`, `esp32/main/noise_tunnel.cpp` | Noise session management on ESP32 (heartbeat every 24 h, power-save polling, reconnect with auth-failure backoff). |
| `esp32/main/voice_muse_chat.c`, `esp32/main/voice.c`, `esp32/main/voice_player.c` | Voice chat / playback glue on ESP32 boards. |
| `esp32/components/muse/muse_wakeword_glue.c` | Wake-word glue on ESP32 (the model the Linux detector is built from). |
| `esp32/components/muse_wakeword/models/hey_muse.pte` | The trained "Hey Muse" model (ExecuTorch). Training-data credits in `ATTRIBUTION.md`. |

### 3.4 ESP32 files that are *not* needed for this build

Boards (`esp32/components/muse/boards/*`), display/LVGL/e-ink, avatar (`muse_avatar*`), camera, IMU, power/battery, `muse_video*`, `muse_photo_note*`, `muse_clock*`, `muse_menu*`, `muse_settings_ui*`. The Dot has no screen, camera, or battery. Do not port them.

---

## 4. Official SDK — `protocols/` — the shared wire contracts

- **Index:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/protocols/README.md
- **Use for:** wire contracts shared by the gadget firmware and the Muse apps. "Include these headers; don't copy their constants into other files."

| File | What it defines — relevance to this build |
|---|---|
| `protocols/DEVICE.md` | **How a gadget describes itself to Muse** in `link.register` and through the `device.guide` command. The contract for both ESP32 and Linux, "and so should a client of your own." `device_family: "gadget"` (every SDK-built device; other families are reserved for Muse's own devices). `model_id`: 1–64 lowercase letters, digits, hyphens (`[a-z0-9-]{1,64}`). `metadata.model_name`: 1–128 printable ASCII, no `"` or `\`. Read before writing `link.register` in Rust. |
| `protocols/ERROR_REPORT.md` | What a gadget tells Muse after a crash (`link.error_report`: exception type and where it was raised, never its message). Relevant to the bridge's error handling. |
| `protocols/mgcommands.h` | The musegadgets BLE protocol: advertising, GATT service (Control and Data), required standard services, commands, push-to-talk, audio formats and playback, video, UI and still-image streams, UI input, token proof, recovery mode, device session, clock, haptics, link modes, offline clips, legacy skills. **Note:** this is the *musegadgets* BLE protocol (Zephyr / ESP32 BLE-audio gadgets), not the Linux SDK's BLE setup protocol — do not conflate them. The setup protocol is in `protocols/README.md` ("Gadget setup over Muse Link") and `linux/AGENTS.md` §2.2. |
| `protocols/test-vectors/` | Byte-for-byte vectors with Python reference implementations (stdlib only; run with no argument to check, `--write` to regenerate): `mg-session-v1.json` / `mg_session_ref.py`, `mg-session-seal-v1.json` / `mg_session_seal_ref.py`, `mg-token-proof-v1.json` / `mg_token_proof_ref.py`, `mg-skills-v2.json` / `mg_skills_ref.py`, `mg-haptic-v1.json`, `mg-framed-v1.json` / `mg_framed_ref.py`, `mg-update-v2.json` / `mg_update_ref.py`. Use the session / seal / token-proof vectors to check a Rust port. |
| `protocols/UI.md`, `protocols/VIDEO.md`, `protocols/PIXEL_AVATAR.md`, `protocols/MIRROR.md` | UI streaming, video, pixel avatar pack (MSPIX01), mirroring. **Out of scope for the Dot (no screen).** Listed only so they are not mistaken for voice docs. |

---

## 5. Official SDK — `xplat/` — shared C libraries

- **Index:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/xplat/README.md
- **Use for:** the C libraries the ESP32 and Zephyr SDKs share. Not directly usable from Rust, but the authoritative implementation of two pieces the Rust port must match:
  - `xplat/mg_link_setup/` — Link setup and RNG libraries. `README.md`, `INTEGRATION.md`, `include/mg_link_setup.h`, `include/mg_token_proof.h`, `src/mg_link_setup.c`, `src/mg_token_proof.c`, tests (`tests/test_e2e.py`, `tests/test_unit.c`, `tests/gen_vectors.py`, `tests/sim.c`). The C reference for pairing / token proof.
  - `xplat/mg_device_session/` — device session library. `README.md`, `include/mg_device_session.h`, `include/mg_session_seal.h`, `src/mg_device_session.c`, `src/mg_session_seal.c`, tests with vectors (`tests/test_session.py`, `tests/gen_seal_vectors.py`).
  - `xplat/mg_rng/` — RNG library.
  - `xplat/liblc3/`, `xplat/lc3fx/`, `xplat/libsbc/`, `xplat/tinyh264/`, `xplat/libvpx_vp8/` — codecs. Not needed for the Dot (audio is PCM; TTS is the builder's choice).
- **Phase:** Phase 4 (cross-check the Rust pairing / session port against these, alongside §2.4).

---

## 6. Official SDK — `skills/` — setup skills shipped in the SDK repo

- **Catalog:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/skills/CATALOG.md
- **Index:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/skills/README.md

### 6.1 `skills/gadget-linux-wakeword/SKILL.md` — the Hey Muse wake-word skill (relevant)

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/skills/gadget-linux-wakeword/SKILL.md
- **Use for:** installing and verifying the optional Hey Muse detector for a Linux gadget. Detector is a native library (`libmuse_wakeword.so`) built from the checkout: the ESP32 firmware's runner and model, ExecuTorch runtime + ESP-NN delegate, portable C kernels, TensorFlow Lite Micro microfrontend. Building needs a C/C++ compiler, `unzip`, `sha256sum`, `curl`; downloads three pinned ESP Component Registry archives, checks each SHA-256. Prefer a new isolated environment: `bash linux/wakeword/setup.sh --venv /path/to/muse-wakeword-env --dry-run`, review, then run without `--dry-run`. Verify with `/path/to/muse-wakeword-env/bin/python -m musegadget.wakeword_check --check-audio`. "The model was trained and measured on synthetic voices; keep it opt-in."
- **Phase:** Phase 3 (Spike 3C) — but note: this skill is for the *Linux SDK's* wake word ("Hey Muse" → realtime voice call). `dotdot`'s wake word is a different implementation (sherpa-onnx, §12.3). Read this skill for the detector's behaviour and measured rates; do not try to install it on the Dot.

### 6.2 `skills/gadget-amazon-echo/SKILL.md` — control a stock Echo via Alexa cloud (NOT this build — do not confuse it)

- **URL:** https://github.com/facebookincubator/muse-gadget-sdk/blob/main/skills/gadget-amazon-echo/SKILL.md
- **What it is:** control Amazon Echo speakers and Alexa-linked smart-home devices through Muse Home Link using the community `alexa-remote-control` script. TTS announcements, volume, media transport, TuneIn/music playback, Alexa routines, smart-home switching via Alexa text commands. Tested with Echo Dot (2nd generation) and Echo Dot (5th generation), 2026-10-04. Cloud only: needs a Linux Home Link with internet access, the user's own Amazon login in a private file, Amazon's unofficial Alexa web API. "Amazon changes authentication without notice; when it breaks, re-auth is the fix." Never use voice purchasing or Drop In.
- **Why it is listed:** it is the only SDK skill that mentions an Echo Dot 2nd gen by name, and it is easy to mistake for this build. It is **not** this build: it drives a *stock, Alexa-running* Echo through Amazon's cloud, while this build replaces Alexa on the Dot with Nura + `dotdot` + Muse. Read it only if a fallback ("keep Alexa, have Muse talk *to* Alexa") is ever considered — it is not the plan.
- **Phase:** none for this build; reference only, and a trap to avoid.

### 6.3 Other skills — not needed

The other ~60 skills in `skills/` (`gadget-google-nest-*`, `gadget-philips-hue-bridges`, `gadget-sonos-speakers`, etc.) are Home Link device skills for Muse to control third-party hardware. None is needed to build the Dot. Do not read them for this build.

---

## 7. Official SDK — Zephyr, Android, iOS, web-flasher

- **Zephyr Device SDK:** `zephyr/` in the SDK repo. A push-to-talk Bluetooth gadget for the Seeed XIAO nRF54L15 Sense; other Zephyr boards need a port. Talks to the Muse app over the BLE protocol in `protocols/`. **Not this build** (different hardware, different transport).
- **Android / iOS:** `android/`, `ios/musegadgetstest/` — the Muse Gadgets Test app and LC3 Kotlin port. Not this build.
- **Web flasher:** `web-flasher/` — see §1.3.

---

## 8. Independent references — the protocol specs and guides (not Meta, but essential)

### 8.1 lux-watch `docs/PROTOCOL.md` — the porting spec (read alongside §2)

- **URL:** https://github.com/arvindavidson/lux-watch/blob/main/docs/PROTOCOL.md
- **Repo:** `arvindavidson/lux-watch` (Wear OS Muse gadget; 3 stars, updated 2026-12-09 at check)
- **What it is:** "Muse Gadgets — Wire Protocol Specification (for a Wear OS reimplementation). Source: Meta's public SDK repo `facebookincubator/muse-gadget-sdk` (Apache 2.0), snapshot cloned 2026-10-03. The Python Linux SDK (`linux/src/musegadget/`) is the primary reference; the ESP32 C/C++ firmware (`esp32/components/muse/`) is cited where it documents flows the Python SDK does not implement (voice turns)."
- **Why it matters:** it is the only document that writes the whole wire protocol down in one place, with file/line citations against the SDK snapshot. Use it as the checklist for the Rust port, and verify every claim against the current SDK snapshot (§2) — the snapshot it cites is from 2026-10-03 and the SDK has moved since.
- **Sections to use:**
  - §1 End-to-end flow: first-time setup (pairing), steady-state connection loop, device identity (`mac`, `node_id = "homelink-" + last 6 hex`, `device_id = "hatch-link:" + MAC`, `ble_name = "MuseGadget" + 6 hex uppercase`). **Note:** the Linux SDK's current `AGENTS.md` (§2.2) says a new pairing offers `gadget-` + six digits and stores the id in `pairing.json` — the `homelink-` form is what an earlier version used. Do not hard-code either prefix; follow the SDK snapshot you pin.
  - §2 `fetch_vms`: `GET https://api.muse.ai/fetch_vms`, headers, response shape, 401 semantics, deriving the Noise URL (`wss://{noise_host}/v1/noise?vm_id={vm_id}`).
  - §3 Noise session: `Noise_XX_25519_AESGCM_SHA256`, three-message handshake, empty payloads, big-endian nonce, AES-256-GCM, HKDF-SHA256, chunking + service envelope + protobuf field numbers, stream multiplexing, hand-rolled protobuf codec. **The field numbers in §3.3 are the schema — there is no `.proto` file.**
  - §4 Request/response: `POST /link-control` (`link.register`, `link.result`, `link.invoke`, `link.unpaired`), text chat `POST /chat/stream`, voice turns `POST /api/voice/dictation` + `POST /chat/subscribe`, voice-note alternative (base64 WAV in `/chat/stream`).
  - §5 Audio: mic → dictation 24 kHz PCM16 mono; mic → voice note 16 kHz PCM16 mono in a 44-byte WAV; Muse → gadget **nothing** ("Muse doesn't speak gadget replies" — TTS is the builder's responsibility).
  - §6 BLE pairing & setup: advertisement, GATT layout, packet framing, setup command flow, pairing crypto v5 (suite `p256-hkdf-sha256-aes-gcm-v1`, transcript lines, key schedule, AES-GCM records, timeouts). Community pairing protects against passive observers only.
  - §7 Keepalive, timeouts, errors, reconnection: WebSocket ping 20 s, Noise handshake 20 s, chat request 60 s, max chat response 1 MiB, max control-stream message 4 MiB, max concurrent `link.invoke` 4, device token ~4 h / rotate at 3 h.
  - §8 (and following): token rotation, outcome taxonomy.
- **Caveats stated in the document itself:** "The exact half-close mechanism for the dictation upload lives in the ESP32's own Noise stream implementation… the end-to-end dictation framing was not cross-checked between the two stacks." And the Noise nonce note: the implementation uses big-endian counter bytes where the Noise spec uses little-endian — reimplement exactly as shown.
- **Phase:** Phase 3–4 (the porting spec). Also: `lux-watch`'s `gadget/` directory is a pure-Kotlin protocol client (protobuf codec, Noise XX, chunk/service framing, HTTPS API, WebSocket transport, session logic, link commands, end-of-speech detection) — a second, independent implementation to cross-check against, in a different language from the Python SDK.

### 8.2 Noise protocol — cubic.dev wiki

- **URL:** https://www.cubic.dev/wikis/JWEB0689/muse-gadget-sdk?page=page-noise-protocol
- **Use for:** a generated wiki page over the SDK's Noise implementation (`linux/src/musegadget/noise/noise_xx.py`, `noise/framing.py`, `esp32/components/muse/muse_chat_session.cpp`, `esp32/main/noise_control.h`, `esp32/tests/test_link_noise_session.py`). Protocol architecture, handshake sequence, ESP32 multiplexed streams (`K_SUB`, `K_DICT`, `K_CHAT`, `K_TTS`), Linux implementation.
- **Caveat:** generated documentation, not Meta's own words. Use it to orient; verify against `noise_xx.py` / `framing.py` / `envelope.py` (§2.4).
- **Phase:** Phase 4.

### 8.3 Raspberry Pi guide — lleg.dev

- **URL:** https://lleg.dev/guides/muse-gadget-raspberry-pi-setup/
- **Use for:** a direct walkthrough of the Linux Device SDK, built by cloning the repo and reading its source. Covers the two SDKs, the install script, the two cryptographic handshakes (BLE pairing and Noise), the executor limits (`system.run` capped at 600 s, default 120 s), and the command surface. Good for the spike (Phase 3) — it tells you what to expect when you install and pair the SDK yourself, before you port it.
- **Phase:** Phase 3.

### 8.4 Seeed reSpeaker XVF3800 Muse Gadget wiki

- **URL:** https://wiki.seeedstudio.com/respeaker_xvf3800_muse_gadget/
- **Use for:** a complete worked example of a Muse gadget on real hardware: reSpeaker XVF3800 4-mic array + XIAO ESP32-S3, BLE pairing, Wi-Fi, Noise session to the Muse VM, `/link-control` (`device.health`, `voice.configure`, …) and `/chat/stream` (voice note → transcript → reply). Data path diagram, SDK token (`mgst_…`, 48 chars) and optional AssemblyAI key for spoken replies, TTS provider settings (default AssemblyAI; the phone app has no TTS provider setting — TTS is entirely firmware-side). The port is a maintained fork (`KasunThushara/muse-gadget-sdk`), not upstream in `facebookincubator/muse-gadget-sdk`.
- **Phase:** Phase 3 (a working gadget to compare against — how a voice gadget is *supposed* to behave end-to-end).

### 8.5 `muse-gadget-sdk-selfhost` — experimental fork (do not use as a base)

- **URL:** https://github.com/jksim/muse-gadget-sdk-selfhost
- **What it is:** a local-hosted version of the SDK; `musehost` (`server/`) reimplements the services the gadget firmware expects (device enrollment, token refresh, VM list, Noise XX over WebSocket carrying link-control and chat streams), derived from the open-source firmware and Linux client. Voice notes transcribed locally (faster-whisper), answered by Claude / OpenAI / local vLLM / Hermes Agent, replies synthesised locally (Piper).
- **Why it is listed:** it proves the protocol can be reimplemented from the public SDK, and its `server/README.md` is a useful second description of the device-facing protocol. **Do not** build the Dot on it — it replaces Meta's Muse with a different backend, which defeats the purpose of this build.
- **Phase:** reference only.


---

## 9. Independent references — hey-muse (Go Muse client on Echo hardware)

`wobsoriano/hey-muse` (fork of TECHO5, MIT) is the only project that has already put Muse on Echo hardware. Its firmware is Show-only; its **Go Muse client and its docs** are the reference for this build.

### 9.1 `docs/muse.md` — how Muse works in hey-muse (read first)

- **URL:** https://github.com/wobsoriano/hey-muse/blob/muse/docs/muse.md (branch `muse`)
- **Use for:** the whole Muse integration in one document: setup, token, pairing, the turn, TTS, limits, and the file map.
- **Key contents (verified):**
  - Setup: SDK token from `gadgets.muse.ai`, Muse app Developer mode, add the device, Bluetooth pairing from the Muse app.
  - Pairing: `musepair` CLI; pairing state in `/data/misc/techo5/muse.json` (root-readable only); one token covers at most 50 devices.
  - The turn: Muse receives a WAV voice note (up to 60 seconds) and answers in text; the device speaks the answer with a cloud TTS endpoint or the built-in SVOX Pico voice. Latency measured on a Show 5 2nd gen: 7–11 s end-to-end, 4–8 s of that Muse thinking.
  - Device commands Muse can invoke: `echo.start_timer`, `echo.list_timers`, `echo.cancel_timers`, `echo.set_alarm`, `echo.list_alarms`, `echo.delete_alarm`, `echo.stop`, `echo.set_volume`, `echo.find_radio`, `echo.play_radio`, `echo.save_station`, `echo.list_stations`, `echo.show_on_screen`.
  - Limits: no screen on the Spot/Dot (no avatar, no `show_on_screen`); "The Spot and the Dot do not draw it."
  - How it works (§"How it works"): `echod/internal/lib/muse` — the client, a port to Go of the Linux client in Meta's Muse Gadget SDK. "One WebSocket to the owner's Muse carries a Noise XX session. Inside it, one stream brings commands, one brings everything Muse says, and each thing said to Muse is a stream of its own." `echod/internal/lib/muse/pairing` — the Bluetooth setup conversation; `echod/internal/lib/bluez/gatt.go` puts it on the air through bluetoothd. `echod/internal/feature/muse` — owns the pairing file and keeps the client up. `echod/internal/feature/voice/muse.go` — the turn: "The first pause in Muse's answer is taken as the whole answer and spoken there and then." `echod/internal/lib/speech` — the cloud voice and the built-in voice. `echod/internal/lib/avatar` / `render_avatar.go` — the character on the turn screen (Show only). "The ported code is Apache-2.0. `NOTICE` lists the files."
- **Phase:** Phase 3 (spike — `musepair` / `musecheck`), Phase 4 (Go port as a cross-check for the Rust port).

### 9.2 `docs/getting-started.md` — from stock Echo to TECHO5 (the unlock/flash path)

- **URL:** https://github.com/wobsoriano/hey-muse/blob/muse/docs/getting-started.md
- **Use for:** the unlock and install steps per device, including the Dot: "Echo Dot, 2nd gen (2016) | `biscuit` | RS03QR | TECHO5 Dot | Moderate: the unlock and Fire OS steps by hand, then a one-command installer." Unlock with amonet-biscuit (hold Action while plugging in power, green light, `fastbrick.sh`, `Exploit most likely successful!`, TWRP white light, `adb devices` lists the Dot as `recovery`). "Unlocking an Echo uses bootloader exploits. It can brick the device, it voids whatever warranty is left, and it wipes the device's data. These are hobby projects, not products."
- **Phase:** Phase 1 (background — the Dot unlock steps are the same for Nura; the TECHO5 Dot install itself is *not* the plan).

### 9.3 Go source — the client to read / run

All under `echod/` in the `muse` branch of `wobsoriano/hey-muse`:

| Path | What it is |
|---|---|
| `echod/internal/lib/muse/` | The Muse client (Go port of the Linux SDK client). |
| `echod/internal/lib/muse/pairing/` | The Bluetooth setup conversation the Muse app holds with a gadget. |
| `echod/internal/lib/bluez/gatt.go` | Bluetooth GATT via bluetoothd. |
| `echod/internal/feature/muse/` | Owns the pairing file, keeps the client up while Muse is what answers. |
| `echod/internal/feature/voice/muse.go` | The turn (first pause = whole answer, then speak). |
| `echod/internal/lib/speech/` | Cloud voice (OpenAI-style `/audio/speech`, default `gpt-4o-mini-tts`) and built-in SVOX Pico. |
| `echod/cmd/musepair/` | CLI to pair once (produces the pairing file). |
| `echod/cmd/musecheck/` | CLI to test a pairing with a WAV file. |
| `echod/internal/lib/avatar/`, `echod/internal/feature/display/render_avatar.go` | Avatar / display (Show only — not the Dot). |
| `tools/wake/README.md` | Wake-word tooling. |
| `tools/muse-avatar/README.md` | Avatar tooling. |

### 9.4 hey-muse limits to keep in mind

- Tested on **one Echo Show 5 2nd gen only, Oct 2026**. The Dot is explicitly not tested. Its release carries a Show 5 boot image only.
- The Go Muse code is a port of an **older SDK snapshot** — verify it against the current SDK (§2) before trusting it, especially pairing and the chat endpoints.
- TECHO5 Dot (the Dot firmware in the same project) is Home Assistant-only as shipped; its Muse support is Show-only. Do not try to port TECHO5 Dot to Muse — that is the route `museplan.md` rejected in favour of `dotdot`.

---

## 10. Endpoints and protocol constants — cheat sheet (verified values)

*Copy these from the cited source files, not from memory. If a value here and a source file disagree, the source file wins and this file should be corrected.*

| Item | Value | Source |
|---|---|---|
| SDK token format | `mgst_` + 43 base64url chars | lux-watch PROTOCOL §1.1; `linux/src/musegadget/config.py` |
| Token limit | 1 token covers at most 50 devices | hey-muse `docs/muse.md` |
| Pairing protocol | v5, P-256 ECDH, suite `p256-hkdf-sha256-aes-gcm-v1`, community mode (`pairing_auth="none"`, `pairing_policy="confirm_app"`, epoch 0) | `linux/src/musegadget/pairing.py`; `linux/AGENTS.md`; lux-watch §6.5 |
| BLE setup service UUID | `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c` | `linux/src/musegadget/ble_server.py`; lux-watch §6.1; `protocols/README.md` |
| BLE RX / TX characteristics | RX `4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01` (write), TX `d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c` (read, notify) | lux-watch §6.2; `protocols/README.md` |
| BLE framing | `0xFE` \| chunk index (1 B) \| total (1 B) \| fragment; ≤160 B/packet; 0.05 s stagger | `linux/src/musegadget/ble_framing.py`; lux-watch §6.3 |
| BLE name | `MuseGadget` + last 6 hex digits of identity, no hyphen | `linux/AGENTS.md`; `linux/src/musegadget/identity.py` |
| `fetch_vms` | `GET https://api.muse.ai/fetch_vms` (or `api_url_v2` from pairing); `Authorization: Bearer <device access_token>`; `X-API-Version: 1.0.0`; 15 s timeout | `linux/src/musegadget/muse_api.py`; lux-watch §2 |
| Noise URL | `wss://{noise_host}/v1/noise?vm_id={vm_id}`; `Authorization: Bearer <vm_auth_token>` at upgrade | `linux/src/musegadget/link_client.py`; lux-watch §2 |
| Noise pattern | `Noise_XX_25519_AESGCM_SHA256`; handshake 20 s timeout; both static keys fresh per handshake; empty handshake payloads | `linux/src/musegadget/noise/noise_xx.py`; lux-watch §3 |
| Noise nonce | `build_nonce_iv(n) = b"\x00"*4 + n.to_bytes(8, "big")` — big-endian counter; reimplement exactly | `linux/src/musegadget/noise/noise_xx.py`; lux-watch §3.1 |
| Noise framing | Chunk ≤65,489 B payload, ≤256 chunks, ≤16 MiB per reassembly, 60 s TTL; service envelope `ServiceRequest`/`ServiceResponse`, `ServiceFrame` | `linux/src/musegadget/noise/framing.py`, `noise/envelope.py`, `noise/transport.py`; lux-watch §3.3 |
| Control stream | `POST /api/gadget/control` (`SERVICE_GADGET`, 6) in current Linux code; older docs call it `POST /link-control` — **check the snapshot you pin**; length-prefixed JSON (`<I` + JSON), zero-length = keepalive, max inbound 4 MiB | `linux/src/musegadget/link_client.py`; `linux/AGENTS.md`; lux-watch §4.1 |
| `link.register` | `{"type":"req","id":<uuid4>,"method":"link.register","params":{"node_id","display_name","platform":"linux","version":"0.1.0","device_family":"gadget","model_id":"linux","is_wakeup_supported":false,"commands_v2":{…}}}` — see `protocols/DEVICE.md` for `device_family` / `model_id` / `model_name` rules | `linux/src/musegadget/link_client.py`; `protocols/DEVICE.md` |
| Text chat | `POST /chat/stream`, body `{"message":<text>,"output_modality":"text","device_id":<node_id>,"session_id":<optional>}`; headers `Content-Type: application/json`, `x-request-id: <uuid4>`, `x-app-id: musegadget`; 60 s timeout, 1 MiB cap | `linux/src/musegadget/link_client.py`; lux-watch §4.2 |
| Voice note | `POST /chat/stream`, body `{"message":"","output_modality":"text","items":[{"type":"file","mime_type":"audio/wav","filename":"voice_note.wav","data_base64":"<base64 WAV>"}]}`; WAV 16 kHz PCM16 mono, 44-byte header, unknown (`UINT32_MAX`) lengths | `esp32/components/muse/muse_chat_link.c`; `esp32/components/muse/muse_chat_text.c`; lux-watch §4.3 |
| Dictation | `POST /api/voice/dictation?sample_rate_hz=24000`; live 24 kHz PCM16 mono in ~8 KiB chunks; NDJSON `partial` / `final` / `error`; final timeout 15 s | `esp32/components/muse/muse_chat_session.cpp`; lux-watch §4.3 |
| Subscribe | Long-lived `POST /chat/subscribe`, body `{}`, NDJSON; `delta.text_append` / `delta.message_start` / `delta.message_done` / `message.assistant`; `seq` dedupe; no explicit end-of-turn event | `esp32/components/muse/muse_chat_session.cpp`; lux-watch §4.3 |
| Realtime voice-call (Linux) | Input PCM16LE mono 24 kHz, 960 samples / 40 ms; 45 s inactivity / 300 s overall timeout; voice-only Noise transport, no `link.register` | `linux/README.md`; `linux/src/musegadget/voice_call.py` |
| Device token | Lifetime ~4 h, rotated at ~3 h (`TOKEN_REFRESH_AGE_S`) | `linux/src/musegadget/service.py`; lux-watch §7 |
| Reconnect backoff | 2 s → 60 s exponential; healthy (>30 s) resets; auth failures floor 15 s | `linux/src/musegadget/service.py`; lux-watch §7 |
| WebSocket ping | 20 s interval / 20 s timeout | `linux/src/musegadget/link_client.py`; lux-watch §7 |
| Max concurrent `link.invoke` | 4 | `linux/src/musegadget/link_client.py`; lux-watch §7 |
| Pairing window | 10 minutes, only when started on the device (`musegadget pair` / installer) | `linux/README.md` |
| State files (Linux SDK) | `/var/lib/musegadget` (0700): `identity.json` (survives unpairing), `pairing.json` (device tokens, 0600), `sdk_token` (root-only); local socket `/run/musegadget/musegadget.sock` | `linux/AGENTS.md`; `linux/src/musegadget/config.py` |
| Muse → gadget audio | **Nothing.** Muse returns text; TTS is the builder's responsibility | `esp32/components/muse/muse_chat_session.cpp` (~L29–30); lux-watch §5 |

**Open question in the sources:** the control-stream path is called `POST /link-control` in lux-watch (Oct 2026 snapshot) and `POST /api/gadget/control` (`SERVICE_GADGET`, 6) in the current Linux `AGENTS.md`. Check the snapshot you pin and use the path its `link_client.py` actually opens. Do not assume.

---

## 11. The host project — `dotdot` / `echo-assistant` (where the Muse backend lives)

These are not Muse documentation, but the Muse backend is written against them. Included so the Muse references and the host references are in one place.

| File in `dsenginr/echo-assistant` | Use for |
|---|---|
| `README.md` | What `dotdot` is, install, config, deploy, backends, wake word. Update it when the Muse backend lands. |
| `config.example.toml` | Documented config template; `AppConfig` uses `#[serde(deny_unknown_fields)]` and a unit test asserts the example parses — update it when adding `[backends.muse]`. |
| `src/backends/mod.rs` | `VoiceBackend` trait (`start`, `start_call`, `stop_call`, `send_uplink_pcm`, `set_muted`, `shutdown`), `BackendEvent` (`DownlinkPcm`, `State`, `Earcon`, `Error`), `create_backend()`. The extension point. |
| `src/backends/modular.rs` | **The template to copy.** `UtteranceVad`, `wrap_pcm_as_wav()`, rolling history (20 messages), TTS streaming with resample (24 kHz → 16 kHz) and 20 ms `DownlinkPcm` frames. |
| `src/backends/chatgpt_dot.rs` | The other backend (Chrome/CDP) — a second example of the trait, and of a backend that talks to a non-HTTP service. |
| `src/bridge/server.rs` | WebSocket bridge (`:8765/ws`, Bearer <redacted>, one active satellite), backend-event forwarding, session lifecycle. Includes the auth/handshake round-trip test. |
| `src/protocol.rs` | Dot↔bridge protocol: 16 kHz mono s16le PCM, 20 ms frames, binary `0x01`/`0x02`, JSON control messages, `SessionState`. |
| `src/config.rs` | Typed TOML config + `.env` secret resolution; `BackendKind` (today only `ChatgptDotCall` / `ModularPipeline`). |
| `src/satellite/daemon.rs`, `src/satellite/hardware.rs`, `src/satellite/wakeword.rs` | Dot satellite: mute watcher, Action button, wake-word worker, mic hub, LED ring. No code change needed for Muse — config only. |
| `docs/SECURITY.md` | Threat model: LAN/Tailscale only, plain `ws://` by design, Bearer <redacted>, no idle audio, hardware mute as a hard boundary, secret hygiene (`.env`, `config.local.toml`, `.chromium-profile/` gitignored). |
| `docs/WAKEWORD.md` | On-device sherpa-onnx wake word: `sherpa-onnx-kws-zipformer-gigaspeech-3.3M-2024-01-01`, `wake_word_phrase`, threshold/score, model/runtime install. |
| `CONTRIBUTING.md` | Dev setup (Rust 1.88+, edition 2024), `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test`, repo layout, cross-compiling for the Dot (`aarch64-unknown-linux-musl`, `cargo-zigbuild`, `-C target-feature=-crt-static` for `dlopen` of sherpa-onnx). |
| `deploy/openrc/dotdot-satellite.initd`, `deploy/systemd/dotdot-bridge.service` | Dot OpenRC service (CPU 1–3 pinned, `/var/lib/dotdot`) and host systemd user service. |
| Upstream: https://github.com/buddyh/dotdot | The fork's upstream. Watch it for fixes; the fork will drift if it is not rebased. |

---

## 12. The Dot — Nura / postmarketOS (`pmaports-biscuit`)

| Reference | Use for |
|---|---|
| https://github.com/liamtw22/pmaports-biscuit | postmarketOS (renamed Nura, Sep 2026) for the Echo Dot 2nd gen. README: requirements, install summary, kernel (mainline-based 7.0-rc6, `bengris32/linux-mtk` + 109 patches, MediaTek out-of-tree Wi-Fi driver), "Experimental. Installing it means unlocking the Echo with an exploit and repartitioning it, and either can brick the device." |
| `installer/INSTALL.md` in that repo | **The install guide — read in full before Phase 1.** Four zips (`amazon-biscuit-backup.zip`, `pmos-amazon-biscuit-vX.Y.zip`, `amazon-biscuit-restore.zip`, `amazon-biscuit-stock-restore.zip`), SHA256 check, unlock with amonet-biscuit v2 + Fire OS 6 twice (tested build 6.5.7.4, SHA256 `64ab6d2d…d46d8`), backup (~110 MB, `COPIED` gate, only way back), install (~5 min, push to `/tmp`), setup (`biscuit-XXXX` Wi-Fi, `http://192.168.4.1/`, default `user` / `147147` before setup), settings at `http://<name>.local:8080`, updates from the project feed. |
| amonet-biscuit v2 (XDA thread: "[UNLOCK][ROOT][TWRP][UNBRICK] Amazon Echo Dot 2nd Gen / 2016 (biscuit)", R0rt1z2/amonet, branch `mt8163-biscuit`) | The unlock itself (`fastbrick.sh` / `fastbrick.bat`, hold Action while plugging in power, green light, `Exploit most likely successful!`, TWRP white light). Use the release ZIP from the thread, not the bare git repo. |
| https://github.com/aslater3/LibreEcho | LibreEcho — a newer alternative installer for the same hardware (Echo 2nd gen `radar_puffin` and Dot 2nd gen `biscuit`, amonet-biscuit v2.0.0, LK build `63cb91b-20221007_072309` only for biscuit). **Not the plan's route** (the plan uses pmaports-biscuit / Nura, which `dotdot` targets), but a useful cross-check on the unlock and a fallback if the pmaports install fails. Do not mix the two installs. |

---

## 13. Not Muse documentation — tooling for the port (evaluate, do not assume)

These are *not* Muse docs. They are the crates / tools a Rust port will need. Evaluate each against the source files in §2.4 before adding it; the wire bytes must match the Python SDK, whatever library produces them.

| Tool / crate | Why it is on the list |
|---|---|
| `snow` (Rust Noise crate) | Noise protocol implementation. Check whether it supports Noise XX with 25519 / AESGCM / SHA256 and the exact nonce construction in §10 — if it does not match the Python SDK byte-for-byte, hand-roll with the crates below. |
| `x25519-dalek` + `aes-gcm` + `sha2` / `hkdf` | Hand-rolled Noise XX, matching `noise_xx.py` (big-endian nonce, low-order-point rejection, HKDF-SHA256 key schedule). |
| `prost` (or hand-rolled protobuf) | Protobuf codec. There is no `.proto` file — the schema is the field numbers in lux-watch §3.3 / `noise/_proto.py`. `prost` needs a schema written from those numbers; hand-rolling mirrors the Python SDK. Either is fine if the bytes match. |
| `tokio-tungstenite`, `reqwest`, `tokio`, `serde`, `serde_json` | Already dependencies of `dotdot` (see `Cargo.toml`). The Muse client should reuse them, not add a second HTTP/WebSocket stack. |
| `subtle` | Constant-time comparison — already used by `dotdot` for the bridge Bearer <redacted>. Use the same approach for any token comparison in the Muse backend. |
| `cargo-zigbuild` + Zig | Cross-compiling the satellite binary for `aarch64-unknown-linux-musl` (see `CONTRIBUTING.md` §11). The Muse backend runs on the *bridge host*, not the Dot, so it does not need cross-compiling — but the satellite binary that ships with it does. |
| TTS providers (for Muse's text replies) | Muse returns text; the voice is the builder's choice. Options already in `dotdot`'s shape: OpenAI-compatible `/audio/speech` (`response_format=pcm`) — e.g. `gpt-4o-mini-tts` (hey-muse's default cloud voice); local: Piper, SVOX Pico (hey-muse's built-in voice). AssemblyAI is the Seeed example's TTS provider (§8.4). Choose per `museplan.md` U8; keep provider/voice as config. |
| `sherpa-onnx` + `onnxruntime` | The Dot's on-device wake word (§11, `docs/WAKEWORD.md`). Not a Muse component — the wake word runs on the Dot, before Muse is involved. |

---

## 14. What is *not* documented (gaps to close during the build)

- **No Rust SDK, no Rust client, no official Rust example.** Any Rust Muse client is a port; there is no Meta-maintained Rust reference to check against.
- **No `.proto` file.** The protobuf schema exists only as field numbers in lux-watch §3.3 and as hand-rolled code in `noise/_proto.py` / `noise/envelope.py` / `noise/framing.py`.
- **No published API documentation for `api.muse.ai` / the Muse VM endpoints.** The endpoints in §10 are derived from the SDK source (`muse_api.py`, `link_client.py`) and from lux-watch's extraction — not from a Meta API reference. If an endpoint changes, the SDK source is the first place it will show up.
- **No end-of-turn event.** A voice-note turn settles by timeout / message-done + silence (§3.3, §8.1 §4.3). Any implementation must pick a settling rule and test it.
- **No server-side TTS for gadgets.** Confirmed in the ESP32 source ("Muse doesn't speak gadget replies"). If that ever changes, it will be in the ESP32 firmware first.
- **No guarantee of realtime-voice admission.** The Linux README says the server must admit paired devices to `/voice/realtime` and `/voice/end-call`, and that a VM without support ignores the `end_call_stop` offer. Test admission in the spike (Phase 3B) before planning Phase 7 around it.
- **The control-stream path name differs between snapshots** (`/link-control` vs `/api/gadget/control`, §10). Check the snapshot you pin.
- **The node-id prefix differs between snapshots** (`homelink-` in lux-watch's Oct 2026 snapshot vs `gadget-` in the current Linux `AGENTS.md`). Follow the snapshot you pin; never rename a stored id.
- **The `gadget-amazon-echo` skill (§6.2) is about a stock Echo, not this build.** It is the most likely misreading in this file — if a reference mentions "Echo Dot" and "Alexa" together, it is probably that skill, not this project.

---

## 15. Reading order — by `museplan.md` phase

| Phase | Read first | Then | Keep open while working |
|---|---|---|---|
| Phase 0 — prove stock `dotdot` | `museplan.md` §1.1; `dotdot` README (§11) | `docs/SECURITY.md`, `docs/WAKEWORD.md` (§11) | `src/backends/modular.rs` (§11) |
| Phase 1 — Nura install | `pmaports-biscuit` `installer/INSTALL.md` (§12) in full | amonet-biscuit v2 XDA thread (§12); hey-muse `docs/getting-started.md` (§9.2) for the unlock steps | The INSTALL.md checklist |
| Phase 2 — bridge host | `linux/README.md` §2.1 (host requirements) | `linux/AGENTS.md` §2.2 (prerequisites, BlueZ) | — |
| Phase 3 — Muse spike | `linux/README.md` §2.1 (install + pair); hey-muse `docs/muse.md` §9.1 (`musepair` / `musecheck`) | lleg.dev guide (§8.3); Seeed wiki (§8.4); lux-watch PROTOCOL §1–§4 (§8.1) | `linux/AGENTS.md` §2.2 |
| Phase 3C — wake word | `dotdot` `docs/WAKEWORD.md` (§11) | `skills/gadget-linux-wakeword/SKILL.md` §6.1 (for the detector's measured behaviour, not for installation on the Dot) | — |
| Phase 4 — Rust backend | `linux/AGENTS.md` §2.2 (whole file) | lux-watch PROTOCOL §2–§4 (§8.1); `noise/` + `link_client.py` + `muse_api.py` + `pairing.py` (§2.4); ESP32 `muse_chat_link.c` / `muse_chat_session.cpp` (§3.3) | §10 cheat sheet; `protocols/DEVICE.md` (§4); `protocols/test-vectors/` (§4) |
| Phase 4 — pairing (Route A) | `pairing.py`, `ble_setup.py`, `ble_framing.py`, `ble_server.py` (§2.4) | `xplat/mg_link_setup/` (§5); ESP32 `link_pairing.c` (§3.3); lux-watch §6 (§8.1) | `tests/vectors/link_pairing_v5.json` |
| Phase 4 — pairing (Route A2/B/C) | hey-muse `docs/muse.md` §9.1; `linux/README.md` §2.1 | `museplan.md` §4 (route decision) | — |
| Phase 5 — acceptance | `museplan.md` §10 (definition of done) | `linux/AGENTS.md` "Run and debug" (healthy-start log lines) | The test log (Appendix B in `museplan.md`) |
| Phase 6 — deploy / maintain | `dotdot` `CONTRIBUTING.md` (§11) | SDK repo watch (root README, §1.1) — re-check §2–§4 on every SDK update | This file (update §"Snapshot" and §10 on every change) |
| Phase 7 — realtime voice | `linux/README.md` "Realtime voice" (§2.1); `voice_call.py` / `voice_audio.py` / `voice_gate.py` (§2.4) | ESP32 `muse_chat_session.cpp` dictation flow (§3.3); lux-watch §4.3 (§8.1) | — |

## 16. Maintaining this file

- **When the SDK updates:** update the "Snapshot" table at the top (commit, stars/forks, date), re-verify §2–§4 against the new `main`, and note any change to §10 (control-stream path, node-id prefix, endpoints, timeouts) in the file and in `museplan.md`.
- **When a reference proves wrong:** correct it in place with the date and the source that disproved it — do not delete the old claim silently if work was done on the basis of it.
- **When a new reference appears** (a new SDK doc, a new independent port, a new hey-muse release): add it to the section it belongs to with a URL, a "use for", and the phase it serves. Do not add links that have not been opened.
- **Do not add:** links to Muse's marketing pages, to Alexa/Echo product pages (except §6.2, which is marked as a trap), or to any page that has not been opened and checked against this build.

---

*All URLs in this file were opened or checked against the GitHub API on 2026-12-10–11, except `gadgets.muse.ai`, whose direct fetch was blocked from this environment (see §1.2). If a link 404s, check the repo's `main` branch first — the SDK is under active development and files move.*
