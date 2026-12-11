# Muse on an Echo Dot 2nd Gen — Build Plan (rev 2)

**Repo:** `dsenginr/echo-assistant` (fork of `buddyh/dotdot` v0.1.1)
**Revised:** 2026-12-11. Replaces Muse's first draft (still in git history at commit `d7f67ca`).
**Status:** Plan only. No code written yet. The Dot is stock (still running Alexa).
**Goal:** Say "Hey Muse" (or press the Action button) to a 2nd-gen Echo Dot, and your own Muse answers in its own voice from the Dot's speaker. No Alexa, no Amazon cloud, no OpenAI, and no extra computer that has to stay on.

**Pinned sources (re-check before each milestone):**

| Source | Commit | Date |
|---|---|---|
| `facebookincubator/muse-gadget-sdk` | `32258a9ad96e25523be1d6b36817df13ce5606a6` | 2026-12-10 |
| `liamtw22/pmaports-biscuit` (Nura) | `c7f016650de22f0f759335d9f278936f65c12d54` | 2026-09-30 |
| this repo, base for the work | `0843701` (`main`) | 2026-12-11 |

---

## What changed from the first draft, and why

Every claim below was checked against the pinned SDK and Nura source, not against summaries.

| First draft said | This plan does | Why |
|---|---|---|
| Phase 0: prove stock `dotdot` with an OpenAI-compatible `modular-pipeline` round trip | **Dropped.** The Dot's audio path is proven with a local `loopback` backend (no cloud service at all), then with Muse itself | Your call. OpenAI adds nothing to a Muse build |
| Run the Muse client on an always-on Linux bridge host (Pi or mini PC) | **The Muse client runs on the Dot**, in the same `dotdot` process as the satellite | Muse does the speech recognition, the thinking and the voice in its cloud. The client is TLS + Noise + HTTP, nothing heavy. Meta's ESP32 gadgets run the same client on a microcontroller |
| "Muse doesn't speak gadget replies", so pick a TTS vendor (OpenAI `gpt-4o-mini-tts` etc.) | **Muse speaks its own replies.** Send the voice note with `output_modality: "voice"`, then fetch MP3 from `GET /api/voice/tts-stream?message_id=…` | `linux/src/musegadget/link_client.py` at the pinned commit (`send_voice`, `stream_tts`). The "doesn't speak" line is an old comment in the ESP32 dictation code |
| Spikes with the hey-muse Go tools and a Python graft before writing any Rust | **Offline proof**: golden byte vectors and the SDK's own fake Muse VM (it runs a real Noise responder) test the Rust client with no live server. Plus one optional 1–2 hour probe of server policy (P1) | The SDK ships the test doubles we need. The only things a live server must answer are policy questions |
| Borrow pairing from hey-muse or the Python SDK (Route A2) | **Native `dotdot muse pair` on the Dot over Bluetooth LE** | Nura's kernel patch 0089 records LE advertising working on the Dot, seen from a phone. The Dot can pair like any Muse gadget. A fallback is in M4 |
| Main chat or side chat: undecided | **Dedicated "Echo Dot" chat** (your call). `chat = "main"` stays available as a setting | The SDK's reply tracking is most reliable on a chat the gadget owns (`MuseTurn(owns_chat=True)`) |
| Realtime voice as a "stretch" | **Q&A turns ship first** (your call). Realtime voice calls are a full milestone (M8) | |
| Control stream `POST /link-control`, node id `homelink-…` | `POST /api/gadget/control` on the Gadget service (6). Node id `gadget-` + 6 hex digits | Both come from lux-watch's October snapshot. The pinned SDK uses the new forms |
| "The Noise nonce is big-endian, a deviation from the spec. Hand-roll it" | It is the Noise spec for AES-GCM (§12.4 of the Noise spec). The `snow` crate should interoperate as is | The conformance test in M2 settles it either way |
| "Hardware mute is a hard gate" | Mute is enforced in **software** by Nura (`biscuit-audio.py` switches the mic ADCs off and lights the LED), plus `dotdot`'s own gate | Nura's own source: "the privacy line does NOT gate the microphones on this board." Still a strong gate, but not a hardware cut-off |

## Decisions (2026-12-11)

1. **Runs on the Dot.** One `dotdot run` process does it all. Bridge-host mode stays possible for anyone who wants it; it is not needed.
2. **The Dot is stock**, so the plan includes the unlock, backup and Nura install (H1).
3. **Q&A turns first**, realtime voice calls second.
4. **Dedicated Dot chat** in Muse.
5. **No OpenAI anywhere.** Muse's own voice. A third-party or local voice only if Meta refuses both Muse voice paths, and only with your sign-off.
6. **Native pairing** in `dotdot`, no Go or Python tools in the finished product.

---

## 1. Facts this plan rests on

### 1.1 Muse Gadget SDK (pinned commit)

The Python Linux client (`linux/src/musegadget/`, about 12,800 lines) is the reference for the Rust port. About 7,000 of those lines are in scope (Appendix B).

**Connection, all the time (not just during a question):**
- `GET {api_url_v2 or https://api.muse.ai}/fetch_vms` with `Authorization: Bearer <device access_token>`, `X-API-Version: 1.0.0`, 15 s timeout. Choose the VM: `preferred_vm_id` from pairing if listed, else `default: true`, else the first (`service.select_vm`).
- `wss://{noise_host}/v1/noise?vm_id={vm_id}` with `Authorization: Bearer <vm_auth_token>`. A 401 or 403 means fetch the VMs again, not retry the same bearer. WebSocket ping every 20 s.
- Noise `Noise_XX_25519_AESGCM_SHA256`: empty payloads, a fresh static key per handshake, 20 s timeout.
- Inside Noise: protobuf `NoiseTransportFrame` chunks (≤65,489 B each, ≤256 chunks, ≤16 MiB, 60 s reassembly TTL), then a service envelope (`ServiceRequest`/`ServiceResponse`/`ServiceFrame`, `ApplicationRequest`/`ApplicationResponse`, `BodyChunk`, `Reset`). Client stream ids count up from 1. There is no `.proto` file: `noise/_proto.py` and `noise/envelope.py` are the schema.
- Control stream: `POST /api/gadget/control` on service `gadget` (6), body left open. JSON messages both ways, each prefixed with a little-endian u32 length. Zero length is a keepalive. At most 256 KiB per device message, 4 MiB inbound. The device sends `link.register`, then a `link.result` for each `link.invoke` (at most 4 running at once). `link.unpaired` or `node.unpaired` means Muse removed the device: delete the pairing.
- `link.register` params: `node_id`, `display_name`, `platform: "linux"`, `version`, `device_family: "gadget"`, `model_id` (`[a-z0-9-]{1,64}`, not starting `muse-` or `esp-link`), `metadata.model_name`, `is_wakeup_supported: false`, `commands_v2`. `device.guide` (at most 4,096 bytes of Markdown, per `protocols/DEVICE.md`) is answered locally.
- Every other request goes to service `daemon`.
- Device token lives about 4 h. Rotate at 3 h: `POST {root}/device_token/refresh`, `Authorization: Bearer hatch_refresh:<raw refresh token>` (strip any prefix the token already has; never present the access token), body `{"device_id": <node_id>, "sdk_token": <mgst_…>}`. A 401 means the pairing was revoked. Reconnect backoff 2 s → 60 s, at least 15 s after an auth failure, reset after 30 s healthy.

**One Q&A turn in Muse's voice:**
- Keep `POST /chat/subscribe` open with `{"session_id": <Dot chat id>}` (NDJSON events). A 404 means the chat doesn't exist yet; the first message creates it, then subscribe.
- `POST /chat/stream` with `{"message": "", "device_id": <node_id>, "session_id": <Dot chat id>, "output_modality": "voice", "device": "mcu-wearable", "items": [{"type": "file", "mime_type": "audio/wav", "filename": "voice_note.wav", "data_base64": …}]}`. WAV at most 2 MiB (about 65 s of 16 kHz mono). Headers `Content-Type: application/json`, `x-request-id: <uuid4>`, `x-app-id` (the SDK sends `musegadget`). 60 s timeout. The acknowledgement carries `message_id`, `session_id` and `is_thread: true`.
- Follow the reply with a port of `muse_turn.MuseTurn(owns_chat=True, replay_scope=…)`: events `delta.message_start`, `delta.text_append`, `delta.message_done`, `message.assistant`, `agent.status`, `task.status`, deduplicated by `seq`. *Complete* = every reply done and (task finished or 3 s quiet). *Settled* = task finished and a 1 s grace period passed.
- For each reply message: `GET /api/voice/tts-stream?message_id=…` (fall back to `/voice/tts-stream` on 404), `Accept: audio/mpeg`, at most 8 MiB. That is MP3 in Muse's voice.
- `device: "mcu-wearable"` asks Muse for short plain sentences, for that request only.

**Realtime voice call (M8):** `POST /voice/realtime?call_id=…` (NDJSON stream), `hatch.voice.call.start`, `input_audio_buffer.append` with PCM16LE mono 24 kHz in 960-sample frames, PCM audio deltas back, `end_call_stop` capability offer, `POST /voice/end-call` at the end. 45 s idle and 300 s overall limits. **The server must admit the device**; a client can't bypass that. Vectors: `linux/tests/vectors/realtime_voice.json`.

**Pairing (M4):** BLE GATT service `7fdd3d1c-38ea-46cf-8b46-314ecf5f240c`, RX `4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01` (write), TX `d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c` (notify). Chunk framing `0xFE | index | total | fragment`, at most 160 B per packet, 50 ms apart. Pairing v5: P-256 ECDH, HKDF-SHA256, AES-256-GCM records with strictly sequential counters, community mode (`pairing_auth: "none"`, policy `confirm_app`), `get_device_info` reports `model: "hatch_link"`. `provision_v2` delivers `access_token`, `refresh_token`, `token_type: "device"`, `username`, `api_url_v2`, `noise_host` and an optional `preferred_vm_id`; the device checks them with `fetch_vms` before saving. `pairing_confirmed` carries the SDK token. Identity is a random locally administered MAC kept across unpairing; BLE name `MuseGadget` + its last 6 hex digits (no hyphen); node id `gadget-` + the same 6. Setup window 10 minutes. BlueZ needs `[GATT] ExchangeMTU = 256`. Vectors: `linux/tests/vectors/link_pairing_v5.json`.

**Meta's "Hey Muse" detector:** `libmuse_wakeword.so`, about 170 KB, builds for aarch64, takes 16 kHz audio, C API `ww_runner_create`/`feed`/`reset`/`destroy`, sensitivity low/default/high. Measured on synthetic voices only: about 0.4 false wakes per hour and 74% caught at default.

### 1.2 `dotdot` (this repo)

- `VoiceBackend` trait in `src/backends/mod.rs` is the extension point. `modular.rs` already has what the Muse backend reuses: `UtteranceVad`, `wrap_pcm_as_wav`, the resampler and paced 20 ms downlink frames.
- The bridge server's idle watchdog (90 s) counts audio louder than RMS 150 and the Speaking state as activity. A backend can end a session itself by sending `State Idle`.
- The satellite opens the microphone (`call.sock`) only after a local button press or on-device wake word, and closes it on Idle. The ring maps Idle/Connecting/Listening/Speaking/Error to Nura animations; `act_thinking` exists but only Connecting uses it.
- `dotdot deploy` downloads the Dot binary from **`buddyh/dotdot`** releases. That has to point at this fork.
- The aarch64 musl build runs in an Alpine 3.21 container (dynamic musl). C libraries such as libdbus are one `apk add` away there, and present on Nura at runtime.
- The Dot has 468 MB RAM. The satellite service is pinned to CPUs 1–3.

### 1.3 Nura on the Dot

- Bluetooth works (A2DP speaker, casting, HFP calls). LE advertising works (patch `0089`). **A BLE GATT server has not been tried yet.**
- **The clock resets to 2010-01-01 after power loss** until chrony syncs, and TLS fails until then.
- Wi-Fi and Bluetooth share one radio; 2.4 GHz Wi-Fi collapses during Bluetooth audio. Only matters during pairing; prefer 5 GHz.
- Nura has its own optional voice app (microWakeWord + Home Assistant). **It must stay off** or it competes for the microphones.
- The microphone front end does beamforming and echo cancellation (matters for interrupting Muse in M8).
- Volume: write `volume N` to `/run/biscuit-audio/control`, read `/run/biscuit-audio/volume` (0–100). Stock sounds play through `/usr/bin/biscuit-earcon <name>`.

---

## 2. Target architecture

```
Echo Dot 2nd gen (Nura)  —  one process, `dotdot run` (OpenRC service: dotdot)

  satellite (existing code)              bridge core (in-process, 127.0.0.1 only)
  ─────────────────────────              ────────────────────────────────────────
  Action button / wake word ── trigger ─▶ call state + watchdog
  mic hub call.sock ── 16 kHz PCM ──────▶ MuseBackend
  speaker (PipeWire) ◀── 16 kHz PCM ──── │  VAD → WAV voice note
  LED ring ◀── state (+ new Thinking)    │  MuseTurn follows the reply
  mute (Nura software gate + ours)       │  MP3 → 16 kHz → paced frames
                                         └──────────────┬───────────────────────
  Muse link (always connected, independent of calls)    │
  fetch_vms · token rotation · Noise XX · control stream · link.register
  commands (stop, volume, timers, alarms, device.guide)
  /chat/subscribe (Dot chat) · /chat/stream · /api/voice/tts-stream
                                         │
                                         │ TLS (wss + https) over Wi-Fi
                                         ▼
                          Muse cloud: api.muse.ai and your Muse VM

Phone: Muse app — pairs once over Bluetooth with the Dot; shows the "Echo Dot" chat
```

Design rules:

1. **One binary, one process, one service on the Dot.** `dotdot run` starts the bridge on 127.0.0.1 with a random per-boot token and connects the satellite to it. The existing satellite↔bridge WebSocket protocol stays as an internal seam, so the current code is reused as is, and `dotdot bridge` on another machine still works with `backend = "muse"`.
2. **The Muse link is persistent.** It connects at boot, stays registered, rotates tokens and serves `link.invoke`. A question reuses the open session; there is no handshake per question.
3. **The microphone stays closed unless a local trigger opened it.** That invariant doesn't change. Muse commands can't open the microphone or change mute.
4. **Port the SDK; don't reinvent it.** Each Rust module names the SDK file it ports and the pinned commit. Constants are copied from source and checked against the SDK's own vectors and fake VM.
5. **Muse's reach on the Dot is an explicit allowlist** (§7). No shell, no files.
6. **Fail visibly.** Error ring, error sound, and a log line that names the step that failed. Never stay stuck in Listening or Thinking.

## 3. What using it feels like (Q&A mode)

| Moment | Ring | Sound | Rule |
|---|---|---|---|
| "Hey Muse" or button | listening | stock wake sound | |
| Nothing said within 6 s | off | — | false-wake guard: session ends |
| You talk | listening | — | VAD: RMS 450, 900 ms of trailing silence, 30 s cap |
| Uploading, Muse working | **thinking** (new state) | — | Muse's `agent.status` events keep the turn alive |
| Still working after 20 s | thinking | soft "still working" sound | |
| First reply message finishes | speaking | Muse's voice | Speech starts as each message finishes, not after the whole turn |
| Answer done | listening | — | 5 s follow-up window: talk again to continue in the same chat |
| Follow-up window empty | off | — | session ends |
| Button during thinking or speaking | off | — | cancel: reset the TTS stream, stop playback, drop the turn's late events |
| Error or Muse unreachable | error | error sound | the log names the failed step |
| No answer after 90 s | off | "check your phone" sound | the answer still lands in the Dot chat on your phone |

All timings are config settings (Appendix A). The new `Thinking` session state maps to `act_thinking` on the ring, counts as active for the microphone and as activity for the idle watchdog. The satellite and backend ship in the same binary, so there is no version skew.

---

## 4. Milestones

Two tracks run in parallel: **hardware (H)** and **software (M)**. They meet at First Light in M5. Sizes: S ≈ 1–2 focused days, M ≈ 3–4, L ≈ 5+.

### Before you start (you, about 30 minutes)

- [ ] Muse app: Settings > Devices > Developer mode > **Allow community devices**.
- [ ] Create an SDK token at <https://gadgets.muse.ai> (Account > SDK tokens) and read the Gadget SDK Terms. The token (`mgst_…`) goes only into the Dot's `.env` (mode 600). Never in git, chat, screenshots or TOML.
- [ ] Optional: a spare 2nd-gen Dot (cheap used), so a bad flash costs nothing that matters.
- [ ] A micro-USB **data** cable, and a computer for flashing. The XDA guide recommends Linux; a live USB is enough.

### H1 — Unlock, back up, install Nura (one careful evening; the only step that can brick the Dot)

Read `installer/INSTALL.md` in `liamtw22/pmaports-biscuit` and the amonet-biscuit v2 XDA thread in full before plugging anything in.

1. Confirm the model: RS03QR on the base (codename `biscuit`). Dot 3rd gen and later are not supported.
2. Download the four release zips and check them against the release's `SHA256SUMS`.
3. Unlock with amonet-biscuit v2: hold Action while plugging in power (green light), run `fastbrick.sh`, wait for `Exploit most likely successful!` and TWRP (white light).
4. Flash Fire OS 6 **twice** (once per slot). Tested build: `update-kindle-biscuit_puffin-NS6574_user_7623_0013121734532.bin` (6.5.7.4, SHA256 `64ab6d2dd85f8093abdd62c275d229c7e9fdd68e4d46892b48bdbd1d100d46d8`). Don't skip it: Nura takes the Wi-Fi, Bluetooth and microphone firmware and the speaker curve from it. **Keep Fire OS off Wi-Fi** (an Amazon update can re-lock the bootloader).
5. Back up: `adb push amazon-biscuit-backup.zip /tmp/` then `adb shell twrp install /tmp/amazon-biscuit-backup.zip`. Pull `biscuit-backup` off the Dot to **two** places, then `adb shell touch /sdcard/biscuit-backup/<serial>/COPIED`. The install refuses to run without `COPIED`, and this backup holds factory calibration that exists nowhere else.
6. Install: push `pmos-amazon-biscuit-vX.Y.zip` to **`/tmp`** (not `/sdcard`), `twrp install`, about 5 minutes, don't unplug.
7. Set up: join the `biscuit-XXXX` Wi-Fi, open `http://192.168.4.1/`, create your account (the pre-setup login `user`/`147147` must not survive). Prefer a **5 GHz** network. Give the Dot a DHCP reservation.
8. In the settings page (`http://<name>.local:8080`): leave the optional **voice assistant app off**. Add your SSH key and disable password login.
9. **Gate:** Nura boots, plays sound, ring and buttons respond, and the Dot is back on Wi-Fi after a reboot and after a power pull. If it bricks or boot-loops, recover with the backup and the restore zips; don't continue on a sick Dot.

### M1 — Repo groundwork (S)

- Point `dotdot deploy` (`src/bridge/deploy.rs`) at this fork's releases. Make the fork's `release.yml` publish the aarch64 musl build.
- **`dotdot run`**: bridge on 127.0.0.1 plus satellite in one process, with an ephemeral token. New OpenRC service `dotdot` (keep `dotdot-satellite` for bridge-host mode). Teach `deploy` to ship the full config, not only the `[satellite]` section.
- **`loopback` debug backend**: each utterance is played back to you. Proves the Dot's audio path with no cloud service.
- **`SessionState::Thinking`** end to end: protocol, ring (`act_thinking`), watchdog activity.
- `NOTICE` file for Apache-2.0 code ported from the SDK, and the header convention for ported files.
- `docs/MUSE.md` skeleton with the pinned SDK commit. A `MUSE_SDK_COMMIT` constant that the vector tests check.

### H2 — Bring up `dotdot` on the Dot with no cloud at all (half a day; needs H1 + M1)

1. `dotdot deploy`, then `dotdot satellite check` on the Dot.
2. `backend = "loopback"`: press Action, say a sentence, hear it played back. Confirms the mic hub, VAD, speaker, ring, button, mute, PipeWire and CPU pinning.
3. Wake word: sherpa-onnx with `wake_word_phrase = "hey muse"` (config only). Start a false-wake log (Appendix C).
4. Record: the stock earcon names to use (wake, thinking, error), the volume control path, CPU and RAM use with the wake word running.
5. Leave it idle for an hour: **zero uplink frames**.
6. **Gate:** loopback works from the button and the wake word; mute keeps the mic shut; everything survives a reboot. Any later failure is then a Muse problem, not an audio problem.

### M2 — Muse protocol core, proven offline (L)

New module tree `src/muse/` (Appendix B maps each file to its SDK source):
- `proto.rs` (protobuf varint codec), `framing.rs` (chunking and reassembly), `envelope.rs` (service envelope), `noise.rs` (Noise XX initiator, hand-rolled on `x25519-dalek` + `aes-gcm` + `hmac`/`sha2`; done in M2 instead of `snow` to keep the dependency small and match the SDK's checks exactly, and it passes the SDK vectors and conformance), `transport.rs` (stream multiplexing, buffered requests, streaming request and response bodies, resets), NDJSON and length-prefixed control framing.
- **Golden vectors:** `tools/muse-vectors/` is a small script that runs against a checkout of the pinned SDK and writes JSON vectors to `tests/vectors/muse/`: protobuf frames, envelope encodings, chunk splits, and a Noise handshake transcript with fixed keys. Rust unit tests check byte equality.
- **Conformance harness:** `tools/muse-fakevm/` runs the SDK's own fake VM (built on its `NoiseXXResponder`, from `linux/tests/test_link_client.py` and `test_streaming.py`) as a local WebSocket server. A Rust integration test connects, does the handshake, opens the control stream, registers, sends a chat request, holds a subscribe stream and resets a stream. It runs as a separate CI job (Python + pinned SDK checkout), so the default `cargo test` needs nothing extra.
- **Gate:** every vector byte-equal and conformance green. No live Muse attempt before this.

### M3 — Muse link service (M)

- `api.rs`: `fetch_vms`, token refresh, VM selection, the SDK's same-origin redirect rule, User-Agent `dotdot/<version>`.
- `state.rs`: `identity.json`, `pairing.json` (same field names as the SDK, so a pairing made by Meta's own tool can be imported when debugging) and `dot.json` (the Dot chat id, a UUID v4 created once). Directory 700, files 600, atomic write + fsync + rename.
- `service.rs`: connect loop, backoff, token rotation at 3 h, the outcomes (closed, auth rejected, forbidden, unpaired), and a **clock gate**: don't connect while the clock reads earlier than 2026; log that once.
- `link.rs`: register, invoke dispatch, `device.guide`, the Muse's name (`GET /api/gadget/me`), chat, subscribe, TTS.
- `turn.rs`: port of `MuseTurn` and `ReplayScope`, with the SDK's `tests/test_muse_turn.py` cases ported as table tests.
- CLI: `dotdot muse status | unpair | ask "<text>" | ask --wav question.wav --out reply.mp3` (the last one is a whole voice turn without the mic, for debugging).
- **Gate:** conformance covers token rotation, reconnect, unpaired and invoke.

### M4 — Native pairing over Bluetooth (L, can start alongside M3)

- `pairing/crypto.rs` (v5, with `p256`, `hkdf`, `aes-gcm`, `sha2`), `pairing/framing.rs`, `pairing/setup.rs` (`get_device_info`, hello, encrypted records, client-finished, `wifi_scan` reporting the network the Dot is already on, `provision_v2` → verify with `fetch_vms` → save, unpair), `pairing/gatt.rs` (BlueZ over D-Bus with `zbus`: the GATT app, plus an LE advertisement with manufacturer data `0xFFFF` as the paired flag).
- `dotdot muse pair [--force]`: opens a 10-minute window, prints the BLE name, shows a pairing animation on the ring, ends on success or timeout.
- BlueZ MTU: `dotdot satellite check` reports whether `/etc/bluetooth/main.conf` has `[GATT] ExchangeMTU = 256`. Nura manages that file, so changing it is a step you approve, not something deploy does silently.
- Tests: `link_pairing_v5.json` vectors; the setup-command state machine against a fake transport.
- **Fallback** if the Dot's GATT server won't cooperate: run the same `dotdot muse pair` (x86_64 build) on any Linux machine with Bluetooth, and `dotdot deploy` copies `identity.json` and `pairing.json` to the Dot. The device token isn't tied to the radio.
- **Gate:** vectors pass and the Muse app pairs with the Dot (or with the fallback machine).
- **Status:** code complete. `dotdot muse pair [--force] [--window SECS]` (ring animations and earcons, clean Ctrl-C/SIGTERM, waits for a late `hci0`), `dotdot deploy --muse-state DIR` for the fallback, and an end-to-end test over a fake BlueZ. What remains is the gate itself on real hardware (a phone pairing with the Dot, the MTU, the ring); see `docs/MUSE.md`. `/var/lib/dotdot` is not persisted across a Nura reflash, so pair again after one.

### M5 — Q&A turns in Muse's voice → **First Light** (M; needs M3, M4, H2)

- `src/backends/muse.rs`: the `VoiceBackend`, with the §3 state machine. Reuses `UtteranceVad` and `wrap_pcm_as_wav`.
- MP3 decode with `symphonia` (pure Rust), and a windowed-sinc resampler to 16 kHz (the current linear one aliases from 44.1 kHz). Paced downlink as in `modular.rs`. A per-message TTS queue. Cancel = stream reset.
- `[backends.muse]` config (Appendix A), `config.example.toml`, and its parse test.
- First Light, on the Dot, in order: `dotdot muse pair` → `dotdot muse status` shows "registered" → `dotdot muse ask "hello"` (text) → `ask --wav` → a full spoken turn from the Action button → from "Hey Muse".
- **If the server refuses `tts-stream` for gadget tokens (U1):** make M8 (realtime calls, also Muse's voice) the main path. Local or third-party TTS only if both are refused, and only with your sign-off.
- **Gate:** acceptance tests A1–A6 (§6).

### M6 — Things Muse can do on the Dot (S–M)

A small allowlist, each backed by real local code. A timer Muse claims to have set but didn't is worse than no timer.
- `dot.stop` (stop speaking or ringing), `dot.get_volume` / `dot.set_volume` (Nura's audio control), `dot.timer_start` / `dot.timer_list` / `dot.timer_cancel` (survive reboots, ring plus stock alarm sound, Action button silences), `dot.alarm_set` / `dot.alarm_list` / `dot.alarm_delete` (need a sane clock), and `device.guide`.
- The guide tells Muse the facts: a speaker and microphone with no screen; 12-LED ring; Action, volume and mute buttons; mute can't be overridden; replies are spoken aloud, so keep them short.
- The `dot.` prefix avoids Amazon's "echo" trademark. Names are final in M3.
- Works whether or not a question is in progress, so "set a 10-minute timer on the Dot" from the Muse app on your phone works too.
- **Gate:** every command works from the app and by voice; Muse can't do anything outside the list.

### M7 — "Hey Muse" wake word (S–M; can start right after H2)

1. sherpa-onnx with the phrase "hey muse" (already running from H2). Tune threshold and score from the false-wake log.
2. Meta's trained model: build `libmuse_wakeword.so` for aarch64 musl in the same Alpine container as the release build. Add `wake_word_engine = "muse"`, loaded with `libloading` the way `wakeword.rs` loads sherpa-onnx. Check the model's attribution and licence (`esp32/components/muse_wakeword/models/ATTRIBUTION.md`) before shipping the `.so` in releases; otherwise build it on deploy.
3. Pre-roll: the wake worker keeps the last second of `assistant.sock` audio and hands it to the uplink after a detection, so "Hey Muse, what time is it" in one breath works. Pre-roll is only ever sent after a local detection.
4. **Gate:** whichever engine does better in your house: at least 9/10 caught in a quiet room, at most one false wake a day.

### M8 — Realtime voice calls (L)

- Port `voice_call.py` and `voice_gate.py` (about 1,150 lines) to `src/muse/voice_call.rs`, checked against `realtime_voice.json`.
- Mic 16 → 24 kHz, Muse audio 24 → 16 kHz, 960-sample frames. Half-duplex first; full duplex (interrupting Muse) if Nura's echo cancellation on `call.sock` is good enough (measure it).
- `mode = "realtime"` in config. Whether the call's `thread_id` can be the Dot chat is open (U5).
- If P1 shows the server doesn't admit community devices to realtime calls, M8 waits.
- **Gate:** the M5 acceptance tests plus interrupting Muse mid-answer.

### M9 — Hardening, docs, release (S)

- Soak and failure drills: A7–A11 in §6.
- Docs: README (a Muse section), `docs/MUSE.md` (setup, pairing, troubleshooting), `docs/SECURITY.md` (Muse tokens on the Dot), `CONTRIBUTING.md` (new dependencies, the vector and conformance jobs).
- Release `v0.2.0` from the fork.
- Offer the generic pieces (loopback backend, Thinking state, `dotdot run`) upstream to `buddyh/dotdot`.

### P1 — Optional server-policy probe (about 1–2 hours, any time after you have an SDK token)

Two questions only a live server can answer, which decide M5's and M8's path: does Muse serve `tts-stream` to community gadgets (U1), and does it admit them to realtime calls (U2)?
- On any Linux machine with Bluetooth (the live USB used for flashing works), read and run Meta's `linux/install.sh`, pair it as a throwaway gadget, then run a short script (kept in `docs/MUSE.md`) that calls `send_voice(..., output_modality="voice")` and `stream_tts`, plus `musegadget voice-call --in-wav q.wav --out-wav r.wav`.
- Afterwards remove the throwaway device in the Muse app and run `install.sh --uninstall --purge`.
- Skipping it is fine. First Light answers the same questions; the only cost is that M5's voice path might change late.

---

## 5. Order and rough effort

| Item | Needs | Size | Focused days (rough) |
|---|---|---|---|
| H1 Nura install | — | one evening | 0.5 |
| M1 groundwork | — | S | 1–2 |
| H2 bring-up | H1, M1 | — | 0.5 |
| M2 protocol core | M1 | L | 4–6 |
| M3 link service | M2 | M | 3–4 |
| M4 pairing | M2 (crypto can start earlier) | L | 3–5 |
| M5 Q&A turns, First Light | M3, M4, H2 | M | 2–3 |
| M6 commands | M5 | S–M | 2–3 |
| M7 wake word | H2 | S–M | 1–3 |
| M8 realtime calls | M5 | L | 5–8 |
| M9 hardening and release | all | S | 2 |

- **Critical path:** M1 → M2 → M3 + M4 → M5. Hardware (H1, H2), wake word (M7) and the probe (P1) run beside it.
- **A Q&A Muse Dot you can use daily:** about 2½–3½ weeks of focused work. **Everything, including realtime calls:** about 4–6 weeks.
- About 7,000 lines of Python are in scope, which should come out as roughly 5,000–7,000 lines of Rust plus tests. These are estimates, not promises. M2's conformance results are what turn the range into a number.

## 6. Acceptance tests

| # | Test | Pass |
|---|---|---|
| A1 | 10 real questions from the button | Muse answers in its voice. Median from end of speech to first audio ≤ 8 s, 90th percentile ≤ 15 s (hey-muse measured 7–11 s to the *end* of the answer on a Show 5) |
| A2 | A follow-up question in the 5 s window | Muse uses the earlier question's context |
| A3 | "Hey Muse" ×10 quiet, ×10 with TV or talking | ≥ 9/10 quiet; misses and false wakes logged |
| A4 | Mute during a turn and while idle | Zero uplink frames, red LED, ring doesn't override it |
| A5 | Button during thinking and during speaking | Stops cleanly; the next turn works |
| A6 | Wi-Fi off mid-turn; Muse unreachable | Error sound within 10 s; recovers by itself when the network returns |
| A7 | 72 h soak | Still answers; token rotated at least 20 times; no reconnect storm (≤ 1 connect a minute sustained); memory flat |
| A8 | Pull the power | Comes back, waits for the clock, reconnects without re-pairing |
| A9 | Remove the Dot in the Muse app | Dot logs it, deletes the pairing, ring shows "needs pairing"; `dotdot muse pair` recovers |
| A10 | Every allowlisted command, from the app and by voice | Each does the real thing; nothing outside the list works |
| A11 | One idle hour | Zero uplink frames; the Muse link carries no audio |

## 7. Security and privacy

- **Secrets on the Dot.** `/var/lib/dotdot/muse/` (700, root): `identity.json`, `pairing.json` (device tokens) and `dot.json`, all 600. `MUSE_SDK_TOKEN` in `/var/lib/dotdot/.env` (600), needed for pairing and every token refresh. Never in TOML, git, logs or command-line arguments; deploy streams secrets over SSH stdin, as it does today.
- **If the Dot is lost or sold:** remove it in the Muse app (that revokes its device tokens) and rotate the SDK token at gadgets.muse.ai. Before selling it, `dotdot muse unpair` and wipe `/var/lib/dotdot`.
- **No network exposure.** In `dotdot run` the bridge listens on 127.0.0.1 only with a per-boot token; `dotdot` opens no LAN port. SSH keys only, Nura's default password gone at setup.
- **Muse's reach** is the M6 allowlist and nothing else: no shell, no file access. Commands can't open the microphone or change mute. The device guide and display name hold no secrets.
- **Microphone.** Opens only after a local trigger; mute is enforced by Nura in software (mic ADCs off) and by `dotdot`. Test it (A4, A11).
- **Pairing.** Community pairing has no protection against an active man-in-the-middle. Pair at home, in the 10-minute window you opened yourself.
- **TLS.** rustls with built-in Mozilla roots; no verification bypass; the clock gate stops a 2010 clock from turning into confusing TLS errors.
- **Logs.** Never tokens, audio, transcripts or reply text at info level. Debug text logging is opt-in and stays on the Dot (tmpfs).
- **Said out loud.** Whatever Muse says is audible in the room. The dedicated chat keeps Dot traffic out of your main chat, but Muse's memory spans chats, so it can still mention personal things when asked. Decide where the Dot lives with that in mind.
- **Licences.** SDK code is Apache-2.0: ported files keep its notice and are listed in `NOTICE`. The SDK token comes with Meta's Gadget SDK Terms.

## 8. Unknowns

**Closed by the SDK and Nura review (2026-12-11):**
- C1 Muse can speak gadget replies itself (voice output mode + `tts-stream`). Whether it will for a community gadget is U1.
- C2 Control stream is `/api/gadget/control` on the Gadget service.
- C3 Node id is `gadget-` + 6 hex digits, stored with the pairing.
- C4 The Noise nonce is standard (confirmed in M2; the hand-rolled `noise.rs` interoperates with the SDK).
- C5 The Dot's Bluetooth can advertise over LE.
- C6 No bridge host needed.
- C7 Nura's volume control and earcon tool (§1.3).

**Open:**

| # | Question | Answered in | If the answer is bad |
|---|---|---|---|
| U1 | Does Muse serve `tts-stream` to community gadget tokens? | P1 or First Light | Realtime calls (M8) become the main path |
| U2 | Are community gadgets admitted to realtime calls? | P1 | M8 waits; Q&A only |
| U3 | Does a BlueZ GATT server work on Nura next to its own Bluetooth features, and with the MTU setting? | M4 | Pair on another Linux machine and deploy the files |
| U4 | Does `device: "mcu-wearable"` give good spoken answers, without dropping speech it thinks isn't for it? | M5 | Turn the hint off (config) |
| U5 | Can a realtime call's `thread_id` be the Dot chat? | M8 | Calls go to a call thread; Q&A stays in the Dot chat |
| U6 | MP3 sample rate and bitrate from `tts-stream` | M5 | Only affects resampler settings |
| U7 | Is Nura's echo cancellation good enough to interrupt Muse? | M8 | Half-duplex only |
| U8 | CPU and RAM headroom with wake word, link and MP3 decode all running | H2, M5 | Drop sherpa threads to 1, or use Meta's lighter detector |
| U9 | "Hey Muse" reliability in your house | M7 | Button only, or raise the threshold |
| U10 | SDK protocol changes after the pinned commit | Every SDK bump | Re-run vectors and conformance; fixes stay inside `src/muse/` |
| U11 | Is `buddyh/dotdot` maintained? | Ongoing | The fork maintains itself |

## 9. Risks, ranked

1. **Server policy** (U1, U2) is Meta's, not ours. *Mitigation:* the P1 probe early; two independent Muse-voice paths.
2. **Bricking the Dot in H1.** *Mitigation:* the careful steps, the backup in two places, a spare Dot.
3. **One wrong byte in the port fails silently** against the live server. *Mitigation:* vectors and the SDK's own fake VM before any live attempt; logs that name the failed step.
4. **Bluetooth on Nura** for pairing. *Mitigation:* the fallback pairing machine.
5. **Protocol drift** in a fast-moving SDK. *Mitigation:* pinned commit, Muse code isolated in `src/muse/`, a CI vector job, watching the SDK repo.
6. **Nura is experimental** (release-candidate kernel, two units tested). *Mitigation:* the H2 loopback gate separates audio problems from Muse problems.
7. **Latency expectations.** Expect 5–15 s, not Alexa speed. *Mitigation:* the Thinking ring and per-message speech start; realtime calls in M8.
8. **Clock after power loss.** *Mitigation:* the clock gate and test A8.

## 10. Definition of done

**v1 (through M7):**
- [ ] The Dot runs Nura, backed up in two places, with the voice app off.
- [ ] `dotdot` with the Muse backend is merged to `main`; `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and the conformance job are green; no secrets in the diff.
- [ ] "Hey Muse" and the Action button both get answers from your own Muse, in Muse's voice, in the Dot chat, with follow-ups.
- [ ] A1–A11 pass and are recorded in the test log.
- [ ] Docs updated; release `v0.2.0` published from the fork.

**v2:** M8 realtime calls pass the M5 tests plus interrupting Muse.

---

## Appendix A — Config sketch (Dot, `config.local.toml`)

```toml
[bridge]
backend = "muse"          # "muse" | "loopback" | the existing two
host = "127.0.0.1"        # `dotdot run` forces loopback anyway

[backends.muse]
mode = "turns"            # "turns" (Q&A) | "realtime" (M8)
state_dir = "/var/lib/dotdot/muse"
sdk_token_env = "MUSE_SDK_TOKEN"   # value lives in .env only
chat = "dedicated"        # "dedicated" | "main"
display_name = "Echo Dot"
model_id = "dotdot-echo-dot-2"      # final name chosen in M3
model_name = "Echo Dot (2nd gen) running dotdot"
spoken_hint = "mcu-wearable"        # "" to turn the short-answer hint off
guide_path = ""                     # optional custom device.guide; built-in by default
vad_rms_threshold = 450.0
vad_silence_ms = 900
max_utterance_sec = 30.0
no_speech_timeout_sec = 6.0
follow_up_sec = 5.0
still_working_after_sec = 20.0
max_turn_sec = 90.0
commands = ["dot.stop", "dot.get_volume", "dot.set_volume",
            "dot.timer_start", "dot.timer_list", "dot.timer_cancel"]

[satellite]
enable_wake_word = true
wake_word_engine = "sherpa"         # "sherpa" | "muse" (M7)
wake_word_phrase = "hey muse"       # sherpa only
```

## Appendix B — SDK file → Rust module map

| SDK file (pinned commit) | Python lines | Rust module | Milestone |
|---|---|---|---|
| `noise/_proto.py` | 189 | `src/muse/proto.rs` | M2 |
| `noise/framing.py` | 236 | `src/muse/framing.rs` | M2 |
| `noise/envelope.py` | 480 | `src/muse/envelope.rs` | M2 |
| `noise/noise_xx.py` | 599 | `src/muse/noise.rs` (hand-rolled) | M2 |
| `noise/transport.py`, `streaming.py` | 506 | `src/muse/transport.rs` | M2 |
| `link_client.py` (connection, requests, streams; no link semantics) | — | `src/muse/connection.rs` | M2 |
| `link_client.py` | 1,156 | `src/muse/link.rs` | M3 |
| `muse_api.py`, `server_hosts.py`, `tls.py` | 550 | `src/muse/api.rs` | M3 |
| `service.py` (minus its local socket) | ~400 of 790 | `src/muse/service.rs` (connect loop), `src/muse/ask.rs` (`send_and_wait`) | M3 |
| `cli.py` (`info`, `unpair`, `send-user-msg`) | ~150 | `src/muse/cli.rs` | M3 |
| `identity.py`, `config.py` | 347 | `src/muse/state.rs` | M3 |
| `muse_turn.py` | 470 | `src/muse/turn.rs` | M3 |
| `device_guide.py`, `protocols/DEVICE.md` | 49 | `src/muse/commands.rs` | M3, M6 |
| `pairing.py` | 490 | `src/muse/ble/crypto.rs` (`p256`, `hkdf`; done) | M4 |
| `ble_setup.py`, `pair.py`, `network.py` (setup's connectivity checks only) | 541 | `src/muse/ble/setup.rs` (done) | M4 |
| `ble_framing.py` | 83 | `src/muse/ble/framing.rs` (done) | M4 |
| `ble_server.py` | 348 | `src/muse/ble/gatt.rs` (`zbus`, pure Rust; `bluer` needs the C libdbus; done) | M4 |
| ESP32 `muse_chat_session.cpp` (per-message TTS queue), `muse_chat_link.c` (voice note) | reference | `src/backends/muse.rs` | M5 |
| `voice_call.py`, `voice_gate.py` | 1,155 | `src/muse/voice_call.rs` | M8 |
| `wakeword.py` (C API only) | 271 | `src/satellite/wakeword.rs` (`muse` engine) | M7 |

New crates to evaluate (pin versions; check each against vectors): `p256`, `hkdf`, `aes-gcm`, `sha2`, `bluer` (needs libdbus: `apk add dbus-dev` in the Alpine build), `symphonia` (MP3 only), `uuid`. Reuse what `dotdot` already has: `tokio`, `tokio-tungstenite`, `reqwest` (rustls), `serde_json`, `base64`, `subtle`, `rand`.

Not ported: `executor.py`, `fileops.py`, `commands.py` (shell and file access, deliberately excluded), `video_call.py`, `voice_video.py`, `rtc/` (no screen), `terminal_chat*.py`, `reaper.py`, the local socket half of `service.py`.

## Appendix C — Test log template

| Date | Item | Test | Result | Time (s) | Notes |
|---|---|---|---|---|---|
| | H2 | Loopback from button | | | |
| | H2 | Loopback from "hey muse" (sherpa) | | | |
| | H2 | Idle hour: uplink frames | | | must be 0 |
| | H2 | CPU / RAM with wake word | | | |
| | P1 | `tts-stream` for a community gadget | | | status code |
| | P1 | Realtime call admitted? | | | |
| | M5 | First Light: text, WAV, button, wake word | | | |
| | M5 | A1 ×10 | | | median / p90 |
| | M7 | False wakes per day, per engine | | | |
| | M9 | A7 72 h soak | | | rotations, reconnects, RSS |
| | M9 | A8 power pull, A9 unpair drill | | | |

## Appendix D — Corrections to `Muse_reference.md`

Checked against SDK commit `32258a9`. The reference is otherwise a good source list.

- §3.3, §8.1 (§5), §10 ("Muse → gadget audio: Nothing") and §14: **outdated.** A voice-mode reply can be fetched as MP3 from `/api/voice/tts-stream` (`link_client.py` `stream_tts`). The ESP32 comment predates it.
- §3 intro ("the Python Linux SDK is text-only for chat"): **wrong.** `LinkSession.send_voice()` sends WAV voice notes.
- §8.1 and §10 (Noise nonce "deviates from the spec"): the big-endian counter **is** the Noise spec for AES-GCM.
- §10 and §14 (control path and node-id prefix): **resolved** to `/api/gadget/control` and `gadget-`.
- §10 token refresh: add `POST /device_token/refresh` with `Bearer hatch_refresh:<raw>` and `{"device_id", "sdk_token"}` in the body.
- §13: `snow` should be the first choice for Noise, not a maybe.
- §15 reading order uses the old phase numbers: old 0 → H2, 1 → H1, 2 → (not needed), 3 → P1 + M2, 4 → M2–M5, 5 → §6, 6 → M9, 7 → M7 + M8.

## References

- This repo: `src/backends/mod.rs`, `src/backends/modular.rs`, `src/bridge/server.rs`, `src/bridge/deploy.rs`, `src/protocol.rs`, `src/satellite/daemon.rs`, `src/satellite/hardware.rs`, `src/satellite/wakeword.rs`, `docs/SECURITY.md`, `docs/WAKEWORD.md`, `CONTRIBUTING.md`
- Muse Gadget SDK: <https://github.com/facebookincubator/muse-gadget-sdk> — `linux/AGENTS.md`, `linux/README.md`, `linux/src/musegadget/`, `linux/tests/`, `linux/wakeword/README.md`, `protocols/README.md`, `protocols/DEVICE.md`, `esp32/components/muse/muse_chat_session.cpp`
- Nura: <https://github.com/liamtw22/pmaports-biscuit> — `README.md`, `installer/INSTALL.md`, `device/testing/linux-amazon-biscuit/0089-mt8163-hci-le-event-mask.patch`, `device/testing/device-amazon-biscuit/biscuit-audio.py`
- amonet-biscuit v2 (XDA): "[UNLOCK][ROOT][TWRP][UNBRICK] Amazon Echo Dot 2nd Gen / 2016 (biscuit)"
- Independent cross-checks, not authorities: lux-watch `docs/PROTOCOL.md` (October snapshot), hey-muse `docs/muse.md` (Go port, Show 5 only)
- SDK tokens: <https://gadgets.muse.ai>
- Companion source list: `Muse_reference.md` (see Appendix D)
