# Muse on an Echo Dot 2nd Gen — Plan

**Repo:** `dsenginr/echo-assistant` (public fork of `buddyh/dotdot`, forked 2026-12-10, no local commits yet at plan time; upstream `buddyh/dotdot` v0.1.1, created 2026-12-10, ~35 stars)
**Date of plan:** 2026-12-10 / 2026-12-11
**Status:** Plan only. No code written, no Dot flashed, no Muse pairing done.
**Goal:** Say "Hey Muse" (or press the Action button) on a 2nd-gen Echo Dot, have *your own* Muse answer, and hear the answer spoken from the Dot's speaker. No Alexa, no Amazon cloud, no Home Assistant required for the Muse path.

## TL;DR — verdict

Yes, this is doable, and `echo-assistant` / `dotdot` is a better starting point than the TECHO5 / hey-muse route, for one structural reason:

> **The Muse work belongs on the Linux bridge host, not on the Dot.** The Dot is already just a microphone + speaker + LED ring + button that streams 16 kHz PCM over a WebSocket. Adding Muse means adding a third voice backend to the bridge. The Dot satellite needs no firmware change except a wake-word phrase.

That said, this is **not** a config-only change. There is no Muse code anywhere in `dotdot`, in `dsenginr/echo-assistant`, or in any of Bradley's other 19 `dsenginr` repos (checked 2026-12-10). Muse's Gadget SDK has **no Rust client**. The single hardest piece of work is the Muse client itself: BLE pairing, Noise XX, protobuf framing, VM discovery, token rotation, and the voice-note turn flow. Everything else — Dot install, bridge, wake word, TTS — is known, documented work with a clear path.

**Recommended shape:** Phase 0 validates stock `dotdot` end-to-end first. Then build the Muse backend in two steps: (1) a spike that proves a voice turn against real Muse using an existing reference implementation on the bridge host, (2) only then write the native Rust backend — or, if the spike shows the native port is too costly, ship a Python/Go sidecar backend instead. Do not start by rewriting the Dot firmware. Do not start by porting Noise to Rust blind.

**Rough effort (see §9 for the breakdown, not a promise):** 2–4 focused days for a working first version if the spike goes well, plus a full day for the Dot install and testing; 1–2 weeks if the Noise/pairing port fights back, or if stock `dotdot` itself is broken. The Dot install is the only irreversible step.

---

## 1. What the system looks like today (verified)

### 1.1 `dotdot` architecture

Single Rust binary (`dotdot`, crate `dotdot-bridge`, Rust 1.88+, edition 2024), two sides:

```
Echo Dot 2nd Gen (biscuit)                Linux bridge host
Nura / postmarketOS                       dotdot bridge (:8765/ws)
  Action button (evdev mt6779-keypad:583)   WebSocket, Bearer <redacted>
  Wake word "Hey Dot" (optional,            Backend A: chatgpt-dot-call
    on-device sherpa-onnx + onnxruntime)      - Chrome/Chromium via CDP
  Hardware mute (/run/biscuit-audio/muted)    - isolated PipeWire nodes
  LED ring (/run/biscuit-ring/control)      Backend B: modular-pipeline
  Mic hub (/run/biscuit-mic/*.sock)           - RMS VAD -> STT -> LLM -> TTS
  PipeWire playback                             (all OpenAI-compatible HTTP)
  OpenRC service: dotdot-satellite
    (taskset -c 1-3, /var/lib/dotdot)
```

Key verified facts from the repo as forked (commit `e02bb08`, `main`):

- **Protocol (`src/protocol.rs`):** 16 kHz mono s16le PCM, 20 ms frames (640 bytes), binary frames `0x01` uplink / `0x02` downlink, plus JSON control messages (`Hello`, `Welcome`, `Trigger`, `Mute`, `State`, `Earcon`, `Ping`/`Pong`, `Error`). `SessionState`: Idle / Connecting / Listening / Speaking / Error.
- **Bridge server (`src/bridge/server.rs`):** WebSocket on `:8765/ws`, constant-time Bearer <redacted> check, one active satellite at a time, forwards backend `BackendEvent`s (`DownlinkPcm`, `State`, `Earcon`, `Error`) to the Dot, forwards uplink PCM to the backend.
- **Backends (`src/backends/mod.rs`):** a clean trait — this is the extension point:
  ```rust
  pub trait VoiceBackend: Send + Sync {
      fn name(&self) -> &'static str;
      fn start(&self, events: mpsc::Sender<BackendEvent>) -> BoxFuture<'_, Result<(), BackendError>>;
      fn start_call(&self) -> BoxFuture<'_, Result<(), BackendError>>;
      fn stop_call(&self, reason: String) -> BoxFuture<'_, Result<(), BackendError>>;
      fn send_uplink_pcm(&self, pcm: Vec<u8>) -> BoxFuture<'_, Result<(), BackendError>>;
      fn set_muted(&self, muted: bool) -> BoxFuture<'_, Result<(), BackendError>>;
      fn shutdown(&self) -> BoxFuture<'_, ()>;
  }
  pub fn create_backend(config: AppConfig, dotenv_path: Option<PathBuf>) -> Arc<dyn VoiceBackend>
  ```
  Only two implementations exist today: `chatgpt_dot.rs` (595 lines) and `modular.rs` (771 lines).
- **Modular pipeline (`src/backends/modular.rs`) — the template to copy:** `UtteranceVad` (RMS threshold, trailing-silence flush, `max_utterance_sec` default 20.0 s), `wrap_pcm_as_wav()` (44-byte RIFF header, 16 kHz PCM16 mono), rolling history capped at 20 messages, then TTS via `POST {tts_base_url}/audio/speech` with `response_format=pcm`, resampled (e.g. 24 kHz → 16 kHz) and streamed back as 20 ms `DownlinkPcm` frames with real-time pacing. A Muse backend reuses at least the VAD, the WAV wrapper, the TTS streaming, and the state/error plumbing — it replaces only the STT+LLM middle.
- **Config (`src/config.rs`, `config.example.toml`):** `BackendKind` is only `ChatgptDotCall | ModularPipeline`, `#[serde(deny_unknown_fields)]` everywhere, secrets resolved from `.env` / environment (never from TOML). Adding a backend means adding a `BackendKind::Muse` variant, a `[backends.muse]` section, and updating `config.example.toml` — there is a unit test asserting the example parses cleanly.
- **Satellite (`src/satellite/daemon.rs`, `hardware.rs`):** connects to the bridge with `Authorization: Bearer <redacted>`, sends `Hello` with its audio format, watches the hardware mute file and the Action button, optionally runs the sherpa-onnx wake-word worker, opens Nura's `call.sock` mic hub only after a local trigger, and drives the LED ring from bridge `State` messages. **No audio leaves the Dot while idle.** `satellite check` verifies token, mic sockets, ring FIFO, mute file, PipeWire runtime, playback binary, and wake-word runtime.
- **Deploy (`src/bridge/deploy.rs`, `deploy/openrc/dotdot-satellite.initd`, `deploy/systemd/dotdot-bridge.service`):** `dotdot deploy [--dry-run]` copies the `aarch64-unknown-linux-musl` binary, `config.local.toml`, `.env`, optional sherpa-onnx artifacts, and the OpenRC service to `/var/lib/dotdot` on the Dot over SSH. Note: `/opt` on Nura is a tiny ~14 MB persist partition — do not put binaries/models there. Cross-compiling needs `cargo-zigbuild` + Zig and `-C target-feature=-crt-static` (musl + `dlopen` for sherpa-onnx; see `CONTRIBUTING.md`).
- **Security (`docs/SECURITY.md`):** bridge speaks plain `ws://` by design — LAN / Tailscale only, never port-forward 8765 to the internet without a TLS terminator. CDP loopback is unauthenticated. `.env`, `config.local.toml`, `.chromium-profile/` are gitignored and must stay that way.
- **Wake word (`docs/WAKEWORD.md`):** optional, off by default. On-device, open-vocabulary keyword spotting with sherpa-onnx v2.0.4 (`libsherpa-onnx-c-api.so`, `aarch64-linux-musl`) + Alpine `onnxruntime`, model `sherpa-onnx-kws-zipformer-gigaspeech-3.3M-2024-01-01`, phrase configurable (`wake_word_phrase`, default `"hey dot"`, threshold 0.25, score 1.5, threads 2). Audio is never streamed while listening for the wake word.

### 1.2 What Muse is, in gadget terms

- Muse is Meta's personal AI agent. A "gadget" is a physical device that pairs with the Muse phone app and talks to the owner's Muse (a cloud VM) over an encrypted session. This is **not** an OpenAI-compatible API, and there is no HTTP LLM endpoint to point `modular-pipeline` at. That shortcut does not exist.
- **SDK:** `facebookincubator/muse-gadget-sdk` (Apache 2.0, Oct 2026). Two SDKs: ESP32 Device SDK (C/C++, dedicated gadget) and Linux Device SDK (Python, any Linux box with Bluetooth LE). **There is no Rust SDK, no Rust client, and no official Rust example.** Any Rust Muse client is a port.
- **Token:** an SDK token from `gadgets.muse.ai` (Account → SDK tokens), format `mgst_` + 43 base64url chars. Personal, max 50 devices per token (per hey-muse docs). Never publish it, never commit it, never put it in an image or release. Muse records the token only when the device pairs — changing it later means re-pairing.
- **Pairing:** BLE GATT, protocol v5, P-256 ECDH, community mode (`pairing_auth="none"`, app-tap confirms). The phone app provisions a device token pair (`access_token`, `refresh_token`, `token_type: "device"`, plus `username`, `api_url`, `api_url_v2`, `noise_host`). Pairing is open for 10 minutes, only when started on the device. Community pairing protects against **passive** observers only — it cannot stop an active man-in-the-middle. Pair on a trusted network.
- **Steady state (per the Python Linux SDK, the canonical reference):** `GET https://api.muse.ai/fetch_vms` with the device token → pick the default VM → open `wss://{noise_host}/v1/noise?vm_id={vm_id}` with `Authorization: Bearer <vm_auth_token>` → Noise XX handshake → open long-lived `POST /link-control` stream → send `link.register` with a `commands_v2` allowlist. Reconnect with exponential backoff (2 s → 60 s). Device tokens live ~4 h, rotated at ~3 h. `link.unpaired` / 401 on refresh → delete pairing, re-pair required.
- **Noise:** `Noise_XX_25519_AESGCM_SHA256`, three-message handshake, both static keys freshly generated per handshake (no long-term device static key), empty handshake payloads, AES-256-GCM, HKDF-SHA256 key schedule. Post-handshake framing is two nested layers: chunked protobuf `NoiseTransportFrame`s (≤65,489 bytes payload per chunk, ≤256 chunks, ≤16 MiB per reassembly, 60 s TTL), then a service envelope (`ServiceRequest`/`ServiceResponse`, `ServiceFrame` with `stream_id`, `ApplicationRequest`/`ApplicationResponse`/`BodyChunk`/`Reset`). The protobuf codec is hand-rolled — no `.proto` file ships. The best independent spec of all of this is `arvindavidson/lux-watch`'s `docs/PROTOCOL.md`, extracted from the Python SDK with file/line citations; treat it as the porting spec, and verify every claim against the SDK snapshot it cites.
- **Voice turns — two different flows, do not conflate them:**
  1. **Voice note (ESP32 `muse_chat_link.c`, and hey-muse):** `POST /chat/stream` with JSON `{"message":"", "output_modality":"text", "items":[{"type":"file","mime_type":"audio/wav","filename":"voice_note.wav","data_base64":"<base64 WAV>"}]}`. WAV is 16 kHz PCM16 mono, 44-byte header with unknown (`UINT32_MAX`) lengths. The reply streams back over a long-lived `POST /chat/subscribe` NDJSON stream (`delta.text_append`, `delta.message_done`, etc.). **Muse does not speak gadget replies** — TTS is the gadget builder's own responsibility. This is the flow that matches `dotdot`'s utterance model (VAD → one WAV → one text reply → TTS → stream PCM back).
  2. **Live dictation / realtime voice (ESP32 `muse_chat_session.cpp`, and Linux SDK `musegadget voice-call`):** `POST /api/voice/dictation?sample_rate_hz=24000`, mic streamed live as 24 kHz PCM16 mono in ~8 KiB chunks while talking, NDJSON partial/final transcripts, then `/chat/stream` + `/chat/subscribe` as above. The Linux SDK's `voice-call` is WAV-first or `--live` (PortAudio), input PCM16LE mono **24 kHz**, 960 samples every 40 ms, 45 s inactivity / 300 s overall timeout, half-duplex by default, barge-in handling, `end_call_stop` capability offer. This is lower-latency and more conversational, but substantially more protocol surface (call admission, media endpoint, SRTP for video, turn lineage, settlement tracking) and the server must admit the device to `/voice/realtime` and `/voice/end-call`.
  **Decision for this plan: build the voice-note flow first (Phase 3–4). Realtime voice is Phase 7 stretch, only if the voice-note version proves the rest of the stack.**
- **What Muse can do on a device:** only what the gadget offers in `link.register` `commands_v2`. hey-muse offers `echo.start_timer`, `echo.list_timers`, `echo.cancel_timers`, `echo.set_alarm`, `echo.list_alarms`, `echo.delete_alarm`, `echo.stop`, `echo.set_volume`, `echo.find_radio`, `echo.play_radio`, `echo.save_station`, `echo.list_stations`, `echo.show_on_screen`. The Linux SDK offers `system.run`, `file.read`, `file.write`, `device.health` — **do not offer `system.run` / `file.read` / `file.write` from the bridge host.** That would give Muse shell/file access to the host account. The Dot has no screen, so `show_on_screen` and any avatar are out (hey-muse: "The Spot and the Dot do not draw it").
- **Latency reference:** hey-muse on a Show 5 2nd gen took 7–11 s from end of speech to end of answer, 4–8 s of that Muse thinking. Expect similar or worse on the voice-note path (upload + transcribe + think + TTS), and say so to users. This is not an Alexa-speed device.

### 1.3 The reference implementation that already does Muse-on-Echo

`wobsoriano/hey-muse` (fork of TECHO5, MIT): a Go port of the Linux SDK client (`echod/internal/lib/muse`, `echod/internal/lib/muse/pairing`, `echod/internal/feature/muse`, `echod/internal/feature/voice/muse.go`, `echod/internal/lib/speech`). Tested on **one Echo Show 5 2nd gen only, Oct 2026**; the Dot is explicitly **not tested** ("the Show 5 1st gen, the Show 8, the Spot and the Dot" — not tested). Its release carries a Show 5 boot image only. Its value to this plan is not its firmware — it is the **Go code and its docs** (`docs/muse.md`, `docs/getting-started.md`, `tools/wake/README.md`, `tools/muse-avatar/README.md`): pairing via `musepair` CLI, `musecheck` to test a pairing with a WAV, the turn logic ("the first pause in Muse's answer is taken as the whole answer"), cloud voice (OpenAI-style `/audio/speech`, default `gpt-4o-mini-tts`) vs built-in SVOX Pico, and the exact `muse.json` pairing file format (`/data/misc/techo5/muse.json`, root-readable only). Read it before writing any Rust.

### 1.4 The Dot hardware path (Nura / postmarketOS)

- **Only this device:** Echo Dot 2nd generation (2016, model RS03QR, codename `biscuit`, MediaTek MT8163). No other Echo. Dot 3rd gen and later are not supported by `dotdot`'s Nura path.
- **Install (`liamtw22/pmaports-biscuit`, `installer/INSTALL.md`):** (1) unlock with **amonet-biscuit v2** (XDA thread, `fastbrick.sh`/`fastbrick.bat`, hold Action while plugging in power, green light = factory fastboot, ends in TWRP, white light) and flash **Fire OS 6** twice, once per slot — tested with `update-kindle-biscuit_puffin-NS6574_user_7623_0013121734532.bin` (Fire OS 6.5.7.4, SHA256 `64ab6d2d…d46d8`). **Do not skip Fire OS 6:** postmarketOS takes Wi-Fi, Bluetooth, microphone firmware and the speaker correction curve from it. Keep Fire OS off Wi-Fi (an Amazon update can re-lock the bootloader). (2) `amazon-biscuit-backup.zip` in TWRP (~20 s, ~110 MB) — saves partition tables, both eMMC boot areas (one holds factory calibration, existing nowhere else), partitions 1–12, firmware, mic files, speaker curve (`EQ_50.cfg`), sounds, 265 ring animations. Copy it off the device (`adb pull /sdcard/biscuit-backup`, then `touch …/COPIED`) — **the install refuses to start until `COPIED` exists, and the backup is the only way back to Fire OS.** (3) `pmos-amazon-biscuit-vX.Y.zip` in TWRP (~5 min, push to `/tmp`, not `/sdcard`). (4) Reboot, join the `biscuit-XXXX` Wi-Fi network, setup page at `http://192.168.4.1/`, create an account (default before setup is user `user`, password `147147` — finish setup promptly). Settings page thereafter at `http://<name>.local:8080`.
- **Rollback:** `amazon-biscuit-restore.zip` (restore the Dot's own files into postmarketOS) and `amazon-biscuit-stock-restore.zip` (back to Fire OS 6, then re-flash the Fire OS update twice). amonet and TWRP stay installed, so the Dot stays unlocked.
- **Kernel:** postmarketOS (renamed Nura, Sep 2026), mainline-based 7.0-rc6 kernel (`bengris32/linux-mtk` + 109 patches) with MediaTek's out-of-tree vendor Wi-Fi driver. Experimental. Updates come from postmarketOS and the project's package feed (`https://liamtw22.github.io/biscuit-apk/edge`).
- **What Nura already gives `dotdot`:** mic hub sockets, LED ring FIFO, PipeWire playback, hardware mute file, evdev button. `dotdot` does not reimplement any of that — it talks to Nura's daemons.


---

## 2. Target architecture

```
Echo Dot 2nd Gen (biscuit, Nura)          Linux bridge host (always-on)
  [unchanged except wake phrase]            dotdot bridge :8765/ws
  Action button / "Hey Muse" wake word       |
  Hardware mute (hard gate)                  +-- NEW: backends/muse.rs
  LED ring (Idle/Listening/                   |    VoiceBackend trait
    Speaking/Error)                           |    - Muse client (Noise XX + protobuf
  Mic hub -> 16 kHz PCM -> WebSocket  ------->|      framing + fetch_vms + token rotation)
                                              |    - voice-note turn: WAV -> /chat/stream
                                              |      -> /chat/subscribe -> text reply
                                              |    - TTS: reuse modular TTS streaming
                                              |      (configurable provider/voice)
                                              |    - link.register: minimal echo.*
                                              |      command allowlist (timers, volume,
                                              |      stop) — NO system.run / file.*
                                              +-- existing: chatgpt-dot-call,
                                              |    modular-pipeline (untouched)
                                              |
                                           Muse phone app (pairing only)
                                           Muse cloud VM (the user's Muse)
```

Design rules:

1. **Dot satellite unchanged in code.** Only config changes: `wake_word_phrase = "hey muse"` (and, if needed, threshold/score tuning). If the wake word proves unreliable, fall back to Action-button-only — that is a supported, working mode today.
2. **Bridge host owns all Muse state.** Pairing file, device tokens, Noise session, TTS config, conversation history. The Dot never sees a Muse token, and no Muse credential ever transits the Dot–bridge WebSocket (that link carries only PCM and control, protected by the existing `DOTDOT_TOKEN` Bearer <redacted>).
3. **Reuse `modular.rs` ruthlessly.** VAD, WAV wrapping, TTS resample/stream, history cap, error/state events. The Muse backend should be a *replacement middle* (STT+LLM → Muse voice note), not a second copy of the pipeline.
4. **One turn at a time, like `modular.rs`.** `busy` flag, spawn a `turn_task`, ignore overlapping utterances, return to Listening after each turn. No barge-in in v1 — interrupting Muse mid-answer is a realtime-voice feature, not a voice-note feature.
5. **No screen, no avatar, no video.** The Dot has no display. Do not port hey-muse's avatar/display code.
6. **Fail loud, fail local.** If Muse is unreachable, the bridge sends `BackendEvent::Error` and the ring goes Error; the Dot must not silently hang in Listening, and must not retry in a tight loop against Meta's servers.

## 3. Phases

### Phase 0 — Prove stock `dotdot` before touching Muse (gate: everything below passes)

Purpose: the upstream was hours old when forked. If stock `dotdot` does not work on the actual Dot, debugging Muse on top of it is impossible. This phase produces a known-good baseline and de-risks every later phase.

1. Inventory the Dot: confirm model RS03QR (label on the base), current Fire OS version, whether it is already unlocked / already running Nura / TECHO5 / anything else. Photograph the label and record the serial.
2. Clone `dsenginr/echo-assistant`, build host binary: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`. Record the commit.
3. On the bridge host, run `dotdot init` (generates `config.local.toml` + `.env` with a random `DOTDOT_TOKEN`), then `dotdot doctor` / `dotdot check` for the bridge with the **modular-pipeline** backend pointed at a known OpenAI-compatible endpoint (e.g. OpenAI, or a local endpoint you already have). Do not start with Muse.
4. Follow the Nura install (Phase 1) *only after* Phase 0 steps 1–3 are done, then deploy stock `dotdot` satellite: `dotdot deploy [--dry-run]` then real, `dotdot satellite check` on the Dot, start the OpenRC service.
5. End-to-end smoke test with modular-pipeline: Action button → speak a short question → hear a spoken answer. Then, separately, wake-word test with the default `"hey dot"`. Record: time from end of speech to start of answer, time to full answer, false-wake count over an hour of background audio, and any dropouts.
6. **Gate:** if the modular-pipeline round trip does not work, stop. Fix or abandon `dotdot` first; do not start Muse work. If it works, the satellite, bridge, network, and audio path are proven and Muse work is isolated to the backend.

*Estimated: 0.5–1 day of focused work excluding the Dot flash itself (see Phase 1).*

### Phase 1 — Dot hardware: Nura install (the only irreversible step)

1. Choose the Dot. If Bradley owns more than one 2nd-gen Dot, pick the one he cares least about (or buy a spare — 2nd-gen Dots are cheap used; a spare removes all risk from the main unit).
2. Read `installer/INSTALL.md` in full, and the amonet-biscuit v2 XDA thread, before plugging anything in. Verify the Fire OS 6 update file's SHA256 (`64ab6d2d…d46d8` for the tested 6.5.7.4 build; if a newer build is used, verify *its* published hash, do not assume).
3. Host prep: Linux machine (a live USB is enough) with `adb`, `fastboot`, `python3`, `python3-serial`, a **data-capable** micro-USB cable, and a phone/laptop with Wi-Fi for setup. The bridge host itself can be the flash host if it is Linux; otherwise use a separate laptop.
4. Unlock with amonet-biscuit v2 (hold Action while plugging in power, green light, run `fastbrick.sh`, confirm `Exploit most likely successful!`, TWRP white light). Flash Fire OS 6 twice (once per slot). **Keep Fire OS off Wi-Fi.**
5. Backup: `amazon-biscuit-backup.zip` in TWRP, verify the four firmware files / `fireos6: 4 file(s)` / speaker curve / 67 earcons / 265 ring animations, `adb pull` the backup to **two** places (laptop + a safe copy elsewhere), `touch …/COPIED`. This backup is the only way back. Do not proceed without it.
6. Install postmarketOS: `pmos-amazon-biscuit-vX.Y.zip` to `/tmp` in TWRP, ~5 min, do not unplug. Reboot, join `biscuit-XXXX`, complete setup at `http://192.168.4.1/`, set a strong account password (default `user` / `147147` must not survive setup).
7. Verify on Nura before deploying `dotdot`: settings page reachable at `http://<name>.local:8080`, speaker plays the setup sound, mic/ring/buttons respond, Wi-Fi is on the same LAN (or Tailscale network) as the bridge host, and the Dot's IP/hostname is stable (DHCP reservation).
8. **Gate:** Nura boots, setup completes, and the Dot stays on the network across a reboot. If the Dot bricks or boot-loops here, restore from the Phase 1 step 5 backup (or the stock-restore zip + Fire OS re-flash) — do not debug Muse on a sick Dot.

*Estimated: 2–4 hours of careful, unhurried work for a first flash, mostly waiting on flashes and reading. Budget a full evening. The risk is not time — it is a bricked Dot if a step is skipped or interrupted.*

### Phase 2 — Bridge host (choose it now; it decides the rest)

The bridge host must be: Linux, always on (or at least on whenever the Dot should answer), on the same LAN / Tailscale network as the Dot, with PipeWire (or PulseAudio compat), Rust 1.88+ for building, and Bluetooth LE **only if** the pairing route chosen in Phase 3 needs it on the host.

Candidates, in order of preference (decide before Phase 3 — see Unknown U4):

- **A dedicated small Linux box on the LAN** (Raspberry Pi 4/5, mini PC, or a spare laptop running Linux). Best: always-on, Bluetooth LE built in on a Pi, PipeWire available, no dependence on a laptop being open. A Pi 5 is the natural fit and matches the Linux SDK's documented platform.
- **An existing always-on Linux server / VM at home**, if one exists. Check PipeWire and Bluetooth before committing; a VM without Bluetooth cannot do BLE pairing locally (see Phase 3, option A2).
- **Bradley's Windows PC via WSL2 / a Linux VM on it.** Possible but weakest: the VM is not always on, Bluetooth passthrough is fiddly, and PipeWire inside WSL is a project in itself. Only if no always-on Linux box exists.
- **The Muse VM itself (this VM).** No — it reboots roughly hourly and is not on Bradley's LAN. Do not use it as the bridge host.

On the chosen host: install Rust, PipeWire tools (`pactl`, `pacat`), OpenSSH client, `adb`/`fastboot` (for deploy), Tailscale if the Dot will be reached over Tailscale rather than LAN, and a systemd user service for the bridge (`deploy/systemd/dotdot-bridge.service` as a starting point). Verify the host can reach the Dot (`ping`, `ssh`, `dotdot bridge` listening on 8765, Dot WebSocket handshake with the Bearer <redacted>).

### Phase 3 — Muse spike: prove a voice turn *before* writing Rust (the de-risking step)

**Do not write the Rust Muse client first.** The spike answers, with real evidence, the three questions that decide the implementation route: (a) does the voice-note flow work against Bradley's Muse account today, (b) which reference implementation is the most faithful to copy, and (c) how long does a turn actually take.

**Spike 3A — hey-muse Go tools (recommended first):**
On the bridge host (or any Linux box with Bluetooth), build hey-muse's `musepair` and `musecheck` from `wobsoriano/hey-muse` (branch `muse`). Create a Muse SDK token at `gadgets.muse.ai`, pair once with the Muse app (Developer mode on, Add Device, 10-minute window), then run `musecheck` with a short recorded WAV (16 kHz, a real question) and confirm: the transcript Muse received, the text reply, and the time taken. Keep the pairing file (`muse.json`) — it is the artefact every later route reuses or re-derives. Record the exact commands, the pairing-file location, and the round-trip time.

**Spike 3B — official Python Linux SDK (parallel, same host):**
Install the Linux SDK (`bash install.sh --sdk-token mgst_…` into `/opt/musegadget`, or a venv checkout) on a *separate* pairing if needed (one token covers up to 50 devices, so a second pairing is cheap). Verify `musegadget run` connects and `musegadget send-user-msg` gets a reply. Then, in Python, graft the ESP32 voice-note flow onto `LinkSession`: `POST /chat/stream` with a base64 WAV item, plus a `POST /chat/subscribe` stream to collect the reply text. This is the flow lux-watch already documented; if it works in Python, the Rust port has a second, independent reference. Also run `musegadget voice-call --vm-id <id> --in-wav q.wav --out-wav r.wav` once, to measure the realtime-voice alternative and to learn whether Bradley's account/VM admits it.

**Spike 3C — wake-word phrase test (on the Dot, after Phase 0):**
Change `wake_word_phrase` to `"hey muse"` in `config.local.toml`, redeploy, and test detection in a quiet room and with background audio (TV / conversation). sherpa-onnx is open-vocabulary, so the same model *should* work, but threshold (default 0.25) and score (1.5) may need tuning, and "hey muse" may false-trigger or miss more than "hey dot". Record hits/misses/false wakes for at least 30 minutes of background audio. If it is unreliable, ship Action-button-only in v1 and revisit the phrase/threshold later — do not block the Muse backend on wake-word tuning.

**Gate / decision:** after 3A+3B, pick one implementation route (see §4) and write it down with the measured round-trip time. If *neither* spike produces a Muse reply, stop — the blocker is in Muse pairing / the account / the SDK, not in `dotdot`, and writing Rust will not fix it.

### Phase 4 — Implement the Muse backend (native Rust route, if chosen)

Work in a feature branch in `dsenginr/echo-assistant` (e.g. `muse-backend`), small commits, `cargo fmt` / `cargo clippy --all-targets -- -D warnings` / `cargo test` green before every push. Keep `main` working with the two existing backends at all times.

1. **Config:** add `BackendKind::Muse` in `src/config.rs`, a `[backends.muse]` section in `config.example.toml` (and the example-parses test), with fields sketched in Appendix A. Secrets (`MUSE_SDK_TOKEN`, device tokens, `DOTDOT_TOKEN`) come from `.env` / environment only — never TOML, never committed. `#[serde(deny_unknown_fields)]` must stay.
2. **Muse client module** (`src/backends/muse.rs`, plus submodules as it grows: `noise.rs`, `proto.rs`, `pairing.rs`, `session.rs`):
   - **Identity & pairing store:** stable `node_id` / `device_id` (`homelink-<mac>` / `hatch-link:<mac>`, random locally-administered MAC, persisted across upgrades and unpairing — copy the Python SDK's `identity.py` semantics), `pairing.json` (0600, atomic write) holding the provisioned device token pair, `api_url`/`api_url_v2`, `noise_host`.
   - **Pairing (the hard sub-task):** implement BLE GATT advertising + protocol v5 (P-256 ECDH, `p256-hkdf-sha256-aes-gcm-v1`, transcript hash, AES-256-GCM records with sequential counters) *or* deliberately defer it: see §4 option A2 (reuse hey-muse `musepair` once, import its pairing file, and implement only the steady-state client in Rust). Either way, pairing is a separate, testable piece from the chat client.
   - **Steady state:** `GET /fetch_vms` (15 s timeout, `X-API-Version: 1.0.0`), pick the default VM, open `wss://{noise_host}/v1/noise?vm_id={vm_id}` with `Authorization: Bearer <vm_auth_token>`, Noise XX handshake (20 s timeout), open `POST /link-control`, send `link.register` with the minimal `commands_v2` allowlist (see §7), handle `link.invoke` / `link.unpaired`, reconnect with exponential backoff (2 s → 60 s, healthy >30 s resets), rotate device tokens at ~3 h, delete pairing on `link.unpaired` / 401-on-refresh.
   - **Voice-note turn:** on `UtteranceVad` flush, `wrap_pcm_as_wav()` the utterance, base64 it into `POST /chat/stream` (`output_modality: "text"`, `device_id: <node_id>`, `session_id` = the Muse side chat to post into — see Unknown U9), collect the reply over `POST /chat/subscribe` (dedupe by `seq`, handle `delta.text_append` / `delta.message_done`, settle when all messages are done and nothing arrives for a few seconds — there is **no explicit end-of-turn event**), then hand the text to the TTS path.
   - **TTS:** reuse `modular.rs`'s TTS streaming (resample + 20 ms `DownlinkPcm` frames, real-time pacing, `SessionState::Speaking`). Provider/voice are config: start with the same OpenAI-compatible TTS the modular backend already supports (e.g. `gpt-4o-mini-tts`, voice TBD — see Unknown U8), and keep a local fallback (Piper / SVOX Pico) as an option. Do **not** invent a Muse voice: Muse returns text, the voice is yours to choose.
   - **Crates to evaluate (do not add blindly):** `snow` (Noise), `x25519-dalek` + `aes-gcm` + `sha2`/`hkdf` (hand-rolled Noise XX, matching the Python SDK's big-endian nonce construction exactly), `prost` vs hand-rolled protobuf (the Python SDK hand-rolls; `prost` needs a schema you must write from the field numbers in lux-watch §3.3 — either is fine, but the wire bytes must match), `tokio-tungstenite` (already a dependency), `reqwest` (already a dependency). Pin versions, and add byte-for-byte test vectors from lux-watch / the Python SDK's tests before trusting any of it against a live Muse.
3. **Trait implementation:** `VoiceBackend` for `MuseBackend`, mirroring `ModularPipelineBackend`'s state machine (`PipelineState`-style: `events`, `call_active`, `muted`, `busy`, `vad`, `history`, `turn_task`). `start_call` → `SessionState::Listening`; `stop_call` → cancel `turn_task`, `SessionState::Idle`; `set_muted` → gate uplink, propagate `ControlMessage::Mute`; `shutdown` → close the Noise session cleanly. `create_backend()` gains the `BackendKind::Muse` arm.
4. **Dot side:** no code change. `config.local.toml`: `backend = "muse"`, `[backends.muse]` filled in, `wake_word_phrase = "hey muse"` (if Spike 3C passed). Redeploy with `dotdot deploy`.
5. **Tests (required before calling it done):** unit tests for config parsing (example TOML), VAD reuse, WAV wrapping, Noise handshake against the Python SDK's test responder / lux-watch test vectors, protobuf encode/decode round-trips, `fetch_vms` parsing, subscribe dedupe/settling, token-rotation timing, and the bridge server's auth/handshake round-trip (the existing test in `server.rs` is the template). Hardware-free tests must pass in CI. Live tests are manual, on the real Dot, and are recorded in the test log (Appendix B).
6. **Docs:** update `README.md` (new backend, config, pairing, TTS, wake word, troubleshooting), `docs/SECURITY.md` (Muse token handling, pairing store permissions, what Muse can and cannot invoke), and `CONTRIBUTING.md` if the build gains new system dependencies.

*Estimated: 1–3 days for the client + turn flow if the spike went well and the port is mostly transliteration; 1–2 weeks if Noise/protobuf/pairing need debugging against a live server with no test vector for a failing case. Add a day for tests and docs.*

### Phase 5 — Test on the real Dot (acceptance)

1. `dotdot satellite check` green on the Dot; `dotdot bridge` logs show the Muse backend starting, `fetch_vms` succeeding, Noise handshake completing, `link.register` accepted.
2. Action-button turns: 10 questions across topics Bradley actually asks (weather, calendar, a fact, a task, a follow-up that needs conversation context). Record transcript vs what Muse heard, reply text, TTS intelligibility, and time from end of speech to start of answer. Target: <15 s end-to-end for a short answer; investigate anything >20 s.
3. Wake-word turns (if enabled): 10 "Hey Muse" attempts in a quiet room, 10 with TV/conversation in the background. Record hits, misses, false wakes.
4. Mute test: press the hardware mute button mid-turn and while idle; confirm no audio leaves the Dot (bridge logs show no uplink frames) and the ring stays red.
5. Interruption / overlap: press Action during a Muse answer; confirm the turn cancels cleanly and the next turn works (v1 may simply ignore the press during Speaking — that is acceptable if documented, but it must not wedge the session).
6. Long session: leave the Dot + bridge running overnight; confirm it still answers in the morning, tokens rotated, no reconnect storm, no memory growth that matters.
7. Unpair / re-pair drill: unpair from the Muse app, confirm the backend deletes pairing and logs clearly, then re-pair and confirm it recovers. This is the drill you will need when a token is revoked.
8. **Acceptance (all must pass):** the Dot answers Bradley's own Muse (not a generic LLM) by voice, with his conversation context, in a single turn, repeatedly, after a reboot of both Dot and bridge, with mute respected and no audio streaming while idle.

### Phase 6 — Deploy, run, and maintain

1. Merge the feature branch to `main` (squash or rebase, clean history, no secrets in the diff — check `git diff` for `.env`, `config.local.toml`, `muse.json`, `pairing.json`, tokens, LAN IPs, hostnames).
2. Tag a release if upstream's `release.yml` pattern is followed (x86_64 + aarch64-musl artefacts); otherwise document the manual build + `dotdot deploy` flow in the README.
3. Bridge host: systemd user service, `Restart=on-failure`, logs to journald, log rotation. Dot: OpenRC service already in the repo. Both must survive a reboot without manual steps (except re-pairing, which is by design a manual, on-device action).
4. Maintenance: watch `buddyh/dotdot` upstream for fixes (the fork will drift — rebase or cherry-pick, do not let it rot); watch `facebookincubator/muse-gadget-sdk` for protocol changes (pairing v6, new Noise parameters, new `/chat/*` endpoints — any of these can break the Rust client silently, so pin the SDK snapshot you ported from and note it in the README); watch hey-muse for Muse-side changes.
5. Rollback: keep the modular-pipeline config working. Rolling back from Muse to modular-pipeline is a config change (`backend = "modular-pipeline"`) + redeploy, no re-flash. Rolling back the Dot to Fire OS is the Phase 1 backup + stock-restore path — only if Nura itself is abandoned.

### Phase 7 — Stretch (only after Phase 5 passes)

- **Realtime voice** (`/api/voice/dictation` or `musegadget voice-call` semantics, 24 kHz, live streaming, barge-in, end-call handling). Lower latency, more conversational, but a second protocol to port and test. Do not start it until the voice-note version is boringly reliable.
- **Device commands** beyond the v1 allowlist (timers, alarms, volume, radio — the hey-muse `echo.*` set), each implemented as a real local action on the Dot/bridge, not as a prompt trick. A timer that Muse *says* it set but did not set is worse than no timer.
- **A second Dot** in another room, with its own `device_id` / pairing and a shared bridge, if the first one earns it.
- **"Hey Muse" wake-word tuning** with real household data (threshold/score, false-wake log, per-room performance).


---

## 4. Implementation route — the decision Phase 3 must make

There are three honest ways to put Muse on the bridge. Pick one after the spike; do not mix them in v1.

| Route | What it is | Pros | Cons | When to pick it |
|---|---|---|---|---|
| **A. Native Rust backend** (the plan's default) | Port the Muse client (Noise, protobuf, pairing, session) to Rust inside `dotdot`, new `backends/muse.rs`. | Cleanest: one binary, one config, one service, no extra process, full control of the turn flow and LED states. | Most work; no Rust SDK; pairing is the hardest sub-task; protocol drift breaks you silently. | Spike 3A/3B both work, and you want a maintainable, single-binary result. |
| **A2. Native Rust, pairing borrowed** | Same as A, except pairing is done *once* with hey-muse's Go `musepair` (or the Python SDK's `musegadget pair`) and the resulting pairing file is imported. Rust implements only the steady-state client. | Removes the hardest sub-task (BLE GATT + protocol v5) from the Rust port. Re-pairing is rare, so a Go/Python tool for that one step is acceptable. | Two tools to keep; the imported pairing format must be understood and kept in sync; re-pairing needs the other tool on hand. | **Recommended if the spike shows the steady-state client is straightforward but BLE pairing in Rust is not.** This is the pragmatic default. |
| **B. Python sidecar backend** | Run the official Python Linux SDK (`musegadget`) as a second service on the bridge host; `dotdot`'s Muse backend shells out / talks to its local socket to send a voice note and collect the reply text, then TTSes it in Rust. | Fastest to a working demo; the protocol is maintained by Meta, not by you; token rotation, reconnect, and pairing are already solved. | Two services, two languages, two failure modes; the Python SDK is text-only, so the voice-note graft (ESP32 flow) still has to be written — in Python, against `LinkSession`; the Dot's LED/state mapping is split across processes. | Spike shows the native port is fighting back, or you want a working Muse Dot this week and are willing to live with a sidecar. |
| **C. Go sidecar / Go port** | Reuse hey-muse's Go Muse client (already a working voice-note client) as a sidecar, or port its Go code to the bridge. | The only reference implementation that already does *voice* turns end-to-end, with pairing, in a compiled language. | hey-muse is a Show 5 project, tested on one device, Oct 2026; its Muse code is a port of an older SDK snapshot — verify it against the current SDK before trusting it; still a second process unless you rewrite `dotdot` in Go (do not). | Spike 3A works cleanly and 3B does not, and you are comfortable maintaining a Go sidecar. |

**Not recommended:** (i) pointing `modular-pipeline` at Muse — there is no OpenAI-compatible Muse endpoint; (ii) running the official Linux SDK *on the Dot* — the Dot is a 2016 MT8163 running Alpine/musl with a tiny persist partition, and the SDK expects a Pi-class Linux box with Bluetooth and Python 3.9+; (iii) a TECHO5 Dot + hey-muse port — that would mean porting the *whole* Dot firmware path to a different OS (TECHO5 Dot is Home Assistant-only as shipped, and its Muse support is Show-only), when `dotdot` already gives you the Dot side for free.

## 5. Unknowns — everything that must be resolved before or during the build

Numbered so they can be closed one by one. "Unknown" means *not verified at plan time*, not *unknowable*.

- **U1 — Dot inventory.** Does Bradley own a 2nd-gen Echo Dot (RS03QR)? How many? What Fire OS version is on it? Is it already unlocked / already running Nura, TECHO5, or anything else? *Resolves in Phase 0 step 1. Blocks Phase 1.*
- **U2 — Stock `dotdot` health.** Does the upstream actually work end-to-end (modular-pipeline round trip) on real hardware? It was hours old when forked; there may be no public report of a successful Muse-free run. *Resolves in Phase 0. Blocks everything.*
- **U3 — Bridge host.** Which always-on Linux machine will run the bridge? Does it have PipeWire, Bluetooth LE, and a stable LAN/Tailscale address? *Resolves in Phase 2. Blocks Phase 3 pairing if Bluetooth is needed on the host.*
- **U4 — Muse account & VM.** Which Muse account pairs with the Dot (Bradley's personal account)? How many VMs does `fetch_vms` return, and which is the default? Does the account have any restriction on community devices? *Resolves in Spike 3A/3B.*
- **U5 — SDK token.** Has Bradley created an SDK token at `gadgets.muse.ai`? One token covers up to 50 devices — will this Dot get its own token, or share one? Who holds the token, and where is it stored (`.env`, 0600, never committed)? *Resolves in Phase 3. Blocks pairing.*
- **U6 — Pairing path.** Will the bridge host do BLE pairing itself (needs Bluetooth LE + BlueZ + a GATT server in Rust or Python/Go), or will pairing be done once with hey-muse `musepair` / `musegadget pair` and the pairing file imported? Does the Muse app on Bradley's phone see the bridge host's BLE advertisement? *Resolves in Phase 3. This is the single biggest implementation fork (Route A vs A2 vs B).*
- **U7 — Voice-note flow vs realtime.** Does the voice-note flow (`/chat/stream` + `/chat/subscribe`) still work against the current Muse server, and does the realtime flow (`/voice/realtime`, `voice-call`) admit this device? The Linux SDK's realtime docs warn "a VM that doesn't support that yet ignores the offer" and "the server must admit paired devices" — admission is server-side and not guaranteed. *Resolves in Spike 3B. Decides whether Phase 7 is even possible.*
- **U8 — TTS voice.** Which voice should speak Muse's answers? Options: OpenAI-compatible cloud TTS (e.g. `gpt-4o-mini-tts`, voice TBD — cost, latency, and voice choice are all undecided), a local voice (Piper, SVOX Pico — free, private, lower quality), or Muse's own voice if any server-side TTS ever becomes available for gadgets (today: none — "Muse doesn't speak gadget replies"). Bradley has a strong existing preference for the **Helio** voice for audiobooks; whether Helio is available as a TTS voice for this backend, and whether he wants the Dot to sound like Helio, is unasked. *Resolves before Phase 4 step 2 (TTS). Blocks the "does it sound right" acceptance, not the build.*
- **U9 — Conversation / chat target.** Which Muse chat should Dot turns go into — the main chat, or a dedicated side chat (via `session_id`)? Main chat means Dot questions land in Bradley's primary conversation (and Muse's replies there are visible on his phone); a side chat keeps them separate but loses main-chat context. Related: should the Dot's history be the same rolling 20-message history `modular.rs` keeps locally, or should Muse's own chat history be the source of truth? *Resolves before Phase 4. Affects the turn design.*
- **U10 — Wake word reliability.** Does `"hey muse"` detect reliably on the Dot's mic with the sherpa-onnx Zipformer model, at what threshold/score, and with what false-wake rate in Bradley's house? Open-vocabulary KWS is not the same as a trained wake word. *Resolves in Spike 3C. Does not block v1 if Action-button-only is accepted.*
- **U11 — Utterance limits.** `modular.rs` caps an utterance at 20 s (`max_utterance_sec`). hey-muse caps a Muse voice note at 60 s. Which cap should the Muse backend use, and what happens to a turn that exceeds it (truncate, reject with an earcon, or extend the cap)? Long questions and follow-ups will hit this. *Resolves in Phase 4. Affects VAD config only.*
- **U12 — Device commands.** Which, if any, `link.register` commands should the Dot offer in v1? Timers/alarms/volume/stop are the obvious set, but each needs a real local implementation (a timer Muse *claims* to have set is a lie). Or v1 offers **no** commands (`commands_v2: {}`) and is a pure Q&A device. *Resolves before Phase 4 step 2. Offering none is a valid v1.*
- **U13 — Protocol drift.** The porting spec (lux-watch `PROTOCOL.md`) is extracted from an SDK snapshot cloned 2026-10-03, and the SDK is "being pushed to multiple times a day" (per the Oct 2026 guide). Has pairing, Noise, or the chat endpoints changed since that snapshot? The only way to know is to test against the live server in Phase 3 and to pin the SDK commit you ported from. *Resolves in Phase 3; recurs forever — see Phase 6 step 4.*
- **U14 — Network path.** Is the Dot on the same LAN as the bridge, or reached over Tailscale/WireGuard? `dotdot` speaks plain `ws://` — if the path crosses an untrusted network, a TLS terminator is required. Does Bradley's home network allow the Dot and bridge to talk directly (no client isolation on the Wi-Fi)? *Resolves in Phase 1 step 7 / Phase 2.*
- **U15 — Who hears it.** The Dot is a shared-room speaker. Muse's replies will be spoken aloud, and Dot questions will appear in Bradley's Muse chat (see U9). Is there anything Muse should *not* say aloud (messages, calendar details, anything from other chats)? There is no per-device content filter in the SDK — the only controls are the chat target (U9) and what Bradley asks. *Resolves by Bradley's decision, not by code. Worth a conscious answer before the Dot goes in a shared room.*
- **U16 — Upstream `dotdot` maintenance.** Is `buddyh/dotdot` actively maintained, and will the fork accept (or need) upstream fixes? If upstream goes quiet, Bradley's fork becomes the maintainer. *Resolves by watching the repo for a week after Phase 0.*

## 6. Biggest obstacles — ranked

1. **O1 — The Muse client does not exist in Rust, and pairing is the hard half of it.** Noise XX + protobuf framing + `fetch_vms` + token rotation is a substantial, exacting port (the Python SDK is thousands of lines across `noise/`, `link_client.py`, `ble_setup.py`, `pairing.py`, `service.py`). BLE pairing (protocol v5, P-256 ECDH, transcript hash, AES-GCM records with strict sequential counters) is a second protocol on top. A single wrong byte — the big-endian nonce construction, a field number, a counter — and the handshake fails with no useful error from the server. **Mitigation:** Route A2 (borrow pairing from hey-muse/Python once, port only the steady-state client), byte-for-byte test vectors from lux-watch before going live, and the Phase 3 spike to prove the flow exists before writing any of it.
2. **O2 — Upstream `dotdot` is days old and unproven.** The entire Dot side — Nura kernel, mic hub, ring, PipeWire, the satellite daemon — is community code that has had almost no time to be tested by anyone. A bug in the satellite or in Nura's audio path will look exactly like a Muse bug, and vice versa. **Mitigation:** Phase 0 proves stock `dotdot` first, with a backend that has nothing to do with Muse, so the two failure domains are separated.
3. **O3 — The Dot install can brick the device.** amonet is a bootrom exploit; repartitioning is irreversible without the backup; an interrupted flash, a wrong Fire OS build, or a Wi-Fi update re-locking the bootloader are all real, documented failure modes. **Mitigation:** use a spare Dot if possible; read the whole INSTALL.md first; verify SHA256s; make the backup and copy it to two places before installing; keep Fire OS off Wi-Fi; never rush the flash.
4. **O4 — No screen, no feedback channel.** The Dot has no display. Setup, pairing status, errors, and Muse's replies are all communicated through a 12-LED ring, earcons, and speech. Debugging a failed pairing or a failed Noise handshake on a headless device, over SSH, with only ring states to show the user, is slow. **Mitigation:** make the bridge log verbose and structured (what step failed, with the server's error, not just "auth failed"), and make the ring states unambiguous (Listening vs Speaking vs Error must be distinguishable at a glance).
5. **O5 — Latency will disappoint if it is compared to Alexa.** hey-muse measured 7–11 s end-to-end on a Show 5, most of it Muse thinking. The voice-note path adds upload + transcribe + subscribe + TTS on top. A 10–15 s answer is the *expected* behaviour, not a bug, and long Muse answers will take longer to speak than to think. **Mitigation:** set the expectation in the plan and in the README; consider a "thinking" earcon / ring state so the user knows the Dot heard them; do not try to fix latency by truncating answers.
6. **O6 — Protocol drift.** Meta can change pairing, Noise parameters, or the chat endpoints at any time, with no notice to a Rust port that is not theirs. The SDK is under active development. A working Muse Dot can break overnight through no fault of the fork. **Mitigation:** pin the SDK snapshot, watch the upstream repo, keep the modular-pipeline backend as a working fallback (Phase 6), and keep the Muse client isolated in one module so a protocol change is a contained fix.
7. **O7 — TTS quality decides whether it feels like Muse.** Muse returns text; the voice is entirely the builder's choice. A bad TTS voice (robotic Pico, or a cloud voice that does not match Bradley's expectation) will make a correct system feel wrong, and a cloud TTS adds cost and latency per turn. **Mitigation:** decide the voice early (U8), test it on the real Dot speaker (not headphones), and keep the TTS provider/voice as config so it can be changed without rebuilding.
8. **O8 — The bridge host must be always-on and on the LAN.** If the bridge is a laptop that sleeps, the Dot is a paperweight. If it is a VM that reboots hourly (like this VM), the Dot will flap. The host choice (Phase 2) is a real infrastructure decision, not a detail.
9. **O9 — Privacy: a microphone in a room, attached to a personal agent.** The Dot's hardware mute is a hard gate and `dotdot` enforces it, but once a turn starts, audio goes to Meta's Muse VM, the transcript and reply live in Bradley's Muse chat, and the reply is spoken aloud. A false wake (U10) in a private conversation is a real, if small, exposure. **Mitigation:** hardware mute respected and tested (Phase 5 step 4), wake word off by default in the SDK's own design and only enabled deliberately here, no idle streaming (verified in Phase 0), and a conscious answer to U15 before the Dot goes in a bedroom or shared space.

## 7. Security & privacy rules for the build

- **Secrets:** `MUSE_SDK_TOKEN` (`mgst_…`), device tokens, `DOTDOT_TOKEN`, TTS/STT/LLM API keys — in `.env` / environment only, `chmod 600`, never in TOML, never in git, never in an issue, screenshot, or log line. Pairing file (`pairing.json` / `muse.json`) is 0600, atomic write, and gitignored. Rotate the `DOTDOT_TOKEN` when the Dot is deployed to a new network.
- **Network:** bridge on LAN / Tailscale only. No port-forwarding of 8765. If the Dot and bridge are ever separated by an untrusted network, terminate TLS in front of the bridge (Caddy/nginx) and set `bridge.host = "127.0.0.1"`.
- **Muse's reach:** the bridge host must **not** offer `system.run`, `file.read`, `file.write`, or any shell/file command to Muse. v1 offers either no commands or a small, explicit `echo.*` allowlist (timers, alarms, volume, stop), each with a real local implementation. A command Muse can invoke is a command that can be invoked by anyone who can speak to the Dot.
- **Mute is a hard boundary:** hardware mute gates the mic in the satellite *and* is propagated to the backend. Test it (Phase 5 step 4). Do not add a software "unmute" path.
- **No idle audio:** the satellite streams only after a local trigger (button or on-device wake word). Verify by watching bridge logs during an idle hour in Phase 0 — zero uplink frames.
- **Pairing:** only on a trusted network, only when started on the device, 10-minute window. Community pairing has no MITM protection; do not pair on hotel / public Wi-Fi.
- **Logs:** never log token bytes, pairing file contents, audio, transcripts, or Muse replies at a level that leaves the host. Debug logs stay on the bridge host.

## 8. Decisions needed from Bradley (before Phase 4)

1. Which Dot (U1) — and is a spare acceptable, or is this *the* Dot?
2. Which bridge host (U3) — Pi, mini PC, existing server, or Windows/WSL?
3. SDK token (U5) — create one at `gadgets.muse.ai`, or reuse an existing one?
4. Chat target (U9) — main chat or a dedicated side chat for the Dot?
5. TTS voice (U8) — cloud (which provider/voice?) or local? Does he want it to sound like Helio?
6. Wake word (U10) — is Action-button-only acceptable for v1 if "Hey Muse" is unreliable?
7. Device commands (U12) — none in v1, or timers/alarms/volume/stop?
8. Room (U15) — where does the Dot live, and is spoken-aloud Muse content okay there?
9. Route ( §4 ) — native Rust (A), native with borrowed pairing (A2, recommended), or a sidecar (B/C)? This is decided *after* the Phase 3 spike, not before it.

## 9. Effort estimate (rough, in focused work — not calendar time)

| Phase | Estimate | Notes |
|---|---|---|
| 0 — Prove stock `dotdot` | 0.5–1 day | Excludes the flash itself. |
| 1 — Nura install | 2–4 hours, one evening | Mostly waiting and reading. Brick risk, not time risk. |
| 2 — Bridge host | 2–4 hours | Longer if a new Pi/mini PC must be bought and set up. |
| 3 — Muse spike (3A+3B+3C) | 0.5–1 day | The highest-value day in the plan. |
| 4 — Native Rust backend | 1–3 days (good case) / 1–2 weeks (bad case) | The range is almost entirely O1. |
| 5 — Acceptance testing | 0.5–1 day | Including the overnight soak. |
| 6 — Deploy & docs | 0.5 day | |
| **Total, good case** | **~4–6 focused days** | Plus the Dot flash evening. |
| **Total, bad case** | **~2–3 weeks** | If the Noise/pairing port or stock `dotdot` fights back. |

These are not promises. The spike (Phase 3) is what turns the range into a number.

## 10. Definition of done (v1)

- [ ] Stock `dotdot` (modular-pipeline) round trip works on the real Dot (Phase 0 gate passed).
- [ ] Dot is on Nura, backed up twice, and on the same network as the bridge (Phase 1 gate passed).
- [ ] Muse backend is merged to `main` in `dsenginr/echo-assistant`, `cargo fmt` / `clippy -D warnings` / `cargo test` green, README + SECURITY.md updated, no secrets in the diff.
- [ ] The Dot answers Bradley's own Muse by voice, in a single turn, from the Action button (and from "Hey Muse" if Spike 3C passed), with Muse's conversation context, repeatedly, after a reboot of Dot and bridge.
- [ ] Hardware mute is respected; no audio streams while idle; the ring shows Listening / Speaking / Error unambiguously.
- [ ] A turn that Muse cannot answer fails with an Error state and a spoken/logged reason, not a hang.
- [ ] Rollback to modular-pipeline is a config change, verified once.
- [ ] The plan's unknowns U1–U16 are each marked resolved (with the answer) or explicitly deferred, in the repo.

## Appendix A — Config sketch (proposed, not final)

```toml
# config.local.toml (secrets live in .env, never here)
backend = "muse"

[satellite]
wake_word_phrase = "hey muse"
# wake_word_threshold = 0.25  # tune after Spike 3C
# wake_word_score = 1.5

[backends.muse]
# Muse Gadget SDK token: env MUSE_SDK_TOKEN (mgst_...), never in TOML.
sdk_token_env = "MUSE_SDK_TOKEN"
# Pairing + device tokens, 0600, gitignored. Created by `dotdot muse pair`
# (or imported from hey-muse musepair / musegadget pair — see Phase 3).
pairing_path = "/var/lib/dotdot/muse/pairing.json"
identity_path = "/var/lib/dotdot/muse/identity.json"
# Which Muse chat Dot turns go into: "" = main chat, or a side-chat session id.
session_id = ""
# Voice-note turn limits. modular-pipeline defaults to 20 s; hey-muse allows 60 s.
max_utterance_sec = 30.0
# TTS for Muse's text replies — reuse the modular TTS shape.
tts_base_url = "https://api.openai.com/v1"
tts_model = "gpt-4o-mini-tts"
tts_voice = "TBD — see U8"
tts_api_key_env = "TTS_API_KEY"
# Commands Muse may invoke on this device. Empty = Q&A only (valid v1).
commands = []
# commands = ["echo.stop", "echo.set_volume", "echo.start_timer", "echo.list_timers"]
```

## Appendix B — Test log template (fill in during Phases 0, 3, 5)

| Date | Phase | Test | Result | Time (s) | Notes |
|---|---|---|---|---|---|
| | 0 | Modular round trip, Action button | | | |
| | 0 | Wake word "hey dot", quiet | | | |
| | 0 | Idle hour — uplink frames | | | must be 0 |
| | 3A | `musecheck` WAV round trip | | | transcript / reply / time |
| | 3B | Python voice-note graft | | | |
| | 3B | `voice-call` WAV round trip | | | admitted? time? |
| | 3C | "hey muse", quiet / background | | | hits / misses / false wakes |
| | 5 | 10 Action-button turns | | | |
| | 5 | Mute mid-turn / idle | | | |
| | 5 | Overnight soak | | | still answering? tokens rotated? |
| | 5 | Unpair / re-pair drill | | | |

## References

- This repo (fork): <https://github.com/dsenginr/echo-assistant> — `README.md`, `config.example.toml`, `src/backends/mod.rs`, `src/backends/modular.rs`, `src/bridge/server.rs`, `src/satellite/daemon.rs`, `src/satellite/hardware.rs`, `docs/SECURITY.md`, `docs/WAKEWORD.md`, `CONTRIBUTING.md`
- Upstream: <https://github.com/buddyh/dotdot>
- Nura / postmarketOS for biscuit: <https://github.com/liamtw22/pmaports-biscuit> — `installer/INSTALL.md`
- Muse Gadget SDK (official): <https://github.com/facebookincubator/muse-gadget-sdk> — `linux/README.md` (Linux Device SDK, pairing, `voice-call`, wake word, `send-user-msg`), `esp32/components/muse/muse_chat_session.cpp` (voice-note + dictation flows)
- Protocol spec extracted from the Python SDK: <https://github.com/arvindavidson/lux-watch/blob/main/docs/PROTOCOL.md> — Noise XX, framing, `fetch_vms`, `/link-control`, `/chat/stream`, `/chat/subscribe`, BLE pairing v5
- hey-muse (Go Muse client + TECHO5, the working reference): <https://github.com/wobsoriano/hey-muse> — `docs/muse.md` (how it works, `muse.json`, limits), `docs/getting-started.md` (unlock/flash), `echod/internal/lib/muse/`
- Muse Gadget SDK tokens: <https://gadgets.muse.ai> (Account → SDK tokens)
- Step-by-step Linux SDK guide: <https://lleg.dev/guides/muse-gadget-raspberry-pi-setup/>
- ESP32 gadget walkthrough (pairing, TTS, Noise data path): <https://wiki.seeedstudio.com/respeaker_xvf3800_muse_gadget/>

*Versions / dates in this plan are as observed 2026-12-10–11. Upstream `dotdot`, the Muse Gadget SDK, and hey-muse are all under active development — re-check the linked pages before starting each phase, and note the commit you actually built against.*
