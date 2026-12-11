# Security Policy & Threat Model

This document describes the security assumptions, privacy invariants, hardening recommendations, and vulnerability disclosure process for `dotdot`.

---

## Threat Model

`dotdot` connects an Echo Dot 2nd Gen (running Nura / postmarketOS) to a Linux host running `dotdot bridge` over a single WebSocket connection carrying raw 16 kHz PCM audio and JSON control messages.

### In Scope
- Protecting the bridge WebSocket endpoint against unauthorized LAN clients via a shared secret Bearer token.
- Preventing idle microphone audio from leaving the Echo Dot before an explicit user trigger.
- Enforcing the Echo Dot's physical hardware mute state as a hard privacy boundary.
- Isolating bridge voice audio from the host desktop's default microphone and speakers via dedicated PipeWire virtual nodes.
- Keeping credentials, tokens, and browser cookies out of source control and out of config TOML files.

### Out of Scope
- **Exposing plaintext `ws://` to the public internet.** `dotdot bridge` intentionally speaks plain WebSocket (`ws://`) without built-in TLS to stay simple and fast on a private network. Do **not** port-forward port `8765` to the public internet without a TLS-terminating reverse proxy (`wss://`) or an encrypted overlay network.
- Compromised root access on either the Linux bridge host or the Echo Dot itself.

---

## Network Boundary (LAN / Tailscale)

- Run `dotdot` on a **trusted private LAN** or over an encrypted mesh VPN such as **Tailscale** or **WireGuard**.
- `satellite.bridge_url` accepts both `ws://` and `wss://` (with `rustls` + WebPKI roots compiled in). If you traverse an untrusted network, terminate TLS in front of `dotdot bridge` (for example with Caddy or nginx) and set `bridge.host = "127.0.0.1"`.
- On a multi-user or guest-accessible Wi-Fi network, bind `bridge.host` to your specific LAN or Tailscale interface IP and restrict TCP port `8765` with your host firewall (`ufw`, `nftables`, `firewalld`) so only your Echo Dot(s) can connect.

---

## Constant-Time Bearer Token Authentication

- Every WebSocket upgrade to `/ws` must present `Authorization: Bearer <token>`.
- The expected secret is loaded from the environment variable named by `bridge.auth_token_env` (default `DOTDOT_TOKEN`), resolved from the process environment or `.env` — never embedded directly in `config.local.toml`.
- Token comparison uses constant-time byte equality via the [`subtle`](https://crates.io/crates/subtle) crate to mitigate timing side-channel attacks.
- `dotdot init` generates a cryptographically random token for `.env`. Rotate it by regenerating `DOTDOT_TOKEN` in `.env` and re-running `dotdot deploy`.

---

## Audio & Hardware Mute Privacy Invariants

1. **No continuous cloud/bridge audio streaming:** While `idle`, `dotdot satellite` does **not** stream microphone audio to `dotdot bridge`. Audio streaming begins only when triggered by:
   - Pressing the physical Action button (`mt6779-keypad`, keycode `583`), or
   - Detecting the configured wake word **locally on the Echo Dot** via `sherpa-onnx` or `libmuse_wakeword.so`.
   - When `wake_word_preroll_ms > 0`, the satellite buffers only the last N milliseconds (default `1000` ms, capped at `3000` ms) in local RAM so one-breath phrases keep their opening words. That buffer is wiped immediately on mute, active session, or socket disconnect and is **never** transmitted unless a local wake-word detection fires.
2. **Hardware mute enforcement:** The Echo Dot's physical mute button state is read from Nura's `/run/biscuit-audio/muted`. While muted:
   - The Echo Dot LED ring stays solid red (ring animations never override it).
   - Microphone uplink frames are hard-gated and never transmitted while muted.
   - The mute state is propagated to the bridge backend (`ControlMessage::Mute`).
3. **Bounded session duration:** `bridge.idle_timeout_sec` (default `90` s) and `bridge.max_call_duration_sec` (default `1800` s) automatically close idle or runaway voice sessions.

---

## PipeWire & Browser Isolation

- `dotdot bridge` creates three dedicated virtual PipeWire nodes (`dotdot_mic_sink`, `dotdot_mic`, `dotdot_spk_sink`) and launches Chrome/Chromium with `PULSE_SOURCE=dotdot_mic` and `PULSE_SINK=dotdot_spk_sink`.
- Your host's default desktop microphone and speakers are **never** modified or captured.
- Chrome's DevTools Protocol (CDP) remote debugging endpoint is bound to loopback (`127.0.0.1`) on an ephemeral port. Because loopback DevTools is unauthenticated, run `dotdot bridge` only on a trusted single-user host (or inside a dedicated network namespace/container on shared machines).
- On teardown, `dotdot` unloads only the PipeWire module IDs it loaded.

---

## Muse Backend Security & Privacy (`backend = "muse"`)

When running standalone on the Echo Dot (`dotdot run`), there is no external bridge host and no LAN port exposed.

### Credentials & State Files on the Dot
- **State directory:** `/var/lib/dotdot/muse/` is created with mode `0700` (owned by the service user). `identity.json` (static Noise X25519 keypair + `node_id`), `pairing.json` (Muse device access/refresh tokens + VM preference), `dot.json` (dedicated chat ID), and `schedules.json` (persisted timers/alarms) are written atomically (`tmp` + `fsync` + `rename`) with mode `0600`.
- **SDK token (`MUSE_SDK_TOKEN`):** Stored only in `/var/lib/dotdot/.env` (mode `0600`), never in TOML config files, git, logs, or CLI arguments. `dotdot deploy` streams `.env` (and optional `deploy.muse_state_dir` files) over SSH stdin so secrets never appear in remote command lines or `--dry-run` output.
- **If the Dot is lost, stolen, or sold:**
  1. Remove the device in the Muse phone app (immediately revokes its device tokens).
  2. Rotate or revoke the SDK token at <https://gadgets.muse.ai>.
  3. Before giving away or selling the Dot, run `dotdot muse unpair` and wipe `/var/lib/dotdot`.

### Zero LAN Exposure in Standalone Mode
- `dotdot run` binds its internal bridge WebSocket exclusively on `127.0.0.1:0` (ephemeral loopback port) protected by a fresh per-process random Bearer token. No LAN port is opened.
- Harden SSH on the Dot with key-only authentication and remove Nura's default password during bring-up.

### Least-Privilege Command Allowlist
- Muse's reach on the Dot is strictly limited to `device.guide` plus the explicit `[backends.muse] commands` allowlist (at most 9 built-in `dot.*` commands: stop, volume get/set, timers, alarms).
- Unknown command names are rejected at config load time (`AppConfig` validation) and refused at runtime. There is **no** shell execution, **no** arbitrary file access, and **no** command that can open the microphone or change hardware mute state.

### Transport Security, Clock Gate & Log Redaction
- All outbound Muse API and WebSocket connections use `rustls` with WebPKI root certificates (no TLS verification bypass; cross-origin redirects are rejected so Bearer tokens never leak) and Noise XX end-to-end encryption over the gadget link.
- Because the Echo Dot 2nd Gen boots with a 2010 clock after power loss, `MuseService` enforces a clock gate (`>= 2026`) before making TLS or token-refresh requests.
- Normal `info` logs never print SDK tokens, device tokens, audio bytes, transcripts, or reply text.

### Shared-Room Privacy
- Muse replies are spoken aloud in the room, and the dedicated Dot chat (`chat = "dedicated"`) keeps Dot conversations separate from your main thread, though Muse's own cross-chat memory may still draw on your account context. Treat the Dot as a shared-room speaker for your personal Muse account.

---

## Secret & Profile Hygiene

The following paths contain sensitive credentials or session cookies and are listed in `.gitignore`:

- `.env` — contains `DOTDOT_TOKEN`, `MUSE_SDK_TOKEN`, and optional `STT_API_KEY` / `LLM_API_KEY` / `TTS_API_KEY`.
- `config.local.toml` — contains local network addresses and SSH host names.
- `.chromium-profile/` — contains persistent browser cookies and authentication tokens for `chatgpt-dot-call`.
- Local Muse pairing staging directories (if using `[deploy] muse_state_dir`) — remove once deployed so rotated tokens on the Dot are not overwritten.

Recommended filesystem permissions on the host and Echo Dot:

```sh
chmod 600 .env config.local.toml
chmod 700 .chromium-profile /var/lib/dotdot/muse
```

Never attach `.env`, `.chromium-profile/`, `/var/lib/dotdot/muse/*.json`, raw `DOTDOT_TOKEN` / `MUSE_SDK_TOKEN` values, or CDP WebSocket URLs to issues or pull requests.

---

## Reporting a Vulnerability

If you discover a security vulnerability in this repository, please report it privately using **GitHub Security Advisories**:

- <https://github.com/dsenginr/echo-assistant/security/advisories/new>

Please do **not** open a public GitHub issue for suspected security vulnerabilities.

Include as much detail as possible (affected component, reproduction steps, and potential impact). `dotdot` is a volunteer-maintained open-source project, so reports are triaged and addressed on a **best-effort basis** with no guaranteed response SLA.
