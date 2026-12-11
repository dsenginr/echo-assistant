# Contributing to `dotdot`

Thanks for your interest in contributing to `dotdot` (`dotdot-bridge`). Bug reports, documentation improvements, backend integrations, and pull requests are welcome.

---

## Development Setup

### Prerequisites
- **Rust 1.88+** (edition 2024; see `rust-version` in `Cargo.toml`) with `rustfmt` and `clippy`:
  ```sh
  rustup component add rustfmt clippy
  ```
- **Linux host with PipeWire** (`pactl`, `pacat`) if testing live bridge audio routing.
- **Google Chrome or Chromium** if testing the `chatgpt-dot-call` CDP backend.

### Standard Checks

All pull requests are validated by GitHub Actions (`.github/workflows/ci.yml`). Run the same checks locally before opening a PR:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

To auto-format your changes:

```sh
cargo fmt
```

---

## Repository Layout

```text
dotdot/
├── Cargo.toml                         # Crate metadata (`dotdot-bridge`, bin `dotdot`)
├── config.example.toml                # Documented configuration template (validated by unit tests)
├── install.sh                         # POSIX installer for prebuilt Linux release binaries
├── src/
│   ├── main.rs                        # CLI entry point (clap subcommands)
│   ├── lib.rs                         # Library module exports
│   ├── config.rs                      # Typed TOML config + .env secret resolution
│   ├── protocol.rs                    # Binary PCM framing & JSON WebSocket control messages
│   ├── pipewire.rs                    # Isolated PipeWire virtual mic/speaker bus
│   ├── cdp.rs                         # Minimal Chrome DevTools Protocol client
│   ├── bridge/                        # WebSocket bridge server + session lifecycle
│   ├── backends/                      # Voice backends (`muse`, `chatgpt-dot-call`, `modular-pipeline`, `loopback`)
│   ├── muse/                          # Muse Gadget protocol, service, commands, BLE pairing, realtime voice (see NOTICE)
│   ├── satellite/                     # Echo Dot daemon (mic hub, LED ring, evdev, sherpa/muse wake word + pre-roll)
│   └── cli/                           # `init`, `login`, `doctor`, `deploy`, `install-service`
├── tests/
│   ├── muse_conformance.rs            # End-to-end Rust client conformance suite against the SDK fake VM
│   └── vectors/muse/                  # Deterministic golden vectors + verbatim SDK vectors
├── tools/
│   ├── muse-vectors/                  # Vector generators pinned to the SDK commit
│   └── muse-fakevm/                   # Standalone fake Muse VM harness wrapping the SDK responder
├── deploy/
│   ├── openrc/dotdot-satellite.initd  # OpenRC service for bridge-host mode (`satellite run`, CPU 1-3 pinned)
│   ├── openrc/dotdot.initd            # OpenRC service for standalone mode (`dotdot run`, CPU 1-3 pinned)
│   └── systemd/dotdot-bridge.service  # Host systemd user service
├── NOTICE                             # Third-party (Apache-2.0) attribution
├── docs/
│   ├── MUSE.md                        # Muse backend setup, pairing, module map, troubleshooting
│   ├── SECURITY.md                    # Threat model, Muse token hygiene & vulnerability reporting
│   └── WAKEWORD.md                    # On-device `sherpa-onnx` wake-word guide
└── .github/workflows/
    ├── ci.yml                         # Format, locked clippy/tests, and Muse conformance/vector reproducibility
    └── release.yml                    # Tagged builds (`x86_64`, `aarch64-gnu`, `aarch64-musl`) & GitHub Release
```

---

## Cross-Compiling for the Echo Dot (`aarch64-unknown-linux-musl`)

The Echo Dot 2nd Gen runs postmarketOS (Alpine Linux, `aarch64`, musl libc). The cleanest way to cross-compile the satellite binary from an `x86_64` Linux host is with [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) and Zig:

1. Add the Rust target:
   ```sh
   rustup target add aarch64-unknown-linux-musl
   ```
2. Install `zig` and `cargo-zigbuild`:
   ```sh
   cargo install cargo-zigbuild
   ```
3. Build with **`-C target-feature=-crt-static`** (required — see below):
   ```sh
   RUSTFLAGS="-C target-feature=-crt-static" \
     cargo zigbuild --release --target aarch64-unknown-linux-musl
   ```

### Why `-C target-feature=-crt-static` is mandatory

Rust's `aarch64-unknown-linux-musl` target defaults to static C runtime linking (`+crt-static`). Under musl, statically linked binaries **cannot call `dlopen()` at runtime**.

Because `dotdot` dynamically loads `libsherpa-onnx-c-api.so` or `libmuse_wakeword.so` via `libloading` (`dlopen`) when on-device wake word is enabled, the binary **must** be dynamically linked against musl's dynamic loader (`/lib/ld-musl-aarch64.so.1`).

Verify the resulting binary before deploying:

```sh
file target/aarch64-unknown-linux-musl/release/dotdot
```

Expected output includes:

```text
ELF 64-bit LSB pie executable, ARM aarch64, ..., dynamically linked, interpreter /lib/ld-musl-aarch64.so.1, stripped
```

To deploy your locally cross-compiled binary instead of downloading a GitHub Release artifact, set `deploy.satellite_binary_path` in `config.local.toml`:

```toml
[deploy]
satellite_binary_path = "target/aarch64-unknown-linux-musl/release/dotdot"
```

---

## Debugging the audio path without any cloud service

- **`loopback` backend** (`[bridge] backend = "loopback"`, tuned via `[backends.loopback]`): each utterance the VAD captures is streamed straight back to the Dot's speaker. It needs no network or credentials and proves the mic hub, VAD, bridge link, speaker, ring, button and mute end to end.
- **`dotdot run`** runs the bridge and the satellite in one process. The bridge binds an ephemeral `127.0.0.1` port (ignoring `bridge.host` / `bridge.port`) and is protected by a random per-process bearer token, so `DOTDOT_TOKEN` is not needed. It is what the `dotdot` OpenRC service runs; deploy it with `[deploy] mode = "standalone"`. Keep `dotdot bridge` + `dotdot satellite run` for the two-host layout.

---

## Muse Dependencies & Conformance Jobs

### Dependencies (all pure Rust, no new C system libraries)
The Muse backend adds only pure-Rust crates so `aarch64-unknown-linux-musl` cross-compilation needs no extra C headers or `pkg-config`:
- **Noise XX & BLE pairing crypto:** `aes-gcm` (with `zeroize`), `x25519-dalek`, `p256`, `hkdf`, `hmac`, `sha2`, `zeroize` (pinned to exact audited versions in `Cargo.toml`).
- **BlueZ D-Bus GATT peripheral:** `zbus` (`default-features = false, features = ["tokio"]`, pure Rust — no `libdbus`).
- **MP3 TTS decoding:** `symphonia` (`default-features = false, features = ["mp3"]`).
- **Identifiers:** `uuid` (`v4`).

Keep `Cargo.lock` up to date whenever `Cargo.toml` changes: both CI (`ci.yml`) and tagged release builds (`release.yml`) pass `--locked`.

### Vector Reproducibility & Fake VM Conformance (`muse-conformance` CI job)
In addition to `Format, Clippy & Test`, `.github/workflows/ci.yml` runs `muse-conformance` against a checkout of `facebookincubator/muse-gadget-sdk` pinned to commit `32258a9ad96e25523be1d6b36817df13ce5606a6`:

1. **Vector reproducibility:** Regenerates every `tools/muse-vectors/gen_*.py` into a temporary directory and asserts byte-for-byte equality with `tests/vectors/muse/*_v1.json`.
2. **Fake VM conformance:** Runs `cargo test --test muse_conformance -- --ignored` against `tools/muse-fakevm/fakevm.py` (the SDK's own Noise responder, framing, and envelope code behind a real `websockets` server).
3. **Verbatim SDK vectors:** Runs `cargo test --lib muse::ble -- --ignored` and `cargo test --lib muse::voice_call -- --ignored` to verify `tests/vectors/muse/link_pairing_v5.json` and `tests/vectors/muse/realtime_voice.json` match the SDK checkout verbatim.

See [`docs/MUSE.md`](docs/MUSE.md#regenerating-vectors) for local commands.

---

## Licensing of ported code

The project is MIT-licensed. Files under `src/muse/` (and any other file carrying the header below) contain code ported from Meta's Muse Gadget SDK (<https://github.com/facebookincubator/muse-gadget-sdk>, Apache License 2.0) and are covered by that license; see `NOTICE`.

Every ported file must start with this header (fill in the SDK path):

```rust
// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): <sdk path>.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.
```

---

## Commit & Pull Request Hygiene

- **Keep PRs focused:** One logical change or bug fix per pull request.
- **Keep `config.example.toml` in sync:** `AppConfig` uses `#[serde(deny_unknown_fields)]`, and `src/config.rs` includes a unit test asserting that `config.example.toml` parses cleanly. Update `config.example.toml` whenever you add or rename config fields.
- **Never commit secrets or personal data:** Double-check `git diff` and `git status` before pushing. Never commit `config.local.toml`, `.env`, `.chromium-profile/`, ONNX model weights, private LAN IPs, personal hostnames, SSH keys, or ChatGPT Dot IDs.
- **Write tests for protocol, config, and state-machine changes:** Pure logic in `protocol.rs`, `config.rs`, and backend/satellite state transitions should have unit tests that run without hardware or a browser.
- **Clear commit messages:** Use concise imperative subjects (e.g., `fix(pipewire): unload virtual nodes in reverse order`).
