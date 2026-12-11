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
| `noise/transport.py`, `streaming.py` | `src/muse/transport.rs` | M2 |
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

The golden vectors in `tests/vectors/muse/` are produced by the scripts in `tools/muse-vectors/`, run against a checkout of the SDK at the pinned commit above. Rust unit tests check byte equality against them. Exact commands: TODO (filled in by M2).

## Setup

TODO

## Pairing

TODO

## Troubleshooting

TODO
