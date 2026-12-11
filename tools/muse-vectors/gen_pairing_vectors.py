#!/usr/bin/env python3
"""Generate golden BLE pairing vectors from Meta's Muse Gadget SDK.

Usage: gen_pairing_vectors.py --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/pairing_v1.json

Runs the SDK's own ``musegadget.pairing`` (PairingSession v5, helpers) with the
fixed keys of the SDK's ``community_app_v5`` vector, and records what it does:
sealed records in both directions, hello validation, base64url and counter
parsing, transcript errors, and the timeouts. The SDK's own vector file
(``esp32/tests/vectors/link_pairing_v5.json``) is copied verbatim into
``tests/vectors/muse/`` and covers the key schedule; this file covers what that
one doesn't. All keys are the SDK's public synthetic test keys.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"

# A syntactically valid SDK token of throwaway characters.
SDK_TOKEN = "mgst_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"[:43]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    sdk = Path(args.sdk).resolve()
    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    if head.returncode != 0 or head.stdout.strip() != PINNED_COMMIT:
        print(
            f"refusing: SDK HEAD is {head.stdout.strip() or '?'}, expected {PINNED_COMMIT}",
            file=sys.stderr,
        )
        return 1

    sys.path.insert(0, str(sdk / "linux" / "src"))
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from musegadget import pairing as p

    all_vectors = json.loads(
        (sdk / "esp32" / "tests" / "vectors" / "link_pairing_v5.json").read_text()
    )["vectors"]
    v = next(x for x in all_vectors if x["name"] == "community_app_v5")
    assert len(SDK_TOKEN) == 48 and SDK_TOKEN.startswith("mgst_")

    def unb64(text: str) -> bytes:
        return p.b64url_decode(text, 1 << 20)

    class Clock:
        now = 1000.0

        def __call__(self) -> float:
            return self.now

    def make_device(token: str | None = None) -> p.PairingSession:
        scalar = int(v["device_private_scalar_hex"], 16)
        return p.PairingSession(
            node_id=v["node_id"],
            device_id=v["device_id"],
            mac=v["mac"],
            firmware_version=v["firmware_version"],
            sdk_token=token,
            clock=Clock(),
            generate_key=lambda: ec.derive_private_key(scalar, ec.SECP256R1()),
            random_bytes=lambda n: unb64(v["device_nonce"]),
        )

    def hello(**overrides) -> dict:
        message = {
            "action": "pairing_client_hello",
            "version": 5,
            "pairing_auth": "none",
            "pairing_policy": "confirm_app",
            "mobile_pub": v["mobile_pub"],
            "mobile_nonce": v["mobile_nonce"],
        }
        message.update(overrides)
        return message

    # -- helpers ---------------------------------------------------------------

    b64_inputs = [
        ("", 4096), ("a", 4096), ("ab", 4096), ("abc", 4096), ("abcd", 4096), ("abcde", 4096),
        ("abcde", 4), ("abcd", 4), ("ab=c", 4096), ("ab=", 4096), ("ab==", 4096),
        ("ab+c", 4096), ("ab/c", 4096), ("a b", 4096), ("-_8", 4096), ("-_8=", 4096),
        ("AA", 4096), ("AB", 4096), ("AQ", 4096), ("Zg", 4096), ("Zm8", 4096),
        ("Zm9v", 4096), ("AAECAwQFBgcICQoLDA0ODw", 4096), ("\u00e9", 4096), ("ab\n", 4096),
    ]
    b64_cases = []
    for text, max_chars in b64_inputs:
        try:
            out = p.b64url_decode(text, max_chars).hex()
        except ValueError:
            out = None
        b64_cases.append({"input": text, "max_chars": max_chars, "hex": out})

    counter_inputs = [
        "0", "1", "7", "01", "0001", "42", "18446744073709551615", "18446744073709551616",
        "-1", "+1", " 1", "1 ", "1.0", "", "0x1", "١",
    ]
    counter_cases = []
    for text in counter_inputs:
        try:
            value = str(p.parse_counter(text))
        except ValueError:
            value = None
        counter_cases.append({"input": text, "value": value})

    base = dict(
        community=True, auth_epoch=0, policy=p.POLICY_APP, device_id="d", node_id="n",
        mac="m", firmware_version="1", mobile_pub="a", device_pub="b",
        mobile_nonce="c", device_nonce="e",
    )
    transcript_cases = []
    for name, change in [
        ("community_app", {}),
        ("community_button", {"policy": p.POLICY_BUTTON}),
        ("community_epoch1", {"auth_epoch": 1}),
        ("community_epoch_negative", {"auth_epoch": -1}),
        ("official_app", {"community": False, "auth_epoch": 1}),
        ("official_button", {"community": False, "auth_epoch": 1, "policy": p.POLICY_BUTTON}),
        ("official_epoch0", {"community": False, "auth_epoch": 0, "policy": p.POLICY_BUTTON}),
        ("official_epoch_negative", {"community": False, "auth_epoch": -3, "policy": p.POLICY_BUTTON}),
        ("unknown_policy", {"policy": "confirm_never"}),
        ("empty_device_id", {"device_id": ""}),
        ("empty_node_id", {"node_id": ""}),
        ("empty_mac", {"mac": ""}),
        ("empty_firmware", {"firmware_version": ""}),
        ("empty_mobile_pub", {"mobile_pub": ""}),
        ("empty_device_pub", {"device_pub": ""}),
        ("empty_mobile_nonce", {"mobile_nonce": ""}),
        ("empty_device_nonce", {"device_nonce": ""}),
    ]:
        params = {**base, **change}
        try:
            p.build_transcript(**params)
            error = False
        except ValueError:
            error = True
        transcript_cases.append({"name": name, "params": params, "error": error})

    # -- hello validation ------------------------------------------------------

    def b64(raw: bytes) -> str:
        return p.b64url_encode(raw)

    hello_cases = []
    for name, overrides in [
        ("valid", {}),
        ("version_float", {"version": 5.0}),
        ("version_4", {"version": 4}),
        ("version_string", {"version": "5"}),
        ("version_true", {"version": True}),
        ("auth_official", {"pairing_auth": "fleet_ecdsa_p256_v1"}),
        ("policy_press", {"pairing_policy": "confirm_press"}),
        ("policy_null", {"pairing_policy": None}),
        ("pub_empty", {"mobile_pub": ""}),
        ("pub_off_curve", {"mobile_pub": b64(b"\x04" + b"\0" * 64)}),
        ("pub_compressed", {"mobile_pub": b64(b"\x02" + b"\0" * 32)}),
        ("pub_padded", {"mobile_pub": v["mobile_pub"] + "="}),
        ("pub_number", {"mobile_pub": 5}),
        ("nonce_15", {"mobile_nonce": b64(b"\0" * 15)}),
        ("nonce_17", {"mobile_nonce": b64(b"\0" * 17)}),
        ("nonce_number", {"mobile_nonce": 7}),
    ]:
        message = hello(**overrides)
        try:
            ready = make_device().handle_hello(message)
            error = False
            session_id = ready["session_id"]
        except p.PairingError:
            error = True
            session_id = None
        hello_cases.append({"name": name, "message": message, "error": error, "session_id": session_id})

    # -- one session: records in both directions -------------------------------

    device = make_device(SDK_TOKEN)
    ready = device.handle_hello(hello())
    mobile_tx = AESGCM(bytes.fromhex(v["mobile_tx_key_hex"]))
    session_id = ready["session_id"]

    mobile_plaintexts = [
        '{"action":"pairing_client_finished"}',
        '{"action":"wifi_scan"}',
        '{"action":"provision_v2","ssid":"Café","password":"","access_token":"a","refresh_token":"r","token_type":"device"}',
        "x" * 300,
    ]
    mobile_records = []
    for counter, text in enumerate(mobile_plaintexts):
        sealed = mobile_tx.encrypt(
            p.record_nonce(0, counter), text.encode(), p.record_aad(session_id, 0, counter)
        )
        mobile_records.append({
            "counter": counter,
            "plaintext": text,
            "ciphertext": b64(sealed[:-16]),
            "tag": b64(sealed[-16:]),
        })
    generation = 0
    for counter, rec in enumerate(mobile_records):
        envelope = {
            "session_id": session_id,
            "counter": str(counter),
            "ciphertext": rec["ciphertext"],
            "tag": rec["tag"],
        }
        plain = device.decrypt(envelope)
        assert plain == rec["plaintext"]
        if counter == 0:
            generation = device.handle_client_finished(json.loads(plain))
            assert generation

    device_records = []
    for status, raw_json in [
        ("pairing_confirmed", None),
        ("wifi_connecting", None),
        ("wifi_connected", None),
        ("auth_ok", None),
        ("", '{"type":"wifi_scan_result","networks":[{"ssid":"HomeNet","rssi":-40,"secure":false}]}'),
        ("", '{"type":"wifi_scan_result","networks":[]}'),
        ("", "y" * 500),
    ]:
        env = (device.encrypt_json(raw_json, generation) if raw_json is not None
               else device.encrypt_status(status, generation))
        device_records.append({
            "status": status,
            "json": raw_json,
            "counter": env["counter"],
            "ciphertext": env["ciphertext"],
            "tag": env["tag"],
        })

    out = {
        "sdk_commit": PINNED_COMMIT,
        "note": "Built from the SDK's public synthetic community_app_v5 keys; the SDK token is throwaway text.",
        "timeouts": {
            "client_finished_s": p.CLIENT_FINISHED_TIMEOUT_S,
            "confirmed_s": p.CONFIRMED_TIMEOUT_S,
            "provisioning_s": p.PROVISIONING_TIMEOUT_S,
        },
        "b64url_decode": b64_cases,
        "parse_counter": counter_cases,
        "transcript_errors": transcript_cases,
        "hello_cases": hello_cases,
        "session": {
            "sdk_token": SDK_TOKEN,
            "session_id": session_id,
            "transcript_hash": ready["transcript_hash"],
        },
        "mobile_records": mobile_records,
        "device_records": device_records,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    print(
        f"wrote {args.out}: {len(b64_cases)} b64 cases, {len(hello_cases)} hello cases, "
        f"{len(mobile_records)}+{len(device_records)} records"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
