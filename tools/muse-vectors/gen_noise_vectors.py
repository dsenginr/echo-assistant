#!/usr/bin/env python3
"""Generate golden Noise XX vectors from Meta's Muse Gadget SDK.

Usage: gen_noise_vectors.py --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/noise_v1.json

Uses the SDK's own NoiseXXInitiator / NoiseXXResponder with fixed private keys
(injected by replacing the module-level key generator inside this script only).
All keys here are throwaway test keys derived from public labels.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"

LOW_ORDER_HEX = [
    "00" * 32,
    "01" + "00" * 31,
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecff" + "ff" * 29 + "7f",
    "edff" + "ff" * 29 + "7f",
    "eeff" + "ff" * 29 + "7f",
]

SMALL_LIMIT = 256  # ciphertexts up to this many plaintext bytes are stored whole
SIZES_I2R = [0, 1, 15, 16, 17, 255, 256, 1024, 4096, 65000, 65535, 65536, 70001]
SIZES_R2I = [0, 2, 31, 200, 256, 513, 2048, 65001, 0, 1]


def pattern(n: int, salt: int) -> bytes:
    return bytes(((i * 7 + 3 + salt) & 0xFF) for i in range(n))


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
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519
    from musegadget.noise import noise_xx as nx

    keyq: list[bytes] = []

    def fixed_gen():
        priv = x25519.X25519PrivateKey.from_private_bytes(keyq.pop(0))
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        return nx._X25519KeyPair(private_key=priv, public_key_bytes=pub)

    nx._generate_x25519_key_pair = fixed_gen

    def derive(hs: str, name: str) -> bytes:
        return hashlib.sha256(f"dotdot-muse-noise-vector/{hs}/{name}".encode()).digest()

    def pub(priv: bytes) -> bytes:
        return x25519.X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    def new_pair(hs: str, payload: bytes):
        keys = {n: derive(hs, n) for n in ("init_e", "init_s", "resp_e", "resp_s")}
        ini = nx.NoiseXXInitiator()
        ini.initialize()
        res = nx.NoiseXXResponder(payload)
        res.initialize()
        return keys, ini, res

    def run_msg1(keys, ini):
        keyq[:] = [keys["init_e"]]
        return ini.write_message1()

    def run_msg2(keys, res, msg1):
        keyq[:] = [keys["resp_e"], keys["resp_s"]]
        return res.read_message1_and_write_message2(msg1)

    def run_msg3(keys, ini):
        keyq[:] = [keys["init_s"]]
        return ini.write_message3()

    def kind_of(exc: Exception) -> str:
        if not isinstance(exc, nx.NoiseProtocolError):
            raise AssertionError(f"unexpected exception type {type(exc)}: {exc}")
        m = str(exc)
        if "too short" in m:
            return "short_message"
        if "low-order" in m:
            return "low_order"
        if "all-zeros" in m:
            return "all_zero_dh"
        if "decrypt failed" in m:
            return "decrypt_failed"
        raise AssertionError(f"unclassified: {m}")

    def hx(b: bytes) -> str:
        return b.hex()

    def sized(ct: bytes, plain_len: int, salt: int) -> dict:
        d = {"plaintext_len": plain_len, "plaintext_salt": salt, "ciphertext_len": len(ct),
             "ciphertext_sha256": hashlib.sha256(ct).hexdigest()}
        if plain_len <= SMALL_LIMIT:
            d["ciphertext"] = hx(ct)
        return d

    handshakes = []
    configs = [("hs1", b""), ("hs2", b""), ("hs3", b"responder-payload"), ("hs4", b"")]
    for hs, payload in configs:
        keys, ini, res = new_pair(hs, payload)
        m1 = run_msg1(keys, ini)
        m2 = run_msg2(keys, res, m1)
        got_payload = ini.read_message2(m2)
        assert got_payload == payload
        m3 = run_msg3(keys, ini)
        res.read_message3(m3)
        assert ini.handshake_hash() == res.handshake_hash()
        hh = ini.handshake_hash()
        # handshake_hash is wiped to zeros by split(); capture before.
        isend, irecv = ini.split()
        rsend, rrecv = res.split()
        i2r, r2i = [], []
        for n, size in enumerate(SIZES_I2R):
            pt = pattern(size, n)
            ct = isend.encrypt_with_ad(b"", pt)
            assert rrecv.decrypt_with_ad(b"", ct) == pt
            i2r.append(sized(ct, size, n))
        for n, size in enumerate(SIZES_R2I):
            pt = pattern(size, 100 + n)
            ct = rsend.encrypt_with_ad(b"", pt)
            assert irecv.decrypt_with_ad(b"", ct) == pt
            r2i.append(sized(ct, size, 100 + n))
        handshakes.append({
            "id": hs,
            "init_e_priv": hx(keys["init_e"]), "init_s_priv": hx(keys["init_s"]),
            "resp_e_priv": hx(keys["resp_e"]), "resp_s_priv": hx(keys["resp_s"]),
            "init_e_pub": hx(pub(keys["init_e"])), "init_s_pub": hx(pub(keys["init_s"])),
            "resp_e_pub": hx(pub(keys["resp_e"])), "resp_s_pub": hx(pub(keys["resp_s"])),
            "responder_payload": hx(payload),
            "msg1": hx(m1), "msg2": hx(m2), "msg3": hx(m3),
            "handshake_hash": hx(hh),
            "initiator_to_responder": i2r,
            "responder_to_initiator": r2i,
        })

    negatives = []

    def neg(hs_id, target, data: bytes, desc: str, exc: Exception):
        negatives.append({"handshake": hs_id, "target": target, "description": desc,
                          "input": hx(data), "expect_kind": kind_of(exc),
                          "sdk_message": str(exc)})

    def attempt(fn, *a):
        try:
            fn(*a)
        except nx.NoiseProtocolError as e:
            return e
        raise AssertionError("expected failure")

    def flip(b: bytes, i: int) -> bytes:
        return b[:i] + bytes([b[i] ^ 0x01]) + b[i + 1:]

    base = handshakes[0]
    bid = base["id"]
    m1, m2, m3 = (bytes.fromhex(base[k]) for k in ("msg1", "msg2", "msg3"))

    def fresh_to_read2():
        k, ini, res = new_pair(bid, b"")
        run_msg1(k, ini)
        return k, ini, res

    # msg2 tampering and shape
    for idx, what in ((0, "ephemeral key"), (33, "encrypted static key"), (80, "payload tag")):
        bad = flip(m2, idx)
        _, ini, _ = fresh_to_read2()
        neg(bid, "initiator_read_message2", bad, f"msg2 bit flip in {what}", attempt(ini.read_message2, bad))
    for ln in (0, 31, 32, 79, 95):
        bad = m2[:ln]
        _, ini, _ = fresh_to_read2()
        neg(bid, "initiator_read_message2", bad, f"msg2 truncated to {ln} bytes", attempt(ini.read_message2, bad))
    for lo in LOW_ORDER_HEX:
        bad = bytes.fromhex(lo) + m2[32:]
        _, ini, _ = fresh_to_read2()
        neg(bid, "initiator_read_message2", bad, f"msg2 low-order ephemeral {lo[:8]}", attempt(ini.read_message2, bad))
    # msg2 payload with extra garbage appended
    bad = m2 + b"\x00"
    _, ini, _ = fresh_to_read2()
    neg(bid, "initiator_read_message2", bad, "msg2 with an extra trailing byte", attempt(ini.read_message2, bad))

    # msg3 tampering and shape
    for idx, what in ((0, "encrypted static key"), (40, "static key tag"), (50, "payload tag")):
        bad = flip(m3, idx)
        k, ini, res = new_pair(bid, b"")
        a = run_msg1(k, ini); b = run_msg2(k, res, a)
        neg(bid, "responder_read_message3", bad, f"msg3 bit flip in {what}", attempt(res.read_message3, bad))
    for ln in (0, 47, 63):
        bad = m3[:ln]
        k, ini, res = new_pair(bid, b"")
        a = run_msg1(k, ini); run_msg2(k, res, a)
        neg(bid, "responder_read_message3", bad, f"msg3 truncated to {ln} bytes", attempt(res.read_message3, bad))

    # msg1 shape and low-order
    for ln in (0, 31):
        bad = m1[:ln]
        k, ini, res = new_pair(bid, b"")
        neg(bid, "responder_read_message1", bad, f"msg1 truncated to {ln} bytes",
            attempt(res.read_message1_and_write_message2, bad))
    for lo in LOW_ORDER_HEX:
        bad = bytes.fromhex(lo)
        k, ini, res = new_pair(bid, b"")
        keyq[:] = [k["resp_e"], k["resp_s"]]
        neg(bid, "responder_read_message1", bad, f"msg1 low-order ephemeral {lo[:8]}",
            attempt(res.read_message1_and_write_message2, bad))
    # transport: tampered, truncated, replayed ciphertext. Run against a fresh session.
    def session():
        k, ini, res = new_pair(bid, b"")
        a = run_msg1(k, ini); b = run_msg2(k, res, a)
        ini.read_message2(b); c = run_msg3(k, ini); res.read_message3(c)
        s, r = ini.split()
        rs, rr = res.split()
        return s, r, rs, rr

    s, r, rs, rr = session()
    ct0 = s.encrypt_with_ad(b"", pattern(10, 0))
    ct1 = s.encrypt_with_ad(b"", pattern(10, 1))
    for desc, bad in (("ciphertext bit flip", flip(ct0, 3)), ("tag bit flip", flip(ct0, len(ct0) - 1)),
                      ("ciphertext shorter than tag", ct0[:15]), ("empty ciphertext", b""),
                      ("second ciphertext delivered first (nonce desync)", ct1)):
        s2, r2, rs2, rr2 = session()
        neg(bid, "transport_decrypt_first_initiator_to_responder", bad, desc,
            attempt(rr2.decrypt_with_ad, b"", bad))

    # nonce cap behaviour of the SDK's CipherState itself (documented, not input-driven)
    cs = nx.CipherState(); cs.initialize_key(bytes(32))
    cs._nonce = nx.MAX_SAFE_NONCE - 1
    last = cs.encrypt_with_ad(b"", b"x")
    err = attempt(cs.encrypt_with_ad, b"", b"x")
    nonce_cap = {
        "key": "00" * 32, "max_safe_nonce": nx.MAX_SAFE_NONCE,
        "nonce_before_last_ok": nx.MAX_SAFE_NONCE - 1, "plaintext": "78",
        "last_ok_ciphertext": hx(last), "then_error_kind": "nonce_exhausted",
        "sdk_message": str(err),
    }

    out = {
        "sdk_commit": PINNED_COMMIT,
        "protocol_name": nx.PROTOCOL_NAME.decode(),
        "note": "Throwaway test keys only; derived from sha256('dotdot-muse-noise-vector/<hs>/<name>'). "
                "Plaintext byte i = (i*7+3+salt) & 0xff.",
        "low_order_points": LOW_ORDER_HEX,
        "handshakes": handshakes,
        "negatives": negatives,
        "nonce_cap": nonce_cap,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    print(f"wrote {args.out}: {len(handshakes)} handshakes, {len(negatives)} negatives")
    return 0


if __name__ == "__main__":
    sys.exit(main())
