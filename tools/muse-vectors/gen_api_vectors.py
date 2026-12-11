#!/usr/bin/env python3
"""Generate golden vectors for the account API client and the state store
(origin rule, server host allowlist, pairing validity, identity names) from the
pinned Muse Gadget SDK.

Usage:
    python3 tools/muse-vectors/gen_api_vectors.py \
        --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/api_v1.json

The SDK checkout must be at exactly PINNED_COMMIT. Only pure functions of
muse_api, server_hosts, config and identity are called; nothing touches the
network or the filesystem.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"

URLS = [
    "https://api.muse.ai",
    "https://api.muse.ai/fetch_vms?x=1",
    "https://API.Muse.AI:443/b",
    "HTTPS://api.muse.ai",
    "wss://hatch.metaaivm.com/v1/noise",
    "wss://hatch.metaaivm.com:443/v2/noise",
    "http://127.0.0.1:8080/a",
    "http://127.0.0.1:8080/b",
    "http://api.muse.ai",
    "http://api.muse.ai:443",
    "https://api.muse.ai:8443",
    "https://api.muse.ai:",
    "https://api.muse.ai:0443",
    "https://api.muse.ai:99999",
    "https://api.muse.ai:65535",
    "https://api.muse.ai:65536",
    "https://api.muse.ai:-1",
    "https://api.muse.ai:x",
    "https://api.muse.ai.example",
    "https://user@api.muse.ai",
    "https://user:pw@api.muse.ai",
    "https://evil.example\\@api.muse.ai",
    "https://api.muse.ai\\@evil.example",
    "ftp://api.muse.ai",
    "/relative",
    "relative",
    "",
    "//api.muse.ai",
    "https:api.muse.ai",
    "https:///x",
    "https://",
    "https://[api.muse.ai].evil.example",
    "https://[api.muse.ai]",
    "https://api.muse.ai]",
    "https://[::1]:8443/a",
    "https://[0:0:0:0:0:0:0:1]:8443/b",
    "https://[::1]",
    "https://[::1].evil.example",
    "https://[::2]",
    "https://[::1",
    "https://[]",
    "https://[::1]:",
    "https://[2001:DB8:0:0:0:0:0:1]/x",
    "https://[2001:db8::1]/x",
    "https://[::ffff:1.2.3.4]/x",
    " https://api.muse.ai",
    "\thttps://api.muse.ai",
    "https://api.muse.ai ",
    "https://api.mu\nse.ai",
    "https://api.muse.ai\r\nX-Injected: 1",
    "https://api.muse.ai#frag",
    "https://api.muse.ai?q",
    "https://api.muse.ai/path#a@b",
    "https://a b",
    "HtTpS://Api.Muse.Ai/x",
]

SAME_PAIRS = [
    ("https://api.muse.ai", "https://api.muse.ai/fetch_vms?x=1"),
    ("https://api.muse.ai/a", "https://API.Muse.AI:443/b"),
    ("wss://hatch.metaaivm.com/v1/noise", "wss://hatch.metaaivm.com:443/v2/noise"),
    ("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"),
    ("https://api.muse.ai", "http://api.muse.ai"),
    ("https://api.muse.ai", "http://api.muse.ai:443"),
    ("https://api.muse.ai", "https://api.muse.ai:8443"),
    ("https://api.muse.ai", "https://api.muse.ai.example"),
    ("https://api.muse.ai", "https://user@api.muse.ai"),
    ("https://api.muse.ai", "https://evil.example\\@api.muse.ai"),
    ("https://api.muse.ai", "https://api.muse.ai:99999"),
    ("https://api.muse.ai", "ftp://api.muse.ai"),
    ("https://api.muse.ai", "/relative"),
    ("wss://hatch.metaaivm.com", "https://hatch.metaaivm.com"),
    ("https://api.muse.ai", "https://[api.muse.ai].evil.example"),
    ("https://api.muse.ai", "https://[api.muse.ai]"),
    ("https://api.muse.ai", "https://api.muse.ai]"),
    ("https://[::1]:8443/a", "https://[0:0:0:0:0:0:0:1]:8443/b"),
    ("https://[::1]", "https://[::1].evil.example"),
    ("https://[::1]", "https://[::2]"),
    ("/relative", "/relative"),
    ("", ""),
]

API_VALUES = [
    "https://api.muse.ai", "https://hatch-api.meta.ai", "http://api.muse.ai", "HTTPS://api.muse.ai",
    "https://API.MUSE.AI", "api.muse.ai", "//api.muse.ai", "https://api.muse.ai/", "https://api.muse.ai/hatch",
    "https://api.muse.ai?x=1", "https://api.muse.ai#x", "https://api.muse.ai.", "https://api.muse.ai:443",
    "https://api.muse.ai:8443", "https://user@api.muse.ai", "https://api.muse.ai@evil.example",
    "https://api.muse.ai\\@evil.example", "https://evil.example/https://api.muse.ai",
    "https://api.muse.ai.evil.example", "https://evilapi.muse.ai", "https://evil.api.muse.ai",
    "https://muse.ai", "https://evilmuse.ai", "https://meta.ai", "https://evil.meta.ai",
    "https://www.meta.ai", "https://hatch-api.meta.ai.evil.example", "https://hatch.metaaivm.com",
    "https://vm-1.metaaivm.com", " https://api.muse.ai", "https://api.muse.ai ",
    "https://api.muse.ai\r\nX-Injected: 1", "wss://api.muse.ai", "",
]
NOISE_VALUES = [
    "hatch.metaaivm.com", "evilmetaaivm.com", "metaaivm.com", "metaaivm.com.evil.com",
    "hatch.metaaivm.com.evil.com", "evil.hatch.metaaivm.com", "hatchmetaaivm.com", "vm-1.metaaivm.com",
    "0123abcd-0000-4000-8000-000000000000.metaaivm.com", "HATCH.METAAIVM.COM", "hatch.metaaivm.com.",
    "hatch.metaaivm.com:443", "hatch.metaaivm.com:8443", "user@hatch.metaaivm.com",
    "hatch.metaaivm.com@evil.com", "https://hatch.metaaivm.com", "wss://hatch.metaaivm.com",
    "hatch.metaaivm.com/", "hatch.metaaivm.com/v1/noise", "hatch.metaaivm.com?vm_id=x",
    "hatch.metaaivm.com\r\nX-Injected: 1", " hatch.metaaivm.com", "hatch.metaaivm.com ",
    "api.muse.ai", "evil.example", "",
]

NODE_IDS = [
    "gadget-abcdef", "homelink-abcdef", "gadget-ABCDEF", "gadget-abc", "gadget-abcdef\n", "gadget-abcdefg",
    "-abcdef", "gadget-", "gadget", "Gadget-abcdef", "gad-get-abcdef", "g4dget-abcdef", "gadget-abcdeg",
    "gadget--abcdef", "", " gadget-abcdef",
]

SDK_TOKENS = [
    "mgst_" + "A" * 42 + "w", "mgst_short", "mgst_" + "A" * 43 + "x", "mgst_" + "A" * 42 + "B",
    "mgst_" + "A" * 42 + "A", "mgst_" + "A" * 42 + "Q", "mgst_" + "-_" * 21 + "w",
    "mgst_" + "A" * 44, "xgst_" + "A" * 42 + "w", "mgst_" + "A" * 42 + "w\n", "", "mgst_",
]

TOKENS = {"access_token": "a", "refresh_token": "r"}
PAIRINGS = [
    {**TOKENS, "node_id": "gadget-abcdef"},
    {**TOKENS, "node_id": "homelink-abcdef", "access_token_saved_at": 1700000000},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": 1700000000.5},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": 0},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": -1},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": "5"},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": True},
    {**TOKENS, "node_id": "gadget-abcdef", "access_token_saved_at": None},
    {**TOKENS},
    {**TOKENS, "node_id": None},
    {**TOKENS, "node_id": 7},
    {**TOKENS, "node_id": "gadget-ABCDEF"},
    {**TOKENS, "node_id": "gadget-abcdef\n"},
    {"access_token": "a", "node_id": "gadget-abcdef"},
    {"refresh_token": "r", "node_id": "gadget-abcdef"},
    {"access_token": "  ", "refresh_token": "r", "node_id": "gadget-abcdef"},
    {"access_token": "a", "refresh_token": "", "node_id": "gadget-abcdef"},
    {"access_token": 5, "refresh_token": "r", "node_id": "gadget-abcdef"},
    {"access_token": ["a"], "refresh_token": "r", "node_id": "gadget-abcdef"},
    {},
]

MAC_BYTES = ["ffffffffffff", "000000000000", "010203040506", "fcfdfeff0001", "02abcdef0123", "a1b2c3d4e5f6"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sdk = Path(args.sdk).resolve()

    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if head != PINNED_COMMIT:
        print(f"refusing: SDK is at {head}, expected {PINNED_COMMIT}", file=sys.stderr)
        return 1

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(sdk / "linux" / "src"))
    os.environ.pop("MUSEGADGET_CUSTOM_SERVER_HOSTS", None)
    from musegadget import config, identity, muse_api, server_hosts

    origin = []
    for url in URLS:
        o = muse_api._origin(url)
        origin.append({"url": url, "origin": list(o) if o else None})

    same = [{"url": a, "target": b, "same": muse_api.same_origin(a, b)} for a, b in SAME_PAIRS]

    def listed(values, check):
        rows = []
        for v in values:
            os.environ.pop("MUSEGADGET_CUSTOM_SERVER_HOSTS", None)
            strict = check(v)
            os.environ["MUSEGADGET_CUSTOM_SERVER_HOSTS"] = "1"
            custom = check(v)
            os.environ.pop("MUSEGADGET_CUSTOM_SERVER_HOSTS", None)
            rows.append({"value": v, "allowed": strict, "allowed_custom": custom})
        return rows

    noise_default = []
    for v in NOISE_VALUES:
        noise_default.append({"value": v, "host": server_hosts.noise_host(v)})

    roots = []
    for v in API_VALUES:
        roots.append({"value": v, "root": muse_api.api_root(v)})

    tokens = []
    for t in SDK_TOKENS:
        try:
            os.environ[config.SDK_TOKEN_ENV] = t
            ok = config.sdk_token(Path("/nonexistent-dotdot-vector-dir")) is not None
        except ValueError:
            ok = False
        os.environ.pop(config.SDK_TOKEN_ENV, None)
        tokens.append({"token": t, "valid": ok})
    hints = [{"token": t, "hint": config.sdk_token_hint(t), "fingerprint": config.sdk_token_fingerprint(t)}
             for t in (None, "mgst_" + "A" * 42 + "w", "mgst_" + "B" * 42 + "A")]

    nodes = [{"value": v, "valid": identity.Identity("02:00:00:ab:cd:ef").paired_node_id({"node_id": v}) is not None}
             for v in NODE_IDS]

    pairings = [{"pairing": p, "problem": config.pairing_problem(p)} for p in PAIRINGS]

    idents = []
    for raw in MAC_BYTES:
        mac = identity.generate_mac(lambda n, raw=raw: bytes.fromhex(raw)[:n])
        ident = identity.Identity(mac)
        idents.append({
            "random_hex": raw, "mac": mac, "suffix": ident.suffix, "setup_node_id": ident.setup_node_id,
            "device_id": ident.device_id, "ble_name": ident.ble_name,
        })

    vms = [
        {"vm_id": "a", "vm_name": "n1"},
        {"vm_id": "", "vm_name": "n2", "is_default": True},
        {"vm_id": "c", "vm_name": "n3"},
    ]
    from musegadget import service
    selects = []
    for pref in (None, "", "a", "c", "n2", "n1", "zzz", "n3"):
        got = service.select_vm(vms, pref)
        selects.append({"preferred": pref, "selected": vms.index(got) if got else None})
    assert service.select_vm([], None) is None

    doc = {
        "sdk_commit": PINNED_COMMIT,
        "origin": origin,
        "same_origin": same,
        "api_allowed": listed(API_VALUES, server_hosts.api_allowed),
        "noise_allowed": listed(NOISE_VALUES, server_hosts.noise_allowed),
        "noise_host": noise_default,
        "api_root": roots,
        "sdk_token": tokens,
        "sdk_token_hint": hints,
        "node_id": nodes,
        "pairing_problem": pairings,
        "identity": idents,
        "select_vm": {"vms": vms, "cases": selects},
    }
    text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(text)
    print(f"wrote {args.out}: origin={len(origin)} bytes={len(text)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
