#!/usr/bin/env python3
"""Check the trusted setup behind the pool's proof keys. Read-only.

    python3 scripts/verify_ceremony.py                    # keys and beacon
    python3 scripts/verify_ceremony.py --ref main         # upstream's newest deployment instead of the lock
    python3 scripts/verify_ceremony.py --zkeys DIR --r1cs DIR --ptau FILE   # also every contribution
    ... --out integrations/ceremony-status.v1.json        # the result the Proof page shows

1. Keys: the key in each live verifier's code is the published one, byte for byte.
2. Beacon: the ceremony's final randomness is the hash of the Testnet ledger upstream named.
3. Transcript (needs the files from upstream's ceremony page, about 100 MB):
   `snarkjs zkey verify` (iden3's tool, not upstream's ceremony-cli) checks every
   contribution against the circuit and the public powers of tau, and the key it
   exports must be the published one. The circuit must match the lock's hash.

A step that was not run is reported as "not checked", never as passed.
What a ceremony proves: the setup is safe if at least one contributor was honest.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "integrations" / "privacy-dependency-lock.v2.json"
CEREMONY = ROOT / "integrations" / "ceremony.v1.json"
RAW = "https://raw.githubusercontent.com/NethermindEth/stellar-private-payments/{ref}/deployments/testnet/{path}"
HORIZON = "https://horizon-testnet.stellar.org/ledgers/{}"
G1, G2 = 64, 128
FIXED = G1 + 3 * G2  # alpha, beta, gamma, delta


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "stealthbridge-ceremony-check"}), timeout=60) as r:
        return r.read()


def live_code(cid: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "c.wasm"
        subprocess.run(["stellar", "contract", "fetch", "--id", cid, "--network", "testnet", "-o", str(out)],
                       check=True, capture_output=True, timeout=120)
        return out.read_bytes()


def encode(vk: dict) -> tuple[bytes, bytes]:
    """A snarkjs verification key as the two blocks a verifier's code holds."""
    n = lambda x: int(x).to_bytes(32, "big")  # noqa: E731
    g1 = lambda p: n(p[0]) + n(p[1])  # noqa: E731
    g2 = lambda p: n(p[0][1]) + n(p[0][0]) + n(p[1][1]) + n(p[1][0])  # noqa: E731
    return (g1(vk["vk_alpha_1"]) + g2(vk["vk_beta_2"]) + g2(vk["vk_gamma_2"]) + g2(vk["vk_delta_2"]),
            b"".join(g1(p) for p in vk["IC"]))


def same_key(code: bytes, vk: dict) -> bool:
    fixed, inputs = encode(vk)
    return len(fixed) == FIXED and len(inputs) >= 2 * G1 and fixed in code and inputs in code


def verifiers(lock: dict, deployed: dict | None) -> list[tuple[str, str, str | None]]:
    """(circuit, contract, locked code hash) from the lock, or from an upstream manifest."""
    if deployed is not None:
        return [(f"policy_tx_2_2_{k}", v, None) for k, v in deployed["verifiers"].items()] + \
               [("keyOwnership", deployed["public_key_registry_verifier"], None)]
    out = []
    for c in lock["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"]:
        if c["role"] == "groth16-verifier":
            out.append((f"policy_tx_2_2_{c['key']}", c["id"], c["wasmSha256"]))
        elif c["role"] == "public-key-registry-verifier":
            out.append(("keyOwnership", c["id"], c["wasmSha256"]))
    return out


def check_keys(targets, ref: str, fetch=get, code=live_code) -> list[dict]:
    rows = []
    for circuit, cid, want in targets:
        vk = json.loads(fetch(RAW.format(ref=ref, path=f"circuit_keys/{circuit}_vk.json")))
        wasm = code(cid)
        sha = hashlib.sha256(wasm).hexdigest()
        rows.append({"circuit": circuit, "contract": cid, "wasmSha256": sha,
                     "keySha256": hashlib.sha256(b"".join(encode(vk))).hexdigest(),
                     "matches": same_key(wasm, vk) and want in (None, sha)})
    return rows


def check_beacon(ceremony: dict, fetch=get) -> bool:
    b = ceremony["beacon"]
    return json.loads(fetch(HORIZON.format(b["testnetLedger"])))["hash"] == b["hash"]


def transcript_ok(log: str, ceremony: dict) -> bool:
    """snarkjs's own verdict, plus the contributions and beacon upstream announced."""
    log = re.sub(r"\x1b\[[0-9;]*m", "", log)
    numbers = {int(n) for n in re.findall(r"contribution #(\d+)", log)}
    b = ceremony["beacon"]
    return ("ZKey Ok!" in log and "[ERROR]" not in log
            and numbers == set(range(1, len(ceremony["contributors"]) + 2))  # each contributor, then the beacon
            and re.search(rf"Beacon generator: {b['hash']}\b", log) is not None
            and re.search(rf"Beacon iterations Exp: {b['power']}\b", log) is not None)


def run_snarkjs(*args: str) -> str:
    r = subprocess.run(["snarkjs", *args], capture_output=True, text=True, timeout=3600)
    return r.stdout + r.stderr + ("" if r.returncode == 0 else "\n[ERROR] snarkjs failed")


def check_transcript(circuits, args, ceremony: dict, published, r1cs_hashes: dict, run=run_snarkjs) -> list[dict]:
    h = hashlib.blake2b()
    with open(args.ptau, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    if h.hexdigest() != ceremony["ptau"]["blake2b512"]:
        raise SystemExit("the powers-of-tau file is not the one the ceremony names")
    rows = []
    for c in circuits:
        r1cs, zkey = pathlib.Path(args.r1cs) / f"{c}.r1cs", pathlib.Path(args.zkeys) / f"{c}_final.zkey"
        ok = hashlib.sha256(r1cs.read_bytes()).hexdigest() == r1cs_hashes[c]["r1cs"]
        ok = ok and transcript_ok(run("zkey", "verify", str(r1cs), str(args.ptau), str(zkey)), ceremony)
        if ok:
            with tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "vk.json"
                run("zkey", "export", "verificationkey", str(zkey), str(out))
                ok = out.exists() and encode(json.loads(out.read_text())) == encode(published(c))
        rows.append({"circuit": c, "verified": ok})
    return rows


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", help="check upstream's deployment at this git ref instead of the lock's")
    for name in ("zkeys", "r1cs", "ptau"):
        p.add_argument(f"--{name}")
    p.add_argument("--out", help="write the result as JSON")
    args = p.parse_args(argv)
    files = [args.zkeys, args.r1cs, args.ptau]
    if any(files) and not all(files):
        p.error("--zkeys, --r1cs and --ptau go together")
    ceremony = json.loads(CEREMONY.read_text())
    ref = args.ref or ceremony["commit"]
    deployed = json.loads(get(RAW.format(ref=ref, path="deployments.json"))) if args.ref else None
    targets = verifiers(json.loads(LOCK.read_text()), deployed)
    keys = check_keys(targets, ref)
    beacon = check_beacon(ceremony)
    transcript = None
    if all(files):
        lock = json.loads(get(RAW.format(ref=ref, path="circuits.json")))
        published = lambda c: json.loads(get(RAW.format(ref=ref, path=f"circuit_keys/{c}_vk.json")))  # noqa: E731
        transcript = check_transcript([c for c, _, _ in targets], args, ceremony, published, lock)
    ok = all(k["matches"] for k in keys) and beacon and all(t["verified"] for t in transcript or [])
    result = {
        "schemaVersion": 1, "checkedAt": datetime.date.today().isoformat(), "network": "testnet", "upstreamRef": ref,
        "ceremony": {"date": ceremony["date"], "contributors": len(ceremony["contributors"]), "source": ceremony["source"]},
        "deployedKeys": {"status": "verified" if all(k["matches"] for k in keys) else "failed", "verifiers": keys},
        "beacon": {"status": "verified" if beacon else "failed", **ceremony["beacon"]},
        "transcript": {"status": "not checked" if transcript is None else "verified" if all(t["verified"] for t in transcript) else "failed",
                       "circuits": transcript or []},
    }
    for k in keys:
        print(f"{'ok  ' if k['matches'] else 'FAIL'} key {k['circuit']} in {k['contract']}")
    print(f"{'ok  ' if beacon else 'FAIL'} beacon is the hash of Testnet ledger {ceremony['beacon']['testnetLedger']}")
    for t in transcript or []:
        print(f"{'ok  ' if t['verified'] else 'FAIL'} every contribution to {t['circuit']}")
    if transcript is None:
        print("not checked: the contributions themselves (pass --zkeys, --r1cs and --ptau)")
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
