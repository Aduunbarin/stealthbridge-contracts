#!/usr/bin/env python3
"""Compare the locally built account WASMs with the Testnet manifests.

Run after `stellar contract build`. Exit 1 if a WASM is missing or its sha256
or size differs from deployments/testnet/personal-passkey-account.v1.json or
business-treasury.v1.json, so the deployed code is always the code this tree
builds. With --live, also
fetch each deployed contract from Testnet and compare (read-only).
"""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "deployments/testnet/personal-passkey-account.v1.json"
BUILD = ROOT / "target/wasm32v1-none/release"
LIVE_IDS = {"webauthnVerifier": "webauthnVerifier", "spendingLimitPolicy": "spendingLimitPolicy", "account": "testAccount"}
TREASURY_MANIFEST = ROOT / "deployments/testnet/business-treasury.v1.json"
TREASURY_LIVE_IDS = {"thresholdPolicy": "thresholdPolicy", "treasury": "testTreasury"}


def check(manifest: dict, build_dir: pathlib.Path) -> list[str]:
    errors = []
    for name, c in manifest["contracts"].items():
        path = build_dir / c["wasm"]
        if not path.is_file():
            errors.append(f"{name}: {path} not built")
            continue
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != c["wasmSha256"] or len(data) != c["wasmBytes"]:
            errors.append(f"{name}: built {digest} ({len(data)} B), manifest {c['wasmSha256']} ({c['wasmBytes']} B)")
    return errors


def check_live(manifest: dict, live_ids: dict[str, str]) -> list[str]:
    errors = []
    dep = manifest["testnetDeployment"]
    with tempfile.TemporaryDirectory() as tmp:
        for name, key in live_ids.items():
            cid = dep[key]["id"]
            out = pathlib.Path(tmp) / f"{cid}.wasm"
            subprocess.run(["stellar", "contract", "fetch", "--id", cid, "--network", "testnet", "-o", str(out)], check=True)
            digest = hashlib.sha256(out.read_bytes()).hexdigest()
            if digest != manifest["contracts"][name]["wasmSha256"]:
                errors.append(f"{name} {cid}: Testnet code {digest} differs from the manifest")
    return errors


def main() -> int:
    errors, count = [], 0
    for path, live_ids in ((MANIFEST, LIVE_IDS), (TREASURY_MANIFEST, TREASURY_LIVE_IDS)):
        manifest = json.loads(path.read_text())
        count += len(manifest["contracts"])
        errors += check(manifest, BUILD)
        if "--live" in sys.argv[1:]:
            errors += check_live(manifest, live_ids)
    for e in errors:
        print(f"FAIL {e}")
    if not errors:
        print(f"ok: {count} account WASMs match the manifests")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
