#!/usr/bin/env python3
"""Compare the locally built passkey-account WASMs with the Testnet manifest.

Run after `stellar contract build`. Exit 1 if a WASM is missing or its sha256
or size differs from deployments/testnet/personal-passkey-account.v1.json, so
the deployed code is always the code this tree builds. With --live, also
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


def check_live(manifest: dict) -> list[str]:
    errors = []
    dep = manifest["testnetDeployment"]
    with tempfile.TemporaryDirectory() as tmp:
        for name, key in LIVE_IDS.items():
            cid = dep[key]["id"]
            out = pathlib.Path(tmp) / f"{cid}.wasm"
            subprocess.run(["stellar", "contract", "fetch", "--id", cid, "--network", "testnet", "-o", str(out)], check=True)
            digest = hashlib.sha256(out.read_bytes()).hexdigest()
            if digest != manifest["contracts"][name]["wasmSha256"]:
                errors.append(f"{name} {cid}: Testnet code {digest} differs from the manifest")
    return errors


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    errors = check(manifest, BUILD)
    if "--live" in sys.argv[1:]:
        errors += check_live(manifest)
    for e in errors:
        print(f"FAIL {e}")
    if not errors:
        print(f"ok: {len(manifest['contracts'])} passkey-account WASMs match the manifest")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
