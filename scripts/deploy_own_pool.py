#!/usr/bin/env python3
"""Deploy one of StealthBridge's own pools (USDC today) against an upstream SPP deployment.

Upstream's Testnet redeploy (after its trusted-setup ceremony) brings a new
verifier and association-set trees. Our USDC pool binds those in its
constructor, so it must be redeployed: same upstream pool WASM, same token and
limits as the locked pool, attached to the new manifest's verifier B and ASP
trees.

    # plan only (default): print the exact deploy command and constructor args
    python3 scripts/deploy_own_pool.py --manifest path/to/deployments.json --asset USDC
    # deploy (Testnet: pre-approved by the owner's D3 rule for the post-ceremony redeploy)
    python3 scripts/deploy_own_pool.py --manifest ... --asset USDC --admin sb_protocol_deployer --send

After --send it fetches the deployed WASM back and checks its sha256 against
the upstream pool in the manifest, then prints the stealthbridgePools entry to
commit to the lock (with the deploy tx and ledger). Never mainnet.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
from typing import Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "integrations" / "privacy-dependency-lock.v2.json"
NETWORKS = {"testnet": "Test SDF Network ; September 2015", "local": "Standalone Network ; February 2017"}
# policy_flags bits at the pinned commit (pool-core policy.rs): blocklist = 2.
POLICY_BITS = {"allowlist": 1, "blocklist": 2}

Run = Callable[[list[str]], str]


def own_pool(lock: dict, asset: str) -> dict:
    rail = lock["rails"]["personal-shielded-pool"]
    for c in rail.get("stealthbridgePools", {}).get("contracts", []):
        if c.get("asset", "").split(":")[0] == asset:
            return c
    raise SystemExit(f"deploy_own_pool: no locked StealthBridge {asset} pool to copy settings from")


def plain_upstream_pool(manifest: dict) -> dict:
    pools = [p for p in manifest["pools"] if p.get("enabled") and not p.get("gvkMode")]
    if not pools:
        raise SystemExit("deploy_own_pool: the manifest has no plain (non-GVK) pool to copy the WASM from")
    return pools[0]


def plan(lock: dict, manifest: dict, asset: str, admin: str, pool_wasm_hash: str) -> dict:
    spec = own_pool(lock, asset)
    ctor = spec["constructor"]
    flags = sum(POLICY_BITS[f] for f in plain_upstream_pool(manifest).get("policyFlags", []))
    if flags != ctor["policyFlags"]:
        raise SystemExit(f"deploy_own_pool: upstream's pools now use policy flags {flags}, the lock {ctor['policyFlags']}: review first")
    args = {
        "admin": admin,
        "token": spec["tokenContractId"],
        "verifier": manifest["verifiers"]["B"],
        "asp_membership": manifest["asp_membership"],
        "asp_non_membership": manifest["asp_non_membership"],
        "asp_membership_wasm_hash": manifest["asp_membership_wasm_hash"],
        "asp_non_membership_wasm_hash": manifest["asp_non_membership_wasm_hash"],
        "fee": str(ctor["fee"]),
        "minimum_deposit_amount": str(ctor["minimumDeposit"]),
        "maximum_deposit_amount": str(ctor["maximumDeposit"]),
        "levels": str(ctor["levels"]),
        "policy_flags": str(ctor["policyFlags"]),
        "kdf_domain": json.dumps(manifest["kdf_domain"]),  # soroban String args are JSON
    }
    return {"asset": spec["asset"], "wasmHash": pool_wasm_hash, "args": args, "spec": spec}


def deploy_cmd(p: dict, source: str, network: str) -> list[str]:
    cmd = ["stellar", "contract", "deploy", "--wasm-hash", p["wasmHash"], "--source-account", source, "--network", network, "--"]
    for k, v in p["args"].items():
        cmd += [f"--{k}", v]
    return cmd


def check_constructor(run: Run, p: dict, source: str, network: str) -> None:
    """`deploy ... -- --help` prints the constructor spec read from the chain and exits without deploying:
    every argument we pass must be one of its parameters (guards against an upstream constructor change)."""
    cmd = ["stellar", "contract", "deploy", "--wasm-hash", p["wasmHash"], "--source-account", source,
           "--network", network, "--", "--help"]
    try:
        out = run(cmd)
    except subprocess.CalledProcessError as err:  # the CLI exits 1 after printing the help
        out = (err.stdout or "") + (err.stderr or "")
    missing = [k for k in p["args"] if f"--{k} " not in out and f"--{k}\n" not in out and f"--{k}=" not in out]
    if missing:
        raise SystemExit(f"deploy_own_pool: the pool constructor has no parameter(s) {missing}: review the upstream change")


def fetch_sha(run_bytes: Callable[[str, str], bytes], contract: str, network: str) -> tuple[str, int]:
    data = run_bytes(contract, network)
    return hashlib.sha256(data).hexdigest(), len(data)


def default_run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return p.stdout + p.stderr


def default_fetch(contract: str, network: str) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "c.wasm"
        subprocess.run(["stellar", "contract", "fetch", "--id", contract, "--network", network, "--out-file", str(out)],
                       check=True, capture_output=True)
        return out.read_bytes()


def main(argv=None, run: Run = default_run, fetch=default_fetch) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", required=True, help="upstream deployments.json of the new deployment")
    ap.add_argument("--asset", default="USDC")
    ap.add_argument("--network", default="testnet", choices=sorted(NETWORKS))
    ap.add_argument("--admin", help="Stellar CLI alias of the pool admin and deployer (e.g. sb_protocol_deployer)")
    ap.add_argument("--send", action="store_true", help="deploy (otherwise plan only)")
    a = ap.parse_args(argv)
    lock = json.loads(LOCK.read_text())
    manifest = json.loads(pathlib.Path(a.manifest).read_text())
    if manifest.get("networkPassphrase") and manifest["networkPassphrase"] != NETWORKS[a.network]:
        print("deploy_own_pool: the manifest is for another network", file=sys.stderr)
        return 2
    upstream_pool = plain_upstream_pool(manifest)["poolContractId"]
    wasm_sha, size = fetch_sha(fetch, upstream_pool, a.network)
    admin_addr = run(["stellar", "keys", "public-key", a.admin]).strip().split()[-1] if a.admin else "<admin G-address>"
    p = plan(lock, manifest, a.asset, admin_addr, wasm_sha)
    cmd = deploy_cmd(p, a.admin or "<admin alias>", a.network)
    if a.admin:
        check_constructor(run, p, a.admin, a.network)
    if not a.send:
        print(json.dumps({"plan": p["args"], "wasmHash": wasm_sha, "wasmBytes": size, "command": cmd}, indent=2))
        return 0
    if not a.admin:
        print("deploy_own_pool: --admin is required with --send", file=sys.stderr)
        return 2
    out = run(cmd)
    contract = next((w for w in out.split() if len(w) == 56 and w.startswith("C")), None)
    tx = next((w.rsplit("/", 1)[-1] for w in out.split() if "/tx/" in w), None)
    if not contract:
        print(f"deploy_own_pool: no contract id in the deploy output:\n{out[-500:]}", file=sys.stderr)
        return 1
    got_sha, got_size = fetch_sha(fetch, contract, a.network)
    if got_sha != wasm_sha:
        print(f"deploy_own_pool: deployed WASM {got_sha} differs from upstream's pool {wasm_sha}", file=sys.stderr)
        return 1
    entry = dict(p["spec"], id=contract, wasmSha256=got_sha, wasmBytes=got_size, deploymentTx=tx,
                 constructor=dict(p["spec"]["constructor"], verifier=p["args"]["verifier"],
                                  aspMembership=p["args"]["asp_membership"], aspNonMembership=p["args"]["asp_non_membership"],
                                  kdfDomain=p["args"]["kdf_domain"]))
    entry.pop("deploymentLedger", None)  # read it from the tx and add it before committing
    print(json.dumps({"stealthbridgePoolsEntry": entry}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
