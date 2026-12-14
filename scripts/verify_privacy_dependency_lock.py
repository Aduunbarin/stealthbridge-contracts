#!/usr/bin/env python3
"""Verify the canonical privacy dependency lock (integrations/privacy-dependency-lock.v2.json).

Offline (default, CI): structure, hash formats, StrKey checksums, and a
fail-closed mainnet release: a rail can never be mainnet GO while it records blockers, a
single-party ("local") trusted setup, or an unaudited upstream.

    python3 scripts/verify_privacy_dependency_lock.py            # offline
    python3 scripts/verify_privacy_dependency_lock.py --live     # + fetch each Testnet WASM and compare
    python3 scripts/verify_privacy_dependency_lock.py --sources  # + re-hash pinned upstream source blobs
    python3 scripts/verify_privacy_dependency_lock.py --live-proof  # + replay the proof evidence against live verifiers (simulation)

Read-only: uses `stellar contract fetch` and public GitHub reads only.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "integrations/privacy-dependency-lock.v2.json"
RAILS = ("personal-shielded-pool", "business-confidential-token")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SHA1 = re.compile(r"^[0-9a-f]{40}$")
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def require(cond, message):
    if not cond:
        raise ValueError(message)


def contract_id(value):
    """True for a checksummed C… StrKey."""
    if not isinstance(value, str) or not re.fullmatch(r"C[A-Z2-7]{55}", value):
        return False
    bits = acc = 0
    out = bytearray()
    for ch in value:
        acc = (acc << 5) | B32.index(ch)
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
            acc &= (1 << bits) - 1
    if len(out) != 35 or out[0] != 2 << 3:
        return False
    crc = 0
    for b in out[:33]:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return out[33] == crc & 255 and out[34] == crc >> 8


def deployed_contracts(rail):
    """Upstream's locked Testnet contracts plus the pools StealthBridge deployed itself."""
    return rail.get("testnetDeployment", {}).get("contracts", []) + rail.get("stealthbridgePools", {}).get("contracts", [])


def previous_contracts(rail):
    """Schema 3: contracts of earlier deployments that users may still hold funds in, until they move them."""
    out = []
    for prev in rail.get("previousDeployments", []):
        out += prev.get("contracts", []) + prev.get("stealthbridgePools", [])
    return out


def validate_previous(name, rail):
    """A previous deployment is kept only so users can move their funds out: it names its commit, why it was
    retired, and contracts in the same shape as the current one, none of them also current."""
    prevs = rail.get("previousDeployments", [])
    require(isinstance(prevs, list), f"{name}: previousDeployments must be a list")
    current = {c["id"] for c in deployed_contracts(rail)}
    for prev in prevs:
        require(SHA1.match(prev.get("deploymentCommit", "")), f"{name}: previous deployment needs its upstream commit")
        require(isinstance(prev.get("deploymentLedger"), int), f"{name}: previous deployment needs its ledger")
        require(isinstance(prev.get("retiredBecause"), str) and len(prev["retiredBecause"]) > 10,
                f"{name}: say why the previous deployment was retired")
        require(prev.get("contracts") or prev.get("stealthbridgePools"), f"{name}: previous deployment lists no contracts")
        for c in prev.get("contracts", []) + prev.get("stealthbridgePools", []):
            require(c.get("id") not in current, f"{name}: {c.get('id')} is both current and previous")


def validate_own_pools(rail):
    """A StealthBridge pool must run upstream's locked pool WASM and attach to upstream's locked contracts."""
    upstream = rail.get("testnetDeployment", {}).get("contracts", [])
    pool_wasm = {c["wasmSha256"] for c in upstream if c.get("role") == "pool" and c.get("gvk") == "off"}
    verifiers = {c["id"] for c in upstream if c.get("role") == "groth16-verifier"}
    trees = {c["id"] for c in upstream if c.get("role") in ("asp-membership", "asp-non-membership")}
    for c in rail.get("stealthbridgePools", {}).get("contracts", []):
        require(c.get("role") == "pool" and c.get("gvk") == "off", f"own pool {c.get('id')}: only plain pools")
        require(c.get("wasmSha256") in pool_wasm, f"own pool {c.get('id')}: WASM is not upstream's locked pool")
        ctor = c.get("constructor", {})
        require(ctor.get("verifier") in verifiers, f"own pool {c.get('id')}: verifier is not upstream's locked one")
        require({ctor.get("aspMembership"), ctor.get("aspNonMembership")} <= trees,
                f"own pool {c.get('id')}: association sets are not upstream's locked ones")
        require(contract_id(c.get("tokenContractId")), f"own pool {c.get('id')}: invalid token contract")
        require(SHA256.match(c.get("deploymentTx", "")), f"own pool {c.get('id')}: deployment tx hash required")


def validate(lock):
    require(isinstance(lock, dict) and lock.get("schemaVersion") in (2, 3) and lock.get("canonical") is True,
            "not the canonical privacy lock (schema 2 or 3)")
    for name, rail in (lock.get("rails") or {}).items():
        require(lock["schemaVersion"] == 3 or "previousDeployments" not in rail,
                f"{name}: previousDeployments needs schemaVersion 3")
    require(lock.get("network") == "testnet" and lock.get("networkPassphrase") == "Test SDF Network ; September 2015",
            "privacy lock must target Stellar Testnet only")
    rails = lock.get("rails")
    require(isinstance(rails, dict) and set(rails) == set(RAILS), "exactly the Personal and Business rails")
    for name in RAILS:
        rail = rails[name]
        blockers = rail.get("blockers")
        require(isinstance(blockers, list) and all(isinstance(b, str) and len(b) > 10 for b in blockers),
                f"{name}: blockers must be listed")
        crypto = rail.get("cryptography", {})
        audit = rail.get("audit", {}).get("status")
        require(audit in ("unaudited", "audited-at-snapshot", "audited"), f"{name}: unknown audit status")
        require("verdict" not in rail, f"{name}: a single verdict is ambiguous; use release.testnet and release.mainnet")
        release = rail.get("release")
        require(isinstance(release, dict), f"{name}: release must state testnet and mainnet separately")
        require(release.get("testnet") in ("enabled-test-assets", "not-built"),
                f"{name}: release.testnet must be enabled-test-assets or not-built")
        require(release.get("mainnet") in ("NO_GO", "GO"), f"{name}: release.mainnet must be NO_GO or GO")
        if release["testnet"] == "enabled-test-assets":
            require(rail.get("testnetDeployment", {}).get("contracts"),
                    f"{name}: a Testnet rail needs a locked Testnet deployment")
        if release["mainnet"] == "GO":
            require(not blockers, f"{name}: mainnet GO with open blockers")
            require(crypto.get("trustedSetup") != "local", f"{name}: mainnet GO with a single-party trusted setup")
            require(audit != "unaudited", f"{name}: mainnet GO while unaudited")
        for path, blob in rail.get("upstream", {}).get("sourceBlobs", {}).items():
            require(isinstance(path, str) and SHA1.match(blob or ""), f"{name}: bad source blob for {path}")
        validate_previous(name, rail)
        for c in deployed_contracts(rail) + previous_contracts(rail):
            require(contract_id(c.get("id")), f"{name}: invalid contract id {c.get('id')}")
            require(SHA256.match(c.get("wasmSha256", "")), f"{name}: bad wasm hash for {c.get('id')}")
            require(isinstance(c.get("wasmBytes"), int) and 0 < c["wasmBytes"] < 2_000_000,
                    f"{name}: bad wasm size for {c.get('id')}")
    personal = rails["personal-shielded-pool"]
    validate_own_pools(personal)
    require(personal["cryptography"]["proofSystem"] == "Groth16" and personal["cryptography"]["curve"] == "BN254",
            "personal rail must be the pinned Groth16/BN254 pool")
    for stem, arts in personal["cryptography"].get("circuitArtifacts", {}).items():
        for kind, digest in arts.items():
            require(SHA256.match(digest), f"bad circuit artifact hash {stem}/{kind}")
    up = personal.get("upstream", {})
    npm, cli = up.get("npmClient", {}), up.get("cliRelease", {})
    require(SHA1.match(npm.get("provenanceCommit", "")) and npm["provenanceCommit"] == cli.get("commit"),
            "personal rail: the npm client's provenance commit must be the CLI release commit (one upstream build)")
    business = rails["business-confidential-token"]
    require("UltraHonk" in business["cryptography"]["proofSystem"], "business rail must be the pinned UltraHonk token")
    require(business["clientSdk"].get("official", "").startswith("none"),
            "an official confidential client must be pinned explicitly before it is claimed")
    return lock


def fetch_wasm(contract, cli="stellar"):
    with tempfile.TemporaryDirectory(prefix="sb-privacy-lock-") as d:
        out = Path(d) / "c.wasm"
        subprocess.run([cli, "contract", "fetch", "--id", contract, "--network", "testnet", "--out-file", str(out)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
        return out.read_bytes()


def check_live(lock, fetcher=fetch_wasm):
    results = []
    for name in RAILS:
        for c in deployed_contracts(lock["rails"][name]):
            data = fetcher(c["id"])
            digest = hashlib.sha256(data).hexdigest()
            require(digest == c["wasmSha256"] and len(data) == c["wasmBytes"],
                    f"{name}: on-chain WASM for {c['id']} is {digest} ({len(data)} B), lock says {c['wasmSha256']}")
            results.append((c["id"], digest))
        # Previous deployments: reported, never fatal (a retired contract may be archived or gone).
        for c in previous_contracts(lock["rails"][name]):
            try:
                digest = hashlib.sha256(fetcher(c["id"])).hexdigest()
            except Exception:  # noqa: BLE001
                digest = "unreachable"
            results.append((c["id"], f"previous:{digest}" + ("" if digest == c["wasmSha256"] else " (differs)")))
    return results


EVIDENCE = ROOT / "integrations/evidence/nethermind-policy-b-testnet-verifier.v1.json"


def simulate_verify(verifier, proof, public_inputs, cli="stellar", source="sb_customer_test"):
    """Read-only `--send=no` simulation of verifier.verify; returns stdout+stderr."""
    r = subprocess.run([cli, "contract", "invoke", "--id", verifier, "--network", "testnet", "--source-account", source,
                        "--send=no", "--", "verify", "--proof", json.dumps(proof), "--public_inputs", json.dumps(public_inputs)],
                       capture_output=True, text=True, timeout=120)
    return (r.stdout + r.stderr).strip()


def check_proof_evidence(lock, evidence, simulate=simulate_verify):
    known = {c["id"] for c in lock["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"]
             if c["role"] == "groth16-verifier"}
    require(evidence.get("schemaVersion") == 1 and evidence.get("network") == "testnet", "bad proof evidence record")
    arts = lock["rails"]["personal-shielded-pool"]["cryptography"]["circuitArtifacts"][evidence["circuit"]]
    require(evidence["provingKeySha256"] == arts["proving_key.bin"] and evidence["r1csSha256"] == arts["r1cs"],
            "proof evidence was produced with artifacts other than the locked ones")
    names = [c["name"] for c in evidence["cases"]]
    require("valid" in names and len(names) >= 4, "proof evidence must include a valid case and adversarial cases")
    for case in evidence["cases"]:
        require(case["verifier"] in known, f"case {case['name']} targets an unlocked verifier")
        out = simulate(case["verifier"], case["proof"], case["publicInputs"])
        last = out.splitlines()[-1] if out else ""
        ok = (last == "true") if case["expect"] == "true" else (case["expect"] in out and last != "true")
        require(ok, f"proof case {case['name']}: expected {case['expect']}, got {last[:120]}")
    return names


def github_blob_sha(repo, commit, path):
    url = f"https://api.github.com/repos/{repo}/contents/{path}?ref={commit}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "stealthbridge-lock-check"}
    # GitHub-hosted runners share unauthenticated API quota. Use the workflow's
    # read-only token when present so source verification is deterministic.
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urlopen(Request(url, headers=headers), timeout=30) as r:
        return json.load(r)["sha"]


def check_sources(lock, blob=github_blob_sha):
    count = 0
    for name in RAILS:
        up = lock["rails"][name]["upstream"]
        commit = up.get("deploymentCommit") or up.get("commit")
        for path, expected in up.get("sourceBlobs", {}).items():
            require(blob(up["repository"], commit, path) == expected, f"{name}: source blob drift at {path}")
            count += 1
    return count


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--sources", action="store_true")
    ap.add_argument("--live-proof", action="store_true")
    args = ap.parse_args()
    try:
        lock = validate(json.loads(LOCK.read_text()))
        print("privacy lock OK: " + ", ".join(
            f"{r}=testnet:{lock['rails'][r]['release']['testnet']}/mainnet:{lock['rails'][r]['release']['mainnet']}"
            for r in RAILS))
        if args.live:
            print(f"live Testnet WASM matches for {len(check_live(lock))} contracts")
        if args.sources:
            print(f"upstream source blobs match: {check_sources(lock)}")
        if args.live_proof:
            names = check_proof_evidence(lock, json.loads(EVIDENCE.read_text()))
            print(f"live verifier simulation matches proof evidence: {', '.join(names)}")
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, json.JSONDecodeError) as e:
        print(f"privacy lock verification FAILED: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
