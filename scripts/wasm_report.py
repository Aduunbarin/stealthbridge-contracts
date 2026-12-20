#!/usr/bin/env python3
"""Size and host cost of every contract in the privacy lock, as a Markdown table.

Read-only: fetches each contract's code from Testnet, compares its sha256 with
the lock, and simulates one call per contract that reads state. The proof
verifiers have no such call: checking a proof is all they do. Nothing is
signed or sent and no key is needed.

    python3 scripts/wasm_report.py      # exit 1 if any code differs from the lock

CPU instructions are the simulation's declared limit for that call. Testnet's
RPC no longer returns memory use, so the table says "not reported" unless a
response carries it. A contract whose entry has expired is listed as archived.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "integrations" / "privacy-dependency-lock.v2.json"
RPC = "https://soroban-testnet.stellar.org"
# Testnet's public friendbot account: only named as the source of simulations.
SOURCE = "GAIH3ULLFQ4DGSECF2AR555KZ4KNDGEKN4AFI4SU2M7B43MGK3QJZNSR"
WASM_LIMIT = 131_072  # Soroban's contract code limit (contractMaxSizeBytes)
CALLS = {
    "pool": "get_root", "asp-membership": "get_root", "asp-non-membership": "get_root",
    "public-key-registry": "get_verifier",
}


def contracts(lock: dict) -> list[dict]:
    rail = lock["rails"]["personal-shielded-pool"]
    return rail["testnetDeployment"]["contracts"] + rail.get("stealthbridgePools", {}).get("contracts", [])


def fetch_code(cid: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "c.wasm"
        subprocess.run(["stellar", "contract", "fetch", "--id", cid, "--network", "testnet", "-o", str(out)],
                       check=True, capture_output=True, text=True, timeout=120)
        return out.read_bytes()


def simulate(cid: str, call: str) -> dict:
    """{"cpu": instructions, "mem": bytes or None}; raises on a failed simulation."""
    tx = subprocess.run(["stellar", "contract", "invoke", "--id", cid, "--network", "testnet", "--source-account", SOURCE,
                         "--build-only", "--", call], check=True, capture_output=True, text=True, timeout=120).stdout.strip()
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "simulateTransaction", "params": {"transaction": tx}}).encode()
    req = urllib.request.Request(RPC, body, {"content-type": "application/json", "User-Agent": "stealthbridge-wasm-report"})
    with urllib.request.urlopen(req, timeout=60) as r:
        res = json.load(r)["result"]
    if "error" in res:
        raise ValueError(res["error"].splitlines()[0])
    if "restorePreamble" in res:
        raise ValueError("archived")
    data = subprocess.run(["stellar", "xdr", "decode", "--type", "SorobanTransactionData", "--input", "single-base64"],
                          input=res["transactionData"], check=True, capture_output=True, text=True, timeout=60).stdout
    mem = (res.get("cost") or {}).get("memBytes")
    return {"cpu": int(json.loads(data)["resources"]["instructions"]), "mem": int(mem) if mem else None}


def reason(err: Exception) -> str:
    return (getattr(err, "stderr", None) or str(err)).strip()


def examine(c: dict, fetch: Callable[[str], bytes], sim: Callable[[str, str], dict]) -> dict:
    row = {**c, "state": "ok", "call": None, "cpu": None, "mem": None}
    try:
        code = fetch(c["id"])
    except Exception as err:  # noqa: BLE001 - one unreadable contract must not hide the others
        archived = "archived" in reason(err).lower() or "expired" in reason(err).lower()
        return {**row, "state": "archived" if archived else f"error: {reason(err).splitlines()[-1][:120]}"}
    row["bytes"], row["sha"] = len(code), hashlib.sha256(code).hexdigest()
    if row["sha"] != c["wasmSha256"]:
        row["state"] = "differs from the lock"
    call = CALLS.get(c["role"])
    if call:
        row["call"] = call
        try:
            row.update(sim(c["id"], call))
        except Exception as err:  # noqa: BLE001
            row["call"] = "archived" if "archived" in reason(err).lower() else f"{call} failed"
            row["simError"] = reason(err)
    return row


def table(rows: list[dict]) -> str:
    out = ["| Contract | Address | Bytes (of 131,072) | SHA-256 | Call | CPU instructions | Memory | State |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        name = " ".join(x for x in (r["role"], r.get("asset", "").split(":")[0], r.get("key", "") and f"key {r['key']}",
                                    r.get("gvk", "off") != "off" and f"gvk {r['gvk']}") if x)
        size = f"{r['bytes']:,} ({r['bytes'] * 100 / WASM_LIMIT:.0f}%)" if "bytes" in r else "-"
        cpu = f"{r['cpu']:,}" if r["cpu"] else "-"
        mem = "-" if not r["cpu"] else f"{r['mem']:,}" if r["mem"] else "not reported"
        out.append(f"| {name} | `{r['id'][:8]}…` | {size} | `{r.get('sha', '-')[:12]}…` | {r['call'] or 'none: needs a proof'} | {cpu} | {mem} | {r['state']} |")
    return "\n".join(out)


def main(fetch=fetch_code, sim=simulate) -> int:
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(lambda c: examine(c, fetch, sim), contracts(json.loads(LOCK.read_text()))))
    print(table(rows))
    bad = [r for r in rows if r["state"] not in ("ok", "archived") or "simError" in r and r["call"] != "archived"]
    for r in bad:
        print(f"FAIL {r['role']} {r['id']}: {r.get('simError', r['state'])}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
