#!/usr/bin/env python3
"""Keep every contract in the privacy lock alive on Testnet.

Reads liveUntilLedgerSeq (RPC getLedgerEntries, through `stellar ledger entry
fetch`) for the instance, the code and the persistent entries a payment
touches of each contract in integrations/privacy-dependency-lock.v2.json
(upstream's deployment and our own pools). Anything archived is restored and
extended; anything with less than MIN_DAYS left is extended.

Owner rule (workspace CLAUDE.md): Testnet only, a disposable Friendbot-funded
key, at most BUDGET_XLM per rolling 7 days, every transaction logged. The
budget is read from the keeper account's own fee history on Horizon, so it
holds across runs. There is no mainnet path: the script refuses any other
network.

    python3 scripts/ttl_keeper.py --dry-run              # plan only, no key needed
    python3 scripts/ttl_keeper.py --source ttl_keeper    # extend/restore (CLI key alias)

Writes a JSON report (--report) and exits 1 when something stays under the
threshold (budget reached, a transaction failed), so the workflow can open an
incident issue.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import subprocess
import sys
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "integrations" / "privacy-dependency-lock.v2.json"
NETWORK = "testnet"
HORIZON = "https://horizon-testnet.stellar.org"
LEDGER_SECONDS = 5
DAY_LEDGERS = 86_400 // LEDGER_SECONDS
MIN_DAYS = 7
EXTEND_LEDGERS = 535_679  # ~31 days, accepted by Testnet on 2026-12-13
BUDGET_XLM = 100.0
# 23 restores and extends cost 36.28 XLM on 2026-12-13 (avg ~1.6). The budget
# check keeps this much headroom before each transaction on Testnet (2026-12-13); stop
# before an action could cross the budget.
ACTION_RESERVE_XLM = 4.0

# Persistent keys (unit enum variants) a payment reads, per role, at the pinned
# upstream commit: pool MerkleDataKey::State (pool-core merkle_with_history.rs),
# ASP membership DataKey::State and NextIndex (asp-membership lib.rs). Roots,
# fees and settings are instance storage. Nullifier markers are created by the
# spend itself.
PERSISTENT_KEYS = {"pool": ["State"], "asp-membership": ["State", "NextIndex"]}


@dataclass
class Entry:
    contract: str
    role: str
    kind: str  # instance | code | key
    key: str | None = None
    wasm: str | None = None

    def label(self) -> str:
        what = {"instance": "instance", "code": f"code {self.wasm[:8]}…" if self.wasm else "code"}.get(self.kind, f"key {self.key}")
        return f"{self.role} {self.contract[:8]}… {what}"


@dataclass
class Report:
    latest: int = 0
    spent_7d_xlm: float = 0.0
    checked: list[dict] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def lock_entries(lock: dict) -> list[Entry]:
    rail = lock["rails"]["personal-shielded-pool"]
    contracts = rail["testnetDeployment"]["contracts"] + rail.get("stealthbridgePools", {}).get("contracts", [])
    # Schema 3: keep a previous deployment alive while users may still move funds out of it.
    for prev in rail.get("previousDeployments", []):
        contracts += prev.get("contracts", []) + prev.get("stealthbridgePools", [])
    entries: list[Entry] = []
    codes: set[str] = set()
    for c in contracts:
        entries.append(Entry(c["id"], c["role"], "instance"))
        if c["wasmSha256"] not in codes:
            codes.add(c["wasmSha256"])
            entries.append(Entry(c["id"], c["role"], "code", wasm=c["wasmSha256"]))
        for k in PERSISTENT_KEYS.get(c["role"], []):
            # GVK pools share the pool role name only through "pool"; same keys.
            entries.append(Entry(c["id"], c["role"], "key", key=k))
    return entries


PASSKEY_MANIFEST = ROOT / "deployments" / "testnet" / "personal-passkey-account.v1.json"


def passkey_entries(manifest: dict) -> list[Entry]:
    """The passkey account profile's shared contracts (WebAuthn verifier, spending-limit policy) and test account."""
    wasm = {"webauthnVerifier": manifest["contracts"]["webauthnVerifier"]["wasmSha256"],
            "spendingLimitPolicy": manifest["contracts"]["spendingLimitPolicy"]["wasmSha256"],
            "testAccount": manifest["contracts"]["account"]["wasmSha256"]}
    out = []
    for name, sha in wasm.items():
        dep = manifest["testnetDeployment"].get(name)
        if dep:
            out += [Entry(dep["id"], name, "instance"), Entry(dep["id"], name, "code", wasm=sha)]
    return out


TREASURY_MANIFEST = ROOT / "deployments" / "testnet" / "business-treasury.v1.json"


def treasury_entries(manifest: dict) -> list[Entry]:
    """The treasury's threshold policy and test instance; its verifier and limit policy are the passkey profile's."""
    out = []
    for name, contract in (("thresholdPolicy", "thresholdPolicy"), ("testTreasury", "treasury")):
        cid, sha = manifest["testnetDeployment"][name]["id"], manifest["contracts"][contract]["wasmSha256"]
        out += [Entry(cid, name, "instance"), Entry(cid, name, "code", wasm=sha)]
    return out


def key_xdr(run: Callable[[list[str], str | None], str], name: str) -> str:
    return run(["stellar", "xdr", "encode", "--type", "ScVal"], json.dumps({"vec": [{"symbol": name}]})).strip()


def entry_args(e: Entry, run) -> list[str]:
    if e.kind == "code":
        return ["--wasm-hash", e.wasm]
    args = ["--id", e.contract]
    if e.kind == "key":
        args += ["--key-xdr", key_xdr(run, e.key)]
    return args


def read_ttl(e: Entry, run) -> tuple[int, int | None]:
    """(latestLedger, liveUntilLedgerSeq) — None when the entry doesn't exist."""
    if e.kind == "code":
        cmd = ["stellar", "ledger", "entry", "fetch", "contract-code", "--wasm-hash", e.wasm, "--network", NETWORK]
    else:
        cmd = ["stellar", "ledger", "entry", "fetch", "contract-data", "--contract", e.contract, "--network", NETWORK]
        cmd += ["--instance"] if e.kind == "instance" else ["--key-xdr", key_xdr(run, e.key), "--durability", "persistent"]
    d = json.loads(run(cmd, None))
    entries = d.get("entries") if isinstance(d, dict) else None
    # One ledger key per request. A malformed response is not evidence
    # that a key has never been initialised.
    if not isinstance(entries, list) or len(entries) > 1:
        raise ValueError("expected zero or one ledger entries")
    if entries and not isinstance(entries[0], dict):
        raise ValueError("invalid ledger entry")
    return int(d["latestLedger"]), (int(entries[0]["liveUntilLedgerSeq"]) if entries else None)


def spent_last_week(account: str, http_get: Callable[[str], dict], now: dt.datetime) -> float:
    """Fees the keeper account paid in the last 7 days, in XLM."""
    since = now - dt.timedelta(days=7)
    url = f"{HORIZON}/accounts/{account}/transactions?order=desc&limit=200"
    total = 0
    while url:
        page = http_get(url)
        recs = page.get("_embedded", {}).get("records", [])
        for r in recs:
            created = dt.datetime.fromisoformat(r["created_at"].replace("Z", "+00:00"))
            if created < since:
                return total / 1e7
            if r.get("source_account") == account or r.get("fee_account") == account:
                total += int(r.get("fee_charged", 0))
        url = page.get("_links", {}).get("next", {}).get("href") if len(recs) == 200 else None
    return total / 1e7


def plan(entries: list[Entry], run, report: Report) -> list[tuple[Entry, list[str]]]:
    todo: list[tuple[Entry, list[str]]] = []
    for e in entries:
        for attempt in range(3):
            try:
                latest, live = read_ttl(e, run)
                break
            except (subprocess.CalledProcessError, ValueError, TypeError, KeyError) as err:
                last = err
        else:
            report.problems.append(f"could not read {e.label()}: {str(getattr(last, 'stderr', '') or last).strip()[-200:]}")
            continue
        report.latest = max(report.latest, latest)
        if live is None:
            report.checked.append({"entry": e.label(), "state": "absent"})
            # Contract state keys can be lazy. A pinned instance or code
            # entry must exist, and absence alone cannot justify a restore.
            if e.kind in ("instance", "code"):
                report.problems.append(f"missing deployed {e.label()}: check the Testnet deployment")
            continue
        archived = live == 0 or live < latest
        days = 0.0 if archived else (live - latest) / DAY_LEDGERS
        report.checked.append({"entry": e.label(), "liveUntilLedgerSeq": live, "daysLeft": round(days, 2), "archived": archived})
        if archived:
            todo.append((e, ["restore", "extend"]))
        elif days < MIN_DAYS:
            todo.append((e, ["extend"]))
    return todo


def act(todo, run, source: str, report: Report, spent: float, recount: Callable[[], float] = lambda: 0.0) -> None:
    for e, ops in todo:
        for op in ops:
            if spent + ACTION_RESERVE_XLM > BUDGET_XLM:
                report.problems.append(f"budget: {spent:.2f} of {BUDGET_XLM:.0f} XLM spent in 7 days; not done: {op} {e.label()}")
                return
            cmd = ["stellar", "contract", op, *entry_args(e, run), "--durability", "persistent",
                   "--source-account", source, "--network", NETWORK]
            if op == "extend":
                cmd += ["--ledgers-to-extend", str(EXTEND_LEDGERS)]
            try:
                out = run(cmd, None)
            except subprocess.CalledProcessError as err:
                report.problems.append(f"{op} {e.label()} failed: {(err.stderr or err.output or '').strip()[-300:]}")
                break
            tx = next((w.rsplit("/", 1)[-1] for w in out.split() if "/tx/" in w), None)
            report.actions.append({"entry": e.label(), "op": op, "tx": tx})
            try:
                spent = max(spent + 0.0, recount())  # the real fees, from Horizon
            except Exception:  # noqa: BLE001 - fall back to the reserve if Horizon is down
                spent += ACTION_RESERVE_XLM
            report.spent_7d_xlm = round(spent, 7)


def default_run(cmd: list[str], stdin: str | None) -> str:
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=True)
    # Writes print the explorer link on stderr; reads must stay pure JSON.
    return p.stdout + p.stderr if "--source-account" in cmd else p.stdout


def default_get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def main(argv=None, run=default_run, http_get=default_get, now=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", help="Stellar CLI alias of the disposable keeper key (Testnet only)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--network", default=NETWORK)
    ap.add_argument("--report")
    a = ap.parse_args(argv)
    if a.network != NETWORK:
        print("ttl_keeper: Testnet only. Every mainnet extension needs owner approval.", file=sys.stderr)
        return 2
    if not a.dry_run and not a.source:
        print("ttl_keeper: --source is required unless --dry-run", file=sys.stderr)
        return 2
    lock = json.loads(LOCK.read_text())
    report = Report()
    entries = lock_entries(lock)
    if PASSKEY_MANIFEST.exists():
        entries += passkey_entries(json.loads(PASSKEY_MANIFEST.read_text()))
    if TREASURY_MANIFEST.exists():
        entries += treasury_entries(json.loads(TREASURY_MANIFEST.read_text()))
    todo = plan(entries, run, report)
    if a.dry_run:
        report.actions = [{"entry": e.label(), "op": "+".join(ops), "tx": None} for e, ops in todo]
    elif todo:
        account = run(["stellar", "keys", "public-key", a.source], None).strip().split()[-1]
        report.spent_7d_xlm = spent_last_week(account, http_get, now or dt.datetime.now(dt.timezone.utc))
        when = now or dt.datetime.now(dt.timezone.utc)
        act(todo, run, a.source, report, report.spent_7d_xlm, lambda: spent_last_week(account, http_get, when))
    text = json.dumps(report.__dict__, indent=2)
    if a.report:
        pathlib.Path(a.report).write_text(text + "\n")
    print(text)
    return 1 if report.problems else 0


if __name__ == "__main__":
    sys.exit(main())
