#!/usr/bin/env python3
"""Watch Stellar Private Payments upstream for changes that matter to the lock.

Reports, as JSON lines (one finding per line):
- a cli-v*, circuits-v* or npm-v* tag newer than the version the lock pins;
- deployments/testnet/deployments.json on upstream's default branch differing
  from the blob the lock pins (that is how a Testnet redeploy shows up).

    python3 scripts/watch_upstream.py            # prints findings; exit 0
Read-only public GitHub API calls (GITHUB_TOKEN raises the rate limit).
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import sys
import urllib.request
from typing import Callable

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "integrations" / "privacy-dependency-lock.v2.json"
API = "https://api.github.com/repos/NethermindEth/stellar-private-payments"
DEPLOYMENTS = "deployments/testnet/deployments.json"


def version(tag: str, prefix: str) -> tuple[int, ...] | None:
    m = re.fullmatch(re.escape(prefix) + r"(\d+(?:\.\d+)*)", tag)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def pins(lock: dict) -> dict[str, tuple[int, ...]]:
    up = lock["rails"]["personal-shielded-pool"]["upstream"]
    return {
        "cli-v": version(up["cliRelease"]["tag"], "cli-v"),
        "circuits-v": version(up["circuitsRelease"]["tag"], "circuits-v"),
        "npm-v": version("npm-v" + up["npmClient"]["version"], "npm-v"),
    }


def findings(lock: dict, get: Callable[[str], object]) -> list[dict]:
    out: list[dict] = []
    pinned = pins(lock)
    tags = [t["name"] for page in range(1, 4) for t in (get(f"{API}/tags?per_page=100&page={page}") or [])]
    for tag in tags:
        for prefix, pin in pinned.items():
            v = version(tag, prefix)
            if v and pin and v > pin:
                out.append({"kind": "release", "tag": tag, "pinned": prefix + ".".join(map(str, pin)),
                            "title": f"upstream: new release {tag} (lock pins {prefix}{'.'.join(map(str, pin))})"})
    want = lock["rails"]["personal-shielded-pool"]["upstream"]["sourceBlobs"][DEPLOYMENTS]
    branch = get(API)["default_branch"]
    head = get(f"{API}/contents/{DEPLOYMENTS}?ref={branch}")
    if head and head.get("sha") != want:
        out.append({"kind": "deployment", "blob": head["sha"], "pinned": want,
                    "title": f"upstream: Testnet deployments.json changed on {branch} (blob {head['sha'][:12]})"})
    return out


def default_get(url: str):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "stealthbridge-lock-watch"})
    if os.environ.get("GITHUB_TOKEN"):
        req.add_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main(get=default_get) -> int:
    for f in findings(json.loads(LOCK.read_text()), get):
        print(json.dumps(f))
    return 0


if __name__ == "__main__":
    sys.exit(main())
