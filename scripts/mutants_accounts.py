#!/usr/bin/env python3
"""Mutation testing for the passkey-account contracts (cargo-mutants).

cargo-mutants cannot run our account tests itself: they live in their own
workspace (accounts/personal-passkey-tests, soroban-sdk 29) and load the
contracts as built WASM. So this script uses cargo-mutants only to list the
mutants (`cargo mutants --list --json --diff`), then for each one, in a
scratch copy of the tree:

  1. applies the mutant's diff to the source file,
  2. rebuilds that contract with `stellar contract build --package <crate>`
     (a build failure is "unviable"; a WASM identical to the unmutated build is
     "equivalent": the change does not reach the deployed code),
  3. runs the passkey test workspace; a failing run is "caught", a passing one
     "missed", one over the time limit "timeout",
  4. restores the source and the unmutated WASM.

    python3 scripts/mutants_accounts.py --work /tmp/sb-mutants [--filter check_context_shape]

Writes <work>/mutants-report.json and prints a summary table. Needs
cargo-mutants (27.x), the Stellar CLI and the pinned Rust toolchain. It is
slow (one WASM build and one test run per mutant), so it runs from a manual
or scheduled workflow, never on every PR.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGES = {
    "sb-personal-passkey-account": "sb_personal_passkey_account.wasm",
    "sb-webauthn-verifier": "sb_webauthn_verifier.wasm",
    "sb-spending-limit-policy": "sb_spending_limit_policy.wasm",
}
TESTS = "accounts/personal-passkey-tests/Cargo.toml"
WASM_DIR = "target/wasm32v1-none/release"
IGNORE = shutil.ignore_patterns("target", ".git", "node_modules", "__pycache__", "mutants.out*")
OUTCOMES = ("caught", "missed", "timeout", "unviable", "equivalent")


def list_mutants(root: pathlib.Path, packages=PACKAGES) -> list[dict]:
    cmd = ["cargo", "mutants", "--list", "--json", "--diff"]
    for p in packages:
        cmd += ["-p", p]
    out = subprocess.run(cmd, cwd=root, check=True, capture_output=True, text=True).stdout
    return parse_mutants(out)


def parse_mutants(text: str) -> list[dict]:
    """The fields we use from `cargo mutants --list --json --diff`."""
    return [
        {
            "name": m["name"],
            "package": m["package"],
            "file": m["file"],
            "line": m["span"]["start"]["line"],
            "function": (m.get("function") or {}).get("function_name"),
            "genre": m["genre"],
            "diff": m["diff"],
        }
        for m in json.loads(text)
    ]


def classify(built: bool, same_wasm: bool, returncode: int | None) -> str:
    """Outcome of one mutant; `returncode` None means the tests timed out."""
    if not built:
        return "unviable"
    if same_wasm:
        return "equivalent"
    if returncode is None:
        return "timeout"
    return "missed" if returncode == 0 else "caught"


def summarise(results: list[dict]) -> dict:
    counts = {o: sum(1 for r in results if r["outcome"] == o) for o in OUTCOMES}
    tested = counts["caught"] + counts["missed"] + counts["timeout"]
    # A timeout is a detection (the mutant hangs or blows the budget), as in cargo-mutants.
    detected = counts["caught"] + counts["timeout"]
    counts["total"] = len(results)
    counts["score"] = f"{detected}/{tested}" if tested else "0/0"
    return counts


def render(results: list[dict]) -> str:
    s = summarise(results)
    lines = [
        f"mutants: {s['total']}  caught {s['caught']}  missed {s['missed']}  timeout {s['timeout']}"
        f"  unviable {s['unviable']}  equivalent (identical WASM) {s['equivalent']}  score {s['score']}",
    ]
    for r in results:
        if r["outcome"] in ("missed", "timeout"):
            lines.append(f"  {r['outcome'].upper():8} {r['name']}")
    return "\n".join(lines)


HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@")


def patch_text(text: str, diff: str) -> str:
    """Applies a one-file unified diff (as cargo-mutants prints it) to `text`.
    Raises ValueError when a context or removed line does not match."""
    src = text.splitlines(keepends=True)
    out: list[str] = []
    pos = 0
    lines = diff.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        m = HUNK.match(lines[i])
        i += 1
        if not m:
            continue
        start = int(m.group(1)) - 1
        if start < pos:
            raise ValueError("overlapping hunks")
        out += src[pos:start]
        pos = start
        while i < len(lines) and not lines[i].startswith("@@"):
            tag, body = lines[i][:1], lines[i][1:]
            i += 1
            if tag == "+":
                out.append(body)
            elif tag in (" ", "-"):
                if pos >= len(src) or src[pos].rstrip("\n") != body.rstrip("\n"):
                    raise ValueError(f"diff does not match line {pos + 1}")
                if tag == " ":
                    out.append(src[pos])
                pos += 1
    return "".join(out + src[pos:])


def apply_diff(work: pathlib.Path, mutant: dict) -> None:
    path = work / mutant["file"]
    path.write_text(patch_text(path.read_text(), mutant["diff"]))


def build(work: pathlib.Path, package: str) -> bool:
    r = subprocess.run(["stellar", "contract", "build", "--package", package], cwd=work,
                       capture_output=True, text=True)
    return r.returncode == 0


def run_tests(work: pathlib.Path, timeout: float) -> int | None:
    try:
        r = subprocess.run(["cargo", "test", "--manifest-path", TESTS, "--locked", "--quiet"], cwd=work,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    return r.returncode


def prepare(work: pathlib.Path) -> pathlib.Path:
    tree = work / "tree"
    if tree.exists():
        shutil.rmtree(tree)
    shutil.copytree(ROOT, tree, ignore=IGNORE)
    return tree


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work", required=True, type=pathlib.Path, help="scratch directory (a copy of the tree is made here)")
    ap.add_argument("--filter", default="", help="only mutants whose name contains this text")
    ap.add_argument("--timeout", type=float, default=0, help="seconds per test run (default: 3x the baseline, at least 300)")
    args = ap.parse_args(argv)

    args.work.mkdir(parents=True, exist_ok=True)
    mutants = [m for m in list_mutants(ROOT) if args.filter in m["name"]]
    tree = prepare(args.work)
    wasm_dir = tree / WASM_DIR

    for package in PACKAGES:
        if not build(tree, package):
            print(f"FAIL baseline build of {package}", file=sys.stderr)
            return 2
    baseline_wasm = {p: (wasm_dir / w).read_bytes() for p, w in PACKAGES.items()}
    start = time.monotonic()
    if run_tests(tree, timeout=3600) != 0:
        print("FAIL the unmutated tree does not pass its tests", file=sys.stderr)
        return 2
    timeout = args.timeout or max(300.0, 3 * (time.monotonic() - start))
    print(f"baseline ok; {len(mutants)} mutants; test timeout {timeout:.0f}s", flush=True)

    results = []
    for i, m in enumerate(mutants, 1):
        source = tree / m["file"]
        original = source.read_bytes()
        wasm = wasm_dir / PACKAGES[m["package"]]
        t0 = time.monotonic()
        try:
            apply_diff(tree, m)
            built = build(tree, m["package"])
            same = built and wasm.read_bytes() == baseline_wasm[m["package"]]
            code = run_tests(tree, timeout) if built and not same else 0
            outcome = classify(built, same, code)
        finally:
            source.write_bytes(original)
            wasm.write_bytes(baseline_wasm[m["package"]])
        results.append({k: m[k] for k in ("name", "package", "file", "line", "function", "genre")}
                       | {"outcome": outcome, "seconds": round(time.monotonic() - t0, 1)})
        print(f"[{i}/{len(mutants)}] {outcome:10} {m['name']}", flush=True)

    report = {"summary": summarise(results), "mutants": results}
    (args.work / "mutants-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(render(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
