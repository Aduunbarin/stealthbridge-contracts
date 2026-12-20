import datetime as dt
import json
import subprocess
import unittest

import ttl_keeper as k

LATEST = 6_231_000
DAY = k.DAY_LEDGERS


def fake_chain(ttls: dict[str, int | None], fail_ops: set[str] = frozenset()):
    """ttls maps an entry descriptor to liveUntilLedgerSeq (None = absent)."""
    calls: list[list[str]] = []

    def run(cmd, stdin):
        calls.append(cmd)
        if cmd[:3] == ["stellar", "xdr", "encode"]:
            return "KEY_" + json.loads(stdin)["vec"][0]["symbol"]
        if cmd[:3] == ["stellar", "keys", "public-key"]:
            return "GKEEPER\n"
        if cmd[:4] == ["stellar", "ledger", "entry", "fetch"]:
            if cmd[4] == "contract-code":
                desc = "code:" + cmd[cmd.index("--wasm-hash") + 1]
            else:
                c = cmd[cmd.index("--contract") + 1]
                desc = f"{c}:instance" if "--instance" in cmd else f"{c}:{cmd[cmd.index('--key-xdr') + 1]}"
            live = ttls.get(desc, LATEST + 30 * DAY)
            return json.dumps({"latestLedger": LATEST, "entries": [] if live is None else [{"liveUntilLedgerSeq": live}]})
        if cmd[:2] == ["stellar", "contract"]:
            if cmd[2] in fail_ops:
                raise subprocess.CalledProcessError(1, cmd, stderr="error: boom")
            return "🔗 https://stellar.expert/explorer/testnet/tx/" + "ab" * 32 + "\nNew ttl ledger: 1\n"
        raise AssertionError(cmd)

    return run, calls


LOCK = json.loads(k.LOCK.read_text())
POOL = next(c for c in LOCK["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"] if c["role"] == "pool")
ASP = next(c for c in LOCK["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"] if c["role"] == "asp-membership")


def horizon(fees_stroops: list[int], now: dt.datetime):
    recs = [{"created_at": (now - dt.timedelta(hours=i)).isoformat().replace("+00:00", "Z"), "source_account": "GKEEPER", "fee_charged": str(f)}
            for i, f in enumerate(fees_stroops)]
    return lambda url: {"_embedded": {"records": recs}}


class TtlKeeper(unittest.TestCase):
    now = dt.datetime(2026, 12, 13, tzinfo=dt.timezone.utc)

    def test_covers_every_locked_contract_and_payment_keys(self):
        entries = k.lock_entries(LOCK)
        ids = {e.contract for e in entries}
        rail = LOCK["rails"]["personal-shielded-pool"]
        for c in rail["testnetDeployment"]["contracts"] + rail["stealthbridgePools"]["contracts"]:
            self.assertIn(c["id"], ids)
        self.assertIn(("key", "State"), {(e.kind, e.key) for e in entries if e.contract == POOL["id"]})
        self.assertEqual({e.key for e in entries if e.contract == ASP["id"] and e.kind == "key"}, {"State", "NextIndex"})
        # Shared WASM is extended once.
        codes = [e.wasm for e in entries if e.kind == "code"]
        self.assertEqual(len(codes), len(set(codes)))

    def test_previous_deployment_stays_covered(self):
        import copy
        lock = copy.deepcopy(LOCK)
        rail = lock["rails"]["personal-shielded-pool"]
        rail["previousDeployments"] = [{"contracts": [dict(POOL, id="C" + "A" * 55)], "stealthbridgePools": []}]
        self.assertIn("C" + "A" * 55, {e.contract for e in k.lock_entries(lock)})

    def test_treasury_contracts_are_kept(self):
        m = json.loads(k.TREASURY_MANIFEST.read_text())
        got = {(e.contract, e.kind) for e in k.treasury_entries(m)}
        d = m["testnetDeployment"]
        self.assertEqual(got, {(d[n]["id"], kind) for n in ("thresholdPolicy", "testTreasury") for kind in ("instance", "code")})

    def test_passkey_profile_contracts_are_kept(self):
        m = json.loads(k.PASSKEY_MANIFEST.read_text())
        ids = {e.contract for e in k.passkey_entries(m)}
        dep = m["testnetDeployment"]
        self.assertEqual(ids, {dep["webauthnVerifier"]["id"], dep["spendingLimitPolicy"]["id"], dep["testAccount"]["id"]})
        self.assertEqual({e.kind for e in k.passkey_entries(m)}, {"instance", "code"})

    def test_healthy_chain_does_nothing(self):
        run, calls = fake_chain({})
        self.assertEqual(k.main(["--source", "keeper"], run=run, http_get=horizon([], self.now), now=self.now), 0)
        self.assertFalse([c for c in calls if c[:2] == ["stellar", "contract"]])

    def test_extends_under_seven_days_and_restores_archived(self):
        run, calls = fake_chain({f"{POOL['id']}:instance": LATEST + 2 * DAY, f"{ASP['id']}:KEY_State": 0})
        self.assertEqual(k.main(["--source", "keeper"], run=run, http_get=horizon([], self.now), now=self.now), 0)
        ops = [(c[2], c[c.index("--id") + 1] if "--id" in c else None) for c in calls if c[:2] == ["stellar", "contract"]]
        self.assertEqual(ops, [("extend", POOL["id"]), ("restore", ASP["id"]), ("extend", ASP["id"])])
        for c in calls:
            if c[:2] == ["stellar", "contract"]:
                self.assertEqual(c[c.index("--network") + 1], "testnet")
                self.assertEqual(c[c.index("--source-account") + 1], "keeper")

    def test_stops_at_weekly_budget_and_fails_for_an_incident(self):
        run, calls = fake_chain({f"{POOL['id']}:instance": LATEST + DAY})
        spent = [int(97e7)]  # 97 XLM already this week: one more could cross 100
        self.assertEqual(k.main(["--source", "keeper"], run=run, http_get=horizon(spent, self.now), now=self.now), 1)
        self.assertFalse([c for c in calls if c[:2] == ["stellar", "contract"]])

    def test_fees_older_than_a_week_do_not_count(self):
        recs = {"_embedded": {"records": [{"created_at": "2026-12-01T00:00:00Z", "source_account": "GKEEPER", "fee_charged": str(int(500e7))}]}}
        self.assertEqual(k.spent_last_week("GKEEPER", lambda url: recs, self.now), 0)

    def test_failed_transaction_is_reported(self):
        run, _ = fake_chain({f"{POOL['id']}:instance": LATEST + DAY}, fail_ops={"extend"})
        self.assertEqual(k.main(["--source", "keeper"], run=run, http_get=horizon([], self.now), now=self.now), 1)

    def test_dry_run_plans_without_a_key_or_writes(self):
        run, calls = fake_chain({f"{POOL['id']}:instance": 0})
        self.assertEqual(k.main(["--dry-run"], run=run, http_get=None, now=self.now), 0)
        self.assertFalse([c for c in calls if c[:2] == ["stellar", "contract"] or c[:2] == ["stellar", "keys"]])

    def test_an_unreadable_entry_is_a_problem_not_a_crash(self):
        run, _ = fake_chain({})
        def flaky(cmd, stdin):
            if cmd[:4] == ["stellar", "ledger", "entry", "fetch"] and POOL["id"] in cmd:
                raise subprocess.CalledProcessError(1, cmd, stderr="rpc timeout")
            return run(cmd, stdin)
        self.assertEqual(k.main(["--dry-run"], run=flaky, http_get=None, now=self.now), 1)

    def test_missing_treasury_instance_and_code_fail_without_writes(self):
        manifest = json.loads(k.TREASURY_MANIFEST.read_text())
        entries = k.treasury_entries(manifest)
        missing = {f"{entry.contract}:instance" if entry.kind == "instance" else f"code:{entry.wasm}": None
                   for entry in entries}
        run, calls = fake_chain(missing)
        report = k.Report()
        self.assertEqual(k.plan(entries, run, report), [])
        self.assertEqual(len(report.problems), len(entries))
        self.assertTrue(all(row["state"] == "absent" for row in report.checked))
        self.assertEqual(k.main(["--dry-run"], run=run), 1)
        self.assertTrue(all(call[1] in ("ledger", "xdr") for call in calls))

    def test_lazy_state_can_be_absent(self):
        run, _ = fake_chain({f"{POOL['id']}:KEY_State": None})
        report = k.Report()
        self.assertEqual(k.plan([k.Entry(POOL["id"], "pool", "key", key="State")], run, report), [])
        self.assertEqual(report.problems, [])
        self.assertEqual(report.checked[0]["state"], "absent")

    def test_malformed_responses_are_retried_and_reported(self):
        for bad in ({}, {"entries": None}, {"entries": [None]}, {"entries": [{}, {}]}):
            attempts = []
            def read(cmd, stdin):
                attempts.append(cmd)
                return json.dumps({"latestLedger": LATEST, **bad})
            report = k.Report()
            self.assertEqual(k.plan([k.Entry("test", "treasury", "instance")], read, report), [])
            self.assertEqual(len(attempts), 3)
            self.assertEqual(len(report.problems), 1)
            self.assertEqual(report.checked, [])

    def test_refuses_mainnet(self):
        run, calls = fake_chain({})
        self.assertEqual(k.main(["--network", "mainnet", "--source", "keeper"], run=run, http_get=None, now=self.now), 2)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
