import contextlib
import copy
import hashlib
import io
import json
import pathlib
import tempfile
import unittest

import deploy_own_pool as d

LOCK = json.loads(d.LOCK.read_text())
OWN = LOCK["rails"]["personal-shielded-pool"]["stealthbridgePools"]["contracts"][0]
UP = {c["role"] + (c.get("key") or ""): c["id"] for c in LOCK["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"]}
WASM = b"pool-wasm"
HELP = "".join(f"      --{k} <T>\n" for k in ["admin", "token", "verifier", "asp_membership", "asp_non_membership",
    "asp_membership_wasm_hash", "asp_non_membership_wasm_hash", "fee", "minimum_deposit_amount",
    "maximum_deposit_amount", "levels", "policy_flags", "kdf_domain"])


def manifest(**over):
    """Today's upstream manifest, rebuilt from the lock (the fields the script reads)."""
    m = {
        "network": "testnet", "networkPassphrase": d.NETWORKS["testnet"], "kdf_domain": OWN["constructor"]["kdfDomain"],
        "verifiers": {"B": UP["groth16-verifierB"]},
        "asp_membership": UP["asp-membership"], "asp_non_membership": UP["asp-non-membership"],
        "asp_membership_wasm_hash": "200de644766c89997722af58e4aa7aec8ccdd2b3f8416aedd22179c280f2cf2c",
        "asp_non_membership_wasm_hash": "eefb615178e50dc55931fa4d1bf51bc3ea42176fcca80492f302d2695c91e9cc",
        "pools": [{"poolContractId": UP["pool"], "enabled": True, "policyFlags": ["blocklist"]}],
    }
    m.update(over)
    return m


def run_main(argv, m, run=None, fetch=None):
    with tempfile.TemporaryDirectory() as t:
        path = pathlib.Path(t) / "deployments.json"
        path.write_text(json.dumps(m))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = d.main(["--manifest", str(path), *argv], run=run or (lambda cmd: "GADMIN\n"), fetch=fetch or (lambda c, n: WASM))
        return rc, out.getvalue()


class DeployOwnPool(unittest.TestCase):
    def test_todays_manifest_reproduces_the_live_usdc_pool_constructor(self):
        p = d.plan(LOCK, manifest(), "USDC", "GADMIN", "h")
        ctor = OWN["constructor"]
        self.assertEqual(p["args"]["verifier"], ctor["verifier"])
        self.assertEqual(p["args"]["asp_membership"], ctor["aspMembership"])
        self.assertEqual(p["args"]["asp_non_membership"], ctor["aspNonMembership"])
        self.assertEqual(p["args"]["token"], OWN["tokenContractId"])
        self.assertEqual((p["args"]["fee"], p["args"]["minimum_deposit_amount"], p["args"]["maximum_deposit_amount"], p["args"]["levels"], p["args"]["policy_flags"]),
                         (str(ctor["fee"]), str(ctor["minimumDeposit"]), str(ctor["maximumDeposit"]), str(ctor["levels"]), str(ctor["policyFlags"])))

    def test_a_redeploy_binds_the_new_verifier_and_trees(self):
        new = manifest(verifiers={"B": "C" + "B" * 55}, asp_membership="C" + "M" * 55, asp_non_membership="C" + "N" * 55)
        p = d.plan(LOCK, new, "USDC", "GADMIN", "h")
        self.assertEqual((p["args"]["verifier"], p["args"]["asp_membership"]), ("C" + "B" * 55, "C" + "M" * 55))

    def test_plan_only_by_default_and_never_deploys(self):
        calls = []
        rc, out = run_main([], manifest(), run=lambda cmd: calls.append(cmd) or "")
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("--wasm-hash", json.loads(out)["command"])
        self.assertEqual(json.loads(out)["wasmHash"], hashlib.sha256(WASM).hexdigest())

    def test_changed_policy_flags_stop_for_review(self):
        with self.assertRaises(SystemExit):
            d.plan(LOCK, manifest(pools=[{"poolContractId": UP["pool"], "enabled": True, "policyFlags": ["allowlist"]}]), "USDC", "G", "h")

    def test_a_changed_upstream_constructor_stops_before_deploying(self):
        sent = []
        def run(cmd):
            if cmd[:3] == ["stellar", "keys", "public-key"]:
                return "GADMIN\n"
            if cmd[-1] == "--help":
                return HELP.replace("--kdf_domain", "--kdf_salt")
            sent.append(cmd)
            return ""
        with self.assertRaises(SystemExit):
            run_main(["--admin", "deployer", "--send"], manifest(), run=run)
        self.assertEqual(sent, [])

    def test_wrong_network_manifest_is_refused(self):
        rc, _ = run_main([], manifest(networkPassphrase=d.NETWORKS["local"]))
        self.assertEqual(rc, 2)

    def test_send_verifies_the_deployed_wasm_and_prints_the_lock_entry(self):
        new_id = "C" + "Z" * 55
        def run(cmd):
            if cmd[:3] == ["stellar", "keys", "public-key"]:
                return "GADMIN\n"
            if cmd[-1] == "--help":
                return HELP
            return f"https://stellar.expert/explorer/testnet/tx/{'ab' * 32}\n{new_id}\n"
        rc, out = run_main(["--admin", "deployer", "--send"], manifest(), run=run)
        self.assertEqual(rc, 0)
        entry = json.loads(out)["stealthbridgePoolsEntry"]
        self.assertEqual((entry["id"], entry["deploymentTx"]), (new_id, "ab" * 32))
        rc, _ = run_main(["--admin", "deployer", "--send"], manifest(), run=run,
                         fetch=lambda c, n: WASM if c != new_id else b"other")
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
