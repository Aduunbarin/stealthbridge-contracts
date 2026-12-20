import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_treasury_profile as profile


class TreasuryProfileTests(unittest.TestCase):
    def setUp(self):
        self.personal = json.loads((profile.TESTNET / "personal-passkey-account.v1.json").read_text())
        self.treasury = json.loads((profile.TESTNET / "business-treasury.v1.json").read_text())

    def test_repository_manifests_agree(self):
        self.assertEqual(profile.check_bindings(self.personal, self.treasury), [])
        self.assertEqual(profile.check_teams(self.treasury), [])

    def test_binding_drift(self):
        for name in ("webauthnVerifier", "spendingLimitPolicy"):
            shared = dict(self.treasury["sharedWithPersonalPasskeyProfile"], **{name: "other"})
            changed = dict(self.treasury, sharedWithPersonalPasskeyProfile=shared)
            self.assertIn(name, profile.check_bindings(self.personal, changed)[0])
        for field in ("network", "networkPassphrase", "profile", "poolWasmSha256"):
            with self.subTest(field=field):
                self.assertTrue(profile.check_bindings(self.personal, {**self.treasury, field: "other"}))

    def test_impossible_thresholds_and_malformed_teams(self):
        account = self.treasury["testnetDeployment"]["testTreasury"]
        for role in ("admins", "approvers"):
            original = account[role]
            for threshold in (1, 2.5, "2", True, len(original["signers"]) + 1):
                account[role] = dict(original, threshold=threshold)
                self.assertIn(role, profile.check_teams(self.treasury)[0])
            for entry in ({"passkey": "AB"}, {}, {"wallet": ""}, {"unknown": "x"}):
                account[role] = dict(original, signers=[{"passkey": "ab"}, entry])
                errors = profile.check_teams(self.treasury)
                self.assertTrue(any("threshold" in e for e in errors))
                self.assertNotIn("AB", str(errors))
            account[role] = original
