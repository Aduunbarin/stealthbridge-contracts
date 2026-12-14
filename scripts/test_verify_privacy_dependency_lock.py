import copy
import hashlib
import json
import os
import unittest
from unittest.mock import patch
from pathlib import Path

import verify_privacy_dependency_lock as v

LOCK = json.loads((Path(__file__).resolve().parents[1] / "integrations/privacy-dependency-lock.v2.json").read_text())


class PrivacyLockTest(unittest.TestCase):
    def test_canonical_lock_scopes_no_go_to_mainnet(self):
        lock = v.validate(copy.deepcopy(LOCK))
        self.assertEqual({r: lock["rails"][r]["release"]["mainnet"] for r in v.RAILS},
                         {"personal-shielded-pool": "NO_GO", "business-confidential-token": "NO_GO"})
        # Regression (CLAUDE.md section 3): NO_GO used to block Testnet too.
        self.assertEqual(lock["rails"]["personal-shielded-pool"]["release"]["testnet"], "enabled-test-assets")
        self.assertEqual(lock["rails"]["business-confidential-token"]["release"]["testnet"], "not-built")

    def test_a_single_verdict_or_a_testnet_rail_without_a_deployment_is_refused(self):
        for mutate in (
            lambda l: l["rails"]["personal-shielded-pool"].update(verdict="NO_GO"),
            lambda l: l["rails"]["personal-shielded-pool"].pop("release"),
            lambda l: l["rails"]["personal-shielded-pool"]["release"].update(testnet="maybe"),
            lambda l: l["rails"]["business-confidential-token"]["release"].update(testnet="enabled-test-assets"),
        ):
            lock = copy.deepcopy(LOCK)
            mutate(lock)
            with self.assertRaises(ValueError):
                v.validate(lock)

    def test_go_is_refused_with_local_setup_blockers_or_unaudited_code(self):
        for mutate in (
            lambda l: l["rails"]["personal-shielded-pool"]["release"].update(mainnet="GO"),
            lambda l: (l["rails"]["personal-shielded-pool"]["release"].update(mainnet="GO"),
                       l["rails"]["personal-shielded-pool"].update(blockers=[])),
            lambda l: l["rails"]["business-confidential-token"]["release"].update(mainnet="GO"),
        ):
            lock = copy.deepcopy(LOCK)
            mutate(lock)
            with self.assertRaises(ValueError):
                v.validate(lock)

    def test_mainnet_or_extra_rail_is_refused(self):
        lock = copy.deepcopy(LOCK)
        lock["networkPassphrase"] = "Public Global Stellar Network ; September 2015"
        with self.assertRaises(ValueError):
            v.validate(lock)
        lock = copy.deepcopy(LOCK)
        lock["rails"]["generic-private-transfer"] = {}
        with self.assertRaises(ValueError):
            v.validate(lock)

    def test_bad_contract_checksum_and_hash_are_refused(self):
        lock = copy.deepcopy(LOCK)
        c = lock["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"][0]
        c["id"] = c["id"][:-1] + ("A" if c["id"][-1] != "A" else "B")
        with self.assertRaises(ValueError):
            v.validate(lock)
        lock = copy.deepcopy(LOCK)
        lock["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"][0]["wasmSha256"] = "00"
        with self.assertRaises(ValueError):
            v.validate(lock)

    def test_own_usdc_pool_must_be_upstream_code_attached_to_upstream_contracts(self):
        own = LOCK["rails"]["personal-shielded-pool"]["stealthbridgePools"]["contracts"]
        self.assertEqual([c["asset"].split(":")[0] for c in own], ["USDC"])
        for field, value in (("wasmSha256", "ab" * 32), ("tokenContractId", "nope"), ("deploymentTx", "")):
            lock = copy.deepcopy(LOCK)
            lock["rails"]["personal-shielded-pool"]["stealthbridgePools"]["contracts"][0][field] = value
            with self.assertRaises(ValueError, msg=field):
                v.validate(lock)
        for field in ("verifier", "aspNonMembership"):
            lock = copy.deepcopy(LOCK)
            # a pool we deployed ourselves pointing at a verifier or blocklist upstream does not run
            lock["rails"]["personal-shielded-pool"]["stealthbridgePools"]["contracts"][0]["constructor"][field] = own[0]["id"]
            with self.assertRaises(ValueError, msg=field):
                v.validate(lock)

    def test_claiming_an_official_confidential_client_requires_an_explicit_pin(self):
        lock = copy.deepcopy(LOCK)
        lock["rails"]["business-confidential-token"]["clientSdk"]["official"] = "stellar-confidential-token-sdk"
        with self.assertRaises(ValueError):
            v.validate(lock)

    def test_live_check_detects_a_substituted_wasm(self):
        lock = v.validate(copy.deepcopy(LOCK))
        sizes = {c["id"]: c for r in v.RAILS for c in v.deployed_contracts(lock["rails"][r])}

        class Fake(bytes):
            pass

        def honest(cid):
            # Content whose hash we can't forge: emulate by patching the expected digest.
            data = b"\0" * sizes[cid]["wasmBytes"]
            sizes[cid]["wasmSha256"] = hashlib.sha256(data).hexdigest()
            return data

        self.assertEqual(len(v.check_live(lock, honest)), len(sizes))
        lock2 = v.validate(copy.deepcopy(LOCK))
        with self.assertRaises(ValueError):
            v.check_live(lock2, lambda cid: b"\1" * 10)

    def test_source_check_detects_upstream_drift(self):
        lock = copy.deepcopy(LOCK)
        expected = {(r, p): s for r in v.RAILS for p, s in lock["rails"][r]["upstream"]["sourceBlobs"].items()}
        self.assertEqual(v.check_sources(lock, lambda repo, commit, path: next(s for (r, p), s in expected.items() if p == path)), len(expected))
        with self.assertRaises(ValueError):
            v.check_sources(lock, lambda repo, commit, path: "0" * 40)

    def test_github_blob_lookup_uses_the_read_only_workflow_token(self):
        class Response:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def read(self):
                return b'{"sha":"0123456789abcdef0123456789abcdef01234567"}'

        with patch.dict(os.environ, {"GITHUB_TOKEN": "read-only-test-token"}):
            with patch.object(v, "urlopen", return_value=Response()) as open_url:
                actual = v.github_blob_sha("owner/repo", "deadbeef", "src/file.rs")
        request = open_url.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer read-only-test-token")
        self.assertEqual(actual, "0123456789abcdef0123456789abcdef01234567")


def with_previous(lock):
    """Schema 3 after a redeploy: today's pools (upstream's and ours) become the previous deployment; the shared
    contracts stay current (the test has no new real contract ids, so the new pools are simply absent)."""
    rail = lock["rails"]["personal-shielded-pool"]
    pools = [c for c in rail["testnetDeployment"]["contracts"] if c["role"] == "pool"]
    lock["schemaVersion"] = 3
    rail["previousDeployments"] = [{"deploymentCommit": rail["upstream"]["deploymentCommit"],
                                    "deploymentLedger": rail["testnetDeployment"]["deploymentLedger"],
                                    "retiredBecause": "Upstream redeployed Testnet with the ceremony keys.",
                                    "contracts": copy.deepcopy(pools),
                                    "stealthbridgePools": copy.deepcopy(rail["stealthbridgePools"]["contracts"])}]
    rail["testnetDeployment"]["contracts"] = [c for c in rail["testnetDeployment"]["contracts"] if c["role"] != "pool"]
    rail["stealthbridgePools"]["contracts"] = []
    return lock


class PreviousDeploymentTest(unittest.TestCase):
    def test_schema_3_accepts_a_previous_deployment(self):
        lock = v.validate(with_previous(copy.deepcopy(LOCK)))
        prev = v.previous_contracts(lock["rails"]["personal-shielded-pool"])
        self.assertTrue(prev and all(c["role"] == "pool" for c in prev))

    def test_previous_deployment_needs_schema_3_a_reason_and_no_overlap(self):
        lock = with_previous(copy.deepcopy(LOCK))
        lock["schemaVersion"] = 2
        with self.assertRaises(ValueError):
            v.validate(lock)
        lock = with_previous(copy.deepcopy(LOCK))
        del lock["rails"]["personal-shielded-pool"]["previousDeployments"][0]["retiredBecause"]
        with self.assertRaises(ValueError):
            v.validate(lock)
        lock = with_previous(copy.deepcopy(LOCK))
        rail = lock["rails"]["personal-shielded-pool"]
        rail["testnetDeployment"]["contracts"].append(copy.deepcopy(rail["previousDeployments"][0]["contracts"][0]))
        with self.assertRaises(ValueError):
            v.validate(lock)

    def test_live_check_reports_previous_contracts_without_failing(self):
        lock = v.validate(with_previous(copy.deepcopy(LOCK)))
        current = {c["id"]: c for c in v.deployed_contracts(lock["rails"]["personal-shielded-pool"])}

        def fetch(cid):
            if cid in current:
                data = b"\0" * current[cid]["wasmBytes"]
                current[cid]["wasmSha256"] = hashlib.sha256(data).hexdigest()
                return data
            raise RuntimeError("archived")

        results = dict(v.check_live(lock, fetch))
        prev_ids = [c["id"] for c in v.previous_contracts(lock["rails"]["personal-shielded-pool"])]
        self.assertTrue(all(results[i].startswith("previous:unreachable") for i in prev_ids))


class ClientPinTest(unittest.TestCase):
    def test_npm_client_and_cli_must_come_from_one_commit(self):
        lock = copy.deepcopy(LOCK)
        lock["rails"]["personal-shielded-pool"]["upstream"]["npmClient"]["provenanceCommit"] = "cebb972b5872cba3a1cc40bcdfab297168ccc1d7"
        with self.assertRaises(ValueError):
            v.validate(lock)
        lock["rails"]["personal-shielded-pool"]["upstream"]["npmClient"].pop("provenanceCommit")
        with self.assertRaises(ValueError):
            v.validate(lock)


class ProofEvidenceTest(unittest.TestCase):
    EVIDENCE = json.loads((Path(__file__).resolve().parents[1] /
                           "integrations/evidence/nethermind-policy-b-testnet-verifier.v1.json").read_text())

    @classmethod
    def lock_for_evidence(cls):
        """The evidence was recorded against the 2026-11-27 deployment; the replay
        logic is tested against a lock describing that deployment."""
        lock = copy.deepcopy(LOCK)
        rail = lock["rails"]["personal-shielded-pool"]
        rail["cryptography"]["circuitArtifacts"][cls.EVIDENCE["circuit"]].update(
            {"proving_key.bin": cls.EVIDENCE["provingKeySha256"], "r1cs": cls.EVIDENCE["r1csSha256"]})
        for vid in {c["verifier"] for c in cls.EVIDENCE["cases"]}:
            rail["testnetDeployment"]["contracts"].append(
                {"role": "groth16-verifier", "id": vid, "wasmSha256": "0" * 64, "wasmBytes": 1})
        return lock

    def test_the_current_lock_refuses_superseded_evidence(self):
        with self.assertRaises(ValueError):
            v.check_proof_evidence(copy.deepcopy(LOCK), copy.deepcopy(self.EVIDENCE), self.honest)

    def honest(self, verifier, proof, publics):
        case = next(c for c in self.EVIDENCE["cases"] if c["verifier"] == verifier and c["proof"] == proof and c["publicInputs"] == publics)
        return case["expect"] if case["expect"] == "true" else "error: HostError: " + case["expect"]

    def test_evidence_replays_against_matching_verifier_answers(self):
        names = v.check_proof_evidence(self.lock_for_evidence(), copy.deepcopy(self.EVIDENCE), self.honest)
        self.assertIn("valid", names)

    def test_a_verifier_accepting_tampered_input_fails_the_replay(self):
        with self.assertRaises(ValueError):
            v.check_proof_evidence(self.lock_for_evidence(), copy.deepcopy(self.EVIDENCE), lambda *a: "true")

    def test_evidence_from_other_artifacts_or_unlocked_verifier_is_refused(self):
        ev = copy.deepcopy(self.EVIDENCE)
        ev["provingKeySha256"] = "0" * 64
        with self.assertRaises(ValueError):
            v.check_proof_evidence(self.lock_for_evidence(), ev, self.honest)
        ev = copy.deepcopy(self.EVIDENCE)
        ev["cases"][0]["verifier"] = "CCW3LL6DAYESXPLCI5XVHYAM2I6XOW7PUAZLXDH4UAVETQN332B5XIHL"
        with self.assertRaises(ValueError):
            v.check_proof_evidence(self.lock_for_evidence(), ev, self.honest)


if __name__ == "__main__":
    unittest.main()
