import argparse
import copy
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("vc", pathlib.Path(__file__).with_name("verify_ceremony.py"))
vc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vc)

G2 = [["1", "2"], ["3", "4"], ["1", "0"]]
VK = {"vk_alpha_1": ["5", "6", "1"], "vk_beta_2": G2, "vk_gamma_2": G2, "vk_delta_2": [["7", "8"], ["9", "10"], ["1", "0"]],
      "IC": [["11", "12", "1"], ["13", "14", "1"]]}
CODE = b"\0asm" + vc.encode(VK)[1] + vc.encode(VK)[0] + b"rest"
CEREMONY = json.loads(vc.CEREMONY.read_text())
B = CEREMONY["beacon"]


def log(contributions=5, beacon=B["hash"], verdict="[INFO]  snarkJS: ZKey Ok!"):
    parts = [f"[INFO]  snarkJS: contribution #{n} name{n}:" for n in range(contributions, 0, -1)]
    parts.insert(1, f"[INFO]  snarkJS: Beacon generator: {beacon}\n[INFO]  snarkJS: Beacon iterations Exp: {B['power']}")
    return "\n".join([*parts, verdict])


class Keys(unittest.TestCase):
    def test_the_published_key_is_found_in_the_code(self):
        self.assertTrue(vc.same_key(CODE, VK))

    def test_any_changed_point_is_caught(self):
        for field in ("vk_alpha_1", "vk_beta_2", "vk_gamma_2", "vk_delta_2", "IC"):
            vk = copy.deepcopy(VK)
            (vk[field] if field == "vk_alpha_1" else vk[field][1])[0] = "99"
            self.assertFalse(vc.same_key(CODE, vk), field)

    def test_code_that_is_not_the_locked_code_fails(self):
        fetch = lambda _: json.dumps(VK).encode()  # noqa: E731
        sha = hashlib.sha256(CODE).hexdigest()
        self.assertTrue(vc.check_keys([("c", "C1", sha)], "r", fetch, lambda _: CODE)[0]["matches"])
        self.assertFalse(vc.check_keys([("c", "C1", "0" * 64)], "r", fetch, lambda _: CODE)[0]["matches"])

    def test_every_verifier_in_the_lock_is_checked(self):
        self.assertEqual([c for c, _, _ in vc.verifiers(json.loads(vc.LOCK.read_text()), None)],
                         ["policy_tx_2_2_B", "policy_tx_2_2_B_gvk_T", "policy_tx_2_2_B_gvk_V", "keyOwnership"])


class Transcript(unittest.TestCase):
    def test_snarkjs_log(self):
        self.assertTrue(vc.transcript_ok(log(), CEREMONY))
        self.assertFalse(vc.transcript_ok(log(contributions=4), CEREMONY), "a missing contributor")
        self.assertFalse(vc.transcript_ok(log(beacon="00" * 32), CEREMONY), "another beacon")
        self.assertFalse(vc.transcript_ok(log(verdict="[ERROR] snarkJS: INVALID"), CEREMONY))

    def test_the_exported_key_must_be_the_published_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            for name in ("c.r1cs", "c_final.zkey", "p.ptau"):
                (d / name).write_bytes(name.encode())
            ceremony = {**CEREMONY, "ptau": {"blake2b512": hashlib.blake2b(b"p.ptau").hexdigest()}}
            args = argparse.Namespace(zkeys=d, r1cs=d, ptau=d / "p.ptau")
            hashes = {"c": {"r1cs": hashlib.sha256(b"c.r1cs").hexdigest()}}

            def run(*a):
                if a[1] == "export":
                    pathlib.Path(a[-1]).write_text(json.dumps(VK))
                return log()

            check = lambda vk, h=hashes: vc.check_transcript(["c"], args, ceremony, lambda _: vk, h, run)[0]["verified"]  # noqa: E731
            self.assertTrue(check(VK))
            self.assertFalse(check({**VK, "IC": VK["IC"][::-1]}))
            self.assertFalse(check(VK, {"c": {"r1cs": "0" * 64}}), "another circuit")
            with self.assertRaises(SystemExit):
                vc.check_transcript(["c"], args, CEREMONY, lambda _: VK, hashes, run)


class Beacon(unittest.TestCase):
    def test_beacon_is_the_ledger_hash(self):
        self.assertTrue(vc.check_beacon(CEREMONY, lambda _: json.dumps({"hash": B["hash"]}).encode()))
        self.assertFalse(vc.check_beacon(CEREMONY, lambda _: b'{"hash":"00"}'))


if __name__ == "__main__":
    unittest.main()
