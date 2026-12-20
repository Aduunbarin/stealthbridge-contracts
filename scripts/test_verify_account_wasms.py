import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("vaw", pathlib.Path(__file__).with_name("verify_account_wasms.py"))
vaw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vaw)


class VerifyAccountWasms(unittest.TestCase):
    def manifest(self, data: bytes) -> dict:
        return {"contracts": {"account": {"wasm": "a.wasm", "wasmSha256": hashlib.sha256(data).hexdigest(), "wasmBytes": len(data)}}}

    def test_matching_build_passes(self):
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "a.wasm").write_bytes(b"\0asm-ok")
            self.assertEqual(vaw.check(self.manifest(b"\0asm-ok"), pathlib.Path(d)), [])

    def test_changed_build_fails(self):
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "a.wasm").write_bytes(b"\0asm-changed")
            self.assertEqual(len(vaw.check(self.manifest(b"\0asm-ok"), pathlib.Path(d))), 1)

    def test_missing_build_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("not built", vaw.check(self.manifest(b"x"), pathlib.Path(d))[0])

    def test_repository_manifest_is_complete(self):
        self.assertEqual(json.loads(vaw.MANIFEST.read_text())["webauthn"]["rpId"], "stealthbridge.vercel.app")
        for path, live_ids in ((vaw.MANIFEST, vaw.LIVE_IDS), (vaw.TREASURY_MANIFEST, vaw.TREASURY_LIVE_IDS)):
            m = json.loads(path.read_text())
            self.assertEqual(set(m["contracts"]), set(live_ids))
            for name, key in live_ids.items():
                self.assertRegex(m["testnetDeployment"][key]["id"], r"^C[A-Z2-7]{55}$")
                self.assertRegex(m["contracts"][name]["wasmSha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
