import importlib.util
import json
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("mut", pathlib.Path(__file__).with_name("mutants_accounts.py"))
mut = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mut)

SOURCE = "fn allowed(n: u32) -> bool {\n    n == 3\n}\n"
DIFF = (
    "--- src/lib.rs\n+++ replace == with !=\n@@ -1,3 +1,3 @@\n fn allowed(n: u32) -> bool {\n"
    "-    n == 3\n+    n != 3\n }\n"
)
LISTED = [
    {
        "name": "src/lib.rs:2:7: replace == with != in allowed",
        "package": "sb-personal-passkey-account",
        "file": "src/lib.rs",
        "span": {"start": {"line": 2, "column": 7}, "end": {"line": 2, "column": 9}},
        "function": {"function_name": "allowed"},
        "genre": "BinaryOperator",
        "replacement": "!=",
        "diff": DIFF,
    },
    {
        "name": "src/lib.rs:1:1: replace CONST",
        "package": "sb-webauthn-verifier",
        "file": "src/lib.rs",
        "span": {"start": {"line": 1, "column": 1}, "end": {"line": 1, "column": 2}},
        "function": None,
        "genre": "BinaryOperator",
        "replacement": "+",
        "diff": DIFF,
    },
]


class MutantsAccounts(unittest.TestCase):
    def test_parse_keeps_the_fields_the_runner_needs(self):
        ms = mut.parse_mutants(json.dumps(LISTED))
        self.assertEqual([m["line"] for m in ms], [2, 1])
        self.assertEqual(ms[0]["function"], "allowed")
        self.assertIsNone(ms[1]["function"])
        self.assertEqual(ms[0]["diff"], DIFF)

    def test_classify(self):
        self.assertEqual(mut.classify(False, False, 0), "unviable")
        self.assertEqual(mut.classify(True, True, 0), "equivalent")
        self.assertEqual(mut.classify(True, False, None), "timeout")
        self.assertEqual(mut.classify(True, False, 0), "missed")
        self.assertEqual(mut.classify(True, False, 101), "caught")

    def test_summary_scores_detections_over_tested_mutants(self):
        rs = [{"name": str(i), "outcome": o} for i, o in
              enumerate(["caught", "caught", "timeout", "missed", "unviable", "equivalent"])]
        s = mut.summarise(rs)
        self.assertEqual((s["total"], s["caught"], s["missed"], s["timeout"]), (6, 2, 1, 1))
        self.assertEqual(s["score"], "3/4")
        out = mut.render(rs)
        self.assertIn("MISSED   3", out)
        self.assertIn("TIMEOUT  2", out)
        self.assertNotIn("CAUGHT", out)

    def test_apply_diff_mutates_the_scratch_file(self):
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            (work / "src").mkdir()
            (work / "src/lib.rs").write_text(SOURCE)
            mut.apply_diff(work, mut.parse_mutants(json.dumps(LISTED))[0])
            self.assertIn("n != 3", (work / "src/lib.rs").read_text())

    def test_apply_diff_refuses_a_diff_that_does_not_fit(self):
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            (work / "src").mkdir()
            (work / "src/lib.rs").write_text("fn other() {}\n")
            with self.assertRaises(ValueError):
                mut.apply_diff(work, mut.parse_mutants(json.dumps(LISTED))[0])

    def test_patch_text_keeps_the_rest_of_the_file(self):
        text = "a\nb\nc\nd\ne\n"
        diff = "--- f\n+++ x\n@@ -2,3 +2,3 @@\n b\n-c\n+C\n d\n"
        self.assertEqual(mut.patch_text(text, diff), "a\nb\nC\nd\ne\n")

    def test_scratch_copy_leaves_build_output_behind(self):
        self.assertEqual(mut.IGNORE(str(mut.ROOT), ["target", "accounts", ".git", "scripts"]), {"target", ".git"})

    def test_every_account_crate_is_mutated(self):
        root = json.loads((mut.ROOT / "deployments/testnet/personal-passkey-account.v1.json").read_text())
        self.assertEqual(sorted(mut.PACKAGES.values()), sorted(c["wasm"] for c in root["contracts"].values()))


if __name__ == "__main__":
    unittest.main()
