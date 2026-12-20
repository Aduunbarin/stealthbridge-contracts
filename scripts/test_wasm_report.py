import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("wr", pathlib.Path(__file__).with_name("wasm_report.py"))
wr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wr)

CODE = b"\0asm-pool"
POOL = {"role": "pool", "asset": "EURC:G", "gvk": "off", "id": "CPOOL", "wasmSha256": hashlib.sha256(CODE).hexdigest()}
COST = {"cpu": 1_016_667, "mem": None}  # recorded from Testnet, get_root, 2026-12-20


def fails(message):
    def f(*_):
        raise ValueError(message)
    return f


class WasmReport(unittest.TestCase):
    def test_a_matching_contract_shows_size_and_cost(self):
        r = wr.examine(POOL, lambda _: CODE, lambda *_: COST)
        self.assertEqual(r["state"], "ok")
        line = wr.table([r]).splitlines()[-1]
        self.assertIn("1,016,667 | not reported | ok", line)
        self.assertIn("pool EURC", line)

    def test_changed_code_is_flagged(self):
        self.assertEqual(wr.examine(POOL, lambda _: b"other", lambda *_: COST)["state"], "differs from the lock")

    def test_an_archived_contract_is_not_a_failure(self):
        self.assertEqual(wr.examine(POOL, fails("entry is archived"), None)["state"], "archived")
        self.assertEqual(wr.examine(POOL, lambda _: CODE, fails("archived"))["call"], "archived")

    def test_exit_code(self):
        sums = {c["id"]: c["wasmSha256"] for c in wr.contracts(json.loads(wr.LOCK.read_text()))}
        real, wr.examine = wr.examine, lambda c, *_: {**c, "state": "ok", "sha": sums[c["id"]], "bytes": 1, "call": None, "cpu": None, "mem": None}
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(wr.main(), 0)
                wr.examine = lambda c, *_: {**c, "state": "differs from the lock", "call": None, "cpu": None, "mem": None}
                self.assertEqual(wr.main(), 1)
        finally:
            wr.examine = real


if __name__ == "__main__":
    unittest.main()
