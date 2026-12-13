import json
import unittest

import watch_upstream as w

LOCK = json.loads(w.LOCK.read_text())
PIN_BLOB = LOCK["rails"]["personal-shielded-pool"]["upstream"]["sourceBlobs"][w.DEPLOYMENTS]


def api(tags, blob=PIN_BLOB):
    def get(url):
        if url.endswith("page=1"):
            return [{"name": t} for t in tags]
        if "/tags?" in url:
            return []
        if url == w.API:
            return {"default_branch": "main"}
        if "/contents/" in url:
            return {"sha": blob}
        raise AssertionError(url)
    return get


class WatchUpstream(unittest.TestCase):
    def test_nothing_new(self):
        self.assertEqual(w.findings(LOCK, api(["cli-v0.5.0", "circuits-v0.8", "npm-v0.5.0", "cli-v0.4.0", "v0.1.1", "sdk-v0.5.0"])), [])

    def test_newer_cli_circuits_and_npm_tags(self):
        got = w.findings(LOCK, api(["cli-v0.6.0", "circuits-v0.10", "npm-v0.5.1", "cli-v0.4.9"]))
        self.assertEqual([f["tag"] for f in got], ["cli-v0.6.0", "circuits-v0.10", "npm-v0.5.1"])
        self.assertIn("lock pins cli-v0.5.0", got[0]["title"])

    def test_versions_compare_numerically(self):
        self.assertEqual(w.findings(LOCK, api(["circuits-v0.10"]))[0]["tag"], "circuits-v0.10")
        self.assertEqual(w.findings(LOCK, api(["circuits-v0.7"])), [])

    def test_redeploy_is_detected_from_the_manifest_blob(self):
        got = w.findings(LOCK, api([], blob="f" * 40))
        self.assertEqual(got[0]["kind"], "deployment")
        self.assertIn("deployments.json changed", got[0]["title"])


if __name__ == "__main__":
    unittest.main()
