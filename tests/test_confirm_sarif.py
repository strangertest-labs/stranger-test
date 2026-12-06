"""`strangertest.confirm_sarif` — the SARIF 2.1.0 renderer for the two-identity
`confirm` tests. Uses the bundled demo fixtures (loopback, no network) the other
confirm tests use; asserts the envelope matches the scan renderer's, that a LEAK
path becomes an ``error`` result, that a pathless report yields one result, and
that no token or Authorization value ever reaches the output."""

import json
import unittest

from strangertest import deep_tests as dt
from strangertest.confirm_sarif import confirm_sarif


class ConfirmSarifWithPaths(unittest.TestCase):
    """agent-memory's leaky demo report has per-path outcomes (LEAK paths)."""

    @classmethod
    def setUpClass(cls):
        leaky = dt.get("agent-memory").demo()["leaky"]
        cls.report = leaky
        cls.text = confirm_sarif(leaky)
        cls.log = json.loads(cls.text)

    def test_valid_json_and_envelope(self):
        self.assertEqual(self.log["version"], "2.1.0")
        self.assertEqual(
            self.log["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json",
        )
        driver = self.log["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "stranger-test")
        self.assertEqual(
            driver["informationUri"],
            "https://github.com/strangertest-labs/stranger-test",
        )
        self.assertIn("version", driver)
        self.assertIsInstance(driver["rules"], list)

    def test_leak_paths_are_error_level(self):
        results = self.log["runs"][0]["results"]
        errors = [r for r in results if r["level"] == "error"]
        self.assertTrue(errors, "expected at least one error-level (LEAK) result")
        # Every error result's ruleId is namespaced under the probe.
        for r in errors:
            self.assertTrue(r["ruleId"].startswith("agent-memory"))

    def test_overall_verdict_result_present(self):
        results = self.log["runs"][0]["results"]
        overall = [r for r in results if r["ruleId"] == "agent-memory"]
        self.assertEqual(len(overall), 1)
        self.assertEqual(overall[0]["level"], "error")  # grade == LEAK

    def test_no_token_or_bearer_in_output(self):
        # No Authorization header value and no raw bearer ever reaches the log.
        low = self.text.lower()
        self.assertNotIn("bearer", low)
        self.assertNotIn("authorization", low)
        # The demo's identity bearer-token values are never echoed through.
        for secret in ("token-a", "token-b"):
            self.assertNotIn(secret, low)


class ConfirmSarifPathless(unittest.TestCase):
    """state-handle's report carries no ``paths`` — exactly one result."""

    @classmethod
    def setUpClass(cls):
        leaky = dt.get("state-handle").demo()["leaky"]
        cls.text = confirm_sarif(leaky)
        cls.log = json.loads(cls.text)

    def test_single_result(self):
        results = self.log["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "statehandle")

    def test_leak_is_error(self):
        self.assertEqual(self.log["runs"][0]["results"][0]["level"], "error")

    def test_no_bearer(self):
        self.assertNotIn("Bearer", self.text)
        self.assertNotIn("Authorization", self.text)


if __name__ == "__main__":
    unittest.main()
