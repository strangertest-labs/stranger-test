"""Unit tests for the CVE-2026-104873 reproduction (pure core only).

No network and no server: the version rule and the verdict table.
"""

import importlib.util
import pathlib
import sys
import unittest

_DIR = pathlib.Path(__file__).resolve().parent.parent / "integration" / "langgraph"
sys.path.insert(0, str(_DIR))
_spec = importlib.util.spec_from_file_location(
    "cve_2026_104873_actions", _DIR / "cve_2026_104873_actions.py")
cve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cve)

THREADS = ["thread_get", "thread_state", "thread_history"]


class VersionKeyTests(unittest.TestCase):
    def test_plain_versions(self):
        self.assertEqual(cve.version_key("0.4.3"), (0, 4, 3))
        self.assertEqual(cve.version_key("0.1.45"), (0, 1, 45))

    def test_pre_release_suffix_stops_the_key(self):
        self.assertEqual(cve.version_key("0.4.4rc1"), (0, 4, 4))
        self.assertEqual(cve.version_key("0.5.0.dev2"), (0, 5, 0))

    def test_empty_or_unreadable(self):
        self.assertEqual(cve.version_key(""), ())
        self.assertEqual(cve.version_key(None), ())
        self.assertEqual(cve.version_key("unknown"), ())


class ExpectedGradeTests(unittest.TestCase):
    def test_affected_range_is_inclusive_at_the_start_and_open_at_the_fix(self):
        self.assertEqual(cve.expected_grade("0.1.44"), "OK")
        self.assertEqual(cve.expected_grade("0.1.45"), "LEAK")
        self.assertEqual(cve.expected_grade("0.4.3"), "LEAK")
        self.assertEqual(cve.expected_grade("0.4.4"), "OK")
        self.assertEqual(cve.expected_grade("0.4.14"), "OK")

    def test_unknown_version(self):
        self.assertIsNone(cve.expected_grade(""))


class VerdictTests(unittest.TestCase):
    def test_leak_on_an_affected_sdk_is_the_reproduction(self):
        result = cve.verdict("0.4.3", "LEAK", THREADS)
        self.assertEqual(result["exit"], 7)
        self.assertIn("thread_get", result["line"])

    def test_isolated_on_a_fixed_sdk(self):
        self.assertEqual(cve.verdict("0.4.4", "OK", [])["exit"], 0)

    def test_leak_on_a_fixed_sdk_is_a_change(self):
        result = cve.verdict("0.4.14", "LEAK", THREADS)
        self.assertEqual(result["exit"], 1)
        self.assertIn("NOT expected", result["line"])

    def test_isolated_on_an_affected_sdk_is_a_change(self):
        result = cve.verdict("0.4.3", "OK", [])
        self.assertEqual(result["exit"], 1)
        self.assertIn("did not reproduce", result["line"])

    def test_a_leak_only_outside_threads_is_not_this_cve(self):
        self.assertEqual(cve.verdict("0.4.3", "LEAK", ["store_get"])["exit"], 1)

    def test_ungraded_run(self):
        self.assertEqual(cve.verdict("0.4.4", "INCONCLUSIVE", [])["exit"], 2)

    def test_thread_leaks_filters_other_paths(self):
        self.assertEqual(cve.thread_leaks(["store_get", "thread_search"]), ["thread_search"])
        self.assertEqual(cve.thread_leaks(["thread_search_page", "store_search_all"]),
                         ["thread_search_page"])


if __name__ == "__main__":
    unittest.main()
