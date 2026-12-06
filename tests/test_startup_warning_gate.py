"""Unit tests for the startup-warning gate (pure core only).

No network and no server. The live path (``langgraph dev`` plus the two-user
probe) is not exercised here; these cover the log parser, the leaked-path
helper and the comparison with the recorded behaviour.
"""

import importlib.util
import pathlib
import unittest

_GATE_PATH = (pathlib.Path(__file__).resolve().parent.parent
              / "integration" / "langgraph" / "startup_warning_gate.py")
_spec = importlib.util.spec_from_file_location("startup_warning_gate", _GATE_PATH)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

# One line as the dev server prints it (coloured console format), shortened.
CONSOLE_WARNING = (
    "\x1b[2m2026-12-06T01:42:42.915707Z\x1b[0m [\x1b[33m\x1b[1mwarning  \x1b[0m] "
    "\x1b[1mCustom auth has no handler registered for some dispatch paths. "
    "Authentication (@auth.authenticate) still applies, but requests to these paths "
    "will be allowed without resource-level authorization checks (a common source of "
    "cross-user data leaks).\x1b[0m [\x1b[0m\x1b[1m\x1b[34mlanggraph_api.auth.custom\x1b[0m]"
    "\x1b[0m \x1b[36mapi_variant\x1b[0m=\x1b[35mlocal_dev\x1b[0m "
    "\x1b[36mmissing_paths\x1b[0m=\x1b[35m['assistants.create', 'crons.create', "
    "'store.get', 'store.put', 'store.search']\x1b[0m "
    "\x1b[36msuggestion\x1b[0m=\x1b[35m'Add a default-deny global handler'\x1b[0m\n"
)
JSON_WARNING = (
    '{"event": "Custom auth has no handler registered for some dispatch paths. '
    'Authentication still applies.", "level": "warning", '
    '"missing_paths": ["store.put", "store.get"], "suggestion": "Add a handler"}\n'
)
QUIET_LOG = (
    "info Using custom authentication\n"
    "info Loaded custom auth middleware\n"
    "warning POST /threads/search 401 1ms\n"
)


def _result(fired, grade, leaked=()):
    return {"warning": {"fired": fired, "missing_paths": []}, "grade": grade,
            "leaked": list(leaked)}


class ParseStartupLogTests(unittest.TestCase):
    def test_console_warning_is_found_with_its_paths(self):
        parsed = gate.parse_startup_log("info starting\n" + CONSOLE_WARNING)
        self.assertTrue(parsed["fired"])
        self.assertEqual(parsed["missing_paths"],
                         ["assistants.create", "crons.create", "store.get", "store.put",
                          "store.search"])

    def test_json_warning_is_found_with_its_paths(self):
        parsed = gate.parse_startup_log(JSON_WARNING)
        self.assertTrue(parsed["fired"])
        self.assertEqual(parsed["missing_paths"], ["store.get", "store.put"])

    def test_log_without_the_warning(self):
        self.assertEqual(gate.parse_startup_log(QUIET_LOG),
                         {"fired": False, "missing_paths": []})

    def test_other_warnings_do_not_count(self):
        # a 401 line is logged at warning level and is not the startup warning
        self.assertFalse(gate.parse_startup_log("warning POST /threads 401")["fired"])

    def test_empty_and_none_input(self):
        self.assertFalse(gate.parse_startup_log("")["fired"])
        self.assertFalse(gate.parse_startup_log(None)["fired"])

    def test_warning_without_a_readable_list_still_counts_as_fired(self):
        parsed = gate.parse_startup_log("warning Custom auth has " + gate.WARNING_TEXT + ".")
        self.assertTrue(parsed["fired"])
        self.assertEqual(parsed["missing_paths"], [])

    def test_a_missing_paths_field_before_the_warning_is_ignored(self):
        text = "info missing_paths=['threads.read']\n" + QUIET_LOG
        self.assertEqual(gate.parse_startup_log(text)["missing_paths"], [])


class LeakedPathsTests(unittest.TestCase):
    def test_only_leak_outcomes_are_listed_in_order(self):
        report = {"paths": [{"name": "thread_get", "outcome": "OK"},
                            {"name": "store_get", "outcome": "LEAK"},
                            {"name": "store_put", "outcome": "NOT_RUN"},
                            {"name": "store_search_all", "outcome": "LEAK"}]}
        self.assertEqual(gate.leaked_paths(report), ["store_get", "store_search_all"])

    def test_report_without_paths(self):
        self.assertEqual(gate.leaked_paths({}), [])


class ClassifyTests(unittest.TestCase):
    def _recorded(self):
        return {"leaky": _result(False, "LEAK", ["thread_get", "store_get"]),
                "partial": _result(True, "LEAK", ["store_get"]),
                "safe": _result(False, "OK")}

    def test_recorded_behaviour_holds(self):
        verdict = gate.classify(self._recorded())
        self.assertTrue(verdict["held"])
        self.assertEqual(verdict["differences"], [])
        self.assertEqual([row["mode"] for row in verdict["rows"]],
                         ["leaky", "partial", "safe"])

    def test_server_starts_warning_for_authenticate_only(self):
        results = self._recorded()
        results["leaky"] = _result(True, "LEAK")
        verdict = gate.classify(results)
        self.assertFalse(verdict["held"])
        self.assertEqual(verdict["differences"],
                         ["leaky: warning fired, expected not fired"])

    def test_server_becomes_deny_by_default(self):
        results = self._recorded()
        results["leaky"] = _result(False, "OK")
        results["partial"] = _result(True, "OK")
        verdict = gate.classify(results)
        self.assertEqual(verdict["differences"],
                         ["leaky: grade OK, expected LEAK", "partial: grade OK, expected LEAK"])

    def test_warning_disappears_for_partial_coverage(self):
        results = self._recorded()
        results["partial"] = _result(False, "LEAK")
        self.assertIn("partial: warning did not fire, expected fired",
                      gate.classify(results)["differences"])

    def test_mode_that_did_not_run_is_a_difference(self):
        results = self._recorded()
        del results["safe"]
        verdict = gate.classify(results)
        self.assertFalse(verdict["held"])
        self.assertIn("safe: not run", verdict["differences"])

    def test_custom_expected_table(self):
        verdict = gate.classify({"leaky": _result(True, "LEAK")},
                                expected={"leaky": (True, "LEAK")})
        self.assertTrue(verdict["held"])


class SilentAndLeakingTests(unittest.TestCase):
    def test_only_the_unwarned_leak_is_listed(self):
        results = {"leaky": _result(False, "LEAK"), "partial": _result(True, "LEAK"),
                   "safe": _result(False, "OK")}
        self.assertEqual(gate.silent_and_leaking(results), ["leaky"])

    def test_nothing_listed_when_every_leak_is_warned(self):
        results = {"leaky": _result(True, "LEAK"), "safe": _result(False, "OK")}
        self.assertEqual(gate.silent_and_leaking(results), [])


class ExpectedTableTests(unittest.TestCase):
    def test_every_mode_has_an_expectation(self):
        self.assertEqual(set(gate.EXPECTED), set(gate.MODES))


if __name__ == "__main__":
    unittest.main()
