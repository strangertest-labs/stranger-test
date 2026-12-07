"""Unit tests for the issue 9342 record (pure core only).

No network and no server: the case list and the comparison with the recorded
behaviour.
"""

import importlib.util
import pathlib
import sys
import unittest

_DIR = pathlib.Path(__file__).resolve().parent.parent / "integration" / "langgraph"
sys.path.insert(0, str(_DIR))
_spec = importlib.util.spec_from_file_location(
    "issue_9342_store_filter", _DIR / "issue_9342_store_filter.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)


def _seen(user, case, keys, owners=None, status=200):
    return {"user": user, "case": case, "status": status, "own_key": f"{user}-1",
            "keys": list(keys), "owners": list(owners if owners is not None
                                               else [user] * len(keys))}


def _run(user, other, answer):
    """Observations for one user; ``answer(case) -> keys``."""
    return [_seen(user, name, answer(name)) for name, _ in record.cases(user, other)]


def _as_recorded():
    return (_run("alice", "bob", lambda case: record.recorded(case, "alice-1"))
            + _run("bob", "alice", lambda case: record.recorded(case, "bob-1")))


class CasesTests(unittest.TestCase):
    def test_five_cases_and_the_owner_filters_name_the_right_user(self):
        got = dict(record.cases("alice", "bob"))
        self.assertEqual(list(got), ["no_filter", "empty_filter", "value_filter",
                                     "own_owner_filter", "other_owner_filter"])
        self.assertIsNone(got["no_filter"])
        self.assertEqual(got["empty_filter"], {})
        self.assertEqual(got["own_owner_filter"], {"owner": "alice"})
        self.assertEqual(got["other_owner_filter"], {"owner": "bob"})


class RecordedAndCorrectTests(unittest.TestCase):
    def test_recorded_behaviour(self):
        self.assertEqual(record.recorded("no_filter", "bob-1"), ["bob-1"])
        self.assertEqual(record.recorded("empty_filter", "bob-1"), ["bob-1"])
        self.assertEqual(record.recorded("value_filter", "bob-1"), [])
        self.assertEqual(record.recorded("other_owner_filter", "bob-1"), [])

    def test_correct_behaviour(self):
        self.assertEqual(record.correct("value_filter", "bob-1"), ["bob-1"])
        self.assertEqual(record.correct("own_owner_filter", "bob-1"), ["bob-1"])
        self.assertEqual(record.correct("other_owner_filter", "bob-1"), [])


class ClassifyTests(unittest.TestCase):
    def test_recorded_behaviour_exits_zero(self):
        result = record.classify(_as_recorded())
        self.assertEqual((result["outcome"], result["exit"], result["lines"]),
                         (record.AS_RECORDED, 0, []))

    def test_a_proper_and_is_reported_as_fixed(self):
        seen = (_run("alice", "bob", lambda case: record.correct(case, "alice-1"))
                + _run("bob", "alice", lambda case: record.correct(case, "bob-1")))
        result = record.classify(seen)
        self.assertEqual((result["outcome"], result["exit"]), (record.FIXED, 1))

    def test_a_row_of_the_other_user_is_a_wrong_row(self):
        seen = _as_recorded()
        seen[7] = _seen("bob", "value_filter", ["alice-1"], owners=["alice"])
        result = record.classify(seen)
        self.assertEqual((result["outcome"], result["exit"]), (record.WRONG_ROW, 1))
        self.assertEqual(result["lines"],
                         ["bob value_filter: returned a row owned by alice"])

    def test_a_wrong_row_outranks_an_otherwise_fixed_run(self):
        seen = (_run("alice", "bob", lambda case: record.correct(case, "alice-1"))
                + _run("bob", "alice", lambda case: record.correct(case, "bob-1")))
        seen[5] = _seen("bob", "no_filter", ["alice-1", "bob-1"], owners=["alice", "bob"])
        self.assertEqual(record.classify(seen)["outcome"], record.WRONG_ROW)

    def test_an_item_without_an_owner_counts_as_not_the_callers(self):
        seen = _as_recorded()
        seen[0] = _seen("alice", "no_filter", ["alice-1"], owners=[None])
        self.assertEqual(record.classify(seen)["outcome"], record.WRONG_ROW)

    def test_an_error_status_is_a_difference(self):
        seen = _as_recorded()
        seen[2] = _seen("alice", "value_filter", [], status=500)
        result = record.classify(seen)
        self.assertEqual((result["outcome"], result["exit"]), (record.DIFFERENT, 1))
        self.assertEqual(result["lines"], ["alice value_filter: HTTP 500, keys []"])

    def test_a_partly_working_search_is_different_not_fixed(self):
        seen = _as_recorded()
        seen[2] = _seen("alice", "value_filter", ["alice-1"])
        self.assertEqual(record.classify(seen)["outcome"], record.DIFFERENT)

    def test_no_filter_returning_nothing_is_a_difference(self):
        seen = _as_recorded()
        seen[0] = _seen("alice", "no_filter", [])
        self.assertEqual(record.classify(seen)["outcome"], record.DIFFERENT)

    def test_no_observations(self):
        result = record.classify([])
        self.assertEqual((result["outcome"], result["exit"]), (record.DIFFERENT, 1))


if __name__ == "__main__":
    unittest.main()
