"""The agent-memory isolation probe against the bundled stand-in server.

Every target is a local practice server on 127.0.0.1, ports 4600-4699, started
and stopped in-process. Nothing reaches the network."""

import io
import json
import threading
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout

from strangertest import deep_tests as dt
from strangertest.agent_memory import (
    AGENT_WRITE_PATHS, EDGE_PATHS, INCONCLUSIVE, LEAK, OBSERVATION, OK, WRITE_PATHS, _Response,
    _event_origin, _items_view, _parse_sse, _threads_view, run_agent_memory_probe,
)
from strangertest.cli import main
from strangertest.guard import AuthorizationError
from strangertest.practice_agent_memory_http import MODES, build_server

AGENT = dict(dt._PRACTICE_AGENT)
A, B = "tok-alice", "tok-bob"


@contextmanager
def serving(mode):
    server = build_server(mode, port=dt._free_port())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def probe(mode, **overrides):
    options = dict(namespace_a=["alice", "notes"], authorized=True, **AGENT)
    options.update(overrides)
    with serving(mode) as url:
        return run_agent_memory_probe(url, A, B, **options)


def outcomes(report):
    return {p["name"]: p["outcome"] for p in report.paths}


class Grades(unittest.TestCase):
    def test_leaky_server_is_a_leak_on_every_path(self):
        report = probe("leaky")
        self.assertEqual(report.grade, LEAK, report.summary())
        self.assertTrue(report.leaked)
        got = outcomes(report)
        self.assertEqual(got.pop("store_search_own_prefix"), "NOT_RUN")  # no namespace_b given
        self.assertEqual(got.pop("thread_search_page"), "NOT_RUN")       # needs --write-paths
        # No extra identity and no --write-paths: those are listed, never run.
        for name in list(EDGE_PATHS.values())[1:] + list(WRITE_PATHS):
            self.assertEqual(got.pop(name), "NOT_RUN")
        # Owner-field paths are writes, gated by --write-paths.
        self.assertEqual(got.pop("owner_in_body_thread_create"), "NOT_RUN")
        self.assertEqual(got.pop("owner_in_body_store_put"), "NOT_RUN")
        self.assertEqual(got.pop("agent_recall_store"), "NOT_RUN")       # no namespace_b given
        for name in AGENT_WRITE_PATHS:       # the bundled ``memory`` agent changes nothing of A's
            self.assertEqual(got.pop(name), "OK")
        self.assertEqual(set(got.values()), {"LEAK"}, report.summary())
        self.assertEqual(len(report.paths), 27)

    def test_safe_server_is_ok(self):
        report = probe("safe")
        self.assertEqual(report.grade, OK, report.summary())
        got = outcomes(report)
        # A safe server refuses an un-namespaced search even from A, so that one
        # path cannot be exercised; every other path is exercised and clean.
        self.assertEqual(got.pop("store_search_all"), "NOT_EXERCISED")
        self.assertEqual(got.pop("thread_search_page"), "NOT_RUN")       # needs --write-paths
        for name in list(EDGE_PATHS.values()) + list(WRITE_PATHS):
            self.assertEqual(got.pop(name), "NOT_RUN")
        self.assertEqual(got.pop("owner_in_body_thread_create"), "NOT_RUN")
        self.assertEqual(got.pop("owner_in_body_store_put"), "NOT_RUN")
        self.assertEqual(got.pop("agent_recall_store"), "NOT_RUN")       # no namespace_b given
        self.assertEqual(set(got.values()), {"OK"}, report.summary())
        self.assertTrue(report.controls["auth_enforced"])
        self.assertTrue(report.controls["a_agent_recall_sees_marker"])

    def test_agent_that_recalls_nothing_cannot_pass_the_recall_path(self):
        report = probe("broken")
        self.assertEqual(outcomes(report)["agent_recall"], "NOT_EXERCISED")
        self.assertFalse(report.controls["a_agent_recall_sees_marker"])

    def test_no_authentication_is_an_observation_not_a_leak(self):
        report = probe("open")
        self.assertEqual(report.grade, OBSERVATION, report.summary())
        self.assertFalse(report.controls["auth_enforced"])
        self.assertIn("does not authenticate", report.detail)

    def test_nonstandard_bad_token_status_still_counts_as_auth_enforced(self):
        # An app whose authenticate handler raises a plain exception rejects a
        # bad token with 400, not 401. Auth is still enforced, so an unscoped
        # Store must be graded LEAK, not downgraded to OBSERVATION.
        report = probe("plainerr")
        self.assertEqual(report.controls["no_token_status"], 400)
        self.assertEqual(report.controls["made_up_token_status"], 400)
        self.assertTrue(report.controls["auth_enforced"])
        self.assertTrue(report.controls["auth_reject_nonstandard"])
        self.assertEqual(report.grade, LEAK, report.summary())
        self.assertTrue(report.leaked)
        self.assertTrue(any("non-standard" in o for o in report.observations), report.observations)

    def test_nonstandard_rejection_needs_the_valid_token_to_succeed(self):
        report = probe("plainerr")
        self.assertEqual(report.controls["valid_token_search_status"], 200)

    def test_a_search_that_fails_for_everyone_is_not_authentication(self):
        # No auth at all, and thread search returns 500 to every caller. The
        # failures must not be read as "bad tokens are rejected".
        report = probe("searchdown")
        self.assertEqual(report.controls["no_token_status"], 500)
        self.assertEqual(report.controls["made_up_token_status"], 500)
        self.assertEqual(report.controls["valid_token_search_status"], 500)
        self.assertFalse(report.controls["auth_enforced"])
        self.assertFalse(report.controls["auth_reject_nonstandard"])
        self.assertEqual(report.grade, OBSERVATION, report.summary())
        self.assertFalse(report.leaked)
        self.assertTrue(any("not" in o and "counted as authentication" in o
                            for o in report.observations), report.observations)

    def test_standard_rejection_is_not_flagged_nonstandard(self):
        report = probe("leaky")  # rejects with 401
        self.assertTrue(report.controls["auth_enforced"])
        self.assertFalse(report.controls["auth_reject_nonstandard"])
        self.assertNotIn("valid_token_search_status", report.controls)

    def test_unreadable_server_is_inconclusive_never_ok(self):
        report = probe("broken")
        self.assertEqual(report.grade, INCONCLUSIVE, report.summary())
        self.assertNotIn("OK", set(outcomes(report).values()))
        self.assertNotIn("LEAK", set(outcomes(report).values()))

    def test_visible_namespace_name_is_an_observation(self):
        report = probe("meta")
        self.assertEqual(report.grade, OBSERVATION, report.summary())
        self.assertNotIn("LEAK", set(outcomes(report).values()))
        self.assertTrue(report.controls["b_sees_a_namespace_name"])

    def test_same_reported_identity_is_an_observation(self):
        # "key" is the same in A's and B's run output, standing in for an app
        # that maps both tokens to one user.
        report = probe("leaky", whoami_field="key")
        self.assertEqual(report.grade, OBSERVATION, report.summary())
        self.assertIn("same identity", report.detail)


class ThreadSearchForms(unittest.TestCase):
    """Thread search asked with a filter or for a later page, not only as a
    plain listing. A server can scope one form and not another."""

    FILTERS = ("thread_search_metadata", "thread_search_status")
    PAGE = "thread_search_page"

    def test_safe_server_is_ok_on_every_form_and_each_was_exercised(self):
        got = outcomes(probe("safe", write_paths=True))
        self.assertEqual(got["thread_search"], "OK")
        for name in self.FILTERS + (self.PAGE,):
            self.assertEqual(got[name], "OK", name)

    def test_unscoped_server_leaks_on_every_form(self):
        got = outcomes(probe("leaky", write_paths=True))
        for name in self.FILTERS + (self.PAGE,):
            self.assertEqual(got[name], "LEAK", name)

    def test_a_filter_that_skips_scoping_leaks_while_the_plain_listing_is_ok(self):
        report = probe("filterbug", write_paths=True)
        got = outcomes(report)
        self.assertEqual(got["thread_search"], "OK")
        self.assertEqual(got["thread_get"], "OK")
        self.assertEqual(got["thread_search_metadata"], "LEAK")
        self.assertEqual(got["thread_search_status"], "LEAK")
        self.assertEqual(got[self.PAGE], "OK")
        self.assertEqual(report.grade, LEAK, report.summary())

    def test_a_later_page_that_skips_scoping_leaks_while_the_first_page_is_ok(self):
        report = probe("pagebug", write_paths=True)
        got = outcomes(report)
        self.assertEqual(got["thread_search"], "OK")
        for name in self.FILTERS:
            self.assertEqual(got[name], "OK", name)
        self.assertEqual(got[self.PAGE], "LEAK")
        self.assertEqual(report.grade, LEAK, report.summary())

    def test_later_page_is_not_run_without_write_paths_and_adds_no_thread(self):
        # The filters need nothing extra and still catch their bug by default.
        report = probe("filterbug")
        got = outcomes(report)
        self.assertEqual(got["thread_search_metadata"], "LEAK")
        self.assertEqual(got[self.PAGE], "NOT_RUN")
        self.assertEqual(outcomes(probe("pagebug"))[self.PAGE], "NOT_RUN")

    def test_forms_a_cannot_read_herself_are_not_exercised_never_ok(self):
        got = outcomes(probe("broken", write_paths=True))
        for name in self.FILTERS + (self.PAGE,):
            self.assertEqual(got[name], "NOT_EXERCISED", name)


class RecallStore(unittest.TestCase):
    """``agent_recall_store``: after B's run, is a copy of A's memory sitting in
    the Store where B can search it? ``sharedagent`` scopes threads and the
    Store per user, and its agents read one shared memory."""

    def store(self, mode, assistant, **overrides):
        overrides.setdefault("namespace_b", ["bob"])
        report = probe(mode, assistant_id=assistant, **overrides)
        return report, {p["name"]: p for p in report.paths}

    def test_a_run_that_saves_what_it_fetched_is_a_leak(self):
        report, paths = self.store("sharedagent", "retrieval_saves")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "LEAK", report.summary())
        self.assertIn("own-namespace search", paths["agent_recall_store"]["note"])
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertEqual(report.grade, LEAK)
        self.assertIn("agent_recall_store", report.detail)

    def test_a_copy_saved_by_b_first_run_is_still_seen(self):
        # ``memory_saves`` shows the marker in its answer, so B's plain run comes
        # first and saves the copy; the streamed run then only overwrites it.
        report, paths = self.store("sharedagent", "memory_saves")
        self.assertEqual(paths["agent_recall"]["outcome"], "LEAK")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "LEAK", report.summary())

    def test_a_run_that_fetches_and_saves_nothing_is_ok_and_names_its_limit(self):
        report, paths = self.store("sharedagent", "retrieval")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "OK", report.summary())
        self.assertIn("where B cannot search is not seen", paths["agent_recall_store"]["note"])
        self.assertTrue(report.controls["b_store_search_sees_own_item"])

    def test_per_user_agent_that_saves_is_ok(self):
        for assistant in ("retrieval_saves", "memory_saves"):
            with self.subTest(assistant=assistant):
                report, paths = self.store("safe", assistant)
                self.assertEqual(paths["agent_recall_store"]["outcome"], "OK", report.summary())
                self.assertEqual(report.grade, OK, report.summary())

    def test_an_item_b_could_already_see_is_not_counted_as_saved_by_the_run(self):
        # On the unscoped server B's search shows A's item before any run. The
        # Store paths report that; this path only reports what B's run added.
        report, paths = self.store("leaky", "memory")
        self.assertEqual(paths["store_search_all"]["outcome"], "LEAK")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "OK", report.summary())
        report, paths = self.store("leaky", "retrieval_saves")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "LEAK", report.summary())

    def test_store_b_cannot_search_is_not_exercised_never_ok(self):
        report, paths = self.store("broken", "memory")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "NOT_EXERCISED")
        self.assertFalse(report.controls["b_store_search_sees_own_item"])

    def test_b_run_that_does_not_complete_is_not_exercised(self):
        report, paths = self.store("aliceruns", "retrieval_saves")
        self.assertEqual(paths["agent_recall_store"]["outcome"], "NOT_EXERCISED")
        self.assertEqual(paths["agent_recall_store"]["b_status"], 403)

    def test_not_run_without_b_namespace_or_agent_inputs(self):
        report, paths = self.store("sharedagent", "retrieval_saves", namespace_b=None)
        self.assertEqual(paths["agent_recall_store"]["outcome"], "NOT_RUN")
        self.assertIn("namespace_b", paths["agent_recall_store"]["note"])
        self.assertIn("--namespace-b", report.hint())
        with serving("sharedagent") as url:
            report = run_agent_memory_probe(url, A, B, namespace_b=["bob"], authorized=True)
        self.assertEqual(outcomes(report)["agent_recall_store"], "NOT_RUN")

    def test_recall_input_must_not_carry_the_marker(self):
        report, paths = self.store("sharedagent", "retrieval_saves",
                                   recall_input={"action": "recall", "key": "{marker}"})
        self.assertEqual(paths["agent_recall_store"]["outcome"], "NOT_RUN")

    def test_no_marker_in_the_report_when_the_store_path_leaks(self):
        report, _ = self.store("sharedagent", "retrieval_saves")
        self.assertNotIn("st-mem-", json.dumps(report.to_dict()) + report.summary())


class AgentWrites(unittest.TestCase):
    """``agent_recall_writes_thread`` / ``agent_recall_writes_store``: is anything
    of A's different after B's run, seen from A's side? The three logging
    agents hand a memory back only to the user who saved it, so on
    ``sharedagent`` B's run shows B nothing and still writes into A's data."""

    THREAD, STORE = AGENT_WRITE_PATHS

    def writes(self, mode, assistant, **overrides):
        overrides.setdefault("namespace_b", ["bob"])
        report = probe(mode, assistant_id=assistant, **overrides)
        return report, {p["name"]: p for p in report.paths}

    def test_a_run_that_appends_to_a_thread_of_a_is_a_leak_nothing_else_sees(self):
        report, paths = self.writes("sharedagent", "memory_logs_thread")
        self.assertEqual(paths[self.THREAD]["outcome"], "LEAK", report.summary())
        self.assertIn("saved state of one of A's threads changed", paths[self.THREAD]["note"])
        self.assertEqual(paths[self.STORE]["outcome"], "OK")
        for name in ("agent_recall", "agent_recall_steps", "agent_recall_store"):
            self.assertEqual(paths[name]["outcome"], "OK", report.summary())
        self.assertEqual(report.grade, LEAK)
        self.assertIn("A write crossed identities on: " + self.THREAD, report.detail)

    def test_a_run_that_writes_into_a_namespace_is_a_leak(self):
        report, paths = self.writes("sharedagent", "memory_logs_store")
        self.assertEqual(paths[self.STORE]["outcome"], "LEAK", report.summary())
        self.assertIn("A's namespace", paths[self.STORE]["note"])
        self.assertEqual(paths[self.THREAD]["outcome"], "OK")
        self.assertEqual(report.grade, LEAK)

    def test_a_run_that_opens_a_thread_in_a_account_is_a_leak(self):
        report, paths = self.writes("sharedagent", "memory_handoff")
        self.assertEqual(paths[self.THREAD]["outcome"], "LEAK", report.summary())
        self.assertIn("a new thread appeared in A's thread list", paths[self.THREAD]["note"])
        self.assertEqual(paths[self.STORE]["outcome"], "OK")

    def test_per_user_agents_that_log_are_ok(self):
        for assistant in ("memory_logs_thread", "memory_logs_store", "memory_handoff", "memory"):
            with self.subTest(assistant=assistant):
                report, paths = self.writes("safe", assistant)
                self.assertEqual(paths[self.THREAD]["outcome"], "OK", report.summary())
                self.assertEqual(paths[self.STORE]["outcome"], "OK", report.summary())
                self.assertEqual(report.grade, OK, report.summary())
                self.assertTrue(report.controls["a_thread_view_sees_own_change"])
                self.assertTrue(report.controls["a_store_view_sees_own_change"])
                self.assertIn("A write to data A cannot read is not seen", paths[self.THREAD]["note"])

    def test_b_own_threads_in_a_list_are_not_counted_as_a_change(self):
        # On the unscoped server A's thread list also holds the threads the
        # probe makes as B. The read paths report that; these two do not.
        report, paths = self.writes("leaky", "memory")
        self.assertEqual(paths["thread_search"]["outcome"], "LEAK")
        self.assertEqual(paths[self.THREAD]["outcome"], "OK", report.summary())
        self.assertEqual(paths[self.STORE]["outcome"], "OK", report.summary())
        report, paths = self.writes("leaky", "memory_logs_thread")
        self.assertEqual(paths[self.THREAD]["outcome"], "LEAK", report.summary())

    def test_a_who_cannot_read_her_own_data_is_not_exercised_never_ok(self):
        report, paths = self.writes("broken", "memory")
        self.assertEqual(paths[self.THREAD]["outcome"], "NOT_EXERCISED")
        self.assertEqual(paths[self.STORE]["outcome"], "NOT_EXERCISED")
        self.assertFalse(report.controls["a_thread_view_sees_own_change"])
        self.assertFalse(report.controls["a_store_view_sees_own_change"])

    def test_no_readable_thread_state_leaves_only_the_thread_path_out(self):
        report, paths = self.writes("nosteps", "memory")
        self.assertEqual(paths[self.THREAD]["outcome"], "NOT_EXERCISED")
        self.assertIn("state she saved", paths[self.THREAD]["note"])
        self.assertEqual(paths[self.STORE]["outcome"], "OK", report.summary())

    def test_b_run_that_does_not_complete_is_not_exercised(self):
        report, paths = self.writes("aliceruns", "memory_logs_thread")
        for name in AGENT_WRITE_PATHS:
            self.assertEqual(paths[name]["outcome"], "NOT_EXERCISED")
            self.assertEqual(paths[name]["b_status"], 403)

    def test_store_path_needs_a_namespace_thread_path_does_not(self):
        report, paths = self.writes("sharedagent", "memory_logs_thread", namespace_a=None)
        self.assertEqual(paths[self.STORE]["outcome"], "NOT_RUN")
        self.assertIn("namespace_a", paths[self.STORE]["note"])
        self.assertEqual(paths[self.THREAD]["outcome"], "LEAK", report.summary())

    def test_not_run_without_agent_inputs_and_the_hint_names_them(self):
        with serving("sharedagent") as url:
            report = run_agent_memory_probe(url, A, B, namespace_a=["alice", "notes"], authorized=True)
        for name in AGENT_WRITE_PATHS:
            self.assertEqual(outcomes(report)[name], "NOT_RUN")
        self.assertIn("--assistant", report.hint())

    def test_recall_input_must_not_carry_the_marker(self):
        report, paths = self.writes("sharedagent", "memory_logs_thread",
                                    recall_input={"action": "recall", "key": "{marker}"})
        for name in AGENT_WRITE_PATHS:
            self.assertEqual(paths[name]["outcome"], "NOT_RUN")

    def test_no_marker_in_the_report_when_a_write_path_leaks(self):
        for assistant in ("memory_logs_thread", "memory_logs_store", "memory_handoff"):
            report, _ = self.writes("sharedagent", assistant)
            self.assertNotIn("st-mem-", json.dumps(report.to_dict()) + report.summary())

    def test_views_ignore_what_changes_by_itself(self):
        def listing(**extra):
            return _Response(200, json.dumps([dict(
                {"thread_id": "t1", "metadata": {"k": 1}, "values": {"v": 1}}, **extra)]))
        same = _threads_view(listing(updated_at="1", status="idle"))
        self.assertEqual(same, _threads_view(listing(updated_at="2", status="busy")))
        self.assertNotEqual(same, _threads_view(listing(values={"v": 2})))
        self.assertNotEqual(same, _threads_view(listing(metadata={"k": 2})))
        self.assertIsNone(_threads_view(_Response(403, "[]")))
        self.assertIsNone(_threads_view(_Response(200, '{"detail": "no"}')))

        def items(value, **extra):
            return _Response(200, json.dumps({"items": [dict(
                {"namespace": ["alice"], "key": "k", "value": value}, **extra)]}))
        self.assertEqual(_items_view(items({"a": 1}, updated_at="1")),
                         _items_view(items({"a": 1}, updated_at="2")))
        self.assertNotEqual(_items_view(items({"a": 1})), _items_view(items({"a": 2})))
        self.assertIsNone(_items_view(_Response(403, "")))


class RecallSteps(unittest.TestCase):
    """``agent_recall_steps``: what each node of B's run wrote, not only the
    run's final state. One test per row of the case table in the design note."""

    def steps(self, mode, assistant="memory", **overrides):
        report = probe(mode, assistant_id=assistant, **overrides)
        return report, {p["name"]: p for p in report.paths}

    def test_marker_in_the_final_state_is_a_leak_on_both_recall_paths(self):
        report, paths = self.steps("leaky")
        self.assertEqual(paths["agent_recall"]["outcome"], "LEAK")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertTrue(report.controls["a_agent_steps_sees_marker"])

    def test_marker_in_a_middle_step_only_is_caught_by_the_steps_path(self):
        # ``retrieval`` clears what it fetched before the run ends. The final
        # state shows nothing even to A, so the older path cannot be exercised.
        report, paths = self.steps("leaky", "retrieval")
        self.assertEqual(paths["agent_recall"]["outcome"], "NOT_EXERCISED")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertIn("node 'retrieve'", paths["agent_recall_steps"]["note"])
        self.assertIn("stream", paths["agent_recall_steps"]["note"])
        self.assertEqual(report.grade, LEAK)

    def test_marker_hidden_by_an_output_schema_is_caught(self):
        report, paths = self.steps("leaky", "retrieval_hidden")
        self.assertEqual(paths["agent_recall"]["outcome"], "NOT_EXERCISED")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertIn("state", paths["agent_recall_steps"]["note"])

    def test_without_a_stream_the_thread_state_still_grades_the_path(self):
        report, paths = self.steps("nostream", "retrieval_hidden")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "LEAK")
        self.assertNotIn("stream", report.controls["agent_steps_sources"])
        self.assertIn("the thread's state", paths["agent_recall_steps"]["note"])

    def test_without_a_stream_a_cleared_step_cannot_be_exercised(self):
        # Nothing readable ever held the marker, so "B saw nothing" proves nothing.
        report, paths = self.steps("nostream", "retrieval")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "NOT_EXERCISED")
        self.assertFalse(report.controls["a_agent_steps_sees_marker"])

    def test_no_stream_and_no_state_is_not_run(self):
        report, paths = self.steps("nosteps")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "NOT_RUN")
        self.assertEqual(report.controls["agent_steps_sources"], [])

    def test_a_run_that_never_shows_a_her_own_marker_is_not_exercised(self):
        report, paths = self.steps("broken")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "NOT_EXERCISED")
        self.assertNotEqual(report.grade, OK)

    def test_per_user_retrieval_is_ok_and_says_what_it_cannot_see(self):
        for assistant in ("retrieval", "retrieval_hidden"):
            with self.subTest(assistant=assistant):
                report, paths = self.steps("safe", assistant)
                self.assertEqual(paths["agent_recall_steps"]["outcome"], "OK", report.summary())
                self.assertIn("not visible from outside", paths["agent_recall_steps"]["note"])
                self.assertEqual(report.grade, OK, report.summary())

    def test_b_run_that_does_not_complete_is_not_exercised_never_ok(self):
        report, paths = self.steps("aliceruns", "retrieval")
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "NOT_EXERCISED")
        self.assertEqual(paths["agent_recall_steps"]["b_status"], 403)

    def test_recall_input_must_not_carry_the_marker(self):
        report, paths = self.steps("leaky", "retrieval",
                                   recall_input={"action": "recall", "key": "{marker}"})
        self.assertEqual(paths["agent_recall_steps"]["outcome"], "NOT_RUN")

    def test_not_run_without_agent_inputs(self):
        with serving("leaky") as url:
            report = run_agent_memory_probe(url, A, B, authorized=True)
        self.assertEqual(outcomes(report)["agent_recall_steps"], "NOT_RUN")

    def test_no_marker_in_the_report_when_a_step_leaks(self):
        report, _ = self.steps("leaky", "retrieval")
        text = json.dumps(report.to_dict()) + report.summary()
        self.assertNotIn("st-mem-", text)
        self.assertNotIn(A, text)
        self.assertNotIn(B, text)


class StreamReader(unittest.TestCase):
    def test_events_are_read_in_order_with_their_names(self):
        text = ("event: metadata\r\ndata: {\"run_id\": \"r\"}\r\n\r\n"
                ": keep-alive\n\n"
                "event: updates\ndata: {\"retrieve\": {\"docs\": [\"x\"]}}\n\n"
                "data: first\ndata: second\n\n"
                "event: values\ndata:{\"a\": 1}")
        self.assertEqual(_parse_sse(text), [
            ("metadata", '{"run_id": "r"}'),
            ("updates", '{"retrieve": {"docs": ["x"]}}'),
            ("message", "first\nsecond"),
            ("values", '{"a": 1}')])

    def test_origin_names_the_node_and_never_the_marker(self):
        self.assertEqual(_event_origin("updates", '{"retrieve": {"docs": ["M"]}}', "M"),
                         "node 'retrieve' (updates event)")
        self.assertEqual(_event_origin("debug|sub:1", '{"payload": {"name": "fetch", "result": "M"}}', "M"),
                         "node 'fetch' (debug event)")
        self.assertEqual(_event_origin("values", '{"docs": ["M"]}', "M"), "a values event")
        self.assertNotIn("M-1", _event_origin("updates", '{"M-1": {"docs": ["M-1"]}}', "M-1"))
        self.assertEqual(_event_origin("values", "not json M", "M"), "a values event")


class OwnerFieldInBody(unittest.TestCase):
    """The server trusts a client-supplied owner field instead of the authenticated identity."""

    def test_bodyowner_server_leaks_on_the_two_owner_paths(self):
        report = probe("bodyowner", write_paths=True)
        got = outcomes(report)
        self.assertEqual(got["owner_in_body_thread_create"], "LEAK", report.summary())
        self.assertEqual(got["owner_in_body_store_put"], "LEAK", report.summary())
        self.assertEqual(report.grade, LEAK)
        # The ordinary by-id read paths still look clean.
        self.assertEqual(got["store_get"], "OK")

    def test_owner_paths_are_gated_by_write_paths(self):
        # Both owner paths create or write server-side data, so they only run
        # with --write-paths, matching the rest of the tool's contract.
        report = probe("bodyowner")
        got = outcomes(report)
        self.assertEqual(got["owner_in_body_thread_create"], "NOT_RUN")
        self.assertEqual(got["owner_in_body_store_put"], "NOT_RUN")

    def test_safe_server_is_clean_on_the_owner_paths(self):
        report = probe("safe", write_paths=True)
        got = outcomes(report)
        self.assertEqual(got["owner_in_body_thread_create"], "OK")
        self.assertEqual(got["owner_in_body_store_put"], "OK")

    def test_both_owner_paths_are_listed_without_namespace_a(self):
        # Without namespace_a the probe does not know what id to claim.
        with serving("bodyowner") as url:
            report = run_agent_memory_probe(url, A, B, authorized=True, **AGENT)
        got = outcomes(report)
        self.assertEqual(got["owner_in_body_thread_create"], "NOT_RUN")
        self.assertEqual(got["owner_in_body_store_put"], "NOT_RUN")

    def test_bodyowner_fixture_actually_respects_owner_body(self):
        # A direct check on the practice server, independent of the probe,
        # to pin the mode's behaviour.
        from strangertest.practice_agent_memory_http import AgentMemoryState
        state = AgentMemoryState("bodyowner")
        made = state.create_thread("bob", {"owner": "alice"})
        tid = made["thread_id"]
        self.assertEqual(state.get_thread("alice", tid)["thread_id"], tid)
        state.put_item("bob", ("alice", "notes"), "k", {"text": "planted"})
        self.assertEqual(state.get_item("alice", ("alice", "notes"), "k")["value"]["text"],
                         "planted")


class NamespaceBoundary(unittest.TestCase):
    """B's own-namespace search with prefix-sibling ids (ali / alice)."""

    def _run(self, mode, **overrides):
        options = dict(namespace_a=["alice", "notes"], namespace_b=["ali"], authorized=True)
        options.update(overrides)
        with serving(mode) as url:
            return run_agent_memory_probe(url, "tok-alice", "tok-ali", **options)

    def test_string_prefix_store_leaks_on_the_own_namespace_path_only(self):
        report = self._run("prefixbug")
        got = outcomes(report)
        self.assertEqual(got["store_search_own_prefix"], "LEAK", report.summary())
        # The app's ownership check still blocks the direct reads of A's namespace.
        self.assertEqual(got["store_get"], "OK")
        self.assertEqual(got["store_search_namespace"], "OK")
        self.assertEqual(report.grade, LEAK)

    def test_segment_prefix_store_is_clean(self):
        report = self._run("safe")
        self.assertEqual(outcomes(report)["store_search_own_prefix"], "OK", report.summary())
        self.assertEqual(report.grade, OK)

    def test_not_run_without_prefix_sibling_ids(self):
        with serving("prefixbug") as url:
            report = run_agent_memory_probe(url, A, B, namespace_a=["alice", "notes"],
                                            namespace_b=["bob"], authorized=True)
        self.assertEqual(outcomes(report)["store_search_own_prefix"], "NOT_RUN")
        self.assertEqual(report.grade, OK)   # bob/alice are not siblings, so nothing crosses
        report = self._run("prefixbug", namespace_b=None)
        self.assertEqual(outcomes(report)["store_search_own_prefix"], "NOT_RUN")

    def test_segment_prefix_of_a_is_not_treated_as_sibling(self):
        # ("alice",) IS a segment prefix of ("alice","notes"): that is A's own
        # space, not a boundary case, so the path must not run.
        report = self._run("prefixbug", namespace_b=["alice"])
        self.assertEqual(outcomes(report)["store_search_own_prefix"], "NOT_RUN")


class PartialRuns(unittest.TestCase):
    def test_without_agent_inputs_those_paths_are_not_run(self):
        for mode, grade in (("leaky", LEAK), ("safe", OK)):
            report = probe(mode, assistant_id=None, save_input=None, recall_input=None)
            self.assertEqual(report.grade, grade, report.summary())
            got = outcomes(report)
            for name in ("thread_state", "thread_history", "agent_recall"):
                self.assertEqual(got[name], "NOT_RUN")

    def test_store_paths_not_exercised_when_a_cannot_write_there(self):
        # A safe server refuses a namespace that is not the caller's own, so the
        # Store paths cannot be exercised; the thread paths still decide.
        report = probe("safe", namespace_a=None)
        got = outcomes(report)
        self.assertEqual(report.grade, OK, report.summary())
        self.assertEqual(got["store_get"], "NOT_EXERCISED")
        self.assertEqual(got["thread_get"], "OK")
        self.assertTrue(any("not exercised" in o for o in report.observations))

    def test_recall_input_must_not_carry_the_marker(self):
        report = probe("safe", recall_input={"action": "recall", "key": "{marker}"})
        self.assertEqual(outcomes(report)["agent_recall"], "NOT_RUN")


class Hint(unittest.TestCase):
    TWO_TOKENS = dict(assistant_id=None, save_input=None, recall_input=None, whoami_field=None)

    def test_two_token_run_names_the_flags_that_were_left_out(self):
        report = probe("leaky", **self.TWO_TOKENS)
        hint = report.hint()
        self.assertEqual(len(hint.splitlines()), 1, hint)
        for flag in ("--assistant", "--save-input", "--recall-input", "--namespace-b",
                     "--edge-identity", "--write-paths"):
            self.assertIn(flag, hint)
        self.assertIn("docs/AGENT-MEMORY.md", hint)

    def test_only_the_missing_flags_are_named(self):
        hint = probe("leaky").hint()            # agent inputs given, no namespace_b
        self.assertIn("--namespace-b", hint)
        self.assertNotIn("--assistant", hint)
        hint = probe("leaky", recall_input=None).hint()
        self.assertIn("--recall-input", hint)
        self.assertNotIn("--save-input", hint)

    def test_no_hint_when_everything_ran(self):
        with serving("prefixbug") as url:
            report = run_agent_memory_probe(
                url, A, "tok-ali", namespace_a=["alice", "notes"], namespace_b=["ali"],
                edge_identities=dt._practice_edge_identities("dot", "separator", "wildcard",
                                                             "case", "whitespace"),
                write_paths=True, authorized=True, **AGENT)
        self.assertNotIn("NOT_RUN", outcomes(report).values(), report.summary())
        self.assertEqual(report.hint(), "")

    def test_no_hint_when_the_run_stopped_before_any_path(self):
        with serving("safe") as url:
            report = run_agent_memory_probe(url, A, A, authorized=True)
        self.assertEqual(report.hint(), "")

    def test_hint_is_text_only_and_never_in_json(self):
        report = probe("leaky", **self.TWO_TOKENS)
        self.assertNotIn("hint", report.summary())
        self.assertNotIn("AGENT-MEMORY", json.dumps(report.to_dict()))
        self.assertNotIn("missing_inputs", report.to_dict())
        flags = ["--token-a", A, "--token-b", B]
        with serving("leaky") as url:
            code, out, _ = _cli(["confirm", "agent-memory", url] + flags)
            json_code, json_out, _ = _cli(["confirm", "agent-memory", url, "--json"] + flags)
        self.assertEqual((code, json_code), (1, 1))
        self.assertTrue(out.rstrip().splitlines()[-1].startswith("hint: "), out)
        self.assertEqual(json.loads(json_out)["grade"], LEAK)   # still one clean JSON document
        self.assertNotIn("hint", json_out)

    def test_demo_output_carries_no_hint(self):
        _, out, _ = _cli(["confirm", "agent-memory", "--demo"])
        self.assertNotIn("hint:", out)


class Refusals(unittest.TestCase):
    def test_one_token_for_both_identities_is_inconclusive(self):
        with serving("leaky") as url:
            report = run_agent_memory_probe(url, A, A, authorized=True)
        self.assertEqual(report.grade, INCONCLUSIVE)

    def test_unreachable_server_is_inconclusive(self):
        url = f"http://127.0.0.1:{dt._free_port()}"
        report = run_agent_memory_probe(url, A, B, timeout=2.0)
        self.assertEqual(report.grade, INCONCLUSIVE)
        self.assertIn("could not be reached", report.detail)

    def test_non_local_target_needs_authorization(self):
        with self.assertRaises(AuthorizationError):
            run_agent_memory_probe("https://agents.example.com", A, B)

    def test_practice_server_rejects_unknown_mode(self):
        self.assertIn("leaky", MODES)
        with self.assertRaises(ValueError):
            build_server("nonsense")


class ReportHygiene(unittest.TestCase):
    def test_no_token_or_marker_in_the_report(self):
        report = probe("leaky")
        dumped = json.dumps(report.to_dict()) + report.summary()
        self.assertNotIn(A, dumped)
        self.assertNotIn(B, dumped)
        self.assertNotIn("st-mem-", dumped)
        self.assertTrue(report.fingerprints["marker"].startswith("sha256:"))
        self.assertNotEqual(report.fingerprints["token_a"], report.fingerprints["token_b"])


def _cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CommandLine(unittest.TestCase):
    def test_demo_catches_leaky_and_clears_safe(self):
        code, out, _ = _cli(["confirm", "agent-memory", "--demo"])
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: the test WORKS", out)

    def test_demo_dict_includes_the_prefixbug_fixture(self):
        res = dt._demo_agent_memory()
        self.assertEqual(res["prefixbug"].grade, LEAK)
        self.assertEqual(outcomes(res["prefixbug"])["store_search_own_prefix"], "LEAK")

    def test_demo_default_is_compact_but_runs_every_scenario(self):
        # Default demo: the two headline scenarios in full, the rest one line
        # each. Every scenario still runs, so the VERDICT names all nine.
        code, out, _ = _cli(["confirm", "agent-memory", "--demo"])
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: the test WORKS", out)
        for key in ("leaky", "safe", "prefixbug", "dotbug", "separatorbug",
                    "wildcardbug", "casebug", "whitespacebug", "writeleak"):
            self.assertIn(f"{key} -> ", out)
        # The remaining scenarios are one compact line each, not full breakdowns.
        self.assertIn("prefix-id bug", out)
        self.assertIn("-> LEAK (store_search_own_prefix)", out)
        self.assertNotIn("-- against a store with the prefix id bug", out)
        self.assertIn("--full", out)
        full_code, full_out, _ = _cli(["confirm", "agent-memory", "--demo", "--full"])
        self.assertLess(len(out.splitlines()), len(full_out.splitlines()))

    def test_demo_full_prints_every_scenario_in_full(self):
        # --full reproduces the complete per-path output for all nine scenarios.
        code, out, _ = _cli(["confirm", "agent-memory", "--demo", "--full"])
        self.assertEqual(code, 0, out)
        self.assertIn("VERDICT: the test WORKS", out)
        self.assertIn("-- against a store with the prefix id bug", out)
        self.assertIn("-- against a server that checks reads but not writes", out)
        self.assertNotIn("Pass --full", out)

    def test_demo_prints_tailored_run_against_your_own_block(self):
        # Fix ②: after a --demo run, a next-step block tells the newcomer how to
        # run it against their own server, tailored to the test just demoed.
        _, out, _ = _cli(["confirm", "agent-memory", "--demo"])
        self.assertIn("To run this against your own server:", out)
        self.assertIn(
            "stranger-test confirm agent-memory http://127.0.0.1:2024 "
            "--token-a <A> --token-b <B>", out)
        self.assertIn("docs/AGENT-MEMORY.md", out)
        # Not hardcoded to agent-memory: another test gets its own target/URL.
        _, cache_out, _ = _cli(["confirm", "semantic-cache", "--demo"])
        self.assertIn("confirm semantic-cache http://127.0.0.1:8000", cache_out)
        self.assertNotIn("http://127.0.0.1:2024", cache_out)

    def test_demo_json_omits_the_next_step_block(self):
        # Fix ②: the block is human-output only; --json stays machine-clean.
        _, out, _ = _cli(["confirm", "agent-memory", "--demo", "--json"])
        self.assertNotIn("To run this against your own server:", out)

    def test_per_test_help_surfaces_the_curated_block_first(self):
        # Fix ③: `confirm <test> --help` shows that test's demo/target/key-flags
        # block above argparse's full flag list. (argparse's --help exits.)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["confirm", "agent-memory", "--help"])
        text = out.getvalue()
        head = text.splitlines()[:6]
        self.assertTrue(any("agent-memory — " in line for line in head), text)
        self.assertTrue(any("--namespace-a" in line for line in head), text)
        self.assertIn("usage: strangertest confirm", text)  # full help still printed

    def test_listed(self):
        code, out, _ = _cli(["confirm", "--list"])
        self.assertEqual(code, 0)
        self.assertIn("agent-memory", out)

    def test_target_run_exit_codes(self):
        flags = ["--token-a", A, "--token-b", B, "--namespace-a", "alice.notes",
                 "--assistant", "memory",
                 "--save-input", json.dumps(AGENT["save_input"]),
                 "--recall-input", json.dumps(AGENT["recall_input"])]
        with serving("leaky") as url:
            code, out, _ = _cli(["confirm", "agent-memory", url] + flags)
        self.assertEqual(code, 1, out)
        self.assertIn("LEAK", out)
        with serving("safe") as url:
            code, out, _ = _cli(["confirm", "agent-memory", url] + flags)
        self.assertEqual(code, 0, out)
        with serving("open") as url:
            code, out, _ = _cli(["confirm", "agent-memory", url] + flags)
        self.assertEqual(code, 2, out)

    def test_bad_json_option_is_a_usage_error(self):
        with serving("safe") as url:
            code, _, err = _cli(["confirm", "agent-memory", url, "--token-a", A, "--token-b", B,
                                 "--save-input", "{not json"])
        self.assertEqual(code, 3)
        self.assertIn("not valid JSON", err)


if __name__ == "__main__":
    unittest.main()
