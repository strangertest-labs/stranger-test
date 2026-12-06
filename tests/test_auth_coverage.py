import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from strangertest.auth_coverage import (
    CONFIDENCE,
    G_AUTHN_ONLY,
    G_COVERED,
    G_GLOBAL,
    G_NO_AUTH,
    G_NOT_APP,
    G_STORE_OPEN,
    G_UNRESOLVED,
    G_WRITE_OPEN,
    analyze_app,
    analyze_auth_source,
    survey_apps,
)
from strangertest.cli import main

_HEAD = (
    "from langgraph_sdk import Auth\n"
    "auth = Auth()\n"
    "@auth.authenticate\n"
    "async def who(authorization):\n"
    "    return 'u'\n"
)

THREADS_ONLY = _HEAD + (
    "@auth.on.threads\n"
    "async def t(ctx, value):\n"
    "    return {'owner': ctx.user.identity}\n"
)
THREADS_AND_STORE = THREADS_ONLY + (
    "@auth.on.store\n"
    "async def s(ctx, value):\n"
    "    return None\n"
)
GLOBAL_ONLY = _HEAD + (
    "@auth.on\n"
    "async def deny_all(ctx, value):\n"
    "    return False\n"
)
READ_ONLY_THREADS = _HEAD + (
    "@auth.on.threads.read\n"
    "async def r(ctx, value):\n"
    "    return {'owner': ctx.user.identity}\n"
    "@auth.on.store\n"
    "async def s(ctx, value):\n"
    "    return None\n"
)
CALL_FORM = _HEAD + (
    "@auth.on(resources=['threads'], actions=['create', 'read', 'update', 'delete', 'search'])\n"
    "async def t(ctx, value):\n"
    "    return None\n"
    "@auth.on(resources='store')\n"
    "async def s(ctx, value):\n"
    "    return None\n"
)
STORE_GET_ONLY = THREADS_ONLY + (
    "@auth.on.store.get\n"
    "async def g(ctx, value):\n"
    "    return None\n"
)
RENAMED_VAR = (
    "from langgraph_sdk import Auth\n"
    "my_auth = Auth()\n"
    "@my_auth.authenticate\n"
    "async def who(authorization):\n"
    "    return 'u'\n"
    "@my_auth.on.threads\n"
    "async def t(ctx, value):\n"
    "    return None\n"
)
NO_HANDLERS = _HEAD


class SourceGradeTests(unittest.TestCase):
    def test_threads_scoped_store_missing_is_a_candidate(self):
        cov = analyze_auth_source(THREADS_ONLY, "auth")
        cov.langgraph_json = "x"
        self.assertTrue(cov.has_authenticate)
        self.assertEqual(cov.grade, G_STORE_OPEN)
        self.assertTrue(cov.is_candidate)
        self.assertIn(("store", "put"), cov.uncovered_writes)

    def test_threads_and_store_is_covered(self):
        cov = analyze_auth_source(THREADS_AND_STORE, "auth")
        cov.langgraph_json = "x"
        self.assertEqual(cov.grade, G_COVERED)
        self.assertFalse(cov.is_candidate)
        self.assertEqual(cov.uncovered_writes, [])

    def test_global_handler_is_never_a_candidate(self):
        cov = analyze_auth_source(GLOBAL_ONLY, "auth")
        cov.langgraph_json = "x"
        self.assertTrue(cov.global_handler)
        self.assertEqual(cov.grade, G_GLOBAL)
        self.assertFalse(cov.is_candidate)
        self.assertTrue(cov.covers("store", "put"))

    def test_read_scoped_write_open_threads(self):
        cov = analyze_auth_source(READ_ONLY_THREADS, "auth")
        cov.langgraph_json = "x"
        self.assertEqual(cov.grade, G_WRITE_OPEN)
        self.assertTrue(cov.is_candidate)
        self.assertIn(("threads", "update"), cov.uncovered_writes)
        self.assertIn(("threads", "delete"), cov.uncovered_writes)

    def test_call_form_resources_and_actions_are_read(self):
        cov = analyze_auth_source(CALL_FORM, "auth")
        cov.langgraph_json = "x"
        self.assertEqual(cov.grade, G_COVERED)
        self.assertEqual(
            cov.resource_actions["threads"],
            {"create", "read", "update", "delete", "search"},
        )
        self.assertIn("store", cov.resources_full)

    def test_store_read_handler_alone_leaves_store_writes_open(self):
        cov = analyze_auth_source(STORE_GET_ONLY, "auth")
        cov.langgraph_json = "x"
        self.assertEqual(cov.grade, G_STORE_OPEN)

    def test_auth_var_is_detected_when_not_given(self):
        cov = analyze_auth_source(RENAMED_VAR)
        cov.langgraph_json = "x"
        self.assertEqual(cov.auth_var, "my_auth")
        self.assertTrue(cov.has_authenticate)
        self.assertEqual(cov.grade, G_STORE_OPEN)

    def test_other_objects_decorators_are_ignored(self):
        src = THREADS_AND_STORE + (
            "@router.on.store\n"
            "def unrelated():\n"
            "    pass\n"
        )
        cov = analyze_auth_source(src, "auth")
        self.assertEqual(cov.resources_full, {"threads", "store"})

    def test_authenticate_only_is_not_a_candidate(self):
        # No resource handler at all: nothing shows this app scopes per user,
        # so it is not ranked as a store-write candidate.
        cov = analyze_auth_source(NO_HANDLERS, "auth")
        cov.langgraph_json = "x"
        self.assertEqual(cov.grade, G_AUTHN_ONLY)
        self.assertFalse(cov.is_candidate)

    def test_syntax_error_is_raised(self):
        with self.assertRaises(SyntaxError):
            analyze_auth_source("def (:\n", "auth")

    def test_to_dict_shape(self):
        cov = analyze_auth_source(THREADS_ONLY, "auth")
        cov.langgraph_json = "x"
        d = cov.to_dict()
        self.assertEqual(d["grade"], G_STORE_OPEN)
        self.assertTrue(d["candidate"])
        self.assertEqual(d["confidence"], CONFIDENCE)
        self.assertIn("store.put", d["uncovered_writes"])
        json.dumps(d)  # serialisable


def _make_app(root, name, auth_source=None, config=None, auth_rel="auth.py"):
    app = os.path.join(root, name)
    os.makedirs(app)
    if config is None:
        config = {"graphs": {"agent": "./agent.py:graph"}}
        if auth_source is not None:
            config["auth"] = {"path": f"./{auth_rel}:auth"}
    with open(os.path.join(app, "langgraph.json"), "w", encoding="utf-8") as f:
        json.dump(config, f)
    if auth_source is not None:
        target = os.path.join(app, auth_rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            f.write(auth_source)
    return app


class AppTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_app_with_store_gap(self):
        app = _make_app(self.root, "leaky", THREADS_ONLY)
        cov = analyze_app(app)
        self.assertEqual(cov.grade, G_STORE_OPEN)
        self.assertEqual(cov.auth_var, "auth")
        self.assertTrue(cov.auth_file.endswith("auth.py"))

    def test_app_given_by_its_langgraph_json(self):
        app = _make_app(self.root, "leaky", THREADS_ONLY)
        cov = analyze_app(os.path.join(app, "langgraph.json"))
        self.assertEqual(cov.grade, G_STORE_OPEN)

    def test_auth_file_in_a_subdirectory(self):
        app = _make_app(self.root, "nested", THREADS_AND_STORE, auth_rel="src/security/auth.py")
        self.assertEqual(analyze_app(app).grade, G_COVERED)

    def test_no_auth_key_is_no_auth_declared(self):
        app = _make_app(self.root, "demo")
        cov = analyze_app(app)
        self.assertEqual(cov.grade, G_NO_AUTH)
        self.assertFalse(cov.is_candidate)

    def test_missing_auth_file_is_unresolved(self):
        app = _make_app(
            self.root, "broken",
            config={"auth": {"path": "./nope.py:auth"}},
        )
        cov = analyze_app(app)
        self.assertEqual(cov.grade, G_UNRESOLVED)
        self.assertFalse(cov.is_candidate)

    def test_typescript_auth_file_is_unresolved_with_a_clear_note(self):
        app = _make_app(self.root, "tsapp", config={"auth": {"path": "./src/auth.ts:auth"}})
        cov = analyze_app(app)
        self.assertEqual(cov.grade, G_UNRESOLVED)
        self.assertIn("TypeScript", cov.note)

    def test_unparseable_auth_file_is_unresolved(self):
        app = _make_app(self.root, "badsyntax", "def (:\n")
        self.assertEqual(analyze_app(app).grade, G_UNRESOLVED)

    def test_directory_without_langgraph_json(self):
        empty = os.path.join(self.root, "empty")
        os.makedirs(empty)
        self.assertEqual(analyze_app(empty).grade, G_NOT_APP)

    def test_langgraph_json_with_line_comments(self):
        app = os.path.join(self.root, "commented")
        os.makedirs(app)
        with open(os.path.join(app, "langgraph.json"), "w", encoding="utf-8") as f:
            f.write('// config\n{"auth": {"path": "./auth.py:auth"}}\n')
        with open(os.path.join(app, "auth.py"), "w", encoding="utf-8") as f:
            f.write(THREADS_ONLY)
        self.assertEqual(analyze_app(app).grade, G_STORE_OPEN)

    def test_survey_ranks_store_gaps_first_and_counts_grades(self):
        _make_app(self.root, "a_write", READ_ONLY_THREADS)
        _make_app(self.root, "b_store", THREADS_ONLY)
        _make_app(self.root, "c_global", GLOBAL_ONLY)
        _make_app(self.root, "d_covered", THREADS_AND_STORE)
        _make_app(self.root, "e_demo")
        report = survey_apps(self.root)
        counts = report.counts()
        self.assertEqual(counts["apps"], 5)
        self.assertEqual(counts["candidates"], 2)
        self.assertEqual(counts[G_GLOBAL], 1)
        self.assertEqual(counts[G_NO_AUTH], 1)
        self.assertEqual(
            [a.grade for a in report.candidates], [G_STORE_OPEN, G_WRITE_OPEN],
        )
        text = report.summary()
        self.assertIn("CANDIDATE", text)
        self.assertIn("low-confidence", text)

    def test_survey_skips_vendored_directories(self):
        _make_app(self.root, "real", THREADS_ONLY)
        _make_app(os.path.join(self.root, "node_modules"), "vendored", THREADS_ONLY)
        self.assertEqual(survey_apps(self.root).counts()["apps"], 1)

    def test_survey_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            survey_apps(os.path.join(self.root, "nope"))


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        _make_app(self.root, "leaky", THREADS_ONLY)
        _make_app(self.root, "safe", THREADS_AND_STORE)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_text_output_lists_the_candidate(self):
        code, out, _ = self._run("coverage", self.root)
        self.assertEqual(code, 0)
        self.assertIn("CANDIDATE", out)
        self.assertIn("leaky", out)

    def test_json_output(self):
        code, out, _ = self._run("coverage", self.root, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["counts"]["candidates"], 1)
        self.assertEqual(data["candidates"][0]["grade"], G_STORE_OPEN)
        self.assertNotIn("apps", data)

    def test_json_all_includes_every_app(self):
        _, out, _ = self._run("coverage", self.root, "--json", "--all")
        self.assertEqual(len(json.loads(out)["apps"]), 2)

    def test_missing_path_is_a_usage_error(self):
        code, _, err = self._run("coverage", os.path.join(self.root, "nope"))
        self.assertNotEqual(code, 0)
        self.assertIn("no such path", err)


if __name__ == "__main__":
    unittest.main()
