"""Static ``@auth.on`` coverage triage for LangGraph apps (reads source only).

Where :mod:`strangertest.agent_memory` tests a *running* LangGraph server with two
identities, this module only *reads source code*. It parses an app's
``langgraph.json`` and the auth file that file points at with :mod:`ast`, and reports
which resources and actions have an authorization handler and which do not. It never
imports, executes, or connects to anything.

Why an uncovered resource/action matters: in LangGraph custom auth, a resource/action
with no matching handler is **allowed, not denied** (``langgraph-sdk`` CHANGELOG:
"unmatched custom-auth paths remain allowed"; ``langgraph-api`` 0.10+ only *warns*
about uncovered paths at startup). So an app that scopes ``threads`` but registers no
``@auth.on.store`` handler, and no global ``@auth.on`` catch-all, leaves the Store open
to any authenticated caller -- the write-isolation gap the two-user check confirms at
runtime.

This is coarse, **LOW-confidence triage**, not ground truth. A ``CANDIDATE`` is an app
worth standing up and running the live two-user check against, not a confirmed leak.
Known blind spots:

* Whether a handler that *exists* actually scopes by identity (returns a per-owner
  filter, rather than allow-all) is invisible here -- that is exactly what the live
  check proves. We see the decorator, not whether its body enforces ownership.
* An app may not use the Store at all; then an uncovered Store is a non-issue.
* Auth can be enforced in middleware or a custom ``http.app`` this does not read.
* A global ``@auth.on`` is treated as covering everything, though its body could still
  allow-all; such apps are graded ``global-handler`` and deprioritised on purpose.
* Python only: an app whose auth file is TypeScript/JavaScript is ``unresolved``.
* Only the auth file ``langgraph.json`` names is read; handlers registered elsewhere
  and attached to the same ``Auth`` object are missed.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

__all__ = [
    "PATTERN",
    "CONFIDENCE",
    "RESOURCES",
    "AuthCoverage",
    "CorpusReport",
    "analyze_auth_source",
    "analyze_app",
    "survey_apps",
]

PATTERN = (
    "LangGraph app with an @auth.on gap: a resource/action no handler covers, "
    "which the server allows through"
)
CONFIDENCE = "low"

# The resources LangGraph authorises. Store writes and thread writes are the
# write-isolation wedge the two-user check targets.
RESOURCES = ("threads", "crons", "assistants", "store")
THREAD_WRITES = ("create", "update", "delete")
THREAD_READS = ("read", "search")
STORE_WRITES = ("put", "delete")

# Grades (one per app). Only the two *_OPEN grades are candidates.
G_STORE_OPEN = "store-write-open"
G_WRITE_OPEN = "thread-write-open"
G_NO_AUTH = "no-auth-declared"
G_GLOBAL = "global-handler"
G_AUTHN_ONLY = "authenticate-only"
G_COVERED = "covered"
G_UNRESOLVED = "unresolved"
G_NOT_APP = "not-a-langgraph-app"

_CANDIDATE_GRADES = frozenset({G_STORE_OPEN, G_WRITE_OPEN})

SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "site-packages", "build", "dist", ".tox", ".mypy_cache",
})
_JS_SUFFIXES = (".ts", ".js", ".mts", ".mjs", ".cts", ".cjs", ".tsx", ".jsx")
_COMMENT_RE = re.compile(r"^\s*//.*$", re.MULTILINE)  # lenient langgraph.json


# --------------------------------------------------------------------------
# Result types
# --------------------------------------------------------------------------


@dataclass
class AuthCoverage:
    """What the static scan saw for one LangGraph app."""

    app: str
    langgraph_json: Optional[str] = None
    auth_file: Optional[str] = None
    auth_var: Optional[str] = None
    auth_declared: bool = False
    has_authenticate: bool = False
    global_handler: bool = False
    resources_full: Set[str] = field(default_factory=set)
    resource_actions: Dict[str, Set[str]] = field(default_factory=dict)
    note: Optional[str] = None

    # -- coverage queries --------------------------------------------------

    def covers(self, resource: str, action: Optional[str] = None) -> bool:
        if self.global_handler or resource in self.resources_full:
            return True
        if action is None:
            return resource in self.resource_actions
        return action in self.resource_actions.get(resource, set())

    def _handles(self, resource: str) -> bool:
        return resource in self.resources_full or resource in self.resource_actions

    @property
    def store_write_open(self) -> bool:
        # The app clearly does per-user auth on threads, but nothing covers a
        # Store write -> any authenticated caller can write the Store.
        return (
            self.has_authenticate
            and not self.global_handler
            and self._handles("threads")
            and not any(self.covers("store", a) for a in STORE_WRITES)
        )

    @property
    def thread_write_open(self) -> bool:
        # Reads/search are scoped but a thread write action is not: asymmetric.
        if self.global_handler or "threads" in self.resources_full:
            return False
        acts = self.resource_actions.get("threads", set())
        reads_scoped = bool(acts & set(THREAD_READS))
        writes_open = any(w not in acts for w in THREAD_WRITES)
        return self.has_authenticate and reads_scoped and writes_open

    @property
    def uncovered_writes(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        for r, actions in (("threads", THREAD_WRITES), ("store", STORE_WRITES)):
            if not self._handles(r) and r != "store":
                continue
            for a in actions:
                if not self.covers(r, a):
                    out.append((r, a))
        return out

    @property
    def grade(self) -> str:
        if self.langgraph_json is None:
            return G_NOT_APP
        if self.note:
            return G_UNRESOLVED
        if not self.auth_declared:
            return G_NO_AUTH
        if self.global_handler:
            return G_GLOBAL
        if not self.resources_full and not self.resource_actions:
            return G_AUTHN_ONLY
        if self.store_write_open:
            return G_STORE_OPEN
        if self.thread_write_open:
            return G_WRITE_OPEN
        return G_COVERED

    @property
    def is_candidate(self) -> bool:
        return self.grade in _CANDIDATE_GRADES

    def to_dict(self) -> Dict[str, Any]:
        return {
            "app": self.app,
            "langgraph_json": self.langgraph_json,
            "auth_file": self.auth_file,
            "auth_var": self.auth_var,
            "auth_declared": self.auth_declared,
            "has_authenticate": self.has_authenticate,
            "global_handler": self.global_handler,
            "resources_full": sorted(self.resources_full),
            "resource_actions": {r: sorted(a) for r, a in sorted(self.resource_actions.items())},
            "uncovered_writes": [f"{r}.{a}" for r, a in self.uncovered_writes],
            "grade": self.grade,
            "candidate": self.is_candidate,
            "confidence": CONFIDENCE if self.is_candidate else None,
            "note": self.note,
        }

    def summary_line(self) -> str:
        tag = "CANDIDATE" if self.is_candidate else "         "
        detail = {
            G_STORE_OPEN: "scopes threads, nothing covers a Store write",
            G_WRITE_OPEN: "thread reads scoped, a thread write is not",
            G_GLOBAL: "has a global @auth.on catch-all (deprioritised)",
            G_NO_AUTH: "declares no custom auth (often a single-user demo)",
            G_AUTHN_ONLY: "authenticates, but no @auth.on handler at all (the server does not warn)",
            G_COVERED: "writes covered",
            G_UNRESOLVED: self.note or "auth file could not be read",
            G_NOT_APP: self.note or "no langgraph.json",
        }.get(self.grade, "")
        conf = f" [{CONFIDENCE}]" if self.is_candidate else ""
        return f"  {tag}{conf} {self.grade:16} {self.app} -- {detail}"


@dataclass
class CorpusReport:
    root: str
    apps: List[AuthCoverage] = field(default_factory=list)

    @property
    def candidates(self) -> List[AuthCoverage]:
        order = {G_STORE_OPEN: 0, G_WRITE_OPEN: 1}
        return sorted(
            (a for a in self.apps if a.is_candidate),
            key=lambda a: (order.get(a.grade, 9), a.app),
        )

    def counts(self) -> Dict[str, int]:
        c: Dict[str, int] = {"apps": len(self.apps)}
        for a in self.apps:
            c[a.grade] = c.get(a.grade, 0) + 1
        c["candidates"] = len(self.candidates)
        return c

    def to_dict(self, include_all: bool = False) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "root": self.root,
            "pattern": PATTERN,
            "confidence": CONFIDENCE,
            "counts": self.counts(),
            "candidates": [a.to_dict() for a in self.candidates],
        }
        if include_all:
            data["apps"] = [a.to_dict() for a in self.apps]
        return data

    def summary(self) -> str:
        c = self.counts()
        lines = [
            f"Scanned {self.root}: {c['apps']} LangGraph app(s).",
            f"{c['candidates']} candidate(s) to run the two-user check against; "
            f"{c.get(G_GLOBAL, 0)} have a global catch-all, "
            f"{c.get(G_NO_AUTH, 0)} declare no custom auth, "
            f"{c.get(G_COVERED, 0)} look covered.",
        ]
        if c.get(G_AUTHN_ONLY):
            lines.append(
                f"{c[G_AUTHN_ONLY]} authenticate but register no @auth.on handler: every "
                "authenticated caller reaches everything. Fine for one tenant, a leak "
                "for several; not ranked because the source cannot tell which. "
                "The LangGraph server logs no startup warning for this setup (its "
                "missing-handler warning needs at least one handler), so nothing "
                "else will flag it."
            )
        if c.get(G_UNRESOLVED):
            lines.append(f"{c[G_UNRESOLVED]} could not be read (see --json --all).")
        for a in self.candidates:
            lines.append(a.summary_line())
        lines.append(
            "Candidates are low-confidence: a missing handler means the path is "
            "allowed, not that a leak is confirmed. Stand the app up and run "
            "`stranger-test confirm agent-memory` with two tokens to confirm."
        )
        return "\n".join(lines)


# --------------------------------------------------------------------------
# AST: find the Auth object and its @auth.on handlers
# --------------------------------------------------------------------------

_FuncDef = (ast.FunctionDef, ast.AsyncFunctionDef)


def _attr_chain(node: ast.AST) -> Tuple[Optional[str], List[str]]:
    """``auth.on.threads.create`` -> ("auth", ["on", "threads", "create"])."""
    attrs: List[str] = []
    while isinstance(node, ast.Attribute):
        attrs.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        attrs.reverse()
        return node.id, attrs
    return None, []


def _str_items(node: Optional[ast.AST]) -> List[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def _find_auth_vars(tree: ast.Module, hint: Optional[str]) -> Set[str]:
    """Variables bound to ``Auth(...)``, plus the name langgraph.json hinted."""
    found: Set[str] = {hint} if hint else set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        func = node.value.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name == "Auth":
            for t in node.targets:
                if isinstance(t, ast.Name):
                    found.add(t.id)
    return found


def analyze_auth_source(
    source: str,
    auth_var: Optional[str] = None,
    *,
    app: str = "<source>",
    filename: str = "<source>",
) -> AuthCoverage:
    """Scan one auth file's source for ``@auth.on`` coverage.

    ``auth_var`` is the Auth instance name (from ``langgraph.json``); if omitted,
    any variable assigned ``Auth(...)`` is used. Raises :class:`SyntaxError` if the
    source does not parse.
    """
    cov = AuthCoverage(app=app, auth_file=filename, auth_var=auth_var, auth_declared=True)
    tree = ast.parse(source, filename=filename)
    auth_vars = _find_auth_vars(tree, auth_var)
    cov.auth_var = auth_var or (sorted(auth_vars)[0] if auth_vars else None)
    if not auth_vars:
        cov.note = "no Auth() instance found in the named auth file"
        return cov

    for node in ast.walk(tree):
        if not isinstance(node, _FuncDef):
            continue
        for dec in node.decorator_list:
            _apply_decorator(dec, auth_vars, cov)
    return cov


def _apply_decorator(dec: ast.AST, auth_vars: Set[str], cov: AuthCoverage) -> None:
    call = dec if isinstance(dec, ast.Call) else None
    target = dec.func if call else dec
    root, attrs = _attr_chain(target)
    if root not in auth_vars or not attrs:
        return
    if attrs == ["authenticate"]:
        cov.has_authenticate = True
        return
    if attrs[0] != "on":
        return
    rest = attrs[1:]  # resource, then optional action, from the attribute chain

    res_kw: List[str] = []
    act_kw: List[str] = []
    if call is not None:
        pos = list(call.args)
        if pos:
            res_kw = _str_items(pos[0])
        if len(pos) > 1:
            act_kw = _str_items(pos[1])
        for kw in call.keywords:
            if kw.arg == "resources":
                res_kw = _str_items(kw.value)
            elif kw.arg == "actions":
                act_kw = _str_items(kw.value)

    resources = ([rest[0]] if rest else []) or res_kw
    actions = ([rest[1]] if len(rest) > 1 else []) or act_kw

    if not resources:
        cov.global_handler = True
        return
    for r in resources:
        if actions:
            cov.resource_actions.setdefault(r, set()).update(actions)
        else:
            cov.resources_full.add(r)


# --------------------------------------------------------------------------
# App discovery: langgraph.json -> auth file + var
# --------------------------------------------------------------------------


def _load_langgraph_json(path: str) -> Optional[dict]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        try:
            return json.loads(_COMMENT_RE.sub("", raw))
        except json.JSONDecodeError:
            return None


def _resolve_auth(config: dict, config_dir: str) -> Tuple[Optional[str], Optional[str], bool]:
    """Return (auth_file_path, auth_var, declared) from a langgraph.json dict."""
    auth = config.get("auth")
    if not isinstance(auth, dict) or not auth.get("path"):
        return None, None, False
    spec = str(auth["path"])
    mod, _, var = spec.partition(":")
    if mod.endswith(_JS_SUFFIXES):
        return mod, (var or None), True
    rel = mod if mod.endswith(".py") else mod + ".py"
    file_path = os.path.normpath(os.path.join(config_dir, rel))
    return file_path, (var or None), True


def analyze_app(path: str) -> AuthCoverage:
    """Analyse one LangGraph app given its directory or its ``langgraph.json``.

    Reads files only. Returns an :class:`AuthCoverage`; grade ``not-a-langgraph-app``
    if no ``langgraph.json`` is found, ``unresolved`` if its auth file cannot be read.
    """
    if os.path.isdir(path):
        config_path = os.path.join(path, "langgraph.json")
        app_name = path
    else:
        config_path = path
        app_name = os.path.dirname(path) or path
    if not os.path.isfile(config_path):
        return AuthCoverage(app=app_name, note="no langgraph.json")

    config = _load_langgraph_json(config_path)
    if config is None:
        return AuthCoverage(
            app=app_name, langgraph_json=config_path,
            note="langgraph.json did not parse",
        )

    auth_file, auth_var, declared = _resolve_auth(config, os.path.dirname(config_path))
    cov = AuthCoverage(
        app=app_name, langgraph_json=config_path, auth_var=auth_var,
        auth_declared=declared,
    )
    if not declared:
        return cov
    if auth_file and auth_file.endswith(_JS_SUFFIXES):
        cov.note = "auth file is TypeScript/JavaScript (only Python is read for now)"
        return cov
    if not auth_file or not os.path.isfile(auth_file):
        cov.note = f"auth file not found: {auth_file}"
        return cov
    try:
        with open(auth_file, encoding="utf-8", errors="replace") as f:
            source = f.read()
    except OSError as exc:
        cov.note = f"could not read auth file: {exc}"
        return cov
    try:
        scanned = analyze_auth_source(
            source, auth_var, app=app_name, filename=auth_file,
        )
    except (SyntaxError, ValueError, RecursionError) as exc:
        cov.note = f"{type(exc).__name__}: {exc}"
        return cov
    scanned.app = app_name
    scanned.langgraph_json = config_path
    return scanned


def _find_langgraph_jsons(root: str) -> Iterable[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if "langgraph.json" in filenames:
            yield os.path.join(dirpath, "langgraph.json")


def survey_apps(root: str) -> CorpusReport:
    """Analyse every LangGraph app under ``root`` (one per ``langgraph.json``).

    Reads files only. Raises :class:`FileNotFoundError` if ``root`` is missing.
    """
    if not os.path.exists(root):
        raise FileNotFoundError(root)
    report = CorpusReport(root=root)
    for config_path in _find_langgraph_jsons(root):
        report.apps.append(analyze_app(config_path))
    report.apps.sort(key=lambda a: a.app)
    return report
