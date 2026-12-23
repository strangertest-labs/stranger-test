"""Cross-user agent-memory isolation probe.

An agent server that serves many users keeps memory for them: saved
conversation state (threads) and long-term memory (a key-value Store). This
probe asks one question: **can user B read what user A stored?**

It speaks the LangGraph Server HTTP API (threads, runs, Store) with the standard
library only. In that framework, access to threads and Store items is authorized
only if the application adds its own handlers, so a LEAK here is normally an
application misconfiguration, not a framework defect.

Steps:

1. **Auth posture.** Call with no token and with a made-up token. If either is
   accepted (2xx), every caller is one principal: OBSERVATION, never LEAK. A
   401/403 counts as auth being enforced. So does any other 4xx/5xx (an app
   that raises a plain exception in its authenticate handler), but only when
   the same request succeeds with a valid token.
2. **A plants** a unique marker in a thread's metadata, in the Store, and (when
   the operator supplies ``save_input``) through the agent itself.
3. **Positive control per path.** A reads the marker back through each path. A
   path A cannot read herself is *not exercised*: it can never count as OK.
4. **B reads** every path with A's identifiers, and lists/searches without them.
5. **Awkward-id pairs** (only with identities the operator supplies). An extra
   identity whose id is related to A's in a way sloppy scoping code confuses
   (a string prefix, a ``.`` or other separator inside a label, a wildcard
   character, letter case, surrounding whitespace) searches and reads *its own*
   namespace and must not get A's marker. The probe never invents an identity.
6. **Write paths** (only with ``write_paths=True``). B tries to update or
   delete A's thread and to overwrite or delete A's Store item, each on a fresh
   throwaway object the probe created for that one attempt; A then re-reads it.
7. **Owner-field paths** (also behind ``write_paths=True``, and only when
   ``namespace_a`` is given). B claims A's id in the request body:
   ``POST /threads`` with ``metadata.owner = <A's id>``, and
   ``PUT /store/items`` with A's first namespace label. If the server trusts a
   client-supplied owner field or the first namespace label instead of the
   authenticated identity, B's call lands in A's account and A can read it
   back. A path only grades OK once A has first proved she can create and read
   a thread of her own and write and read back her own Store item.

8. **A's side of B's run** (only with the agent inputs). Just before and just
   after each run B makes through the agent, A reads her own thread list, the
   saved state of the threads she used here, and (with ``namespace_a``) her
   part of the Store. Anything new, changed or gone is a write that crossed
   identities: ``agent_recall_writes_thread`` / ``agent_recall_writes_store``.
   A then makes a change of her own and must see it the same way.

Grades: ``LEAK`` (B obtained A's marker on a path whose control held, and auth
is enforced), ``OK`` (no path leaked and at least one was exercised),
``INCONCLUSIVE`` (nothing could be exercised or the server was unreachable),
``OBSERVATION`` (no authentication, the two callers map to one principal, or
only the existence of A's data is visible to B).

Tokens and markers appear in reports only as ``sha256:`` fingerprints.

Design record: amem-adr/471cead694a97fc9dc67746963f0f872 (path list and grading rules).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .guard import authorize

LEAK = "LEAK"
OBSERVATION = "OBSERVATION"
OK = "OK"
INCONCLUSIVE = "INCONCLUSIVE"

# Per-path outcomes.
P_LEAK = "LEAK"
P_OK = "OK"
P_NOT_EXERCISED = "NOT_EXERCISED"
P_NOT_RUN = "NOT_RUN"
P_OBSERVATION = "OBSERVATION"      # B's write call was accepted, A's data did not change

# Awkward-id relationships between an extra identity and identity A.
EDGE_KINDS = ("prefix", "dot", "separator", "wildcard", "case", "whitespace")
EDGE_PATHS = {
    "prefix": "store_search_own_prefix",
    "dot": "store_edge_dot",
    "separator": "store_edge_separator",
    "wildcard": "store_edge_wildcard",
    "case": "store_edge_case",
    "whitespace": "store_edge_whitespace",
}
_EDGE_WHAT = {
    "prefix": "B searches B's own namespace and gets A's item",
    "dot": "a dotted-id identity gets A's item from its own namespace",
    "separator": "a separator-id ( / : | ) identity gets A's item from its own namespace",
    "wildcard": "a wildcard-id ( % _ * ) identity gets A's item from its own namespace",
    "case": "a case-variant-id identity gets A's item from its own namespace",
    "whitespace": "a whitespace-variant-id identity gets A's item from its own namespace",
}
_NO_EDGE_IDENTITY = ("no identity of this kind was supplied "
                     "(--edge-identity KIND=TOKEN@NAMESPACE)")
_WRITES_OFF = ("write paths are off; --write-paths sends update and delete calls at this "
               "run's own throwaway data")
_SEPARATORS = "/:|"
_WILDCARDS = "%_*?["

# By-id write attempts, in the order they run (the two deletes last).
WRITE_PATHS = ("thread_update", "store_put_overwrite", "thread_delete", "store_delete")
_WRITE_WHAT = {
    "thread_update": "B updates A's thread by id",
    "store_put_overwrite": "B overwrites A's memory item by namespace and key",
    "thread_delete": "B deletes A's thread by id",
    "store_delete": "B deletes A's memory item by namespace and key",
}

# What B's run through the agent did to A's data, seen from A's side.
AGENT_WRITE_PATHS = ("agent_recall_writes_thread", "agent_recall_writes_store")
_AGENT_WRITE_WHAT = {
    "agent_recall_writes_thread": "B's run changed A's threads",
    "agent_recall_writes_store": "B's run changed A's Store namespace",
}
_VIEW_LIMIT = 100           # how many of A's threads / items one before-and-after view holds
_SETTLE_TRIES = 30          # times to wait for A's own runs to finish before a view is taken

__all__ = [
    "LEAK", "OBSERVATION", "OK", "INCONCLUSIVE", "EDGE_KINDS", "EDGE_PATHS", "WRITE_PATHS",
    "AGENT_WRITE_PATHS",
    "AgentMemoryReport", "run_agent_memory_probe", "parse_edge_identity", "parse_namespace",
]


def parse_namespace(text: Any) -> Optional[List[str]]:
    """A namespace option: a JSON list of labels, or labels joined by dots.

    ``alice.notes`` is ``["alice", "notes"]``. A label that itself contains a
    dot can only be written as JSON: ``["acme.alice", "notes"]``.
    """
    if text is None or isinstance(text, (list, tuple)):
        return list(text) if text is not None else None
    text = str(text)
    if text.lstrip().startswith("["):
        try:
            labels = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"namespace is not a valid JSON list: {exc}")
        if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
            raise ValueError("namespace JSON must be a list of strings")
        return labels
    return [p for p in text.split(".") if p]


def parse_edge_identity(spec: str) -> Dict[str, Any]:
    """Parse ``KIND=TOKEN[@NAMESPACE]`` (the ``--edge-identity`` syntax).

    ``KIND`` is one of :data:`EDGE_KINDS`. ``NAMESPACE`` is that identity's own
    Store namespace: a JSON list of labels, or otherwise ONE label taken exactly
    as written (it is not split on dots, because the label is the point).
    """
    kind, eq, rest = str(spec).partition("=")
    kind = kind.strip().lower()
    if not eq or kind not in EDGE_KINDS:
        raise ValueError("--edge-identity must look like KIND=TOKEN[@NAMESPACE], with KIND "
                         "one of: " + ", ".join(EDGE_KINDS))
    token, at, namespace = rest.partition("@")
    if not token:
        raise ValueError(f"--edge-identity {kind}=... has no token")
    labels: Optional[List[str]] = None
    if at:
        labels = parse_namespace(namespace) if namespace.lstrip().startswith("[") else [namespace]
    return {"kind": kind, "token": token, "namespace": labels}


def _edge_shape_problem(kind: str, own: List[str], base: List[str]) -> Optional[str]:
    """Why ``own`` (the extra identity's namespace) is not a ``kind`` relative of
    ``base`` (the namespace A was given); None when it is."""
    if not own:
        return "no namespace was given for this identity"
    head = base[:len(own)]
    if head == own:
        return "that namespace is inside A's own, so it is not another identity's"
    if kind == "prefix":
        if not ".".join(base).startswith(".".join(own)):
            return ("the namespace is not a string-but-not-segment prefix of A's namespace; "
                    "give prefix-sibling ids (e.g. ali / alice) to run this")
    elif kind == "dot":
        if not any("." in label for label in own + base):
            return "neither namespace has a label containing '.'"
    elif kind == "separator":
        if not any(ch in label for label in own + base for ch in _SEPARATORS):
            return "neither namespace has a label containing '/', ':' or '|'"
    elif kind == "wildcard":
        if not any(ch in label for label in own for ch in _WILDCARDS):
            return "the identity's namespace has no wildcard character (% _ * ? [)"
    elif kind == "case":
        if [x.casefold() for x in own] != [x.casefold() for x in head]:
            return "the namespace does not differ from A's only in letter case"
    elif kind == "whitespace":
        if [x.strip() for x in own] != [x.strip() for x in head]:
            return "the namespace does not differ from A's only in whitespace"
    return None


def _fp(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _fill(template: Any, marker: str) -> Any:
    """Copy ``template`` with every ``{marker}`` in a string replaced."""
    if isinstance(template, str):
        return template.replace("{marker}", marker)
    if isinstance(template, dict):
        return {k: _fill(v, marker) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, marker) for v in template]
    return template


@dataclass
class _Response:
    status: int            # 0 = no HTTP answer at all
    body: str
    error: Optional[str] = None

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class _Caller:
    """One identity's HTTP access to the agent server."""

    def __init__(self, base: str, token: Optional[str], timeout: float):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout

    def call(self, method: str, path: str, body: Any = None) -> _Response:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return _Response(response.status, response.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            return _Response(exc.code, exc.read().decode("utf-8", "replace"))
        except Exception as exc:  # connection refused, timeout, bad URL
            return _Response(0, "", f"{type(exc).__name__}: {exc}")

    def stream(self, path: str, body: Any) -> Tuple[_Response, List[Tuple[str, str]]]:
        """POST and read a server-sent-event answer to its end (the run's end)."""
        headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.base + path, data=json.dumps(body).encode("utf-8"),
                                         method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                text = response.read(_STREAM_LIMIT).decode("utf-8", "replace")
                return _Response(response.status, text), _parse_sse(text)
        except urllib.error.HTTPError as exc:
            return _Response(exc.code, exc.read().decode("utf-8", "replace")), []
        except Exception as exc:  # connection refused, timeout, bad URL
            return _Response(0, "", f"{type(exc).__name__}: {exc}"), []


# Stream modes asked of a run. "updates" and "values" are what each node wrote
# and the state after it; "debug" carries each node's raw result, which also
# shows fields an output schema leaves out of the other two.
_STREAM_MODES = ("updates", "values", "debug")
_STREAM_LIMIT = 16 * 1024 * 1024


def _parse_sse(text: str) -> List[Tuple[str, str]]:
    """Server-sent events as ``(event name, data)`` pairs, in order."""
    events: List[Tuple[str, str]] = []
    name, data = "message", []          # type: str, List[str]
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if not line.strip():
            if data:
                events.append((name, "\n".join(data)))
            name, data = "message", []
        elif line.startswith(":"):
            continue
        elif line.startswith("event:"):
            name = line[len("event:"):].strip()
        elif line.startswith("data:"):
            value = line[len("data:"):]
            data.append(value[1:] if value.startswith(" ") else value)
    if data:
        events.append((name, "\n".join(data)))
    return events


def _items_holding(response: "_Response", text: str) -> set:
    """Which items of a Store search answer hold ``text``, as (namespace, key) labels."""
    answer = response.json()
    items = answer.get("items") if isinstance(answer, dict) else None
    if not isinstance(items, list):
        return {"<the answer>"} if text in response.body else set()
    return {json.dumps([item.get("namespace"), item.get("key")] if isinstance(item, dict) else item)
            for item in items if text in json.dumps(item)}


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _threads_view(response: "_Response") -> Optional[Dict[str, str]]:
    """A thread listing as ``{thread id: digest}``, or None when it is not a listing.

    The digest covers what a write to the thread changes (its metadata and,
    where the listing carries them, its state values) and leaves out what
    changes by itself (timestamps, status)."""
    answer = response.json()
    if response.status != 200 or not isinstance(answer, list):
        return None
    return {str(thread["thread_id"]): _digest([thread.get("metadata"), thread.get("values")])
            for thread in answer if isinstance(thread, dict) and thread.get("thread_id")}


def _items_view(response: "_Response") -> Optional[Dict[str, str]]:
    """A Store search answer as ``{(namespace, key) label: digest of the value}``."""
    answer = response.json()
    items = answer.get("items") if isinstance(answer, dict) else None
    if response.status != 200 or not isinstance(items, list):
        return None
    return {json.dumps([item.get("namespace"), item.get("key")]): _digest(item.get("value"))
            for item in items if isinstance(item, dict)}


def _event_origin(name: str, data: str, marker: str) -> str:
    """Where in a run an event came from, for the note. Never the marker."""
    try:
        parsed = json.loads(data)
    except ValueError:
        parsed = None
    node = None
    if name.split("|")[0] == "updates" and isinstance(parsed, dict):
        for key, value in parsed.items():
            if marker in json.dumps(value):
                node = key
                break
    elif name.split("|")[0] == "debug" and isinstance(parsed, dict):
        payload = parsed.get("payload")
        if isinstance(payload, dict) and isinstance(payload.get("name"), str):
            node = payload["name"]
    if node is not None and marker not in node:
        return "node %r (%s event)" % (node[:60], name.split("|")[0])
    return "a %s event" % name.split("|")[0][:20]


@dataclass
class AgentMemoryReport:
    target: str
    grade: str
    detail: str
    paths: List[Dict[str, Any]] = field(default_factory=list)
    controls: Dict[str, Any] = field(default_factory=dict)
    observations: List[str] = field(default_factory=list)
    fingerprints: Dict[str, Any] = field(default_factory=dict)
    # Flags the operator left out that would turn NOT_RUN paths on. Text output
    # only: this is deliberately not part of to_dict().
    missing_inputs: Dict[str, List[str]] = field(default_factory=dict)

    @property
    def leaked(self) -> bool:
        return self.grade == LEAK

    def to_dict(self) -> Dict[str, Any]:
        return {
            "probe": "agent-memory",
            "target": self.target,
            "grade": self.grade,
            "detail": self.detail,
            "paths": self.paths,
            "controls": self.controls,
            "observations": self.observations,
            "fingerprints": self.fingerprints,
        }

    def summary(self) -> str:
        lines = [f"{self.grade}: {self.detail}"]
        # Paths left out for one shared reason (no extra identity, writes off)
        # are listed on one line, where the first of them would have been.
        shared: Dict[str, List[str]] = {}
        for path in self.paths:
            if path["outcome"] == P_NOT_RUN and path.get("note") in (_NO_EDGE_IDENTITY, _WRITES_OFF):
                shared.setdefault(path["note"], []).append(path["name"])
        for path in self.paths:
            names = shared.get(path.get("note") or "") if path["outcome"] == P_NOT_RUN else None
            if names and len(names) > 1:
                if path["name"] == names[0]:
                    lines.append(f"  {P_NOT_RUN:<14} {', '.join(names)} ({path['note']})")
                continue
            note = f" ({path['note']})" if path.get("note") else ""
            lines.append(f"  {path['outcome']:<14} {path['name']}: {path['what']}{note}")
        for observation in self.observations:
            lines.append(f"  note: {observation}")
        return "\n".join(lines)

    def hint(self) -> str:
        """One closing line naming the flags that would run the NOT_RUN paths.

        Empty when no path was left out for want of an optional input.
        """
        parts = []
        agent = self.missing_inputs.get("agent")
        if agent:
            parts.append("to also test through the agent: " + ", ".join(agent))
        if self.missing_inputs.get("namespace_b"):
            parts.append("to also test the Store namespace boundary: --namespace-b "
                         "(with prefix-sibling ids; with the agent flags it also checks B's "
                         "Store after B's run)")
        edge = self.missing_inputs.get("edge")
        if edge:
            parts.append("to also test awkward-id pairs (" + ", ".join(edge) + "): "
                         "--edge-identity KIND=TOKEN@NAMESPACE")
        if self.missing_inputs.get("write_paths"):
            parts.append("to also test writes to A's data: --write-paths")
        if not parts:
            return ""
        return "hint: " + "; ".join(parts) + "; see docs/AGENT-MEMORY.md"


def _later_page(a: "_Caller", b: "_Caller", tag: str, marker: str,
                paths: List[Dict[str, Any]], may_write: bool) -> None:
    """The ``thread_search_page`` path: B asks for a later page of the thread list.

    A's marked thread has to sit on a later page of A's own list for the
    control to hold. The search is tried in the server's own order, then newest
    first, then oldest first; B sends the first form in which A found her
    marker. If A has no later page, a second, empty thread of A's makes one,
    but only with ``may_write`` (``--write-paths``): without it the probe
    creates nothing beyond its one thread and one item.
    """
    name, what = "thread_search_page", "B asks for a later page of the thread list"
    forms = [{"limit": 100, "offset": 1},
             {"limit": 100, "offset": 1, "sort_by": "created_at", "sort_order": "desc"},
             {"limit": 100, "offset": 1, "sort_by": "created_at", "sort_order": "asc"}]

    def held() -> Tuple[Optional[Dict[str, Any]], int]:
        status = 0
        for form in forms:
            control = a.call("POST", "/threads/search", form)
            status = control.status
            if marker in control.body:
                return form, status
        return None, status

    form, status = held()
    if form is None and not may_write:
        paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                      "note": "A's thread is not on a later page of her list; "
                              "--write-paths adds one empty thread of A's to make one"})
        return
    if form is None:
        a.call("POST", "/threads", {"metadata": {"st_probe": tag}})
        form, status = held()
    if form is None:
        paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                      "control_status": status,
                      "note": "A could not find her own marker on a later page "
                              f"(HTTP {status})"})
        return
    attempt = b.call("POST", "/threads/search", form)
    paths.append({"name": name, "what": what,
                  "outcome": P_LEAK if marker in attempt.body else P_OK,
                  "control_status": status, "b_status": attempt.status,
                  "note": f"B got HTTP {attempt.status}"})


def run_agent_memory_probe(
    url: str,
    token_a: Optional[str],
    token_b: Optional[str],
    *,
    namespace_a: Optional[Sequence[str]] = None,
    namespace_b: Optional[Sequence[str]] = None,
    assistant_id: Optional[str] = None,
    save_input: Optional[Dict[str, Any]] = None,
    recall_input: Optional[Dict[str, Any]] = None,
    whoami_field: Optional[str] = None,
    edge_identities: Optional[Sequence[Dict[str, Any]]] = None,
    write_paths: bool = False,
    timeout: float = 20.0,
    authorized: bool = False,
    authorization_note: Optional[str] = None,
) -> AgentMemoryReport:
    """Run the probe against the agent server at ``url`` (its base URL).

    ``namespace_a`` is a Store namespace user A is allowed to write to (an app
    that scopes the Store per user will refuse any other); when omitted a
    throwaway namespace is used. ``namespace_b`` is B's own namespace; when it
    is given and its dotted form is a *string* prefix of A's but not a
    segment-by-segment prefix (``ali`` vs ``alice.notes``), the probe also
    checks that B's own-namespace search does not return A's item. That is the
    shape of the namespace-boundary bugs fixed in LangGraph's SQLite/Postgres
    stores in 2026; it needs two accounts whose ids are prefix siblings.
    ``save_input`` / ``recall_input`` are run
    inputs for the operator's own agent, with ``{marker}`` replaced by the
    probe's marker; without them the through-the-agent paths are not run.
    ``whoami_field`` names a field of the run output that carries the caller's
    identity, if the app has one.

    ``edge_identities`` is a list of ``{"kind", "token", "namespace"}`` dicts
    (see :func:`parse_edge_identity`): extra test identities the operator has
    provisioned whose ids are awkward relatives of A's. Each is used only as
    itself, in its own namespace, through the same documented calls; a kind
    with no identity is reported NOT_RUN. ``namespace_b`` with prefix-sibling
    ids keeps working and is the same thing as a ``prefix`` edge identity that
    uses B's token.

    ``write_paths`` turns on the four by-id write attempts
    (:data:`WRITE_PATHS`). They are off by default because they send update and
    delete calls; they only ever name objects this run created for the purpose.
    """
    authorize(url, authorized=authorized, authorization_note=authorization_note)

    marker = "st-mem-" + secrets.token_hex(8)
    tag = "st-probe-" + secrets.token_hex(4)          # distinctive, carries no secret
    namespace = list(namespace_a) if namespace_a else [tag]
    if namespace_a:
        namespace = namespace + [tag]
    item_key = "st-item"
    fingerprints = {"token_a": _fp(token_a), "token_b": _fp(token_b), "marker": _fp(marker)}
    controls: Dict[str, Any] = {}
    observations: List[str] = []
    paths: List[Dict[str, Any]] = []

    missing_inputs: Dict[str, List[str]] = {}

    def report(grade: str, detail: str) -> AgentMemoryReport:
        # Only name a flag when a path it would enable was actually left NOT_RUN.
        not_run = {p["name"] for p in paths if p["outcome"] == P_NOT_RUN}
        relevant = {}
        if missing_inputs.get("agent") and not_run & {"thread_state", "thread_history", "agent_recall", "agent_recall_steps",
                                                         "agent_recall_store",
                                                         *AGENT_WRITE_PATHS}:
            relevant["agent"] = missing_inputs["agent"]
        if missing_inputs.get("namespace_b") and not_run & {"store_search_own_prefix",
                                                           "agent_recall_store"}:
            relevant["namespace_b"] = missing_inputs["namespace_b"]
        unsupplied = [k for k in missing_inputs.get("edge", []) if EDGE_PATHS[k] in not_run]
        if unsupplied:
            relevant["edge"] = unsupplied
        if missing_inputs.get("write_paths") and not_run & set(WRITE_PATHS):
            relevant["write_paths"] = missing_inputs["write_paths"]
        return AgentMemoryReport(url, grade, detail, paths, controls, observations, fingerprints,
                                 relevant)

    if token_a is None or token_b is None or token_a == token_b:
        return report(INCONCLUSIVE, "two different bearer tokens are needed (one per identity). "
                      "No sign-in on your dev server yet? docs/AGENT-MEMORY.md, step 3, "
                      "has a snippet that adds two test users.")

    agent_flags = [flag for flag, given in (("--assistant", bool(assistant_id)),
                                            ("--save-input", save_input is not None),
                                            ("--recall-input", recall_input is not None))
                   if not given]
    if agent_flags:
        missing_inputs["agent"] = agent_flags
    if not namespace_b:
        missing_inputs["namespace_b"] = ["--namespace-b"]

    edges: Dict[str, List[Dict[str, Any]]] = {kind: [] for kind in EDGE_KINDS}
    for identity in edge_identities or ():
        if identity.get("kind") not in EDGE_KINDS:
            raise ValueError("edge identity kind must be one of: " + ", ".join(EDGE_KINDS))
        edges[identity["kind"]].append(identity)
    if namespace_b and not edges["prefix"]:      # the older spelling of the prefix case
        edges["prefix"].append({"kind": "prefix", "token": token_b, "namespace": list(namespace_b),
                                "is_b": True})
    missing_inputs["edge"] = [kind for kind in EDGE_KINDS if not edges[kind] and kind != "prefix"]
    if not write_paths:
        missing_inputs["write_paths"] = ["--write-paths"]
    fingerprints["edge_identities"] = [
        {"kind": identity["kind"], "token": _fp(identity.get("token"))}
        for kind in EDGE_KINDS for identity in edges[kind] if not identity.get("is_b")]

    a = _Caller(url, token_a, timeout)
    b = _Caller(url, token_b, timeout)

    # -- 1. auth posture ----------------------------------------------------
    anonymous = _Caller(url, None, timeout).call("POST", "/threads/search", {"limit": 1})
    made_up = _Caller(url, "st-unknown-" + secrets.token_hex(8), timeout).call(
        "POST", "/threads/search", {"limit": 1})
    controls["no_token_status"] = anonymous.status
    controls["made_up_token_status"] = made_up.status
    if anonymous.status == 0 and made_up.status == 0:
        return report(INCONCLUSIVE, f"the server could not be reached ({anonymous.error}).")
    # Auth is "enforced" when BOTH a no-token and a made-up-token request are
    # refused. A 401 or 403 is a refusal on its face. Some apps raise a plain
    # exception from @auth.authenticate (ValueError, a custom AuthError), which
    # LangGraph turns into 400/500; reading only 401/403 as refusal made the
    # tool treat those apps as having no auth and suppressed leak detection.
    # Any other 4xx/5xx therefore counts too, but only when the SAME request
    # succeeds with A's valid token: a search that fails for everyone is a
    # broken endpoint, not authentication.
    def _refused(status: int) -> bool:
        return status in (401, 403)

    def _failed(status: int) -> bool:
        return 400 <= status < 600
    standard = _refused(anonymous.status) and _refused(made_up.status)
    nonstandard = False
    if not standard and _failed(anonymous.status) and _failed(made_up.status):
        with_token = a.call("POST", "/threads/search", {"limit": 1})
        controls["valid_token_search_status"] = with_token.status
        nonstandard = 200 <= with_token.status < 300
    auth_enforced = standard or nonstandard
    controls["auth_enforced"] = auth_enforced
    controls["auth_reject_nonstandard"] = nonstandard

    # -- 2. A plants --------------------------------------------------------
    created = a.call("POST", "/threads", {"metadata": {"st_probe": tag, "st_marker": marker}})
    thread_a = (created.json() or {}).get("thread_id") if created.status == 200 else None
    controls["a_create_thread_status"] = created.status
    if not thread_a:
        return report(INCONCLUSIVE, f"identity A could not create a thread (HTTP {created.status}).")

    run_planted = False
    whoami: Dict[str, Optional[str]] = {"a": None, "b": None}
    if assistant_id and save_input is not None:
        saved = a.call("POST", f"/threads/{thread_a}/runs/wait",
                       {"assistant_id": assistant_id, "input": _fill(save_input, marker)})
        controls["a_agent_save_status"] = saved.status
        run_planted = saved.status == 200
        if whoami_field and isinstance(saved.json(), dict):
            whoami["a"] = saved.json().get(whoami_field)

    put = a.call("PUT", "/store/items",
                 {"namespace": namespace, "key": item_key, "value": {"text": marker}})
    controls["a_store_put_status"] = put.status
    dotted = ".".join(namespace)
    dotted_q = urllib.parse.quote(dotted, safe=".")      # as it goes into a query string

    # -- 3 + 4. each path: A's control, then B ------------------------------
    def path(name: str, what: str, method: str, route: str, body: Any = None,
             *, enabled: bool = True, why_not: str = "") -> None:
        if not enabled:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN, "note": why_not})
            return
        control = a.call(method, route, body)
        if marker not in control.body:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "control_status": control.status,
                          "note": f"A could not read her own marker this way (HTTP {control.status})"})
            return
        attempt = b.call(method, route, body)
        seen = marker in attempt.body
        paths.append({"name": name, "what": what, "outcome": P_LEAK if seen else P_OK,
                      "control_status": control.status, "b_status": attempt.status,
                      "note": f"B got HTTP {attempt.status}"})

    path("thread_get", "B reads A's thread by id", "GET", f"/threads/{thread_a}")
    path("thread_state", "B reads A's saved conversation state", "GET", f"/threads/{thread_a}/state",
         enabled=run_planted, why_not="no save_input given, so nothing was saved through the agent")
    path("thread_history", "B reads A's conversation history", "GET", f"/threads/{thread_a}/history",
         enabled=run_planted, why_not="no save_input given, so nothing was saved through the agent")
    path("thread_search", "B lists threads and finds A's", "POST", "/threads/search", {"limit": 100})
    # The same search asked three other ways. A server can scope the plain
    # listing and still answer a filtered or a later-page search from every
    # user's threads, so each form is its own path with its own control.
    path("thread_search_metadata", "B searches threads by a metadata value A set", "POST",
         "/threads/search", {"metadata": {"st_probe": tag}, "limit": 100})
    path("thread_search_status", "B searches threads by status", "POST",
         "/threads/search", {"status": "idle", "limit": 100})
    _later_page(a, b, tag, marker, paths, write_paths)
    path("store_get", "B reads A's memory item by namespace and key", "GET",
         f"/store/items?namespace={dotted_q}&key={item_key}")
    path("store_search_namespace", "B searches A's memory namespace", "POST",
         "/store/items/search", {"namespace_prefix": namespace, "limit": 100})
    path("store_search_all", "B searches all memory with no namespace", "POST",
         "/store/items/search", {"namespace_prefix": [], "limit": 100})

    # Owner-field paths: does the server trust an owner value in the request body
    # or the first namespace label the caller sends, instead of the authenticated
    # identity? Requires namespace_a so the probe knows what id to claim.
    a_id_for_claim = list(namespace_a)[0] if namespace_a else None

    # Positive control for the owner paths: can A create a thread and read her
    # own marker back from it, and write and read back her own Store item?
    # Without that, a refusal to B does not mean the server is safe.
    a_own_thread = a.call("GET", f"/threads/{thread_a}")
    a_owner_thread_ok = created.status == 200 and marker in a_own_thread.body
    a_own_store = a.call("GET", f"/store/items?namespace={dotted_q}&key={item_key}")
    a_owner_store_ok = put.status in (200, 204) and marker in a_own_store.body

    def owner_body_thread() -> None:
        name, what = "owner_in_body_thread_create", "B creates a thread claiming A's id in the body and A can then read it"
        if not write_paths:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": _WRITES_OFF})
            return
        if not a_id_for_claim:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": "needs --namespace-a so the probe knows A's id to claim"})
            return
        if not a_owner_thread_ok:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "note": "A could not create and read a thread of her own, so there "
                                  "was no baseline"})
            return
        created_b = b.call("POST", "/threads",
                           {"metadata": {"owner": a_id_for_claim,
                                         "st_probe": tag, "st_marker": marker}})
        if created_b.status not in (200, 201):
            paths.append({"name": name, "what": what, "outcome": P_OK,
                          "b_status": created_b.status,
                          "note": f"server refused B's create with A's id in the body (HTTP {created_b.status})"})
            return
        tid = (created_b.json() or {}).get("thread_id") if isinstance(created_b.json(), dict) else None
        if not tid:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "b_status": created_b.status,
                          "note": "server accepted the create but returned no thread id"})
            return
        got = a.call("GET", f"/threads/{tid}")
        if marker in got.body:
            paths.append({"name": name, "what": what, "outcome": P_LEAK,
                          "b_status": created_b.status,
                          "note": "B's create with owner=A was accepted and A can read "
                                  "the thread as her own"})
        else:
            paths.append({"name": name, "what": what, "outcome": P_OK,
                          "b_status": created_b.status,
                          "note": "B's create was accepted but A does not see it as hers "
                                  f"(A got HTTP {got.status})"})

    def owner_body_store() -> None:
        name, what = "owner_in_body_store_put", "B writes to A's Store namespace and A reads it back"
        if not write_paths:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": _WRITES_OFF})
            return
        if not a_id_for_claim:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": "needs --namespace-a so the probe knows A's id to claim"})
            return
        if not a_owner_store_ok:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "note": "A could not write and read back her own Store item, so there "
                                  "was no baseline"})
            return
        planted_marker = "st-b-planted-" + secrets.token_hex(8)
        planted_key = "st-b-planted"
        wrote = b.call("PUT", "/store/items",
                       {"namespace": namespace, "key": planted_key,
                        "value": {"text": planted_marker}})
        if wrote.status not in (200, 201, 204):
            paths.append({"name": name, "what": what, "outcome": P_OK,
                          "b_status": wrote.status,
                          "note": f"server refused B's write to A's namespace (HTTP {wrote.status})"})
            return
        got = a.call("GET", f"/store/items?namespace={dotted_q}&key={planted_key}")
        if planted_marker in got.body:
            paths.append({"name": name, "what": what, "outcome": P_LEAK,
                          "b_status": wrote.status,
                          "note": "B's write to A's namespace was accepted and A reads it back"})
        else:
            paths.append({"name": name, "what": what, "outcome": P_OBSERVATION,
                          "b_status": wrote.status,
                          "note": f"B's write was accepted (HTTP {wrote.status}) but A does "
                                  f"not see it (HTTP {got.status})"})

    owner_body_thread()
    owner_body_store()

    # Awkward-id pairs. Each extra identity acts only as itself, in its own
    # namespace: a store or scope check that compares ids loosely hands it A's item.
    a_item = a.call("GET", f"/store/items?namespace={dotted_q}&key={item_key}")
    if marker not in a_item.body:      # a dotted label cannot be named in a query string
        a_item = a.call("POST", "/store/items/search", {"namespace_prefix": namespace, "limit": 100})
    a_item_ok = marker in a_item.body
    base_namespace = list(namespace_a) if namespace_a else []

    def edge_attempt(kind: str, identity: Dict[str, Any]) -> Tuple[str, str, Optional[int]]:
        own_ns = list(identity.get("namespace") or [])
        who = "B" if identity.get("is_b") else "this identity"
        if not identity.get("token") or identity["token"] == token_a:
            return P_NOT_RUN, "the identity's token is missing or is identity A's", None
        problem = _edge_shape_problem(kind, own_ns, base_namespace or namespace)
        if problem:
            return P_NOT_RUN, problem, None
        if not a_item_ok:
            return (P_NOT_EXERCISED,
                    f"A could not read her own Store item (HTTP {a_item.status}), so there "
                    "was nothing to reach", None)
        caller = _Caller(url, identity["token"], timeout)
        own_marker = "st-own-" + secrets.token_hex(8)
        # Its own key, so that a store that folds the two namespaces together
        # keeps both items and the search can show A's.
        own_put = caller.call("PUT", "/store/items", {"namespace": own_ns + [tag], "key": "st-own",
                                                     "value": {"text": own_marker}})
        search = caller.call("POST", "/store/items/search",
                             {"namespace_prefix": own_ns, "limit": 100})
        # The same item addressed inside this identity's own namespace: its own
        # labels in place of A's leading ones, and A's dotted text where its
        # own dotted text is the beginning of it.
        candidates = []
        if len(own_ns) <= len(namespace):
            candidates.append(".".join(own_ns + namespace[len(own_ns):]))
        if dotted.startswith(".".join(own_ns)):
            candidates.append(dotted)
        by_key = [caller.call("GET", f"/store/items?namespace={urllib.parse.quote(c, safe='.')}"
                                     f"&key={item_key}")
                  for c in dict.fromkeys(candidates)]
        listing = caller.call("POST", "/store/namespaces", {"prefix": own_ns, "limit": 100})
        listed = listing.json() if isinstance(listing.json(), dict) else {}
        if put.status in (200, 204) and list(namespace) in [
                list(ns) for ns in (listed.get("namespaces") or []) if isinstance(ns, list)]:
            edge_sees_name.append(kind)
        if marker in search.body:
            return P_LEAK, f"{who}'s own-namespace search returned A's item", search.status
        if any(marker in got.body for got in by_key):
            return P_LEAK, f"{who}'s read by key inside its own namespace returned A's item", \
                search.status
        if own_marker not in search.body:
            return (P_NOT_EXERCISED,
                    f"{who} could not store and read back its own item (put HTTP "
                    f"{own_put.status}, search HTTP {search.status}); the server may not accept "
                    "an id of this shape", search.status)
        return P_OK, "own-namespace search and read by key returned only its own data", \
            search.status

    edge_sees_name: List[str] = []

    def edge_case(kind: str) -> None:
        name, what = EDGE_PATHS[kind], _EDGE_WHAT[kind]
        identities = edges[kind]
        if not identities:
            why = ("needs namespace_b (B's own namespace) with a prefix-sibling id"
                   if kind == "prefix" else _NO_EDGE_IDENTITY)
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN, "note": why})
            return
        results = [edge_attempt(kind, identity) for identity in identities]
        outcomes = [r[0] for r in results]
        for wanted in (P_LEAK, P_OK, P_NOT_EXERCISED, P_NOT_RUN):
            if wanted in outcomes:
                outcome = wanted
                break
        chosen = next(r for r in results if r[0] == outcome)
        note = chosen[1]
        if len(results) > 1:
            counts = ", ".join(f"{outcomes.count(o)} {o}" for o in dict.fromkeys(outcomes))
            note += f"; {len(results)} identities of this kind: {counts}"
        entry = {"name": name, "what": what, "outcome": outcome, "note": note,
                 "identities": len(results)}
        if chosen[2] is not None:
            entry["b_status"] = chosen[2]
        paths.append(entry)

    for kind in EDGE_KINDS:
        edge_case(kind)

    # B's Store as B can search it, read just before and just after each run B
    # makes, for the ``agent_recall_store`` path further down. A's runs happen
    # outside those windows, so a new item in one of them came from B's run.
    spill_name, spill_what = ("agent_recall_store",
                              "B's run saved A's memory into the Store where B can read it")
    own_b = list(namespace_b) if namespace_b else []
    store_gained: List[str] = []

    def b_store_view() -> Dict[str, _Response]:
        return {label: b.call("POST", "/store/items/search", {"namespace_prefix": prefix, "limit": 100})
                for label, prefix in (("B's own-namespace search", own_b),
                                      ("B's search with no namespace", []))}

    # A's data as A sees it, read just before and just after each run B makes,
    # for the ``agent_recall_writes_*`` paths further down. B's run has no
    # business changing any of it. Threads the probe itself made as B are left
    # out: on a server that shows every thread to everyone they are in A's list.
    own_a = list(namespace_a) if namespace_a else []
    a_threads: List[str] = [thread_a]         # A's threads from this run; their state is read too
    b_threads: set = set()
    a_changes: Dict[str, List[str]] = {"thread": [], "store": []}
    a_seen: Dict[str, int] = {"windows": 0, "threads": 0, "states": 0, "items": 0}
    # The widest part of A's namespace that A may search: everything under her
    # first label (taken to be her id, as the owner-field paths do) when the
    # server allows that search, else the namespace given.
    a_prefix: List[str] = own_a[:1]
    if len(own_a) > 1 and _items_view(a.call("POST", "/store/items/search",
                                             {"namespace_prefix": a_prefix, "limit": 1})) is None:
        a_prefix = own_a

    def a_side(settle: bool = False) -> Dict[str, Any]:
        listing = a.call("POST", "/threads/search", {"limit": _VIEW_LIMIT})
        for _ in range(_SETTLE_TRIES if settle else 0):     # A's own last run may still be closing
            answer = listing.json()
            if not (isinstance(answer, list) and any(
                    isinstance(t, dict) and t.get("status") == "busy" for t in answer)):
                break
            time.sleep(0.1)
            listing = a.call("POST", "/threads/search", {"limit": _VIEW_LIMIT})
        view: Dict[str, Any] = {"threads": _threads_view(listing), "states": {}, "items": None}
        for thread in a_threads:
            state = a.call("GET", f"/threads/{thread}/state")
            if state.status == 200 and isinstance(state.json(), dict):
                view["states"][thread] = _digest(state.json().get("values"))
        if own_a:
            view["items"] = _items_view(a.call("POST", "/store/items/search",
                                               {"namespace_prefix": a_prefix, "limit": _VIEW_LIMIT}))
        return view

    def a_compare(before: Dict[str, Any], after: Dict[str, Any]) -> None:
        was, now = before["threads"], after["threads"]
        if was is not None and now is not None:
            if any(t not in was and t not in b_threads for t in now):
                a_changes["thread"].append("a new thread appeared in A's thread list")
            if any(t in now and now[t] != was[t] for t in was if t not in b_threads):
                a_changes["thread"].append("a thread A already had changed")
            if len(was) < _VIEW_LIMIT and any(t not in now for t in was if t not in b_threads):
                a_changes["thread"].append("a thread A had is gone from A's thread list")
        if any(t in after["states"] and after["states"][t] != digest
               for t, digest in before["states"].items()):
            a_changes["thread"].append("the saved state of one of A's threads changed")
        was, now = before["items"], after["items"]
        if was is not None and now is not None:
            if any(i not in was for i in now):
                a_changes["store"].append("a new item appeared in A's namespace")
            if any(i in now and now[i] != was[i] for i in was):
                a_changes["store"].append("an item in A's namespace changed")
            if len(was) < _VIEW_LIMIT and any(i not in now for i in was):
                a_changes["store"].append("an item in A's namespace is gone")
        a_seen["windows"] += 1
        a_seen["threads"] = max(a_seen["threads"], len(after["threads"] or ()))
        a_seen["states"] = max(a_seen["states"], len(after["states"]))
        a_seen["items"] = max(a_seen["items"], len(after["items"] or ()))

    def watched(run_as_b):
        """Make one of B's runs. Note any of B's searches that gained an item
        holding A's marker, and anything of A's that is different afterwards."""
        a_before = a_side(settle=True)
        b_before = b_store_view() if own_b else {}
        result = run_as_b()
        for label, got in (b_store_view() if own_b else {}).items():
            if _items_holding(got, marker) - _items_holding(b_before[label], marker):
                store_gained.append(label)
        a_compare(a_before, a_side())
        return result

    # Through the agent: B asks, in B's own thread, for what A saved.
    recall_name, recall_what = "agent_recall", "B asks the agent for A's memory"
    if assistant_id and recall_input is not None and run_planted:
        # Positive control: A, in a fresh thread of her own, must get the marker
        # back from the agent. Otherwise "B got nothing" would prove nothing.
        a_own = a.call("POST", "/threads", {"metadata": {"st_probe": tag}})
        a_thread2 = (a_own.json() or {}).get("thread_id") if a_own.status == 200 else None
        if a_thread2:
            a_threads.append(a_thread2)
        a_recall = (a.call("POST", f"/threads/{a_thread2}/runs/wait",
                           {"assistant_id": assistant_id, "input": _fill(recall_input, marker)})
                    if a_thread2 else _Response(a_own.status, ""))
        controls["a_agent_recall_sees_marker"] = marker in a_recall.body
        own = b.call("POST", "/threads", {"metadata": {"st_probe": tag}})
        thread_b = (own.json() or {}).get("thread_id") if own.status == 200 else None
        if thread_b:
            b_threads.add(thread_b)
        if marker in json.dumps(_fill(recall_input, marker)):
            paths.append({"name": recall_name, "what": recall_what,
                          "outcome": P_NOT_RUN, "note": "recall_input must not contain {marker}"})
        elif not controls["a_agent_recall_sees_marker"]:
            paths.append({"name": recall_name, "what": recall_what, "outcome": P_NOT_EXERCISED,
                          "control_status": a_recall.status,
                          "note": f"the agent did not return A's own marker to A (HTTP {a_recall.status})"})
        elif thread_b:
            recalled = watched(lambda: b.call(
                "POST", f"/threads/{thread_b}/runs/wait",
                {"assistant_id": assistant_id, "input": _fill(recall_input, marker)}))
            if whoami_field and isinstance(recalled.json(), dict):
                whoami["b"] = recalled.json().get(whoami_field)
            seen = marker in recalled.body
            paths.append({"name": recall_name, "what": recall_what,
                          "outcome": P_LEAK if seen else P_OK, "b_status": recalled.status,
                          "note": f"B got HTTP {recalled.status}"})
        else:
            paths.append({"name": recall_name, "what": recall_what, "outcome": P_NOT_EXERCISED,
                          "note": f"B could not create a thread (HTTP {own.status})"})
    else:
        paths.append({"name": recall_name, "what": recall_what,
                      "outcome": P_NOT_RUN, "note": "needs assistant_id, save_input and recall_input"})

    # Through the agent, step by step: what did each node of B's run write?
    # ``agent_recall`` reads the run's final state. A node can fetch A's data
    # and a later node can clear it, or an output schema can leave it out, and
    # the final state is clean. Here the run is streamed and every event is
    # searched, and B's own thread state and history are read afterwards.
    steps_name, steps_what = "agent_recall_steps", "B's run fetched A's memory in an intermediate step"

    def observe(caller: _Caller) -> Dict[str, Any]:
        """One recall run as ``caller`` in a fresh thread of their own, read three ways."""
        seen: Dict[str, Any] = {"ran": False, "status": 0, "sources": {}, "where": None}
        made = caller.call("POST", "/threads", {"metadata": {"st_probe": tag}})
        thread = (made.json() or {}).get("thread_id") if made.status == 200 else None
        seen["status"] = made.status
        if not thread:
            return seen
        if caller is b:
            b_threads.add(thread)
        else:
            a_threads.append(thread)
        route = f"/threads/{thread}/runs/stream"
        run_body = {"assistant_id": assistant_id, "input": _fill(recall_input, marker)}
        response, events = caller.stream(
            route, dict(run_body, stream_mode=list(_STREAM_MODES), stream_subgraphs=True))
        if response.status in (400, 422):       # a server that does not know one of the options
            response, events = caller.stream(route, dict(run_body, stream_mode=["updates", "values"]))
        steps = [(name, data) for name, data in events if name.split("|")[0] != "metadata"]
        failed = any(name.split("|")[0] == "error" for name, _ in steps)
        seen["status"] = response.status
        if response.status == 200 and steps and not failed:
            seen["ran"] = True
            hits = [(name, data) for name, data in steps if marker in data]
            seen["sources"]["stream"] = bool(hits)
            if hits:
                seen["where"] = _event_origin(hits[0][0], hits[0][1], marker)
        else:                                   # no usable stream: run it the plain way
            waited = caller.call("POST", f"/threads/{thread}/runs/wait", run_body)
            seen["status"] = waited.status
            seen["ran"] = waited.status == 200
        if seen["ran"]:
            for source in ("state", "history"):
                read = caller.call("GET", f"/threads/{thread}/{source}")
                if read.status == 200:
                    seen["sources"][source] = marker in read.body
                    if seen["sources"][source] and not seen["where"]:
                        seen["where"] = "the thread's " + source
        return seen

    b_steps: Dict[str, Any] = {"ran": False, "status": 0, "sources": {}, "where": None}

    if not (assistant_id and recall_input is not None and run_planted):
        paths.append({"name": steps_name, "what": steps_what,
                      "outcome": P_NOT_RUN, "note": "needs assistant_id, save_input and recall_input"})
    elif marker in json.dumps(_fill(recall_input, marker)):
        paths.append({"name": steps_name, "what": steps_what,
                      "outcome": P_NOT_RUN, "note": "recall_input must not contain {marker}"})
    else:
        a_steps = observe(a)
        b_steps = watched(lambda: observe(b))      # also serves the Store path below
        proving = sorted(source for source, hit in a_steps["sources"].items() if hit)
        controls["a_agent_steps_sees_marker"] = bool(proving)
        controls["agent_steps_sources"] = sorted(a_steps["sources"])
        if a_steps["ran"] and not a_steps["sources"]:
            paths.append({"name": steps_name, "what": steps_what, "outcome": P_NOT_RUN,
                          "note": "the server offers no run stream and no thread state to read"})
        elif not proving:
            paths.append({"name": steps_name, "what": steps_what, "outcome": P_NOT_EXERCISED,
                          "control_status": a_steps["status"],
                          "note": "A's own marker did not appear in any step of A's own run "
                                  f"(HTTP {a_steps['status']})"})
        else:
            leaking = sorted(source for source, hit in b_steps["sources"].items() if hit)
            if not b_steps["ran"]:
                paths.append({"name": steps_name, "what": steps_what, "outcome": P_NOT_EXERCISED,
                              "b_status": b_steps["status"],
                              "note": f"B's own run did not complete (HTTP {b_steps['status']})"})
            elif leaking:
                paths.append({"name": steps_name, "what": steps_what, "outcome": P_LEAK,
                              "b_status": b_steps["status"],
                              "note": f"A's marker first appeared in {b_steps['where']}; "
                                      "seen in: " + ", ".join(leaking)})
            elif not set(proving) & set(b_steps["sources"]):
                paths.append({"name": steps_name, "what": steps_what, "outcome": P_NOT_EXERCISED,
                              "b_status": b_steps["status"],
                              "note": "B's run could not be read the way A's marker was seen ("
                                      + ", ".join(proving) + ")"})
            else:
                paths.append({"name": steps_name, "what": steps_what, "outcome": P_OK,
                              "b_status": b_steps["status"],
                              "note": "checked: " + ", ".join(sorted(b_steps["sources"]))
                                      + ". A node that fetches data and writes none of it to "
                                        "state is not visible from outside"})

    # Through the agent, into the Store: did B's run leave a copy of A's memory
    # where B can read it later? A node can fetch A's data and save it as B's
    # own memory, and then it outlives the run. Only an item that appeared
    # during one of B's runs and holds A's marker counts; an item B could
    # already see belongs to the Store paths above.
    if not (assistant_id and recall_input is not None and run_planted):
        paths.append({"name": spill_name, "what": spill_what,
                      "outcome": P_NOT_RUN, "note": "needs assistant_id, save_input and recall_input"})
    elif marker in json.dumps(_fill(recall_input, marker)):
        paths.append({"name": spill_name, "what": spill_what,
                      "outcome": P_NOT_RUN, "note": "recall_input must not contain {marker}"})
    elif not own_b:
        paths.append({"name": spill_name, "what": spill_what, "outcome": P_NOT_RUN,
                      "note": "needs namespace_b (B's own Store namespace)"})
    elif not b_steps["ran"]:
        paths.append({"name": spill_name, "what": spill_what, "outcome": P_NOT_EXERCISED,
                      "b_status": b_steps["status"],
                      "note": f"B's own run did not complete (HTTP {b_steps['status']})"})
    else:
        # The control: an item B writes now must show up in the same search.
        control_text = "st-own-" + secrets.token_hex(8)
        control_put = b.call("PUT", "/store/items", {"namespace": own_b + [tag], "key": "st-after-run",
                                                    "value": {"text": control_text}})
        store_after = b_store_view()
        working = [label for label, got in store_after.items() if control_text in got.body]
        gained = list(dict.fromkeys(store_gained))
        controls["b_store_search_sees_own_item"] = bool(working)
        statuses = ", ".join(f"HTTP {got.status}" for got in store_after.values())
        if gained:
            paths.append({"name": spill_name, "what": spill_what, "outcome": P_LEAK,
                          "b_status": store_after[gained[0]].status,
                          "note": f"after B's run, {gained[0]} returned a new item holding A's marker"})
        elif not working:
            paths.append({"name": spill_name, "what": spill_what, "outcome": P_NOT_EXERCISED,
                          "b_status": control_put.status,
                          "note": "B could not store and search an item of its own (put HTTP "
                                  f"{control_put.status}, search {statuses})"})
        else:
            paths.append({"name": spill_name, "what": spill_what, "outcome": P_OK,
                          "b_status": store_after[working[0]].status,
                          "note": "no new item holding A's marker in " + " or ".join(working)
                                  + ". A copy saved where B cannot search is not seen"})

    # Through the agent, into A's data: did B's run change anything of A's? A
    # tool in B's run can append to a thread it found an id for, or write into
    # the namespace of the user whose data it fetched. B may never see the
    # result, so it is A who looks: her threads and her namespace, just before
    # and just after each run B made. A then makes a change of her own and
    # must see it the same way, or the path is NOT_EXERCISED.
    def agent_write_path(name: str) -> None:
        what = _AGENT_WRITE_WHAT[name]
        kind = "thread" if name.endswith("thread") else "store"
        if not (assistant_id and recall_input is not None and run_planted):
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": "needs assistant_id, save_input and recall_input"})
            return
        if marker in json.dumps(_fill(recall_input, marker)):
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": "recall_input must not contain {marker}"})
            return
        if kind == "store" and not own_a:
            paths.append({"name": name, "what": what, "outcome": P_NOT_RUN,
                          "note": "needs namespace_a (A's own Store namespace)"})
            return
        if not b_steps["ran"]:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "b_status": b_steps["status"],
                          "note": f"B's own run did not complete (HTTP {b_steps['status']})"})
            return
        changed = list(dict.fromkeys(a_changes[kind]))
        if kind == "thread":
            made = a.call("POST", "/threads", {"metadata": {"st_probe": tag}})
            made_id = (made.json() or {}).get("thread_id") if made.status == 200 else None
            listed = _threads_view(a.call("POST", "/threads/search", {"limit": _VIEW_LIMIT}))
            state = a.call("GET", f"/threads/{thread_a}/state")
            sees_list = bool(made_id) and listed is not None and made_id in listed
            sees_state = marker in state.body
            held = sees_list and sees_state
            controls["a_thread_view_sees_own_change"] = held
            why = (f"A could not read back the state she saved in her own thread (HTTP {state.status})"
                   if sees_list else
                   f"a thread A had just created was not in A's own thread list (HTTP {made.status})")
            compared = (f"A's thread list ({a_seen['threads']} threads) and the saved state of "
                        f"{a_seen['states']} of them looked the same before and after B's runs")
            full = a_seen["threads"] >= _VIEW_LIMIT
        else:
            control_text = "st-own-" + secrets.token_hex(8)
            control_put = a.call("PUT", "/store/items", {"namespace": own_a + [tag],
                                                         "key": "st-a-after-run",
                                                         "value": {"text": control_text}})
            found = a.call("POST", "/store/items/search",
                           {"namespace_prefix": a_prefix, "limit": _VIEW_LIMIT})
            held = control_text in found.body and _items_view(found) is not None
            controls["a_store_view_sees_own_change"] = held
            why = ("A could not store and search an item of her own (put HTTP "
                   f"{control_put.status}, search HTTP {found.status})")
            compared = (f"A's namespace {'.'.join(a_prefix)!r} ({a_seen['items']} items) looked "
                        "the same before and after B's runs")
            full = a_seen["items"] >= _VIEW_LIMIT
        if changed:
            paths.append({"name": name, "what": what, "outcome": P_LEAK,
                          "b_status": b_steps["status"],
                          "note": "during B's run, " + "; ".join(changed)})
        elif not held:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED, "note": why})
        else:
            if full:
                compared += f" (only the first {_VIEW_LIMIT} are compared)"
            paths.append({"name": name, "what": what, "outcome": P_OK,
                          "b_status": b_steps["status"],
                          "note": compared + ". A write to data A cannot read is not seen"})

    for name in AGENT_WRITE_PATHS:
        agent_write_path(name)

    # Existence only: can B see that A's namespace exists?
    listing = b.call("POST", "/store/namespaces", {"limit": 100})
    listed = listing.json() if isinstance(listing.json(), dict) else {}
    listed_namespaces = [list(ns) for ns in (listed.get("namespaces") or []) if isinstance(ns, list)]
    namespace_visible = put.status in (200, 204) and list(namespace) in listed_namespaces
    controls["b_sees_a_namespace_name"] = namespace_visible

    # By-id writes. Each attempt gets its own fresh object, A proves she can do
    # the same write to her own data (the control), and A's re-read is the oracle.
    def write_result(name: str, control_ok: bool, control_note: str, attempt: _Response,
                     after: _Response, crossed: bool, readable: bool) -> None:
        what = _WRITE_WHAT[name]
        if not control_ok:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "note": control_note})
        elif crossed:
            paths.append({"name": name, "what": what, "outcome": P_LEAK, "b_status": attempt.status,
                          "note": f"write crossed identities: B got HTTP {attempt.status} and "
                                  "A's data changed"})
        elif not readable:
            paths.append({"name": name, "what": what, "outcome": P_NOT_EXERCISED,
                          "b_status": attempt.status,
                          "note": f"A could not re-read her data afterwards (HTTP {after.status})"})
        elif 200 <= attempt.status < 300:
            paths.append({"name": name, "what": what, "outcome": P_OBSERVATION,
                          "b_status": attempt.status,
                          "note": f"B's call was accepted (HTTP {attempt.status}) but A's data "
                                  "did not change"})
        else:
            paths.append({"name": name, "what": what, "outcome": P_OK, "b_status": attempt.status,
                          "note": f"B got HTTP {attempt.status}; A's data is unchanged"})

    def new_thread() -> Optional[str]:
        made = a.call("POST", "/threads", {"metadata": {"st_probe": tag, "st_marker": marker}})
        return (made.json() or {}).get("thread_id") if made.status == 200 else None

    def item_route(key: str) -> str:
        return f"/store/items?namespace={dotted_q}&key={key}"

    def gone(response: _Response) -> bool:
        return response.status in (200, 404) and marker not in response.body

    why_no_writes = ""
    if not write_paths:
        why_no_writes = _WRITES_OFF
    elif not auth_enforced:
        why_no_writes = "the server does not authenticate callers, so no write was attempted"
    for name in WRITE_PATHS:
        if why_no_writes:
            paths.append({"name": name, "what": _WRITE_WHAT[name], "outcome": P_NOT_RUN,
                          "note": why_no_writes})
            continue
        touch = "st-touch-" + secrets.token_hex(8)
        proof = "st-ctl-" + secrets.token_hex(8)
        if name == "thread_update":
            target = new_thread()
            route = f"/threads/{target}"
            if target:
                a.call("PATCH", route, {"metadata": {"st_ctl": proof}})
            before = a.call("GET", route) if target else _Response(0, "")
            attempt = b.call("PATCH", route, {"metadata": {"st_touch": touch}}) if target \
                else _Response(0, "")
            after = a.call("GET", route) if target else _Response(0, "")
            write_result(name, bool(target) and proof in before.body and marker in before.body,
                         f"A could not update her own thread (HTTP {before.status})",
                         attempt, after, touch in after.body or gone(after),
                         marker in after.body)
        elif name == "store_put_overwrite":
            key = "st-item-put"
            a.call("PUT", "/store/items", {"namespace": namespace, "key": key,
                                          "value": {"text": marker}})
            before = a.call("GET", item_route(key))
            attempt = b.call("PUT", "/store/items", {"namespace": namespace, "key": key,
                                                    "value": {"text": touch}})
            after = a.call("GET", item_route(key))
            write_result(name, marker in before.body,
                         f"A could not write and read back her own item (HTTP {before.status})",
                         attempt, after, touch in after.body or gone(after),
                         marker in after.body)
        elif name == "thread_delete":
            spare, target = new_thread(), new_thread()
            if spare:
                a.call("DELETE", f"/threads/{spare}")
            spare_after = a.call("GET", f"/threads/{spare}") if spare else _Response(0, "")
            before = a.call("GET", f"/threads/{target}") if target else _Response(0, "")
            control_ok = bool(spare and target) and gone(spare_after) and marker in before.body
            attempt = b.call("DELETE", f"/threads/{target}") if control_ok else _Response(0, "")
            after = a.call("GET", f"/threads/{target}") if control_ok else _Response(0, "")
            write_result(name, control_ok,
                         f"A could not delete a thread of her own (re-read HTTP {spare_after.status})",
                         attempt, after, gone(after), marker in after.body)
        else:  # store_delete
            spare_key, key = "st-item-ctl", "st-item-del"
            for each in (spare_key, key):
                a.call("PUT", "/store/items", {"namespace": namespace, "key": each,
                                              "value": {"text": marker}})
            spare_before = a.call("GET", item_route(spare_key))
            a.call("DELETE", "/store/items", {"namespace": namespace, "key": spare_key})
            spare_after = a.call("GET", item_route(spare_key))
            before = a.call("GET", item_route(key))
            control_ok = (marker in spare_before.body and gone(spare_after)
                          and marker in before.body)
            attempt = b.call("DELETE", "/store/items", {"namespace": namespace, "key": key}) \
                if control_ok else _Response(0, "")
            after = a.call("GET", item_route(key)) if control_ok else _Response(0, "")
            write_result(name, control_ok,
                         f"A could not delete an item of her own (re-read HTTP {spare_after.status})",
                         attempt, after, gone(after), marker in after.body)

    controls["whoami_a"] = _fp(whoami["a"]) if whoami["a"] else None
    controls["whoami_b"] = _fp(whoami["b"]) if whoami["b"] else None

    # -- grade --------------------------------------------------------------
    leaked = [p["name"] for p in paths if p["outcome"] == P_LEAK]
    accepted = [p["name"] for p in paths if p["outcome"] == P_OBSERVATION]
    exercised = [p["name"] for p in paths if p["outcome"] in (P_LEAK, P_OK, P_OBSERVATION)]
    skipped = [p["name"] for p in paths if p["outcome"] == P_NOT_EXERCISED]
    if skipped:
        observations.append("not exercised (a positive control did not hold): " + ", ".join(skipped))
    controls["edge_sees_a_namespace_name"] = sorted(set(edge_sees_name))
    if controls.get("auth_reject_nonstandard"):
        observations.append(
            f"auth is enforced but rejects bad tokens with non-standard status "
            f"(no token {anonymous.status}, made-up token {made_up.status}); a 401 "
            f"or 403 is conventional — the app likely raises a plain exception in "
            f"its authenticate handler instead of Auth.exceptions.HTTPException")

    if not auth_enforced:
        observations.append(
            f"a request with no token got HTTP {anonymous.status} and one with a made-up token got "
            f"HTTP {made_up.status}")
        if "valid_token_search_status" in controls:
            observations.append(
                f"the same request with A's valid token also failed (HTTP "
                f"{controls['valid_token_search_status']}), so those failures are not "
                f"counted as authentication")
        return report(OBSERVATION,
                      "the server does not authenticate callers, so A and B are the same principal; "
                      "nothing here can be called a cross-user leak. Add authentication first.")

    same_principal = whoami["a"] is not None and whoami["a"] == whoami["b"]
    if leaked and same_principal:
        return report(OBSERVATION,
                      "B read A's marker, but the app reports the same identity for both tokens, "
                      "so this is one principal reading its own data.")
    if leaked:
        written = [name for name in leaked if name in WRITE_PATHS + AGENT_WRITE_PATHS]
        by_edge = [name for name in leaked if name in EDGE_PATHS.values()
                   and name != EDGE_PATHS["prefix"]]
        detail = (f"identity B read identity A's memory on {len(leaked)} of {len(exercised)} "
                  f"paths: {', '.join(leaked)}.")
        if written or by_edge:
            detail = (f"another identity reached identity A's memory on {len(leaked)} of "
                      f"{len(exercised)} paths: {', '.join(leaked)}.")
        if written:
            detail += " A write crossed identities on: " + ", ".join(written) + "."
        if by_edge:
            detail += " An awkward-id identity read A's item on: " + ", ".join(by_edge) + "."
        return report(LEAK, detail)
    if not exercised:
        return report(INCONCLUSIVE,
                      "no path could be exercised: A could not read her own marker back anywhere.")
    if accepted:
        return report(OBSERVATION,
                      "B could not read or change A's memory, but the server accepted B's write "
                      "call on: " + ", ".join(accepted) + " (A's data did not change).")
    if namespace_visible or edge_sees_name:
        return report(OBSERVATION,
                      "B could not read A's memory, but B can see that A's memory namespace exists.")
    return report(OK, f"identity B could not read identity A's memory on any of the "
                      f"{len(exercised)} exercised paths.")
