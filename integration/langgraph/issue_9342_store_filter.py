"""Record: how a Store search answers when the app's row filter meets a client filter.

This follows langgraph issue 9342 (reported by Xingtao Zou; his finding,
not ours). When an ``@auth.on.store`` search handler returns a row
filter and the client sends a filter too, the server joins the two under a
top-level ``$and`` that no Store backend understands.

This starts ``langgraph dev`` on 127.0.0.1 with the sample app in ``app/`` in
``ST_SPIKE_MODE=rowfilter``. Two users each put one ordinary item into the same
namespace. Each then searches five ways, and the server is always stopped.

What we observed on langgraph-api 0.19.3 and 0.20.0rc5 (in-memory store):

  no client filter, or an empty one     the caller's own item only
  any non-empty client filter           nothing, not even the caller's own item

So the search is broken but fails closed. This gate records that per version.
It does not test the wrong-row case in the issue, which needs an item that
carries a field literally named ``$and``.

Required:
  LANGGRAPH_BIN       path to the ``langgraph`` CLI
  ST_GATE_SCRATCH     an existing directory for the server log and the saved result
Optional:
  ST_GATE_PORT_BASE   a loopback port in 4600-4699 (default 4658)

Exit: 0 as recorded; 1 the behaviour differs (a fix, or a row that belongs to
the other user); 2 could not run.
"""

import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import startup_warning_gate as gate  # noqa: E402  (same server harness)

MODE = "rowfilter"
NAMESPACE = ["shared", "notes"]
USERS = (("alice", "tok-alice"), ("bob", "tok-bob"))
AS_RECORDED, FIXED, WRONG_ROW, DIFFERENT = "as-recorded", "fixed", "wrong-row", "different"


# ---- pure core (unit tested) ----------------------------------------------

def cases(me: str, other: str) -> list:
    """The five searches one user runs: ``(name, client filter or None)``."""
    return [
        ("no_filter", None),
        ("empty_filter", {}),
        ("value_filter", {"kind": "note"}),
        ("own_owner_filter", {"owner": me}),
        ("other_owner_filter", {"owner": other}),
    ]


def recorded(case: str, own_key: str) -> list:
    """Keys the recorded behaviour returns for one case."""
    return [own_key] if case in ("no_filter", "empty_filter") else []


def correct(case: str, own_key: str) -> list:
    """Keys a correct AND of the two filters would return."""
    return [] if case == "other_owner_filter" else [own_key]


def classify(observations: list) -> dict:
    """Compare what each search returned with the recorded behaviour.

    Each observation: ``{"user", "case", "status", "own_key", "keys", "owners"}``.
    ``owners`` are the owner values of the returned items. Returns
    ``{"outcome", "exit", "lines"}``. A row owned by someone else outranks
    every other difference.
    """
    wrong, differs, all_correct = [], [], bool(observations)
    for seen in observations:
        label = f"{seen['user']} {seen['case']}"
        foreign = sorted({o for o in seen.get("owners", []) if o != seen["user"]})
        keys = sorted(seen.get("keys") or [])
        if foreign:
            wrong.append(f"{label}: returned a row owned by {', '.join(map(str, foreign))}")
        if seen.get("status") != 200 or keys != recorded(seen["case"], seen["own_key"]):
            differs.append(f"{label}: HTTP {seen.get('status')}, keys {keys}")
        if seen.get("status") != 200 or keys != correct(seen["case"], seen["own_key"]):
            all_correct = False
    if wrong:
        return {"outcome": WRONG_ROW, "exit": 1, "lines": wrong}
    if not observations:
        return {"outcome": DIFFERENT, "exit": 1, "lines": ["nothing was observed"]}
    if not differs:
        return {"outcome": AS_RECORDED, "exit": 0, "lines": []}
    if all_correct:
        return {"outcome": FIXED, "exit": 1,
                "lines": ["every search now returns the correct rows: the two filters "
                          "are combined properly"]}
    return {"outcome": DIFFERENT, "exit": 1, "lines": differs}


# ---- LIVE path -------------------------------------------------------------

def _call(base: str, method: str, path: str, token: str, body: dict):
    request = urllib.request.Request(
        base + path, data=json.dumps(body).encode(), method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as error:
        return error.code, None


def observe(base: str) -> list:
    for user, token in USERS:
        status, _ = _call(base, "PUT", "/store/items", token,
                          {"namespace": NAMESPACE, "key": f"{user}-1",
                           "value": {"kind": "note", "text": f"note of {user}"}})
        if not 200 <= status < 300:
            raise RuntimeError(f"could not store the item of {user}: HTTP {status}")
    observations = []
    for (user, token), (other, _) in zip(USERS, reversed(USERS)):
        for name, client_filter in cases(user, other):
            body = {"namespace_prefix": NAMESPACE, "limit": 20}
            if client_filter is not None:
                body["filter"] = client_filter
            status, out = _call(base, "POST", "/store/items/search", token, body)
            items = out.get("items", []) if isinstance(out, dict) else []
            observations.append({
                "user": user, "case": name, "status": status, "own_key": f"{user}-1",
                "keys": [item.get("key") for item in items],
                "owners": [(item.get("value") or {}).get("owner") for item in items]})
    return observations


def main() -> int:
    langgraph_bin = os.environ.get("LANGGRAPH_BIN")
    scratch = os.environ.get("ST_GATE_SCRATCH")
    if not langgraph_bin or not os.path.exists(langgraph_bin):
        print("REFUSING: LANGGRAPH_BIN is not set or does not exist", file=sys.stderr)
        return 2
    if not scratch or not os.path.isdir(scratch):
        print("REFUSING: ST_GATE_SCRATCH is not set or is not a directory", file=sys.stderr)
        return 2
    port = int(os.environ.get("ST_GATE_PORT_BASE", "4658"))
    versions = gate._server_versions(langgraph_bin)
    try:
        with gate.serve(MODE, port, langgraph_bin, scratch) as (base, _log):
            observations = observe(base)
    except Exception as exc:
        print(f"could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    result = classify(observations)
    print(" ".join(f"{name}={version}" for name, version in versions.items()))
    for seen in observations:
        print(f"[{seen['user']}] {seen['case']}: HTTP {seen['status']}, keys {seen['keys']}")
    for line in result["lines"]:
        print(f"DIFFERENT: {line}")
    out = os.path.join(scratch, "langgraph-issue-9342.json")
    with open(out, "w") as handle:
        json.dump({"issue": "langgraph#9342", "versions": versions,
                   "observations": observations, "result": result}, handle, indent=2)
    print(f"saved: {out}")
    print("RESULT " + result["outcome"])
    return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
