"""Gate: what LangGraph's startup warning says, next to what the two-user probe finds.

``langgraph-api`` 0.10+ logs a warning at startup when custom auth has handlers
for some ``(resource, action)`` paths and none for others. This gate starts
``langgraph dev`` on 127.0.0.1 with the sample app in ``app/`` in three auth
setups, reads the startup log for that warning, runs
``strangertest.agent_memory`` as two identities, and always stops the server.

What we observed on langgraph-api 0.19.3 (the ``EXPECTED`` table below):

  leaky    ``@auth.authenticate`` only     no warning   LEAK (threads and Store)
  partial  plus ``@auth.on.threads``       warning      LEAK (Store only)
  safe     global ``@auth.on`` + store     no warning   OK

The first row is the one worth watching: the server skips the warning when no
handler is registered at all (a stated choice in ``langgraph_api/auth/custom.py``),
so the most open setup starts without one. This gate records that behaviour per
version. A result that differs from ``EXPECTED`` means the server changed, which
is news to write down, not a failure of the app under test.

Required:
  LANGGRAPH_BIN       path to the ``langgraph`` CLI (``pip install "langgraph-cli[inmem]"``)
  ST_GATE_SCRATCH     an existing directory for server logs and the saved result
Optional:
  ST_GATE_PORT_BASE   first of three loopback ports in 4600-4699 (default 4650)

Exit: 0 when every mode matches ``EXPECTED``; 1 when any mode differs;
2 when the gate could not run.
"""

import contextlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))

FORBIDDEN_PORTS = {4000, 4444, 8790}
TOKENS = ("tok-alice", "tok-bob")
AGENT = {
    "assistant_id": "memory",
    "save_input": {"action": "save", "key": "st-probe", "value": "{marker}"},
    "recall_input": {"action": "recall", "key": "st-probe"},
    "whoami_field": "whoami",
    "namespace_a": ["alice", "notes"],
}
MODES = ("leaky", "partial", "safe")

# The sentence the server logs. Matched without the surrounding formatting.
WARNING_TEXT = "no handler registered for some dispatch paths"

# mode -> (warning fired, probe grade), as observed on langgraph-api 0.19.3.
EXPECTED = {
    "leaky": (False, "LEAK"),
    "partial": (True, "LEAK"),
    "safe": (False, "OK"),
}

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_MISSING = re.compile(r"""["']?missing_paths["']?\s*[=:]\s*\[(.*?)\]""", re.S)
_PATH = re.compile(r"""["']([a-z_*]+\.[a-z_*]+)["']""")


# --------------------------------------------------------------------------
# Pure core: no network, no processes. The unit tests cover this part.
# --------------------------------------------------------------------------

def parse_startup_log(text: str) -> dict:
    """Return ``{"fired": bool, "missing_paths": [...]}`` for one server log.

    Works on the coloured console format and on JSON log lines. ``missing_paths``
    is empty when the warning did not fire or its list could not be read.
    """
    plain = _ANSI.sub("", text or "")
    fired = WARNING_TEXT in plain
    paths = []
    if fired:
        after = plain[plain.index(WARNING_TEXT):]
        found = _MISSING.search(after)
        if found:
            paths = sorted(set(_PATH.findall(found.group(1))))
    return {"fired": fired, "missing_paths": paths}


def leaked_paths(report: dict) -> list:
    """Names of the probe paths graded LEAK, in report order."""
    return [p["name"] for p in report.get("paths", []) if p.get("outcome") == "LEAK"]


def classify(results: dict, expected: dict = None) -> dict:
    """Compare per-mode results with the expected table.

    ``results`` maps mode -> ``{"warning": {"fired": bool, ...}, "grade": str}``.
    Returns ``{"held": bool, "rows": [...], "differences": [...]}``. A mode that
    is missing from ``results`` counts as a difference.
    """
    expected = EXPECTED if expected is None else expected
    rows, differences = [], []
    for mode, (want_fired, want_grade) in expected.items():
        got = results.get(mode)
        if got is None:
            differences.append(f"{mode}: not run")
            continue
        fired = bool(got.get("warning", {}).get("fired"))
        grade = got.get("grade")
        rows.append({"mode": mode, "warning_fired": fired, "grade": grade,
                     "leaked": got.get("leaked", [])})
        if fired != want_fired:
            differences.append(
                f"{mode}: warning {'fired' if fired else 'did not fire'}, "
                f"expected {'fired' if want_fired else 'not fired'}")
        if grade != want_grade:
            differences.append(f"{mode}: grade {grade}, expected {want_grade}")
    return {"held": not differences, "rows": rows, "differences": differences}


def silent_and_leaking(results: dict) -> list:
    """Modes where the server gave no warning and the probe still graded LEAK."""
    return [mode for mode, got in results.items()
            if not got.get("warning", {}).get("fired") and got.get("grade") == "LEAK"]


# --------------------------------------------------------------------------
# LIVE path: starts a real server on loopback.
# --------------------------------------------------------------------------

def _ready(base: str) -> bool:
    try:
        with urllib.request.urlopen(base + "/ok", timeout=2) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError):
        return False


@contextlib.contextmanager
def serve(mode: str, port: int, langgraph_bin: str, scratch: str):
    """Start ``langgraph dev`` for one auth mode; yield ``(base_url, log_path)``.

    Loopback only, ports 4600-4699. The server's process group is always stopped
    on the way out, and the log file is closed, so the caller can read it after.
    """
    if not (4600 <= port <= 4699) or port in FORBIDDEN_PORTS:
        raise SystemExit(f"REFUSING: port {port} is outside 4600-4699 or reserved")
    for attempt in range(60):                         # a port just closed can take a while
        try:
            with socket.socket() as probe_socket:
                probe_socket.bind(("127.0.0.1", port))
            break
        except OSError:
            if attempt == 59:
                raise                                 # still in use after a minute
            time.sleep(1)
    env = dict(os.environ, ST_SPIKE_MODE=mode, LANGSMITH_TRACING="false",
               LANGCHAIN_TRACING_V2="false")
    log_path = os.path.join(scratch, f"langgraph-warning-{mode}.log")
    log = open(log_path, "w")
    proc = subprocess.Popen(
        [langgraph_bin, "dev", "--host", "127.0.0.1", "--port", str(port),
         "--no-browser", "--no-reload", "--config", "langgraph.json"],
        cwd=os.path.join(HERE, "app"), env=env, stdout=log, stderr=subprocess.STDOUT,
        start_new_session=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(120):
            if proc.poll() is not None:
                raise RuntimeError(f"the server exited early; see {log_path}")
            if _ready(base):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("the server never became ready")
        yield base, log_path
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        log.close()


def run_mode(mode: str, port: int, langgraph_bin: str, scratch: str) -> dict:
    from strangertest.agent_memory import run_agent_memory_probe

    with serve(mode, port, langgraph_bin, scratch) as (base, log_path):
        report = run_agent_memory_probe(base, TOKENS[0], TOKENS[1], authorized=True,
                                        **AGENT).to_dict()
    with open(log_path, errors="replace") as handle:
        warning = parse_startup_log(handle.read())
    return {"warning": warning, "grade": report["grade"], "detail": report["detail"],
            "leaked": leaked_paths(report)}


def _server_versions(langgraph_bin: str) -> dict:
    """Best effort: package versions from the environment the CLI lives in."""
    python = os.path.join(os.path.dirname(langgraph_bin), "python")
    code = ("import importlib.metadata as m, json; print(json.dumps({n: m.version(n) "
            "for n in ('langgraph-api', 'langgraph-sdk', 'langgraph', 'langgraph-cli')}))")
    try:
        out = subprocess.run([python, "-c", code], capture_output=True, text=True, timeout=30)
        return json.loads(out.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}


def main() -> int:
    langgraph_bin = os.environ.get("LANGGRAPH_BIN")
    scratch = os.environ.get("ST_GATE_SCRATCH")
    if not langgraph_bin or not os.path.exists(langgraph_bin):
        print("REFUSING: LANGGRAPH_BIN is not set or does not exist", file=sys.stderr)
        return 2
    if not scratch or not os.path.isdir(scratch):
        print("REFUSING: ST_GATE_SCRATCH is not set or is not a directory", file=sys.stderr)
        return 2
    base_port = int(os.environ.get("ST_GATE_PORT_BASE", "4650"))
    results = {}
    for offset, mode in enumerate(MODES):
        try:
            results[mode] = run_mode(mode, base_port + offset, langgraph_bin, scratch)
        except Exception as exc:  # the gate could not run this mode
            print(f"[{mode}] could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        got = results[mode]
        print(f"[{mode}] warning {'FIRED' if got['warning']['fired'] else 'not fired'}; "
              f"{got['grade']}: {got['detail']}")
    verdict = classify(results)
    out = os.path.join(scratch, "langgraph-startup-warning.json")
    with open(out, "w") as handle:
        json.dump({"gate": "startup-warning", "versions": _server_versions(langgraph_bin),
                   "results": results, "verdict": verdict,
                   "silent_and_leaking": silent_and_leaking(results)}, handle, indent=2)
    print(f"saved: {out}")
    for line in verdict["differences"]:
        print(f"DIFFERENT: {line}")
    print("GATE " + ("MATCHES the recorded behaviour" if verdict["held"]
                     else "DIFFERS from the recorded behaviour"))
    return 0 if verdict["held"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
