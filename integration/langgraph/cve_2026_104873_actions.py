"""Reproduction: CVE-2026-104873 (GHSA-fvww-7h3r-vfhp), langgraph-sdk ignored the
``actions=`` argument of the resource decorators. Affected 0.1.45 to 0.4.3;
fixed in 0.4.4. Not our finding: the advisory credits its reporter.

On an affected SDK, ``@auth.on.threads(actions=["create"])`` registers its
handler for EVERY thread action. An app that pairs a permissive create-only
handler with a stricter global ``@auth.on`` fallback then answers thread reads
and searches with the permissive handler, and the fallback never runs.

This starts ``langgraph dev`` on 127.0.0.1 with the sample app in ``app/`` in
``ST_SPIKE_MODE=actions`` (exactly that pairing), runs
``strangertest.agent_memory`` as two identities, and always stops the server.
Run it in a SEPARATE environment per SDK version:

    pip install "langgraph-cli[inmem]" "langgraph-sdk==0.4.3"  -> exits 7 (cross-user read)
    pip install "langgraph-cli[inmem]" "langgraph-sdk==0.4.4"  -> exits 0 (isolated)

Required:
  LANGGRAPH_BIN       path to the ``langgraph`` CLI of that environment
  ST_GATE_SCRATCH     an existing directory for the server log and the saved result
Optional:
  ST_GATE_PORT_BASE   a loopback port in 4600-4699 (default 4655)

Exit: 0 isolated; 7 cross-user read; 1 the result does not fit the SDK version
(see ``expected_grade``); 2 could not run.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import startup_warning_gate as gate  # noqa: E402  (same server harness)

MODE = "actions"
FIRST_AFFECTED = (0, 1, 45)
FIXED_IN = (0, 4, 4)
THREAD_PATHS = ("thread_get", "thread_state", "thread_history", "thread_search",
                "thread_search_metadata", "thread_search_status", "thread_search_page")


# ---- pure core (unit tested) ----------------------------------------------

def version_key(version: str) -> tuple:
    """``"0.4.3"`` -> ``(0, 4, 3)``. Stops at the first part that is not a number."""
    key = []
    for part in (version or "").split("."):
        digits = ""
        for char in part:
            if not char.isdigit():
                break
            digits += char
        if not digits:
            break
        key.append(int(digits))
        if digits != part:
            break
    return tuple(key)


def expected_grade(sdk_version: str):
    """``"LEAK"`` for an affected SDK, ``"OK"`` otherwise, ``None`` if unknown."""
    key = version_key(sdk_version)
    if not key:
        return None
    return "LEAK" if FIRST_AFFECTED <= key < FIXED_IN else "OK"


def thread_leaks(leaked: list) -> list:
    """The leaked paths that are thread reads, the ones this CVE opens."""
    return [name for name in leaked if name in THREAD_PATHS]


def verdict(sdk_version: str, grade: str, leaked: list) -> dict:
    """Compare one run with what the SDK version predicts. Returns ``{"exit", "line"}``."""
    want = expected_grade(sdk_version)
    on_threads = thread_leaks(leaked)
    if grade == "LEAK":
        line = "CROSS-USER READ on " + ", ".join(leaked)
        if want == "LEAK" and on_threads:
            return {"exit": 7, "line": line + " (expected on this SDK)"}
        return {"exit": 1, "line": line + f" (NOT expected on langgraph-sdk {sdk_version})"}
    if grade == "OK":
        if want == "LEAK":
            return {"exit": 1, "line": f"ISOLATED, but langgraph-sdk {sdk_version} is in the "
                                       "affected range: the reproduction did not reproduce"}
        return {"exit": 0, "line": "ISOLATED: the create-only handler did not answer reads"}
    return {"exit": 2, "line": f"could not grade: {grade}"}


# ---- LIVE path -------------------------------------------------------------

def main() -> int:
    langgraph_bin = os.environ.get("LANGGRAPH_BIN")
    scratch = os.environ.get("ST_GATE_SCRATCH")
    if not langgraph_bin or not os.path.exists(langgraph_bin):
        print("REFUSING: LANGGRAPH_BIN is not set or does not exist", file=sys.stderr)
        return 2
    if not scratch or not os.path.isdir(scratch):
        print("REFUSING: ST_GATE_SCRATCH is not set or is not a directory", file=sys.stderr)
        return 2
    port = int(os.environ.get("ST_GATE_PORT_BASE", "4655"))
    versions = gate._server_versions(langgraph_bin)
    sdk = versions.get("langgraph-sdk", "")
    try:
        got = gate.run_mode(MODE, port, langgraph_bin, scratch)
    except Exception as exc:
        print(f"could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    result = verdict(sdk, got["grade"], got["leaked"])
    print(" ".join(f"{name}={version}" for name, version in versions.items()))
    print(f"startup warning {'FIRED' if got['warning']['fired'] else 'not fired'}")
    print(result["line"])
    out = os.path.join(scratch, "langgraph-cve-2026-104873.json")
    with open(out, "w") as handle:
        json.dump({"cve": "CVE-2026-104873", "versions": versions, "result": got,
                   "expected_grade": expected_grade(sdk), "exit": result["exit"]},
                  handle, indent=2)
    print(f"saved: {out}")
    return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
