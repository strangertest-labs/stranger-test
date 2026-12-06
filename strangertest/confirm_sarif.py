"""SARIF 2.1.0 renderer for the ``confirm`` subcommand (the two-identity tests).

Stdlib only. Mirrors the scan SARIF envelope in ``strangertest/scan/report.py``
so a ``confirm`` LEAK can be uploaded to GitHub code scanning the same way a
scan finding can.

A confirm report is one verdict for one test, optionally broken into per-path
outcomes (``paths``). We emit one SARIF result per path plus one for the overall
verdict; a report with no paths emits a single result for the verdict.

No renderer ever emits a raw token. ``report.to_dict()`` already excludes the
``--token-a``/``--token-b`` values and any Authorization header, and this module
adds nothing that would carry one.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

__all__ = ["confirm_sarif"]

_INFORMATION_URI = "https://github.com/strangertest-labs/stranger-test"


def _level(verdict: str) -> str:
    """Map a confirm verdict/outcome to a SARIF result level."""
    if verdict == "LEAK":
        return "error"
    if verdict == "OBSERVATION":
        return "warning"
    if verdict in ("INCONCLUSIVE", "NOT_EXERCISED"):
        return "note"
    if verdict in ("OK", "NOT_RUN"):
        return "none"
    return "note"


def confirm_sarif(report: Any, *, version: str = "0.0.1") -> str:
    """Render a confirm ``report`` as a SARIF 2.1.0 log string.

    ``report`` is any confirm report with a ``to_dict()`` (agent-memory,
    state-handle, confused-deputy, subscriptions, tasks-idor, ...). The envelope
    is identical to the scan renderer's.
    """
    d = report.to_dict()
    probe = d.get("probe", "confirm")
    url = d.get("target", "")
    location = {
        "physicalLocation": {
            "artifactLocation": {"uri": url or "stranger-test://confirm"}
        }
    }

    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    paths = d.get("paths")
    if isinstance(paths, list) and paths:
        for path in paths:
            name = path.get("name", "")
            outcome = path.get("outcome", "")
            rule_id = f"{probe}.{name}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": rule_id.replace("-", "_"),
                    "shortDescription": {"text": name},
                    "properties": {"outcome": outcome},
                }
            message = path.get("what", "") or ""
            note = path.get("note")
            if note:
                message = f"{message}\nNote: {note}"
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _level(outcome),
                    "message": {"text": message},
                    "locations": [location],
                    "properties": {"outcome": outcome},
                }
            )
        # One result for the overall verdict.
        overall_grade = d.get("grade", "")
        if probe not in rules:
            rules[probe] = {
                "id": probe,
                "name": probe.replace("-", "_"),
                "shortDescription": {"text": probe},
                "properties": {"grade": overall_grade},
            }
        results.append(
            {
                "ruleId": probe,
                "level": _level(overall_grade),
                "message": {"text": d.get("detail", "") or ""},
                "locations": [location],
                "properties": {"grade": overall_grade},
            }
        )
    else:
        overall_grade = d.get("grade", "")
        rules[probe] = {
            "id": probe,
            "name": probe.replace("-", "_"),
            "shortDescription": {"text": probe},
            "properties": {"grade": overall_grade},
        }
        results.append(
            {
                "ruleId": probe,
                "level": _level(overall_grade),
                "message": {"text": d.get("detail", "") or ""},
                "locations": [location],
                "properties": {"grade": overall_grade},
            }
        )

    log = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "stranger-test",
                        "informationUri": _INFORMATION_URI,
                        "version": version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)
