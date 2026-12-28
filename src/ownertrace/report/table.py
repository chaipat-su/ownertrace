"""The columns shared by every report."""

from __future__ import annotations

from typing import Any

from ownertrace import __version__
from ownertrace.core.model import Evidence, Result, Row

COLUMNS = (
    "method",
    "path",
    "handler",
    "auth_status",
    "roles",
    "auth_source",
    "object_id_params",
    "ownership_check",
    "review_reason",
    "file",
    "line",
)


def cells(row: Row) -> dict[str, str]:
    """One matrix line as text."""
    reasons = list(row.reasons)
    if row.ownership_evidence:
        places = "; ".join(str(e) for e in row.ownership_evidence)
        reasons.append(f"ownership evidence: {places}")
    return {
        "method": row.method,
        "path": row.path,
        "handler": row.handler,
        "auth_status": row.auth_status.value,
        "roles": row.roles,
        "auth_source": "; ".join(str(e) for e in row.auth_evidence),
        "object_id_params": ", ".join(p.label for p in row.id_params),
        "ownership_check": row.ownership.value,
        "review_reason": "; ".join(reasons),
        "file": row.file,
        "line": str(row.line) if row.line else "",
    }


def document(result: Result) -> dict[str, Any]:
    """The JSON report. Evidence stays structured here, unlike in the CSV."""
    return {
        "tool": {"name": "ownertrace", "version": __version__},
        "config": result.declared,
        "endpoints": [_endpoint(row) for row in result.rows],
        "coverage": {
            "parsed_files": result.parsed_files,
            "partially_parsed": [
                {"file": path, "lines": [{"start": r.start, "end": r.end} for r in ranges]}
                for path, ranges in result.partially_parsed
            ],
            "skipped": [{"path": s.path, "reason": s.reason} for s in result.skipped],
            "notes": result.notes,
        },
    }


def _endpoint(row: Row) -> dict[str, Any]:
    return {
        "method": row.method,
        "path": row.path,
        "handler": row.handler,
        "framework": row.framework,
        "auth_status": row.auth_status.value,
        "roles": row.roles,
        "auth_source": [_place(e) for e in row.auth_evidence],
        "object_id_params": [
            {"in": p.source, "name": p.name, "checked": p in row.checked_params}
            for p in row.id_params
        ],
        "ownership_check": row.ownership.value,
        "ownership_source": [_place(e) for e in row.ownership_evidence],
        "review_reason": row.reasons,
        "file": row.file,
        "line": row.line or None,
    }


def _place(evidence: Evidence) -> dict[str, Any]:
    return {"file": evidence.file, "line": evidence.line, "text": evidence.text}
