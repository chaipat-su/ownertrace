"""CSV that a spreadsheet can open without running anything from the scanned code."""

from __future__ import annotations

import csv
import io

from ownertrace.core.model import Result
from ownertrace.report.table import COLUMNS, cells

# https://owasp.org/www-community/attacks/CSV_Injection
_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠")


def render(result: Result) -> str:
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for row in result.rows:
        values = cells(row)
        writer.writerow([_safe(values[c]) for c in COLUMNS])
    return out.getvalue()


def _safe(value: str) -> str:
    # Some readers split on the separator and ignore quotes, so control characters go too.
    value = "".join(c if c.isprintable() else " " for c in value)
    return "'" + value if value.lstrip().startswith(_FORMULA) else value
