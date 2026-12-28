"""One HTML file that works offline.

All values are escaped here and the page has no data in scripts. The policy allows only the
one inline script and style, by hash, so markup that slipped through could still not run or
contact another host.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape

from ownertrace import __version__
from ownertrace.core.model import SUPPORTED, AuthStatus, Evidence, OwnershipStatus, Result, Row

_STYLE = """
:root{color-scheme:light dark;--line:#8884;--mute:#777;--bad:#b3261e;--warn:#8a5a00;--ok:#1b6e3c}
@media (prefers-color-scheme:dark){:root{--mute:#aaa;--bad:#ff8a80;--warn:#ffc36b;--ok:#7bd89b}}
body{font:14px/1.45 system-ui,sans-serif;margin:24px}
h1{font-size:20px;margin:0 0 4px}p{margin:4px 0;color:var(--mute);max-width:80ch}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
input,select{font:inherit;padding:4px 8px}input{min-width:260px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:1150px;table-layout:fixed}
th,td{text-align:left;vertical-align:top;overflow-wrap:anywhere}
th,td{padding:6px 8px;border-bottom:1px solid var(--line)}
th{position:sticky;top:0;background:Canvas}
code{font:12px/1.4 ui-monospace,monospace;overflow-wrap:anywhere}
th:nth-child(1),th:nth-child(2){width:18%}th:nth-child(3),th:nth-child(6){width:128px}
th:nth-child(4),th:nth-child(5){width:12%}summary{cursor:pointer;color:var(--mute)}
.b{color:var(--bad);font-weight:600}.w{color:var(--warn);font-weight:600}.o{color:var(--ok);font-weight:600}
ul{margin:0;padding-left:16px}li{margin:0 0 2px}.mute{color:var(--mute)}
"""

_SCRIPT = """
(function(){
var q=document.getElementById('q'),a=document.getElementById('a'),o=document.getElementById('o');
var rows=[].slice.call(document.querySelectorAll('tbody tr')),n=document.getElementById('n');
function run(){var t=q.value.toLowerCase(),c=0;rows.forEach(function(r){
var ok=(!a.value||r.dataset.a===a.value)&&(!o.value||r.dataset.o===o.value)&&
(!t||r.textContent.toLowerCase().indexOf(t)>=0);r.hidden=!ok;if(ok)c++;});n.textContent=c;}
[q,a,o].forEach(function(e){e.addEventListener('input',run);});
})();
"""

_AUTH = {
    AuthStatus.PUBLIC: "w",
    AuthStatus.NO_CHECK_FOUND: "b",
    AuthStatus.UNKNOWN: "w",
}
_OWNERSHIP = {
    OwnershipStatus.FOUND: "o",
    OwnershipStatus.NOT_FOUND: "b",
    OwnershipStatus.UNKNOWN: "w",
}


def render(result: Result) -> str:
    policy = f"default-src 'none'; style-src '{_hash(_STYLE)}'; script-src '{_hash(_SCRIPT)}'"
    rows = "\n".join(_row(r) for r in sorted(result.rows, key=_priority))
    head = "".join(
        f"<th>{h}</th>"
        for h in (
            "Endpoint",
            "Handler",
            "Access",
            "Roles",
            "Object IDs",
            "Ownership check",
            "Evidence and what to review",
        )
    )
    access = _options("Any access", [s.value for s in AuthStatus])
    ownership = _options("Any ownership check", [s.value for s in OwnershipStatus])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ownertrace report</title>
<style>{_STYLE}</style>
</head>
<body>
<h1>Authorization matrix</h1>
<p>ownertrace {escape(__version__)}. This is a list of places to review,
not a list of vulnerabilities. FOUND means that evidence of a check exists, not that every
path is covered.</p>
<div class="bar">
<input id="q" type="search" placeholder="Filter by path, handler or code" aria-label="Filter">
<select id="a" aria-label="Access">{access}</select>
<select id="o" aria-label="Ownership check">{ownership}</select>
<span class="mute"><span id="n">{len(result.rows)}</span> of {len(result.rows)} endpoints</span>
</div>
<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>
{rows}
</tbody></table></div>
{_coverage(result)}
<script>{_SCRIPT}</script>
</body>
</html>
"""


def _priority(row: Row) -> tuple[int, int]:
    """Rows that ordinary users can reach without a visible ownership check come first."""
    ownership = [OwnershipStatus.NOT_FOUND, OwnershipStatus.UNKNOWN, OwnershipStatus.FOUND]
    if row.framework not in SUPPORTED:
        return len(ownership) + 1, 0
    first = ownership.index(row.ownership) if row.ownership in ownership else len(ownership)
    access = [AuthStatus.NO_CHECK_FOUND, AuthStatus.AUTHENTICATED, AuthStatus.PUBLIC]
    access += [AuthStatus.UNKNOWN, AuthStatus.ROLE_BASED, AuthStatus.DENIED]
    return first, access.index(row.auth_status)


def _row(row: Row) -> str:
    ids = ", ".join(p.label for p in row.id_params)
    reasons = "".join(f"<li>{_text(r)}</li>" for r in row.reasons)
    items = [f"<li>access: {_place(e)}</li>" for e in row.auth_evidence]
    items += [f"<li>ownership: {_place(e)}</li>" for e in row.ownership_evidence]
    evidence = (
        f"<details><summary>Evidence ({len(items)})</summary><ul>{''.join(items)}</ul></details>"
    )
    where = f"{row.file}:{row.line}" if row.file else ""
    return (
        f'<tr data-a="{row.auth_status.value}" data-o="{row.ownership.value}">'
        f"<td><b>{_text(row.method)}</b> <code>{_text(row.path)}</code></td>"
        f'<td>{_text(row.handler)}<br><code class="mute">{_text(where)}</code></td>'
        f'<td class="{_AUTH.get(row.auth_status, "")}">{row.auth_status.value}</td>'
        f"<td>{_text(row.roles)}</td><td>{_text(ids)}</td>"
        f'<td class="{_OWNERSHIP.get(row.ownership, "")}">{row.ownership.value}</td>'
        f"<td><ul>{reasons}</ul>{evidence if items else ''}</td></tr>"
    )


def _place(evidence: Evidence) -> str:
    return (
        f"<code>{_text(evidence.file)}:{evidence.line}</code> <code>{_text(evidence.text)}</code>"
    )


def _coverage(result: Result) -> str:
    items = [f"{result.parsed_files} source files read."]
    items += [f"{n}." for n in result.notes]
    items += [f"Partly unreadable: {path}" for path, _ in result.partially_parsed]
    items += [f"Not read: {s.path} ({s.reason})" for s in result.skipped]
    shown = "".join(f"<li>{_text(i)}</li>" for i in items[:500])
    more = f"<p>and {len(items) - 500} more in the JSON report</p>" if len(items) > 500 else ""
    return f"<h2>Coverage</h2><ul>{shown}</ul>{more}"


def _options(label: str, values: list[str]) -> str:
    return f'<option value="">{label}</option>' + "".join(f"<option>{v}</option>" for v in values)


def _text(value: str) -> str:
    """Escape, and make control and bidirectional characters visible."""
    shown = "".join(
        c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode()
        for c in value
    )
    return escape(shown, quote=True)


def _hash(source: str) -> str:
    digest = hashlib.sha256(source.encode()).digest()
    return "sha256-" + base64.b64encode(digest).decode()
