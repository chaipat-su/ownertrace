"""One HTML file that works offline, on a phone as well as on a wide screen.

All values are escaped here and the page has no data in scripts. The policy allows only the
one inline script and style, by hash, so markup that slipped through could still not run or
contact another host.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from html import escape

from ownertrace.core.model import SUPPORTED, AuthStatus, Evidence, OwnershipStatus, Result, Row

# Returns the lines around a line of a source file as (number, text), or nothing.
Snippet = Callable[[str, int], list[tuple[int, str]]]

_STYLE = """
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--ink:#16181d;--mute:#505762;--line:#cfd4dc;
--code:#f0f2f5;--hit:#ffe08a;--red:#b42318;--amber:#8a4b00;--green:#17663a;--gray:#4a5160;--on:#fff}
@media (prefers-color-scheme:dark){:root{--bg:#111318;--card:#1c1f26;--ink:#f1f3f7;--mute:#b4bbc8;
--line:#3a404c;--code:#0f1116;--hit:#5c4700;--red:#ff9d94;--amber:#ffc56e;--green:#7fdca2;
--gray:#c3c9d5;--on:#111318}}
*{box-sizing:border-box}
body{font:16px/1.5 system-ui,sans-serif;margin:0 auto;padding:16px;max-width:980px;
background:var(--bg);color:var(--ink)}
h1{font-size:24px;margin:8px 0}h2{font-size:19px;margin:28px 0 2px}p{margin:4px 0 12px}
.mute{color:var(--mute)}
nav{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:16px 0}
nav a{display:block;padding:10px 12px;border-radius:8px;
border:1px solid var(--line);border-left:6px solid var(--gray);
background:var(--card);color:inherit;text-decoration:none}
nav b{display:block;font-size:24px;line-height:1.2}
nav .red{border-left-color:var(--red)}nav .amber{border-left-color:var(--amber)}
nav .green{border-left-color:var(--green)}
input{font:inherit;width:100%;padding:10px 12px;border:1px solid var(--mute);border-radius:8px;
background:var(--card);color:inherit}
article{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;
margin:12px 0}
h3{font:600 17px/1.4 ui-monospace,monospace;margin:0 0 8px;overflow-wrap:anywhere}
.tag{display:inline-block;font:700 14px/1.3 system-ui,sans-serif;padding:3px 9px;border-radius:6px;
color:var(--on);background:var(--gray);margin:0 6px 6px 0}
.tag.red{background:var(--red)}.tag.amber{background:var(--amber)}.tag.green{background:var(--green)}
dl{margin:4px 0 10px;display:grid;grid-template-columns:auto 1fr;gap:2px 12px}
dt{color:var(--mute)}dd{margin:0;overflow-wrap:anywhere}
ul{margin:4px 0 10px;padding-left:20px}
summary{cursor:pointer;font-weight:600;padding:6px 0}
figure{margin:10px 0 0}figcaption{font-size:15px;margin-bottom:4px;overflow-wrap:anywhere}
pre{margin:0;padding:8px 0;background:var(--code);border:1px solid var(--line);border-radius:6px;
overflow-x:auto;font:14px/1.5 ui-monospace,monospace}
pre span{display:block;padding:0 10px;min-width:max-content}
pre .hit{background:var(--hit);font-weight:600}
code{font:14px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
@media (max-width:600px){pre{font-size:13px}
pre span{min-width:0;white-space:pre-wrap;overflow-wrap:anywhere}}
"""

_SCRIPT = """
(function(){
var q=document.getElementById('q'),n=document.getElementById('n');
var cards=[].slice.call(document.querySelectorAll('article'));
var groups=[].slice.call(document.querySelectorAll('section[data-g]'));
q.addEventListener('input',function(){var t=q.value.toLowerCase(),c=0;
cards.forEach(function(r){var ok=!t||r.textContent.toLowerCase().indexOf(t)>=0;
r.hidden=!ok;if(ok)c++;});
groups.forEach(function(g){g.hidden=!g.querySelector('article:not([hidden])');
var d=g.querySelector('details.group');if(d&&t)d.open=true;});
n.textContent=c;});
document.querySelectorAll('nav a').forEach(function(a){a.addEventListener('click',function(){
var g=document.getElementById(a.hash.slice(1)),d=g&&g.querySelector('details.group');
if(d)d.open=true;});});
})();
"""

_ACCESS = {
    AuthStatus.PUBLIC: ("Open to everyone", "amber"),
    AuthStatus.AUTHENTICATED: ("Any logged-in user", "gray"),
    AuthStatus.ROLE_BASED: ("Needs a role", "gray"),
    AuthStatus.DENIED: ("Always refused", "gray"),
    AuthStatus.NO_CHECK_FOUND: ("No access check found", "red"),
    AuthStatus.UNKNOWN: ("Access unclear", "amber"),
}
_OWNERSHIP = {
    OwnershipStatus.FOUND: ("Ownership check found", "green"),
    OwnershipStatus.NOT_FOUND: ("No ownership check found", "red"),
    OwnershipStatus.UNKNOWN: ("Ownership unclear", "amber"),
}
# What the code of an ownership result shows.
_SHOWS = {
    "check": "Compared with the current user here",
    "use": "The ID is used here, and no comparison with the user was found",
    "unclear": "The analysis stopped here, read this part by hand",
}
# Key, title, explanation, colour, whether the group starts open.
_GROUPS = (
    (
        "first",
        "Review first",
        "A user without a special role can send the ID, and no ownership check was found.",
        "red",
        True,
    ),
    (
        "role",
        "Role, but no ownership check",
        "A role is needed. Check whether that role may touch every object.",
        "red",
        True,
    ),
    (
        "partly",
        "Main object checked, other IDs not",
        "The object in the path is compared with the user. Other IDs of the request are not.",
        "amber",
        True,
    ),
    ("open", "No access check", "No login or role check was found.", "red", True),
    (
        "unclear",
        "Read by hand",
        "Part of the code could not be followed. Each entry says which part.",
        "amber",
        True,
    ),
    (
        "found",
        "Ownership check found",
        "A comparison with the user exists. It can still be wrong or incomplete.",
        "green",
        False,
    ),
    ("none", "No object ID", "The request names no object that could be swapped.", "gray", False),
    ("skipped", "Not analyzed", "The framework is not supported yet.", "gray", False),
)
_MAX_SNIPPETS = 4


def render(result: Result, snippet: Snippet | None = None) -> str:
    policy = f"default-src 'none'; style-src '{_hash(_STYLE)}'; script-src '{_hash(_SCRIPT)}'"
    grouped: dict[str, list[Row]] = {key: [] for key, *_ in _GROUPS}
    for row in result.rows:
        grouped[_group(row)].append(row)
    links, sections = [], []
    for key, title, about, colour, opened in _GROUPS:
        rows = grouped[key]
        if not rows:
            continue
        links.append(f'<a class="{colour}" href="#{key}"><b>{len(rows)}</b>{title}</a>')
        cards = "\n".join(_card(r, snippet) for r in rows)
        if not opened:
            cards = f'<details class="group"><summary>Show {len(rows)}</summary>{cards}</details>'
        sections.append(
            f'<section id="{key}" data-g><h2>{title} ({len(rows)})</h2>'
            f'<p class="mute">{about}</p>{cards}</section>'
        )
    body = "\n".join(sections)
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
<h1>Endpoints to review</h1>
<p>Start at the top. This is a list of places to review, not a list of vulnerabilities.
In the code, the highlighted line is the evidence.</p>
<nav>{"".join(links)}</nav>
<input id="q" type="search" placeholder="Search a path, handler, role or code" aria-label="Search">
<p class="mute"><span id="n">{len(result.rows)}</span> of {len(result.rows)} endpoints shown</p>
{body}
{_coverage(result)}
<script>{_SCRIPT}</script>
</body>
</html>
"""


def _group(row: Row) -> str:
    if row.framework not in SUPPORTED:
        return "skipped"
    restricted = row.auth_status in (AuthStatus.ROLE_BASED, AuthStatus.DENIED)
    if row.ownership is OwnershipStatus.NOT_FOUND and row.auth_status is not AuthStatus.UNKNOWN:
        if row.path_checked:
            return "partly"
        return "role" if restricted else "first"
    if row.auth_status is AuthStatus.NO_CHECK_FOUND:
        return "open"
    if OwnershipStatus.UNKNOWN is row.ownership or row.auth_status is AuthStatus.UNKNOWN:
        return "unclear"
    return "found" if row.ownership is OwnershipStatus.FOUND else "none"


def _card(row: Row, snippet: Snippet | None) -> str:
    if row.framework not in SUPPORTED:
        return f"<article><h3>{_text(row.method)} {_text(row.path)}</h3></article>"
    tags = [_ACCESS[row.auth_status]]
    if row.ownership in _OWNERSHIP:
        tags.append(_OWNERSHIP[row.ownership])
    shown = "".join(f'<span class="tag {colour}">{label}</span>' for label, colour in tags)
    ids = ", ".join(f"{p.name} ({p.source})" for p in row.id_params)
    facts = [
        ("Role", row.roles),
        ("Object ID", ids),
        ("Handler", row.handler),
        ("File", f"{row.file}:{row.line}" if row.file else ""),
    ]
    listed = "".join(f"<dt>{k}</dt><dd>{_text(v)}</dd>" for k, v in facts if v)
    reasons = "".join(f"<li>{_text(r)}</li>" for r in row.reasons)
    reasons = f"<ul>{reasons}</ul>" if reasons else ""
    code = [(_SHOWS.get(e.shows, "Related code"), e) for e in row.ownership_evidence]
    code += [("Access rule", e) for e in row.auth_evidence]
    # The most telling line is visible at once, the rest is one tap away.
    first = _figure(*code[0], snippet) if code else ""
    code = code[1:]
    figures = "".join(_figure(label, e, snippet) for label, e in code[:_MAX_SNIPPETS])
    if len(code) > _MAX_SNIPPETS:
        figures += "<p class='mute'>Also: " + ", ".join(
            f"<code>{_text(e.file)}:{e.line}</code>" for _, e in code[_MAX_SNIPPETS:]
        )
        figures += "</p>"
    evidence = f"<details><summary>More evidence ({len(code)})</summary>{figures}</details>"
    return (
        f"<article><h3>{_text(row.method)} {_text(row.path)}</h3>{shown}"
        f"{reasons}<dl>{listed}</dl>{first}{evidence if code else ''}</article>"
    )


def _figure(label: str, evidence: Evidence, snippet: Snippet | None) -> str:
    lines = snippet(evidence.file, evidence.line) if snippet else []
    lines = lines or [(evidence.line, evidence.text)]
    # Remove the indentation that all lines share.
    margin = min((len(t) - len(t.lstrip()) for _, t in lines if t.strip()), default=0)
    width, mark = len(str(lines[-1][0])), ' class="hit"'
    code = "".join(
        f"<span{mark if n == evidence.line else ''}>{n:>{width}}  {_text(text[margin:])}</span>"
        for n, text in lines
    )
    return (
        f"<figure><figcaption><b>{label}</b><br>"
        f"<code>{_text(evidence.file)}:{evidence.line}</code></figcaption><pre>{code}</pre></figure>"
    )


def _coverage(result: Result) -> str:
    items = [f"{result.parsed_files} source files read."]
    items += [f"{n}." for n in result.notes]
    items += [f"Partly unreadable: {path}" for path, _ in result.partially_parsed]
    items += [f"Not read: {s.path} ({s.reason})" for s in result.skipped]
    shown = "".join(f"<li>{_text(i)}</li>" for i in items[:500])
    more = f"<p>and {len(items) - 500} more in the JSON report</p>" if len(items) > 500 else ""
    return f"<h2>What was read</h2><ul>{shown}</ul>{more}"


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
