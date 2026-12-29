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
:root{color-scheme:light dark;--bg:#fff;--ink:#1a1a1a;--mute:#595959;--line:#d0d0d0;--code:#f6f6f6;
--hit:#ffe45c;--on-hit:#1a1a1a;--red:#b3140b;--amber:#7d4a00;--green:#1c6334;--link:#0b4f9e}
@media (prefers-color-scheme:dark){:root{--bg:#171717;--ink:#ececec;--mute:#b0b0b0;--line:#444;
--code:#202020;--hit:#e8c93a;--red:#ff9a8f;--amber:#f3bd6b;--green:#86d3a0;--link:#8fc1ff}}
*{box-sizing:border-box}
html{scroll-padding-top:12px}
body{font:16px/1.5 system-ui,sans-serif;margin:0;background:var(--bg);color:var(--ink)}
a{color:var(--link)}
h1{font-size:26px;line-height:1.25;margin:0 0 6px}
h2{font-size:20px;line-height:1.3;margin:0}
p{margin:4px 0 12px}
.mute{color:var(--mute)}
code,pre,h3,.at{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header,main,aside{padding:20px 16px}
header{border-bottom:1px solid var(--line)}
header p{max-width:70ch;margin-bottom:0}
input{font:inherit;width:100%;padding:8px 10px;border:1px solid var(--mute);border-radius:0;
background:var(--bg);color:inherit}
aside ol{list-style:none;margin:0;padding:0}
aside>nav>ol>li{border-bottom:1px solid var(--line);padding:7px 0}
aside .to{display:flex;gap:10px;color:inherit;text-decoration:none}
aside .to:hover span,aside .at:hover{text-decoration:underline}
aside .to b{min-width:2.2em;font-variant-numeric:tabular-nums}
aside li ol{display:none}
section{margin:0 0 44px}
section>p{color:var(--mute);max-width:70ch}
article{border-top:1px solid var(--line);padding:18px 0 22px}
h3{font-size:17px;line-height:1.4;font-weight:400;margin:0 0 8px;overflow-wrap:anywhere}
h3 b{display:inline-block;min-width:4em;margin-right:.5em}
dl{margin:0 0 12px;display:grid;grid-template-columns:6.5em 1fr;gap:3px 12px}
dt{color:var(--mute)}dd{margin:0;min-width:0;overflow-wrap:anywhere}
dd p{margin:0}
.red,.amber,.green{font-weight:600}
.red{color:var(--red)}.amber{color:var(--amber)}.green{color:var(--green)}
summary{cursor:pointer;color:var(--link);padding:6px 0;width:fit-content}
figure{margin:12px 0 0}
figcaption{margin-bottom:5px;overflow-wrap:anywhere}
figcaption .at{color:var(--mute);font-size:14px}
pre{margin:0;padding:7px 0;background:var(--code);overflow-x:auto;font-size:14px;line-height:1.55;
tab-size:4}
pre span{display:block;padding:0 12px;min-width:max-content}
pre i{font-style:normal;color:var(--mute);user-select:none;-webkit-user-select:none}
pre .hit,pre .hit i{background:var(--hit);color:var(--on-hit)}
@media (max-width:600px){pre{font-size:13px}dl{grid-template-columns:5.6em 1fr}
pre span{min-width:0;white-space:pre-wrap;overflow-wrap:anywhere}}
@media (min-width:1000px){
header{padding:24px 32px}
.page{display:grid;grid-template-columns:340px minmax(0,1fr)}
aside{position:sticky;top:0;height:100vh;overflow-y:auto;border-right:1px solid var(--line);
padding:20px 16px 40px 32px}
main{padding:24px 40px 80px;max-width:1000px}
aside li ol{display:block;margin:4px 0 4px calc(2.2em + 10px)}
aside .at{display:block;font-size:13px;line-height:1.35;padding:3px 0;color:var(--mute);
text-decoration:none;overflow-wrap:anywhere}}
@media print{aside{display:none}.page{display:block}h2,h3,section>p,figcaption{break-after:avoid}
figure{break-inside:avoid}pre .hit{print-color-adjust:exact;-webkit-print-color-adjust:exact}
pre span{min-width:0;white-space:pre-wrap}}
[hidden]{display:none!important}
"""

_SCRIPT = """
(function(){
var q=document.getElementById('q'),n=document.getElementById('n');
var rows=[].slice.call(document.querySelectorAll('article'));
var groups=[].slice.call(document.querySelectorAll('section[data-g]'));
function each(list,f){[].forEach.call(list,f);}
// Lines around the evidence are left out, or a search would match its neighbours.
var texts=rows.map(function(r){var t='';each(r.querySelectorAll('h3,dl,.at,.hit'),function(e){
t+=e.textContent+'\\n';});return t.toLowerCase();});
q.addEventListener('input',function(){var t=q.value.toLowerCase(),c=0;
rows.forEach(function(r,i){var ok=!t||texts[i].indexOf(t)>=0;
r.hidden=!ok;if(ok)c++;
each(document.querySelectorAll('a[href="#'+r.id+'"]'),function(a){a.parentNode.hidden=!ok;});});
groups.forEach(function(g){g.hidden=!g.querySelector('article:not([hidden])');
var d=g.querySelector('details.group');if(d&&t)d.open=true;
var a=document.querySelector('a[href="#'+g.id+'"]');a.parentNode.hidden=g.hidden;
a.firstChild.textContent=g.querySelectorAll('article:not([hidden])').length;});
n.textContent=c;});
function reveal(id){var e=id&&document.getElementById(id);if(!e)return;
var d=e.closest('details.group')||e.querySelector('details.group');
if(d&&!d.open){d.open=true;e.scrollIntoView();}}
each(document.querySelectorAll('aside a'),function(a){a.addEventListener('click',function(){
reveal(a.hash.slice(1));});});
reveal(location.hash.slice(1));
})();
"""

_ACCESS = {
    AuthStatus.PUBLIC: ("Open to everyone", ""),
    AuthStatus.AUTHENTICATED: ("Any logged-in user", ""),
    AuthStatus.ROLE_BASED: ("Needs a role", ""),
    AuthStatus.DENIED: ("Always refused", ""),
    AuthStatus.NO_CHECK_FOUND: ("No check found", "red"),
    AuthStatus.UNKNOWN: ("Unclear", "amber"),
}
_OWNERSHIP = {
    OwnershipStatus.FOUND: ("Compared with the current user", "green"),
    OwnershipStatus.NOT_FOUND: ("No comparison with the current user found", "red"),
    OwnershipStatus.UNKNOWN: ("Unclear", "amber"),
}
# What the code of an ownership result shows.
_SHOWS = {
    "check": "The object is compared with the current user here.",
    "use": "The ID is used here, without a comparison with the current user.",
    "unclear": "The analysis stopped here. Read on by hand.",
}
# Key, title, explanation, whether the group starts open.
_GROUPS = (
    (
        "first",
        "Review first",
        "A user without a special role can send the ID, and no ownership check was found.",
        True,
    ),
    (
        "role",
        "Role, but no ownership check",
        "A role is needed. Check whether that role may touch every object.",
        True,
    ),
    (
        "partly",
        "Main object checked, other IDs not",
        "The object in the path is compared with the user. Other IDs of the request are not.",
        True,
    ),
    ("open", "No access check", "No login or role check was found.", True),
    (
        "unclear",
        "Read by hand",
        "Part of the code could not be followed. Each entry says which part.",
        True,
    ),
    (
        "found",
        "Ownership check found",
        "A comparison with the user exists. It can still be wrong or incomplete.",
        False,
    ),
    ("none", "No object ID", "The request names no object that could be swapped.", False),
    ("skipped", "Not analyzed", "The framework is not supported yet.", False),
)
_MAX_SNIPPETS = 4


def render(result: Result, snippet: Snippet | None = None) -> str:
    policy = f"default-src 'none'; style-src '{_hash(_STYLE)}'; script-src '{_hash(_SCRIPT)}'"
    grouped: dict[str, list[Row]] = {key: [] for key, *_ in _GROUPS}
    for row in result.rows:
        grouped[_group(row)].append(row)
    index, sections, number = [], [], 0
    for key, title, about, opened in _GROUPS:
        rows = grouped[key]
        if not rows:
            continue
        entries, cards = [], []
        for row in rows:
            number += 1
            name = f"{_text(row.method)} {_text(row.path)}"
            entries.append(f'<li><a class="at" href="#e{number}">{name}</a></li>')
            cards.append(_card(row, f"e{number}", snippet))
        index.append(
            f'<li><a class="to" href="#{key}"><b>{len(rows)}</b><span>{title}</span></a>'
            f"<ol>{''.join(entries)}</ol></li>"
        )
        shown = "\n".join(cards)
        if not opened:
            shown = (
                f'<details class="group"><summary>{_count(len(rows))}</summary>{shown}</details>'
            )
        sections.append(
            f'<section id="{key}" data-g><h2>{title}</h2><p>{about}</p>{shown}</section>'
        )
    review = sum(len(grouped[key]) for key, _, _, opened in _GROUPS if opened)
    total = len(result.rows)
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
<header>
<h1>{review} of {_count(total)} to review</h1>
<p>The most urgent ones come first. An entry here is a place to look at, not a vulnerability.
The marked line in each piece of code is the evidence.</p>
</header>
<div class="page">
<aside>
<input id="q" type="search" placeholder="Path, handler, role or code" aria-label="Search">
<p class="mute"><span id="n">{total}</span> of {total} shown</p>
<nav><ol>{"".join(index)}</ol></nav>
</aside>
<main>
{body}
{_coverage(result)}
</main>
</div>
<script>{_SCRIPT}</script>
</body>
</html>
"""


def _count(number: int) -> str:
    return f"{number} endpoint" if number == 1 else f"{number} endpoints"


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


def _card(row: Row, anchor: str, snippet: Snippet | None) -> str:
    head = f'<article id="{anchor}"><h3><b>{_text(row.method)}</b>{_text(row.path)}</h3>'
    if row.framework not in SUPPORTED:
        return f"{head}</article>"
    label, colour = _ACCESS[row.auth_status]
    access = _status(label, colour)
    if row.roles:
        access += f" <code>{_text(row.roles)}</code>"
    facts = [("Access", access)]
    ids = ", ".join(f"<code>{_text(p.name)}</code> ({_text(p.source)})" for p in row.id_params)
    if ids:
        facts.append(("Object ID", ids))
    if row.ownership in _OWNERSHIP:
        facts.append(("Ownership", _status(*_OWNERSHIP[row.ownership])))
    reasons = [r for r in row.reasons if not _repeats(row, r)]
    if reasons:
        facts.append(("Why", "".join(f"<p>{_text(r)}</p>" for r in reasons)))
    if row.handler:
        facts.append(("Handler", f"<code>{_text(row.handler)}</code>"))
    if row.file:
        facts.append(("File", f"<code>{_text(row.file)}:{row.line}</code>"))
    listed = "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in facts)
    code = [(_SHOWS.get(e.shows, "Related code."), e) for e in row.ownership_evidence]
    code += [("This rule decides who gets in.", e) for e in row.auth_evidence]
    # The most telling line is visible at once, the rest is one tap away.
    first = _figure(*code[0], snippet) if code else ""
    code = code[1:]
    figures = "".join(_figure(label, e, snippet) for label, e in code[:_MAX_SNIPPETS])
    if len(code) > _MAX_SNIPPETS:
        figures += "<p class='mute'>Also: " + ", ".join(
            f"<code>{_text(e.file)}:{e.line}</code>" for _, e in code[_MAX_SNIPPETS:]
        )
        figures += "</p>"
    places = "1 more place" if len(code) == 1 else f"{len(code)} more places"
    evidence = f"<details><summary>{places} in the code</summary>{figures}</details>"
    return f"{head}<dl>{listed}</dl>{first}{evidence if code else ''}</article>"


def _repeats(row: Row, reason: str) -> bool:
    """The reason says about every ID what the ownership line already says."""
    listed = ", ".join(p.label if p.source == "body" else p.name for p in row.id_params)
    return (
        row.ownership is OwnershipStatus.NOT_FOUND
        and reason == f"{listed}: no comparison with the current user found"
    )


def _status(label: str, colour: str) -> str:
    return f'<span class="{colour}">{label}</span>' if colour else label


def _figure(label: str, evidence: Evidence, snippet: Snippet | None) -> str:
    lines = snippet(evidence.file, evidence.line) if snippet else []
    lines = lines or [(evidence.line, evidence.text)]
    # Remove the indentation that all lines share.
    margin = min((len(t) - len(t.lstrip()) for _, t in lines if t.strip()), default=0)
    width, mark = len(str(lines[-1][0])), ' class="hit"'
    code = "".join(
        f"<span{mark if n == evidence.line else ''}><i>{n:>{width}}  </i>{_text(text[margin:])}"
        "</span>"
        for n, text in lines
    )
    return (
        f'<figure><figcaption>{label}<br><span class="at">{_text(evidence.file)}:{evidence.line}'
        f"</span></figcaption><pre>{code}</pre></figure>"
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
