"""Draw the diagrams of the documentation from the code in examples/orders.

Run "python docs/diagrams/draw.py" after changing the example. The code and the line numbers in
the drawings are read from the files, and a test compares the result with the stored SVG files.
"""

from __future__ import annotations

import re
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = HERE.parents[1] / "examples/orders/src/main/java/shop"

MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace"
SANS = "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"
LIGHT = {
    "ink": "#1f2328",
    "mute": "#59636e",
    "line": "#818b98",
    "code": "#f6f8fa",
    "hit": "#ffe45c",
    "on": "#1a1a1a",
    "bad": "#b3140b",
    "good": "#1c6334",
}
DARK = {
    "ink": "#f0f6fc",
    "mute": "#a5adb8",
    "line": "#7d8590",
    "code": "#161b22",
    "hit": "#e8c93a",
    "on": "#1a1a1a",
    "bad": "#ff9a8f",
    "good": "#86d3a0",
}
SIZE = 12.5
CHAR = 7.5  # Width of one character. textLength keeps it the same with every font.
STEP = 21


class Drawing:
    def __init__(self, width: int, height: int, title: str, colours: dict[str, str]) -> None:
        self.colours = colours
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img">',
            f"<title>{escape(title)}</title>",
        ]

    def mono(self, x: float, y: float, text: str, colour: str = "ink", bold: bool = False) -> None:
        body = text.lstrip(" ")
        x += (len(text) - len(body)) * CHAR
        if body:
            self.parts.append(
                f'<text x="{x:g}" y="{y:g}" font-family="{MONO}" font-size="{SIZE}" '
                f'fill="{self.colours[colour]}"{BOLD if bold else ""} '
                f'textLength="{len(body) * CHAR:g}" lengthAdjust="spacingAndGlyphs">'
                f"{escape(body, quote=False)}</text>"
            )

    def note(self, x: float, y: float, text: str, colour: str = "ink", bold: bool = False) -> None:
        self.parts.append(
            f'<text x="{x:g}" y="{y:g}" font-family="{SANS}" font-size="13" '
            f'fill="{self.colours[colour]}"{BOLD if bold else ""}>'
            f"{escape(text, quote=False)}</text>"
        )

    def box(self, x: float, y: float, width: float, height: float, colour: str) -> None:
        self.parts.append(
            f'<rect x="{x:g}" y="{y:g}" width="{width:g}" height="{height:g}" '
            f'fill="{self.colours[colour]}"/>'
        )

    def path(self, points: str, dashed: bool = False, arrow: bool = False) -> None:
        dash = ' stroke-dasharray="4 3"' if dashed else ""
        self.parts.append(
            f'<path d="{points}" fill="none" stroke="{self.colours["line"]}" '
            f'stroke-width="1.5"{dash}/>'
        )
        if arrow:  # The path ends with a move to the right at the last height it names.
            x = float(points.rsplit("H", 1)[1])
            y = float(re.findall(r"(?:V|M[\d.]+ )([\d.]+)", points)[-1])
            self.parts.append(
                f'<path d="M{x - 7:g} {y - 4:g}L{x:g} {y:g}L{x - 7:g} {y + 4:g}Z" '
                f'fill="{self.colours["line"]}"/>'
            )

    def dot(self, x: float, y: float, radius: float = 5) -> None:
        self.parts.append(
            f'<circle cx="{x:g}" cy="{y:g}" r="{radius:g}" fill="{self.colours["ink"]}"/>'
        )

    def svg(self) -> str:
        return "\n".join([*self.parts, "</svg>"]) + "\n"


BOLD = ' font-weight="600"'


def _line_of(name: str, text: str) -> int:
    lines = (CODE / name).read_text(encoding="utf-8").splitlines()
    (found,) = [n for n, line in enumerate(lines, 1) if text in line]
    return found


def trace(colours: dict[str, str]) -> str:
    """Two requests, the lines that decide about them, and what the report says."""
    d = Drawing(
        880, 478, "How ownertrace reads GET and DELETE /orders/{id} of the example", colours
    )
    left, right, notes = 48, 662, 694

    def code(name: str, first: int, last: int, top: float, hits: dict[int, bool]) -> dict[int, int]:
        """Draw lines of a file. Returns the vertical middle of each marked line."""
        lines = (CODE / name).read_text(encoding="utf-8").splitlines()[first - 1 : last]
        margin = min(len(t) - len(t.lstrip()) for t in lines if t.strip())
        d.mono(left, top, name, "mute")
        top += 10
        d.box(left, top, right - left, len(lines) * STEP + 8, "code")
        middle = {}
        for i, text in enumerate(lines):
            y, number = top + 4 + i * STEP, first + i
            hit = number in hits
            if hit:
                d.box(left, y, right - left, STEP, "hit")
                middle[number] = round(y + STEP / 2)
            d.mono(left + 8, y + 15, str(number), "on" if hit else "mute")
            d.mono(left + 34, y + 15, text[margin:], "on" if hit else "ink")
        return middle

    rule = _line_of("SecurityConfig.java", '"/orders/**"')
    read = _line_of("OrderController.java", "orders.findById(id)")
    cancel = _line_of("OrderController.java", "findByIdAndOwner")

    d.mono(left, 16, "GET /orders/17", bold=True)
    d.mono(left, 38, "DELETE /orders/17", bold=True)
    d.path("M8 12H42")
    d.path("M24 34H42", dashed=True)
    y_rule = code("SecurityConfig.java", rule - 1, rule + 3, 76, {rule: True})[rule]
    y_read = code("OrderController.java", read - 2, read + 1, 228, {read: True})[read]
    y_cancel = code("OrderController.java", cancel - 2, cancel + 2, 360, {cancel: True})[cancel]
    # GET runs down the outer rail, DELETE down the inner one.
    d.path(f"M8 12V{y_read}H{left}", arrow=True)
    d.path(f"M24 34V{y_cancel}H{left}", dashed=True, arrow=True)
    d.path(f"M8 {y_rule}H{left}", arrow=True)
    d.dot(24, y_rule, 3)

    first = ["The first rule that matches", f"decides. Line {rule + 1} never", "gets a turn."]
    none = ["The id goes straight to the", "database. The user is not", "part of the query."]
    owner = ["Here the query also asks", "for the owner."]
    for y, value, colour, lines in (
        (y_rule, "AUTHENTICATED", "ink", first),
        (y_read, "NOT_FOUND", "bad", none),
        (y_cancel, "FOUND", "good", owner),
    ):
        d.path(f"M{right} {y}H{notes - 6}", arrow=True)
        d.mono(notes, y + 4, value, colour, bold=True)
        for i, text in enumerate(lines):
            d.note(notes, y + 24 + i * 17, text, "mute")
    return d.svg()


def pipeline(colours: dict[str, str]) -> str:
    """Which commit each input of the comparison comes from."""
    d = Drawing(880, 236, "Both commits are scanned, and the two reports are compared", colours)
    main, change = 168, 62
    d.note(8, main + 5, "main", bold=True)
    d.note(8, change + 5, "pull request", bold=True)
    d.path(f"M100 {main}H236")
    d.path(f"M150 {main}C190 {main} 180 {change} 236 {change}")
    for x, y in ((112, main), (236, main), (236, change)):
        d.dot(x, y)
    for y, report in ((main, "before.json"), (change, "after.json")):
        d.path(f"M250 {y}H296", arrow=True)
        d.mono(304, y + 4, "noir + ownertrace scan")
        d.path(f"M480 {y}H526", arrow=True)
        d.mono(534, y + 4, report)
    d.path(f"M236 {main + 12}V210H296", dashed=True, arrow=True)
    d.mono(304, 214, "ownertrace.yml")
    d.note(418, 214, "is used for both scans, so a pull request cannot edit its own rules", "mute")
    middle = (main + change) // 2
    d.path(f"M632 {main}H650V{change}H632")
    d.path(f"M650 {middle}H684", arrow=True)
    d.mono(692, middle + 4, "ownertrace diff", bold=True)
    d.note(692, middle + 24, "lists what became looser", "mute")
    return d.svg()


def drawings() -> dict[str, str]:
    return {
        f"{name}-{theme}.svg": draw(colours)
        for name, draw in (("trace", trace), ("pipeline", pipeline))
        for theme, colours in (("light", LIGHT), ("dark", DARK))
    }


if __name__ == "__main__":
    for file, text in drawings().items():
        (HERE / file).write_text(text, encoding="utf-8", newline="\n")
