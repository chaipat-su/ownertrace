"""The README and the diagrams show what the tool really does with the example."""

from __future__ import annotations

import csv
import importlib.util
from pathlib import Path

import pytest

from ownertrace.cli import main

ROOT = Path(__file__).resolve().parents[2]


def test_the_readme_shows_the_real_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    example = ["scan", str(ROOT / "examples/orders")]
    routes = ["--routes", str(ROOT / "examples/orders-routes.json")]
    assert main([*example, *routes, "--html", "report.html"]) == 0
    shown = capsys.readouterr().out
    assert f"```text\n{shown}```" in (ROOT / "README.md").read_text(encoding="utf-8")

    assert main([*example, *routes, "--csv", "report.csv"]) == 0
    with Path("report.csv").open(encoding="utf-8-sig", newline="") as file:
        rows = {(r["method"], r["path"]): r for r in csv.DictReader(file)}
    found = {key: (r["auth_status"], r["ownership_check"]) for key, r in rows.items()}
    assert found == {
        ("GET", "/orders/{id}"): ("AUTHENTICATED", "NOT_FOUND"),
        ("DELETE", "/orders/{id}"): ("AUTHENTICATED", "FOUND"),
        # The rule for ADMIN comes too late, as the README and docs/method.md say.
        ("GET", "/orders/export"): ("AUTHENTICATED", "NOT_APPLICABLE"),
        ("GET", "/products"): ("PUBLIC", "NOT_APPLICABLE"),
        ("POST", "/refunds/{orderId}"): ("ROLE_BASED", "NOT_FOUND"),
        ("POST", "/invoices/{invoiceId}/send"): ("AUTHENTICATED", "UNKNOWN"),
    }
    assert "SecurityConfig.java:17 " in rows["GET", "/orders/export"]["auth_source"]


def test_the_diagrams_match_the_example() -> None:
    folder = ROOT / "docs/diagrams"
    spec = importlib.util.spec_from_file_location("draw", folder / "draw.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name, text in module.drawings().items():
        stored = (folder / name).read_text(encoding="utf-8")
        assert stored == text, f"run docs/diagrams/draw.py, {name} is out of date"
