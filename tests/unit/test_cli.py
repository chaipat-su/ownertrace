import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from ownertrace.cli import main

FIXTURES = Path(__file__).parent.parent / "fixtures/java"

# Aborts the process on any network or file-writing event, and on any subprocess other than
# the parser worker, whoever raises it. The worker process itself is not covered.
GUARD = """
import os, sys
sys.dont_write_bytecode = True
def guard(event, args):
    blocked = event.startswith(("socket.", "subprocess.", "os.exec", "os.posix_spawn", "os.system"))
    # Python 3.13 can start the worker through posix_spawn, which has an event of its own.
    if event in ("subprocess.Popen", "os.posix_spawn"):
        # On Windows the command is one string.
        words = args[1].split(" ") if isinstance(args[1], str) else list(args[1])
        blocked = words[-3:] != ["-I", "-m", "ownertrace.lang.worker"]
    # Integer paths are already-open pipes; the null device is the worker's stderr.
    if event == "open" and isinstance(args[0], (str, bytes)) and args[0] != os.devnull:
        writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT
        allowed = os.environ.get("REPORT_DIR")
        inside = allowed and str(args[0]).startswith(allowed)
        blocked = isinstance(args[2], int) and bool(args[2] & writes) and not inside
    if blocked:
        sys.stderr.write(f"BLOCKED {event}\\n")
        sys.stderr.flush()
        os._exit(99)
sys.addaudithook(guard)
"""


def guarded(code: str, *args: str, reports: str = "") -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-c", GUARD + code, *args]
    env = {**os.environ, "REPORT_DIR": reports}
    return subprocess.run(command, capture_output=True, text=True, timeout=60, env=env)


def test_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(FIXTURES)]) == 0
    assert capsys.readouterr().out == (
        "Parsed: 1\nPartially parsed: 1\n  Broken.java:4-4\nSkipped: 0\n"
    )


def test_json_output_reports_skipped_files(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(FIXTURES), "--json", "--max-file-bytes", "100"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["parsed_files"] == 0
    assert result["partially_parsed"] == [
        {"file": "Broken.java", "lines": [{"start": 4, "end": 4}]}
    ]
    assert result["skipped"] == [{"path": "OrderController.java", "reason": "file_too_large"}]


def test_missing_root_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(tmp_path / "missing")]) == 2
    assert "cannot open" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt", reason="Windows forbids these file names")
def test_hostile_file_names_are_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a\x1b[2J\n\u202eb.java").write_text("class {")
    assert main(["check", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "a\\x1b[2J\\n\\u202eb.java" in text
    assert "\x1b" not in text and "\u202e" not in text
    assert main(["check", str(tmp_path), "--json"]) == 0
    assert "\x1b" not in capsys.readouterr().out


def test_check_uses_no_network_writes_or_other_programs() -> None:
    run = guarded(
        "from ownertrace.cli import main; sys.exit(main(['check', sys.argv[1]]))", str(FIXTURES)
    )
    assert (run.returncode, run.stderr) == (0, "")
    assert "Parsed: 1" in run.stdout


@pytest.mark.parametrize(
    "code",
    [
        "import socket; socket.socket()",
        "import subprocess; subprocess.run([sys.executable, '-V'])",
        "open(sys.argv[1], 'w')",
    ],
)
def test_the_guard_itself_works(code: str, tmp_path: Path) -> None:
    assert guarded(code, str(tmp_path / "out")).returncode == 99


def test_hostile_file_does_not_stop_the_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "A.java").write_bytes(b")+" * 3000)
    (tmp_path / "B.java").write_bytes(b"class B {}")
    assert main(["check", str(tmp_path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["parsed_files"] == 1
    assert result["skipped"] == [{"path": "A.java", "reason": "parser_limit_reached"}]


def test_modules_in_the_current_directory_are_not_imported(tmp_path: Path) -> None:
    (tmp_path / "tree_sitter.py").write_text("raise SystemExit(98)")
    (tmp_path / "A.java").write_text("class A {}")
    code = "from ownertrace.cli import main; sys.exit(main(['check', '.']))"
    command = [sys.executable, "-P", "-c", "import sys; " + code]
    run = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert (run.returncode, run.stdout.splitlines()[0]) == (0, "Parsed: 2")


def routes_file(folder: Path) -> Path:
    path = folder / "routes.json"
    endpoint = {
        "method": "GET",
        "url": "/orders/{id}",
        "handler": {"name": "OrderController.find", "path": "x/OrderController.java", "line": 1},
        "details": {"technology": "java_spring"},
    }
    path.write_text(json.dumps({"endpoints": [endpoint]}))
    return path


def test_scan_writes_only_the_reports(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    arguments = ["scan", str(FIXTURES), "--routes", str(routes_file(tmp_path))]
    for kind in ("json", "csv", "html"):
        arguments += [f"--{kind}", str(out / f"r.{kind}")]
    code = "from ownertrace.cli import main; sys.exit(main(sys.argv[1:]))"
    run = guarded(code, *arguments, reports=str(out))
    assert (run.returncode, run.stderr) == (0, "")
    assert sorted(p.name for p in out.iterdir()) == ["r.csv", "r.html", "r.json"]
    assert json.loads((out / "r.json").read_text())["endpoints"][0]["path"] == "/orders/{id}"
    again = guarded(code, *arguments, reports=str(out))
    assert again.returncode == 2 and "--force" in again.stderr


def test_reports_are_not_written_into_the_scanned_tree(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    routes = routes_file(tmp_path)
    (tmp_path / "src").mkdir()
    target = tmp_path / "src" / "r.json"
    code = main(["scan", str(tmp_path / "src"), "--routes", str(routes), "--json", str(target)])
    assert code == 2 and not target.exists()
    assert "inside the scanned directory" in capsys.readouterr().err


def test_mistakes_of_a_first_scan_say_what_to_do(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def error(*args: str) -> str:
        assert main(["scan", *args]) == 2
        return capsys.readouterr().err

    app = tmp_path / "my app"
    app.mkdir()
    command = f"  noir scan {shlex.quote(str(app))} -f json --no-log -o routes.json\n"
    assert error(str(app)).endswith(command)
    assert error(str(app), "--routes", str(tmp_path / "none.json")).endswith(command)
    empty = tmp_path / "empty.json"
    empty.write_text('{"endpoints": []}', encoding="utf-8")
    assert "Check that Noir scanned the right directory" in error(str(app), "--routes", str(empty))


def test_a_route_file_of_another_project_is_noticed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    routes = routes_file(tmp_path)
    assert main(["scan", str(FIXTURES), "--routes", str(routes)]) == 0
    assert "another directory" not in capsys.readouterr().out
    other = tmp_path / "other"
    other.mkdir()
    assert main(["scan", str(other), "--routes", str(routes)]) == 0
    assert "may belong to another directory" in capsys.readouterr().out


def test_a_closed_pipe_is_not_a_crash(tmp_path, monkeypatch, capfd) -> None:  # type: ignore[no-untyped-def]
    def closed(*_: object) -> int:
        raise BrokenPipeError

    monkeypatch.setattr("ownertrace.cli._check", closed)
    monkeypatch.setattr("ownertrace.cli.os.dup2", lambda *_: 0)
    assert main(["check", str(tmp_path)]) == 1
    assert capfd.readouterr().err == ""
