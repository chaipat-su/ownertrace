"""Declared checks and the comparison of two reports."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import Analyze

from ownertrace.cli import main
from ownertrace.compare import FAILING, as_markdown, compare, failing, load_report
from ownertrace.core.model import AuthStatus as Auth
from ownertrace.core.model import OwnershipStatus as Own
from ownertrace.declared import ConfigError, load_declared

NEST = """
import {{ TenantGuard, Allow }} from '@corp/access';
@Controller('orders')
export class OrdersController {{
  constructor(private orders: OrderRepository) {{}}
  @Get(':orderId')
  {marks}
  find(@Param('orderId') orderId: string) {{ return this.orders.findById(orderId); }}
}}
"""
SPRING = """
package app;
@RestController
class OrderController {{
  private OrderRepository repo;
  {marks}
  @GetMapping("/orders/{{orderId}}")
  Object find(@PathVariable Long orderId) {{ return repo.findById(orderId); }}
}}
"""
FASTAPI = """
from fastapi import Depends, FastAPI
from corp.access import tenant_auth, Allow
app = FastAPI()
@app.get("/orders/{{order_id}}")
def find(order_id: int{marks}):
    return session.get(Order, order_id)
"""


@pytest.fixture
def config(tmp_path_factory: pytest.TempPathFactory):  # type: ignore[no-untyped-def]
    def write(text: str) -> Path:
        path = tmp_path_factory.mktemp("config") / "access.yml"
        path.write_text(text)
        return path

    return write


@pytest.mark.parametrize(
    ("entry", "marks", "access", "roles", "own"),
    [
        ("", "@UseGuards(TenantGuard)", Auth.UNKNOWN, "", Own.NOT_FOUND),
        ("name: TenantGuard", "@UseGuards(TenantGuard)", Auth.AUTHENTICATED, "", Own.NOT_FOUND),
        (
            "name: TenantGuard\n    ownership: orderId",
            "@UseGuards(TenantGuard)",
            Auth.AUTHENTICATED,
            "",
            Own.FOUND,
        ),
        (
            "name: Allow\n    grants: role",
            "@Allow('order:read')",
            Auth.ROLE_BASED,
            "order:read",
            Own.NOT_FOUND,
        ),
        (
            "name: [TenantGuard, Other]\n    roles: [ADMIN, STAFF]",
            "@UseGuards(TenantGuard)",
            Auth.ROLE_BASED,
            "ADMIN OR STAFF",
            Own.NOT_FOUND,
        ),
        (
            "name: TenantGuard\n    grants: nothing",
            "@UseGuards(TenantGuard)",
            Auth.NO_CHECK_FOUND,
            "",
            Own.NOT_FOUND,
        ),
        ("paths: /orders/**", "", Auth.AUTHENTICATED, "", Own.NOT_FOUND),
        ("paths: /**\n    except: /orders/*", "", Auth.NO_CHECK_FOUND, "", Own.NOT_FOUND),
        ("paths: /users/**", "", Auth.NO_CHECK_FOUND, "", Own.NOT_FOUND),
        # This covers only some of the paths behind the route.
        ("paths: /orders/1", "", Auth.NO_CHECK_FOUND, "", Own.NOT_FOUND),
        ("paths: /**\n    grants: public", "", Auth.PUBLIC, "", Own.NOT_FOUND),
    ],
)
def test_declared_checks(  # type: ignore[no-untyped-def]
    run: Analyze, config, entry: str, marks: str, access: Auth, roles: str, own: Own
) -> None:
    declared = load_declared(config(f"checks:\n  - {entry}\n" if entry else ""))
    files = {"src/orders.controller.ts": NEST.format(marks=marks)}
    row = run(
        files, "ts_nestjs", "OrdersController.find", "GET", "/orders/:orderId", declared=declared
    )
    assert (row.auth_status, row.roles, row.ownership) == (access, roles, own), row.reasons
    if entry and access is not Auth.NO_CHECK_FOUND:
        assert any(e.file == "[config] access.yml" and e.line == 2 for e in row.auth_evidence)


def test_declared_checks_in_java_and_python(run: Analyze, config) -> None:  # type: ignore[no-untyped-def]
    text = (
        "checks:\n  - {name: CheckTenant, grants: role}\n  - name: tenant_auth\n"
        "  - {name: Allow, grants: role}\n"
    )
    declared = load_declared(config(text))
    java = {"src/main/java/app/OrderController.java": SPRING.format(marks='@CheckTenant("a:b")')}
    row = run(
        java,
        "java_spring",
        "OrderController.find",
        "GET",
        "/orders/{orderId}",
        declared=declared,
    )
    assert (row.auth_status, row.roles) == (Auth.ROLE_BASED, "a:b"), row.reasons
    for marks, access, roles in (
        (", who=Depends(tenant_auth)", Auth.AUTHENTICATED, ""),
        (', who=Depends(Allow("order:read"))', Auth.ROLE_BASED, "order:read"),
    ):
        python = {"main.py": FASTAPI.format(marks=marks)}
        row = run(python, "python_fastapi", "find", "GET", "/orders/{order_id}", declared=declared)
        assert (row.auth_status, row.roles) == (access, roles), row.reasons


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("checks:\n  - grants: role", "line 2: an entry needs"),
        ("checks:\n  - {name: A, paths: /x}", "an entry needs"),
        ("checks:\n  - {name: A, grants: admin}", "'grants' must be"),
        ("checks:\n  - {name: A, role: admin}", "unknown key 'role'"),
        ("checks:\n  - {paths: orders}", "a path starts with /"),
        ("checks:\n  - {name: A, name: B}", "repeated"),
        ("checks:\n  - {name: A, ownership: id, grants: public}", "does not fit"),
        ("rules: []", "unknown key"),
        ("checks: {", "not valid YAML"),
        ("checks: text", "must be a list"),
    ],
)
def test_a_wrong_config_is_an_error(config, text: str, message: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ConfigError, match=message):
        load_declared(config(text))


def endpoint(path: str = "/orders/{id}", **changed: object) -> dict[str, object]:
    return {
        "method": "GET",
        "path": path,
        "handler": "Orders.find",
        "framework": "spring",
        "auth_status": "AUTHENTICATED",
        "roles": "",
        "object_id_params": [{"in": "path", "name": "id", "checked": True}],
        "ownership_check": "FOUND",
        "file": "Orders.java",
        "line": 5,
        **changed,
    }


def report(path: Path, *endpoints: dict[str, object], **top: object) -> Path:
    coverage = {"skipped": [], "partially_parsed": []}
    path.write_text(
        json.dumps(
            {
                "tool": {"name": "ownertrace", "version": "1"},
                "endpoints": endpoints,
                "coverage": coverage,
                **top,
            }
        )
    )
    return path


LEFT = {
    "object_id_params": [{"in": "path", "name": "id", "checked": False}],
    "ownership_check": "NOT_FOUND",
}
OPEN = {"auth_status": "NO_CHECK_FOUND"}
ADMIN = {"auth_status": "ROLE_BASED", "roles": "ADMIN"}


@pytest.mark.parametrize(
    ("before", "after", "kinds"),
    [
        (endpoint(), endpoint(line=90), []),
        (endpoint(), endpoint("/orders/{orderId}"), []),
        # It was already open, so the change did not cause it.
        (endpoint(**OPEN, **LEFT), endpoint(**OPEN, **LEFT), []),
        (endpoint(), endpoint(**OPEN), ["looser-access"]),
        (endpoint(**ADMIN), endpoint(), ["looser-access"]),
        (endpoint(), endpoint(**ADMIN), []),
        (endpoint(**ADMIN), endpoint(**{**ADMIN, "roles": "USER"}), ["changed-roles"]),
        (endpoint(), endpoint(**LEFT), ["lost-ownership-check"]),
        (endpoint(), endpoint(auth_status="UNKNOWN"), ["unclear"]),
        (endpoint(), endpoint(ownership_check="UNKNOWN"), ["unclear"]),
        (endpoint(auth_status="UNKNOWN"), endpoint(), []),
        (endpoint(auth_status="UNKNOWN"), endpoint(**OPEN), ["unclear"]),
        (None, endpoint(), []),
        (None, endpoint(**LEFT), ["no-ownership-check"]),
        (None, endpoint(**OPEN, **LEFT), ["no-access-check", "no-ownership-check"]),
        (None, endpoint(auth_status="PUBLIC", **LEFT), ["public"]),
        (None, endpoint(auth_status="UNKNOWN"), ["unclear"]),
        (endpoint(), None, []),
        # The path was changed, and the handler shows that it is the same endpoint.
        (endpoint(), endpoint("/v2/orders/{id}", **OPEN), ["looser-access"]),
        # A second ID that nobody checks.
        (
            endpoint(**LEFT),
            endpoint(
                ownership_check="NOT_FOUND",
                object_id_params=[
                    {"in": "path", "name": "id", "checked": False},
                    {"in": "query", "name": "teamId", "checked": False},
                ],
            ),
            ["no-ownership-check"],
        ),
    ],
)
def test_changes(
    tmp_path: Path,
    before: dict[str, object] | None,
    after: dict[str, object] | None,
    kinds: list[str],
) -> None:
    base = report(tmp_path / "a.json", *([before] if before else []))
    head = report(tmp_path / "b.json", *([after] if after else []))
    found = compare(load_report(base), load_report(head))
    assert [f.kind for f in found.findings] == kinds
    assert failing(found, frozenset(FAILING)) == sum(k in FAILING for k in kinds)


def test_the_exit_code_is_a_choice(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["diff", str(report(tmp_path / "a.json", endpoint()))]
    args.append(str(report(tmp_path / "b.json", endpoint(**OPEN))))
    assert main(args) == 0
    assert "looser-access: GET /orders/{id}  AUTHENTICATED -> NO_CHECK_FOUND" in (
        capsys.readouterr().out
    )
    assert main([*args, "--fail-on", ""]) == 0
    assert main([*args, "--fail-on", "lost-ownership-check"]) == 0
    assert main([*args, "--fail-on", "looser-access,no-access-check"]) == 1
    assert main([*args, "--fail-on", "any"]) == 1
    with pytest.raises(SystemExit):
        main([*args, "--fail-on", "everything"])


def test_what_makes_two_reports_hard_to_compare(tmp_path: Path) -> None:
    base = report(tmp_path / "a.json", endpoint())
    head = report(
        tmp_path / "b.json",
        endpoint(),
        tool={"name": "ownertrace", "version": "2"},
        config=["[config] a.yml:2 - name: X"],
        coverage={"skipped": [{"path": "x", "reason": "symlink"}], "partially_parsed": []},
    )
    notes = " ".join(compare(load_report(base), load_report(head)).notes)
    assert "different versions" in notes
    assert "different config" in notes
    assert "1 more files" in notes


@pytest.mark.parametrize(
    "text", ["", "[]", "{}", '{"endpoints": [{}], "coverage": {}}', "[" * 9999]
)
def test_a_file_that_is_no_report(tmp_path: Path, text: str) -> None:
    (tmp_path / "a.json").write_text(text)
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "a.json")]) == 2


def test_markdown_from_a_hostile_report(tmp_path: Path) -> None:
    bad = "/a`|<img src=x>\n| @team [x](http://evil)"
    base, head = report(tmp_path / "a.json"), report(tmp_path / "b.json", endpoint(bad, **OPEN))
    text = as_markdown(compare(load_report(base), load_report(head)))
    line = next(x for x in text.splitlines() if "@team" in x)
    # Everything from the report stays inside three code spans of one table row.
    assert line.count("`") == 6 and line.count("|") == 4
    assert all("<" not in part and "@" not in part for part in line.split("`")[::2])


def test_a_hint_when_nothing_was_recognized(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    source = tmp_path / "app"
    source.mkdir()
    names = [f"a{i}" for i in range(12)]
    body = "".join(f'@app.get("/{n}")\ndef {n}():\n    return 1\n' for n in names)
    (source / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n" + body)
    routes = tmp_path / "routes.json"
    routes.write_text(json.dumps({"endpoints": [noir(n, i * 3 + 3) for i, n in enumerate(names)]}))
    (tmp_path / "c.yml").write_text("checks:\n  - name: Nowhere\n")
    args = ["scan", str(source), "--routes", str(routes), "--config", str(tmp_path / "c.yml")]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "12 of 12 endpoints have no access check" in out
    assert "c.yml:2 matched no endpoint: Nowhere" in out


def noir(name: str, line: int) -> dict[str, object]:
    return {
        "url": f"/{name}",
        "method": "GET",
        "details": {"technology": "python_fastapi"},
        "handler": {"name": name, "path": "main.py", "line": line},
    }


FAKE_NOIR = """#!{python}
import json, pathlib, re, sys
root, out = pathlib.Path(sys.argv[2]), sys.argv[sys.argv.index("-o") + 1]
found = []
for path in root.rglob("*.py"):
    lines = path.read_text().splitlines()
    for n, text in enumerate(lines, 1):
        hit = re.match(r'@app.get\\("(.*?)"', text)
        if hit:
            name = re.match(r"def (\\w+)", lines[n]).group(1)
            found.append({{"url": hit[1], "method": "GET",
                "details": {{"technology": "python_fastapi"}},
                "handler": {{"name": name, "path": str(path), "line": n + 1}}}})
pathlib.Path(out).write_text(json.dumps({{"endpoints": found}}))
"""


@pytest.mark.skipif(os.name == "nt" or not shutil.which("git"), reason="needs bash and git")
def test_the_script_for_pipelines(tmp_path: Path) -> None:
    tools, repo, out = tmp_path / "bin", tmp_path / "repo", tmp_path / "out"
    tools.mkdir()
    repo.mkdir()
    (tools / "noir").write_text(FAKE_NOIR.format(python=sys.executable))
    (tools / "ownertrace").write_text(f'#!/bin/sh\nexec "{sys.executable}" -m ownertrace "$@"\n')
    for tool in tools.iterdir():
        tool.chmod(0o755)
    env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "OUT": str(out)}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "CONFIG": "access.yml"}
    source = (
        "from fastapi import Depends, FastAPI\nfrom corp import tenant_auth\napp = FastAPI()\n"
        '@app.get("/orders")\ndef orders(who=Depends(tenant_auth)):\n    return 1\n'
    )

    def commit(text: str, config: str) -> None:
        (repo / "main.py").write_text(text)
        (repo / "access.yml").write_text(config)
        for args in (["add", "-A"], ["commit", "-qm", "x"]):
            command = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
            subprocess.run(command, cwd=repo, check=True, env=env)

    script = Path(__file__).parents[2] / "ci/compare.sh"

    def compared(**extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(script)],
            cwd=repo,
            env={**env, **extra},
            capture_output=True,
            text=True,
            timeout=120,
        )

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
    commit(source, "checks:\n  - name: tenant_auth\n")
    # The change removes the check, and its own config claims that everything is fine.
    commit(
        source.replace("who=Depends(tenant_auth)", ""),
        "checks:\n  - {paths: /**, grants: authenticated}\n",
    )
    run = compared()
    assert run.returncode == 0, run.stderr
    assert "looser-access: GET /orders  AUTHENTICATED -> NO_CHECK_FOUND" in run.stdout
    assert "looser-access" in (out / "changes.json").read_text()
    assert "Fewer checks than before" in (out / "changes.md").read_text()
    assert compared(FAIL_ON="any").returncode == 1
    assert compared(BASE="missing").returncode == 2
    assert compared(BASE="--help").returncode == 2
    assert compared(SOURCE="../..").returncode == 2
    trees = subprocess.run(
        ["git", "worktree", "list"], cwd=repo, capture_output=True, text=True, check=True
    )
    assert len(trees.stdout.splitlines()) == 1
