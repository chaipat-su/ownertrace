# ownertrace

ownertrace reads the source code of a web application and lists its endpoints with who can reach
them, which parameters name an object, and whether the code compares that object with the current
user. Penetration testers and code reviewers get a list of endpoints to test for IDOR and
privilege escalation, with a file and line for every answer.

It works offline and never builds or runs the code it reads.

> **Status: pre-alpha.** It is not a vulnerability scanner. Its output says what a person should
> review, not what is vulnerable.

| Framework | Access rules read | Ownership evidence |
| --- | --- | --- |
| Spring Boot (Java) | `SecurityFilterChain` rules in order, `@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed`, Apache Shiro URL rules, logins from argument resolvers | yes |
| FastAPI (Python) | `Depends`, `Security`, router and application dependencies, role checkers, `@requires` of Starlette | yes |
| NestJS (TypeScript) | Guards, global guards, metadata, composed decorators, middleware | yes |

## Use

Requires Python 3.11 or later. Routes come from [OWASP Noir](https://github.com/owasp-noir/noir),
which you run first. ownertrace was tested with the JSON of Noir 1.6.0.

```bash
pip install .
noir scan path/to/project -f json --no-log -o routes.json
ownertrace scan path/to/project --routes routes.json \
  --json out.json --csv out.csv --html out.html
```

Without an output option, the command prints a summary. `--force` replaces existing reports.
`ownertrace check path/to/project` lists the files that cannot be read or parsed.

## Use in a pipeline

```bash
ownertrace diff before.json after.json --markdown summary.md
```

This compares two JSON reports and lists only what a change made looser or left unchecked. It
fails the job only if you ask for it with `--fail-on`. The repository also has a GitHub Action and a
script for other systems that run Noir and both scans. See [docs/pipelines.md](docs/pipelines.md).

If the tool does not recognize the access checks of your application, you can
[name them in a config file](docs/pipelines.md#name-the-checks-of-your-application).

## Read the result

| Column | Values |
| --- | --- |
| `auth_status` | `PUBLIC`, `AUTHENTICATED`, `ROLE_BASED`, `DENIED`, `NO_CHECK_FOUND`, `UNKNOWN` |
| `roles` | The roles or permissions as an expression, such as `(ADMIN OR STAFF) AND order:read` |
| `object_id_params` | Path, query and body values that probably name an object |
| `ownership_check` | `FOUND`, `NOT_FOUND`, `NOT_APPLICABLE`, `UNKNOWN` |
| `review_reason` | Why a person should look at the row |

- Start with rows that are reachable by ordinary users and have `NOT_FOUND`. The HTML report lists
  them first.
- `FOUND` means that a comparison with the current user was seen. It does not mean that the
  comparison is correct or sufficient.
- `UNKNOWN` always has a reason. The tool does not guess when code cannot be followed.
- `ROLE_BASED` with a reason means that an ordinary user is refused, but that part of the rule
  could not be read.

**On code it has not seen before, the tool still makes mistakes.** In the last blind test, 17 of 54
access results and 4 of 54 ownership results were wrong before the causes were fixed. Treat
`NO_CHECK_FOUND` for a whole application as a sign that its access rules were not recognized.

Measured results are in [docs/evaluation.md](docs/evaluation.md), the method and the research
behind it in [docs/method.md](docs/method.md), and the known gaps in
[docs/limitations.md](docs/limitations.md).

## Guarantees

- No network access and no telemetry.
- The only other process it starts is its own parser, so a hostile file cannot stop a scan.
- The target is only read. It is never built, run or modified.
- Symlinks are not followed, and files over the size limit are skipped.
- Values from the target are escaped in HTML, and cannot start a formula in CSV.

## Develop

```bash
pip install -e ".[dev]"
pytest && ruff check . && mypy
```

## License

Apache-2.0
