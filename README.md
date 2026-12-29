# ownertrace

ownertrace reads the source of a web application and writes down, for every endpoint, who can call
it and whether the object ID in the request is ever compared with the logged-in user. It is meant
for pentesters and code reviewers who need a list of endpoints to try for IDOR and privilege
escalation, and want to see the line of code behind each entry.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/trace-dark.svg">
  <img alt="Two requests followed through the example. GET and DELETE /orders/17 both match the rule on line 17 of SecurityConfig.java, so any logged-in user gets in. GET loads the order with findById(id) and is reported as NOT_FOUND. DELETE loads it with findByIdAndOwner(id, user.getName()) and is reported as FOUND." src="docs/diagrams/trace-light.svg">
</picture>

It runs offline and only reads the code. It does not build it, start it or send requests.

ownertrace is pre-alpha. It handles Spring Boot, FastAPI and NestJS, and it still gets things wrong
on code it has not seen before. [How often](#how-far-to-trust-it) is measured below.

## Getting started

You need Git and Python 3.11 or later. Install ownertrace in its own environment:

```bash
git clone https://github.com/chaipat-su/ownertrace.git
cd ownertrace
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install .
```

The repository has a small Spring Boot application to try it on:

```bash
ownertrace scan examples/orders --routes examples/orders-routes.json --html report.html
```

```text
Endpoints: 6, analyzed: 6
Access:    PUBLIC 1, AUTHENTICATED 4, ROLE_BASED 1
Ownership: FOUND 1, NOT_FOUND 2, NOT_APPLICABLE 2, UNKNOWN 1
Should be reviewed first, no ownership check found:
  GET /orders/{id}  src/main/java/shop/OrderController.java:21
Wrote report.html
```

`report.html` is a single file that opens without a network connection:

![The report for the example. The list on the left groups the endpoints by what to review first. The entry for GET /orders/{id} shows the line that loads the order without looking at the user.](docs/images/report.png)

One entry is easy to miss when reading the code. `SecurityConfig.java` asks for the role `ADMIN` on
`/orders/export`, but an earlier rule already matches that path. The report says that any logged-in
user can call it.

## Scan your own project

ownertrace does not look for routes itself. [OWASP Noir](https://github.com/owasp-noir/noir) does
that, and ownertrace reads its JSON. Install Noir with `brew install noir`, or in one of
[the other ways](https://owasp-noir.github.io/noir/get_started/installation/). ownertrace was tested
with Noir 1.6.0.

```bash
noir scan path/to/project -f json --no-log -o routes.json
ownertrace scan path/to/project --routes routes.json --html report.html --csv report.csv
```

Use a path outside of the project for the reports, because ownertrace never writes into the code it
scans. There is also `--json`. Reports are not overwritten unless you add `--force`, and
`ownertrace check path/to/project` lists the files that could not be parsed.

| Framework | What it reads to find out who gets in |
| --- | --- |
| Spring Boot | `SecurityFilterChain` rules in order, `@PreAuthorize`, `@PostAuthorize`, `@Secured`, `@RolesAllowed`, Apache Shiro URL rules, logins from argument resolvers |
| FastAPI | `Depends` and `Security` on routes, routers and the application, role checkers, `@requires` from Starlette |
| NestJS | Guards, global guards, metadata, composed decorators, middleware |

If your application has its own guard or gateway that the tool cannot read, you can
[describe it in a config file](docs/pipelines.md#name-the-checks-of-your-application).

## What the values mean

`auth_status` says who gets in:

| Value | Meaning |
| --- | --- |
| `PUBLIC` | A rule lets everybody in. |
| `AUTHENTICATED` | Any logged-in user. |
| `ROLE_BASED` | Only some roles, listed in `roles`, for example `(ADMIN OR STAFF) AND order:read`. |
| `DENIED` | Nobody. |
| `NO_CHECK_FOUND` | No rule was found. If the whole application says this, its rules were probably not recognized. |
| `UNKNOWN` | There is something, but it could not be read. `review_reason` says what. |

`ownership_check` says what happens to the object IDs listed in `object_id_params`:

| Value | Meaning |
| --- | --- |
| `FOUND` | The object is compared with the current user somewhere. Whether that comparison is right is for you to check. |
| `NOT_FOUND` | The ID reaches a data access and no comparison was seen. Start here. |
| `NOT_APPLICABLE` | The request has no object ID. |
| `UNKNOWN` | The code could not be followed to the end. `review_reason` says where it stopped. |

None of these values means that an endpoint is vulnerable.

## How far to trust it

In the last blind test, the tool saw 54 endpoints of six applications for the first time:

| | Right | `UNKNOWN` | Wrong |
| --- | --- | --- | --- |
| Access | 9 | 28 | 17 |
| Ownership | 31 | 19 | 4 |

The causes were fixed afterwards, but the next application with a style of its own will bring new
ones. A mistake usually affects a whole application at once, so check a few rows by hand before you
rely on the rest. [docs/evaluation.md](docs/evaluation.md) has every round and what went wrong,
[docs/limitations.md](docs/limitations.md) lists the known gaps, and
[docs/method.md](docs/method.md) explains how the analysis works.

## In a pipeline

`ownertrace diff before.json after.json` lists only what a change made looser or left unchecked. A
GitHub Action and a script for other systems run Noir and both scans for you. By default they report
and never fail the job. See [docs/pipelines.md](docs/pipelines.md).

## Scanning code you do not trust

The scanned code is treated as hostile. Symlinks are not followed, oversized files are skipped, and
parsing happens in a separate process with limits on time and memory. Values from the code are
escaped in the HTML report and cannot start a formula in the CSV. Nothing is sent anywhere. The
reports do contain pieces of the source, so handle them like the source.

On Windows the memory limit does not apply. [Details](docs/limitations.md#skipped-paths). If you find
a way around any of this, please [report it privately](.github/SECURITY.md).

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && mypy
```

The diagrams are drawn from the example code by `docs/diagrams/draw.py`. After a change to the
dependencies, update the pinned versions for the GitHub Action with the command at the top of
`ci/requirements.txt`.

## License

Apache-2.0
