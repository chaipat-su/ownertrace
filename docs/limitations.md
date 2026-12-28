# Limitations

## Routes

- ownertrace analyzes the routes that Noir found. A route that Noir misses is not in the report.
- If Noir gives no handler for a route, for example because it comes from an OpenAPI file, the
  row is `UNKNOWN`.
- Other technologies in the Noir file are listed but not analyzed.

## Access

- Rules added at run time, in a gateway, in a database or by a library outside the source tree
  are not seen. If there is a sign of one, the row is `UNKNOWN`.
- An authentication middleware in FastAPI makes routes without a dependency `UNKNOWN`.
- FastAPI routers that are registered by scanning a package at run time are `UNKNOWN`.
- Of Apache Shiro, the URL rules and the filters `anon`, `authc`, `user`, `perms` and `roles` are
  read. Filters of the application, `HashMap` rules and Shiro annotations give `UNKNOWN`.
- A login that comes from a `HandlerMethodArgumentResolver` shows as `AUTHENTICATED`. If there are
  separate logins for customers and staff, the difference shows only in `auth_source`.
- A role that is tested deep in a service or policy object is not in the `roles` column. When the
  handler calls something like `authorize(user, ...)`, `review_reason` says so.
- Spring AOP aspects are not analyzed.
- Roles that are computed are shown as an expression in angle brackets, such as `<allowed>`.
- An enum outside the source tree is shown as written, such as `EnumRoleType.admin`.

## Ownership

- `FOUND` is a signal. A filter on a department or a relation also counts.
- The analysis does not follow each path through a function separately, so a check on one branch
  can count for another.
- Data access is recognized by names such as `findById`, `update` or `delete`, and by SQL in the
  source. Queries in MyBatis XML and in aiosql files are `UNKNOWN`.
- An ID that never seems to reach a data access is `UNKNOWN`, because its use may be hidden.
- ID parameters are recognized by name. An unusual name is missed.
- A NestJS guard that picks the ID by a name known only at run time, as in `request.params[name]`,
  makes ownership `UNKNOWN`.
- A NestJS guard that hands the whole request to code that reads path parameters makes ownership
  `UNKNOWN` for the routes behind it.

## Speed

Most applications take a few seconds. The largest one tried, with about 5,000 TypeScript files, took
about a minute and a half.

## Skipped paths

| Reason | Meaning |
| --- | --- |
| `symlink` | Symlinks and Windows junctions are never followed, even inside the root. |
| `file_too_large` | The file is over `--max-file-bytes` (2 MiB by default). |
| `not_a_regular_file` | A FIFO, socket or device. |
| `parser_limit_reached` | Parsing needed over 1 GiB of memory or 3 seconds. |
| `ignored_directory` | Build output, dependency or tool directory such as `target` or `.git`. |
| `unreadable`, `unreadable_directory` | The operating system refused access. |
| `file_limit_reached`, `entry_limit_reached` | The scan stopped here, so later paths are not listed. |
| `depth_limit_reached` | The directory is nested too deeply. |

`build` and `target` are read when they are below a `src` directory, because there they are Java
packages.

On Windows, a path is checked before it is opened. Another process that changes the tree during
a scan could redirect a read. On Linux and macOS this is prevented.

The memory limit is checked every 20 ms on Linux and macOS. The macOS part has not been confirmed on
a real Mac yet. Windows has only the time limit. Scan untrusted code on Linux or in a container.

## Java syntax

tree-sitter-java 0.23.5 does not parse some Java 25 syntax, including module imports and
statements before `super(...)`. The affected lines are reported as partially parsed.
