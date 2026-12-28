# Limitations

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

The memory limit is enforced on Linux. macOS may not enforce it and Windows has no equivalent, so
there only the time limit stops a hostile file. Scan untrusted code on Linux or in a container.

## Java syntax

tree-sitter-java 0.23.5 does not parse some Java 25 syntax, including module imports and
statements before `super(...)`. The affected lines are reported as partially parsed.
