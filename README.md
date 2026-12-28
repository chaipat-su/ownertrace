# ownertrace

ownertrace helps penetration testers and code reviewers find the Spring Boot endpoints that
are worth testing for IDOR and privilege escalation. It reads source code offline and never
builds or runs it.

> **Status: pre-alpha.** Today it only reports which Java files can be read and parsed. Routes,
> authorization and ownership evidence are not implemented yet.

It is not a vulnerability scanner. Its output lists what a person should review.

## Try it

Requires Python 3.11 or later.

```bash
pip install -e ".[dev]"
ownertrace scan path/to/project
ownertrace scan path/to/project --json
pytest
```

## Guarantees

- No network access and no telemetry.
- The only other process it starts is its own parser, so a hostile file cannot stop a scan.
- The target is only read. It is never built, run or modified.
- Symlinks are not followed, and files over the size limit are skipped.
- Everything that was skipped or only partly parsed is listed with a reason.

See [docs/limitations.md](docs/limitations.md) for what it cannot read.

## License

Apache-2.0
