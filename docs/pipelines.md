# Use in a pipeline

The job scans the target branch and the change, and reports only the difference. An endpoint that
was already open before the change is not mentioned. Nothing fails unless you ask for it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/pipeline-dark.svg">
  <img alt="The last commit on main and the pull request are each scanned with Noir and ownertrace. The two JSON reports go into ownertrace diff. The config file is read from main for both scans." src="diagrams/pipeline-light.svg">
</picture>

## GitHub

Save this as `.github/workflows/authorization.yml` in the repository of your application. Set
`source` to the directory of the application, or remove the line if it is the whole repository.

```yaml
name: Authorization
on: pull_request
permissions:
  contents: read
jobs:
  compare:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 2 # the merge commit and the target branch
          persist-credentials: false
      - id: ownertrace
        uses: chaipat-su/ownertrace@8d4f14f487835a6a976b5170811f6605a1169ebc
        with:
          source: backend
          # config: .github/ownertrace.yml
          # fail-on: looser-access,lost-ownership-check
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: ownertrace
          path: ${{ steps.ownertrace.outputs.reports }}
```

The changes appear in the job summary. `head.html` in the artifact is the full report.

- The reports contain source code. Do not upload them in a repository whose artifacts are visible
  to people who must not read the code.
- File names in the results start at `source`, not at the root of the repository.
- There is no release yet, so the example names a commit. To update, use a newer one from
  [main](https://github.com/chaipat-su/ownertrace/commits/main).
- Use `pull_request`, not `pull_request_target`. The action needs no secrets and no write access.
- The action downloads OWASP Noir 1.6.0, checks its SHA-256, and installs the Python packages in
  [ci/requirements.txt](../ci/requirements.txt), which are pinned by hash. The scan itself uses no
  network. A Linux x64 runner is required.

## Other systems

[ci/compare.sh](../ci/compare.sh) does the same with any runner that has Git, Bash, Noir and
ownertrace. For GitLab:

```yaml
authorization:
  variables:
    GIT_DEPTH: 0
  script:
    - BASE="$CI_MERGE_REQUEST_DIFF_BASE_SHA" OUT="$(mktemp -d)" /path/to/ownertrace/ci/compare.sh
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

To compare with a stored baseline, keep the JSON report of an earlier scan and run
`ownertrace diff baseline.json new.json`.

## Kinds of changes

| Kind | Meaning | Can fail the job |
| --- | --- | --- |
| `no-access-check` | A new endpoint without an access check that was found | yes |
| `looser-access` | The endpoint asks for less than before | yes |
| `lost-ownership-check` | A comparison with the current user was there, and is gone | yes |
| `no-ownership-check` | A new object ID without a comparison with the current user | yes |
| `public` | A new endpoint that the rules open to everybody | no |
| `changed-roles` | Other roles than before | no |
| `unclear` | The access or the ownership could not be read | no |

`--fail-on` takes a list of kinds, or `any` for the first four. The exit code is 0 without such a
change, 1 with one, and 2 for an error such as a missing file. Start without `--fail-on`, and look at
the results of some pull requests first.

## Name the checks of your application

If the tool cannot read a guard, a filter or a library, name it in a YAML file:

```yaml
checks:
  # Guards, dependencies, decorators and annotations, by name
  - name: TenantGuard
    grants: authenticated   # the default
    ownership: [projectId]  # it compares these IDs with the user

  - name: RequirePermission
    grants: role            # takes the role from @RequirePermission("order:read")

  - name: AuditGuard
    grants: nothing         # not an access check

  # Filters, interceptors, middleware or a gateway, by path
  - paths: [/api/**]
    except: [/api/login, /api/health]
    grants: authenticated

  - paths: /admin/**
    roles: [ADMIN]
```

- Pass it with `ownertrace scan --config FILE`. A file in the scanned tree is never loaded on its
  own, because the tree is not trusted.
- `ci/compare.sh` and the action read it from the base commit. A pull request cannot hide its own
  changes with it, and a new entry works only after it is merged.
- The tool believes what the file says. Each result that depends on it points to the line in the file.
- An entry for paths never replaces a role that was read from the code.
- Entries that match no endpoint are listed at the end of the scan.

## What it does not see

- If the tool misreads an endpoint in the same way in both commits, nothing is reported.
- A check that stays in place but becomes wrong is not a difference.
- An endpoint that Noir does not find is missing in both reports.
