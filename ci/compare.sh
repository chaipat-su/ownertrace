#!/usr/bin/env bash
# Scan two commits with OWASP Noir and ownertrace, and report what the change between them made
# worse. It never builds or runs the code of the repository.
#
#   BASE=origin/main OUT=/tmp/ownertrace ci/compare.sh
#
# BASE      commit to compare with (default: HEAD^1, the target branch in a merge commit)
# HEAD      commit to check (default: HEAD)
# SOURCE    directory of the application inside the repository (default: .)
# CONFIG    config file inside the repository, taken from BASE
# FAIL_ON   passed to "ownertrace diff --fail-on" (default: empty, so it only reports)
# OUT       directory for the reports, outside of the repository
# NOIR      Noir program (default: noir)
set -euo pipefail

BASE="${BASE:-HEAD^1}"
HEAD="${HEAD:-HEAD}"
SOURCE="${SOURCE:-.}"
CONFIG="${CONFIG:-}"
FAIL_ON="${FAIL_ON:-}"
OUT="${OUT:?set OUT to a directory for the reports}"
NOIR="${NOIR:-noir}"

fail() { echo "compare.sh: $*" >&2; exit 2; }

for path in "$SOURCE" "$CONFIG"; do
  case "/$path/" in
    */../*) fail "$path must stay inside the repository" ;;
  esac
  case "$path" in
    /*) fail "$path must be relative to the repository" ;;
  esac
done

root="$(git rev-parse --show-toplevel)"
base="$(git rev-parse --verify --quiet --end-of-options "$BASE^{commit}")" ||
  fail "commit $BASE is not in this clone. Fetch more history, such as fetch-depth: 2"
head="$(git rev-parse --verify --quiet --end-of-options "$HEAD^{commit}")" ||
  fail "commit $HEAD is not in this clone"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
work="$(mktemp -d)"
cleanup() {
  git -C "$root" worktree remove --force "$work/base" 2>/dev/null || true
  git -C "$root" worktree remove --force "$work/head" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# Clean checkouts, so that files of a build are not scanned. Hooks of the clone do not run.
git -C "$root" -c core.hooksPath=/dev/null worktree add --quiet --detach "$work/base" "$base"
git -C "$root" -c core.hooksPath=/dev/null worktree add --quiet --detach "$work/head" "$head"

# The config of BASE, so that a change cannot hide itself with a config of its own.
config=()
if [ -n "$CONFIG" ]; then
  if [ -f "$work/base/$CONFIG" ] && [ ! -L "$work/base/$CONFIG" ]; then
    config=(--config "$work/base/$CONFIG")
  else
    echo "Note: $CONFIG is not in the base commit yet, so it is not used."
  fi
fi

for side in base head; do
  mkdir -p "$work/$side/$SOURCE"
  "$NOIR" scan "$work/$side/$SOURCE" -f json --no-log -o "$OUT/$side-routes.json" >/dev/null
  echo "== $side"
  ownertrace scan "$work/$side/$SOURCE" --routes "$OUT/$side-routes.json" --allow-empty --force \
    --json "$OUT/$side.json" --html "$OUT/$side.html" ${config[@]+"${config[@]}"}
done

echo "== changes"
ownertrace diff "$OUT/base.json" "$OUT/head.json" --force \
  --json "$OUT/changes.json" --markdown "$OUT/changes.md" --fail-on "$FAIL_ON"
