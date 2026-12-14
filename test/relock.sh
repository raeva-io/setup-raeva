#!/usr/bin/env bash
# Runs the `run:` blocks of examples/relock.yml against a local bare
# repository with two Maven roots: a bot branch bumps both POMs, a relock job
# per root writes its lock, and the push job commits both to the branch.
#
#   RAEVA_BUILD=/path/to/raeva  a locally built binary (required)
#   PROJECT=/path               a Maven project with a committed multi-platform raeva.lock
# ok and bad always return 0, so "A && ok || bad" is safe here.
# shellcheck disable=SC2015
set -uo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
: "${RAEVA_BUILD:?set RAEVA_BUILD}" "${PROJECT:?set PROJECT}"
t=$(mktemp -d "${TMPDIR:-/tmp}/setup-raeva-relock.XXXXXX")
trap '[[ -n "${KEEP:-}" ]] || rm -rf "$t"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
export HOME="$t/home" RAEVA_HOME="$t/raeva-home" GIT_CONFIG_NOSYSTEM=1
mkdir -p "$HOME"
git config --global init.defaultBranch main
git config --global advice.detachedHead false

# The run: blocks, by step id or name, straight from the workflow file.
step() {
  python3 -I -c '
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
for step in wf["jobs"][sys.argv[2]]["steps"]:
    if sys.argv[3] in (step.get("id"), step.get("name")):
        print(step["run"])
' "$here/examples/relock.yml" "$1" "$2"
}
step relock diff > "$t/diff.sh"
step push found > "$t/found.sh"
step push "Commit and push the lock" > "$t/push.sh"
[[ -s "$t/diff.sh" && -s "$t/found.sh" && -s "$t/push.sh" ]] || { echo "cannot read run blocks"; exit 1; }

# Every leg uploads its one output file, even when nothing changed.
# shellcheck disable=SC2016
python3 -I -c '
import sys, yaml
from pathlib import Path
jobs = yaml.safe_load(open(sys.argv[1]))["jobs"]
up = [s for s in jobs["relock"]["steps"] if "upload-artifact" in s.get("uses", "")]
assert len(up) == 1 and "if" not in up[0]
assert up[0]["with"]["name"] == "raeva-relock-${{ strategy.job-index }}"
assert up[0]["with"]["path"] == "${{ steps.diff.outputs.path }}"
assert up[0]["with"]["if-no-files-found"] == "error"
assert jobs["push"]["permissions"]["actions"] == "read"
import json
wf = yaml.safe_load(open(sys.argv[1]))
assert json.loads(wf["env"]["ROOTS"]) == jobs["relock"]["strategy"]["matrix"]["root"]
assert "ROOTS" not in jobs["push"].get("env", {})
condition = jobs["relock"]["if"]
assert "github.event.pull_request.head.repo.full_name == github.repository" in condition
assert "github.event.pull_request.user.login == github.actor" in condition
q = chr(39)
assert f"github.actor == {q}dependabot[bot]{q}" in condition
assert f"github.actor == {q}renovate[bot]{q}" in condition
assert f"vars.RAEVA_RELOCK_RENOVATE == {q}true{q}" in condition
assert "pull_request_target" not in Path(sys.argv[1]).read_text()
found = next(s for s in jobs["push"]["steps"] if s.get("id") == "found")
assert found["env"]["GH_TOKEN"] == "${{ github.token }}"
assert found["env"]["GH_REPO"] == "${{ github.repository }}"
push = next(s for s in jobs["push"]["steps"] if s.get("name") == "Commit and push the lock")
assert push["env"]["TOKEN"] == "${{ steps.app.outputs.token || secrets.RELOCK_TOKEN || github.token }}"
assert push["env"]["DEFAULT_TOKEN"] == "${{ !steps.app.outputs.token && !secrets.RELOCK_TOKEN }}"
for step in jobs["push"]["steps"]:
    if step is not found:
        assert "steps.found.outputs.any ==" in step["if"]
' "$here/examples/relock.yml" && ok "uploads one file per leg and gates push steps on changes" \
  || bad "uploads one file per leg and gates push steps on changes"

# One exact artifact name downloads its contents directly into -D.
mkdir -p "$t/bin"
cat > "$t/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 7 && "$1" == run && "$2" == download && "$3" == "$GITHUB_RUN_ID" && "$4" == -n && "$6" == -D ]]
[[ "$GH_TOKEN" == not-a-real-token && "$GH_REPO" == owner/repo ]]
shopt -s nullglob dotglob
entries=("$7"/*)
[[ -d "$7" && ${#entries[@]} -eq 0 ]]
printf '%s\n' "$5" >> "$ARTIFACT_STORE/requests"
[[ -d "$ARTIFACT_STORE/$5" ]] || { echo "artifact not found: $5"; exit 1; }
cp -a "$ARTIFACT_STORE/$5/." "$7/"
SH
chmod +x "$t/bin/gh"
# cut records the environment it runs with, as every tool in the push step
# but git would.
mkdir -p "$t/spy"
# shellcheck disable=SC2016
printf '#!/bin/sh\nenv >> "$SPY_ENV"\nexec %s "$@"\n' "$(command -v cut)" > "$t/spy/cut" && chmod +x "$t/spy/cut"
upload_artifact() { # <store> <name> <uploaded file>
  mkdir -p "$1/$2" && cp "$3" "$1/$2/"
}

git init --quiet --bare "$t/remote.git"
git clone --quiet "$t/remote.git" "$t/dev"
rsync -a --exclude .git "$PROJECT/" "$t/dev/"
mkdir -p "$t/dev/services/api"
rsync -a --exclude .git "$PROJECT/" "$t/dev/services/api/"
(cd "$t/dev" && git add -A && git -c user.name=dev -c user.email=dev@example.com commit --quiet -m init && git push --quiet origin main)
platforms=$(cd "$t/dev" && "$RAEVA_BUILD" --json lock info | jq -r '[.data.platforms[].platform] | unique | join(",")')
echo "locked platforms: $platforms"

# The bot's pull request: the same POM change in both roots.
branch=dependabot/maven/com.google.code.gson-gson-2.13.1
(cd "$t/dev" && git switch --quiet -c "$branch" &&
  sed -i '/<artifactId>gson<\/artifactId>/{n;s|<version>[^<]*</version>|<version>2.13.1</version>|}' pom.xml services/api/pom.xml &&
  git -c user.name=dev -c user.email=dev@example.com commit --quiet -am "Bump gson to 2.13.1" && git push --quiet origin "$branch")
head_sha=$(git -C "$t/dev" rev-parse HEAD)

# Report-only checks propose a lock without changing the checked-out files.
mkdir -p "$t/report-temp"
cp "$t/dev/raeva.lock" "$t/report-before.lock"
(cd "$t/dev" && env RAEVA_BIN="$RAEVA_BUILD" INPUT_CHECK=true INPUT_CHECK_MODE=report-only INPUT_LOCK_DIFF=false \
  GITHUB_OUTPUT="$t/report.out" GITHUB_STEP_SUMMARY="$t/report.summary" RUNNER_TEMP="$t/report-temp" \
  bash "$here/scripts/check.sh" scan > "$t/report.log" 2>&1)
code=$?
[[ $code -eq 0 ]] && grep -qx 'frozen-exit-code=7' "$t/report.out" \
  && ok "report-only passes a stale lock and keeps exit 7" || { bad "report-only check (exit $code)"; cat "$t/report.log"; }
report_diff=$(sed -n 's/^proposed-diff=//p' "$t/report.out")
[[ -s "$report_diff" ]] && grep -q gson "$report_diff" && grep -q gson "$t/report.summary" \
  && grep -qx 'fix-command=raeva sync' "$t/report.out" \
  && ok "report-only exposes the proposed diff and fix command" || bad "report-only diff and command"
cmp -s "$t/dev/raeva.lock" "$t/report-before.lock" \
  && ok "report-only keeps the committed lock" || bad "report-only changed the lock"

run_relock_job() { # <workdir> <root> <job index>
  git clone --quiet "$t/remote.git" "$1" && git -C "$1" checkout --quiet "$head_sha"
  mkdir -p "$1.temp"
  : > "$1.out"
  (cd "$1" && env RAEVA_BIN="$RAEVA_BUILD" INPUT_WORKING_DIRECTORY="$2" GITHUB_OUTPUT="$1.out" RUNNER_TEMP="$1.temp" \
    bash "$here/scripts/check.sh" relock > "$1.log" 2>&1 &&
    env ROOTS='[".", "services/api"]' TOTAL=2 ROOT="$2" INDEX="$3" RUNNER_TEMP="$1.temp" GITHUB_OUTPUT="$1.out" \
      bash -e "$t/diff.sh" >> "$1.log" 2>&1)
}
run_push_job() { # <workdir> <uploaded file, artifact directory, or ->...
  local dir="$1" i=0 source
  shift
  mkdir -p "$dir.store" "$dir.temp"
  : > "$dir.out"
  for source in "$@"; do
    if [[ -d "$source" ]]; then
      mkdir -p "$dir.store/raeva-relock-$i" && cp -a "$source/." "$dir.store/raeva-relock-$i/"
    elif [[ "$source" != - ]]; then
      upload_artifact "$dir.store" "raeva-relock-$i" "$source" || return 1
    fi
    i=$((i + 1))
  done
  env PATH="$t/bin:$PATH" ROOTS="${TEST_ROOTS:-[\".\", \"services/api/\"]}" \
    GITHUB_RUN_ID=123 GH_TOKEN=not-a-real-token GH_REPO=owner/repo ARTIFACT_STORE="$dir.store" \
    RUNNER_TEMP="$dir.temp" GITHUB_OUTPUT="$dir.out" bash -e "$t/found.sh" > "$dir.log" 2>&1 || return $?
  if grep -q '^any=true$' "$dir.out"; then
    git clone --quiet "$t/remote.git" "$dir" && git -C "$dir" checkout --quiet "$head_sha" || return 1
    [[ -z "${BROKEN_ORIGIN:-}" ]] || git -C "$dir" remote set-url origin "$t/missing.git"
    [[ -z "${DELETE_BRANCH:-}" ]] || git -C "$t/remote.git" update-ref -d "refs/heads/$branch"
    # The commit hook records what git add and commit run with.
    printf '#!/bin/sh\nenv > "%s"\n' "$dir.commit-env" > "$dir/.git/hooks/pre-commit" && chmod +x "$dir/.git/hooks/pre-commit"
    (cd "$dir" && env PATH="$t/spy:$PATH" SPY_ENV="$dir.spy-env" ROOTS="${TEST_ROOTS:-[\".\", \"services/api/\"]}" HEAD_REF="$branch" HEAD_SHA="$head_sha" \
      TOKEN=not-a-real-token DEFAULT_TOKEN="${DEFAULT_TOKEN:-false}" GITHUB_SERVER_URL=https://github.com RUNNER_TEMP="$dir.temp" \
      GITHUB_STEP_SUMMARY="$dir.summary" bash -e "$t/push.sh" >> "$dir.log" 2>&1)
  fi
}

# A relock job per root.
run_relock_job "$t/relock" . 0
code=$?
[[ $code -eq 0 ]] && ok "relock job succeeds" || { bad "relock job succeeds (exit $code)"; cat "$t/relock.log"; }
grep -q '^path=.*/relock\.tar$' "$t/relock.out" && ok "relock job reports a change" || bad "relock job reports a change"
grep -q "^relocked-platforms=$platforms\$" "$t/relock.out" && ok "relock keeps every locked platform" || bad "relock keeps every locked platform"
grep -q PLATFORM_DROPPED "$t/relock.log" && bad "no PLATFORM_DROPPED warning" || ok "no PLATFORM_DROPPED warning"
[[ "$(tar -tf "$t/relock.temp/relock/0/relock.tar")" == raeva.lock ]] && ok "artifact holds only raeva.lock" || bad "artifact holds only raeva.lock"
run_relock_job "$t/relock-api" services/api 1
code=$?
[[ $code -eq 0 ]] && ok "relock job of a second root succeeds" || { bad "relock job of a second root succeeds (exit $code)"; cat "$t/relock-api.log"; }
[[ "$(tar -tf "$t/relock-api.temp/relock/1/relock.tar")" == services/api/raeva.lock ]] && ok "second artifact holds only that root's lock" || bad "second artifact holds only that root's lock"

# Push job.
run_push_job "$t/push" "$t/relock.temp/relock/0/relock.tar" "$t/relock-api.temp/relock/1/relock.tar"
code=$?
[[ $code -eq 0 ]] && ok "push job succeeds" || { bad "push job succeeds (exit $code)"; cat "$t/push.log"; }
git clone --quiet --branch "$branch" "$t/remote.git" "$t/after"
[[ "$(git -C "$t/after" log -1 --format=%s)" == "Update raeva.lock [dependabot skip]" ]] && ok "commit message lets Dependabot rebase" || bad "commit message"
[[ -s "$t/push.commit-env" ]] && ! grep -q not-a-real-token "$t/push.commit-env" \
  && ok "git commit runs without the token" || bad "git commit runs without the token"
[[ "$(git -C "$t/after" diff --name-only HEAD~1 HEAD | tr '\n' ' ')" == "raeva.lock services/api/raeva.lock " ]] && ok "one commit changes both locks and nothing else" || bad "one commit changes both locks and nothing else"
[[ "$(git -C "$t/after" log -1 --format=%ae)" == "41898282+github-actions[bot]@users.noreply.github.com" ]] && ok "commit author is github-actions[bot]" || bad "commit author"
(cd "$t/after" && "$RAEVA_BUILD" -q sync --frozen --platforms "$platforms" >/dev/null 2>&1) && ok "branch passes --frozen for every platform" || bad "branch passes --frozen for every platform"
(cd "$t/after" && "$RAEVA_BUILD" -q -C services/api sync --frozen --platforms "$platforms" >/dev/null 2>&1) && ok "second root passes --frozen" || bad "second root passes --frozen"

# An unchanged relock still uploads its marker.
head_sha=$(git -C "$t/after" rev-parse HEAD)
run_relock_job "$t/relock-unchanged" . 0
code=$?
[[ $code -eq 0 ]] && grep -q '^path=.*/unchanged$' "$t/relock-unchanged.out" \
  && [[ -f "$t/relock-unchanged.temp/relock/0/unchanged" ]] \
  && ok "unchanged relock produces a marker" || bad "unchanged relock produces a marker (exit $code)"
unchanged=$(sed -n 's/^path=//p' "$t/relock-unchanged.out")
root_tar=$(sed -n 's/^path=//p' "$t/relock.out")
api_tar=$(sed -n 's/^path=//p' "$t/relock-api.out")

# Only the second root changed; the first root must still report unchanged.
head_sha=$(git -C "$t/dev" rev-parse HEAD)
git -C "$t/remote.git" update-ref "refs/heads/$branch" "$head_sha"
run_push_job "$t/push-api" "$unchanged" "$api_tar"
code=$?
[[ $code -eq 0 ]] && [[ "$(git -C "$t/push-api" rev-list --count "$head_sha..HEAD")" == 1 ]] \
  && [[ "$(git -C "$t/push-api" diff --name-only "$head_sha" HEAD)" == services/api/raeva.lock ]] \
  && ok "only root 1 changes in one commit" || { bad "only root 1 changes in one commit (exit $code)"; cat "$t/push-api.log"; }
[[ "$(cat "$t/push-api.store/requests")" == $'raeva-relock-0\nraeva-relock-1' ]] \
  && ok "fetches both artifacts by exact name" || bad "fetches both artifacts by exact name"

# A one-root matrix uses the same file layout.
git -C "$t/remote.git" update-ref "refs/heads/$branch" "$head_sha"
TEST_ROOTS='["."]' DEFAULT_TOKEN=true run_push_job "$t/push-single" "$root_tar"
code=$?
[[ $code -eq 0 ]] && [[ "$(git -C "$t/push-single" rev-list --count "$head_sha..HEAD")" == 1 ]] \
  && [[ "$(git -C "$t/push-single" diff --name-only "$head_sha" HEAD)" == raeva.lock ]] \
  && ok "a single-root matrix commits its lock" || { bad "a single-root matrix commits its lock (exit $code)"; cat "$t/push-single.log"; }
grep -q '^::notice::Pushed the lock commit with the default token' "$t/push-single.log" && grep -q action_required "$t/push-single.summary" \
  && ! grep -q action_required "$t/push.log" && ok "a default-token push says its runs wait for approval" \
  || bad "a default-token push says its runs wait for approval"

git -C "$t/remote.git" update-ref "refs/heads/$branch" "$head_sha"
run_push_job "$t/push-unchanged" "$unchanged" "$unchanged"
code=$?
[[ $code -eq 0 ]] && grep -q 'All roots are unchanged.' "$t/push-unchanged.log" \
  && [[ "$(git -C "$t/remote.git" rev-parse "refs/heads/$branch")" == "$head_sha" && ! -d "$t/push-unchanged/.git" ]] \
  && ok "all unchanged succeeds without checkout or commit" || bad "all unchanged succeeds without checkout or commit (exit $code)"

# The bot pushes again before a push job for the old head runs.
git -C "$t/dev" -c user.name=dev -c user.email=dev@example.com commit --quiet --allow-empty -m "Bot update"
git -C "$t/dev" push --quiet origin "$branch"
run_push_job "$t/push-again" "$root_tar" "$unchanged"
code=$?
[[ $code -eq 0 ]] && grep -q "moved or was deleted since this run started" "$t/push-again.log" && ok "a lost push race ends without an error" || { bad "a lost push race ends without an error (exit $code)"; cat "$t/push-again.log"; }
grep -q '^HEAD_REF=' "$t/push-again.spy-env" && ! grep -q 'GIT_CONFIG_VALUE_0\|not-a-real-token' "$t/push-again.spy-env" \
  && ok "only git sees the push credential" || bad "only git sees the push credential"

BROKEN_ORIGIN=1 run_push_job "$t/push-broken" "$root_tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && ! grep -q "since this run started" "$t/push-broken.log" \
  && ok "an unreachable remote fails the push job" || bad "an unreachable remote fails the push job (exit $code)"

# A branch deleted during the run, as when the pull request merged, stays
# deleted.
moved=$(git -C "$t/remote.git" rev-parse "refs/heads/$branch")
DELETE_BRANCH=1 run_push_job "$t/push-deleted" "$root_tar" "$unchanged"
code=$?
[[ $code -eq 0 ]] && grep -q "moved or was deleted since this run started" "$t/push-deleted.log" \
  && ! git -C "$t/remote.git" rev-parse --verify --quiet "refs/heads/$branch" > /dev/null \
  && ok "a deleted branch is not pushed again" || { bad "a deleted branch is not pushed again (exit $code)"; cat "$t/push-deleted.log"; }

# An archive cannot change the mode of a lock.
git -C "$t/remote.git" update-ref "refs/heads/$branch" "$head_sha"
mkdir -p "$t/evil-mode" && tar -xf "$root_tar" -C "$t/evil-mode" && chmod 0755 "$t/evil-mode/raeva.lock"
tar -cf "$t/evil-mode/relock.tar" -C "$t/evil-mode" raeva.lock
run_push_job "$t/push-mode" "$t/evil-mode/relock.tar" "$unchanged"
code=$?
[[ $code -eq 0 && "$(git -C "$t/remote.git" ls-tree "refs/heads/$branch" raeva.lock | cut -d' ' -f1)" == 100644 ]] \
  && ok "the lock keeps its mode" || { bad "the lock keeps its mode (exit $code)"; cat "$t/push-mode.log"; }
git -C "$t/remote.git" update-ref "refs/heads/$branch" "$moved"

run_push_job "$t/push-missing" "$unchanged" -
code=$?
[[ $code -ne 0 ]] && grep -q 'artifact not found: raeva-relock-1' "$t/push-missing.log" \
  && ok "refuses a missing artifact" || bad "refuses a missing artifact (exit $code)"
run_push_job "$t/push-missing-all" - -
code=$?
[[ $code -ne 0 ]] && grep -q 'artifact not found: raeva-relock-0' "$t/push-missing-all.log" \
  && ok "refuses no artifacts" || bad "refuses no artifacts (exit $code)"

# A tampered artifact: extra content next to the uploaded file.
mkdir -p "$t/extra"
cp "$root_tar" "$t/extra/"
touch "$t/extra/.injected"
run_push_job "$t/push-extra" "$t/extra" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q 'must hold exactly one regular file' "$t/push-extra.log" \
  && ok "refuses an artifact with an extra file" || bad "refuses an artifact with an extra file (exit $code)"

# A tampered artifact: a nested artifact directory claims another identity.
mkdir -p "$t/nested/raeva-relock-1"
cp "$api_tar" "$t/nested/raeva-relock-1/"
run_push_job "$t/push-nested" "$t/nested" "$api_tar"
code=$?
[[ $code -ne 0 ]] && grep -q 'raeva-relock-0 must hold exactly one regular file' "$t/push-nested.log" \
  && ok "refuses a nested artifact directory" || bad "refuses a nested artifact directory (exit $code)"

# A tampered artifact: a POM next to the lock inside the tar.
mkdir -p "$t/evil" && cp "$t/after/raeva.lock" "$t/after/pom.xml" "$t/evil/"
tar -cf "$t/evil/relock.tar" -C "$t/evil" raeva.lock pom.xml
run_push_job "$t/push-evil" "$t/evil/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q "unexpected file in artifact raeva-relock-0: pom.xml" "$t/push-evil.log" && ok "refuses an archive with other files" || bad "refuses an archive with other files (exit $code)"

# A tampered artifact: the first root's job writes the second root's lock.
run_push_job "$t/push-evil3" "$api_tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q "unexpected file in artifact raeva-relock-0: services/api/raeva.lock" "$t/push-evil3.log" \
  && ok "refuses another root's lock" || bad "refuses another root's lock (exit $code)"

mkdir -p "$t/empty" "$t/same"
tar -cf "$t/empty/relock.tar" --files-from /dev/null
tar -cf "$t/same/relock.tar" -C "$t/dev" raeva.lock
run_push_job "$t/push-empty" "$t/empty/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q 'holds an empty tar' "$t/push-empty.log" \
  && ok "refuses an empty tar" || bad "refuses an empty tar (exit $code)"
run_push_job "$t/push-same" "$t/same/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q 'raeva.lock claims a change but matches HEAD' "$t/push-same.log" \
  && ok "refuses a lock equal to HEAD" || bad "refuses a lock equal to HEAD (exit $code)"
run_push_job "$t/push-mixed" "$t/same/relock.tar" "$api_tar"
code=$?
[[ $code -ne 0 ]] && grep -q 'raeva.lock claims a change but matches HEAD' "$t/push-mixed.log" \
  && ok "refuses an unchanged claim even when another root changed" || bad "refuses an unchanged claim even when another root changed (exit $code)"

# A tampered artifact: a Trusted Checksums file the branch does not have.
mkdir -p "$t/evil5/.mvn/checksums" && printf 'x\n' > "$t/evil5/.mvn/checksums/checksums.sha1"
tar -cf "$t/evil5/relock.tar" -C "$t/evil5" .mvn/checksums/checksums.sha1
run_push_job "$t/push-evil5" "$t/evil5/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q "checksums.sha1 is not a committed file" "$t/push-evil5.log" && ok "refuses a file the branch does not have" || bad "refuses a file the branch does not have (exit $code)"

# Artifact names that only look like an index cannot satisfy an exact fetch.
for name in raeva-relock-00 raeva-relock-18446744073709551616 raeva-relock-+0; do
  dir="$t/push-name-$name"
  mkdir -p "$dir.store/$name"
  cp "$root_tar" "$dir.store/$name/"
  run_push_job "$dir" - "$unchanged"
  code=$?
  [[ $code -ne 0 ]] && grep -q 'artifact not found: raeva-relock-0' "$dir.log" \
    && ok "refuses artifact $name as root 0" || bad "refuses artifact $name as root 0 (exit $code)"
done

# An unrequested artifact cannot add files to a listed root.
run_push_job "$t/push-unlisted" "$unchanged" "$unchanged" "$root_tar"
code=$?
[[ $code -eq 0 ]] && [[ "$(cat "$t/push-unlisted.store/requests")" == $'raeva-relock-0\nraeva-relock-1' ]] \
  && ok "does not fetch an artifact of no listed root" || bad "does not fetch an artifact of no listed root (exit $code)"

# A tampered artifact: a path that leaves the checkout.
# GNU tar strips a leading ../ when it writes an archive, so Python writes it.
mkdir -p "$t/evil4"
python3 -I -c 'import sys, tarfile
with tarfile.open(sys.argv[1], "w") as tar: tar.add(sys.argv[2], arcname="services/../raeva.lock")' \
  "$t/evil4/relock.tar" "$t/after/raeva.lock"
run_push_job "$t/push-evil4" "$t/evil4/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q "unexpected file in artifact raeva-relock-0: services/../raeva.lock" "$t/push-evil4.log" && ok "refuses a path with .." || bad "refuses a path with .. (exit $code)"

# A tampered artifact: raeva.lock as a symlink.
mkdir -p "$t/evil2" && ln -s /etc/passwd "$t/evil2/raeva.lock"
tar -cf "$t/evil2/relock.tar" -C "$t/evil2" raeva.lock
run_push_job "$t/push-evil2" "$t/evil2/relock.tar" "$unchanged"
code=$?
[[ $code -ne 0 ]] && grep -q "not a regular file" "$t/push-evil2.log" && ok "refuses a symlink in the artifact" || bad "refuses a symlink in the artifact (exit $code)"

# A relock leg fails when matrix.root and ROOTS differ, where the push job
# would ignore the extra artifact.
for case in '["."]|1|services/api|2' '["services/api", "."]|0|.|2'; do
  IFS='|' read -r roots index root total <<< "$case"
  mkdir -p "$t/mismatch.temp"
  (cd "$t/after" && env ROOTS="$roots" TOTAL="$total" ROOT="$root" INDEX="$index" RUNNER_TEMP="$t/mismatch.temp" \
    GITHUB_OUTPUT=/dev/null bash -e "$t/diff.sh" > "$t/mismatch.log" 2>&1)
  code=$?
  [[ $code -ne 0 ]] && grep -q '::error::matrix.root and ROOTS must list the same roots' "$t/mismatch.log" \
    && [[ ! -e "$t/mismatch.temp/relock" ]] && ok "a leg fails when ROOTS is $roots" || bad "ROOTS $roots (exit $code)"
done

# A committed checksum file with no changes must stay out of the tar.
git clone --quiet "$t/remote.git" "$t/diff-checksums"
git -C "$t/diff-checksums" checkout --quiet "$head_sha"
mkdir -p "$t/diff-checksums/.mvn/checksums" "$t/diff-checksums.temp"
printf 'x\n' > "$t/diff-checksums/.mvn/checksums/checksums.sha256"
(cd "$t/diff-checksums" && git add .mvn/checksums/checksums.sha256 && git -c user.name=dev -c user.email=dev@example.com commit --quiet -m "Add checksums")
cp "$t/after/raeva.lock" "$t/diff-checksums/"
(cd "$t/diff-checksums" && env ROOTS='["."]' TOTAL=1 ROOT=. INDEX=0 RUNNER_TEMP="$t/diff-checksums.temp" \
  GITHUB_OUTPUT="$t/diff-checksums.out" bash -e "$t/diff.sh" > "$t/diff-checksums.log" 2>&1)
code=$?
[[ $code -eq 0 ]] && [[ "$(tar -tf "$t/diff-checksums.temp/relock/0/relock.tar")" == raeva.lock ]] \
  && ok "archives only files that changed" || bad "archives only files that changed (exit $code)"

# Relock keeps the recorded platforms and does not add the runner's own.
mkdir -p "$t/mac-only" && cp "$PROJECT/pom.xml" "$t/mac-only/"
"$RAEVA_BUILD" -q -C "$t/mac-only" sync --platforms macos-aarch64 >/dev/null 2>&1
mkdir -p "$t/mac-only.temp"
(cd "$t/mac-only" && env RAEVA_BIN="$RAEVA_BUILD" RUNNER_TEMP="$t/mac-only.temp" bash "$here/scripts/check.sh" relock > "$t/mac-only.log" 2>&1)
only=$("$RAEVA_BUILD" --json -C "$t/mac-only" lock info | jq -r '[.data.platforms[].platform] | unique | join(",")')
[[ "$only" == macos-aarch64 ]] && ok "relock adds no platform" || bad "relock adds no platform ($only)"

relock_in() { # <dir>: runs check.sh relock there with its own outputs
  mkdir -p "$1.temp"
  : > "$1.out"; : > "$1.summary"
  (cd "$1" && env RAEVA_BIN="$RAEVA_BUILD" RUNNER_TEMP="$1.temp" GITHUB_OUTPUT="$1.out" \
    GITHUB_STEP_SUMMARY="$1.summary" bash "$here/scripts/check.sh" relock > "$1.log" 2>&1)
}

# JDK selection stays in config; --platforms must contain only OS/architecture.
mkdir -p "$t/jdks"
cp "$PROJECT/pom.xml" "$t/jdks/"
printf '[lock]\njdks = ["17", "21"]\n' > "$t/jdks/raeva.toml"
"$RAEVA_BUILD" -q -C "$t/jdks" sync --platforms linux-x86_64,macos-aarch64 > "$t/jdks-setup.log" 2>&1
code=$?
[[ $code -eq 0 ]] && ok "writes a lock for two JDKs and two platforms" || { bad "multi-JDK setup (exit $code)"; cat "$t/jdks-setup.log"; }
lock_targets() {
  "$RAEVA_BUILD" --json -C "$1" lock info | jq -r '[.data.platforms[] | .platform + "@" + .jdk] | sort | join(",")'
}
expected_targets=linux-x86_64@17,linux-x86_64@21,macos-aarch64@17,macos-aarch64@21
relock_in "$t/jdks"
code=$?
[[ $code -eq 0 && "$(lock_targets "$t/jdks")" == "$expected_targets" ]] \
  && ok "relock preserves every platform and JDK" || { bad "multi-JDK relock (exit $code)"; cat "$t/jdks.log"; }
# A conflict between two locks that both read, as a merge of two relocked
# branches leaves it: the sync keeps the pins of both sides and every
# platform and JDK the text names.
conflict_of() { # <ours> <theirs>: one conflict around the whole file
  printf '<<<<<<< ours\n'; cat "$1"; printf '=======\n'; cat "$2"; printf '>>>>>>> theirs\n'
}
cp "$t/jdks/raeva.lock" "$t/jdks-ours.lock"
sed 's/^config_hash = "[0-9a-f]*"/config_hash = "0"/' "$t/jdks-ours.lock" > "$t/jdks-theirs.lock"
conflict_of "$t/jdks-ours.lock" "$t/jdks-theirs.lock" > "$t/jdks/raeva.lock"
relock_in "$t/jdks"
code=$?
[[ $code -eq 0 && "$(lock_targets "$t/jdks")" == "$expected_targets" ]] \
  && ok "a conflicted lock keeps every platform and JDK" || { bad "multi-JDK conflict (exit $code)"; cat "$t/jdks.log"; }
# --frozen checks the JDK it runs on against [lock] jdks, so give it one
# whose release file names the version, whatever the runner's default is.
jdk_home() { # <version>: a JDK home that only has a release file
  mkdir -p "$t/jdk-$1" && printf 'JAVA_VERSION="%s"\n' "$1" > "$t/jdk-$1/release"
  echo "$t/jdk-$1"
}
(cd "$t/jdks" && JAVA_HOME="$(jdk_home 21.0.5)" "$RAEVA_BUILD" -q sync --frozen > "$t/jdks-frozen.log" 2>&1) \
  && ok "regenerated multi-JDK lock passes --frozen" \
  || { bad "multi-JDK frozen check"; cat "$t/jdks-frozen.log"; }
(cd "$t/jdks" && JAVA_HOME="$(jdk_home 25.0.1)" "$RAEVA_BUILD" -q sync --frozen > "$t/jdks-frozen25.log" 2>&1)
code=$?
[[ $code -eq 7 ]] && grep -q 'not this JDK (25.0.1)' "$t/jdks-frozen25.log" \
  && ok "--frozen refuses a JDK the lock does not list" || { bad "unlisted JDK (exit $code)"; cat "$t/jdks-frozen25.log"; }

# The bot branch's lock against main's: other gson pins on each side.
mkdir -p "$t/conflict" && cp "$t/after/pom.xml" "$t/conflict/"
git -C "$t/dev" show main:raeva.lock > "$t/main.lock"
conflict_of "$t/after/raeva.lock" "$t/main.lock" > "$t/conflict/raeva.lock"
"$RAEVA_BUILD" -q -C "$t/conflict" lock info >/dev/null 2>&1 && bad "test setup: the conflicted lock parses"
relock_in "$t/conflict"
code=$?
[[ $code -eq 0 ]] && ok "relock recovers a conflicted lock" || { bad "relock recovers a conflicted lock (exit $code)"; cat "$t/conflict.log"; }
grep -q "^relocked-platforms=$platforms\$" "$t/conflict.out" && ok "conflicted lock keeps every platform" || bad "conflicted lock keeps every platform"
(cd "$t/conflict" && "$RAEVA_BUILD" -q sync --frozen --platforms "$platforms" >/dev/null 2>&1) && ok "rewritten lock passes --frozen" || bad "rewritten lock passes --frozen"
grep -q "raeva.lock written again" "$t/conflict.summary" && ok "relock writes a summary" || bad "relock writes a summary"

# A side that does not read has pins the sync cannot keep, so relock stops
# and names the ways out; it never starts over without them.
mkdir -p "$t/broken" && cp "$t/after/pom.xml" "$t/broken/"
awk 'NR == 4 { print "<<<<<<< HEAD" } { print } NR == 6 { print "======="; print "model_hash = \"0\""; print ">>>>>>> main" }' \
  "$t/after/raeva.lock" > "$t/broken/raeva.lock"
cp "$t/broken/raeva.lock" "$t/broken.before"
relock_in "$t/broken"
code=$?
[[ $code -eq 3 ]] && grep -q "take one side's lock" "$t/broken.log" && cmp -s "$t/broken/raeva.lock" "$t/broken.before" \
  && ok "a conflict side that does not read stops relock" || { bad "unreadable conflict side (exit $code)"; cat "$t/broken.log"; }

# A lock that does not read at all is refused the same way.
mkdir -p "$t/garbage" && cp "$t/after/pom.xml" "$t/garbage/" && printf 'garbage' > "$t/garbage/raeva.lock"
relock_in "$t/garbage"
code=$?
[[ $code -eq 3 && "$(cat "$t/garbage/raeva.lock")" == garbage ]] && ok "relock refuses a lock that does not read" \
  || { bad "relock refuses a lock that does not read (exit $code)"; cat "$t/garbage.log"; }

echo "passed $pass, failed $fail"
[[ $fail -eq 0 ]]
