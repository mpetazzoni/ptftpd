# Releasing

Releases are built and published to PyPI by `.github/workflows/publish.yml`
when a GitHub release is **published**. The workflow derives the expected
release tag from `ptftplib/version.py`, checks that the tag matches, runs the
tests and package checks, builds the wheel and source distribution, and uploads
them with PyPI provenance attestations.

The CI and integration workflows are configured for the `main` branch, and
all release work happens on `main` after the release pull request is merged.
The repository's default branch is currently `master`; rename it to `main`
(and update local clones/remotes) before the first release so the workflows
run on pushes to the default branch. No GitHub remote settings are assumed to
have been changed yet.

## Release preconditions

- **Single source of truth for the version:** `ptftplib/version.py` (currently
  `version = "2.0.0"`). `pyproject.toml` declares `dynamic = ["version"]` and
  reads it via `[tool.hatch.version] path = "ptftplib/version.py"`.
- **Tag convention:** `ptftpd-<version>`, matching the version in
  `ptftplib/version.py`, for example `ptftpd-2.0.0`. In `publish.yml`, the
  build job asserts
  `github.event.release.tag_name == f"ptftpd-{version}"` and fails before
  uploading if they differ. Never hardcode a version in `publish.yml`.
- **Changelog:** add the matching version entry in `CHANGELOG.rst`.
- **CI must be green on `main`:** both workflows run on `pull_request`, `push`
  to `main`, and `workflow_dispatch`, with `permissions: contents: read`:
  - `.github/workflows/ci.yml`: `test` job runs `uv run --frozen pytest -q` on
    Python 3.11, 3.12, 3.13, 3.14 and 3.15; `checks` job runs
    `uv run --frozen pre-commit run --all-files`, `uv build` and
    `uv run --frozen twine check dist/*`.
  - `.github/workflows/integration.yml`: `container` job runs the Docker
    container integration suite with
    `bash tests/integration/run_container_tests.sh`.

Both workflows must complete with `conclusion: success` on the target commit on
`main` before creating the release.
- **PyPI versions are immutable:** once a version (or any file for that
  version) is on PyPI it cannot be overwritten, deleted or reused. A wrong
  release must be fixed forward with a new version.

## One-time PyPI setup

No PyPI API token is stored in GitHub. Publishing uses PyPI trusted publishing
(OIDC) with the `id-token: write` permission on the `publish` job.

In the `ptftpd` project on PyPI (project management, **Publishing**), add a
GitHub publisher with these exact values:

- Owner: `mpetazzoni`
- Repository: `ptftpd`
- Workflow name: `publish.yml`
- Environment name: `pypi`

Optionally create a `pypi` environment in the GitHub repository settings and
require reviewers or maintainer approval. The `publish` job uses
`environment: pypi`, so publishing then waits for approval before the job runs.
The environment name must match the one configured on PyPI.

## Making a release

Run the commands below from the repository root in one shell so `VERSION`,
`RELEASE_SHA` and `RUN_ID` stay set. If you open a new shell, re-run the step
that defines the variable you need.

### 1. Prepare the release commit on `main`

1. Update `version` in `ptftplib/version.py` and add the corresponding section
   to `CHANGELOG.rst`.
2. Open a pull request to `main`, wait for both `ci.yml` and
   `integration.yml` to pass, and merge it.

Make sure the release PR also passes:

```bash
uv run --frozen pre-commit run --all-files
uv run --frozen pytest -q
uv build
uv run --frozen twine check dist/*
```

### 2. Preflight checks on `main`

```bash
git switch main
git pull --ff-only
git fetch --tags origin
git status --porcelain              # must print nothing (clean tree)

VERSION=$(uv run --frozen python -c 'from ptftplib.version import version; print(version)')
echo "Releasing ptftpd-$VERSION"
grep -n "^${VERSION} " CHANGELOG.rst

# The target commit must have green CI and integration runs on main
RELEASE_SHA=$(git rev-parse HEAD)
gh run list --workflow ci.yml --branch main --commit "$RELEASE_SHA" \
  --json workflowName,status,conclusion,headSha
gh run list --workflow integration.yml --branch main --commit "$RELEASE_SHA" \
  --json workflowName,status,conclusion,headSha

# Confirm the tag and GitHub release do not already exist (both must come back empty/not found)
git ls-remote --tags origin "refs/tags/ptftpd-$VERSION"
gh release view "ptftpd-$VERSION"

# Confirm the version is not already on PyPI (expect HTTP 404)
curl -s -o /dev/null -w '%{http_code}\n' "https://pypi.org/pypi/ptftpd/$VERSION/json"
```

Both workflow queries must report `"status":"completed"` and
`"conclusion":"success"` for `RELEASE_SHA`. If either is missing or not green,
fix that first; do not create the release.

### 3. Local package checks before tagging

```bash
uv run --frozen pytest -q
rm -rf dist
uv build
uv run --frozen twine check dist/*
```

`dist/` is ignored by `.gitignore` and untracked; do not commit it.

### 4. Create and publish the GitHub release

Publishing a release triggers `publish.yml`. Creating a draft does **not**
trigger it. Either publish directly:

```bash
gh release create "ptftpd-$VERSION" \
  --target main \
  --title "ptftpd $VERSION" \
  --generate-notes
```

or create a draft, review the notes, then publish it:

```bash
gh release create "ptftpd-$VERSION" \
  --target main \
  --title "ptftpd $VERSION" \
  --generate-notes \
  --draft
# review/edit the draft, then publish it to trigger publish.yml:
gh release edit "ptftpd-$VERSION" --draft=false
```

Use `--notes-file <file>` instead of `--generate-notes` to supply custom
release notes. `--target main` creates the tag at the current `main` commit;
verify that commit is `RELEASE_SHA`.

### 5. Monitor the publish workflow

```bash
gh run list --workflow publish.yml --limit 5
RUN_ID=$(gh run list --workflow publish.yml --limit 1 --json databaseId --jq '.[0].databaseId')
gh run watch "$RUN_ID" --exit-status
```

On failure, inspect the failed steps:

```bash
gh run view "$RUN_ID" --log-failed
```

If a `pypi` environment approval is required, the run waits until a reviewer
approves it in GitHub Actions before the `publish` job uploads.

### 6. Verify the release

Check the Git tag and GitHub release:

```bash
git fetch --tags origin
test "$(git rev-list -n1 "ptftpd-$VERSION^{commit}")" = "$RELEASE_SHA"
gh release view "ptftpd-$VERSION" --json tagName,targetCommitish,isDraft,isPrerelease,url
```

The release must not be a draft, and its tag commit must match `RELEASE_SHA`.

Check PyPI has the version with both a wheel and an sdist:

```bash
curl -fsS "https://pypi.org/pypi/ptftpd/$VERSION/json" | python3 -c '
import json, sys
expected = sys.argv[1]
data = json.load(sys.stdin)
assert data["info"]["version"] == expected
kinds = {f["packagetype"] for f in data["urls"]}
assert {"bdist_wheel", "sdist"} <= kinds, kinds
print("\n".join(f["filename"] for f in data["urls"]))
' "$VERSION"
```

Finally open `https://pypi.org/project/ptftpd/<version>/` and check the
**Provenance** section (and the workflow run logs) to confirm attestations were
attached to the published files.

## Failure handling

- **Build job failed:** the `publish` job has `needs: build`, so nothing is
  uploaded to PyPI. Read `gh run view "$RUN_ID" --log-failed`. Common causes
  are the tag/version assertion in **Check release version**, failing tests, or
  `twine check` failing. Fix the underlying issue before trying again.
- **Wrong tag or release and nothing on PyPI:** delete the GitHub release and
  its tag, fix the version/commit on `main` if needed, and restart from the
  release step:

  ```bash
  gh release delete "ptftpd-$VERSION" --cleanup-tag --yes
  git tag -d "ptftpd-$VERSION" 2>/dev/null || true
  ```

- **A version already reached PyPI:** never reuse that version or tag. Bump
  `version` in `ptftplib/version.py` and `CHANGELOG.rst` to a new version (for
  example the next patch version), merge a PR to `main`, and create a new
  `ptftpd-<new-version>` release.
- **Rerunning a failed workflow:** if the failure was transient (for example a
  runner or network error), the commit/version is still correct, and no files
  for that version reached PyPI, rerun the failed jobs:

  ```bash
  gh run rerun "$RUN_ID" --failed
  ```

  Do not rerun to work around a version/tag mismatch or a code problem; fix it
  and release again. If any file was already uploaded, PyPI rejects uploads for
  that version, so fix forward with a new version.
