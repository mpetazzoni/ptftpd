# Releasing

`.github/workflows/publish.yml` publishes to PyPI and attaches Debian/Ubuntu
`.deb` packages to the GitHub release when a release is published: it checks
out the release tag, verifies it matches `ptftplib/version.py` (and
`debian/changelog`), runs tests and package checks, uploads the wheel/sdist
with provenance, and then builds and uploads the `.deb` packages.

The workflows target `main`, the repository's default branch. All release work
happens on `main`.

## Preconditions

- **Version:** `ptftplib/version.py` is the single source of truth (currently
  `2.0.0`); `pyproject.toml` reads it via hatchling. The tag must be
  `ptftpd-<version>`. `publish.yml` asserts the release tag matches the
  version; never hardcode a version in the workflow.
- **Changelog and PR:** add the matching `CHANGELOG.rst` and
  `debian/changelog` entries, open a PR to `main`, and merge only when all
  workflows are green on `main`:
  - `ci.yml`: pytest on Python 3.11–3.15; pre-commit, `uv build`,
    `twine check`.
  - `integration.yml`: Docker tests via
    `bash tests/integration/run_container_tests.sh`.
  - `debian.yml`: `.deb` build, `lintian`, and multi-distro install smoke
    tests via `bash scripts/build-debs.sh`.
- **PyPI is immutable:** published versions/files cannot be replaced or
  reused. Fix a bad release forward with a new version.
- **One-time PyPI trusted publisher** (no API token): owner `mpetazzoni`,
  repository `ptftpd`, workflow `publish.yml`, environment `pypi`. The
  `publish` job uses `environment: pypi` with `id-token: write`,
  `attestations: write`, `actions: read`, `contents: read`; approval optional.

## Preflight on `main`

```bash
git switch main
git pull --ff-only
git fetch --tags origin
git status --porcelain                      # must be empty

VERSION=$(uv run --frozen python -c 'from ptftplib.version import version; print(version)')
echo "Releasing ptftpd-$VERSION"
grep -n "^${VERSION} " CHANGELOG.rst
head -n 1 debian/changelog   # expect: ptftpd (<VERSION>-1) unstable; ...

RELEASE_SHA=$(git rev-parse HEAD)
gh run list --workflow ci.yml --branch main --commit "$RELEASE_SHA" \
  --json workflowName,status,conclusion,headSha
gh run list --workflow integration.yml --branch main --commit "$RELEASE_SHA" \
  --json workflowName,status,conclusion,headSha
gh run list --workflow debian.yml --branch main --commit "$RELEASE_SHA" \
  --json workflowName,status,conclusion,headSha
# All three must be completed/success for RELEASE_SHA.

git ls-remote --tags origin "refs/tags/ptftpd-$VERSION"   # must be empty
gh release view "ptftpd-$VERSION"                        # must not exist
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://pypi.org/pypi/ptftpd/$VERSION/json"           # expect 404

uv run --frozen pytest -q
uv run --frozen pre-commit run --all-files
rm -rf dist && uv build && uv run --frozen twine check dist/*
```

`dist/` is ignored; do not commit it.

## Create, monitor and verify

```bash
# Publish directly:
gh release create "ptftpd-$VERSION" \
  --target main --title "ptftpd $VERSION" --generate-notes

# Or create a draft, review it, then publish:
# gh release create "ptftpd-$VERSION" --target main \
#   --title "ptftpd $VERSION" --generate-notes --draft
# gh release edit "ptftpd-$VERSION" --draft=false

# Select the publish run for RELEASE_SHA; re-run if empty (it may appear late).
RUN_ID=$(gh run list --workflow publish.yml --commit "$RELEASE_SHA" \
  --limit 1 --json databaseId --jq '.[0].databaseId')
gh run watch "$RUN_ID" --exit-status
gh run view "$RUN_ID" --log-failed        # on failure

git fetch --tags origin
test "$(git rev-list -n1 "ptftpd-$VERSION^{commit}")" = "$RELEASE_SHA"
gh release view "ptftpd-$VERSION" \
  --json tagName,targetCommitish,isDraft,isPrerelease,url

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

The release must not be a draft and its tag commit must equal `RELEASE_SHA`.
Open `https://pypi.org/project/ptftpd/$VERSION/` and confirm **Provenance**
attestations for the published files.

## Failure handling

- **Build job failed:** `publish` has `needs: build`, so nothing reaches PyPI.
  Check `gh run view "$RUN_ID" --log-failed`; common causes are a tag/version
  mismatch, failing tests or `twine check`. Fix and retry.
- **Wrong tag/release, nothing on PyPI:** delete and restart from preflight:

  ```bash
  gh release delete "ptftpd-$VERSION" --cleanup-tag --yes
  git tag -d "ptftpd-$VERSION" 2>/dev/null || true
  ```

- **Version already on PyPI:** do not reuse it or its tag. Bump
  `ptftplib/version.py` and `CHANGELOG.rst`, merge a PR to `main`, and release
  the new `ptftpd-<version>`.
- **Transient rerun:** only if the commit/version is correct and no files
  reached PyPI, run `gh run rerun "$RUN_ID" --failed`. Otherwise fix forward.

## Debian packaging

Debian/Ubuntu packages use source format `3.0 (quilt)` with versions in
`<upstream>-<revision>` form (for example, upstream `2.0.0` maps to
`2.0.0-1`) and produce two `Architecture: all` packages: `python3-ptftplib`
(library) and `ptftpd` (CLI tools and man pages).

- **New upstream release:** prepend a matching `ptftpd (<version>-1) unstable`
  entry with a valid RFC 2822 timestamp to `debian/changelog` in the same PR
  as the `ptftplib/version.py` and `CHANGELOG.rst` bump.
- **Local build and smoke tests:** run `bash scripts/build-debs.sh [OUTPUT_DIR]`
  (requires Docker or Colima). This builds inside `debian:trixie`, runs the
  pytest suite and `lintian` (failing on errors), exports the `.deb` files to
  `OUTPUT_DIR`, and smoke-tests installation on `debian:trixie`,
  `ubuntu:noble`, `ubuntu:resolute`, and `debian:bookworm`.
- **CI and releases:** `.github/workflows/debian.yml` runs `scripts/build-debs.sh`
  on pull requests and pushes to `main` and uploads the `.deb` files as a
  workflow artifact. On published releases, the `debian` job in
  `.github/workflows/publish.yml` runs after PyPI publishing succeeds, builds
  from the release tag, and attaches both `.deb` files to the GitHub release.
- **Packaging-only revision (e.g. `2.0.0-2`):** when fixing only `debian/`
  without upstream code changes, leave `ptftplib/version.py` unchanged and
  add a `2.0.0-2` entry to `debian/changelog`. Do **not** republish to PyPI
  or retag `ptftpd-2.0.0`; merge the PR to `main`, build the updated `.deb`
  files with `scripts/build-debs.sh` (or download them from the `debian.yml`
  artifact), and attach them to the existing GitHub release with
  `gh release upload ptftpd-2.0.0 ptftpd_2.0.0-2_all.deb python3-ptftplib_2.0.0-2_all.deb`.
