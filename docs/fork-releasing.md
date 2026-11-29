# Fork release workflow

This repository is a long-lived fork of `cubeplexai/cubepod`. It tracks upstream
releases and carries a small set of fork-only changes on top (CEP-0032 egress
work, Kata guest DNS fixes, the `deploy/k8s/north` profile). Upstream's release
process in [releasing.md](releasing.md) does not apply here; this page is the
fork's process.

## Versioning

Fork releases are tagged `v<upstream>-fork.<n>`:

| Tag | Meaning |
| :--- | :--- |
| `v0.8.1` | Upstream release (never created here; fetched from `upstream`) |
| `v0.8.1-fork.1` | First fork build on top of upstream `v0.8.1` |
| `v0.8.1-fork.2` | Next fork build, still on `v0.8.1` |
| `v0.8.2-fork.1` | First fork build after rebasing onto upstream `v0.8.2` |

SemVer places a prerelease **below** the release it is based on, so
`0.8.1-fork.3 < 0.8.1 < 0.8.2-fork.1`. Helm therefore sees both the next fork
build and the next upstream release as upgrades, and a fork tag never collides
with an upstream tag.

Chart version = tag without the leading `v` (`0.8.1-fork.1`). Image tags keep
the `v` (`ghcr.io/<owner>/cubepod-*:v0.8.1-fork.1`).

## Branches

| Branch | Purpose |
| :--- | :--- |
| `upstream/main`, `upstream` tags | Upstream, read-only. `git fetch upstream --tags` |
| `main` | Fork integration branch. Always releasable; CI runs on every push |
| `feat/*` | Feature branches, merged into `main` via PR |

```bash
git remote add upstream https://github.com/cubeplexai/cubepod.git
git fetch upstream --tags
```

## Rebasing onto a new upstream release

```bash
git fetch upstream --tags
git rebase --onto v0.8.2 v0.8.1 main      # replay fork commits onto the new tag
# resolve conflicts (fork-only files such as deploy/k8s/north/ never conflict)
git push --force-with-lease origin main
```

Nothing version-related needs editing: `scripts/fork-version.sh` derives every
version from the next tag. `vNEXT` markers in `website/` are left alone; the
upstream release that follows resolves them.

## Validating main before a release

Every push to `main` runs `main-build.yml`, which publishes a **test build**:
`ghcr.io/<owner>/cubepod-{podd,controller,gateway,egress,sandbox}:main-<sha7>`
and `oci://ghcr.io/<owner>/charts/cubepod:<upstream>-dev.<yyyymmddHHMM>`
(amd64 only, no desktop image, no GitHub Release). Deploy it on the test
cluster with the command printed in the workflow's summary, run
`deploy/k8s/north/05-verify.sh`, and only tag a release once it is green:

```bash
CUBEPOD_IMAGE_SOURCE=registry CUBEPOD_IMAGE_TAG=main-<sha7> \
CUBEPOD_CHART_VERSION=<upstream>-dev.<yyyymmddHHMM> ./04-install-cubepod.sh
./05-verify.sh
```

A tag is therefore always a build that has been verified end-to-end; do not
tag to "try something out" — use the `main-<sha>` build.

## Cutting a fork release

1. `main` is green (CI passed on the last push), the latest `main-<sha>` build
   passed `05-verify.sh` on the test cluster, and the working tree is clean.
2. Tag and push:

   ```bash
   git tag -a v0.8.1-fork.2 -m "based on upstream v0.8.1" main
   git push origin v0.8.1-fork.2
   ```

3. `.github/workflows/release.yml` runs (trigger: `push: tags: v*-fork.*`). It
   needs only the automatic `GITHUB_TOKEN`; no PyPI/npm/Cloudflare secrets.
4. Watch the run. It produces:

| Artifact | Where |
| :--- | :--- |
| `cubepod-<tag>-linux-amd64.tar.gz` — all binaries, `SHA256SUMS` | GitHub Release (prerelease) |
| `cubepod-<tag>.tgz` — Helm chart (same as the OCI chart) | GitHub Release |
| `cubepod-<pyver>-py3-none-any.whl`, `.tar.gz` (sdist) — Python SDK | GitHub Release (not on PyPI) |
| `cubepod-sdk-typescript-<ver>.tgz` — TypeScript SDK | GitHub Release (not on npm) |
| Images `cubepod-{podd,controller,gateway,egress,sandbox,desktop}`, amd64 + arm64 | `ghcr.io/<owner>/cubepod-*:<tag>` |
| Helm chart | `oci://ghcr.io/<owner>/charts/cubepod:<chart-version>` |
| `release-manifest-<tag>.yaml` (image digests) | GitHub Release |

`sandbox-base` and `volume-nfs` are built by CI but not published (not used by
the fork's deployment profile).

The Release body is generated: install command, image digests, and the fork
commits since the upstream tag (`git log v0.8.1..HEAD`), so the notes always
match the tag without a hand-written changelog.

5. If the images are still private after the first release, make them public
   once under `https://github.com/users/<owner>/packages` (Package settings →
   Change visibility). The workflow tries to do this automatically but the
   token may lack the scope.

Re-running a release: Actions → Release → Run workflow → enter the existing
tag. Never move or overwrite an existing tag; cut the next `-fork.<n>`.

## Retracting a broken release

Only while nobody outside the fork depends on the tag (early fork builds, or a
chart/image that is wrong enough to break installs). Actions → **Retract
release** → Run workflow → enter the tag. It deletes the GitHub Release and
the tag's versions of the six `cubepod-*` images from GHCR. The Helm chart
tag usually cannot be deleted through the registry API (GHCR returns 405 for
chart artifacts); the workflow warns and leaves it — remove it by hand at
`https://github.com/users/<owner>/packages/container/charts%2Fcubepod/settings`
if it matters. The git tag is left in place (delete it by hand if it should
never be fetched again). Once a tag has consumers, do not retract it — release the next
`-fork.<n>` instead.

## How versions are injected

`release.yml` checks out the tag, runs `scripts/fork-version.sh apply <tag> <owner>`,
and only then builds. The script rewrites, **in the CI workspace only**:

- `deploy/helm/cubepod/Chart.yaml` (`version`, `appVersion`)
- every `ghcr.io/cubeplexai/cubepod-*:v<old>` image reference in `values.yaml`,
  `_helpers.tpl`, `cmd/cubepod-{controller,gateway}/main.go` → `<owner>`, `<tag>`
- `pkg/version/version.go`, Python `pyproject.toml` / `__init__.py`, TypeScript
  `package.json`

Nothing is committed back, so the tree always carries upstream's version and
rebases cleanly. `fork-version.sh print <tag>` prints the chart version for
scripts.

## Upstream workflows kept as-is

`ci.yml`, `compose-e2e.yml`, `kind-e2e.yml`, `kata-e2e.yml`, `guest-kernel.yml`
need no secrets and run unchanged. `docs.yml` builds and verifies the site on
every push but only deploys to Cloudflare for `cubeplexai` (upstream already
guards the deploy step on `CF_API_TOKEN`).
