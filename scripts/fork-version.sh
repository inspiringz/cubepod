#!/usr/bin/env bash
# Fork release helper: derive a chart/image version from a fork tag and rewrite
# the in-tree version references for the CI build. Nothing here is committed;
# the workflow runs it on a fresh checkout before building.
#
# Tag format:  v<upstream>.<patch>-fork.<n>     e.g. v0.8.1-fork.3
# Chart semver: <upstream>.<patch>-fork.<n>     e.g. 0.8.1-fork.3
# Python (PEP 440): <upstream>.<patch>+fork.<n>  e.g. 0.8.1+fork.1
#   (PEP 440 has no "below the release" form that sorts like SemVer; the SDK is
#   not published to PyPI, the local segment only has to be a valid version.)
#
# SemVer ordering: 0.8.1-fork.3 < 0.8.1 < 0.8.2-fork.1. A fork prerelease is
# always "below" the upstream release it is based on, so after rebasing onto the
# next upstream release Helm sees the new fork tag as an upgrade.
#
# Usage:
#   scripts/fork-version.sh print  <tag> [owner]      # prints chart version
#   scripts/fork-version.sh apply  <tag> <owner>      # rewrites the working tree
#   scripts/fork-version.sh dev    <sha> <chart-version> <owner>
#       # main-branch test build: image tag main-<sha>, chart version
#       # <upstream>-dev.<n> (a SemVer prerelease), same rewrites otherwise.
#       # Not a release; used to validate main on a test cluster before tagging.
set -euo pipefail

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

cmd="${1:-}"; tag="${2:-}"; owner="${3:-}"

if [[ "$cmd" == "dev" ]]; then
  # dev <sha> <chart-version> <owner>
  sha="${2:-}"; chart_version="${3:-}"; owner="${4:-}"
  [[ -n "$sha" && -n "$chart_version" && -n "$owner" ]] || usage
  if [[ ! "$chart_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+$ ]]; then
    echo "fork-version: dev chart version must look like 0.8.1-dev.N, got '$chart_version'" >&2
    exit 2
  fi
  tag="main-${sha}"
  base="${chart_version%%-dev.*}"
  pep440_version="${base}+dev.$(date +%s)"
  cmd="apply"
elif [[ "$cmd" == "print" || "$cmd" == "apply" ]]; then
  [[ -n "$tag" ]] || usage
  base="${tag#v}"
  if [[ ! "$base" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-fork\.([0-9]+)$ ]]; then
    echo "fork-version: tag must look like v0.8.1-fork.N, got '$tag'" >&2
    exit 2
  fi
  upstream="${BASH_REMATCH[1]}"
  n="${BASH_REMATCH[2]}"
  chart_version="${upstream}-fork.${n}"
  pep440_version="${upstream}+fork.${n}"
else
  usage
fi

if [[ "$cmd" == "print" ]]; then
  echo "$chart_version"
  exit 0
fi
[[ "$cmd" == "apply" ]] || usage
[[ -n "$owner" ]] || { echo "fork-version: apply needs <owner>" >&2; exit 2; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# --- rewrite -----------------------------------------------------------------
# Every image reference points at the fork owner's GHCR and the fork tag.
# Comment-only occurrences ("Added in v0.8.1") are intentionally left alone.
sed_i() { sed -i.bak "$1" "$2" && rm -f "$2.bak"; }

# Helm chart + values
sed_i "s/^version: .*/version: ${chart_version}/" deploy/helm/cubepod/Chart.yaml
sed_i "s/^appVersion: .*/appVersion: \"${chart_version}\"/" deploy/helm/cubepod/Chart.yaml
sed_i "s#ghcr.io/cubeplexai/cubepod-\([a-z-]*\):v0\.8\.1#ghcr.io/${owner}/cubepod-\1:${tag}#g" deploy/helm/cubepod/values.yaml
sed_i "s#ghcr.io/cubeplexai/cubepod-\([a-z-]*\):v0\.8\.1#ghcr.io/${owner}/cubepod-\1:${tag}#g" deploy/helm/cubepod/templates/_helpers.tpl
sed_i 's/tag: "v0\.8\.1"/tag: "'"${tag}"'"/g' deploy/helm/cubepod/values.yaml
# Split-form image references: registry/repository/tag are separate keys.
sed_i "s#repository: \"cubeplexai/cubepod-#repository: \"${owner}/cubepod-#g" deploy/helm/cubepod/values.yaml
sed_i "s#^  repository: \"cubeplexai\"#  repository: \"${owner}\"#" deploy/helm/cubepod/values.yaml
sed_i 's#($img.repository | default "cubeplexai/cubepod-egress")#($img.repository | default "'"${owner}"'/cubepod-egress")#' deploy/helm/cubepod/templates/_helpers.tpl
sed_i 's#($img.tag | default "v0\.8\.1")#($img.tag | default "'"${tag}"'")#' deploy/helm/cubepod/templates/_helpers.tpl

# Go default image references + binary version
sed_i "s#ghcr.io/cubeplexai/cubepod-\([a-z-]*\):v0\.8\.1#ghcr.io/${owner}/cubepod-\1:${tag}#g" \
  cmd/cubepod-controller/main.go cmd/cubepod-gateway/main.go
sed_i "s/var Version = \"v0\.8\.1\"/var Version = \"${tag}\"/" pkg/version/version.go

# Python / TypeScript SDK versions (so `pip show` / package.json match the tag)
sed_i "s/^version = \"0\.8\.1\"/version = \"${pep440_version}\"/" sdks/python/pyproject.toml
sed_i "s/^__version__ = \"0\.8\.1\"/__version__ = \"${pep440_version}\"/" sdks/python/cubepod/__init__.py
node -e "const fs=require('fs');const p='sdks/typescript/package.json';const j=JSON.parse(fs.readFileSync(p));j.version='${chart_version}';fs.writeFileSync(p,JSON.stringify(j,null,2)+'\n')"

echo "fork-version: applied ${tag} (chart ${chart_version}) owner=${owner}"
