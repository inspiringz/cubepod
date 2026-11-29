#!/usr/bin/env bash
# Install or upgrade CubePod from the local Helm chart.
#
# Two image sources:
#   CUBEPOD_IMAGE_SOURCE=local     (default) Build images on this workstation,
#                                  docker save | ssh | ctr import into the node,
#                                  then install with pullPolicy: Never.
#   CUBEPOD_IMAGE_SOURCE=registry  Install the published OCI chart and pull the
#                                  release images. Default: the fork's chart
#                                  oci://ghcr.io/inspiringz/charts/cubepod:<version>
#                                  and ghcr.io/inspiringz/cubepod-*:<tag>. Override
#                                  with CUBEPOD_IMAGE_REGISTRY / CUBEPOD_IMAGE_OWNER /
#                                  CUBEPOD_IMAGE_TAG (v0.8.1-fork.N, or main-<sha> for
#                                  a main-branch dev build) / CUBEPOD_CHART_VERSION
#                                  (defaults to the tag without "v"; required for
#                                  main-<sha> builds, taken from the workflow summary).
#
# Env (local source):
#   CUBEPOD_NODE_SSH=user@host      SSH target for ctr import (default: none, images must
#                                   already be present in the node's containerd)
#   CUBEPOD_IMAGE_TAG=dev           Image tag used for the cubepod-local/* images
#   CUBEPOD_SKIP_BUILD=1            Skip docker build, only ship/import
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../../.." && pwd)"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

SOURCE="${CUBEPOD_IMAGE_SOURCE:-local}"
TAG="${CUBEPOD_IMAGE_TAG:-dev}"
IMAGE_REGISTRY="${CUBEPOD_IMAGE_REGISTRY:-ghcr.io}"
IMAGE_OWNER="${CUBEPOD_IMAGE_OWNER:-inspiringz}"
NODE_SSH="${CUBEPOD_NODE_SSH:-}"
RELEASE="${CUBEPOD_RELEASE:-cubepod}"
NS="${CUBEPOD_NAMESPACE:-cubepod-system}"
EXTRA_VALUES="${CUBEPOD_EXTRA_VALUES:-}"

if [[ "$SOURCE" == "registry" ]]; then
  # A release tag (v0.8.1-fork.N) or a main-branch test build (main-<sha>,
  # built by .github/workflows/main-build.yml; pass CUBEPOD_CHART_VERSION too).
  if [[ "$TAG" == "dev" ]]; then
    echo "CUBEPOD_IMAGE_SOURCE=registry needs CUBEPOD_IMAGE_TAG (e.g. v0.8.1-fork.2, or main-<sha> for a dev build)" >&2
    exit 2
  fi
  echo "Using public images ${IMAGE_REGISTRY}/${IMAGE_OWNER}/cubepod-*:${TAG}"
  HELM_VALUES=()   # values.yaml pins cubepod-local; start from chart defaults instead
elif [[ "$SOURCE" == "local" ]]; then
  if [[ "${CUBEPOD_SKIP_BUILD:-0}" != "1" ]]; then
    echo "Building images (${TAG})"
    for img in controller gateway egress podd sandbox; do
      docker build -q -f "${REPO}/images/${img}/Dockerfile" -t "cubepod-local/${img}:${TAG}" "${REPO}" >/dev/null
    done
  fi
  if [[ -n "$NODE_SSH" ]]; then
    echo "Shipping images to ${NODE_SSH}"
    docker save $(for img in controller gateway egress podd sandbox; do echo "cubepod-local/${img}:${TAG}"; done) \
      | gzip | ssh "$NODE_SSH" 'sudo -n ctr -n k8s.io images import -'
  fi
fi

if [[ "$SOURCE" == "registry" ]]; then
  CHART="oci://${IMAGE_REGISTRY}/${IMAGE_OWNER}/charts/cubepod"
  CHART_VERSION="${CUBEPOD_CHART_VERSION:-${TAG#v}}"
else
  echo "Packaging chart"
  CHART="$(mktemp -d)/cubepod.tgz"
  CHART_VERSION=""
  helm package "${REPO}/deploy/helm/cubepod" --destination "$(dirname "$CHART")" >/dev/null
fi

# The north profile (runtime class, storage class, NodePort, warm pool, feature
# gates) applies in both modes; the image block below re-points it at the
# chosen source.
HELM_VALUES=(-f "${HERE}/values.yaml")
if [[ -n "$EXTRA_VALUES" ]]; then HELM_VALUES+=(-f "$EXTRA_VALUES"); fi

# Image overrides. local: values.yaml pins every image to tag "dev", re-tag when
# CUBEPOD_IMAGE_TAG differs. registry: chart defaults already point at
# ghcr.io/cubeplexai/*; re-point when registry/owner/tag differ from the default.
if [[ "$SOURCE" == "registry" ]]; then
  TAG_OVERRIDE="$(mktemp)"
  cat > "$TAG_OVERRIDE" <<YAML
global:
  imageRegistry: "${IMAGE_REGISTRY}"
  repository: "${IMAGE_OWNER}"
gateway:
  image: {registry: "${IMAGE_REGISTRY}", repository: "${IMAGE_OWNER}/cubepod-gateway", tag: "${TAG}", pullPolicy: IfNotPresent}
controller:
  image: {registry: "${IMAGE_REGISTRY}", repository: "${IMAGE_OWNER}/cubepod-controller", tag: "${TAG}", pullPolicy: IfNotPresent}
egress:
  image: {registry: "${IMAGE_REGISTRY}", repository: "${IMAGE_OWNER}/cubepod-egress", tag: "${TAG}", pullPolicy: IfNotPresent}
runtime:
  poddInjectorImage: "${IMAGE_REGISTRY}/${IMAGE_OWNER}/cubepod-podd:${TAG}"
  defaultSandboxImage: "${IMAGE_REGISTRY}/${IMAGE_OWNER}/cubepod-sandbox:${TAG}"
YAML
  HELM_VALUES+=(-f "$TAG_OVERRIDE")
elif [[ "$TAG" != "dev" ]]; then
  TAG_OVERRIDE="$(mktemp)"
  cat > "$TAG_OVERRIDE" <<YAML
gateway:
  image: {tag: "${TAG}"}
controller:
  image: {tag: "${TAG}"}
egress:
  image: {tag: "${TAG}"}
runtime:
  poddInjectorImage: "cubepod-local/podd:${TAG}"
  defaultSandboxImage: "cubepod-local/sandbox:${TAG}"
YAML
  HELM_VALUES+=(-f "$TAG_OVERRIDE")
fi

echo "Installing CubePod release ${RELEASE} (${SOURCE} images, tag ${TAG})"
if [[ -n "$CHART_VERSION" ]]; then
  helm upgrade --install "${RELEASE}" "$CHART" --version "$CHART_VERSION" \
    --namespace "${NS}" --create-namespace \
    ${HELM_VALUES[@]+"${HELM_VALUES[@]}"} --wait --timeout 5m
else
  helm upgrade --install "${RELEASE}" "$CHART" \
    --namespace "${NS}" --create-namespace \
    ${HELM_VALUES[@]+"${HELM_VALUES[@]}"} --wait --timeout 5m
fi
if [[ -n "${TAG_OVERRIDE:-}" ]]; then rm -f "$TAG_OVERRIDE"; fi

kubectl -n "${NS}" get pods
echo "Gateway NodePort:"; kubectl -n "${NS}" get svc cubepod-gateway
