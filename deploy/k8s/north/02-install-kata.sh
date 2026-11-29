#!/usr/bin/env bash
# Install Kata Containers via the official kata-deploy Helm chart.
#
# kata-deploy runs a one-shot DaemonSet that copies /opt/kata/bin, the guest
# kernels and the configuration-*.toml files onto every node and drops a
# containerd config-v3 fragment that registers every Kata runtime handler with
# privileged_without_host_devices = true. No manual containerd edits needed.
#
# Env:
#   CUBEPOD_KATA_VERSION=4.4.0     kata-deploy chart version
#   CUBEPOD_KATA_NODES=            Optional node selector label expression; empty = all nodes
set -euo pipefail

export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
VERSION="${CUBEPOD_KATA_VERSION:-4.4.0}"
NODES="${CUBEPOD_KATA_NODES:-}"

if kubectl -n kube-system get ds kata-deploy >/dev/null 2>&1 \
   || ls /opt/kata/bin/containerd-shim-kata-v2 >/dev/null 2>&1; then
  echo "kata-deploy already present on this node (/opt/kata/bin exists); skipping"
  kubectl get runtimeclass 2>/dev/null | grep -c kata || true
  exit 0
fi

ARGS=(upgrade --install kata-deploy
  "oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy"
  --version "${VERSION}"
  --namespace kata-system --create-namespace
  --set k8sDistribution=k3s
  --wait --timeout 10m)
if [[ -n "$NODES" ]]; then ARGS+=(--set "nodeSelector[${NODES%%=*}]=${NODES#*=}"); fi

echo "Installing kata-deploy ${VERSION}"
helm "${ARGS[@]}"

# kata-deploy's DaemonSet deletes itself after all nodes are done; what remains
# is /opt/kata on each node plus the containerd runtime fragment.
for i in $(seq 1 90); do
  if [[ -x /opt/kata/bin/containerd-shim-kata-v2 ]] \
     && grep -q 'runtimes.kata-qemu\]' /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/kata-deploy.toml 2>/dev/null; then
    echo "Kata runtime handlers registered:"; break
  fi
  sleep 5
done
grep -o 'runtimes\.kata-[a-z0-9-]*\]' /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/kata-deploy.toml | sort -u | sed 's/runtimes.//; s/\]//'
