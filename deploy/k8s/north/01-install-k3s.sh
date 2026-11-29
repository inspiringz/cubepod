#!/usr/bin/env bash
# Install a single-node k3s server (control-plane + agent on the same host).
# Skipped automatically if k3s is already installed.
#
# Env:
#   CUBEPOD_K3S_VERSION=v1.37.2+k3s1   Pin the k3s version (must match the node's arch)
#   CUBEPOD_K3S_NODE_IP=<ip>           Advertise/load-balance IP (default: primary IPv4)
#   CUBEPOD_K3S_TOKEN=<token>          Optional cluster token; generated if unset
set -euo pipefail

VERSION="${CUBEPOD_K3S_VERSION:-v1.37.2+k3s1}"
NODE_IP="${CUBEPOD_K3S_NODE_IP:-$(hostname -I | awk '{print $1}')}"
TOKEN="${CUBEPOD_K3S_TOKEN:-}"

if command -v k3s >/dev/null 2>&1 && systemctl is-active --quiet k3s 2>/dev/null; then
  echo "k3s already installed: $(k3s --version | head -1)"; exit 0
fi

[[ $(id -u) -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -n "$NODE_IP" ]] || { echo "could not detect node IP; set CUBEPOD_K3S_NODE_IP" >&2; exit 1; }

INSTALL_ARGS=(server "--node-ip=${NODE_IP}" "--node-external-ip=${NODE_IP}"
  "--write-kubeconfig-mode=644"
  # Gateway Service is NodePort 32380; the sandbox egress sidecar uses nftables.
  "--kubelet-arg=allowed-unsafe-sysctls=net.ipv4.ip_forward,net.ipv4.conf.all.route_localnet")
if [[ -n "$TOKEN" ]]; then INSTALL_ARGS+=("--token=${TOKEN}"); fi

echo "Installing k3s ${VERSION} (node IP ${NODE_IP})"
curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${VERSION}" INSTALL_K3S_EXEC="${INSTALL_ARGS[*]}" sh -

# Wait for the node to become Ready.
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
for i in $(seq 1 60); do
  if kubectl get nodes 2>/dev/null | grep -q ' Ready'; then
    echo "k3s node Ready"; kubectl get nodes; exit 0
  fi
  sleep 3
done
echo "k3s did not become Ready in time; check: journalctl -u k3s" >&2
exit 1
