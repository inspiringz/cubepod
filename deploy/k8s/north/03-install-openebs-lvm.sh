#!/usr/bin/env bash
# Install OpenEBS LVM-LocalPV and the cubepod-lvm-block StorageClass.
#
# The VG (default cubepod-vg) must already exist on every node that will host
# sandboxes; 00-preflight.sh --setup-vg creates it from a dedicated disk.
#
# Env:
#   CUBEPOD_VG=cubepod-vg   Volume group referenced by the StorageClass
set -euo pipefail

export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
VG="${CUBEPOD_VG:-cubepod-vg}"
HERE="$(cd "$(dirname "$0")" && pwd)"

if kubectl -n openebs get deploy openebs-lvm-controller >/dev/null 2>&1; then
  echo "OpenEBS LVM driver already installed in namespace openebs; skipping operator"
else
  echo "Installing OpenEBS LVM-LocalPV operator"
  kubectl apply -f "${HERE}/../openebs-lvm-operator.yaml"
  kubectl -n openebs rollout status deploy/openebs-lvm-controller --timeout=5m
  kubectl -n openebs rollout status ds/openebs-lvm-node --timeout=5m
fi

# StorageClass points at the VG; regenerate when the VG name differs.
sc="${HERE}/../cubepod-lvm-sc.yaml"
if [[ "$VG" != "cubepod-vg" ]]; then
  sc="$(mktemp)"; sed "s/cubepod-vg/${VG}/g" "${HERE}/../cubepod-lvm-sc.yaml" > "$sc"
fi
kubectl apply -f "$sc"
[[ "$sc" != "${HERE}/../cubepod-lvm-sc.yaml" ]] && rm -f "$sc"

echo "LVMNode objects:"; kubectl get lvmnode 2>/dev/null || true
echo "StorageClass:"; kubectl get sc cubepod-lvm-block
