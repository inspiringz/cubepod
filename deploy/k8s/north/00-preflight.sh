#!/usr/bin/env bash
# CubePod single-node / small-cluster node preflight for the "north" profile:
#   k3s + Kata Containers (kata-deploy) + OpenEBS LVM-LocalPV on a dedicated disk.
#
# Run as root on the node that will host sandboxes. Idempotent.
#
# Env:
#   CUBEPOD_DISK=/dev/sdb           Dedicated block device for the sandbox VG (required for --setup-vg)
#   CUBEPOD_VG=cubepod-vg            Volume group name (must match cubepod-lvm-sc.yaml)
#   CUBEPOD_SETUP_VG=0               1 = pvcreate/vgcreate on CUBEPOD_DISK (destructive!)
#   CUBEPOD_MIN_VG_FREE_GB=20        Minimum free space expected in the VG
#   CUBEPOD_SKIP_KVM=0               1 = do not fail when /dev/kvm is missing (nested test setups)
set -euo pipefail

DISK="${CUBEPOD_DISK:-/dev/sdb}"
VG="${CUBEPOD_VG:-cubepod-vg}"
SETUP_VG="${CUBEPOD_SETUP_VG:-0}"
MIN_FREE_GB="${CUBEPOD_MIN_VG_FREE_GB:-20}"
SKIP_KVM="${CUBEPOD_SKIP_KVM:-0}"

pass() { printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✘\033[0m %s\n' "$*" >&2; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }

echo "== CubePod node preflight =="
echo "   disk=${DISK} vg=${VG} setup_vg=${SETUP_VG}"

[[ $(id -u) -eq 0 ]] || { fail "must run as root (sudo)"; exit 1; }

# --- CPU virtualization + /dev/kvm -------------------------------------------
if [[ "$SKIP_KVM" == "1" ]]; then
  warn "skipping /dev/kvm check (CUBEPOD_SKIP_KVM=1)"
else
  if [[ -c /dev/kvm ]]; then
    pass "/dev/kvm present"
  else
    fail "/dev/kvm missing. Enable VT-x/AMD-V (or nested virt in the hypervisor)."
    exit 1
  fi
fi
if grep -qwE 'vmx|svm' /proc/cpuinfo; then
  pass "CPU exposes $(grep -owE 'vmx|svm' /proc/cpuinfo | head -1)"
else
  warn "no vmx/svm flag in /proc/cpuinfo (works only with nested virt already exposed via /dev/kvm)"
fi

# --- Tools -------------------------------------------------------------------
for tool in lsblk pvcreate vgcreate kubectl helm; do
  if command -v "$tool" >/dev/null 2>&1; then
    pass "$tool: $(command -v "$tool")"
  else
    fail "$tool not found"
    MISSING_TOOLS=1
  fi
done
[[ "${MISSING_TOOLS:-0}" -eq 0 ]] || {
  echo
  echo "Install missing tools first:"
  echo "  sudo apt-get install -y lvm2"
  echo "  helm:  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash"
  exit 1
}

# --- LVM volume group ---------------------------------------------------------
if [[ "$SETUP_VG" == "1" ]]; then
  if [[ ! -b "$DISK" ]]; then
    fail "CUBEPOD_DISK=${DISK} is not a block device"
    exit 1
  fi
  if lsblk -no MOUNTPOINT "$DISK" | grep -q .; then
    fail "${DISK} has mounted partitions; refusing to wipe it"
    exit 1
  fi
  echo "   wiping ${DISK} and creating PV + VG ${VG}"
  wipefs -a "$DISK"
  pvcreate -f "$DISK"
  vgcreate -f "$VG" "$DISK"
  pass "created VG ${VG} on ${DISK}"
fi

if vgs --noheadings -o vg_name 2>/dev/null | tr -d ' ' | grep -qx "$VG"; then
  free_gb=$(vgs --noheadings --units g -o vg_free "$VG" | tr -d ' g' | cut -d. -f1)
  size_gb=$(vgs --noheadings --units g -o vg_size "$VG" | tr -d ' g' | cut -d. -f1)
  if (( free_gb >= MIN_FREE_GB )); then
    pass "VG ${VG}: ${size_gb}G total, ${free_gb}G free"
  else
    fail "VG ${VG} has only ${free_gb}G free (< ${MIN_FREE_GB}G). Each sandbox consumes 3G+5G."
    exit 1
  fi
else
  fail "VG ${VG} not found. Re-run with CUBEPOD_SETUP_VG=1 CUBEPOD_DISK=<device>"
  exit 1
fi

# --- Kernel modules needed by Kata/OverlayFS ---------------------------------
for mod in overlay kvm kvm_intel; do
  if lsmod | awk '{print $1}' | grep -qx "${mod}"; then
    pass "module ${mod} loaded"
  else
    warn "module ${mod} not loaded (Kata will try to load it on demand)"
  fi
done

# --- DNS sanity: Go resolvers always send EDNS0, so test with one -------------
if command -v dig >/dev/null 2>&1; then
  upstream=$(grep '^nameserver' /etc/resolv.conf | awk '{print $2}' | head -1)
  if [[ -n "$upstream" ]]; then
    if dig +short +time=2 +tries=1 "@${upstream}" ifconfig.me A >/dev/null 2>&1; then
      pass "upstream DNS ${upstream} answers EDNS0 queries"
    else
      warn "upstream DNS ${upstream} does not answer EDNS0 queries."
      warn "Apply deploy/k8s/north/coredns-forward.yaml after k3s is installed,"
      warn "or sandbox egress lookups will fail with 'no such host'."
    fi
  fi
fi

# --- Kernel sysctls that matter for Kata + block devices ----------------------
if [[ -f /proc/sys/fs/inotify/max_user_watches ]]; then
  watches=$(cat /proc/sys/fs/inotify/max_user_watches)
  (( watches >= 1048576 )) && pass "fs.inotify.max_user_watches=${watches}" \
    || warn "fs.inotify.max_user_watches=${watches} (<1048576); raise for large agent sessions"
fi

echo
pass "preflight complete"
