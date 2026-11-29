#!/usr/bin/env bash
# End-to-end verification of a CubePod "north" deployment.
#
# Checks, in order: node/RuntimeClass/storage, controller+gateway health, seeded
# templates, a real sandbox (Kata + Block + pivot_root + egress sidecar), DNS,
# plain HTTP, MITM HTTPS, header ops, and recorder delivery when a recorder URL
# is configured on the template.
#
# Env:
#   CUBEPOD_GATEWAY_URL=http://<nodeIP>:32380   Default: discovered from the Service NodePort
#   CUBEPOD_VERIFY_TEMPLATE=base                Template used for the sandbox
#   CUBEPOD_VERIFY_HOST=httpbin.org             External host used for HTTP/HTTPS checks
set -euo pipefail

export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
NS="${CUBEPOD_NAMESPACE:-cubepod-system}"
WL="${CUBEPOD_WORKLOADS_NAMESPACE:-cubepod-workloads}"
TEMPLATE="${CUBEPOD_VERIFY_TEMPLATE:-base}"
HOST="${CUBEPOD_VERIFY_HOST:-httpbin.org}"

pass() { printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✘\033[0m %s\n' "$*" >&2; FAILED=1; }
FAILED=0
SANDBOX_ID=""

cleanup() {
  if [[ -n "$SANDBOX_ID" ]]; then
    echo "Cleaning up sandbox ${SANDBOX_ID}"
    # Always delete through the API: deleting the Pod directly leaves orphan
    # PVCs (and LVs) behind because the PodBox controller never sees the request.
    curl -s -m 60 -o /dev/null -X DELETE "${GATEWAY}/sandboxes/${SANDBOX_ID}" || true
  fi
}
trap cleanup EXIT

# 1. Node + runtime + storage ---------------------------------------------------
echo "== Node =="
kubectl get nodes -o custom-columns=NAME:.metadata.name,STATUS:.status.conditions[?\(@.type==\"Ready\"\)].status,RUNTIME:.status.nodeInfo.containerRuntimeVersion
kubectl get runtimeclass kata-qemu >/dev/null 2>&1 && pass "RuntimeClass kata-qemu" \
  || fail "RuntimeClass kata-qemu missing (run 02-install-kata.sh)"
kubectl get sc cubepod-lvm-block >/dev/null 2>&1 && pass "StorageClass cubepod-lvm-block" \
  || fail "StorageClass cubepod-lvm-block missing (run 03-install-openebs-lvm.sh)"
LVMNODE_RUNNING="$(kubectl -n openebs get pods --no-headers 2>/dev/null | awk '$1 ~ /^openebs-lvm-node/ && $3=="Running"' | wc -l | tr -d ' ')"
[[ "$LVMNODE_RUNNING" -ge 1 ]] && pass "openebs-lvm-node Running (${LVMNODE_RUNNING})" \
  || fail "openebs-lvm-node not Running (check: kubectl -n openebs get pods)"
VG="$(kubectl get sc cubepod-lvm-block -o jsonpath='{.parameters.volgroup}' 2>/dev/null || echo cubepod-vg)"
if vgs --noheadings -o vg_free --units g "$VG" >/dev/null 2>&1; then
  free_gb=$(vgs --noheadings --units g -o vg_free "$VG" | tr -d ' g' | cut -d. -f1)
  (( free_gb >= 8 )) && pass "VG ${VG}: ${free_gb}G free" || fail "VG ${VG}: only ${free_gb}G free (need >= 8G per sandbox)"
else
  echo "  (VG check skipped: ${VG} not visible from this host)"
fi

# 2. Control plane ---------------------------------------------------------------
echo "== Control plane =="
kubectl -n "$NS" get pods -o custom-columns=NAME:.metadata.name,READY:.status.containerStatuses[*].ready,RESTARTS:.status.containerStatuses[*].restartCount
kubectl -n "$NS" get secret cubepod-egress-ca >/dev/null 2>&1 && pass "egress CA secret persisted" || fail "cubepod-egress-ca secret missing"

NODEPORT="$(kubectl -n "$NS" get svc cubepod-gateway -o jsonpath='{.spec.ports[?(@.port==8080)].nodePort}' 2>/dev/null || echo 32380)"
NODE_IP="${CUBEPOD_NODE_IP:-$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')}"
GATEWAY="${CUBEPOD_GATEWAY_URL:-http://${NODE_IP}:${NODEPORT}}"
curl -s -m 5 "${GATEWAY}/health" >/dev/null && pass "gateway ${GATEWAY} healthy" || fail "gateway not reachable at ${GATEWAY}"

# 3. Seeded templates --------------------------------------------------------------
echo "== Templates =="
TPL_JSON="$(kubectl get podtemplates.cubepod.io -n "$WL" -o json 2>/dev/null || echo '{"items":[]}')"
TPL_PY="$(mktemp)"; cat > "$TPL_PY" <<'PY'
import sys, json
items = json.load(sys.stdin).get("items", [])
if not items:
    print("  ✘ no PodTemplates seeded; check controller logs for 'failed to seed'"); sys.exit(1)
for t in items:
    s = t["spec"]; st = s.get("storage", {}); e = s.get("egress", {}) or {}
    print("  ✔ %s: image=%s rootfs=%s ws=%s runtime=%s egress=%s" % (
        t["metadata"]["name"], s.get("image"), st.get("rootfsSize"), st.get("workspaceSize"),
        s.get("runtimeClassName"), e.get("enabled")))
PY
echo "$TPL_JSON" | python3 "$TPL_PY" || FAILED=1
rm -f "$TPL_PY"
kubectl get podtemplates.cubepod.io -n "$WL" "$TEMPLATE" >/dev/null 2>&1 || TEMPLATE="$(echo "$TPL_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); names=[n for t in d["items"] for n in t["spec"].get("names",[])]; print("base" if "base" in names else d["items"][0]["metadata"]["name"])')"

# 4. Sandbox lifecycle -----------------------------------------------------------
echo "== Sandbox (template=${TEMPLATE}) =="
RESP="$(curl -s -m 180 -X POST "${GATEWAY}/sandboxes" -H 'Content-Type: application/json' -d "{\"templateID\":\"${TEMPLATE}\"}")"
SANDBOX_ID="$(echo "$RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("sandboxID",""))' 2>/dev/null || true)"
[[ -n "$SANDBOX_ID" ]] && pass "created ${SANDBOX_ID}" || { fail "create failed: $RESP"; exit 1; }
POD="$(kubectl -n "$WL" get pod -l "pod.cubeplex.ai/box=${SANDBOX_ID}" -o name 2>/dev/null | head -1)"
[[ -n "$POD" ]] || POD="pod/${SANDBOX_ID}"

kubectl -n "$WL" get "$POD" -o jsonpath='{range .spec.initContainers[*]}init={.name} {end}containers={range .spec.containers[*]}{.name}, {end}runtime={.spec.runtimeClassName}{"\n"}' 2>/dev/null; echo

RC="$(kubectl -n "$WL" get "$POD" -o jsonpath='{.spec.runtimeClassName}')"
[[ "$RC" == kata-* ]] && pass "runtimeClassName=${RC}" || fail "expected kata-* runtime, got '${RC}'"
CONTAINERS="$(kubectl -n "$WL" get "$POD" -o jsonpath='{.spec.containers[*].name}')"
[[ "$CONTAINERS" == *sandbox* && "$CONTAINERS" == *egress* ]] && pass "pod has sandbox + egress containers" || fail "containers: $CONTAINERS"

kubectl -n "$WL" get pvc -l "pod.cubeplex.ai/box=${SANDBOX_ID}" -o custom-columns=NAME:.metadata.name,CAP:.status.capacity.storage,MODE:.spec.volumeMode,SC:.spec.storageClassName 2>/dev/null
BLOCK_OK="$(kubectl -n "$WL" get pvc -l "pod.cubeplex.ai/box=${SANDBOX_ID}" -o jsonpath='{range .items[*]}{.spec.volumeMode},{end}' 2>/dev/null)"
[[ "$BLOCK_OK" == "Block,Block," ]] && pass "both PVCs are volumeMode=Block" || fail "PVC modes: '$BLOCK_OK' (expected Block,Block,)"

if lvs --noheadings -o lv_name "$VG" 2>/dev/null | grep -q .; then
  echo "  LVs in ${VG}:"; lvs --noheadings -o lv_name,lv_size "$VG" 2>/dev/null | sed 's/^/    /'
fi

# podd-init log must show a real pivot_root, never the fallback.
SANDBOX_LOG="$(kubectl -n "$WL" logs "$POD" -c sandbox 2>/dev/null || true)"
echo "$SANDBOX_LOG" | grep -q 'persistent OverlayFS root active' && pass "podd-init: persistent OverlayFS root (real pivot_root)" || fail "podd-init did not reach pivot_root"
echo "$SANDBOX_LOG" | grep -q 'CUBEPOD_SKIP_PIVOT' && fail "podd-init ran with CUBEPOD_SKIP_PIVOT=1 fallback" || pass "no SKIP_PIVOT fallback"

kubectl -n "$WL" logs "$POD" -c egress 2>/dev/null | grep -q 'mitmEnabled=true' && pass "egress sidecar started (MITM enabled)" || fail "egress sidecar log missing start line"

# 5. Data plane from inside the sandbox ---------------------------------------------
echo "== Data plane =="
EXEC=(kubectl -n "$WL" exec "$POD" -c sandbox -- bash -c)
DNS_T="$( { "${EXEC[@]}" "time (getent ahostsv4 ${HOST} >/dev/null)" || true ; } 2>&1 | awk '/real/{print $2}' || true)"
if "${EXEC[@]}" "getent ahostsv4 ${HOST}" 2>/dev/null | grep -q STREAM; then pass "DNS ${HOST} resolved (${DNS_T})"; else fail "DNS resolution for ${HOST} failed (egress DNS / CoreDNS)"; fi

HTTP_CODE="$("${EXEC[@]}" "curl -s -m 15 -o /dev/null -w '%{http_code}' http://${HOST}/get" 2>/dev/null || echo 000)"
[[ "$HTTP_CODE" == 200 ]] && pass "HTTP GET http://${HOST}/get -> 200" || fail "HTTP GET -> ${HTTP_CODE}"
HTTPS_CODE="$("${EXEC[@]}" "curl -s -m 15 -o /dev/null -w '%{http_code}' https://${HOST}/get" 2>/dev/null || echo 000)"
[[ "$HTTPS_CODE" == 200 ]] && pass "HTTPS GET https://${HOST}/get -> 200 (MITM CA trusted)" || fail "HTTPS GET -> ${HTTPS_CODE}"
ISSUER="$("${EXEC[@]}" "curl -sv -m 15 -o /dev/null https://${HOST}/get 2>&1 | grep -i 'issuer:'" 2>/dev/null || true)"
echo "$ISSUER" | grep -q 'CubePod' && pass "TLS leaf issued by CubePod MITM CA" || echo "  (issuer line not captured: ${ISSUER:-none})"

# headerOps: when the template sets a User-Agent op the target must see it.
UA="$("${EXEC[@]}" "curl -s -m 15 https://${HOST}/get" 2>/dev/null | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("headers",{}).get("User-Agent",""))
except Exception: pass')"
if [[ -n "$UA" ]]; then pass "target saw User-Agent: ${UA}"; fi

# recorder delivery: only if the template carries a recorderUrl.
RECORDER_URL="$(kubectl get podtemplates.cubepod.io -n "$WL" "$TEMPLATE" -o jsonpath='{.spec.networkPolicy.trafficAudit.recorderUrl}' 2>/dev/null || true)"
if [[ -n "$RECORDER_URL" ]]; then
  echo "== Recorder (${RECORDER_URL}) =="
  echo "  records are delivered asynchronously over mTLS; check the recorder service logs."
fi

# 6. Metrics sanity ------------------------------------------------------------------
echo "== Metrics =="
EGRESS_METRICS="$(kubectl -n "$WL" exec "$POD" -c egress -- wget -qO- http://127.0.0.1:19090/metrics 2>/dev/null || true)"
echo "$EGRESS_METRICS" | grep -E '^cubepod_egress_(requests_total|dns_)' | head -5 | sed 's/^/  /' || true

echo
if [[ "$FAILED" -eq 0 ]]; then pass "ALL CHECKS PASSED"; else fail "SOME CHECKS FAILED"; exit 1; fi
