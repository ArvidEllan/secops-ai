#!/usr/bin/env bash
# Cross-platform smoke test for the SecOps AI Platform.
# Usage: bash tests/smoke.sh [api_base] [flows_base]
set -u
API="${1:-http://127.0.0.1:8787}"
FLOWS="${2:-http://127.0.0.1:9090}"
PASS=0; FAIL=0

check() { # name url expected_substring
  local body status
  body=$(curl -sf -m 5 "$2" 2>/dev/null); status=$?
  if [ $status -eq 0 ] && echo "$body" | grep -q "$3"; then
    echo "  PASS  $1"; PASS=$((PASS+1))
  else
    echo "  FAIL  $1 (url=$2)"; FAIL=$((FAIL+1))
  fi
}

check_status() { # name url expected_http_code
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$2" 2>/dev/null)
  if [ "$code" = "$3" ]; then
    echo "  PASS  $1"; PASS=$((PASS+1))
  else
    echo "  FAIL  $1 (got $code want $3)"; FAIL=$((FAIL+1))
  fi
}

echo "== Core API =="
check "health"            "$API/api/health" '"status":"ok"'
check "services seeded"   "$API/api/services" 'payments-engine'
check "vulns scored"      "$API/api/vulnerabilities" 'risk_band'
check "asm websites"      "$API/api/asm/websites" 'tls_grade'
check "asm endpoints"     "$API/api/asm/endpoints" 'unauthenticated_endpoint'
check "asm ips"           "$API/api/asm/ips" 'risky_port'
check "exposure index"    "$API/api/asm/exposure" 'exposure_index'
check "sla clock"         "$API/api/sla" 'breached'
check "mitre coverage"    "$API/api/mitre" 'T11'
check "exec summary"      "$API/api/exec-summary" 'top_risks'
check "search finds CVE"  "$API/api/search?q=3094" 'CVE-2024-3094'
check "inventory gaps"    "$API/api/inventory/gaps" 'unmapped_asset'
check "saas inventory"    "$API/api/saas/apps" 'confluence'
check "cloud landscape"   "$API/api/cloud/gaps" 'matrix'
check "dashboard served"  "$API/" 'SecOps'

echo "== Guard control plane =="
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/api/mcp/invoke" \
  -H 'Content-Type: application/json' \
  -d '{"server":"github","tool":"create_file","operation_type":"write","payload":"x"}')
if [ "$code" = "403" ]; then echo "  PASS  github write blocked (403)"; PASS=$((PASS+1)); else echo "  FAIL  github write blocked (got $code)"; FAIL=$((FAIL+1)); fi

resp=$(curl -s -X POST "$API/api/mcp/invoke" -H 'Content-Type: application/json' \
  -d '{"server":"slack","tool":"post_message","operation_type":"write","payload":{"text":"smoke"}}')
if echo "$resp" | grep -q '"blocked":false'; then echo "  PASS  slack post_message allowed"; PASS=$((PASS+1)); else echo "  FAIL  slack post_message allowed"; FAIL=$((FAIL+1)); fi

echo "== SSRF guard =="
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/api/asm/http-check?host=127.0.0.1")
if [ "$code" = "403" ]; then echo "  PASS  private target refused (403)"; PASS=$((PASS+1)); else echo "  FAIL  private target refused (got $code)"; FAIL=$((FAIL+1)); fi

echo "== CTI =="
resp=$(curl -s -X POST "$API/api/cti/check" -H 'Content-Type: application/json' -d '{"source":"demo"}')
if echo "$resp" | grep -q '"matches"'; then echo "  PASS  cti demo check runs"; PASS=$((PASS+1)); else echo "  FAIL  cti demo check runs: $resp"; FAIL=$((FAIL+1)); fi

echo "== Flows worker =="
check "healthz"       "$FLOWS/healthz" '"status":"ok"'
check "jobs status"   "$FLOWS/jobs/status" '"scan"'

echo
echo "================ $PASS passed / $FAIL failed ================"
[ "$FAIL" -gt 0 ] && exit 1
exit 0
