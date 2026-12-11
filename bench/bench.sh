#!/usr/bin/env bash
# 全套实验：裸奔 / 旧规则 / 关限速 / 修好的规则 / 绕过 / 误拦 / XFF 伪造
# 必须在同一条命令里跑完 start + bench + stop（后台 java 进程会随调用结束被杀）
set -uo pipefail
cd "$(dirname "$0")/.."
export JAVA_HOME=${JAVA_HOME:-$(/usr/libexec/java_home -v 19 2>/dev/null || echo "")}
JAVA="$JAVA_HOME/bin/java --enable-preview"
PORT=18201
LOG="logs/bench-$(date +%Y%m%d-%H%M%S).txt"
mkdir -p logs

note() { echo "$@" | tee -a "$LOG"; }

jq_get() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',0))"; }

run() {
  local name=$1 mode=$2 rate=$3 traffic=$4 threads=$5 secs=$6 spoof=$7
  WAF_MODE="$mode" WAF_RATE="$rate" ./scripts/start.sh >/dev/null 2>&1 || { note "$name START_FAIL"; return; }
  sleep 1

  local b_inj b_pass b_rule b_rate
  b_inj=$(curl -s "http://127.0.0.1:18203/admin/stats" | jq_get injected)
  b_pass=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get passed)
  b_rule=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get blockedRule)
  b_rate=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get blockedRate)

  local out
  out=$($JAVA -cp bench/out Attack --mode="$traffic" --port="$PORT" --threads="$threads" \
        --seconds="$secs" --spoof="$spoof" 2>&1 | grep '^RESULT' | tee -a "$LOG")

  local a_inj a_pass a_rule a_rate waf_p99
  a_inj=$(curl -s "http://127.0.0.1:18203/admin/stats" | jq_get injected)
  a_pass=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get passed)
  a_rule=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get blockedRule)
  a_rate=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get blockedRate)
  waf_p99=$(curl -s "http://127.0.0.1:18202/admin/stats" | jq_get wafP99Us)

  printf 'CASE %-8s mode=%-6s rate=%-4s traffic=%-7s | inj=%s/%s rule=%s rate=%s wafP99=%sµs\n' \
      "$name" "$mode" "$rate" "$traffic" "$((a_inj - b_inj))" \
      "$((a_pass - b_pass + a_rule - b_rule + a_rate - b_rate))" \
      "$((a_rule - b_rule))" "$((a_rate - b_rate))" "$waf_p99" | tee -a "$LOG"
}

note "=== volc-waf-shield bench $(date) host=$(uname -m) java=$(/usr/libexec/java_home -v 19 >/dev/null && $JAVA_HOME/bin/java -version 2>&1 | head -1) ==="

run S0   off    0    mixed  64 12 false
run S1   legacy 200  mixed  64 12 false
run S2   legacy 0    mixed  64 12 false
run S3   fixed  0    mixed  64 12 false
run S4   tuned  0    mixed  64 12 false
run S5   off    0    normal 64 12 false
run S6   fixed  0    normal 64 12 false
run S7   legacy 0    bypass 64 12 false
run S8   fixed  0    bypass 64 12 false
run S9   legacy 0    book   64 12 false
run S10  fixed  0    book   64 12 false
run S11  tuned  0    book   64 12 false
run S12  tuned  0    bypass 64 12 false
run S13  legacy 100  spoof  64 12 true
run S14  fixed  100  spoof  64 12 true

./scripts/stop.sh >/dev/null 2>&1
note "=== done, log=$LOG ==="
