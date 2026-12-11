#!/usr/bin/env bash
# 编译 + 起 Biz/Waf。WAF_MODE=off|legacy|fixed  WAF_RATE=每秒每 IP 放行数(0=不限)
set -uo pipefail
cd "$(dirname "$0")/.."
export JAVA_HOME=${JAVA_HOME:-$(/usr/libexec/java_home -v 19 2>/dev/null || echo "")}
MODE=${WAF_MODE:-legacy}
RATE=${WAF_RATE:-200}
mkdir -p logs target/classes bench/out

if [ ! -f target/classes/com/example/volcwaf/Waf.class ] || [ -n "${FORCE_BUILD:-}" ]; then
  "$JAVA_HOME/bin/javac" --release 19 --enable-preview -encoding UTF-8 \
      -d target/classes $(find src/main/java -name '*.java') || exit 1
fi
if [ ! -f bench/out/Attack.class ]; then
  "$JAVA_HOME/bin/javac" --release 19 --enable-preview -encoding UTF-8 -d bench/out bench/Attack.java || exit 1
fi

pkill -f 'com.example.volcwaf.Biz' 2>/dev/null
pkill -f 'com.example.volcwaf.Waf' 2>/dev/null
sleep 0.4

nohup "$JAVA_HOME/bin/java" --enable-preview -Xmx256m -cp target/classes com.example.volcwaf.Biz \
      > logs/biz.log 2>&1 &
nohup "$JAVA_HOME/bin/java" --enable-preview -Xmx256m -Dwaf.mode="$MODE" -Dwaf.rate="$RATE" \
      -cp target/classes com.example.volcwaf.Waf > logs/waf.log 2>&1 &

for i in $(seq 1 60); do
  if curl -sf http://127.0.0.1:18203/admin/stats >/dev/null && curl -sf http://127.0.0.1:18202/admin/stats >/dev/null; then
    echo "ready mode=$MODE rate=$RATE"
    exit 0
  fi
  sleep 0.2
done
echo "start timeout"; tail -20 logs/biz.log logs/waf.log; exit 1
