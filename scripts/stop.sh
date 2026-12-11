#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."
pkill -f 'com.example.volcwaf.Biz' 2>/dev/null
pkill -f 'com.example.volcwaf.Waf' 2>/dev/null
echo "stopped"
