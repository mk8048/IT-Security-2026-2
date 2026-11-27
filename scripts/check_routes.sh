#!/bin/bash
# Temporarily switches the target and stops backends; run only during maintenance.
set -eu
cd "$(dirname "$0")/.."
bind_ip=$(sudo -n docker compose -f compose.yaml config --format json | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["services"]["gateway"]["environment"]["GATEWAY_TARGET"]=="web"; print(d["services"]["nginx"]["ports"][0]["host_ip"])')
restore() {
  sudo -n docker compose -f compose.yaml up -d --wait --wait-timeout 90
}
trap restore EXIT
sudo -n env GATEWAY_TARGET=honeypot docker compose -f compose.yaml up -d --no-deps --force-recreate --wait --wait-timeout 90 gateway
# 허니팟 식별: 로그인 화면(/login)의 <body data-service="honeypot">을 확인한다.
# (`/`는 비로그인 시 /login으로 302 리다이렉트하고, 허니팟의 예전 JSON 응답은 없어졌다)
curl -fsS --max-time 10 "http://$bind_ip:8080/login" | python3 -c 'import sys; assert "data-service=\"honeypot\"" in sys.stdin.read(); print("PASS nginx → gateway → honeypot")'
sudo -n docker compose -f compose.yaml stop honeypot
test "$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "http://$bind_ip:8080/")" = 502
echo 'PASS honeypot failure returns 502, without fallback to web'
restore
sudo -n docker compose -f compose.yaml stop web
test "$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "http://$bind_ip:8080/")" = 502
echo 'PASS web failure returns 502, without fallback to honeypot'
restore
# 기본 대상(web) 복구 확인: 로그인 화면의 <body data-service="web">을 확인한다.
curl -fsS --max-time 10 "http://$bind_ip:8080/login" | python3 -c 'import sys; assert "data-service=\"web\"" in sys.stdin.read(); print("PASS default web route restored")'
trap - EXIT
