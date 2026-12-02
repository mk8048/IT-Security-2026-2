#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(sudo docker compose -f "$ROOT_DIR/compose.yaml")

usage() {
  echo "사용법: $0 patch|no-patch" >&2
  exit 2
}

[[ $# -eq 1 ]] || usage
cd "$ROOT_DIR"

case "$1" in
  patch)
    "${COMPOSE[@]}" build web gateway
    sudo env GATEWAY_TARGET=web WAF_MODE=block docker compose -f "$ROOT_DIR/compose.yaml" up -d --no-deps --wait --wait-timeout 60 web gateway
    sudo docker compose -f "$ROOT_DIR/compose.yaml" exec -T gateway python -c 'import sqlite3; c=sqlite3.connect("/data/events.sqlite3"); c.execute("DELETE FROM diversions"); c.commit(); c.close()'
    ;;
  no-patch)
    echo "no-patch-version 태그에서 정상 앱 이미지를 빌드합니다."
    build_dir=$(mktemp -d)
    trap 'rm -rf "$build_dir"' EXIT
    git archive no-patch-version services | tar -x -C "$build_dir"
    patch -d "$build_dir" -p0 < "$ROOT_DIR/scripts/no-patch-seed.patch"
    sudo docker build -f "$build_dir/services/Dockerfile" -t security-lab-python:no-patch-web "$build_dir"
    sudo docker tag security-lab-python:no-patch-web security-lab-python:no-patch-honeypot
    sudo env GATEWAY_TARGET=web docker compose -f "$ROOT_DIR/compose.yaml" -f "$ROOT_DIR/compose.no-patch.yaml" \
      up -d --no-deps --wait --wait-timeout 60 web gateway
    sudo docker compose -f "$ROOT_DIR/compose.yaml" -f "$ROOT_DIR/compose.no-patch.yaml" \
      exec -T gateway python -c 'import sqlite3; c=sqlite3.connect("/data/events.sqlite3"); c.execute("DELETE FROM diversions"); c.commit(); c.close()'
    sudo docker compose -f "$ROOT_DIR/compose.yaml" -f "$ROOT_DIR/compose.no-patch.yaml" \
      exec -T web python -c 'import sqlite3; c=sqlite3.connect("/data/app.sqlite3"); c.execute("BEGIN IMMEDIATE"); c.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role = ?)", ("admin",)); c.execute("DELETE FROM users WHERE role = ?", ("admin",)); c.commit(); c.close()'
    ;;
  *)
    usage
    ;;
esac

sudo docker compose -f "$ROOT_DIR/compose.yaml" ps --format '{{.Service}} {{.State}} {{.Health}}'
