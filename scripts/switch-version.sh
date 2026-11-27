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
    "${COMPOSE[@]}" up -d --no-deps --wait --wait-timeout 60 web gateway
    ;;
  no-patch)
    echo "no-patch-version 태그에서 정상 앱 이미지를 빌드합니다."
    git archive no-patch-version services \
      | sudo docker build -f services/Dockerfile -t security-lab-python:no-patch-web -
    sudo docker compose -f "$ROOT_DIR/compose.yaml" -f "$ROOT_DIR/compose.no-patch.yaml" \
      up -d --no-deps --wait --wait-timeout 60 web
    ;;
  *)
    usage
    ;;
esac

sudo docker compose -f "$ROOT_DIR/compose.yaml" ps --format '{{.Service}} {{.State}} {{.Health}}'
