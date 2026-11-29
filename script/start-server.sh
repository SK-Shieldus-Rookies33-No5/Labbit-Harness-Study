#!/usr/bin/env bash
# Labbit Loop UI와 작업·제공자 목록 서버. 보관본 조회 서버는 별도 실행한다.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export HARNESS_JOBS_PORT="${HARNESS_JOBS_PORT:-8766}"

if ! command -v npm >/dev/null || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)'; then
  echo "UI 서버를 시작하려면 Node.js 22 이상과 npm이 필요합니다." >&2
  exit 1
fi

if ! command -v uv >/dev/null; then
  echo "작업 서버를 시작하려면 uv가 필요합니다." >&2
  exit 1
fi

if [[ ! "$HARNESS_JOBS_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( HARNESS_JOBS_PORT > 65535 )); then
  echo "HARNESS_JOBS_PORT는 1~65535 사이의 포트여야 합니다." >&2
  exit 1
fi

jobs_port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$HARNESS_JOBS_PORT") 2>/dev/null
}

if [[ ! -x artex-web/node_modules/.bin/next ]]; then
  HUSKY=0 npm --prefix artex-web ci --no-audit --no-fund
fi

if jobs_port_open; then
  echo "작업 서버 포트 $HARNESS_JOBS_PORT가 이미 사용 중입니다. 다른 HARNESS_JOBS_PORT를 지정하세요." >&2
  exit 1
fi

pids=()
cleanup() {
  if ((${#pids[@]})); then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# This local instance uses the default "local" principal; allow it to start jobs.
uv run --locked run-jobs-server --port "$HARNESS_JOBS_PORT" --allowed-start-owners local &
jobs_pid=$!
pids+=("$jobs_pid")

deadline=$((SECONDS + 30))
until jobs_port_open; do
  if ! kill -0 "$jobs_pid" 2>/dev/null || (( SECONDS >= deadline )); then
    echo "작업 서버가 포트 $HARNESS_JOBS_PORT에서 시작되지 않았습니다." >&2
    exit 1
  fi
  sleep 0.2
done

(
  cd artex-web
  exec node server.mjs --dev
) &
pids+=("$!")
wait -n "${pids[@]}"
