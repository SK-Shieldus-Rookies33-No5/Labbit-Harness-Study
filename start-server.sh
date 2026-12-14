#!/usr/bin/env bash
# Labbit Loop UI와 작업·제공자 목록 서버. 보관본 조회 서버는 별도 실행한다.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export ARTEX_UI_PORT="${ARTEX_UI_PORT:-3000}"
export HARNESS_JOBS_PORT="${HARNESS_JOBS_PORT:-8766}"
export HARNESS_READ_PORT="${HARNESS_READ_PORT:-8765}"
export HARNESS_READ_OUT_DIR="${HARNESS_READ_OUT_DIR:-runs}"
export HARNESS_UI_XSS_BROWSER_ENABLED="${HARNESS_UI_XSS_BROWSER_ENABLED:-1}"
export HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED="${HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED:-1}"
export LABBIT_XSS_FIRE_PORT="${LABBIT_XSS_FIRE_PORT:-8787}"
export LABBIT_XSS_FIRE_DB="${LABBIT_XSS_FIRE_DB:-$PWD/runs/xss-fires.sqlite3}"
export LABBIT_XSS_FIRE_PUBLIC_BASE_URL="${LABBIT_XSS_FIRE_PUBLIC_BASE_URL:-http://127.0.0.1:$LABBIT_XSS_FIRE_PORT}"

show_ports_only=0
if [[ "${1:-}" == "--ports" ]]; then
  show_ports_only=1
elif (( $# > 0 )); then
  echo "사용법: $0 [--ports]" >&2
  exit 1
fi

if ! command -v node >/dev/null || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)'; then
  echo "UI 서버를 시작하려면 Node.js 22 이상과 npm이 필요합니다." >&2
  exit 1
fi

validate_port() {
  local name="$1"
  local value="$2"
  if [[ ! "$value" =~ ^[1-9][0-9]{0,4}$ ]] || (( value > 65535 )); then
    echo "${name}는 1~65535 사이의 포트여야 합니다." >&2
    exit 1
  fi
}

validate_port "ARTEX_UI_PORT" "$ARTEX_UI_PORT"
validate_port "HARNESS_JOBS_PORT" "$HARNESS_JOBS_PORT"
validate_port "HARNESS_READ_PORT" "$HARNESS_READ_PORT"
validate_port "LABBIT_XSS_FIRE_PORT" "$LABBIT_XSS_FIRE_PORT"

# 세 포트는 모두 서로 달라야 한다. 보관본 조회 서버는 별도로 띄우지만 UI가 그 포트로 프록시한다.
require_distinct_ports() {
  local name_a="$1" value_a="$2" name_b="$3" value_b="$4"
  if (( value_a == value_b )); then
    echo "${name_a}와 ${name_b}는 서로 다른 포트여야 합니다 ($value_a)." >&2
    exit 1
  fi
}

require_distinct_ports "ARTEX_UI_PORT" "$ARTEX_UI_PORT" "HARNESS_JOBS_PORT" "$HARNESS_JOBS_PORT"
require_distinct_ports "ARTEX_UI_PORT" "$ARTEX_UI_PORT" "HARNESS_READ_PORT" "$HARNESS_READ_PORT"
require_distinct_ports "HARNESS_JOBS_PORT" "$HARNESS_JOBS_PORT" "HARNESS_READ_PORT" "$HARNESS_READ_PORT"
require_distinct_ports "ARTEX_UI_PORT" "$ARTEX_UI_PORT" "LABBIT_XSS_FIRE_PORT" "$LABBIT_XSS_FIRE_PORT"
require_distinct_ports "HARNESS_JOBS_PORT" "$HARNESS_JOBS_PORT" "LABBIT_XSS_FIRE_PORT" "$LABBIT_XSS_FIRE_PORT"
require_distinct_ports "HARNESS_READ_PORT" "$HARNESS_READ_PORT" "LABBIT_XSS_FIRE_PORT" "$LABBIT_XSS_FIRE_PORT"

port_open() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# 보관본 조회 화면(/function/archive/)은 Artex UI에 통합돼 있다. 별도 빌드 없이 조회 서버만 따로 띄운다.
print_viewer_status() {
  echo "[보관본 조회]"
  echo "  - 화면 주소 (Artex UI에 통합): http://127.0.0.1:$ARTEX_UI_PORT/function/archive/"
  echo "  - 조회 서버 원본 (별도 실행, run-read-server): http://127.0.0.1:$HARNESS_READ_PORT (HARNESS_READ_PORT)"
  if port_open "$HARNESS_READ_PORT"; then
    echo "  - 조회 서버: 포트 $HARNESS_READ_PORT 응답함"
  else
    echo "  - 조회 서버: 포트 $HARNESS_READ_PORT 응답 없음. uv run run-read-server --out-dir <결과 폴더> --port $HARNESS_READ_PORT 로 별도 실행하세요."
  fi
}

print_ports() {
  echo "=== 사용 포트 목록 ==="
  echo "[로컬 서버 (시작)]"
  echo "  - UI 서버 (Labbit Loop / Artex): 포트 $ARTEX_UI_PORT | http://127.0.0.1:$ARTEX_UI_PORT (ARTEX_UI_PORT)"
  echo "  - 작업 서버 (작업·제공자 목록): 포트 $HARNESS_JOBS_PORT | http://127.0.0.1:$HARNESS_JOBS_PORT (HARNESS_JOBS_PORT)"
  echo "  - XSS 발화 수집기: 포트 $LABBIT_XSS_FIRE_PORT | $LABBIT_XSS_FIRE_PUBLIC_BASE_URL (LABBIT_XSS_FIRE_PORT)"
  print_viewer_status
  # 이 목록은 파일에서 읽은 주소 목록일 뿐이다. 작업 카탈로그(모델·키 환경변수 검증), 연결, 자격 증명은 확인하지 않는다.
  echo "[제공자 파일의 모델 서버 주소 (providers/*.json 발견 목록 · 작업 카탈로그 검증 아님)]"
  node -e '
const fs = require("node:fs");
const path = require("node:path");
const idRe = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const dir = "providers";
const rows = [];
if (fs.existsSync(dir) && fs.statSync(dir).isDirectory()) {
  const entries = fs.readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
    .sort((a, b) => a.name.localeCompare(b.name, "en"));
  for (const entry of entries) {
    const id = entry.name.slice(0, -5);
    if (id.includes("..") || !idRe.test(id)) continue;
    try {
      const data = JSON.parse(fs.readFileSync(path.join(dir, entry.name), "utf8"));
      if (!data || typeof data !== "object" || data.schema_version !== "provider-1") continue;
      if (typeof data.base_url !== "string" || !data.base_url.trim()) continue;
      const u = new URL(data.base_url);
      if (u.protocol !== "http:" && u.protocol !== "https:") continue;
      const port = u.port || (u.protocol === "https:" ? "443" : "80");
      const origin = u.port ? `${u.protocol}//${u.hostname}:${u.port}` : `${u.protocol}//${u.hostname}`;
      const model = typeof data.model === "string"
        ? data.model.replace(/[\r\n\t]+/g, " ").trim()
        : "";
      const suffix = model ? ` (model: ${model})` : "";
      rows.push(`  - ${id}: 포트 ${port} | ${origin}${suffix}`);
    } catch {
      // 유효하지 않은 제공자 파일은 건너뛴다.
    }
  }
}
if (rows.length === 0) {
  console.log("  - (등록된 모델 서버 없음)");
} else {
  for (const row of rows) console.log(row);
}
'
  echo "======================"
}

if (( show_ports_only )); then
  print_ports
  exit 0
fi

if ! command -v npm >/dev/null; then
  echo "UI 서버를 시작하려면 Node.js 22 이상과 npm이 필요합니다." >&2
  exit 1
fi

if ! command -v uv >/dev/null; then
  echo "작업 서버를 시작하려면 uv가 필요합니다." >&2
  exit 1
fi

if [[ ! -x artex-web/node_modules/.bin/next ]]; then
  HUSKY=0 npm --prefix artex-web ci --no-audit --no-fund
fi

print_ports

if port_open "$HARNESS_JOBS_PORT"; then
  echo "작업 서버 포트 $HARNESS_JOBS_PORT가 이미 사용 중입니다. 다른 HARNESS_JOBS_PORT를 지정하세요." >&2
  exit 1
fi

if port_open "$ARTEX_UI_PORT"; then
  echo "UI 서버 포트 $ARTEX_UI_PORT가 이미 사용 중입니다. 다른 ARTEX_UI_PORT를 지정하세요." >&2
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

# This local instance uses the default "local" principal; allow it to start jobs
# and auto-approve in-scope HTTP requests.
# CLI runs under HARNESS_READ_OUT_DIR are listed read-only for the same local principal.
# HARNESS_JUDGE_ON_CANCEL=1 also judges cancelled runs (as run-plan --judge-on-cancel).
judge_on_cancel=()
[[ "${HARNESS_JUDGE_ON_CANCEL:-}" == "1" ]] && judge_on_cancel=(--judge-on-cancel)
uv run --locked run-jobs-server --port "$HARNESS_JOBS_PORT" --allowed-start-owners local --auto-approve-in-scope \
  "${judge_on_cancel[@]}" --cli-runs-dir "$HARNESS_READ_OUT_DIR" &
jobs_pid=$!
pids+=("$jobs_pid")

deadline=$((SECONDS + 30))
until port_open "$HARNESS_JOBS_PORT"; do
  if ! kill -0 "$jobs_pid" 2>/dev/null || (( SECONDS >= deadline )); then
    echo "작업 서버가 포트 $HARNESS_JOBS_PORT에서 시작되지 않았습니다." >&2
    exit 1
  fi
  sleep 0.2
done

if ! port_open "$HARNESS_READ_PORT"; then
  mkdir -p "$HARNESS_READ_OUT_DIR"
  uv run --locked run-read-server --out-dir "$HARNESS_READ_OUT_DIR" --port "$HARNESS_READ_PORT" &
  read_pid=$!
  pids+=("$read_pid")

  read_deadline=$((SECONDS + 30))
  until port_open "$HARNESS_READ_PORT"; do
    if ! kill -0 "$read_pid" 2>/dev/null || (( SECONDS >= read_deadline )); then
      echo "보관본 조회 서버가 포트 $HARNESS_READ_PORT에서 시작되지 않았습니다." >&2
      exit 1
    fi
    sleep 0.2
  done
fi

if ! port_open "$LABBIT_XSS_FIRE_PORT"; then
  mkdir -p "$(dirname "$LABBIT_XSS_FIRE_DB")"
  uv run --locked python -m base_harness.xss_fire.collector \
    --host 127.0.0.1 \
    --port "$LABBIT_XSS_FIRE_PORT" \
    --db "$LABBIT_XSS_FIRE_DB" \
    --public-base-url "$LABBIT_XSS_FIRE_PUBLIC_BASE_URL" &
  xss_fire_pid=$!
  pids+=("$xss_fire_pid")

  xss_fire_deadline=$((SECONDS + 30))
  until port_open "$LABBIT_XSS_FIRE_PORT"; do
    if ! kill -0 "$xss_fire_pid" 2>/dev/null || (( SECONDS >= xss_fire_deadline )); then
      echo "XSS 발화 수집기가 포트 $LABBIT_XSS_FIRE_PORT에서 시작되지 않았습니다." >&2
      exit 1
    fi
    sleep 0.2
  done
fi

(
  cd artex-web
  exec node server.mjs --dev
) &
pids+=("$!")
wait -n "${pids[@]}"
