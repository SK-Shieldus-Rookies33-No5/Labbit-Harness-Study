#!/usr/bin/env bash
# Labbit Loop 로컬 UI 개발 서버. 보관본 조회 서버는 별도 실행한다.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../artex-web"

if ! command -v npm >/dev/null || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)'; then
  echo "UI 서버를 시작하려면 Node.js 22 이상과 npm이 필요합니다." >&2
  exit 1
fi

if [[ ! -x node_modules/.bin/next ]]; then
  HUSKY=0 npm ci --no-audit --no-fund
fi

exec npm run dev
