# Labbit Loop 사용자 및 운영 설명서
작성 일시: 2026-12-15 16:56 KST (UTC+09:00)

**적용 범위** · `base-harness` 기준 커밋 `9722372`. 이미 발행된 결과를 읽고, 인수받은 설정과 판정의 의미를 확인하는 운영자를 위한 안내서다. 대상 시스템을 점검하는 실행 절차는 다루지 않는다.

## 1. 인수 직후 확인할 사항

1. 인계자에게 실행 ID, 게시 리비전, 결과 폴더와 열람 권한을 확인한다. 원본은 보존하고, 별도 장비로 넘길 때는 쓰기가 끝난 `run.sqlite3` 또는 일관된 백업을 사용한다. 사용 중인 SQLite 파일만 복사하면 WAL에 남은 변경을 놓칠 수 있다.
2. 운영 중인 로컬 UI의 [실행 보관본·보고서 조회](http://127.0.0.1:3000/function/archive/)에서 실행 ID를 연다. 목록에 없으면 **실행 ID로 직접 열기**를 사용한다.
3. **현재 상태**와 **현재 목표 판정**을 따로 기록한다. 보고서 탭의 **게시 리비전**에서 인수 번호를 선택한다. 기본 표시가 최신 리비전이므로 과거 결과를 비교할 때는 번호를 고정한다.
4. 결과 요약에서 검증 등급을 확인하고, 점검 기준표에서 미평가 범위를 확인한다. 사후 심사가 있다면 원본 실행 ID·리비전·스냅샷 해시를 대조한다.

### 조회 환경과 구성요소

| 구분 | 인수 기준 |
| --- | --- |
| 저장소 | [Python 프로젝트 정의](../../pyproject.toml)의 Python 3.12 이상, [저장소 안내](../../README.md)의 `uv sync` 의존성 관리 방식과 `uv.lock` 확인 |
| 웹 화면 | [기동 스크립트](../../start-server.sh)가 검사하는 Node.js 22 이상과 npm. [프런트엔드](../../artex-web/package.json)의 개발·빌드·서비스 스크립트를 구분 |
| 기본 주소 | [Labbit Loop](http://127.0.0.1:3000/)는 `artex-web` 화면이다. `ARTEX_UI_PORT` 값이 변경된 환경에서는 인수받은 주소를 사용 |
| 작업 관리 | `run-jobs-server`는 기본 포트 `8766`에서 작업과 제공자 목록을 관리한다. 단순 보관본 조회에는 작업 시작 권한이 필요하지 않다 |
| 보관본 조회 | `run-read-server`는 기본 포트 `8765`에서 게시 기록을 제공한다. `start-server.sh`는 해당 포트가 비어 있으면 조회 서버도 시작한다. 기존 서비스가 있으면 그 서비스의 결과 폴더를 확인 |
| 포트 확인 | `HARNESS_JOBS_PORT`, `HARNESS_READ_PORT`, `HARNESS_READ_OUT_DIR`를 인수 목록과 대조한다. 기본 조회 폴더는 `runs`다 |

이미 설치된 환경에서 엔진을 시작하지 않고 게시된 목표 판정을 확인할 수 있다. 다음 명령의 경로는 인수받은 실행 폴더 또는 데이터베이스 파일로 바꾼다.

```sh
uv run --no-sync run-plan status "<실행 폴더 또는 run.sqlite3>"
```

[CLI 구현](../../src/base_harness/run_plan.py)은 게시된 정산을 JSON으로 출력하고 목표 판정에 따른 종료 코드를 반환한다. 판정이 없거나 손상되면 조회 오류가 발생한다. 오류를 목표 미달이나 무결점으로 기록하지 않는다.

| 명령 이름 | 기록을 인수할 때 구별할 사항 |
| --- | --- |
| `run-plan check` | 설정 검증과 유효 설정 출력이다. 모델 응답이나 실제 서비스 가용성을 입증하지 않는다 |
| `run-plan run` | 실제 작업을 시작한다. 이전 실행을 조회할 때 사용하지 않는다 |
| `run-plan status` | 보관본의 정산을 읽는다. 새 작업을 만들지 않는다 |
| `run-judge` | 게시 후 수행하는 별도 모델 심사다. 이미 작성된 결과는 `judge/judge_assessment.md`에서 읽는다 |

### 설정과 비밀정보 인수

`.env`는 버전 관리와 인계 문서에서 제외한다. 비밀값은 승인된 별도 관리 경로로 전달한다. 운영 기록에는 변수의 **이름과 설정 여부**만 남긴다. 환경 변수와 파일 양쪽에 같은 이름이 있으면 프로세스 환경이 우선한다. [제공자 설정](../../src/base_harness/config.py)은 `provider-1` JSON의 `api_key_env`로 키의 변수명을 참조한다.

- 제공자 파일 변수는 `LLM_PROVIDER_FILE`, `LLM_PLANNER_PROVIDER_FILE`, `LLM_WORKER_PROVIDER_FILE`이다. Anthropic 제공자 예시에 쓰인 변수명은 `ANTHROPIC_API_KEY`다.
- 검색 관련 변수명은 `WEB_SEARCH_PROVIDER`, `SEARXNG_BASE_URL`, `BRAVE_API_KEY`, `TAVILY_API_KEY`다. 로그·스크린샷·지원 요청에 실제 값을 붙이지 않는다.

## 2. 게시 결과를 읽는 순서

### 판정과 검증 등급

`PASS`, `FAIL`, `REVIEW`는 판정이고 [assurance-1](../../src/base_harness/verdict_tiers.py)은 그 근거를 분류한다. 실행 종료와 목표 달성 여부는 게시 정산에서 확인한다. [보고서 생성기](../../src/base_harness/report/exporter.py)는 실행 상태(`status`), 목표 결과(`objective_outcome`), 판정(`settlement.assessment`)을 각각 표시한다. `2b81ebca`는 순서대로 `completed` · `incomplete` · `incomplete`이고 `9862463f`는 `failed` · `failed` · `incomplete`다.

| 등급 | 근거와 해석 |
| --- | --- |
| `specialist_verifier` | 호스트가 전용 검증기의 결과와 증거를 대조했다. 확인된 표본과 범위까지만 인정한다 |
| `host_contract` | 호스트 계약 항목에 대한 판정이다. 개별 발견 기록의 등급과 구분한다 |
| `llm_assessed` | 증거 요건을 충족한 모델 평가다. 검증기 확인 여부와 분리하여 검토한다 |
| `unassessed` | 미평가 또는 근거가 부족한 REVIEW다. 호스트가 채택하지 않은 모델 제안도 포함한다 |

### Web UI 카드와 필터

- **결과 요약**의 확정 FAIL을 먼저 연다. 검증 등급과 재검증 상태를 함께 확인한다. `not_run`은 추가 재검증을 하지 않았다는 뜻이다.
- **LLM · Judge FAIL / AI 추정** 카드는 미승인 후보(`AI_CANDIDATE`), LLM FAIL과 Judge FAIL을 합쳐 보여 준다. 같은 문제를 두 계층이 지적할 수 있다. 카드 숫자를 고유 결함 수로 옮기지 않는다.
- **LLM FAIL** 필터는 결과 요약 표에서 모델 FAIL과 미승인 후보를 보여 준다. 현 버전은 필터 숫자에 미승인 후보를 더하지 않아 표시 행 수가 다를 수 있다. Judge 결과는 별도 **Layer 3 사후 AI 판정**에서 읽는다.
- **REVIEW**는 후속 판정으로 대체된 건수와 미해결 건수를 구별한다. **PASS**를 검토할 때도 모델 평가와 검증기 확인을 구분한다.

화면의 분류와 필터 구현은 [요약 컴포넌트](../../artex-web/src/components/harness-report/published-report.tsx)와 [보고서 해석기](../../artex-web/src/lib/harness-report.ts)에 있다.

### 기준표·증거·사후 심사

**점검 기준표**에서는 항목 ID별 판정을 읽는다. `supporting_evidence`에는 같은 점검 계열의 참고 기록이 포함될 수 있다. 호스트가 항목에 귀속한 근거를 확인하고, `NOT_APPLICABLE`은 적용 대상에서 분리한다. 한 항목에 여러 발견이 연결되므로 행 수와 발견 수는 다르다.

**취약점·증거**에서 게시된 참조를 확인한다. 기록 프록시가 남긴 거래의 마스킹된 공개 사본과 승인된 원본은 열람 범위가 다르다. 트래픽 탭의 일부 페이지나 일부 응답만 확인했다면 검토 범위도 그만큼으로 제한한다. 공유 시 실행 ID·리비전·발견 ID만 남기고 원문은 복사하지 않는다.

**Layer 3**는 심사 대상 수, 상한 제외 수, 판정과 보류 사유를 확인한다. Judge의 의견은 게시 정산·종료 코드·확정 집계를 바꾸지 않는다. 미실행, 적격 항목 없음, 심사 실패를 각각 구분한다.

### 토큰 통계

[보고서 생성기](../../src/base_harness/report/summary.py)는 사용량이 있을 때 **LLM 토큰 사용 통계**를 표시한다. 역할 표의 전체는 계획기와 워커의 합이다. 출력은 입력에 더하고 캐시 읽기·쓰기는 입력에 포함한다. 적중률은 캐시 읽기 ÷ 입력, 역할 비중은 역할 합계 ÷ 전체 합계다.

라운드 자료가 있을 때 **라운드별 토큰 사용량**에서 계획기·워커 입력과 출력, 캐시 비율, 라운드 합계를 확인한다. 이전 게시본에는 실행 정보 한 줄만 있을 수 있다. 누락된 통계를 0으로 채우지 않는다. Judge의 사용량과 구독료는 별도 회계 자료로 대조한다.

## 3. 설정 기록과 안전 경계

| 항목 | 기록 해석 |
| --- | --- |
| `budgets.context_mode` | `legacy`는 기존 방식이며 별도 지정이 없을 때 기본값이다. `intent_lineage`는 작업 이력과 참조 관계를 선별해 전달한다. `pi_compaction`은 대화의 이전 부분을 요약하고 최근 구간을 보존한다 |
| `worker_profiles` | `sandbox_recon`, `bola_idor`는 개별 프로필이고 `group:machine_oracle`, `group:browser_verify`는 그룹 선택자다. 실제 권한 감사에는 당시 호스트가 고정한 프로필·도구 기록을 사용한다 |
| `write_policy` | 테스트 랩과 계정 범위를 확인한다. `allow`는 일반 쓰기, `allow_value_transfer`는 가치 이전 관련 별도 범위, `deny`는 거부 범위다. 허용 목록만으로 작업이 수행됐다고 판단할 수 없다 |
| 예산 | [정책 파서](../../src/base_harness/policy/write_policy.py)의 `max_writes_total` 기본 300·상한 10,000회, `max_writes_per_path` 기본 20회·상한은 전체 한도, `max_body_bytes` 기본 16,384·상한 1,048,576바이트다. 파서 상한과 실행별 승인량을 구별한다 |
| 모델 전환 | `fallback_provider_files`는 대체 제공자 순서, `failover_cooldown_s`는 장애 제공자의 재사용 대기 시간이다. 설정 존재만으로 전환을 입증할 수 없다 |
| 프롬프트 캐시 | Anthropic의 `prompt_cache_ttl`에 쓰이는 `5m`과 `1h`는 각각 5분과 1시간이다. UI의 파일 조회 캐시와 별개다 |

## 4. 문제별 확인표

| 증상 | 우선 확인할 사항 |
| --- | --- |
| 목록과 상세 결과가 다름 | 같은 실행 ID·폴더·리비전인지 대조한다. [작업 서버](../../src/base_harness/ui_jobs.py)는 종료된 일부 실행의 DB·WAL·유효 설정 파일 상태로 목록 캐시를 재사용한다. 보고서 파일만 수정해서는 게시 정산이 바뀌지 않는다 |
| 판정을 조회할 수 없음 | 원본을 보존하고 백업 일관성과 리비전 유무를 확인한다. 조회 오류와 정상적인 `incomplete`를 분리해 인계한다 |
| Claude Code CLI 한도 경고 | 429 또는 구독 한도 기록, 실제 제공자 전환 기록, 비용 증빙을 함께 대조한다. [폴백 구현](../../src/base_harness/model/failover.py)의 전환 조건과 개별 실행의 성공 여부를 구분한다 |
| `web_search` 미사용 | [검색 모듈](../../src/base_harness/tools/web_search.py)의 설정 누락 또는 지정한 제공자의 가용성 문제로 분류한다. 고정된 제공자는 다른 백엔드로 자동 전환하지 않는다 |
| Judge 수치가 다름 | 원본 리비전과 Judge의 `source_revision`, 대상 수, 상한 제외, 사유 코드를 비교한다. 의견의 중복은 [혼합 실행 사례](MYTHOS_OPUS_RUN_REPORT.md)처럼 별도 표로 남긴다 |
