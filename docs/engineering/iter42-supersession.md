# Iter42 Slice 1 — REVIEW 후속 판정과 반복 관측 보고
작성 일시: 2026-12-12 00:15 KST (UTC+09:00)

## 인수 기준

기준 커밋은 `f11462a`다. 범위는 [RFC 1.3–1.8절](iter42-architecture-rfc.md)의 보고 기능이다. 실행이 끝난 시점에 호스트 판정 정책이 있고 `context_mode=intent_lineage`인 경우에만 관계를 계산한다.

- 동일한 관측 대상의 REVIEW 행은 기록 순서상 첫 번째 적격 PASS/FAIL을 가리킨다. PASS에는 전문 검증기 등급이 필요하고, 호스트가 FAIL 제안을 REVIEW로 내린 행은 FAIL만 대체할 수 있다.
- 같은 대상의 미해결 REVIEW는 가장 최근 행 아래에 묶는다. 반복 행도 미해결 건수에 포함한다. 원래 판정과 원시 집계, 호스트 정산 입력은 보존한다.
- 관계가 있는 게시본만 행별 `supersession`, `summary.supersession`, `summary.open_review_findings`를 추가한다. 관계가 없는 기존 보고서는 JSON·Markdown 바이트와 보증 해시를 보존한다.

## 생성·게시·복원

엔진은 마지막 라운드를 봉인한 뒤 호스트 제외 상태에 맞춰 스냅샷을 읽는다. 누적기는 스냅샷에 남은 워커와 실제 실행된 작업을 대조한다. 순수 함수는 해당 워커의 확정 행과 호스트가 받아들인 작업 계보에서 대상·매개변수·인증 범위를 비교한다. 오래된 검증기 행에는 URL 대체 규칙을 적용한다. 모델이 기록한 `collection.subject`는 비교 근거에서 제외한다.

런타임은 결과에 관계를 담고 최초 게시 트랜잭션에서 `settled` 관계마다 `finding_superseded` 감사 이벤트를 마지막 엔진 이벤트 전에 한 번 발행한다. 이벤트 본문에는 두 발생 ID와 관계·일치 규칙·규칙 버전만 담는다. `restated`는 보고서 표시용이다.

최초 및 상세 보고서 작성기는 같은 링크를 사용한다. JSON은 원래 행을 모두 보존하고, Markdown은 이전 시도와 대체된 행의 증거를 각각 접이식 목록과 별도 절에 보존한다. 독자는 SQLite에 저장된 선택 리비전의 링크·집계·해시를 검증한다. 복원 시 공개 행으로 다시 계산한 결과가 저장된 링크와 다르면 경고를 기록하고 해당 리비전의 저장값을 반환한다. 공개 행만으로는 실행 당시의 호스트 제외 상태 전체를 복원할 수 없다. 상세 보고서에서 후속 판정이 반박되거나 불확정이면 그 링크를 제거해 원래 REVIEW를 다시 연다.

## 오프라인 검증

CPython 3.12.14, Ruff 0.17.5, 작업 트리의 `.venv`에서 실행했다. 최초 순수 함수 테스트는 모듈 추가 전에 `ModuleNotFoundError`로 수집에 실패했다. 이후 다음 명령으로 게시·복원·엔진 회귀를 검사했다.

```sh
.venv/bin/pytest -q -o addopts='' \
  tests/test_supersession.py tests/test_retry_requests.py tests/test_final_review_sweep.py \
  tests/test_contracts.py tests/test_engine.py tests/test_verdict_tiers.py \
  tests/test_exports.py tests/test_reporter.py tests/test_reporter_workflow.py \
  tests/test_published_run_exports.py tests/test_revision_exports.py tests/test_run_db_snapshot.py
.venv/bin/ruff check src/base_harness/{supersession,types,run_db,verdict_tiers}.py \
  src/base_harness/engine/{runtime,run_state}.py src/base_harness/report/{exporter,reporter,summary}.py \
  tests/{test_supersession,test_verdict_tiers}.py
git diff --cached --check
```

- 위 12개 테스트 파일에서 838건이 통과했다. 변경한 Python 파일의 Ruff 검사도 통과했다.
- 고정 입력 네 행에서 REVIEW 원시 건수는 3, 후속 판정으로 대체된 건수는 1, 반복 건수는 1, 미해결 건수는 2였다. 과거 이벤트 본문은 입력 시 보관한 SHA-256과 일치했고 새 감사 이벤트는 한 건이었다.
- SQLite 일관 백업을 별도 디렉터리에 만든 뒤 원래 디렉터리를 제거했다. 복원한 리비전 0의 JSON·Markdown 바이트, 스냅샷 참조, 관계 및 이벤트를 입력 시 기대값과 대조했다. 같은 복사본에 상세 리비전 1을 게시해 원시 등급 집계와 링크를 검사했다.
- 두 문맥 모드의 무링크 고정 입력을 기준 커밋에서 별도로 렌더링했다. 리비전 0과 1의 JSON·Markdown 해시 및 최초 보증 해시가 일치했다. 변경된 링크, 역방향 링크, 잘못된 건수, 제외된 워커도 검사했다.

## 검증 범위

스크립트 워커와 로컬 SQLite로 검증했다. 실제 모델 제공자·외부 점검 대상은 검증 범위 밖이다. 코디네이터가 승인한 보고 전용 범위에 따라 워커의 검증기 스탬프 생성, 플래너 입력, 재시도 원장은 이번 변경에서 제외했다. 테스트와 작업자 자체 검토를 실행했으며, 독립 Claude 구현 검토는 대기 중이다.
