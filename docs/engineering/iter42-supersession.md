# Iter42 Slice 1 — REVIEW 후속 판정과 반복 관측 보고
작성 일시: 2026-12-12 00:15 KST (UTC+09:00)
수정 일시: 2026-12-12 01:53 KST (UTC+09:00)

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

스크립트 워커와 로컬 SQLite로 검증했다. 실제 모델 제공자·외부 점검 대상은 검증 범위 밖이다. 보고 전용 1차 변경(`f7b1666`)에서는 워커의 검증기 스탬프 생성, 플래너 입력, 재시도 원장을 제외했고, 아래 2차 변경에서 추가했다. 테스트와 작업자 자체 검토를 실행했으며, 독립 Claude 구현 검토는 대기 중이다.

## 2차 변경: 재시도 원장·플래너 입력·검증기 스탬프

기준 커밋은 `f7b1666`이다. 범위는 RFC 1.3절의 스탬프, 1.5절의 "Retry ledger"·"Planner findings" 행, 1.8절의 해당 테스트다.

### 인수 기준

- 후속 판정이 대체한 REVIEW(`settled` 관계만)에서 나온 재시도 요청은 아직 재시도되지 않았다면 `RESOLVED`가 된다. 그 요청은 `lineage_unresolved.retry_requests`와 최종 REVIEW 스윕 후보에서 빠진다. 과금, 상한, `settled_keys`, `work_sources`는 대체가 없는 같은 실행과 같다. 같은 의도의 다른 발견을 대체해도 요청은 열린 채로 남는다.
- intent_lineage 모드의 플래너 입력 `findings`에서 대체된 행을 빼고, 뺀 행이 있을 때만 `findings` 바로 뒤에 `findings_superseded_count`를 둔다. 대체한 행은 남긴다. legacy 모드 입력은 바이트 단위로 같다. `restated`는 플래너 입력과 원장에 영향을 주지 않는다.
- 등록된 호스트 검증기는 `{"origin", "route", "parameters", "authenticated"}` 주제를 만든다. `types.Finding`의 필드는 바뀌지 않는다. 기존 판정 집계와 과거 보증 해시도 바뀌지 않는다. (3차 변경에서 주제의 전달 경로를 `Finding.collection`에서 호스트 내부 채널로 옮겼다. 아래 "3차 변경" 참고.)

### 누가 무엇을 만들고 누가 읽는가

- **실행 중 관계(엔진).** 엔진은 라운드 입력을 발급할 때마다(`runtime.py`의 라운드 발급과 `finalize_lineage`) `_RunAccumulator.refresh_supersession(round_input)`을 호출한다. 이 메서드는 발급된 입력의 스냅샷 구성원과 제외 상태로 보이는 행만 골라, 게시용 `report_supersession`과 같은 `_visible_links`·`links_for_records` 경로로 관계를 계산해 `acc.supersession`에 보관한다. 이 값은 정책이 있고 lineage 저널이 있는 실행에서만 채워진다. 그 밖의 실행에서는 항상 비어 있다.
- **상태 투영.** `build_state()`는 `settled` 관계의 대체된 발생 ID를 같은 순서의 `findings` 위치로 바꿔 `ExplorationState.superseded_finding_indexes`(omit-default)에 담는다. 기록과 발견 개수가 다르면 위치를 만들지 않는다. `build_public_state()`는 이 값을 비운다. 따라서 게시 상태, 관찰자 스냅샷, 보관 보고서에는 나타나지 않는다. 게시용 관계는 1차 변경대로 `EngineRunResult.supersession`이 정본이다.
- **재시도 원장.** `build_retry_ledger(..., superseded=...)`는 (의도 ID, 요약 안 발견 순번) 쌍을 받는다. 플래너 쪽 `iterative.retry_ledger()`와 엔진 쪽 두 호출(라운드 재시도 필터, 스윕 시작 판정)은 모두 `retry_requests.superseded_sources(summaries, len(findings), superseded_finding_indexes)`로 같은 입력을 만든다. 따라서 플래너에게 보여 준 요청과 엔진이 집행하는 요청이 같다. 요약들의 발견을 이어 붙인 수가 평면 `findings` 수와 다르면 빈 집합을 넘긴다(요청은 열린 채로 남음).
- **플래너 입력.** `_findings_payload(state, lineage=...)`가 결정·종결 두 페이로드의 `findings` 항목을 만든다. `_planner_findings`는 기존 `chain_evaluation`과 함께 `subject` 스탬프도 플래너 입력에서 지운다. 그래서 legacy 입력은 스탬프가 생기기 전과 같다.
- **검증기 스탬프.** 생성자는 아래 표의 도구이고, `supersession.verifier_subject`가 문법을 소유한다. `subject_key`는 `producer_kind == "verifier"`이고 `producer_tool`이 `_STAMP_TOOLS`에 있는 행에서만 스탬프를 읽는다. 3차 변경 이후 스탬프는 `Finding.collection`이 아니라 `ToolOutput.verifier_subject`로 전달된다. `authenticated`는 호스트가 인증 문맥을 주입했을 때만 `true`다. 그 밖에는 `false`이며, 이 값은 PASS 연결을 막는 방향으로만 작용한다.

| 도구 | route 출처 | parameters | authenticated |
|------|-----------|------------|---------------|
| `sqlmap_sqli_scan` | 마스킹된 `arguments.url` | `[parameter]`, 경로 세그먼트 스캔이면 `null` | `auth_context_id` 인자 유무 |
| `pentest_oracle` | 마스킹된 기준 요청 `url_without_query` | `[target_param]` | `auth_context_id` 유무 |
| `bola_verify_case`(read) | 교차 요청 URL(`mask_url`) | 쿼리가 없으면 `[]`(경로가 객체를 지정), 있으면 `null` | 교차 요청의 `auth_context_id` 유무 |
| `xss_verify_reflected`, `xss_verify_dom`(GET·POST) | 프로브 URL의 경로 | `[parameter]` | 프로브의 `auth_context_id` 유무 |

- XSS 스탬프는 점검 범위 불일치로 REVIEW가 된 발견에는 붙이지 않는다. 그 발견의 대상은 계획한 대상이기 때문이다.
- (2차 변경 당시) report-v2는 스탬프를 빼고 게시했고 엔진 실행 보고서는 그대로 게시했다. 3차 변경에서 스탬프가 발견에 들어가지 않게 되어 `json_reporter.py`는 `f11462a`로 되돌렸다.

### 브리프와 다른 점

- 브리프의 `superseded: Set[str]`(취약점 ID)를 `Set[tuple[str, int]]`(의도 ID, 발견 순번)로 바꿨다. 원장은 결정과 요약만 읽고 `vulnerability_id`를 알지 못한다. 요청의 원 발견은 요약 안 순번으로만 식별된다. 호출자가 ID 형식(`vuln-{run8}-{n}`)을 원장 안에서 다시 만드는 결합을 피하려고 변환을 `superseded_sources` 한 곳에 두었다.
- `tests/test_bola_coverage_e2e.py`의 `collection` 정확 비교에 스탬프를 추가했다. 의도된 추가 필드였다. 3차 변경에서 `f11462a` 내용으로 되돌렸다.
- `report/json_reporter.py`를 변경했다. 범위 표에는 없지만, 스탬프가 report-v2 스키마 계약을 깨지 않게 하려면 필요했다. 3차 변경에서 `f11462a` 내용으로 되돌렸다.

### `f7b1666` 점검

`build_links`, `_match`, `subject_key`, `report_supersession`, 게시 경로를 RFC 1.4의 규칙과 대조했다. 이번 변경을 막는 결함은 찾지 못했다. 관찰 사항은 다음과 같다.

- `run_db`의 복원 재계산은 모든 결정의 의도를 작업 목록으로 쓴다. 실행 당시 제외·톰스톤 상태는 쓰지 않는다. 그래서 제외가 있던 실행은 정상이어도 경고가 날 수 있다(1차 문서에 이미 적힌 한계).
- `finding_superseded` 이벤트는 게시 시점에만 발행된다. 실행 중 플래너가 행을 보지 않게 된 시점은 이벤트 로그에 남지 않는다.
- `_STAMP_TOOLS`에는 저장형 XSS 검증기 세 개(`xss_verify_stored`, `xss_verify_stored_generic`, `xss_verify_stored_flow`)가 있다. 하지만 이 도구들은 아직 스탬프를 쓰지 않는다. 이 행들은 대상 URL 대체 규칙으로 처리된다(아래 후속 제안 1).

### 오프라인 검증(2차)

`f7b1666` 위 작업 트리, CPython 3.12.14, Ruff 0.17.5, 작업 트리의 `.venv`에서 실행했다.

```sh
uv run --locked pytest -q tests/test_supersession.py tests/test_retry_requests.py \
  tests/test_final_review_sweep.py tests/test_contracts.py tests/test_engine.py \
  tests/test_supersession_projection.py
.venv/bin/ruff check <변경한 Python 파일 전체와 위 테스트 파일>
```

- 위 명령의 테스트는 모두 통과했다. Ruff 검사도 통과했다.
- 새 테스트 `tests/test_supersession_projection.py`는 기준 트리(`f7b1666`, `PYTHONPATH=src`)에서 수집 단계에 `ImportError`로 실패하고, 변경 후 통과한다. 재시도 원장 테스트에는 대체가 없는 쌍둥이 요청을 두었다. 항상 해소하는 구현은 이 쌍둥이에서 실패한다.
- 엔진 수준 테스트는 `run_state.links_for_records`만 고정 링크로 바꾼다. 그 뒤의 라운드 발급, 상태 투영, 플래너 원장, 엔진 원장은 실제 경로다. 2라운드 입력에서 요청이 사라지고 `findings_superseded_count == 1`이며, 게시 상태에는 위치가 남지 않는 것을 확인했다. 링크 규칙 자체는 `test_supersession.py`가 검사한다.
- 전체 테스트 파일 401개를 두 묶음으로 나눠 한 프로세스씩 실행했다. 실패한 파일은 기준 트리에서 다시 실행해 FAILED 집합을 비교했다. 기준과 다른 실패는 두 가지였다. 하나는 위 `test_bola_coverage_e2e`의 의도된 기대값 변경으로, 갱신 후 통과했다. 다른 하나는 `tests/test_proxy.py`의 소켓 시간 의존 실패로, 실행할 때마다 다른 사례가 실패했고 재실행에서 23건이 모두 통과했다. 변경하지 않은 영역이다. 그 밖의 기존 실패 74건(legacy 바이트 기준선, BOLA 메시지 고정값, 실험 설정 로드 등)은 기준 트리에서도 같게 실패한다.
- legacy 바이트 보존을 지키던 기존 테스트(`test_intent_lineage_*`의 I1 계열)는 기준 트리에서 이미 실패한다. 그래서 이번 변경의 legacy 동일성은 새 테스트(`test_legacy_findings_payload_and_decision_bytes_ignore_supersession_and_stamps`)로만 확인했다.

미검증 범위: 실제 모델 제공자와 점검 대상, 실제 sqlmap·oracle 실행에서 스탬프가 붙은 연결의 비율, 저장형 XSS 검증기 행의 연결, 실행 중 관계가 바뀔 때 플래너가 `findings_superseded_count`를 해석하는 방식(프롬프트에 설명이 없음).

### 후속 제안

1. **저장형 XSS 스탬프.** 쓰기 엔드포인트와 필드, 표시 경로 중 무엇을 주제로 삼을지 정해 세 도구에 스탬프를 붙인다. 정하기 전에는 `_STAMP_TOOLS`에서 빼 두는 것이 등록부와 실제 생성자를 일치시킨다.
2. **매개변수 위치.** `SubjectKey.parameters`에는 이름만 있다. 그래서 쿼리 `id`에 대한 REVIEW가 본문 `id`를 스캔한 결과로 닫힐 수 있다. `location`(query/body/path)을 스탬프와 키에 추가하는 것을 제안한다.
3. **report-v2 `$defs.collection`.** 이 정의는 SQLi 단계 수집 형태만 허용한다(`additionalProperties: false`, 필수 키). BOLA의 `read_attestation`·`chain_evaluation`은 단일 스캔 report-v2에서 이미 이 계약을 벗어난다. `oneOf`로 수집 종류를 구분하는 스키마 개정이 필요하다(계약 변경 절차 대상).
4. **플래너 프롬프트.** `prompts/planner/intent_lineage_guidance.md`에 `findings_superseded_count`의 의미를 한 줄 추가한다(slice 2 소유 파일).
5. **실행 중 관계 이벤트.** 실행 중 처음 생긴 `settled` 관계를 별도 이벤트로 남기면, 플래너가 행을 보지 않게 된 시점을 감사할 수 있다.
6. **"같은 작업" 키 통합(RFC S-1).** 재시도 원장의 `(target, check)` 키와 `SubjectKey`가 여전히 따로 있다. 원장의 반복 과금도 `SubjectKey`로 옮기면 세 규칙이 하나가 된다.
7. **legacy 바이트 기준선 복구.** 기준 트리에서도 실패하는 I1 계열 테스트의 기준선을 갱신해야 legacy 바이트 보존 계약이 다시 기존 테스트로 보호된다.

## 3차 변경: 독립 검토 BLOCK 반영

기준 커밋은 `cf97f27`이다. 검토자는 Astra 6.2다. 이 검토는 설계 BLOCK 1건과 구현 BLOCK 1건을 지적했고, 두 건 모두 반영했다. 설계 방향(호스트 내부 채널, 선택지 A)은 Orca 코디네이터가 승인했다. 이번 변경에 대한 독립 구현 검토는 아직 대기 중이다.

| 지적 | 위치(`cf97f27`) | 반영 |
|------|------------------|------|
| 설계: 무조건 기록한 `collection["subject"]`가 legacy·비등급 실행의 공개 발견·이벤트·보고서 바이트를 바꾼다(RFC 1.5 불변식 위반) | `bola/case.py:338`, `run_state.py:1159` | 스탬프를 발견 밖의 호스트 내부 채널로 옮겼다. 도구 출력, 발견, 이벤트, 보고서는 `f11462a`와 같은 바이트다. |
| 구현: 오프라인 BOLA 사례가 인식 가능한 합성 bearer 자격 증명을 `subject.route`에 담았다 | `bola/case.py:404`, `supersession.py:101` | 주제를 만들 때와 읽을 때 모두 자격 증명 검사를 한다. 걸리면 주제 전체를 버린다. |

### 인수 기준

- 주제가 있는 실행과 없는 실행은 같은 워커 실행이어도 감사 이벤트, 도구 결과 본문, 직렬화된 `RunResult`가 바이트 단위로 같다. legacy와 등급 인식 실행 모두 해당한다.
- 주제는 `Finding.collection`, 도구 본문, 이벤트, 보고서, run_db 어디에도 기록되지 않는다. `subject_key`는 `collection.subject`를 읽지 않는다.
- 주제의 origin, route, 매개변수 이름 중 하나라도 자격 증명을 담으면 주제를 만들지 않는다. 대상 URL로 대체한 `SubjectKey`도 같다. 자격 증명은 공유 리댁터가 인식하는 형태, 이미 마스킹된 표식, 호출한 쪽이 관측한 비밀 값을 뜻한다. 마스킹한 경로로 대체하지 않는다. 대체하면 서로 다른 자격 증명이 같은 주제가 되어 무관한 행이 연결될 수 있다.

### 누가 무엇을 만들고 누가 읽는가

- **생성(검증기 도구).** `sqlmap_sqli_scan`, `pentest_oracle`, `bola_verify_case`(read), `xss_verify_reflected`/`xss_verify_dom`이 `supersession.verifier_subject(..., secrets=...)`로 주제를 만든다. 결과는 `ToolOutput.verifier_subject`에 담는다. `secrets`에는 도구 자신이 관측한 값을 넘긴다. sqlmap은 호출 인자의 민감 값, 주입된 인증 값, 기록된 트래픽을 넘긴다. oracle은 `_Run.secrets()`를 넘긴다. BOLA와 XSS는 자기 거래 기록에서 `supersession.record_secrets`(`redaction.harvest_record_secrets`)로 수집한 값을 넘긴다. BOLA는 추가로 `TransactionStore.candidate_contains_run_secret`로 경로를 실행 비밀 색인과 대조한다. 결과가 `True` 또는 `None`(색인이 불완전)이면 주제를 만들지 않는다. 비밀 수집이 실패하면(예: 너무 깊게 중첩된 JSON 본문) 주제를 만들지 않는다.
- **전달(실행기·루프).** `DefaultToolExecutor`는 `ToolOutput.verifier_subject`를 `ToolResult.verifier_subject`(`serialize=False`, `repr=False`)로 복사한다. `AgentLoop._keep_verifier_subject`는 발견을 추가하기 직전에 주제를 `VerifierSubjectStamp(verifier_call_id, finding_index, subject)`로 보관한다. 조건은 실제 핸들러 실행(`dispatched_spec`), 같은 호출, OK 상태, 비합성 출력, 발견 1건이다. 이 값은 `RunResult.verifier_subjects`(`serialize=False`)로 나간다. 모델 입력과 감사 로그에는 들어가지 않는다.
- **보관(엔진).** `_RunAccumulator.record_findings_and_snapshots`는 호스트 평가가 `producer_kind == "verifier"`이고, 평가의 `finding_index`와 `producer_call_id`가 기록과 일치할 때만 주제를 비공개 맵 `_verifier_subjects`(취약점 ID → 주제)에 넣는다. legacy 실행에는 평가가 없으므로 보관하지 않는다.
- **조회(supersession).** `links_for_records(rows, tasks, subjects)`가 맵을 받는다. `subject_key(..., stamp=...)`는 등록된 검증기 행에서만 맵의 주제를 신뢰한다.
- **복원(run_db).** 공개 행에는 주제가 없다. 그래서 `supersession.reproducible_from_public_rows`가 참일 때만, 즉 등록된 검증기 행이 없는 실행에서만 재계산 불일치 경고를 낸다. 게시된 리비전이 정본이라는 점은 그대로다.
- **플래너.** `_HOST_COLLECTION_KEYS`에서 `subject`를 뺐다. 모델이 `collection.subject`를 쓰면 `f11462a`처럼 그대로 전달된다.

### 오프라인 검증(3차)

`cf97f27` 위 작업 트리에서 CPython 3.12.14, Ruff, 작업 트리의 `.venv`로 실행했다.

```sh
uv run --locked pytest -q tests/test_supersession.py tests/test_supersession_projection.py \
  tests/test_retry_requests.py tests/test_final_review_sweep.py tests/test_contracts.py \
  tests/test_engine.py tests/test_bola_coverage_e2e.py
uv run --locked ruff check <변경한 Python 파일>
```

- 위 7개 파일이 모두 통과했다. `tests/test_bola_coverage_e2e.py`는 `f11462a` 내용으로 되돌렸고 수정 없이 통과한다.
- 기준 바이트 대조: 실제 `pentest_oracle` 도구, 실행기, 루프(`oracle_support.run_in_loop`, 등급 인식)로 네 종류를 실행했다. 직렬화된 `RunResult`와 감사 이벤트 전체를 비교했고, 실행마다 바뀌는 `duration_ms`, 시각, 산출물 해시만 정규화했다. HEAD와 `f11462a`의 SHA-256은 네 종류 모두 같았다. `cf97f27`은 네 종류 모두 달랐다. 따라서 이 대조는 회귀를 구별한다.
- 새 테스트 `test_a_verifier_subject_changes_no_event_or_result_byte`(legacy·등급 인식)는 주제가 있는 실행과 없는 실행의 바이트가 같은지 확인한다. 주제를 모두 버리는 구현도 잡도록, 주제가 있는 쪽이 `verifier_subjects`를 유지하는지 함께 확인한다.
- 자격 증명 누출: `cf97f27`의 `_with_read_subject`에 합성 bearer 값, `Bearer%20<JWT>`, `access_token=...`, `;jsessionid=` 경로를 넣으면 앞의 세 값이 `subject.route`에 그대로 남았다. 네 번째는 `[masked]` 경로가 되었다. 변경 후에는 네 경우 모두 주제가 없다. 자격 증명이 없는 쌍둥이 경로는 주제를 유지한다. 새 테스트 파일은 `cf97f27`에서 수집 단계에 `ImportError`로 실패한다.
- 전체 테스트 파일을 파일별 프로세스로 실행했고, `cf97f27` 분리 작업 트리의 FAILED 집합과 비교했다. 첫 비교에서 `test_bola_read_attestation.py`의 너무 깊은 본문 사례 4건이 새로 실패했다. 원인은 `harvest_record_secrets`의 `RecursionError`였다. 수집 실패 시 주제를 버리도록 고쳤고, 이 사례들은 다시 통과한다. 최종 비교에서 HEAD에만 있는 실패는 0건이다(HEAD 74건, 기준 75건). 기준에만 있는 1건은 앞서 적은 `tests/test_proxy.py`의 소켓 시간 의존 실패다.

미검증 범위: 실제 모델 제공자와 점검 대상, 실제 sqlmap 실행에서 주제가 붙는 비율, 실제 실행 비밀 색인이 불완전할 때(`None`) BOLA 주제가 빠지는 빈도.

### 후속 제안(3차)

1. **`redaction._collect_body_secrets`의 재귀 한도.** `json.loads`의 `RecursionError`를 잡지 않는다. 깊게 중첩된 응답 본문 하나가 `harvest_record_secrets`를 호출하는 모든 경로를 예외로 끝낼 수 있다. 이번 변경은 호출부에서 실패 시 닫히게만 처리했다. 리댁터 자체를 고치는 것이 근본 수정이다.
2. **`app.py` 문서 워커 경로.** 발견을 비울 때 `host_attestations` 등은 비우지만 `verifier_subjects`는 남긴다. 발견이 없으므로 읽히지 않지만, 같은 줄에 `verifier_subjects=()`를 추가하면 비공개 기록이 일관된다(slice 1 밖 파일이라 이번에는 건드리지 않았다).
3. **JWT 형태 인식.** 공유 리댁터는 `Bearer <token>`과 키=값 형태를 인식하지만, 경로 세그먼트에 단독으로 있는 JWT(`eyJ...`)는 인식하지 않는다. 호출자가 관측한 값과 실행 비밀 색인이 이를 보완한다. 리댁터에 JWT 패턴을 추가하면 모든 공개 경로가 함께 좋아진다.
4. **복원 재계산.** 검증기 행이 있는 실행은 공개 행만으로 관계를 재계산할 수 없다. 주제를 비공개로 SQLite에 저장하고 복원 검사에만 쓰는 방안이 있지만, 저장 계약이 바뀐다.


## 4차 변경: 거부와 부재의 구분, 전 구성요소 자격 증명 검사

기준 커밋은 `d2db46b`다. 검토자는 Astra 6.2다. 이 검토는 legacy 바이트 보존은 PASS로, 자격 증명을 담은 주제는 BLOCK으로 판정했다. 이 절에서 BLOCK을 반영했다. 이번 구현에 대한 독립 검토는 아직 대기 중이다.

| 지적 | 위치(`d2db46b`) | 반영 |
|------|------------------|------|
| 생산자의 거부와 주제 부재가 모두 `None`이었다. 그래서 `subject_key`가 `finding.target`으로 대체했고, 생산자가 거부한 자격 증명 포함 XSS 경로를 다시 만들었다 | `xss/reflected_dom.py:63,1467`, `supersession.py:229,234` | 거부는 `types.VerifierSubjectRejection`(`supersession.REJECTED_SUBJECT`)으로 표시하고, 실행기·루프·엔진이 이 값을 그대로 전달한다. `subject_key`는 거부 표식이 있으면 대상 URL로 대체하지 않고 주제 없음을 반환한다. 대상 URL 대체 경로도 원문 대상 전체를 검사한다. |
| BOLA가 경로만 실행 비밀 색인과 대조했다. 그래서 호스트(origin)에 든 합성 자격 증명이 주제에 남았다 | `bola/case.py:426` | 원문 교차 요청 URL의 호스트·경로·쿼리·프래그먼트를 각각 원문, 퍼센트 디코딩, 소문자 접기 형태로 색인과 대조한다. |
| 호스트를 소문자로 바꾼 뒤 검사했고, 수집에 4자 하한이 있었다. 그래서 대소문자가 섞였거나 짧은 관측 자격 증명이 주제에 남았다 | `supersession.py:76,96,108` | 정규화 전 원문 URL과 남는 구성요소(origin, route, 매개변수 이름)를 모두 대소문자 구분 없이 검사한다. 관측 값 수집에는 길이 하한이 없다. 4자 미만 값은 문자·숫자와 붙지 않은 온전한 토큰으로 나타날 때 일치로 본다. |

### 인수 기준(4차)

- 생산자가 거부한 주제는 어떤 경로로도 `finding.target`에서 다시 만들어지지 않는다. 대상 URL 대체는 생산자가 주제를 내지 않은 경우(부재, `None`)에만 적용한다. 거부를 받은 행은 다른 행을 종결하지도, 종결되지도 않는다.
- 검증기 주제와 대상 URL 대체 주제 모두 다음을 검사한다. 정규화 전 원문 URL, origin, route, 매개변수 이름이다. 검사 대상은 공유 리댁터가 인식하는 자격 증명, 대소문자와 무관한 `[masked]` 표식, 호출자가 관측한 값이다. 관측 값은 길이와 대소문자에 관계없이 검사한다. BOLA는 같은 범위를 실행 비밀 색인과도 대조한다.
- 거부 사례마다 자격 증명이 없는 쌍둥이 사례가 주제를 유지한다. 항상 거부하는 구현은 테스트에서 실패한다.
- 공개 바이트는 바뀌지 않는다. 거부 표식도 주제처럼 프로세스 안에만 있고 직렬화되지 않는다.

### 누가 무엇을 만들고 누가 읽는가(4차 변경분)

- **생성.** 등록된 검증기(`sqlmap_sqli_scan`, `pentest_oracle`, `bola_verify_case` read, `xss_verify_reflected`/`xss_verify_dom`)는 주제를 만들 수 없으면 `None` 대신 `REJECTED_SUBJECT`를 `ToolOutput.verifier_subject`에 담는다. 해당 경우는 URL 해석 실패, 자격 증명 일치, 기록 수집 실패, 실행 비밀 색인의 일치 또는 불확실(`None`)이다. `verifier_subject`는 `None`을 반환하지 않는다. 주제를 처음부터 내지 않는 경우는 부재로 남는다. BOLA write·observed_post와 XSS 범위 불일치 REVIEW가 여기에 해당한다.
- **수집.** `supersession.record_secrets`는 `redaction.harvest_record_secrets`의 결과에 `_record_values`의 결과를 더한다. `_record_values`는 같은 구조적 위치(자격 증명 헤더, 쿠키·set-cookie 값, 민감 본문·쿼리 필드, URL userinfo)에서 길이 하한 없이 값을 모은다. `redaction._harvest_secrets`가 `min_length`와 관계없이 4자 하한을 적용하기 때문이다.
- **전달.** `AgentLoop._keep_verifier_subject`는 거부 표식을 `VerifierSubjectStamp.subject`에 그대로 보관한다. 매핑도 거부도 아닌 값, JSON 복사가 실패한 매핑도 거부로 보관한다(실패 시 닫힘). 보관 조건(실제 핸들러 실행, 같은 호출, OK, 비합성, 발견 1건)은 그대로다.
- **보관·조회.** `engine/run_state._verifier_subject`와 비공개 맵 `_verifier_subjects`는 주제와 거부를 같은 자리에 담는다. `links_for_records` → `occurrence` → `subject_key`가 거부를 읽으면 주제가 없다. 복원(run_db)은 등록된 검증기 행이 있으면 재계산하지 않으므로 바뀌지 않는다.

### 오프라인 검증(4차)

`d2db46b` 위 작업 트리에서 CPython 3.12.14, Ruff, 작업 트리의 `.venv`로 실행했다.

```sh
uv run --locked pytest -q tests/test_supersession.py tests/test_supersession_projection.py \
  tests/test_retry_requests.py tests/test_final_review_sweep.py tests/test_contracts.py \
  tests/test_engine.py tests/test_bola_coverage_e2e.py
uv run --locked ruff check <변경한 Python 파일 10개>
```

- 위 7개 파일이 모두 통과했고 Ruff 검사도 통과했다.
- 수정 전 실패 확인: 같은 입력을 `d2db46b` 분리 작업 트리의 소스로 실행했다. 쿠키로 관측된 값을 경로에 담은 XSS 프로브에서 생산자는 `None`을 냈고, `subject_key`는 `/share/opaque-share-key-77/page` 경로의 주제를 다시 만들었다. BOLA는 세 경우 모두 주제를 유지했다. 호스트에 실행 비밀이 든 경우, `X-Api-Key: TenantKey9`를 관측했는데 호스트가 `TenantKey9.bank.example`인 경우(origin이 소문자로 남음), `sid=k9` 쿠키를 관측했는데 경로가 `/api/k9/...`인 경우다. HEAD에서는 네 경우 모두 거부된다. 새 테스트는 `REJECTED_SUBJECT`를 가져오므로 기준 트리에서는 수집 단계에서 `ImportError`로 실패한다.
- 기존 테스트 13곳의 기대값을 `None`에서 `REJECTED_SUBJECT`로 바꿨다. 거부와 부재를 구분하는 계약 변경에 따른 것이다. XSS 범위 불일치의 `None`(부재) 기대값은 그대로다.
- 전체 테스트 파일을 파일별 프로세스로 실행하고 `d2db46b` 분리 작업 트리의 FAILED 집합과 비교했다. HEAD에만 나온 실패는 2건이었다. `tests/test_read_runs.py`의 1건은 단독으로 8회 실행했을 때 모두 통과했다. `tests/test_proxy.py::test_read_proxy_rejects_wrong_auth_and_duplicate_call_before_upstream[None]`은 앞서 적은 소켓 시간 의존 실패다. 단독 실행에서 HEAD는 8회 중 2회, 기준 트리는 24회 중 1회 실패했다. 이 테스트는 변경한 모듈을 쓰지 않는다.

미검증 범위: 실제 모델 제공자와 점검 대상. 실제 트래픽에서 짧은 쿠키 값(예: `lang=en`)이 온전한 경로 토큰과 일치해 주제가 빠지는 빈도. 실행 비밀 색인은 정확한 대소문자의 HMAC 지문만 갖는다. 그래서 대문자가 섞인 비밀이 소문자로 쓰인 호스트에 나타나는 경우는 색인으로 잡지 못한다. 같은 사례 기록에서 관측된 값이면 `record_secrets` 경로가 잡는다.

### 후속 제안(4차)

1. **리댁터의 길이 하한.** `redaction._harvest_secrets`의 `add_secret`가 4자 하한을 고정해 `harvest_record_secrets(min_length=...)`의 인자를 무시한다. 공개 마스킹에 쓰는 하한과 구조적 수집을 분리하면 `supersession._record_values`의 중복 수집 코드를 없앨 수 있다. 이 코드는 비공개 이름(`_SECRET_HEADERS`, `_collect_body_secrets`)도 가져다 쓴다(slice 1 밖 파일).
2. **실행 비밀 색인의 짧은 값과 대소문자.** `_RunSecretIndex.add`도 `min_length=4`로 수집하고 정확한 대소문자로 지문을 만든다. 호스트처럼 대소문자를 구분하지 않는 구성요소에 대해서는 색인 쪽에서 접힌 형태의 지문을 함께 두는 방안이 있다(slice 1 밖 파일).
3. **XSS 범위 불일치의 부재 처리.** 범위 불일치 REVIEW는 계획 대상을 이름으로 갖는다. 지금은 부재(`None`)로 두어 대상 URL 대체를 허용한다. 이 대체가 의도인지 RFC에서 정하는 것이 좋다. 의도가 아니면 `REJECTED_SUBJECT`로 바꾸면 된다.
4. **모델 행의 대상 URL.** 모델이 쓴 REVIEW 행은 관측 값이 없어서 인식 패턴과 표식만 검사한다. 엔진이 실행 비밀 색인을 `links_for_records`에 넘기면 모델 행 대체 주제도 같은 수준으로 검사할 수 있다.
