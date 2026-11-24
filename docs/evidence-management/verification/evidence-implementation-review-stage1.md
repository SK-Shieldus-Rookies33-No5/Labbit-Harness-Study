# 증거 개선 1단계(출력 보호) 구현 독립 리뷰

작성 일시: 2026-11-23 11:27 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)
수정 일시: 2026-11-23 15:07 KST (UTC+09:00) — 부록 R2(2A·2B·3 이후 재평가) 추가

> **최신 상태:** 아래 판정은 11:27 KST 기록이다. 2A·2B·3 이후 현재 트리 기준 재평가는 [부록 R2 (2026-11-23 15:07 KST)](#부록-r2-2a2b3-이후-현재-트리-재평가-2026-11-23-1507-kst)를 따른다. 결론은 **차단 유지**다.

**판정: 차단(blocking).** 1단계 변경은 결과 API의 `final_synthesis`, 거절된 인용, 리비전·이력 파일, HTTP 내보내기의 누출 지점을 대부분 막았다. 새 테스트 두 건도 주요 누출 경로를 실제로 검출한다(4절의 결함 주입 9건 중 7건 검출). 그러나 1단계 변경만 적용한 트리에서 **기존 테스트 10건이 새로 실패한다.** 원인은 공개 출력이 아닌 워커 진단 로그와 스캔 보고서까지 경로를 지운 것이다. 그 결과 XSS 증거 연결이 끊기고 스캔 보고서의 `log_path` 계약이 바뀐다. 이 회귀는 [테스트 전략](../../engineering/test-strategy.md)이 우선순위로 둔 "증거 손실"에 해당한다. 아울러 보고된 "142 passed"는 실행 명령과 대상이 기록되지 않아 재현할 수 없다.

## 1. 리뷰 범위

| 구분 | 대상 |
| --- | --- |
| **포함 (1단계)** | `redaction.py`(`sanitize_output*`, `public_log_path`), `report/exporter.py`, `report/reporter.py`, `report/revalidation.py`, `report/json_reporter.py`, `report/markdown_reporter.py`, `audit/jsonl.py`, `audit/reader.py`, `server/api.py`의 직렬화·내보내기 부분, `app.py`·`engine/manager.py`의 이벤트 기록 정제, `tests/test_reporter_workflow.py`의 새 테스트 2건 |
| **제외 (2A, 완료 후 별도 리뷰)** | `traffic/store.py`, `errors.py`(`TrafficStoreUnreadable`), `app.py`의 `search_traffic_page`, `engine/manager.py`의 `search_traffic_page`·`_search_scoped`, `server/api.py`의 `_handle_search_traffic` |
| **제외 (이전 작업)** | `tests/test_engine.py`, `tests/test_exports.py`, `tests/test_policy.py`, `tests/test_app.py`, `tests/test_bola_http_auth.py`의 diff. 이 변경은 test-strategy.md 개편 작업에서 나온 것이고 1단계 테스트가 아니다. 다만 1단계 코드가 이 파일들의 **기존** 단언을 깨는지는 회귀로 점검했다 |
| **제외 (무관)** | `prompts/*`, `prompts.py`, `tests/test_prompts.py`, `experiments/*` |

**격리 방법.** 리뷰를 시작한 뒤 작업 트리에 2A 편집이 들어왔다. 현재 작업 트리에서는 `tests/test_reporter_workflow.py`에서만 여러 건이 실패하고, 원인은 2A 쪽이다(`TrafficReporter.__init__()`가 `storage` 인자를 받지 않음). 그래서 1단계만 평가하려고 스크래치 디렉터리에 별도 트리를 만들었다. 구성은 다음과 같다.

- 현재 작업 트리를 복사한다.
- 2A 파일 2개(`traffic/store.py`, `errors.py`)는 HEAD로 되돌린다.
- `app.py`·`engine/manager.py`는 HEAD에 1단계의 이벤트 정제 hunk만 다시 적용한다.
- `server/api.py`는 `_handle_search_traffic`과 해당 import만 HEAD로 되돌린다.

저장소 파일은 바꾸지 않았다. 아래 줄 번호는 현재 작업 트리 기준이며, 2A 편집이 이어지면 이동할 수 있다.

## 2. 실행 결과 (재현 명령)

모든 명령은 `.venv/bin/python -m pytest -p no:cacheprovider -o addopts="" -q`를 썼다. `pyproject.toml`의 `addopts = "-q"`와 `-q`가 겹치면 요약 줄이 나오지 않아 `addopts`를 비웠다.

| 트리 | 대상 | 결과 |
| --- | --- | --- |
| HEAD `0969ad7` (`git archive`) | `tests` 전체 | **1506 passed**, 0 failed |
| 1단계만 격리한 트리 | `tests` 전체 | **1498 passed, 11 failed** |
| 1단계만 격리한 트리 | `test_reporter_workflow.py test_revalidation.py test_reporter.py test_exports.py test_server.py test_audit.py test_engine.py` | 136 passed |
| 현재 작업 트리 (1단계 + 진행 중 2A) | `test_reporter_workflow.py` 등 | 실패 다수(2A 원인). 1단계 판정에 쓰지 않음 |

격리 트리의 실패 11건 가운데 `test_experiment.py::test_bank_download_experiment_is_valid_and_time_limited`는 작업 트리에서 별도로 수정된 `experiments/bank-file-download.json` 때문이다. 1단계와 무관하다. **나머지 10건은 1단계 변경이 원인이다**(3.1).

`test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds`는 묶음 실행에서 1회 실패했고, 단독 실행과 재실행 2회에서는 통과했다. 연결 상한을 다루는 시간 의존 테스트로 보이며, 1단계 회귀로 판정하지 않았다. 다만 불안정 사례로 기록해 둔다.

**"142 passed"에 대하여.** 이 숫자를 만든 명령과 파일 목록이 없어 재현할 수 없다. 테스트 전략 5조("실행 명령, 결과, 미검증 조건을 기록한다. 테스트 개수나 통과율만으로 완료를 판정하지 않는다")에 따르면 이 숫자는 완료 근거가 되지 않는다. 위 표가 보여 주듯, 일부 파일만 실행하면 통과하지만 전체 스위트에서는 1단계 회귀가 드러난다.

## 3. 발견 사항

### 3.1 [차단] 기존 증거 연결 테스트 10건 회귀

| 실패 테스트 | 관찰 | 원인 (격리 실험으로 확인) |
| --- | --- | --- |
| `tests/test_app.py:64` `test_scan_flow_links_finding_log_and_http_record` (단언 `:101`) | `report["run"]["log_path"]`가 절대 경로에서 파일명으로 바뀜 | `report/json_reporter.py:37-38`의 `sanitize_output` + `public_log_path`. 스캔 JSON 보고서 v1의 `run.log_path` 키 의미 변경 |
| `tests/test_xss_browser_probe_report.py` 2건(`:155`), `tests/test_xss_verify_dom.py` 5건, `tests/test_xss_verify_reflected.py` 2건 | 브라우저 관찰과 HTTP 출처의 연결 실패. 판정이 PASS/FAIL 대신 REVIEW로 떨어짐 | `audit/jsonl.py:51`(쓰기 시 정제)와 `audit/reader.py:18`(읽기 시 정제). 두 파일을 HEAD로 되돌리면 9건 모두 통과한다. `reader.py`만 되돌리면 `test_xss_verify_reflected` 2건은 여전히 실패하므로 두 지점이 모두 관여한다 |

`sanitize_output`은 `log_path`·`transactions_path`·`events_path`·`out_dir` 키를 지우고 서술 문자열의 호스트 경로를 `[path]`로 바꾼다. 워커 JSONL과 스캔 보고서는 후처리가 증거를 다시 연결하는 내부 진단 자료다. [server.md](../../api/server.md)도 `.events.jsonl`은 API로 제공하지 않는 원시 로그로 규정한다. 로드맵 1단계가 다루는 범위는 **공개 출력**이다. 내부 로그의 경로를 지우는 일은 로드맵 1단계의 "이벤트" 범위를 넘어선다.

**수정 지시**
1. `audit/jsonl.py`와 `audit/reader.py`에서 `sanitize_output`을 빼거나, 자격증명만 가리고 경로는 남기는 별도 함수로 바꾼다. 경로 키를 지우지 않고 `redact_paths=False`로 처리하는 식이다. 워커 로그의 경로 정제가 필요하다면, XSS 연결기가 어떤 필드를 읽는지 먼저 정하고 별도 단계로 진행한다.
2. `report/json_reporter.py`의 `run.log_path`는 디스크 보고서에서 기존 값을 유지한다. 경로 제거는 API로 제공할 때만 한다. 키 의미를 꼭 바꿔야 한다면 스키마 버전을 올리고 `test_app.py:101`의 기대값을 근거와 함께 바꾼다. 테스트만 고쳐서 통과시키는 방식은 받아들이지 않는다.
3. 워커 로그에 자격증명 마스킹을 유지한다면 그것을 검증하는 테스트를 추가한다(3.3의 M11).

**재검증 기준:** 1단계만 적용한 트리에서 `tests` 전체를 실행했을 때 HEAD 기준 실패 0건, 그리고 새 테스트 수만큼 통과 수가 늘어야 한다. 무관한 `test_experiment` 실패는 별도로 표시한다. 위 XSS 9건과 `test_app` 1건이 통과해야 한다.

### 3.2 [차단] 검증 기록 부재와 혼합 트리

1단계 완료 보고에는 실행 명령, 대상 파일, 실행한 트리의 상태가 없다. 지금 작업 트리에는 2A가 섞여 있어 1단계 결과를 다시 확인할 수 없다.

**수정 지시:** 1단계 완료 기록을 남긴다. 2A 편집 전의 커밋이나 패치를 기준으로 다음을 적는다.
- 전체 스위트 실행 명령과 결과
- 1단계 대상 파일 묶음의 실행 명령과 결과
- 결함 주입 결과(4절 표의 형식)
- 미검증 조건

이 기록은 [로드맵](../evidence-improvement-roadmap.md)이나 이 문서 옆에 둔다.

**재검증 기준:** 기록된 명령을 다른 사람이 실행했을 때 같은 수치가 나와야 한다.

### 3.3 [비차단, 2B 착수 전 필수] 인수 기준 대비 미검증 항목

| AC | 현재 증거 (`tests/test_reporter_workflow.py`) | 부족한 점 | 수정 지시 |
| --- | --- | --- | --- |
| **AC1-1** 합성 비밀값·호스트 경로가 모든 공개 출력에 없음 | `:548` 테스트가 `/result`(`:591`), `POST /report`(`:599`), `/events`·`/report/revisions`·`/exports/{json,markdown,csv}`(`:604-613`), ZIP 멤버(`:615-617`), 실행 디렉터리의 `.json/.md/.jsonl/.csv` 전체(`:628-630`)를 `assert_clean`(`:586`)으로 검사 | (a) 합성 비밀값 1종(`key=value` 형식)과 Unix 홈 경로 1종만 쓴다. Bearer 헤더, JSON 쌍, Windows 경로 형식이 빠져 있다. (b) 같은 문자열 하나를 목표·종합·메모·근거에 함께 넣는다. 그래서 어느 필드가 새는지 알 수 없다. 테스트 전략은 "서로 다른 식별값을 각 민감 필드에" 주라고 요구한다. (c) 워커 JSONL과 `revalidation.history.json`은 이 fixture에서 생성되지 않는다 | 필드별로 다른 합성 카나리(Bearer, JSON 쌍, `key=value`, URL 쿼리, Unix·Windows 경로)를 두고, 출력면 × 카나리를 `pytest.mark.parametrize`로 나눈다. 실패 메시지에 출력면과 필드가 나오게 한다 |
| **AC1-2** 검증된 HTTP 경로와 인용 보존 | `:613`(내보내기 본문에 증거 경로 존재), `:621-627`(ZIP 스냅샷의 `quote`가 `masked_transaction` 본문과 일치), `:601`(채택 인용 보존) | `:613`은 경로가 어딘가에 있는지만 본다. 대상 줄인지, 인용 줄인지는 구별하지 않는다. CSV·Markdown에서 무해한 서술 문장이 보존되는지 확인하는 허용 대조군도 없다. 서술의 시스템 경로는 `[path]`로 바뀐다. 예를 들어 `final_synthesis`에 쓴 "GET /etc/passwd 응답에서 …"도 경로가 지워진다. 이 동작은 로드맵 A.0의 의도와 맞지만 테스트로 고정되어 있지 않다 | CSV의 `target`·`evidence_quotes` 열과 Markdown의 대상·인용 줄을 위치를 지정해 단언한다. 서술 속 시스템 경로를 어떻게 처리할지는 coordinator가 정해 테스트로 고정한다. 권고는 치환 대상을 사용자·작업 디렉터리 계열로 좁히는 것이다 |
| **AC1-3** 거절 인용 생략, 흔적 없음 | `:595-602`가 HTTP 응답에서 `quote == ""`와 `quote_omitted`를 확인한다. `assert_clean`이 원문 부재를 확인한다 | 라이브러리 계층(`ReportRevisionResult.binding_outcomes`)은 검사하지 않는다. `reporter.py:192`의 메모리 내 정제를 제거해도 테스트가 통과한다(M3) | `TrafficReporter.verify_and_bind`를 직접 호출해 반환 객체의 거절 항목을 단언한다. history 파일에서 `quote_*` 보조 키가 없는지도 확인한다 |
| **AC1-4** 구형 파일 응답 정제·원본 불변 | `:632-643`(구형 `run-report.json`, 다운로드 정제, SHA-256 불변), `:645-654`(구형 history, 목록 정제, 바이트 불변, 다음 개정 시 정제) | 평문이 든 초기 보고서를 rev-0000으로 보관하는 경로가 검증되지 않는다. `reporter.py:1913`의 정제를 원문 복사로 되돌려도 통과한다(M9). 구형 `rev-NNNN.json` 조회는 2B 범위다 | 평문 초기 보고서 fixture로 첫 `POST /report`를 실행한 뒤 `rev-0000.{json,md}`에 원문이 없는지 단언한다. rev-NNNN 조회는 2B에서 다룬다 |

### 3.4 [비차단] 실패·경계·격리·호환 회귀

| 항목 | 관찰 | 수정 지시와 재검증 기준 |
| --- | --- | --- |
| 거부 경로(테스트 전략 3조) | 새 심볼릭 링크 거부 4곳에 테스트가 없다. 해당 위치는 `reporter.py`의 `_deserialize_report_history`·`_persist` 계열, `revalidation.py`의 `load_revalidation_history`, `api.py`의 내보내기 경로 상위 디렉터리 검사다. 초기 보고서 JSON이 손상됐을 때 이제 `EvidenceBindingError`가 나는 동작 변경(`reporter.py:1902`)에도 테스트가 없다 | 각 거부에 대해 반환 오류와 부작용 없음(새 리비전·history 미생성)을 함께 단언한다. 같은 구조의 정상 경로를 허용 대조군으로 둔다 |
| 공통 정제 단위 계층 | `sanitize_output`의 규칙에 단위 테스트가 없다. 해당 규칙은 거절 판별(`redaction.py:519`), 증거 키 경로 보존, JSON 문자열 재직렬화, 민감 키의 비스칼라 값 마스킹이다. 모두 HTTP 통합 테스트로만 간접 검증된다 | `tests/` 아래에 정제 단위 테스트를 둔다. 기존 `test_traffic.py`의 마스킹 테스트 옆이 적절하다. 다음을 표 형식으로 고정한다: 규칙별 입력→기대 출력, **멱등성**(`sanitize_output(sanitize_output(x)) == sanitize_output(x)`), 채택 인용과 필드 값의 바이트 일치 |
| 마스킹 범위 확대 | `is_sensitive_name`이 참이면 이제 dict·list 값도 통째로 `[masked]`가 된다. 이전에는 스칼라 값만 가렸다. 적용 범위도 디스크 이벤트 JSONL과 리비전 JSON까지 넓어졌다. 그래서 감사에 필요한 비밀이 아닌 식별자(`auth_context_id`)와 예산 수치(`token_budget`)가 디스크에서도 가려진다 | 비밀이 아닌 식별자 허용 목록을 정하거나, 이 손실을 의도된 것으로 명시한다. 어느 쪽이든 테스트로 고정한다 |
| 확장 내보내기 호환 | `api.py:618` `_public_zip`은 `base-harness-export-1` 스키마와 정해진 멤버 이름만 허용한다(`:637`). JSON 내보내기도 스키마 두 종만 허용한다(`:1612`). 이 때문에 [server.md](../../api/server.md)가 허용하는 사용자 정의 `RunExporter`의 산출물이 이제 `500 invalid_export`가 된다 | 실패 폐쇄를 유지할지, 범용 정제로 응답할지 coordinator가 결정한다. 결정 내용을 server.md에 명시하고 사용자 정의 exporter 사례 테스트를 추가한다 |
| 기본 ZIP 바이트 | HTTP로 제공되는 ZIP은 디스크 ZIP을 다시 조립한 것이다. 민감값이 없는 고정 fixture에서 디스크 바이트와 같은지 검증되지 않았다. 로드맵 AC3-5의 전제다 | 정제가 멱등이면 디스크 ZIP과 응답 ZIP의 멤버 바이트가 같아야 한다. 이를 단언하는 테스트를 추가한다 |
| 격리 | 새 테스트는 기존 `stack` fixture, `_tx`, `HOST`, `ScriptedEngine`을 재사용한다(적합). 다만 `ScriptedEngine.run`을 몽키패치하면서 비공개 속성 `engine._run_dir`에 의존한다(`:557` 부근). `manager.export_run` 몽키패치는 테스트 함수 범위로 한정되어 있다 | fixture 확장(예: 추가 거래와 결론을 주입하는 `stack` 변형)으로 바꿔 비공개 속성 의존을 없앤다 |
| 사례 구조(테스트 전략 1조) | `:548` 테스트 하나(약 107줄)가 출력면 7곳, 구형 파일 2종, 다음 개정까지 검사한다. 계약과 놓칠 결함이 문서화되어 있지 않고, 실패해도 어느 출력면이 원인인지 바로 알기 어렵다 | 출력면별 또는 계약별로 나누거나 parametrize한다. 각 사례의 docstring에 보호 계약과 놓칠 결함을 한 줄로 적는다 |

## 4. 결함 주입 결과 (새 테스트의 검출력)

격리 트리의 사본에 한 줄씩 결함을 넣고 1단계 대상 테스트 묶음(2절의 136건)을 실행했다. "검출"은 1건 이상 실패를 뜻한다.

| ID | 넣은 결함 | 결과 | 검출한 테스트 |
| --- | --- | --- | --- |
| M1 | `/result`의 `final_synthesis`를 원문으로 되돌림 | 검출 | `test_public_outputs_…` |
| M2 | 거절 인용을 `quote`에 그대로 둠 | 검출 | `test_public_outputs_…` |
| M3 | `EvidenceBindingOutcome.__post_init__`의 거절 인용 비우기 제거 | **미검출** | — |
| M4 | 제공 ZIP을 디스크 바이트 그대로 반환 | 검출 | `test_legacy_zip_…` |
| M5 | history를 정제 없이 기록 | 검출 | `test_public_outputs_…` |
| M6 | 서술의 호스트 경로 치환 제거 | 검출 | `test_legacy_zip_…` |
| M7 | `key=value` 비밀 패턴 마스킹 제거 | 검출 | `test_legacy_zip_…` |
| M8 | 증거 필드에도 경로 치환 적용 | 검출 | `test_public_outputs_…` |
| M9 | rev-0000 보관 시 원문 복사 | **미검출** | — |
| M10 | `revalidation.history.json` 정제 제거 | **미검출** | — |
| M11 | 워커 JSONL 정제 제거 | **미검출** | — (3.1 회귀의 원인 지점이기도 함) |
| M12 | 제공 CSV의 셀 정제 제거 | 검출 | `test_legacy_zip_…` |
| M13 | 스캔 Markdown 보고서 최종 응답 정제 제거 | **미검출** | — |
| M14 | 리비전 Markdown 판단 근거 정제 제거 | 검출 | `test_public_outputs_…` |

미검출 5건(M3, M9, M10, M11, M13)에는 3.3·3.4의 수정 지시에 대응 테스트가 있다. M11은 3.1의 결정에 따라 보호 대상에서 빠질 수 있다.

**재검증 기준:** 수정 후 같은 결함을 다시 넣었을 때, 보호 대상으로 남긴 지점은 모두 검출되어야 한다.

## 5. 테스트 전략 조항별 대응

| 조항 | 판정 | 근거 |
| --- | --- | --- |
| 1. 계약과 놓칠 결함 명시 | 부분 | 테스트 이름은 계약을 드러낸다. 사례별 결함 기술이 없고 단일 테스트에 계약이 몰려 있다(3.4) |
| 2. 독립 기대값 | 충족 | 기대값이 리터럴 합성 입력이다. 구현 함수를 다시 호출해 기대값을 만들지 않는다 |
| 3. 거부 경로의 반환값과 부작용, 허용 대조군 | 부분 | 거절 인용은 반환값과 디스크를 함께 검사한다. 구형 파일은 해시 불변을 확인한다(`:643`, `:652`, `:699`). 심볼릭 링크와 손상 초기 보고서 거부는 미검증이다. 서술 보존 허용 대조군은 `:590` 한 곳뿐이다 |
| 4. 호환성 검사 유지 | **위반** | 기존 `test_app.py:101`과 XSS 연결 테스트 9건이 깨졌다(3.1) |
| 5. 독립 실행, 명령·결과·미검증 기록, 개수만으로 완료 판정 금지 | **위반** | "142 passed"의 명령과 대상이 없다. 혼합 트리에서는 재현할 수 없다(3.2) |
| 결과 해석: 필드별로 다른 식별값 | 미충족 | 단일 카나리를 여러 필드에 공용으로 쓴다(3.3 AC1-1) |
| 결함 주입 기록 | 미기록 | 구현 측 기록이 없다. 이 리뷰의 4절이 대신한다 |

## 6. 수정 지시 요약 (구현자 전달용)

1. **[차단]** 워커 JSONL 쓰기·읽기 정제와 스캔 JSON 보고서의 `log_path` 변경을 되돌리거나 범위를 좁힌다. 그 뒤 기존 테스트 10건이 통과해야 한다(3.1).
2. **[차단]** 1단계만 적용한 상태에서 전체 스위트 명령과 결과, 대상 묶음 결과, 결함 주입 결과, 미검증 조건을 기록한다(3.2).
3. AC1-1 fixture를 필드별 카나리로 바꾸고 출력면별로 나눈다. Bearer, JSON 쌍, `key=value`, URL 쿼리, Unix·Windows 경로를 포함한다.
4. 미검출 결함 M3, M9, M10, M13에 대응하는 테스트를 추가한다. M11은 1번 결정에 따른다.
5. 정제 함수의 단위 테스트(규칙표, 멱등성, 채택 인용 바이트 일치)와 거부 경로 테스트(심볼릭 링크, 손상 초기 보고서)를 추가한다.
6. coordinator가 결정할 사항:
   - 서술 속 시스템 경로를 어디까지 치환할지
   - 비밀이 아닌 식별자(`auth_context_id`, `token_budget`)를 가릴지
   - 사용자 정의 exporter 산출물을 어떻게 다룰지(실패 폐쇄 또는 범용 정제)

   결정된 내용은 각각 테스트로 고정한다.

2A는 이 리뷰에 포함하지 않았다. 완료된 뒤 별도로 리뷰한다. 이 리뷰는 합성 입력과 로컬 테스트만으로 수행했으며, 운영 자료의 노출 여부는 확인하지 않았다.

---

## 부록 R1. 후속 수정 재검토 (2026-11-23 11:40 KST)

**대상:** [후속 수정 결과](evidence-stage1-review-fix-results.md)와 [후속 패치](../patches/evidence-stage1-review-fix.patch). 패치가 바꾼 파일은 `docs/api/server.md`, `redaction.py`, `report/exporter.py`, `report/json_reporter.py`, `report/reporter.py`, `server/api.py`, `types.py`, `tests/test_reporter_workflow.py`, 신규 `tests/test_evidence_output_boundaries.py`다. 대조 기준은 현재 작업 트리, 그리고 [테스트 전략](../../engineering/test-strategy.md) 1–5조와 「결과 해석」 절이다. 2A 파일과 구현·테스트 파일은 고치지 않았다.

**판정: 차단 유지.** 이번 재검토에서 확인한 항목은 모두 해소됐다. 이전 리뷰에서 미검출이던 5건이 이제 검출되고, 로컬 보고서 경로 계약이 복구됐으며, 사용자 정의 다운로드 거부와 공개 마스킹도 확인했다. 그러나 **XSS 증거 연결 9건의 원인 지점이 그대로 남아 있고, 전체 스위트는 실행되지 않았다.** 이 상태로는 1단계를 완료로 판정할 수 없다.

### R1.1 재검토 방법과 수치

이번 재검토는 **안전한 오프라인 출력·저장 fixture로 이루어진 테스트 묶음**만 실행했다. 복원 작업, 취약점 자동 검증, XSS·스캔 시나리오(`test_xss_*` 등)와 전체 스위트는 범위 밖이라 실행하지 않았다.

| 항목 | 명령·방법 | 결과 |
| --- | --- | --- |
| 패치 무결성 | `sha256sum docs/evidence-management/patches/evidence-stage1-review-fix.patch`, `git apply --reverse --check` | SHA-256 `6040dcaa…d084`가 결과 문서와 일치, 역적용 검사 통과 |
| 대상 묶음 | 결과 문서의 180건 명령을 현재 작업 트리에서 그대로 실행(`-p no:cacheprovider -o addopts=''`) | **180 passed**. 결과 문서와 일치 |
| 전체 수집 | `pytest --collect-only tests` | **1546건 수집.** 수집만 했을 뿐 **실행·통과가 아니다** |
| 결함 주입 | 스크래치 사본에 한 줄씩 결함을 넣고 같은 180건 묶음을 실행. 저장소 파일은 변경하지 않음 | R1.2 표 |

이 180건에는 진행 중인 2A의 변경과 시험이 섞여 있다. 따라서 1단계 단독 수치가 아니다. 1단계 판정에 쓴 근거는 결함 주입 결과(R1.2)와 정적 대조(R1.3)다. 180 passed라는 수치 자체는 근거로 삼지 않았다.

### R1.2 결함 주입 결과

| 대상 | 넣은 결함 | 검출 | 검출한 테스트 |
| --- | --- | --- | --- |
| M3 | 라이브러리 바인딩 객체의 거절 인용 비우기 제거 | 예 | `test_evidence_output_boundaries.py::test_library_binding_omits_rejected_quote` |
| M9 (Markdown) | rev-0000 Markdown 원문 보관 | 예 | `::test_baseline_archive_has_clean_copies` |
| M9 (JSON) | rev-0000 JSON 원문 보관. 결과 문서에는 Markdown 변형만 기록됨 | 예 | 같은 테스트 |
| M10 | 재검증 이력을 정제 없이 기록 | 예 | `::test_revalidation_history_redacts_at_write` |
| M11 | 워커 JSONL을 정제 없이 기록 | 예 | `::test_worker_log_credentials_are_removed_on_disk` |
| M13 | 스캔 Markdown 최종 응답 정제 제거 | 예 | `::test_internal_report_log_reference_and_public_markdown` |
| L1 | 스캔 JSON `run.log_path`를 파일명으로 축약 | 예 | 위 테스트 + `test_app.py::test_scan_flow_links_finding_log_and_http_record` |
| L2 | 스캔 JSON에서 `run.log_path` 제거 | 예 | 위 2건 + `test_report.py`의 스키마 2건 |
| E1 | `auth_context_id`를 형식 검사 없이 공개 | 예 | `::test_public_projection_is_idempotent[value12…]` |
| E2 | 서술 속 `auth_context_id` 값 마스킹 제거 | 예 | 같은 테스트 `[value10…]` |
| E3 | 정수 `token_budget` 보존 규칙 제거 | 예 | 같은 테스트 `[value8…]` |
| M1·M12 (회귀) | `/result` 원문 종합, 제공 CSV 셀 정제 제거 | 예 | 기존 `test_reporter_workflow.py` 2건 |
| C1 | 사용자 정의 Markdown의 등록 경로 일치 검사만 제거 | **아니오** | — |
| C2 | 사용자 정의 Markdown의 보고서 머리글·실행 ID 검사만 제거 | **아니오** | — |
| C3 | CSV 정확한 열 목록 검사만 제거 | **아니오** | — |
| C4 | CSV 행 `run_id` 일치 검사만 제거 | **아니오** | — |
| C1+C2, C3+C4, C5 | 각 형식의 거부 조건을 모두 제거, JSON 스키마 허용 목록 제거 | 예 | `test_reporter_workflow.py::test_custom_export_fails_closed[…]` |

C1–C4는 하나씩 제거하면 검출되지 않는다. `test_custom_export_fails_closed`의 각 입력이 둘 이상의 조건을 동시에 위반하기 때문이다. 예를 들어 Markdown 입력은 경로도 머리글도 맞지 않고, CSV 입력은 열 목록도 `run_id`도 맞지 않는다. 거부 계층은 전체로 보면 동작하지만, 개별 조건의 계약(server.md에 새로 적은 "등록된 보고서", "built-in columns and matching run IDs")은 고정되어 있지 않다.

### R1.3 이전 지적의 해소 여부

| 이전 항목 | 상태 | 근거 |
| --- | --- | --- |
| 3.1 `test_app.py:101` 로컬 보고서 경로 | **해소** | 원래 단언을 바꾸지 않은 채 통과한다. `json_reporter.py`가 디스크 보고서에서는 `run.log_path`를 유지하고, 공개 정제에서는 제거한다(`test_evidence_output_boundaries.py:63-73`). L1과 L2 결함이 모두 검출된다 |
| 3.1 XSS 증거 연결 9건 | **미해소·미검증** | 원인으로 지목한 `audit/jsonl.py:51`(쓰기 시 `sanitize_output`)과 `audit/reader.py:18`(읽기 시 `sanitize_output`)이 후속 패치에서 바뀌지 않았다. 두 곳 모두 기본값 `redact_paths=True`로 경로 키를 지우고 경로를 치환한다. 결과 문서도 "해결 여부는 미확인"이라고 적었다. 이번 재검토에서는 해당 시나리오를 실행하지 않았다 |
| 3.2 검증 기록 | **부분 해소** | 실행 명령, 대상, 환경, 수집 수, 결함 주입이 기록됐고 재현된다. 그러나 전체 스위트는 실행되지 않았다. 실행 트리도 2A와 섞여 있어 1단계 단독 기록이 아니다 |
| 3.3 AC1-1 필드별 카나리 | **해소** | `test_reporter_workflow.py`의 `markers`에 목표·종합·이벤트·판단 근거·메모·경로·거절 인용이 각각 다른 표식으로 들어 있다. Bearer·JSON 쌍·`key=value`·URL 쿼리·Windows 경로 형식을 포함하며, 단언 메시지에 필드 이름이 나온다 |
| 3.3 AC1-2 위치 단언 | **해소** | CSV `target`·`evidence_quotes` 열과 Markdown 대상·근거 필드 줄을 위치를 지정해 비교한다. 서술의 판단 근거가 보존되는지 확인하는 허용 대조군도 있다 |
| 3.3 AC1-3 라이브러리 계층 | **해소** | M3가 검출된다. history의 `quote_*` 보조 키가 `quote_omitted`만 남는지도 단언한다(`:109-123`) |
| 3.3 AC1-4 rev-0000 | **해소** | M9의 Markdown·JSON 변형이 모두 검출된다 |
| 3.4 거부 경로·부작용 | **해소** | 초기 보고서 심볼릭 링크·손상 JSON·비객체, history·`revisions` 심볼릭 링크 5가지 경우에 새 리비전·Markdown 미생성과 외부 원본 불변을 단언한다(`:125-151`). 재검증 이력 심볼릭 링크와 내보내기 상위 디렉터리 심볼릭 링크도 거부한다. 같은 파일의 정상 보관 사례(`:164`)가 허용 대조군 역할을 한다 |
| 3.4 정제 단위 테스트·멱등성 | **해소** | `test_public_projection_is_idempotent`가 15개 입력에서 기대값과 멱등성을 함께 단언한다 |
| 3.4 기본 ZIP 바이트 | **해소** | `test_public_archive_member_bytes_match_clean_source`가 깨끗한 fixture에서 디스크 ZIP과 제공 ZIP의 멤버 이름·순서·바이트가 같음을 확인한다 |
| 3.4 사용자 정의 exporter | **부분 해소** | 실패 폐쇄로 결정하고 server.md에 명시했다. 4형식 모두 `500 invalid_export`, 응답에 원본 바이트 없음, 원본 파일 불변을 확인한다. 개별 조건은 고정되지 않았다(R1.2의 C1–C4) |
| 3.4 비밀이 아닌 식별자 | **부분 해소** | 정수 `token_budget`은 보존한다. `auth_context_id`는 `ctx-1`–`ctx-999999` 형식만 공개한다. 그런데 현재 도구 스키마(`common/http.py`, `bola/replay.py`, `xss/stored_generic.py`)는 `auth_context_id`를 임의 문자열(`minLength: 1`)로 받는다. `ctx-N` 형식을 만드는 코드는 없다. 따라서 실제 실행에서는 거의 모든 식별자가 가려지고, 감사 추적성 손실은 그대로다 |
| 3.4 서술 속 시스템 경로 | **구현자가 결정, coordinator 확인 필요** | `GET /etc/passwd 확인` → `GET [path] 확인`이 테스트로 고정됐다(`:32`). 이전 리뷰가 coordinator 결정 사항으로 남긴 항목이다 |
| 3.4 비공개 속성 의존·사례 구조 | **잔여(비차단)** | 공개 출력 테스트는 여전히 `engine._run_dir`에 의존하고 단일 함수에 여러 출력면이 모여 있다. 단언 메시지에 필드가 나오므로 원인을 찾기는 쉬워졌다. 새 파일은 `_record_entry`(비공개)를 직접 호출하고 다른 테스트 모듈의 fixture(`tests.test_report.result`, `tests.test_reporter._sample_engine_result`)를 가져온다. 재사용이지만 테스트 모듈끼리 결합된다 |

### R1.4 남은 수정 지시와 재검증 기준

1. **[차단] XSS 증거 연결 9건.** 공개 출력이 아닌 워커 진단 JSONL의 쓰기·읽기 정제를 자격증명 전용으로 바꾼다. 경로 키를 남기고 `redact_paths=False`로 처리한다. 그 뒤 M11 테스트가 계속 자격증명 제거를 검출하는지 확인한다.
   - 재검증: 1단계만 적용한 트리에서 `tests/test_xss_browser_probe_report.py`, `tests/test_xss_verify_dom.py`, `tests/test_xss_verify_reflected.py`의 기존 9건이 단언을 바꾸지 않고 통과해야 한다.
2. **[차단] 전체 스위트.** `.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests` 결과를 HEAD 대비 실패 증감과 함께 기록한다.
   - 1546건 수집은 실행 결과가 아니다.
   - 2A가 섞인 트리라면 2A 관련 실패를 따로 표시한다.
   - 무관한 `test_experiment` 실패는 별도로 표시한다.
   - 재검증: HEAD에서 통과하던 테스트 가운데 새로 실패하는 것이 0건이어야 한다.
3. **[비차단] 사용자 정의 다운로드의 개별 조건.** 조건마다 그 조건 하나만 위반하는 입력으로 거부를 고정한다.
   - 등록 경로는 맞지만 머리글이 다른 Markdown
   - 다른 경로에 있지만 머리글이 정상인 Markdown
   - 열은 맞지만 `run_id`가 다른 CSV
   - 열 순서만 다른 CSV

   재검증: C1–C4를 하나씩 주입했을 때 각각 검출되어야 한다.
4. **[결정 필요] `auth_context_id` 공개 형식.** 실제 등록 경로가 `ctx-N` 식별자를 쓰도록 바꿀지, 지금처럼 사실상 전부 가리는 것을 받아들일지 coordinator가 정한다.
5. **[결정 필요] 서술 속 시스템 경로 치환.** 현재 동작(`/etc/…` 포함 치환)을 coordinator가 승인하거나 범위를 좁히고, 그 결정을 로드맵 A.0에 적는다.

### R1.5 테스트 전략 조항 재대조

| 조항 | 이전 | 현재 |
| --- | --- | --- |
| 1. 계약과 놓칠 결함 | 부분 | 부분. 새 파일의 docstring은 "독립 표식"이라는 원칙만 밝힌다. 사례별 결함 기술은 없지만 단언 메시지에 필드 이름이 나온다 |
| 2. 독립 기대값 | 충족 | 충족. 리터럴 기대값을 쓴다 |
| 3. 거부 경로의 부작용과 허용 대조군 | 부분 | 대부분 충족. 사용자 정의 다운로드의 개별 조건은 미고정이다 |
| 4. 호환성 검사 유지 | 위반 | 부분. `test_app.py:101`은 원 단언을 유지한 채 통과한다. XSS 9건은 미확인이다 |
| 5. 명령·결과·미검증 기록, 개수로 완료 판정 금지 | 위반 | 부분. 기록은 재현된다. 하지만 전체 실행이 없고 2A가 섞여 있다. 결과 문서 스스로 미측정을 명시한 점은 적합하다 |
| 필드별로 다른 식별값 | 미충족 | 충족 |

## 부록 R2. 2A·2B·3 이후 현재 트리 재평가 (2026-11-23 15:07 KST)

**판정: 차단 유지.** 공개·디스크 출력 보호와 로컬 보고서 계약은 현재 트리에서 다시 통과했다(현행 재현). 그러나 차단 원인인 워커 JSONL 쓰기 시 정제(`audit/jsonl.py`)와 XSS 연결 9건의 관련 파일이 검토 당시와 같고, 이들의 통과를 보여 주는 기록이 없다. 같은 후보에서 디스크 보호와 공통 시험 호환성을 함께 승인한 근거([기준선 영수증](../release-decisions/evidence-baseline-receipt.md))도 여전히 미확인이다. 2A(§12)·2B·3의 기능 승인은 이 판정과 별개이며, 1단계 차단을 해제하지 않는다.

이번 작업에서 읽은 문서: 이 리뷰, [후속 수정 결과](evidence-stage1-review-fix-results.md), [종합 결정](../release-decisions/evidence-blocker-decision.md), [기준선 영수증](../release-decisions/evidence-baseline-receipt.md), [교차 검토](../release-decisions/evidence-blocker-cross-review-opencode2.md), [test-strategy.md](../../engineering/test-strategy.md). 실험 설정 본문, 자격증명, 원시 로그, 실자료는 열지 않았다. 구현은 바꾸지 않았다.

### R2.1 관련 파일 지문: 검토 당시와 현재

비교 기준은 세 가지다. HEAD `0969ad7`, 부록 R1(11:40) 직후인 11:44–11:55 KST 트리(추적 diff `6189fecf`)의 스크래치 사본, 현재 트리(추적 diff `8b331908…f88f65a`)다. 값은 SHA-256 앞 12자다.

| 파일 | HEAD | R1 직후 | 현재 | 현재 mtime(KST) | 해석 |
| --- | --- | --- | --- | --- | --- |
| `audit/jsonl.py` | `f8b6ade19dc6` | (사본은 변형 실험용으로 바뀌어 비교에서 제외) | `2f93adb68f53` | 11-23 11:08 | mtime이 R1 이전이고, HEAD 대비 diff는 여전히 `json.dumps(sanitize_output(record))` 한 줄이다. **차단 원인이 그대로다.** |
| `audit/reader.py` | `1b1a325fd08c` | `cc525915417b` | `cc525915417b` | 11:13 | 불변(읽기 정제, 운영 호출자 없음) |
| `redaction.py` | `9387f79da431` | `75e63f828c9b` | `75e63f828c9b` | 11:34 | 불변 |
| `report/json_reporter.py`, `markdown_reporter.py`, `exporter.py`, `revalidation.py`, `types.py` | — | 각각 `56102591…`, `63132280…`, `d02894ac…`, `a77e7b07…`, `7f7e044b…` | 같음 | 11:10–11:31 | 1단계 핵심 출력 경로 불변 |
| `report/scan.py`, `tools/builtin/xss/reflected_dom.py`, `xss/stored_generic.py` | `d2c3b710…`, `f5f1e3bb…`, `b777daf2…` | 같음 | 같음 | 11-18 ~ 11-21 | HEAD와 동일. 자동 판정 연결 쪽 코드는 아무도 바꾸지 않았다. |
| XSS 회귀 시험 3개 파일(`test_xss_verify_reflected.py`, `test_xss_verify_dom.py`, `test_xss_browser_probe_report.py`) | `07891e16…`, `188de480…`, `68ebadef…` | 같음 | 같음 | 11-18 | HEAD와 동일(단언 불변) |
| `tests/test_evidence_output_boundaries.py`, `test_evidence_download_guards.py`, `test_app.py` | 신규 / 신규 / `185dba3c…` | `a995166c…`, `db513bc0…`, `f7e37ede…` | 같음 | 11:34 / 11:43 / 11-22 | 불변 |
| `report/reporter.py`, `server/api.py`, `app.py`, `engine/manager.py`, `tests/test_reporter_workflow.py` | — | `2627b93e…`, `75b12979…`, `520f8fa7…`, `4e64a21d…`, `43b6a0f7…` | `60538820…`, `3cd6bef2…`, `c636c8ac…`, `66655dfe…`, `2979d4b3…` | 13:41–14:48 | 2A R1/R2, 2B, 단계 3이 바꿨다. 1단계 출력 계약은 R2.2 재실행으로 다시 확인했다. |

### R2.2 공개·디스크 정제와 로컬 보고서 계약의 독립 재실행 (현행 재현)

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q \
  tests/test_reporter.py tests/test_reporter_workflow.py tests/test_server.py tests/test_exports.py \
  tests/test_report.py tests/test_architecture.py tests/test_audit.py tests/test_manager_operations.py \
  tests/test_revalidation.py tests/test_auth_incomplete.py \
  tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py \
  tests/test_app.py::test_scan_flow_links_finding_log_and_http_record
```

- 범위: **196 node**. 파일별로 `test_reporter_workflow` 44, `test_evidence_output_boundaries` 26, `test_reporter` 21, `test_architecture` 20, `test_revalidation` 19, `test_report` 17, `test_audit` 15, `test_server` 10, `test_exports` 7, `test_manager_operations` 7, `test_evidence_download_guards` 6, `test_auth_incomplete` 3, `test_app` 1이다. 1단계 후속 결과의 180건 명령에 다운로드 가드 파일을 더한 것이며, 그사이 `test_reporter_workflow`에 늘어난 2A 시험도 포함된다. **이는 1단계 관련 선택 범위이고 전체 스위트가 아니다.**
- 결과(15:06 KST, 5회 반복): **5회 모두 196 통과, 0 실패.**
- 이 범위가 다루는 계약은 다음과 같다. 디스크 워커 로그 자격증명 제거(M11), 재검증 이력·초기 보관본의 정제, 거절 인용 생략, 공개 투영의 멱등성, 로컬 스캔 JSON의 `run.log_path` 보존(`test_app.py:101` 원 단언), 사용자 정의 다운로드의 실패 폐쇄와 C1–C4 개별 조건 시험(`test_evidence_download_guards.py:68-143`). C1–C4 전용 시험의 결함 주입 검출력은 이번에 다시 측정하지 않았다.

### R2.3 기존 9개 자동 취약점 검증 회귀 (실행 없이 기록·지문으로 평가)

해당 시나리오는 이번 작업 범위에서 실행하지 않았다.

| 시점(KST) | 기록 | 출처 |
| --- | --- | --- |
| 11:27 | 1단계만 격리한 트리: 10건 새 실패(XSS 9 + `test_app:101`) | 본 리뷰 §2 |
| 11:5x | 혼합 트리 전체 1,548/10. 쓰기 쪽 `audit/jsonl.py`만 HEAD로 되돌린 사본은 1,556/2로 XSS 9건이 통과했다. 원인 파일이 특정되었다. | [Claude 차단 해소안](../release-decisions/evidence-blocker-plan-claude.md) §2 |
| 13:48 | 혼합 트리 전체 2회: 1,556/10, 1,555/11(XSS 9건 포함 실패) | [2A 검토](evidence-implementation-review-stage2a.md) 부록 R2·R1 |

**상태: 과거 실패. 현행은 미검증이지만 지속으로 추정한다.** 13:48 이후 원인 파일(`audit/jsonl.py`), 판정 연결 코드(`report/scan.py`, xss 도구), 해당 시험 파일 모두 지문이 바뀌지 않았다. 따라서 같은 실패가 남아 있을 것으로 보는 것이 정적 근거상 타당하다. 현행 통과·실패를 실행으로 확인한 것은 아니다.

### R2.4 실험 설정 실패와 서버 503 불안정의 구분

| 현상 | 성격 | 현황 |
| --- | --- | --- |
| `test_experiment.py::test_bank_download_experiment_is_valid_and_time_limited` | **결정적 실패.** 작업 트리의 `experiments/bank-file-download.json` 변경이 시험의 기준선(`max_run_seconds == 600`)과 다르다. 증거 보호 변경과 무관하다. | 파일 SHA-256 앞 16자는 현재 `e8809941bd254d3d`, HEAD `820c8650df4a765b`. mtime 2026-11-22 17:40으로 이전 측정 이후 변하지 않았다. 과거 실패(11:27, 11:5x, 13:48)이며 현행은 미실행·지속 추정이다. 파일 본문은 열지 않았다. 소유자는 미확인이다([종합 결정](../release-decisions/evidence-blocker-decision.md) 1항). |
| `test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds` | **간헐 실패.** 연결 상한 1개에서 CSV가 403 대신 503을 받는다. 단독 재실행에서는 통과한다. | 과거 관찰 시점: 11:27, 13:48, 14:1x(page I/O), 14:2x(2B), 14:3x(2B 후속 결과 문서). 이번 196건 × 5회에서는 **재현되지 않았다.** 원인은 미확인이다. 1단계 회귀로 보지 않으며, 별도 안정성 과제로 둔다. |

### R2.5 차단 해제에 필요한 근거

1. **같은 후보에서 두 계약을 동시에 만족해야 한다.** 디스크 워커 로그 자격증명 제거(`test_worker_log_credentials_are_removed_on_disk`)와 XSS 9건이 **단언을 바꾸지 않고** 함께 통과하는 후보가 필요하다. 쓰기 정제를 되돌려 9건을 통과시키는 방식은 디스크 보호 시험을 실패시키므로 이미 기각되었다(종합 결정). 이 연결을 복구하는 구현은 본 검토 범위 밖이다.
2. **후보 고정과 전체 실행 기록:** 미추적 코드·시험을 포함한 후보 식별자(커밋 또는 불변 명세)가 필요하다. 그 후보에서 `pytest -q tests` 전체를 실행한 결과와 HEAD 대비 새 실패 0건(실험 설정 1건은 후보에서 제외하거나 소유자 결정으로 해소), 그리고 서버 503 간헐 실패의 분리 기록이 있어야 한다.
3. **승인 주체:** 릴리스 담당자가 공개·디스크 보호와 공통 시험 호환성을 같은 후보에서 승인한 영수증이 있어야 한다.

### R2.6 가능한 결정

- **기본: 보류 유지.** 현재 혼합 트리는 병합하지 않고 배포하지 않는다.
- **비배포 평가 허용:** 위 1항을 만족시키는 별도 후보를 만들어, 같은 명령으로 공개·디스크·호환성을 평가하는 일은 허용한다. 그 후보에는 소유자가 확인되지 않은 실험 설정을 넣지 않는다.
- **분리 출시 불가:** 2A·2B·3만 분리해 출시하는 안은 1단계 출력 보호(공개 출력의 기존 누출 차단)를 전제로 한다. 따라서 1단계 차단이 풀리기 전에는 단독 배포 근거가 되지 않는다. 이를 예외로 허용할지는 릴리스 담당자의 결정 사항이다.
