# Day 4 웹/API 점검 통합 계약

수정 일시: 2026-12-07 13:04 KST (UTC+09:00)

이 문서는 현재 코드가 실제로 제공하는 공통 수집·보고 계층과 취약점별 판정 계층의 경계를
고정한다. `Finding.check`의 예시 문자열이나 통합 보고서 테스트에 등장하는 이름은 해당
취약점 구현이 존재한다는 뜻이 아니다.

## 현재 구현 목록

| 구분 | 실제 구현 | 책임 |
| --- | --- | --- |
| 공통 도구 계약 | `ToolSpec`, `ToolContext`, `ToolOutput`, `ToolResult` | JSON Schema 인자, 정책 메타데이터, 실행 문맥과 결과 |
| 공통 HTTP 수집 | `http_request`, `http_send` | 정책을 거친 요청과 원본 트랜잭션 저장 |
| 공통 증거 조회 | `http_extract`, `http_compare` | 저장된 응답을 재요청 없이 추출·비교 |
| 공통 엔드포인트 후보 추출 | `discover_endpoints` | 저장된 HTML·JSON·OpenAPI 응답에서 같은 출처의 경로 후보 추출 |
| 객체 식별자 후보 추출 | `bola_find_candidates` | 같은 실행에서 성공한 HTTP 기록의 후보를 반환한다. 응답에서만 발견한 값은 관찰 단서다. 불완전하거나 파싱할 수 없는 기록은 제외하고 `partial`로 표시한다. `truncated`는 전체 결과 상한을 넘어 고유 후보가 생략된 경우다. |
| BOLA 사례 계획 | `bola_scan_plan` | 모델 제안을 읽기·승인 필요 쓰기·금지 삭제로 분류하고 실행별 후보 목록을 고정한다. 제출된 진행 요약으로 다음 사례를 제안하며 결과는 증거·승인에서 제외 |
| BOLA 접근 실행 계획 | `bola_plan` | 인증 저장소가 구성된 경우 기본 등록한다. 등록된 인증 문맥의 구분과 동일 origin의 서로 다른 최종 경로 세그먼트 또는 쿼리 값 하나를 검사한 뒤 기준·교차 접근·조건부 복원 HTTP 호출 순서를 제안한다. 경로가 다르면 쿼리 원문이 같아야 하고, 경로가 같으면 비어 있지 않은 고유 쿼리 이름과 순서를 유지하며 한 값만 양쪽 모두 비어 있지 않은 값으로 달라야 한다. 객체 소유권은 별도 근거가 필요하며 승인 정책은 전송 시 적용한다. |
| BOLA 재요청 계획 | `bola_replay_plan` | 인증 저장소가 구성된 경우 기본 등록한다. 같은 실행의 성공한 원본 HTTP 요청에서 관찰된 객체 식별자 한 곳만 바꾼 공용 HTTP 호출 인자를 만든다. 호출 자체는 네트워크 요청이나 판정이 아니다. |
| 인증된 객체 목록 등록 | `bola_register_inventory` | 운영자가 확인한 비공개 목록 응답에서 소유 객체 ID를 인증 컨텍스트에 등록하는 선택 도구 |
| BOLA 사례 판정 | `bola_verify_case` | 같은 실행에서 연속 수집한 HTTP 기록을 검토하는 선택 도구. 저장된 인증 문맥 ID만으로 서버가 확인한 사용자 신원을 입증할 수 없어 판정은 REVIEW로 제한한다 |
| 저장된 HTML 증거 분석 | `xss_reflection_context` | 같은 실행에서 수집한 응답의 무해한 마커 위치를 분류하고 REVIEW로 표시 |
| 저장된 입력 후보 분석 | `xss_discover_inputs` | 성공한 HTTP 기록의 요청·HTML에서 입력 이름을 수동 요청 없이 수집하고 REVIEW로 표시 |
| 저장된 JavaScript 입력 후보 분석 | `xss_js_discover_inputs` | 수집된 스크립트에서 같은 출처의 쿼리 이름과 스크립트 참조를 정적으로 수집하고 REVIEW로 표시 |
| 저장형 XSS 사례 판정 | `xss_verify_stored` | 닉네임 변경 전 조회·쓰기·후속 조회와 선택적 브라우저 관찰을 연결한다. 브라우저 관찰이 없거나 합성 fixture만 있으면 REVIEW다. |
| 저장형 XSS 런타임 관찰 | `xss_browser_observe` | 운영자가 브라우저 정책과 관찰기를 명시 등록한 경우 같은 출처·인증 문맥의 쓰기/읽기 HTTP 원본을 확인하고 읽기 전용 브라우저 관찰을 별도 저장한다. 모델은 관찰 결과를 지정하지 못한다. |
| 반사형·DOM XSS 런타임 관찰 | `xss_browser_probe` | 운영자가 브라우저 정책과 관찰기를 명시 등록한 경우 같은 GET 페이지의 기준·프로브 HTTP 기록, 인증 정보와 입력 차이를 확인하고 기준과 프로브의 관찰을 하나의 런타임 기록으로 저장한다. DOM fragment는 브라우저 입력이며 서버 쪽 경로·쿼리와 HTML은 같아야 한다. 통합 보고서는 관찰 JSONL 줄과 기준·프로브 GET 원본 두 줄을 검증해 연결한다. |
| 반사형 XSS 사례 판정 | `xss_verify_reflected` | 같은 GET 페이지의 기준·프로브 HTTP 기록과 선택적 브라우저 관찰을 연결한다. 관찰이 없거나 출처·시각·표시 결과가 불완전하면 REVIEW다. 보고서에서 확정 판정을 유지하려면 브라우저 결과 이벤트에 기록한 기준·프로브 HTTP 원본의 마스킹 후 해시와 내보낸 두 행이 각각 일치해야 한다. |
| DOM XSS 사례 판정 | `xss_verify_dom` | 서버 GET URL·HTML이 동일한 기준·fragment 프로브 기록과 선택적 브라우저 관찰을 연결한다. 관찰이 없거나 출처·시각·표시 결과가 불완전하면 REVIEW다. |
| 오프라인 합성 테스트 | `xss_browser_fixture` | 테스트가 등록한 ID로 미리 정한 불리언을 조회하고 REVIEW로 표시 |
| 공통 원본 저장 | `TransactionStore` | `(run_id, transaction_id)`별 요청·응답·실행 정보 보관 및 마스킹 내보내기 |
| 공통 판정 기록 | `report_finding` | 성공한 같은 실행의 증거 ID와 선택적 원문 인용 검증 |
| 공통 결과 계약 | `Finding`, `EvidenceRef`, `RunResult`, `ScanRequest` | 취약점 종류와 무관한 판정·근거·실행·계획 구조 |
| 공통 보고 | 단일 JSON/Markdown, `scan-1` JSON/Markdown | 계획 대비 coverage, 원본 증거 줄 연결, 미완료의 REVIEW 처리 |
| 전용 취약점 구현 | `sqli_plan`, `sqli_verify` | 좁은 SQLite JSON GET query 프로필의 9건 계획과 결정적 판정 |

XSS에는 특정 닉네임 경로의 저장형 사례 verifier가 있고 반사형·DOM 전용 verifier는 아직 없다. SSRF의 전용 planner/verifier는 현재 없다. BOLA에는 후보·사례 계획,
재요청 계획과 명시 등록하는 사례 판정 도구가 있다. `tests/test_scan.py`의 `xss`는
통합 보고서가 임의의 `check` 문자열을 보존하는지 시험하는 데이터일 뿐이다.
보안 헤더는 공통 HTTP 도구와 `report_finding`을 쓰는 일반 점검이다.

외부 스크립트의 페이지 출처는 같은 실행에 저장된 GET 응답의 정규화된 URL이
HTML의 스크립트 참조와 쿼리까지 일치할 때 연결한다. 출력 URL에서는 쿼리와
프래그먼트를 제거한다. 문서 기준 URL을 바꾸는 `<base href>`가 있거나 HTML이 분석
한도를 넘으면 해당 문서의 분석 상태를 `partial`로 표시하고 스크립트 추출을 생략한다.


`discover_endpoints`의 `origin`은 HTTP(S) 스킴, 호스트, 선택적 포트로 지정한다.
HTML 상대 링크는 저장된 요청 URL 기준으로 해석한다. JSON의 `href`·`url`은 메서드가
`UNKNOWN`인 참조이고 OpenAPI의 메서드는 명세의 선언이다. 반환 경로에서는 쿼리와
프래그먼트를 제거한다. `partial`은 분석에서 제외한 응답이 있음을, `truncated`는
결과 한도 때문에 고유 후보를 생략했음을 나타낸다.

`bola_replay_plan`은 성공하고 완전한 로컬 HTTP 원본 기록과 등록된 `auth_context_id`의
출처 일치를 확인한다. 반환된 `tool`과 `arguments`는 공용 `http_request` 또는
`http_send`에 전달한다. 원본 Authorization/Cookie 헤더는 전달하지 않고 공용 HTTP가
실행 시 인증을 주입한다. 민감한 쿼리·본문 필드, 비정형 본문, JSON 중복 키,
같은 이름의 비민감 요청 헤더가 중복된 기록은 계획을 거부한다. GET/HEAD/OPTIONS
원본에 본문이 있거나 본문 위치를 선택해도 거부한다. 쓰기 요청은 공용 HTTP의
별도 승인을 거친다.

## 오프라인 XSS fixture 사용법

테스트가 사용할 관찰을 메모리에 정의하고 `ToolRegistry`에 명시적으로 등록한다.

```python
from base_harness.tools import ToolRegistry
from base_harness.tools.builtin.xss.fixture import xss_browser_fixture_tool

registry = ToolRegistry()
registry.register(xss_browser_fixture_tool({"sample": {"probe_executed": False}}))
```

호출 인자는 `{"fixture_id": "sample"}` 하나다. 조회는 브라우저 실행이나 네트워크 연결 없이
등록 시점에 복사한 불리언을 반환한다. `True`와 `False` 모두 합성 테스트 값이며 판정은
`REVIEW`다. `observation_call_id`는 조회 로그를 찾는 용도다. 하네스는 이 ID를
판정 근거 목록에서 제외한다. 알 수 없는 ID로 호출하면 조회 오류를 반환한다.

`file_download_plan`은 운영자가 제공한 `TraversalCase`를 생성 시 검증하고, 기준·프로브·복원 GET 요청 목록을 반환하는 명시 등록 도구다. 모델에 전달할 URL·케이스 ID·시험 값은 공개 가능한 제어 파일 정보로 구성한다. 기준 파일명은 단일 세그먼트이며, 시험 값에는 제한된 ASCII 경로 탐색 문자와 퍼센트 인코딩을 허용한다. 디코딩한 값에도 같은 경로 문자 제한을 적용하고, URL 정규화로 소거되는 단독 점 세그먼트는 경로형 계획에서 거부한다. 쿼리는 선택한 파라미터 한 개만 허용하며 경로형 URL에서는 쿼리를 생략한다. 요청 헤더는 빈 목록 또는 `Cache-Control: no-cache`만 지원한다. 각 항목에서 `role`은 계획 메타데이터이며 나머지 필드가 `http_request` 인자다. 도구는 네트워크 요청이나 판정을 수행하지 않는다.
`file_download_verify`는 같은 실행의 저장된 HTTP 증거 ID를 수집 순서대로 받아, 운영자 케이스와 전체 관련 시도를 대조해 판정을 기록하는 명시 등록 도구다.
기본 `report_finding`은 파일 다운로드 점검의 `PASS`·`FAIL`을 기록하지 않으며, 확정 판정은 `file_download_verify`가 생성한다.


`file_download_inspect_request`는 프로그램이 관찰 URL 목록을 전달해 명시 등록하는 읽기 전용 분석 도구다. 호출 인자 `observation_id`는 등록 순서대로 `download-1`부터 배정된다. 예를 들어 `{"observation_id":"download-1"}`은 첫 URL의 후보 위치를 조회한다. 모델에는 쿼리 이름과 경로 세그먼트 인덱스만 전달한다. 인덱스는 원시 경로를 슬래시로 나눈 배열 기준이며 선행 빈 세그먼트가 0번이다. 사용자 정보나 민감 필드가 있는 URL은 등록 오류로 처리한다.

## 통합 작업에서 제외한 도구

`origin/feature/XSS`의 `xss_http_evidence`는 통합 대상에서 제외했다. 저장된 응답의 조회와 비교는 공용 도구 `http_extract`와 `http_compare`가 담당한다. 이 도구가 추가로 검증하는 것은 특정 `/nickname` 경로와 계정 JSON 구조에서 변경한 닉네임이 같은 계정의 후속 조회에 나타나는지다. 값의 저장과 재조회를 확인해도 브라우저 실행 여부는 알 수 없어 XSS 판정은 `REVIEW`로 남는다.

`origin/feature/file-download-path-traversal`의 `xss_verify`는 저장형 XSS의 쓰기·읽기·기준 HTTP 호출과 선택적 브라우저 관찰을 판정한다. 동일한 역할을 이식한 `xss_verify_stored`가 있으므로 별도 이름으로 등록하지 않는다.

`origin/BOLA/IDOR`의 `bola_verify`는 두 주체의 객체 읽기·변경 증거를 검토하는 역할이 `bola_verify_case`와 겹쳐 별도 등록하지 않는다. 원본은 소유자와 요청자의 기준 GET, 소유자 URL과 교차 요청 URL의 일치를 확인한다. 객체 ID는 기준 응답의 JSON Pointer에서 읽고 등록된 소유·위임 목록과 대조한다. 증거 선택 기준도 다르다. 원본은 같은 실행에서 두 인증 문맥과 해당 엔드포인트 계열에 속하는 **모든** 기록을 수집 순서대로 요구한다. 현재 도구는 실행 전체의 수집 순서에서 제출한 기록들이 **연속된 구간**인지 검사한다.

`bola_verify_case`는 경로·쿼리·폼·JSON·헤더·GraphQL 변수에서 요청 식별자를 확인한다. 읽기에서는 선택적 제3 사용자 대조와 본문 다이제스트 비교를 지원하고, 변경에서는 JSON 상태 증거를 요구한다. 공용 HTTP가 기록한 `auth_context_id`는 클라이언트가 주입에 사용한 인증 문맥을 나타낸다. 서버가 그 요청을 어느 사용자로 인증했는지에 대한 독립적인 증거는 제공하지 않는다. 원본은 조건을 충족하면 `PASS`·`FAIL`을 반환하지만, 현재 도구는 두 판정 모두 `AUTHENTICATION_UNVERIFIED` 사유의 `REVIEW`로 변환한다. 제출 형식이나 수집 순서가 잘못된 경우에는 판정을 생성하기 전에 오류를 반환한다.

`bola_read_attestation`은 기본으로 켜져 있어(기본값 `true`, 환경 변수 없음) GET 읽기 사례가 `PASS`·`FAIL`을 낼 수 있다. 실험 JSON이 `"bola_read_attestation": false`를 명시한 실행에서는 모든 GET 읽기 사례가 기존 `REVIEW`로 남는다. 판정 주체는 `bola_verify_case` 코드이고, 근거는 모두 호스트가 기록한 값이다.

- **주체:** `browser_login`이 만든 두 로그인 문맥의 신원 GET을 `auth_context_handoff publish`가 게시했고(`AuthContextStore.host_verified_principal`), 두 문맥의 자격 증명과 게시된 주체가 서로 다르다. 이 값은 사이트가 토큰에 대해 응답한 신원이며 운영자 계정 명부와 대조한 것이 아니다.
- **요청:** 소유자 기준, 요청자 기준, 교차 요청 세 건이 모두 GET이고, 공용 HTTP 도구가 각 요청에 기록한 `auth_context_id`와 `auth_snapshot_id`가 해당 문맥의 현재 자격 증명과 일치한다. 응답은 잘림·캐시 가능·Challenge가 없어야 하고 두 기준 응답은 `200`이다.
- **소유권:** 운영자 인벤토리가 있으면 그것을 쓴다. 없으면 두 주체가 각자 다른 객체를 정상 조회했고, 같은 워커가 인증 없이 보낸 같은 URL의 GET을 대상이 `401`·`403`으로 거부했다는 기록에서 도출한다. 도출한 경우 판정의 `limitations`에 그 사실과 "업무상 공유 자원일 가능성은 배제하지 못함"을 남긴다.
- **결과:** 요청자가 소유자 객체를 소유자 응답과 같은 내용으로 받으면 `FAIL`(`BOLA_CASE_READ_CONFIRMED`), `403`·`404`로 거부되고 객체가 없으면 그 객체·요청자에 한정된 `PASS`(`BOLA_CASE_DENIED_IN_SCOPE`)다. 요청자의 `401`은 인가 거부로 보지 않는다. 조건 하나라도 확인되지 않으면 기존 `REVIEW`를 유지하고 `collection.read_attestation.reason`에 빠진 조건을 기록한다. 제3 사용자 대조(4건), 본문 다이제스트 비교, 변경형 사례는 이 방식의 대상이 아니다.

이 `PASS`·`FAIL`은 Agent Loop가 해당 실행의 도구 객체가 낸 결과임을 기록하고, 엔진이 저장된 거래와 다시 대조한 경우에만 `specialist_verifier` 등급으로 게시된다(`settlement._bola_read_proofs`). 점검 기준표에서는 `FAIL`만 「부적절한 이용자 인가」 항목 하나를 실패로 만들고, `PASS`는 항목을 통과시키지 않는다.

## 계층 경계

공통 계층은 수집, 실행 통제, 증거 보존, 판정 형식과 보고만 책임진다. 응답 차이, HTTP 200,
오류 문자열을 취약점의 증명으로 해석하지 않는다. 취약점별 계층은 계획의 완결성, 반례,
인증 문맥, 재현 조건과 의미론을 검사하고 `Finding`을 만든다.

```text
ScanRequest
  → 선택적 <check>_plan
  → 공통 http_request/http_send
  → TransactionStore + http_extract/http_compare
  → report_finding(일반 점검) 또는 <check>_verify(전용 점검)
  → Finding
  → 단일 보고서 + scan-1 coverage/evidence_links
```

전용 verifier가 있는 점검의 PASS/FAIL은 모델이 `report_finding`으로 우회해 정하지 못해야
한다. 기본 도구 목록의 `report_finding`은 SQLi, BOLA/IDOR, XSS에 이 규칙을 적용한다.
BOLA/IDOR는 성공 증거를 인용해도 이 도구에서 `REVIEW`만 기록할 수 있으며, 제출한
증거 ID와 인용은 기존 검증을 거친다. 분류 기준은 `check` 이름이다. BOLA·IDOR 약어,
두 약어의 조합, 정식 영문 이름을 인식하며 제목이나 사유에서 점검 종류를 추론하지 않는다.
직접 생성한 `report_finding_tool`에는 `require_bola_verifier=True`로 같은 제한을 적용한다.
XSS의 확정 판정은 전용 verifier만 기록한다. 기본 도구에는 브라우저 런타임 수집기가
없으므로 기본 구성에서는 `REVIEW`다. 운영자가 `xss_browser_observe`를 정책과 함께
명시 등록하고, 같은 실행에서 공용 HTTP 원본과 실제 런타임 관찰을 모으면 해당 표시
경로의 통합 스캔도 `PASS`·`FAIL`을 기록할 수 있다. 통합 보고서는 관찰 JSONL 줄과
원본 HTTP 줄을 별도의 증거 링크로 기록하고, 수집 호출 ID·판정 이벤트·verifier 입력과 순서를 검증한다.
`Harness`의 사용자 지정 도구 목록에 등록할 때는 HTTP 및 관찰 도구가 쓰는
`TransactionStore`와 `XssObservationStore`를 Harness에도 동일하게 전달한다.
운영자 관찰기는 리다이렉트와 하위 요청을 포함한 네트워크 범위를 직접 강제해야 한다.
정책만 전달했을 때 Playwright를 자동 실행하는 경로는 제공하지 않는다.
합성 fixture는 확정 근거나 관찰 내보내기에 포함하지 않는다.

## 취약점별 의도된 흐름과 준비 상태

| 점검 | 계획과 수집의 최소 조건 | 전용 verifier가 확인해야 할 것 | 현재 상태 |
| --- | --- | --- | --- |
| SQLi | 한 파라미터의 baseline→mutation→restoration을 3세트, 동일 헤더로 순서대로 수집 | 9건 전체·순서·복원·캐시·잘림·인증 변화·SQLite JSON 응답 계약과 반례 | **구현됨.** GET query/SQLite 오류·입력 검증 프로필만 지원 |
| XSS | 반사 위치별 baseline과 고유 payload, HTML/속성/JS/URL 문맥 및 필요 시 브라우저 실행 증거 | 단순 문자열 반사가 아니라 인코딩·파싱 문맥과 실제 실행 가능성, CSP 등 반례 | 특정 닉네임 경로의 저장형 verifier, 선택 등록하는 브라우저 런타임 수집기, HTML 반사 분석·합성 fixture 구현. 반사형·DOM 전용 verifier는 미구현 |
| BOLA/IDOR | 최소 두 주체의 분리된 인증 문맥에서 동일 객체를 소유자/비소유자로 조회, ID와 요청 문맥 보존 | 주체·소유권·객체 동일성, 비소유자 데이터 노출, 401/403/404 및 캐시·세션 혼선 | 후보·사례·재요청 계획과 명시 등록하는 인증 목록·사례 판정 도구 구현. 전체 점검 자동화는 별도 통합 필요 |
| SSRF | 고유 상관 토큰을 쓴 통제된 canary 또는 내부 테스트 대상과 baseline 수집 | 프런트 응답 차이가 아닌 서버 측 fetch/OAST 상관 증거, 리다이렉트·DNS·캐시 반례 | **미구현.** callback/OAST 수집기와 전용 verifier/fixture 없음 |

따라서 공통 `run_scan`이 이 네 종류의 `check` 값을 운반할 수 있다는 사실과 전용 점검이
통합되었다는 주장은 구분해야 한다.

## 새 전용 점검이 재사용할 인터페이스

1. `tools/builtin/<check>.py`에서 `TransactionStore`를 받아 `list[ToolSpec]`을 반환한다.
   URL·경로 인자는 각각 `url_params`/`path_params`, 상태 변경은 `mutating=True`로 선언한다.
2. planner는 선택 사항이며 요청 계획만 구조화해 반환한다. 네트워크 수집은 정책·크기 제한과
   원본 형식을 보존하도록 기존 `http_request`/`http_send`를 사용한다.
3. verifier 입력은 점검 파라미터와 `transaction_ids`다. 모델이 정하는 `verdict` 인자는
   받지 않는다. `ToolContext.run_id`와 `evidence_ids`, `TransactionStore.get/ids`로 같은 실행의
   성공한 전체 표본, 순서와 누락을 검증한다.
4. verifier는 예외나 자유 텍스트 판정 대신 `ToolOutput(findings=(Finding(...),))`을 반환한다.
   불완전·모순·관찰 불가는 FAIL/PASS로 추정하지 않고 REVIEW와 `missing_evidence`로 남긴다.
5. `EvidenceRef.call_id`는 원본 `http_request`/`http_send` ID를 우선 사용한다. `quote`는
   `field`가 가리키는 저장 원문과 일치해야 한다. `Finding.check`와 `target`은 대응하는
   `ScanRequest` 값과 정확히 같아야 coverage가 완료된다.
6. `default_tools`에 등록하고 이름/스키마/정책 메타데이터를 ToolRegistry 테스트로 검증한다.
   전용 verifier를 추가하면 일반 `report_finding`을 통한 해당 점검의 PASS/FAIL 우회도 함께
   차단하고 회귀 테스트를 추가한다.
7. 각 판정 분기와 최소 한 개의 반례·누락·다른 실행 증거·cherry-pick 사례를 네트워크 없는
   fixture로 테스트한다. 실제 모델 호출은 계약 검증의 대체물이 아니다.

## 공통 안정성 요구사항과 자동화 근거

| 안정성 요구사항 | 현재 자동화 근거 | 남은 실제 공백 |
| --- | --- | --- |
| 도구 이름·JSON Schema·scope 인자·등록 순서가 유효하다 | `test_tools.py::test_registry_*`, `test_default_tools_register` | plan/verifier의 의미론적 짝은 Registry가 알지 못함 |
| 실행기는 인자 오류·차단·예외·timeout·출력 상한을 상태값으로 반환한다 | `test_tools.py::test_executor_*` | timeout 난 handler가 백그라운드에서 끝날 때까지 동작할 수 있음 |
| URL/경로 범위와 상태 변경 승인이 fail-closed다 | `test_policy.py`, `test_app.py::test_out_of_scope_target_is_blocked_and_logged`, `test_state_change_needs_matching_approval`, `test_experiment.py::test_planner_permission_is_reviewed_before_worker` | DNS 재해석은 지원하지 않음. `run-plan run`/루트 `app.py`는 실행 중 대화형 또는 범위 내 자동 승인을 지원 |
| HTTP 원본은 리다이렉트 미추적, 크기 제한, 실패 기록, 마스킹을 유지한다 | `test_http_tools.py`의 request/redirect/cap/error/export 테스트 | 트랜잭션 JSON Schema가 없고 본문 비밀은 마스킹하지 않음 |
| 같은 실행의 transaction_id는 원본을 덮어쓰지 않는다 | `test_duplicate_transaction_id_is_rejected_before_second_request` | 비 HTTP 도구의 중복 call_id는 전역에서 선제 차단하지 않음 |
| 실행 간 저장소와 증거 ID가 격리된다 | `test_store_is_scoped_by_run_and_exports_masked_jsonl`, `test_runs_do_not_share_state`, `test_cannot_reuse_another_run_or_invent_evidence` | 없음(현재 인메모리 단일 프로세스 범위) |
| PASS/FAIL은 성공 증거가 필요하고 인용은 원문과 일치한다 | `test_builtin_tools.py`의 evidence/quote 테스트, `test_finding_calls_are_not_evidence` | 기본 보고 도구가 SQLi·BOLA/IDOR·XSS 이름에 적용 |
| SQLi 전용 판정은 완결성·복원·반례를 코드로 강제한다 | `test_sqli.py` 전체 | 현재 좁은 SQLite 프로필 외 SQLi 기법 및 XSS/BOLA/SSRF 없음 |
| 단일 보고서가 `report-v2` 구조와 판정 수를 보존한다 | `test_report.py`, `test_scan.py`의 `report-v2` schema 검증 | dataclass와 JSON Schema는 수동으로 함께 변경해야 함 |
| 통합 보고서는 누락·오류·계획 불일치·증거 연결 실패를 PASS로 만들지 않는다 | `test_scan.py`의 model failure, wrong target, missing evidence, unplanned FAIL, derived evidence 테스트 | check/target은 의도적으로 문자열 완전 일치만 사용함 |
| 모듈 경계와 환경 설정 단일 진입점이 유지된다 | `test_architecture.py` | 문서에 적은 취약점별 의미론은 정적 의존 검사 대상이 아님 |

별도 범용 conformance framework는 아직 두지 않는다. 현재 구현된 전용 점검이 SQLi 하나라
추상 계층을 만들 근거가 부족하며, 공통 구조 오류는 ToolRegistry와 위 테스트가 잡는다. 다만
실제로 발견된 동일 run/call ID 원본 덮어쓰기는 Registry 범위 밖이므로 저장소 guard와 회귀
테스트로 막는다.
