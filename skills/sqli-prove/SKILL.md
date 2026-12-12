---
name: sqli-prove
description: Black-box-first verification of one SQL injection input. The host-run sqlmap scan is the primary one-call verifier when configured; the deterministic SQLi verifiers are the fallback. Not for data-exposure assessment.
---

# SQLi HTTP 검증 (블랙박스 우선)

승인 범위 안에서 입력 하나를 검증한다. 데이터 노출 평가는 `sqli-exposure`가 맡는다. 도구 목록에 `sqlmap_sqli_scan`이 있으면 아래 1차 경로를 쓰고, 없을 때만 대체 경로를 쓴다. 한 입력에 두 경로를 섞지 않는다.

**응답 계약으로 경로를 고르지 않는다**: `sqli_plan`/`sqli_verify`는 정상 기준 응답이 JSON `rows` 배열인 엔드포인트에만 적용된다. 기준 응답이 `items`, `groups`, `data`, `relatedInquiries`처럼 다른 키를 쓰거나 `sqli_verify`가 `PROFILE_CONTRACT_MISMATCH`를 돌려줬더라도, 도구 목록에 `sqlmap_sqli_scan`이 있으면 거기서 멈추거나 `report_review`로 마치지 않는다. 관찰한 정상 기준 거래를 `baseline_call_id`로 넘겨 같은 입력에 `sqlmap_sqli_scan`을 한 번 호출한다. 실행 시작 시 주어진 도구 목록에 `sqlmap_sqli_scan`이 있는지 직접 확인하고, 있으면 없다고 보고하지 않는다.

## 1차 경로: `sqlmap_sqli_scan`

호스트가 승인된 요청 하나로 sqlmap을 실행하고 `PASS / FAIL / REVIEW` 판정 하나를 직접 기록한다. 입력 하나당 한 번 호출이 기본이며, `sqli_plan` 절차나 `report_finding`을 덧붙이지 않는다. `sqlmap_sqli_scan`이 도구 목록에 있는 동안에는 `blind_sqli_plan`/`blind_sqli_verify`나 수동 `http_request` 비교로 판정을 대신하지 않는다. 스캔이 `REVIEW`로 끝나도 마찬가지다.

필수 인자는 `technique`, 요청 지정(`baseline_call_id` 또는 `url`+`method`), 주입 지점 하나(`parameter` 또는 `path_segment_index`)다. `max_requests`는 선택이며 생략하면 이 실행의 상한 전체를 쓴다. 아래에 없는 인자 이름은 스키마가 거부한다.

### 1. 요청 지정

- **기록된 캡처(권장)**: 정상 요청의 캡처를 `baseline_call_id`로 넘긴다. 도구 목록에 `verifier_baseline`이 있으면 관찰한 GET URL과 `parameter`(인증이 필요하면 `account_id`)로 한 번 호출해 기준선을 기록하고, `usable=true`일 때 `next`의 `sqlmap_sqli_scan` 인자에 `technique`·`max_requests`만 더해 호출한다. `usable=false`면 스캔하지 않고 정상 응답이 나오는 값으로 다시 기록한다. 호스트가 그 기록에서 URL·메서드·본문과 비밀이 아닌 헤더를 읽는다. 이전 워커의 캡처면 그 워커의 `source_worker_run_id`도 준다(`baseline_call_id` 없이 주면 거부). `url`·`method`는 생략하고, 적는다면 기록과 같아야 한다.
- **직접 지정**: 캡처가 없으면 `url`과 `method`, 필요한 `headers`·`body`를 적는다. `method`는 `GET` 또는 `POST`만 되고 `GET`에는 `body`를 줄 수 없다. URL은 프래그먼트와 자격 증명이 없는 절대 HTTP(S) URL이어야 한다.
- **기준선은 정상 응답이어야 한다**: 캡처의 응답이 4xx·5xx이거나 전송 오류·시간 초과면 호출이 거부되고 요청은 나가지 않는다. 존재하는 레코드 등 2xx/3xx가 나오는 값으로 다시 기록한 뒤 그 캡처를 넘긴다.
- **비어 있지 않은 기준선**: 검색·필터 엔드포인트(`keyword`, `q`, `category`, `search` 등)는 결과가 1건 이상 반환되는 값(목록 응답에서 실제 관찰한 단어나 카테고리)으로 기준선을 잡는다. `[]`나 `{"items":[]}` 같은 빈 컬렉션 기준선은 `boolean`·`union`·`auto`에서 차이를 만들지 못해 음성 결과가 `REVIEW`로 남는다.
- **조회 키는 비밀이 아니다**: 같은 실행에서 앞선 워커가 만든 합성 테스트 레코드의 일회용 조회 키(`applicationNo`, `checkCode`, `inquiryId`, `fileId`, `orderId` 등)는 자격 증명이 아니다. 지시·선행 정보·도구 결과에 가려지지 않은 값으로 보이면 기준선 GET `http_request`(또는 `verifier_baseline`의 URL)에 그대로 넣고, 그 값을 다시 읽으려고 `http_extract`를 반복 호출하지 않는다. 비밀번호·PIN·세션 쿠키·`Authorization` Bearer/JWT 토큰·API 키는 여전히 비밀이다. 인자·보고서에 적지 않고 아래 `auth_context_id`나 자격 증명 참조로만 넘긴다. `[masked]`로 보이는 값은 추측하거나 복원하지 않는다.
- **인증**: 토큰을 적지 않고 `auth_context_id`로 넘긴다. 기록의 인증 정보는 복사되지 않는다. 캡처가 `auth_context_id`로 보낸 요청이면 같은 `auth_context_id`를 반드시 주고, 인증 헤더(`Authorization`·`Cookie`, 또는 `X-Auth-Token`·`X-CSRF-Token`처럼 이름이 인증 정보인 헤더)가 있던 캡처면 `auth_context_id`나 그 헤더를 준다. 빠지면 호출이 거부된다.
- **헤더**: 호스트가 기록에서 옮기는 헤더는 `Content-Type`, `Accept`, `Accept-Language`, `User-Agent`, `Referer`, `Origin`, `X-Requested-With`뿐이다. 응답을 바꾸는 다른 헤더는 `headers`에 직접 적는다(같은 이름은 `headers`의 값이 우선).
- 기록의 본문이 잘렸거나 마스킹됐으면 `body`를 직접 적는다. 기록의 URL이 마스킹됐으면 `baseline_call_id`를 빼고 `url`·`method`(필요 시 `headers`·`body`)를 직접 적는다(`baseline_call_id`와 다른 `url`을 함께 주면 거부된다).

### 2. 주입 지점 하나

`parameter`와 `path_segment_index` 중 정확히 하나를 준다. 값이 쿼리·폼·JSON 필드나 헤더에 있으면 `parameter`, URL 경로 자체에 있으면(`/api/users/5`의 `5`) `path_segment_index`다.

- `parameter`: GET 쿼리, POST 폼 필드, POST JSON 키, 요청 헤더 이름 가운데 요청 전체에 정확히 한 번 나오는 이름. 본문은 폼(`application/x-www-form-urlencoded`)이나 JSON만 지원한다. 이름에 `,` `|` `;` `%` `+` `=`나 공백을 쓸 수 없다. `Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key`, `Host`, `Content-Length`, `Connection`, `Content-Type`, `Transfer-Encoding` 헤더와 쿠키 이름, sqlmap 별칭 `ua`·`useragent`·`ref`·`referrer`는 지정할 수 없다. 헤더 이름을 지정하려면 요청에 쿼리나 본문 필드가 하나 이상 있어야 한다(없으면 sqlmap이 요청을 읽지 못해 `REVIEW`로 끝난다). 요청의 URL·본문·헤더에 `*`가 있으면 호출이 거부된다(`Accept`의 `*/*`는 허용). `%2A`로 적거나 그 헤더를 뺀다.
- `path_segment_index`: URL 경로의 비어 있지 않은 세그먼트를 0부터 센 번호(0~63, `/api/users/5`의 `5`는 `2`). 호스트가 그 세그먼트에만 주입 표시를 두고 나머지 경로와 쿼리는 고정하며, 본문 필드는 검사하지 않는다. 경로에 점 세그먼트(`.`, `..`)나 인코딩된 구분자가 있거나 요청에 `*`가 있으면 거부된다.

### 3. 기법과 요청 상한

- `technique`(필수): 기본은 `"auto"`(오류·Boolean·UNION을 한 번에). 한 기법만 확인하거나 상한이 작으면 `error`, `boolean`, `union` 중 하나를 고른다. 시간 기반·스택 쿼리 탐침은 제공되지 않으며 요청하지 않는다.
- `max_requests`(선택): 생략하는 것이 기본이다. 생략하면 도구 스키마의 `maximum`(이 실행의 상한) 전체가 이번 호출의 예산이 된다. 값을 주면 1부터 상한까지의 정수여야 하며, 상한을 넘는 값은 스키마 검증에서 거부된다. 199, 300, 400 같은 값을 짐작해 넣지 않는다. 상한보다 작은 값은 판정 전에 중단되어 `SCAN_REQUEST_BUDGET_EXCEEDED` `REVIEW`로 남을 수 있다. 요청을 아끼려고 줄이지 않는다. 상한이 작아 `auto`가 끝나지 않으면 기법을 하나로 좁힌다.

### 4. 탐지 옵션(선택)

기본값(`level: 1`, `risk: 1`, 옵션 없음)으로 먼저 호출한다. 응답 특성이 이미 관찰됐으면 첫 호출부터, 아니면 도구가 남긴 `next_checks`에 따라 아래 옵션을 쓴다.

| 인자 | 값 | 쓰는 경우 |
|---|---|---|
| `level` | 정수 1~5, 기본 1 | 기본 탐침으로 판정이 나지 않을 때 2~3으로 올린다. 탐침이 SQL 오류가 담긴 4xx를 받았는데 참/거짓 차이가 없으면(ORDER BY·GROUP BY 열, `IN (...)` 목록 문맥) `level: 3`, `technique: "boolean"`으로 다시 호출한다. 주입 지점은 늘지 않고 요청 수만 는다. |
| `risk` | 정수 1~2, 기본 1 | `level`을 올려도 부족할 때만 2로 올리고, 상태를 바꾸지 않는 읽기 요청에 쓴다. 3은 제공되지 않는다. |
| `dbms` | `db2`, `firebird`, `h2`, `informix`, `mariadb`, `mssql`, `mysql`, `oracle`, `postgresql`, `sqlite`, `sybase` 중 하나(소문자 그대로) | 오류 메시지나 기술 스택으로 DBMS가 특정됐을 때. 탐침이 그 DBMS로 한정되어 요청이 준다. 추측으로 지정하지 않는다. |
| `prefix`, `suffix` | 각 1~16자. 따옴표, 괄호, 대괄호, `%`, 공백, 주석 표시(`--`, `#`, `/*`, `*/`)만 | 원래 쿼리 문맥을 닫아야 할 때(예: `prefix: "')"`, `suffix: "-- "`). 글자·숫자·`;`가 들어가면 거부된다. |
| `match_string` | 1~128자 | 참 응답에만 있는 문자열이 관찰됐을 때. 응답이 스스로 바뀌어(시각, 토큰, 광고) 비율 비교가 흔들릴 때 쓴다. |
| `not_string` | 1~128자 | 거짓 응답에만 있는 문자열이 관찰됐을 때. |
| `match_code` | 정수 100~599 | 참 응답의 HTTP 상태 코드가 거짓 응답과 다를 때. |
| `titles` | 불리언, 기본 `false` | 참/거짓이 HTML `<title>`로 갈릴 때. |
| `text_only` | 불리언, 기본 `false` | 마크업·스크립트 잡음이 커서 보이는 텍스트만 비교해야 할 때. |
| `skip_heuristics` | 불리언, 기본 `false` | 휴리스틱 탐침 문자를 거부(4xx 등)해 본 검사 전에 끝나는 엔드포인트. |

응답 비교 옵션은 한 번에 하나만 쓴다. 조합하면 호출이 거부된다.

- `match_string`과 `not_string`은 함께 줄 수 없다.
- `match_code`는 `match_string`·`not_string`과 함께 줄 수 없다.
- `titles`·`text_only`는 `match_string`·`not_string`·`match_code`와 함께 줄 수 없고, 둘을 함께 줄 수도 없다.
- `match_string`·`not_string`에는 백슬래시, 제어 문자, 둥근 따옴표류를 쓸 수 없다. `prefix`·`suffix`·`match_string`·`not_string`에 이 실행의 자격 증명(토큰, 세션 값)이 들어가면 거부된다. 공개된 응답 문구를 쓴다.

그 밖의 선택 인자: `sensitive_values`(보존 산출물에서 추가로 가릴 정확한 값의 배열), `ca_bundle`(HTTPS 대상의 CA 번들 파일 경로. 기본은 시스템 신뢰 저장소).

### 5. 판정 보고와 재호출

도구가 기록한 판정과 사유 코드를 그대로 보고한다. 전송 실패, 범위 차단, 요청 상한·제한 시간 초과, 기준 응답이나 탐침 응답의 401/403/406/407/429/5xx, 빈 컬렉션 기준선, 요청한 주입 지점이 아닌 곳의 확인은 `REVIEW`로 남는다.

같은 인자로 다시 호출하지 않는다. 재호출은 결과의 `next_checks`가 바뀐 조건을 지시할 때만, 그 조건을 바꿔서 한다: `max_requests` 생략(상한 전체), 또는 이미 상한이었으면 단일 기법·낮은 `level`(`SCAN_REQUEST_BUDGET_EXCEEDED`), `level: 3`+`boolean`(SQL 오류 4xx), 결과가 있는 기준선(빈 컬렉션). 호출 승인이 남아 있지 않아 거부되면 우회하지 말고 `REVIEW`와 사유 코드, 부족한 조건을 적어 마친다.

`REVIEW` 결과에는 `next_checks`, `missing_evidence`, `max_requests_allowed`(이번 호출에 실제 적용된 요청 수), `max_requests_cap`(이 실행의 상한)이 함께 온다. `max_requests_allowed`가 `max_requests_cap`과 같으면 요청 수를 더 늘릴 수 없다. 더 큰 `max_requests`를 요청하지 말고 단일 기법이나 낮은 `level`로 좁힌다. 이때 `next_checks`도 같은 조치를 안내한다.

스캔이나 검증기가 판정을 하나도 기록하지 못한 채 끝나게 되면(승인 없음, 기준선 캡처 실패, 호출 예산 소진, 도구 오류) 마치기 전에 `report_review`를 한 번 호출해 사유 코드와 부족한 조건을 기록한다. 기록 없이 글로만 마치면 플래너는 이 입력이 평가되지 않은 이유를 알 수 없다. 스캔이나 검증기가 이미 같은 검사·대상에 판정을 기록했으면 `report_review`를 덧붙이지 않는다. `report_review`는 `PASS`/`FAIL`을 기록하지 못한다.

## 대체 경로: `sqli_plan` / `blind_sqli_plan` (`sqlmap_sqli_scan`이 없을 때만)

위의 SQLi HTTP 검증 규칙대로 진행한다.

1. **기준선 확인**: 승인된 정상 요청의 응답 형태로 프로필을 고른다. JSON `rows` GET 쿼리는 `sqli_plan`, Boolean 응답 오라클이 관찰된 입력은 `blind_sqli_plan`이다. 이 워커의 기존 정상 캡처는 `sqli_review_captures`로 살핀다(요청 없음).
2. **계획된 요청**: 계획이 반환한 요청만 순서대로 `http_request`(blind는 `http_send`도 가능)로 보낸다. 한 워커 실행에서 두 프로필을 섞지 않는다.
3. **검증기 1회 호출**: `sqli_verify` 또는 `blind_sqli_verify`의 판정을 그대로 보고한다. 맞는 프로필이 없으면 깨끗한 기준선·비교 캡처와 관찰한 응답 형태를 남기고 재시도 없이 `REVIEW`로 마친다. 기준 응답에 `rows` 배열이 없는 JSON(`items`, `groups`, `data`, `relatedInquiries` 등)은 `sqli_plan`의 대상이 아니다. 이 대체 경로는 `sqlmap_sqli_scan`이 없을 때만 쓰며, 있으면 위 1차 경로로 그 기준 거래를 스캔한다.

## 소스가 제공된 경우

소스가 범위에 제공된 경우에만 `read_file`로 입력→SQL 구성→DB 호출 경로를 확인해 `양호 / 결함 / 미확인`과 `file:line`을 덧붙인다. 소스가 없으면 바로 라이브 검증을 진행한다.

## 결과

HTTP 판정(`PASS / FAIL / REVIEW`, 미수행·차단이면 사유)과 소스 판정(검토한 경우)을 따로 적는다. HTTP 근거에는 출처 `intent_id`, `worker_run_id`, 원본 `transaction_id`를, 코드 근거에는 `file:line`을 붙인다. 후속 작업에는 이 참조와 경로·입력·인증 문맥 참조만 넘기고 본문·입력값·자격 증명은 넘기지 않는다.
