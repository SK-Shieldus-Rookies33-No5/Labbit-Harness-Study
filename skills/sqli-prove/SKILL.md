---
name: sqli-prove
description: Black-box-first verification of one SQL injection input. The host-run sqlmap scan is the primary one-call verifier when configured; the deterministic SQLi verifiers are the fallback. Not for data-exposure assessment.
---

# SQLi HTTP 검증 (블랙박스 우선)

승인 범위 안에서 입력 하나를 검증한다. 데이터 노출 평가는 `sqli-exposure`가 맡는다. 도구 목록에 `sqlmap_sqli_scan`이 있으면 아래 1차 경로를 쓰고, 없을 때만 대체 경로를 쓴다. 한 입력에 두 경로를 섞지 않는다.

## 1차 경로: `sqlmap_sqli_scan` 1회 호출

호스트가 승인된 요청 하나로 sqlmap을 실행하고 `PASS / FAIL / REVIEW` 판정 하나를 직접 기록한다. 입력 하나당 한 번 호출하고, `sqli_plan` 절차나 `report_finding`을 덧붙이지 않는다.

1. **요청 지정**: 이 워커의 정상 캡처가 있으면 `baseline_call_id`로 넘긴다. 호스트가 그 기록에서 URL·메서드·본문과 비밀이 아닌 헤더를 읽는다(이전 워커의 캡처면 `source_worker_run_id`도 준다). 캡처가 없으면 `url`과 `method`, 필요한 `headers`·`body`를 직접 적는다. **검색·필터 엔드포인트(`keyword`, `q`, `category`, `search` 등)는 반드시 결과가 1건 이상 반환되는 값(예: 목록 응답에서 실제 관찰한 단어나 카테고리)을 기준선으로 사용한다** — `{"items":[]}` 같은 빈 컬렉션 기준선은 Boolean/UNION 차이를 만들지 못해 `REVIEW`로 남는다. 인증은 토큰을 적지 않고 `auth_context_id`로 넘긴다. 기록의 인증 정보는 복사되지 않으므로, 캡처가 `auth_context_id`로 보낸 요청이면 같은 `auth_context_id`를 반드시 주고, 인증 헤더(`Authorization`·`Cookie`, 또는 `X-Auth-Token`·`X-CSRF-Token`처럼 이름이 인증 정보인 헤더)가 있던 캡처면 `auth_context_id`나 그 헤더를 준다. 빠지면 호출이 거부된다. 그 밖의 헤더 가운데 호스트가 옮기는 것은 `Content-Type`, `Accept`, `Accept-Language`, `User-Agent`, `Referer`, `Origin`, `X-Requested-With`뿐이므로, 응답을 바꾸는 다른 헤더는 `headers`에 직접 적는다.
2. **주입 지점 하나**: `parameter` 또는 `path_segment_index` 중 하나만 준다.
   - `parameter`: GET 쿼리, POST 폼 필드, POST JSON 키, 요청 헤더 이름 가운데 요청에 정확히 한 번 나오는 이름. 인증·게이트웨이 헤더(`Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key`, `Host` 등), 쿠키 이름, sqlmap 별칭 `ua`·`useragent`·`ref`·`referrer`는 지정할 수 없다. 헤더 이름을 지정하려면 요청에 쿼리나 본문 필드가 하나 이상 있어야 한다(없으면 sqlmap이 요청을 읽지 못해 `REVIEW`로 끝난다). 요청의 URL·본문·헤더에 `*`가 있으면 호출이 거부된다(`Accept`의 `*/*`는 허용). `%2A`로 적거나 그 헤더를 뺀다.
   - `path_segment_index`: URL 경로의 비어 있지 않은 세그먼트를 0부터 센 번호(`/api/users/5`의 `5`는 `2`). 호스트가 그 세그먼트에만 주입 표시를 두고 나머지 경로와 쿼리는 고정하며, 본문 필드는 검사하지 않는다.
3. **기법 및 탐지 옵션**: 기본은 `technique: "auto"`(오류·Boolean·UNION을 한 번에). 한 기법만 확인하거나 요청 상한이 작으면 `error`, `boolean`, `union` 중 하나를 고른다. 시간 기반·스택 쿼리 탐침은 제공되지 않으며 요청하지 않는다. 기본 탐침이 부족하거나 응답 특성이 뚜렷하면 스키마가 허용하는 탐지 옵션을 적극 활용한다.
   - `level`(1~5, 기본 1) / `risk`(1~2, 기본 1): 기본값으로 판정이 나지 않으면 `level: 2~3`(필요 시 `risk: 2`, 안전한 읽기 엔드포인트 위주)으로 확장한다.
   - `dbms`: 오류 메시지나 기술 스택으로 DBMS가 특정되면(`PostgreSQL`, `MySQL`, `SQLite` 등) 지정해 불필요한 탐침을 줄인다.
   - `prefix` / `suffix`: 쿼리 문맥(예: 괄호·따옴표 닫기)이 관찰되면 지정한다.
   - `match_string` / `not_string` / `match_code` / `titles` / `text_only`: Boolean 참/거짓 응답 차이가 특정 문자열·상태 코드로 갈리거나 동적 잡음이 클 때 지정한다.
   - `skip_heuristics: true`: 휴리스틱 문자에 4xx/403이나 비정상 오류를 반환해 조기 종료되는 엔드포인트에 사용한다.
4. **상한**: `max_requests`는 도구 스키마가 허용하는 상한 안에서 충분히 배정한다(예: 상한이 200이면 100~200). 15~20처럼 지나치게 작은 상한은 Boolean/UNION 판정 전에 중단되어 `REVIEW`로 남기 쉬우므로 피하고, `sqlmap_sqli_scan`이 도구 목록에 있을 때는 임의로 `blind_sqli_plan`/`blind_sqli_verify`로 우회하지 않는다.
5. **판정 보고**: 도구가 기록한 판정과 사유 코드를 그대로 보고한다. 전송 실패, 범위 차단, 요청 상한·제한 시간 초과, 기준 응답이나 탐침 응답의 401/403/407/429/5xx, 요청한 주입 지점이 아닌 곳의 확인은 `REVIEW`로 남는다. 같은 요청을 되풀이하지 말고 사유와 부족한 조건을 적는다.

## 대체 경로: `sqli_plan` / `blind_sqli_plan` (`sqlmap_sqli_scan`이 없을 때만)

위의 SQLi HTTP 검증 규칙대로 진행한다.

1. **기준선 확인**: 승인된 정상 요청의 응답 형태로 프로필을 고른다. JSON `rows` GET 쿼리는 `sqli_plan`, Boolean 응답 오라클이 관찰된 입력은 `blind_sqli_plan`이다. 이 워커의 기존 정상 캡처는 `sqli_review_captures`로 살핀다(요청 없음).
2. **계획된 요청**: 계획이 반환한 요청만 순서대로 `http_request`(blind는 `http_send`도 가능)로 보낸다. 한 워커 실행에서 두 프로필을 섞지 않는다.
3. **검증기 1회 호출**: `sqli_verify` 또는 `blind_sqli_verify`의 판정을 그대로 보고한다. 맞는 프로필이 없으면 깨끗한 기준선·비교 캡처와 관찰한 응답 형태를 남기고 재시도 없이 `REVIEW`로 마친다.

## 소스가 제공된 경우

소스가 범위에 제공된 경우에만 `read_file`로 입력→SQL 구성→DB 호출 경로를 확인해 `양호 / 결함 / 미확인`과 `file:line`을 덧붙인다. 소스가 없으면 바로 라이브 검증을 진행한다.

## 결과

HTTP 판정(`PASS / FAIL / REVIEW`, 미수행·차단이면 사유)과 소스 판정(검토한 경우)을 따로 적는다. HTTP 근거에는 출처 `intent_id`, `worker_run_id`, 원본 `transaction_id`를, 코드 근거에는 `file:line`을 붙인다. 후속 작업에는 이 참조와 경로·입력·인증 문맥 참조만 넘기고 본문·입력값·자격 증명은 넘기지 않는다.
