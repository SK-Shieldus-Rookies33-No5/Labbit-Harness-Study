---
name: passive-verify
description: Decide security-header, CORS, session-cookie, stack-trace and credential-disclosure checks of one observed read with the host-graded passive_http_verify tool. Use only when that tool is offered.
---

# 수동 HTTP 점검 (`passive_http_verify`)

이 도구가 배정된 실행에서만 따른다. 도구가 없으면 이 절차는 건너뛰고 기존 방식대로 관찰만 기록한다.

1. **대상 고르기**: 이미 관찰한 GET 하나를 고른다. 같은 실행에 기록된 GET이면 그 `transaction_id`를 `source_call_id`로 넘긴다(기록된 인증 문맥으로 다시 보낸다). 기록이 없으면 절대 URL을 `url`로 넘기고, 로그인한 계정으로 봐야 하면 `account_id`를 더한다. 호스트가 같은 범위·승인으로 한 번 다시 보내고 자기 응답만 판정한다.
2. **한 호출 = 한 `check`**: `check`는 도구 스키마의 목록에서 고른다. 헤더 점검(`missing_hsts`, `missing_csp`, `missing_x_content_type_options`, `missing_clickjacking_protection`)은 출처 단위로 판정되므로 출처마다 대표 HTML 페이지 하나면 충분하다. `cors_credentialed_origin_reflection`은 인증 API 경로에, 쿠키 점검은 세션 쿠키를 설정하는 GET 응답에, `debug_stack_trace_disclosure`는 오류 응답을 낸 경로에, `credential_value_disclosure`는 계정·프로필 JSON 응답에 쓴다.
3. **판정 전달**: 도구가 `FAIL`·`PASS`·`REVIEW`와 `reason_code`를 기록한다. 같은 점검을 `report_finding`으로 다시 보고하지 않는다. `PASS`는 "이 요청에 대한 이 응답"의 결과일 뿐이므로 다른 경로로 일반화하지 않는다.

## REVIEW를 받았을 때

- `NOT_OBSERVED`: 응답이 그 쿠키를 설정하지 않았다. 로그인 POST 응답의 쿠키는 GET 재전송으로 볼 수 없으니 같은 호출을 반복하지 말고 미확인으로 남긴다.
- `NOT_HTML`, `NOT_APPLICABLE`, `STATUS_NOT_APPLICABLE`: 대상이 그 점검에 맞지 않는다. HTML 페이지나 https URL 등 맞는 대상으로 한 번만 다시 고른다.
- `REFLECTED_RUN_INPUT`, `TRACE_IN_CONTENT`, `SHORT_SECRET_AMBIGUOUS`, `SENSITIVE_FIELD_NAME_ONLY`: 증거가 결함을 가리키지 않는다. 다른 입력으로 같은 값을 만들어 내려 하지 않는다.
- 그 밖의 코드는 사유 그대로 보고한다.

`open_redirect`는 이 도구가 다루지 않는다(머신 오라클 프로필 담당).
