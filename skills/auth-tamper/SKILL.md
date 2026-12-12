---
name: auth-tamper
description: Check whether the server rejects a tampered credential of one declared test account on one recorded GET, with the host-side auth_token_tamper_verify tool. The worker never sees or writes a token.
---

# 자격 증명 변조 점검 (`auth_token_tamper_verify`)

토큰·쿠키 값은 호스트만 다룬다. 이 워커는 기준 GET을 기록하고 변조 종류를 고를 뿐 URL·헤더·토큰을 직접 만들지 않는다.

1. **계정 문맥**: `auth_context_handoff`의 `action="ensure"`에 대상 출처와 플래너가 준 계정 라벨을 넘겨 `auth_context_id`를 얻는다. `ensure`가 없으면 `acquire`를 쓴다. 문맥이 없거나 거부되면 로그인하지 말고 그 상태를 미확인 사유로 보고한다. 운영자가 준 정적 세션은 변조 대상이 아니다.
2. **기준 GET**: 신원 확인 경로(`/api/users/me`)를 `http_request` GET과 그 `auth_context_id`로 한 번 기록한다. 이 워커가 직접 기록한 GET만 기준이 된다. 다른 경로는 응답 본문이 완전히 같을 때만 판정되므로 동적 본문이면 `REVIEW`가 나온다.
3. **변조 호출**: `baseline_call_id`와 `mutation` 하나를 넘긴다. 기준이 Bearer JWT면 `jwt_alg_none`, `jwt_sig_strip`, `jwt_sig_corrupt` 순서로, 세션 쿠키면 `cookie_value_corrupt`를 쓴다. `jwt_claim_swap`은 `claim`(`name`, `value_from`이 `account:<다른 선언 계정>` 또는 `literal:<값>`)이 필요하고, 신원 경로에서 다른 선언 계정으로 바꿀 때만 신원 변경을 판정할 수 있다.
4. **판정 전달**: 도구가 `FAIL`·`PASS`·`REVIEW`와 `reason_code`를 기록하므로 `report_finding`을 쓰지 않는다. 상태 코드와 불리언만 인용하고 토큰·클레임 값을 추측해 적지 않는다.

## 거부와 REVIEW

- 거부(`refused`, 변조 요청 전송 0건): `BASELINE_NOT_ELIGIBLE`은 기준을 이 워커에서 다시 기록하라는 뜻이고, `CONTEXT_NOT_ELIGIBLE`·`PEER_NOT_ELIGIBLE`은 선언된 계정의 문맥이 아니라는 뜻이다. `TAMPER_BUDGET_EXHAUSTED`·`ACCOUNT_CLOSED`면 그 계정의 변조 호출을 멈춘다. 예산은 대조 조회 전과 변조 요청 직전에 확인하므로, 같은 계정의 호출이 겹치면 대조 조회를 마친 뒤에도 `TAMPER_BUDGET_EXHAUSTED`가 나올 수 있다.
- `TOKEN_NOT_JWT`, `CLAIM_NOT_PRESENT`, `MUTATION_NOT_EFFECTIVE`: 그 변조가 이 자격 증명에 맞지 않는다. 다른 종류를 한 번만 고른다.
- `NOT_AUTH_GATED`, `OWNER_CONTROL_FAILED`, `CONTROLS_NOT_DISCRIMINATING`: 기준 경로가 인증 여부를 구별하지 않는다. 신원 확인 경로로 기준을 다시 잡는다.
- `SESSION_DISTURBED`: 그 계정의 세션이 흔들렸다. 같은 계정으로 더 호출하지 않는다.
