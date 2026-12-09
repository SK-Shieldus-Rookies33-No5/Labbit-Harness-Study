# XSS 브라우저 관찰 활성화 (UI·CLI)

작성 일시: 2026-12-08 12:28 KST (UTC+09:00)
수정 일시: 2026-12-10 00:41 KST (UTC+09:00)

XSS 브라우저 도구(`xss_browser_probe`, `xss_browser_probe_post`, `xss_browser_observe*`, `xss_api_spa_*` 등)는 실행마다 두 가지 운영자 동의가 모두 있을 때만 등록된다. 동의가 없으면 도구가 카탈로그에 없다. 플래너가 그 도구가 필요한 `xss_chain`을 선언하면, `goal_kind=xss_execution` 실행에서는 플래너 결정 검증이 `xss_chain_unavailable`로 거부하고, 그 밖의 실행에서는 엔진이 해당 intent만 `xss_chain_unavailable`로 제외한다(아래 "사용할 수 없는 체인의 처리").

## 필요한 동의

1. **실험 JSON의 `xss_browser` 블록** (실험 작성자가 작성): `enabled: true`, `repeat_safe_get_confirmed: true`, 정확한 query 없는 `target_urls`(1~16개), 필요하면 `static_paths`, `repeat_safe_query_paths`, `external_static_origins`, `customer_target_urls`, `local_signer_status`. 로더(`run_plan._load_xss_browser`)가 범위를 검증하고, `worker_profiles`를 지정했다면 `xss_proof`가 있어야 한다.
2. **실행 주체의 동의** (하네스를 띄우는 운영자):
   - UI 작업 서버: 서버 환경 변수 `HARNESS_UI_XSS_BROWSER_ENABLED=1`. 없으면 `xss_browser`가 있는 작업은 409 `xss_browser_unavailable`로 거절된다.
   - CLI: `python -m base_harness.run_plan run <experiment.json> --enable-xss-browser`. 기본값은 꺼짐이다. 플래그 없이 `xss_browser` 블록이 있으면 실행 전에 오류로 끝나고, 블록 없이 플래그만 주거나 `xss_proof` 프로필이 꺼져 있거나 Playwright 패키지가 설치되지 않았으면 역시 실행 전에 오류로 끝난다.

두 경로 모두 `run_plan.xss_browser_metadata`가 같은 실행 메타데이터(`xss_browser`, `xss_repeat_safe_get`, `xss_static_paths`, `xss_repeat_safe_query_paths`, `xss_external_static_origins`, 선택 키)를 만들고, 스코프 `target_urls`는 블록의 `target_urls`로 고정된다. 이후 `app._run_xss_browser_configuration`이 정확한 출처 정책, 반복 안전 GET 확인, 제한된 관찰자를 적용한다. CLI 경로가 UI보다 넓은 권한을 얻지 않는다.

## 범위 모드 (`scope_mode`)

실험 작성자가 `xss_browser.scope_mode`로 고른다. 로더가 값을 검증하고, `run_plan.xss_browser_metadata`가 `origin`일 때만 실행 메타데이터 `xss_scope_mode: origin`을 기록한다. `app.py`의 조립 단계(`_xss_scope_mode`)가 이 키를 읽어 아래 표처럼 집행한다. `exact`·`origin` 이외의 값은 로더에서 설정 오류, 실행 조립에서 `PlannerError`로 거부한다.

| 대상 | `exact` (기본값, 생략 시) | `origin` (명시적 선택) |
|---|---|---|
| 실행 전체의 `http_request` | 선언한 정확한 GET URL만 허용하고 나머지는 `blocked by XSS exact GET scope`로 차단한다. GET 이외 메서드도 차단한다. | XSS 전용 검사를 적용하지 않는다. 실행 가드(`run_guard`)와 스코프 정책이 다른 프로필과 같은 기준으로 판정한다. |
| XSS 도구의 GET 대상 검사 (`xss_repeat_safe_target_check`, `param_discover_url_check`) | `target_urls`·`static_paths`의 정확한 경로와 `repeat_safe_query_paths`의 선언된 매개변수만 허용한다. | 추가로, 대상과 같은 출처(스킴·호스트·포트)이고 fragment·userinfo·제어 문자·점 세그먼트가 없으며 스코프 정책을 통과하는 URL을 허용한다. |
| 브라우저 정책 (`allowed_hosts`) | 대상 출처 하나 | 대상 출처 하나 (같음) |
| 브라우저 정책 (`allowed_url_paths`) | `target_urls` 경로 + `static_paths` | 스코프 정책의 `allowed_url_paths` 그대로(비어 있으면 그 출처의 모든 경로) |
| 브라우저 표시 대상 (`repeat_safe_get_targets`) | `target_urls` | `target_urls` (같음) |

`origin`에서도 바뀌지 않는 것: 브라우저 하위 요청은 읽기 메서드만 허용하고, query가 있는 같은 출처 요청은 `repeat_safe_query_paths`에 선언한 경로·매개변수만 통과한다. 외부 출처는 `external_static_origins`의 stylesheet·font GET만 허용한다. 서버 동의, 반복 안전 GET 확인, 단일 출처 요구도 그대로다.

`origin`을 쓰는 경우: 점검표 전체처럼 여러 프로필이 한 실행에서 `http_request`를 함께 쓰거나, 빌드마다 파일 이름이 바뀌는 번들(`/assets/index-<hash>.js`)을 `static_paths`에 나열할 수 없는 SPA. XSS만 점검하는 실행은 `exact`를 유지한다.

`origin`은 별도 고객 출처를 선언하는 `customer_target_urls`와 함께 쓸 수 없다. 실행은 서로 다른 고객·관리자 출처를 요구하는 저장형 흐름에 전용 관리자 관찰자를 제공하지 않는다. `xss_versioned_font_paths`도 정확한 경로 목록을 요구하므로 함께 설정하면 `PlannerError`로 거부한다. `static_paths`는 검증만 하고 브라우저 정책에는 쓰지 않는다.

## 별도 동의가 필요한 기능

- 로컬 서명기 상태 요청(`local_signer_status`)은 UI·CLI 모두 서버 환경 변수 `HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED=1`이 추가로 필요하다.
- `xss_fire_*`(지연 실행 수집) 도구는 `LABBIT_XSS_FIRE_PUBLIC_BASE_URL`과 수집 저장소가 설정된 경우에만 등록된다. 설정 방법은 [관리형 XSS 실행 수집기](managed-fire-collector.md)를 따른다. 미설정 실행에서 `delayed_fire` 체인은 `xss_chain_unavailable`로 거부된다.

## 사용할 수 없는 체인의 처리

- `goal_kind=xss_execution` 실행: XSS가 목표 전체이므로 기존과 같이 한 번의 재계획 뒤 `xss_review`로 끝난다.
- 그 밖의 실행(점검표 등): 플래너 결정 검증은 이 체인을 거부하지 않고, 엔진(`engine/runtime.py`)이 해당 intent만 제외해 `xss_chain_unavailable` 미완료 작업으로 기록한다. 같은 결정의 다른 작업은 계속 실행된다. 결정에 남은 작업이 없으면 다음 라운드에서 플래너가 다시 계획하고, 실행할 작업이 없는 이런 결정이 **연속으로** 두 번 나오면 미완료 플래너 완료로 끝난다. 사이에 실행할 작업이 있는 결정이 오면 횟수는 0으로 돌아간다.

## 미검증 범위

- CLI 경로에서 실제 Chromium으로 대상 사이트를 관찰한 실행은 아직 없다. 시작 시 확인은 Playwright 패키지 존재까지이며, Chromium 바이너리가 없으면 첫 관찰에서 실패한다.
- `scope_mode: origin`은 단위·조립 테스트(합성 `http_request`, 가짜 관찰자, `_browser_block_reason`)로만 확인했다. 실제 Chromium과 실제 대상에서 번들 로드와 SPA 경로 관찰이 되는지는 실행으로 확인하지 않았다.
- `origin`에서 `xss_admin_surface_inspect`는 정확한 경로 목록이 없으면 안전한 페이지를 고르지 못한다.
- artex-web 작업 편집 화면은 `scope_mode`를 모른다. 화면에서 `xss_browser`를 다시 저장하면 이 필드가 빠져 `exact`로 돌아간다.
- 이 플래그는 권한 표면을 넓히는 변경이므로 저장소 규칙에 따라 설계와 구현의 별도 검토 기록이 필요하다.
