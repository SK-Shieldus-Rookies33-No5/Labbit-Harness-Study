# XSS 브라우저 관찰 활성화 (UI·CLI)

작성 일시: 2026-12-08 12:28 KST (UTC+09:00)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 XSS 브라우저 관찰 기능을 UI와 CLI에서 켜는 운영자와 실험을 작성하는 사람을 위한 안내다. 핵심은 브라우저 도구가 실행마다 두 가지 동의를 모두 받아야 등록되고, CLI 경로가 UI보다 넓은 권한을 얻지 못한다는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **실험 JSON**: 하네스에 실행할 점검을 적어 주는 설정 파일입니다.
- **두 동의**: 실험 파일의 `xss_browser` 블록을 적는 실험 작성자의 동의와, 하네스를 띄우는 운영자의 동의입니다.
- **`scope_mode`**: 브라우저 관찰이 허용할 URL 범위를 `exact` 또는 `origin` 중에서 고르는 설정입니다.
- **`exact` / `origin`**: `exact`는 선언한 정확한 GET URL·경로만 허용합니다. `origin`은 같은 스킴·호스트·포트의 추가 경로도 정책을 통과하면 허용합니다.
- **하위 요청**: 페이지를 그리려고 브라우저가 추가로 보내는 CSS·JS·이미지·API 요청입니다.

브라우저 관찰은 실제 브라우저를 열어 페이지가 입력값을 어떻게 표시하고 스크립트를 실행하는지 기록하는 것입니다. XSS 브라우저 도구(`xss_browser_probe`, `xss_browser_probe_post`, `xss_browser_observe*`, `xss_api_spa_*` 등)는 실행할 때마다 두 가지 동의가 모두 있을 때만 등록됩니다. 동의가 없으면 도구가 카탈로그에 없습니다.

플래너가 그 도구가 필요한 `xss_chain`을 선언하면 처리가 실행 종류에 따라 달라집니다. `goal_kind=xss_execution` 실행에서는 플래너 결정 검증이 `xss_chain_unavailable`로 거부합니다. 그 밖의 실행에서는 엔진이 해당 intent만 `xss_chain_unavailable`로 제외합니다. intent는 플래너가 워커에게 배정하는 작업 한 단위입니다. 자세한 내용은 아래 "사용할 수 없는 체인의 처리"를 봅니다.

## 필요한 동의

1. **실험 JSON의 `xss_browser` 블록** (실험 작성자가 작성):
   - `enabled: true`와 `repeat_safe_get_confirmed: true`를 적습니다.
   - 쿼리가 붙지 않은 정확한 `target_urls`를 1~16개 적습니다.
   - 필요하면 `static_paths`, `repeat_safe_query_paths`, `external_static_origins`, `customer_target_urls`, `local_signer_status`를 더합니다.
   - 로더(`run_plan._load_xss_browser`)가 이 범위를 검증합니다. `worker_profiles`를 지정했다면 그 안에 `xss_proof`가 있어야 합니다.
2. **실행 주체의 동의** (하네스를 띄우는 운영자):
   - UI 작업 서버: 서버 환경 변수 `HARNESS_UI_XSS_BROWSER_ENABLED=1`을 설정합니다. 이 값이 없으면 `xss_browser`가 있는 작업은 409 `xss_browser_unavailable`로 거절됩니다.
   - CLI: `python -m base_harness.run_plan run <experiment.json> --enable-xss-browser`. 기본값은 꺼짐입니다. 다음 네 경우에는 시작하기 전에 오류로 멈춥니다.
     1. 플래그 없이 `xss_browser` 블록이 있는 경우
     2. 블록 없이 플래그만 준 경우
     3. `xss_proof` 프로필이 꺼져 있는 경우
     4. Playwright 패키지가 설치되어 있지 않은 경우

두 경로 모두 `run_plan.xss_browser_metadata`가 같은 실행 메타데이터(`xss_browser`, `xss_repeat_safe_get`, `xss_static_paths`, `xss_repeat_safe_query_paths`, `xss_external_static_origins`, 선택 키)를 만듭니다. 스코프 `target_urls`는 블록의 `target_urls`로 고정됩니다.

이후 `app._run_xss_browser_configuration`이 정확한 출처 정책, 반복 안전 GET 확인, 제한된 관찰자를 적용합니다. **CLI 경로가 UI보다 넓은 권한을 얻지 않습니다.**

## 범위 모드 (`scope_mode`)

실험 작성자는 `xss_browser.scope_mode`로 범위 모드를 고릅니다. 값은 `exact`(기본값, 생략 시)와 `origin` 두 가지입니다.

로더가 값을 검증하고, `run_plan.xss_browser_metadata`는 `origin`일 때만 실행 메타데이터 `xss_scope_mode: origin`을 기록합니다. `app.py`의 조립 단계(`_xss_scope_mode`)가 이 키를 읽어 아래 표대로 적용합니다. `exact`·`origin` 이외의 값은 로더에서 설정 오류로, 실행 조립 단계에서 `PlannerError`로 거부합니다.

아래 표는 두 범위 모드에서 각 검사가 어떤 URL을 허용하는지 답합니다. 표의 `fragment`는 URL에서 `#` 뒤의 조각이고, `userinfo`는 `user:pass@` 부분입니다. 점 세그먼트는 `..`처럼 상위 경로를 가리키는 구간입니다.

| 대상 | `exact` (기본값, 생략 시) | `origin` (명시적 선택) |
|---|---|---|
| 실행 전체의 `http_request` | 선언한 정확한 GET URL만 허용하고 나머지는 `blocked by XSS exact GET scope`로 차단한다. GET 이외 메서드도 차단한다. | XSS 전용 검사를 적용하지 않는다. 실행 가드(`run_guard`)와 스코프 정책이 다른 프로필과 같은 기준으로 판정한다. |
| XSS 도구의 GET 대상 검사 (`xss_repeat_safe_target_check`, `param_discover_url_check`) | `target_urls`·`static_paths`의 정확한 경로와 `repeat_safe_query_paths`의 선언된 매개변수만 허용한다. | 추가로, 대상과 같은 출처(스킴·호스트·포트)이고 fragment·userinfo·제어 문자·점 세그먼트가 없으며 스코프 정책을 통과하는 URL을 허용한다. |
| 브라우저 정책 (`allowed_hosts`) | 대상 출처 하나 | 대상 출처 하나 (같음) |
| 브라우저 정책 (`allowed_url_paths`) | `target_urls` 경로 + `static_paths` | 스코프 정책의 `allowed_url_paths` 그대로(비어 있으면 그 출처의 모든 경로) |
| 브라우저 표시 대상 (`repeat_safe_get_targets`) | `target_urls` | `target_urls` (같음) |

`origin`에서도 바뀌지 않는 것이 있습니다. 브라우저 하위 요청은 읽기 메서드(상태를 바꾸지 않는 GET·HEAD 등)만 허용합니다. 쿼리가 있는 같은 출처 요청은 `repeat_safe_query_paths`에 선언한 경로·매개변수만 통과합니다. 외부 출처는 `external_static_origins`의 stylesheet·font GET만 허용합니다. 서버 동의, 반복 안전 GET 확인, 단일 출처 요구도 그대로입니다.

`origin`은 점검표 전체처럼 여러 프로필이 한 실행에서 `http_request`를 함께 쓸 때 씁니다. 빌드마다 파일 이름이 바뀌는 번들(`/assets/index-<hash>.js`)을 `static_paths`에 나열할 수 없는 SPA(한 페이지 안에서 JavaScript로 화면을 바꾸는 앱)에도 씁니다. XSS만 점검하는 실행은 `exact`를 유지합니다.

`origin`은 별도 고객 출처를 선언하는 `customer_target_urls`와 함께 쓸 수 없습니다. 서로 다른 고객·관리자 출처를 요구하는 저장형 흐름에는 전용 관리자 관찰자를 제공하지 않습니다. `xss_versioned_font_paths`도 정확한 경로 목록을 요구하므로 함께 설정하면 `PlannerError`로 거부합니다. `static_paths`는 검증만 하고 브라우저 정책에는 쓰지 않습니다.

## 별도 동의가 필요한 기능

- 로컬 서명기 상태 요청(`local_signer_status`)은 UI·CLI 모두 서버 환경 변수 `HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED=1`이 추가로 필요합니다.
- `xss_fire_*`(지연 실행 수집) 도구는 `LABBIT_XSS_FIRE_PUBLIC_BASE_URL`과 수집 저장소가 설정된 경우에만 등록됩니다. 설정 방법은 [관리형 XSS 실행 수집기](managed-fire-collector.md)를 따릅니다. 미설정 실행에서 `delayed_fire` 체인은 `xss_chain_unavailable`로 거부됩니다.

## 사용할 수 없는 체인의 처리

- `goal_kind=xss_execution` 실행: XSS가 목표 전체이므로 기존과 같이 한 번의 재계획 뒤 `xss_review`로 끝납니다.
- 그 밖의 실행(점검표 등): 플래너 결정 검증은 이 체인을 거부하지 않습니다. 엔진(`engine/runtime.py`)이 해당 intent만 제외해 `xss_chain_unavailable` 미완료 작업으로 기록합니다. 같은 결정의 다른 작업은 계속 실행됩니다.
  - 결정에 남은 작업이 없으면 다음 라운드에서 플래너가 다시 계획합니다.
  - 실행할 작업이 없는 이런 결정이 **연속으로** 두 번 나오면 미완료 플래너 완료로 끝납니다.
  - 사이에 실행할 작업이 있는 결정이 오면 횟수는 0으로 돌아갑니다.

## 미검증 범위

- CLI 경로에서 실제 Chromium으로 대상 사이트를 관찰한 실행은 아직 없습니다. 시작 시 확인은 Playwright 패키지 존재까지이며, Chromium 바이너리가 없으면 첫 관찰에서 실패합니다.
- `scope_mode: origin`은 단위·조립 테스트(합성 `http_request`, 가짜 관찰자, `_browser_block_reason`)로만 확인했습니다. 실제 Chromium과 실제 대상에서 번들 로드와 SPA 경로 관찰이 되는지는 실행으로 확인하지 않았습니다.
- `origin`에서 `xss_admin_surface_inspect`는 정확한 경로 목록이 없으면 안전한 페이지를 고르지 못합니다.
- artex-web 작업 편집 화면은 `scope_mode`를 모릅니다. 화면에서 `xss_browser`를 다시 저장하면 이 필드가 빠져 `exact`로 돌아갑니다.
- 이 플래그는 권한 표면을 넓히는 변경이므로 저장소 규칙에 따라 설계와 구현의 별도 검토 기록이 필요합니다.
