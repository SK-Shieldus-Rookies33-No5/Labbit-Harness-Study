# XSS 브라우저 관찰 활성화 (UI·CLI)

작성 일시: 2026-12-08 12:28 KST (UTC+09:00)
수정 일시: 2026-12-08 12:37 KST (UTC+09:00)

XSS 브라우저 도구(`xss_browser_probe`, `xss_browser_probe_post`, `xss_browser_observe*`, `xss_api_spa_*` 등)는 실행마다 두 가지 운영자 동의가 모두 있을 때만 등록된다. 동의가 없으면 도구가 카탈로그에 없다. 플래너가 그 도구가 필요한 `xss_chain`을 선언하면, `goal_kind=xss_execution` 실행에서는 플래너 결정 검증이 `xss_chain_unavailable`로 거부하고, 그 밖의 실행에서는 엔진이 해당 intent만 `xss_chain_unavailable`로 제외한다(아래 "사용할 수 없는 체인의 처리").

## 필요한 동의

1. **실험 JSON의 `xss_browser` 블록** (실험 작성자가 작성): `enabled: true`, `repeat_safe_get_confirmed: true`, 정확한 query 없는 `target_urls`(1~16개), 필요하면 `static_paths`, `repeat_safe_query_paths`, `external_static_origins`, `customer_target_urls`, `local_signer_status`. 로더(`run_plan._load_xss_browser`)가 범위를 검증하고, `worker_profiles`를 지정했다면 `xss_proof`가 있어야 한다.
2. **실행 주체의 동의** (하네스를 띄우는 운영자):
   - UI 작업 서버: 서버 환경 변수 `HARNESS_UI_XSS_BROWSER_ENABLED=1`. 없으면 `xss_browser`가 있는 작업은 409 `xss_browser_unavailable`로 거절된다.
   - CLI: `python -m base_harness.run_plan run <experiment.json> --enable-xss-browser`. 기본값은 꺼짐이다. 플래그 없이 `xss_browser` 블록이 있으면 실행 전에 오류로 끝나고, 블록 없이 플래그만 주거나 `xss_proof` 프로필이 꺼져 있거나 Playwright 패키지가 설치되지 않았으면 역시 실행 전에 오류로 끝난다.

두 경로 모두 `run_plan.xss_browser_metadata`가 같은 실행 메타데이터(`xss_browser`, `xss_repeat_safe_get`, `xss_static_paths`, `xss_repeat_safe_query_paths`, `xss_external_static_origins`, 선택 키)를 만들고, 스코프 `target_urls`는 블록의 `target_urls`로 고정된다. 이후 `app._run_xss_browser_configuration`이 정확한 출처 정책, 반복 안전 GET 확인, 제한된 관찰자를 적용한다. CLI 경로가 UI보다 넓은 권한을 얻지 않는다.

## 별도 동의가 필요한 기능

- 로컬 서명기 상태 요청(`local_signer_status`)은 UI·CLI 모두 서버 환경 변수 `HARNESS_UI_XSS_LOCAL_SIGNER_STATUS_ENABLED=1`이 추가로 필요하다.
- `xss_fire_*`(지연 실행 수집) 도구는 `LABBIT_XSS_FIRE_PUBLIC_BASE_URL`과 수집 저장소가 설정된 경우에만 등록된다. 설정 방법은 [관리형 XSS 실행 수집기](managed-fire-collector.md)를 따른다. 미설정 실행에서 `delayed_fire` 체인은 `xss_chain_unavailable`로 거부된다.

## 사용할 수 없는 체인의 처리

- `goal_kind=xss_execution` 실행: XSS가 목표 전체이므로 기존과 같이 한 번의 재계획 뒤 `xss_review`로 끝난다.
- 그 밖의 실행(점검표 등): 플래너 결정 검증은 이 체인을 거부하지 않고, 엔진(`engine/runtime.py`)이 해당 intent만 제외해 `xss_chain_unavailable` 미완료 작업으로 기록한다. 같은 결정의 다른 작업은 계속 실행된다. 결정에 남은 작업이 없으면 다음 라운드에서 플래너가 다시 계획하고, 실행할 작업이 없는 이런 결정이 **연속으로** 두 번 나오면 미완료 플래너 완료로 끝난다. 사이에 실행할 작업이 있는 결정이 오면 횟수는 0으로 돌아간다.

## 미검증 범위

- CLI 경로에서 실제 Chromium으로 대상 사이트를 관찰한 실행은 아직 없다. 시작 시 확인은 Playwright 패키지 존재까지이며, Chromium 바이너리가 없으면 첫 관찰에서 실패한다.
- 이 플래그는 권한 표면을 넓히는 변경이므로 저장소 규칙에 따라 설계와 구현의 별도 검토 기록이 필요하다.
