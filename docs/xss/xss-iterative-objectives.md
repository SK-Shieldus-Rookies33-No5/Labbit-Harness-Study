# XSS 반복 점검과 목표 분리

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 `examples/check_xss_url.py`와 `examples/explore_xss_url.py`로 XSS를 반복 점검하는 운영자와 결과를 해석하는 검토자를 위한 안내다. 핵심은 목표마다 옵션과 완료 근거가 다르고, `PASS`·`FAIL`·`REVIEW`가 실제로 점검한 입력 지점과 표시 경로에만 적용된다는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **표시 경로**: 입력값이 사용자 화면에 실제로 나타나는 페이지·경로입니다. 판정은 그 경로에서 관찰한 범위에만 적용됩니다.
- **구문**: 검토된 실행 확인용 문자열 템플릿 하나입니다. `--max-probes`는 시도할 구문 수를 정합니다.
- **마커**: 입력이 응답 어디에 박히는지 확인하려고 넣는, 비밀이 아닌 고유한 무해 문자열입니다.
- **프로브**: 실제 브라우저 실행 여부를 확인하려고 입력 위치에 넣는 고유한 시험값입니다. 이 저장소는 `window.__xss_probe...=1` 같은 부작용 없는 실행 신호를 씁니다.
- **보정 문자열**: 실행되지는 않지만 `<`, `>`, 따옴표, 공백 같은 문자를 담아, 서버가 입력을 어떻게 변환하는지 보려고 한 번 보내는 문자열입니다.

기본 모델 교환 기록과 호환되지 않는 예제 명령이 있습니다. `model_exchange_capture_failed`는 기본 설정에서 내장 모델 호출을 관측하지 못해 첫 모델 호출 전에 실행이 멈췄다는 사유 코드이며, 대상 점검 결과가 아닙니다. [해당 예제와 중단 시점](../../README.md#xss-url-점검-선택)을 먼저 확인합니다.

이 문서는 `examples/check_xss_url.py`와 `examples/explore_xss_url.py`의 현재 실행 규칙을 설명합니다. 이 CLI들은 프로그램이 정한 순서로 도구를 호출합니다. 공통 `Harness.run_iterative()`의 LLM Planner·Worker 엔진에 연결된 실행은 아닙니다.

공통 엔진에서는 별도의 연결 단계로 `xss_surface_map`의 구조화 후보를 다음 Planner(다음 작업을 정하는 단위) 라운드에 전달합니다. 선택한 `candidate_id`의 결과는 새 Worker(배정된 작업 하나를 수행하는 단위)의 XSS Finding(점검 하나에 대해 남긴 구조화된 판정 레코드)과 새 HTTP 증거에 연결해 기록합니다.

이 기능은 `check_xss_url.py` CLI의 자동 실행 순서나 아래 정적 복구 규칙을 바꾸지 않습니다. 공통 엔진의 `completed`는 목표 실행의 종료를 뜻하며 XSS `PASS`나 서비스 전체 안전 판정이 아닙니다.

## 목표와 결과

아래 표는 각 목표가 언제 시작되고, 무엇을 확인하면 끝나며, 현재 어디까지 구현되었는지 답합니다. 표에서 반사형은 요청 값이 응답 HTML에 실려 돌아오면서 실행되는 유형, DOM형은 페이지 JavaScript가 응답 문자열을 DOM에 넣으면서 실행되는 유형, 저장형은 서버가 저장한 값을 다른 화면에서 보여 줄 때 실행되는 유형입니다. CTF는 연습 대회이며, CTF 플래그는 그 대회에서 획득을 목표로 하는 문자열입니다.

| 목표 | 시작 조건 | 완료 근거 | 현재 구현 |
| --- | --- | --- | --- |
| XSS 판정 | 운영자가 지정한 한 입력 파라미터·표시 경로 | 같은 실행의 HTTP·브라우저 증거로 `PASS`/`FAIL`/`REVIEW` | 반사형·DOM형 GET에 구현 |
| 단계별 실행 구문 시험 | `--max-probes all --payload-portfolio expanded` 지정 | 입력 문맥과 필터 변환 결과에 따라 검토된 구문의 순서를 조정하고, 각 구문의 판정과 증거 호출 ID를 기록 | 반사형·DOM형 GET에 구현, 기본값 1개 |
| 영향 특성 확인 | 같은 실행에서 XSS `FAIL` 확인, `--characterize-impact` 지정 | 사례별 `OBSERVED`/`NOT_OBSERVED`/`INCONCLUSIVE`와 증거 호출 ID | 반사형·DOM형 GET에 구현 |
| 검증용 쿠키 전송 확인 | 같은 실행에서 XSS `FAIL` 확인, `--canary-cookie-transfer` 지정 | 브라우저에서 합성 쿠키 전송 요청이 발생했는지 로컬 차단 지점에서 관찰 | 반사형·DOM형 GET에 선택적으로 구현 |
| 정확한 경로 이동 확인 | 같은 실행에서 XSS `FAIL` 확인, `--goal-path /EXACT/PATH` 지정 | 기준 화면은 원래 경로에 머물고 프로브 화면만 지정 경로에 도착했는지 별도로 기록 | 반사형 GET에 선택적으로 구현 |
| CTF 플래그 획득 | 별도 CTF 목표·범위와 취약점 근거 | 실제 플래그 획득·검증 증거 | 미구현 |

XSS `FAIL`은 해당 표시 경로에서 스크립트 실행이 확인됐다는 뜻입니다. `document.cookie`가 비어 있지 않다는 관찰은 **스크립트에서 읽을 수 있는 쿠키가 존재한다**는 뜻에만 한정합니다. 세션 쿠키 탈취, 세션 재사용, 다른 사용자 권한, 플래그 획득을 뜻하지 않습니다. 쿠키 값과 응답 본문은 영향 결과에 기록하지 않습니다.

## 단계별 실행 구문 시험

`--max-probes`는 입력 후보 하나에서 시도할 최대 구문 수입니다. 기본값은 1이고 `core`의 상한은 3입니다. `--payload-portfolio expanded --max-probes all`은 문맥에 적용 가능한 검토된 카탈로그 전체를 요청합니다.

반사형에서는 실행되지 않는 보정 문자열의 문자 변환과 각 프로브 HTTP 응답의 필터 힌트를 다음 구문의 우선순위에 사용합니다. 필터 힌트는 응답을 보고 다음 구문의 순서를 정하는 단서이며 판정 근거가 아닙니다.

CLI는 각 구문에 대해 `http_request` → `xss_browser_probe` → `xss_verify_reflected` 또는 `xss_verify_dom` 순서로 실행합니다. 브라우저 관찰과 검증 결과가 모두 연결된 첫 `FAIL`에서 실행 구문 시험을 멈춥니다. 앞선 구문의 `PASS`는 **그 구문·표시 경로의 관찰 결과**이지, 다른 구문이나 서비스 전체의 안전성 판정이 아닙니다.

실제 시도 순서는 `probe_attempts`와 `probe_plan.attempted_template_ids`에 남습니다. `probe_plan.filter_profile`은 입력 변환의 관찰 결과이고 판정 근거가 아닙니다. `probe_plan.coverage_complete`로 적용 가능한 구문을 모두 시도했는지 확인합니다.

HTTP·브라우저·검증 증거가 부족한 `REVIEW`는 `FAIL`로 승격하지 않습니다. 브라우저 자체가 오류를 반환하면 뒤 구문을 무작정 실행하지 않고 중단합니다. 원래 마커가 지원되는 문맥에 없으면 구문을 만들지 않습니다.

공개 payload 목록을 그대로 대량 재생하는 기능은 없으며, 저장형 XSS의 반복 쓰기도 이 두 CLI에서 지원하지 않습니다. 구문 목록과 별도 요청·시간 예산은 [포트폴리오 문서](xss-payload-portfolio.md)를 봅니다.

## `REVIEW` 복구

브라우저가 차단한 요청이 모두 같은 출처의 정확한 이미지·폰트·스타일시트 경로이고, 차단 사유가 모두 `path_not_allowed`일 때만 정적 자산 복구 후보가 됩니다. `--auto-static-recovery`를 지정하면 후보 경로를 이번 점검에만 추가해 **최초 실행을 포함한 최대 3회** 재검증합니다. 각 시도는 별도 실행·증거 ID와 `summary.recovery.history`를 남깁니다.

동적 경로, 스크립트, 다른 출처, 쿼리가 있는 추가 경로, 쓰기 요청, 진단 정보가 모호한 차단, 요청 한도 초과, 지원되지 않는 HTML 문맥은 자동 확장하지 않습니다. 해결할 증거가 없거나 예산을 소진하면 `REVIEW`가 최종 결과가 될 수 있습니다. `stop_reason=completed`와 CLI 종료 코드 0은 실행 완료를 의미하며 `PASS`/`FAIL`을 보증하지 않습니다.

반사형·DOM형 브라우저 관찰에서는 원래 표시 URL과 정확히 같은 GET 재방문만 쿼리를 허용합니다. 그 밖의 같은 출처 하위 요청은 수동으로 허용한 자산과 자동 복구한 자산을 포함해 쿼리 없는 GET만 허용합니다.

예외는 운영자가 `--browser-versioned-font-path /fonts/fontawesome-webfont.woff2?v=4.7.0`으로 지정한 **정확한 폰트 URL**입니다. 이때도 해당 경로가 정적 자산 허용 목록에 있어야 하며, 숫자 버전의 `v` 쿼리를 붙인 `GET` 폰트 요청에만 적용됩니다. 다른 쿼리·경로·요청 유형은 차단합니다. 브라우저 차단 기록이 쿼리를 숨겨도 임의의 쿼리 변형이 다음 시도에서 통과하지 않게 합니다.

## 동적 브라우저 하위 요청

화면이 같은 출처의 동적 GET 응답에 의존한다면, 운영자가 해당 경로의 반복 조회가 안전하다고 확인한 뒤 `--browser-repeat-safe-read-path /api/status`처럼 **정확한 경로**를 지정합니다. 이 예외는 브라우저 하위 요청에서 해당 경로의 쿼리 없는 GET에만 적용됩니다. 와일드카드, 다른 출처, 다른 메서드, 쿼리가 있는 URL은 여전히 차단합니다. 경로를 지정해도 그 응답을 읽었다는 사실만으로 민감 데이터 접근을 주장하지 않습니다.

## `FAIL` 이후 구문·영향 시험

`--characterize-impact`를 지정하면 검증된 `FAIL` 뒤에 같은 실행의 증거를 다시 확인하고 제한된 사례를 계획합니다. 기본 3개, `--impact-max-cases`로 최대 5개까지 허용합니다.

원래 성공한 입력 문맥에 맞는 다른 이벤트 구문, DOM 접근 여부, 스크립트에서 읽을 수 있는 쿠키의 존재 여부를 확인합니다. `--impact-max-cases`를 최대 5로 두면, 현재 반복 안전하다고 지정한 페이지에 대한 같은 출처 `fetch` 시험도 포함될 수 있습니다. 이 시험은 응답 본문을 버리고 성공 여부만 기록합니다.

각 사례는 별도 `http_request` → `xss_browser_probe` 호출을 거쳐 `xss_capability_summary`로 요약합니다. 여기서 `OBSERVED`는 해당 사례의 신호를 관찰했다는 뜻, `NOT_OBSERVED`는 관찰하지 못했다는 뜻, `INCONCLUSIVE`는 증거 부족으로 판단할 수 없다는 뜻입니다.

`NOT_OBSERVED`는 한 사례의 신호가 관찰되지 않았다는 뜻이며 XSS `PASS`가 아닙니다. 브라우저 관찰이 차단되거나 연결 증거가 부족하면 `INCONCLUSIVE`입니다. 실제 쿠키 값 전송, 세션 재사용, 외부 전송, 플래그 추출은 이 프로필에 포함되지 않습니다.

## 검증용 쿠키 전송 확인

`--canary-cookie-transfer`는 검증된 `FAIL` 뒤에만 실행합니다. 도구는 전용 브라우저에 스크립트가 읽을 수 있는 합성 쿠키(카나리)를 심습니다. 합성 쿠키는 실제 세션 쿠키가 아니라 전송 시도를 관찰하려고 심는 가짜 쿠키입니다.

도구는 성공한 구문의 입력 문맥을 유지한 채 **그 합성 쿠키만** 전송하려는 고정 JavaScript를 시험합니다. 수신 주소는 예약된 `.invalid` 도메인이며, 브라우저의 요청 가로채기 지점에서 즉시 차단합니다.

따라서 `OBSERVED`는 합성 쿠키를 담은 전송 **시도**를 브라우저에서 관찰했다는 뜻입니다. 수신 서버로 실제 전송됐거나 로그인 세션 쿠키를 탈취했다는 뜻이 아닙니다. 결과에는 상태, 관찰 여부, 증거 호출 ID, 제한 사항을 남기고 쿠키 값이나 요청 URL은 남기지 않습니다.

`NOT_OBSERVED`는 이 구문에서 합성 쿠키 전송 시도가 관찰되지 않았다는 뜻이며 XSS `PASS`가 아닙니다. 페이지 리소스 차단, 실행 오류, 연결 증거 부족 등으로 시험을 끝내지 못하면 `INCONCLUSIVE` 또는 `REVIEW`로 기록합니다.

이 시험은 XSS 판정 자체를 바꾸지 않습니다. 실제 세션 쿠키 추출·외부 전송·플래그 회수 기능은 구현 범위 밖입니다. 인증 쿠키가 `HttpOnly`(JavaScript가 쿠키를 읽지 못하게 막는 쿠키 속성)인지도 이 시험만으로 알 수 없습니다.

## 정확한 경로 이동 확인

`--goal-path /exam18/location.php`는 같은 실행에서 XSS `FAIL`이 확인된 뒤에만 동작합니다. 성공한 입력 문맥을 유지하며 고정된 같은 출처 경로로 한 번 이동을 시도합니다.

결과는 `goal_navigation.status`에 따로 기록합니다. `OBSERVED`는 기준 화면은 원래 경로에 머물고 프로브 화면만 지정 경로의 HTML 문서에 도착했다는 뜻입니다. `NOT_OBSERVED`는 관찰은 끝났지만 도착하지 않았다는 뜻입니다. 증거가 부족하면 `REVIEW` 또는 `INCONCLUSIVE`로 기록합니다.

이 결과는 XSS 판정과 별개입니다. 목표 페이지 본문, 플래그, 쿠키 값은 수집하지 않습니다. 경로는 쿼리와 프래그먼트가 없는 정확한 절대 경로 하나만 허용합니다.

## 로컬 실행 예시

아래 코드 블록의 `/Users/kevin/...` 경로는 예시입니다. 실제 환경의 경로로 바꿔 실행합니다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'https://example.invalid/search?q=hello' \
  --parameter q --mode reflected --repeat-safe \
  --auto-static-recovery \
  --max-probes 3 \
  --characterize-impact --impact-max-cases 3 \
  --canary-cookie-transfer
```

연결된 표시 경로와 파라미터를 함께 찾는 경우에는 `explore_xss_url.py`를 사용합니다. 운영자가 승인한 반복 안전 경로만 `--allow-linked-path`로 지정합니다. 다음 주소는 CLI 형식을 보여 주는 예시이며 실제 접속 대상이 아닙니다.

```bash
PYTHONPATH=src .venv/bin/python examples/explore_xss_url.py \
  --seed-url 'https://example.invalid/notices?keyword=test' \
  --parameter keyword --allow-linked-path /noticeview \
  --repeat-safe --max-candidates 2 --max-probes 3 \
  --characterize-impact --impact-max-cases 3 \
  --canary-cookie-transfer
```

인증이 필요한 대상은 이미 확보한 세션을 `--auth-cookie-prompt`로 숨김 입력할 수 있습니다. 쿠키나 URL의 비밀값을 명령행·보고서에 직접 넣지 않습니다. 두 CLI 모두 한 후보의 `PASS`를 전체 서비스 `PASS`로 해석하지 않으며, 후보별 결과와 범위 제한을 함께 읽어야 합니다.

동적 경로가 실제 화면 렌더링에 필요하고 반복 조회 안전성을 확인한 경우에만 다음 옵션을 더합니다.

```text
--browser-repeat-safe-read-path /api/status
```

코드는 네트워크 대상 없이 `tests/test_check_xss_url.py`, `tests/test_xss_probe_context_portfolio.py`, `tests/test_xss_capability.py`, `tests/test_xss_canary_transfer.py`의 로컬 모의 응답으로 검증할 수 있습니다.
