# XSS 실행 확인 구문 포트폴리오

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 XSS 실행 확인에 쓰는 검토된 구문 목록과 예산 규칙을 확인하는 기여자와 운영자를 위한 안내다. 핵심은 구문을 문맥에 맞을 때만 후보로 삼고, 보정 응답이나 필터 힌트는 판정이 아니라 순서를 정하는 참고로만 쓴다는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **구문(템플릿)**: 검토된 실행 확인용 문자열 한 벌입니다. 같은 페이지에서 고유한 실행 신호를 만들도록 고정되어 있습니다.
- **반사 문맥**: 응답 HTML에서 입력값(마커)이 나타난 자리와 주변 구조입니다. 마커는 입력이 응답 어디에 박히는지 확인하려고 넣는 비밀이 아닌 고유한 무해 문자열입니다. 태그 본문, 따옴표로 감싼 속성값, 인라인 스크립트 문자열 등이 있습니다.
- **표시 경로**: 입력값이 사용자 화면에 실제로 나타나는 페이지·경로입니다. 판정은 그 경로에서 관찰한 범위에만 적용됩니다.
- **보정 문자열**: 실행되지는 않지만 `<`, `>`, 따옴표, 공백 같은 문자를 담아, 서버가 입력을 어떻게 변환·인코딩하는지 분류하려고 한 번 보내는 문자열입니다.
- **실행 신호**: 페이지 안에서 프로브가 실제로 실행됐다는 흔적입니다. 기본은 `window.__xss_probe…=1`처럼 고유 변수가 `1`로 바뀌는 것입니다.

기본 모델 교환 기록과 호환되지 않는 예제 명령이 있습니다. `model_exchange_capture_failed`는 기본 설정에서 내장 모델 호출을 관측하지 못해 첫 모델 호출 전에 실행이 멈췄다는 사유 코드이며, 대상 점검 결과가 아닙니다. [해당 예제와 중단 시점](../../README.md#xss-url-점검-선택)을 먼저 확인합니다.

이 카탈로그의 뼈대는 이전에 사용자가 제공한 구문 목록과 [PayloadsAllTheThings XSS Intruders](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/08ea40e77db3f42ef8f20c65196f3936a19b6c86/XSS%20Injection/Intruders)의 태그 구분자·이벤트·JavaScript 문맥 예시입니다.

참고한 자료의 구문을 일괄 복사하지 않고, 같은 페이지에서 고유한 **로컬 실행 신호**를 만드는 고정 템플릿으로 재구성했습니다. 로컬 실행 신호는 서버나 외부로 나가지 않고 같은 페이지 안에서만 남는 실행 흔적입니다.

이전 사용자 제공 원문의 출처·라이선스는 확인되지 않았으므로 저장소에 게시하지 않습니다. 스캐너는 참고 파일을 내려받아 자동 재생하지 않습니다.

## 실행 방식

`core`는 문맥별 앞쪽 1~3개 구문을 사용합니다. `expanded`는 HTML 본문·따옴표 속성에서 최대 44개, DOM `innerHTML` 삽입에서 최대 23개의 검토된 구문을 후보로 둡니다.

`<script>`, `<img onerror>`, `<svg onload>`, `<audio onerror>`, `<video onerror>`, `<iframe onload>`, `<details ontoggle>`의 태그·속성·공백·대소문자 변형에 더해 `<svg/onload>`, `<img/src>`, `<img .../onerror>`, `<video><source onerror>`, `<audio><source onerror>`, `<details/open/ontoggle>` 계열을 포함합니다. 각 구문은 브라우저 자동 실행이 확인된 문맥에서만 후보가 됩니다.

서버 HTML의 단일 `<textarea>` 또는 `<title>` 텍스트 반사를 확인하면 해당 닫는 태그로 시작하는 전용 구문을 계획합니다. 텍스트 반사는 입력값이 여는 태그와 닫는 태그 사이에 텍스트로만 들어가는 경우입니다. `core`는 3개, `expanded`는 대소문자 혼합 닫는 태그까지 4개입니다.

단순한 인라인 JavaScript 함수의 문자열·숫자 문맥에서는 `core` 3개와 `expanded` 5개를 사용합니다. 확장 구문에는 `self['…']`와 `this["…"]`를 통한 동일한 고유 실행 표식 할당이 포함됩니다. 이 문맥들은 HTML 카탈로그 44개를 무차별 대입하지 않습니다.

반사형 `expanded` 점검은 먼저 **실행되지 않는 보정 문자열**을 같은 GET 입력에 한 번 보내 `<`, `>`, 따옴표, 공백 등의 반사 변환을 분류합니다. 이 결과와 원래 입력 문맥으로 구문 순서를 정합니다.

한 구문을 시험한 뒤에는 같은 실행의 HTTP 응답에서 정확한 반사·HTML 인코딩·태그 제거 가능성을 분류해 다음 구문의 태그 계열과 표기 변형 순서를 조정합니다. 이 분석은 다음 구문의 순서를 정하는 필터 힌트이며 취약점 판정이 아닙니다. 후보 구문을 삭제하지 않으므로 예산이 허용하면 나머지도 시험합니다.

각 구문은 실행별 고유 `window.__xss_probe…=1` 신호를 사용합니다. 프로브는 실제 브라우저 실행 여부를 확인하려고 입력 위치에 넣는 고유한 시험값입니다.

`FAIL`은 같은 실행의 HTTP·브라우저 증거에서 신호가 확인된 경우에만 나옵니다. 첫 `FAIL`에서 해당 입력의 추가 구문 시험을 종료합니다. 구문별 결과와 실제 시도 순서는 `probe_attempts`, `probe_plan.attempted_template_ids`에 남습니다. `PASS`는 **시험한 구문과 표시 경로**의 결과이며, 미시도 구문이나 서비스 전체의 안전성 판정이 아닙니다.

DOM 삽입에서는 브라우저에서 실행되지 않은 `<script>`·SVG 변형을 확장 목록에서 제외합니다. 자동 초점 구문도 따옴표 속성 문맥에서 실행이 재현되지 않아 넣지 않았습니다. 자동 저장형 GET의 반복 쓰기, 클릭·포커스가 필요한 구문, 외부 전송, 실제 쿠키·플래그 수집은 이 포트폴리오의 범위에 넣지 않았습니다.

## 예산과 CLI

`--max-probes all`은 **해당 문맥의 카탈로그 전체를 요청**합니다. 기본값은 1개입니다.

`--probe-request-budget`은 실행 구문을 보내는 `http_request` 도구 호출 수의 별도 상한입니다. 단일 실행과 후보 탐색 모두 기본 64회입니다. 기준·마커·보정 GET, 브라우저 재방문과 정적 자산 요청은 이 수에 포함되지 않습니다.

이들을 함께 계수하는 `--network-request-budget`의 기본값은 256회입니다. 허용된 하네스 HTTP 요청과 브라우저 라우트 요청을 전송 전에 예약하며, 정책에서 차단한 요청은 차감하지 않습니다.

`--time-budget-seconds`는 인증 준비 뒤부터 새 구문 시험을 시작할 수 있는 시간 제한으로 기본 600초입니다. 이미 진행 중인 브라우저 관찰을 강제로 끊는 전체 실행 시간 제한은 아닙니다.

로그인 프록시 트래픽과 Playwright가 관찰하지 못한 일부 리다이렉트 단계는 네트워크 계수 범위 밖이므로 이 값은 실제 전송량의 절대 상한이 아닙니다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'https://example.invalid/search?q=hello' \
  --parameter q --mode reflected --repeat-safe \
  --payload-portfolio expanded --max-probes all \
  --probe-request-budget 64 --network-request-budget 256 \
  --time-budget-seconds 600
```

위 코드 블록의 `/Users/kevin/...` 경로는 예시입니다. 실제 환경의 경로로 바꿔 실행합니다.

`check_xss_auto.py`와 `explore_xss_url.py`도 같은 구문·예산 옵션을 받습니다. 후보 수와 구문 수의 곱으로 제한하지 않고, 실제 실행된 프로브 도구 호출 수를 공통 예산에서 차감합니다.

후보 탐색은 모든 후보에 1개 구문을 먼저 시도한 다음 남은 예산으로 후보별 다른 구문을 시험합니다. 예산 때문에 적용 가능한 구문이 남으면 `REVIEW`와 예산 소진 사유를 기록합니다. 시도 범위는 `probe_plan.available_template_count`, `planned_template_count`, `coverage_complete`, `probe_request_count`, `network_request_budget`, `phase_history`로 확인합니다.

## 검증 범위

네트워크를 차단한 Chromium 환경에서 HTML 본문 44종, 따옴표 속성 44종, DOM `innerHTML` 문맥 23종이 각각 고유 실행 신호를 내는지 확인했습니다. `<textarea>`·`<title>` 전용 각 4종과 인라인 JavaScript 추가 4종도 격리된 Chromium에서 실행됐고, 외부 HTTP 요청은 관찰되지 않았습니다.

로컬 테스트에서 보정 응답의 인코딩 분류, 구문 순서 변경, 예산 소진 시 `REVIEW`를 확인했습니다. 특정 서비스의 필터 우회나 목표 달성은 별도 실측 증거가 필요합니다.
