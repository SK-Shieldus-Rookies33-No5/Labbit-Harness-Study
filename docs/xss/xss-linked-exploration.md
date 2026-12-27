# XSS 입력 후보 순회와 JavaScript 문자열 검증

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 `examples/explore_xss_url.py`로 한 번 찾은 입력 후보를 차례로 점검하는 운영자와, 공통 엔진의 후보 연결을 이해하려는 기여자를 위한 안내다. 핵심은 후보 발견만으로는 반복 안전성이나 상태 변경 승인이 생기지 않고, 판정은 새 워커가 새로 수집한 증거로만 낸다는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **입력 후보**: `xss_surface_map`이 찾아낸, 점검해 볼 입력 지점(URL·메서드·파라미터)입니다.
- **후보 순회**: 한 번 찾은 후보를 순서대로 시험하고, 남은 예산으로 각 후보의 구문을 더 시험하는 방식입니다.
- **시드 URL**: 탐색의 출발점이 되는 목록·검색 페이지 URL입니다.
- **레코드 키**: 상세 링크의 `board_id=17`처럼 특정 글을 가리키는 식별 파라미터입니다. 기존 값을 유지합니다.
- **예산**: 이번 실행에서 보낼 수 있는 프로브 요청 수·네트워크 요청 수·시간의 상한입니다.

기본 모델 교환 기록과 호환되지 않는 예제 명령이 있습니다. `model_exchange_capture_failed`는 기본 설정에서 내장 모델 호출을 관측하지 못해 첫 모델 호출 전에 실행이 멈췄다는 사유 코드이며, 대상 점검 결과가 아닙니다. [해당 예제와 중단 시점](../../README.md#xss-url-점검-선택)을 먼저 확인합니다.

## 공통 Planner–Worker 연결 상태

공통 `Harness.run_iterative()`에서 첫 Worker(작업 하나를 맡아 수행하는 단위)가 `http_request`로 응답을 수집하고 같은 Worker 안에서 `xss_surface_map`을 호출하면, 구조화된 입력 후보가 다음 Planner(다음 작업을 정하는 단위) 라운드의 `input_candidates`에 전달됩니다. 후보에는 URL, 메서드, 파라미터, 출처 Worker 및 HTTP 호출 ID, 승인 필요 여부가 포함됩니다.

Planner가 후보를 선택하면 `candidate_id`로 작업을 연결합니다. 새 Worker는 그 후보의 HTTP·브라우저 증거를 **새로 수집**해 판정합니다. 이전 Worker의 호출 ID는 후보의 출처를 설명할 뿐 새 점검의 근거로 재사용할 수 없습니다.

후보별 결과는 `candidate_assessments`에 남습니다. 단순 도구 출력 문자열의 `PASS`는 채택하지 않습니다.

`GET/query` 후보의 `PASS` 또는 `FAIL`을 기록하려면 두 가지가 필요합니다. 같은 Worker에서 성공한 기준·프로브 HTTP 요청의 **선택 파라미터만** 달라야 하고, 해당 프로브 호출 ID가 XSS Finding(점검 하나에 대해 남긴 구조화된 판정 레코드)의 근거에 포함되어야 합니다. 다른 파라미터를 검사했거나 증거가 부족하면 `REVIEW`입니다. 현재 이 자동 연결 규칙은 `GET/query` 후보에 한정됩니다.

`examples/explore_xss_url.py`는 아래에 설명한 제한된 후보 순회 CLI이며, 공통 LLM Planner를 호출하지 않습니다. CLI와 공통 엔진은 동일한 후보 발견 원칙을 사용하지만 실행 조정 방식은 다릅니다. 후보 발견만으로 GET 반복 안전성이나 상태 변경 요청의 승인이 생기지 않습니다.

## 왜 바꿨나

`/exam17/noticelist.php`의 `keyword`에 대한 `PASS`는 해당 입력·표시 경로(입력값이 사용자 화면에 나타나는 페이지·경로)의 안전한 렌더링을 뜻합니다. 공지 상세 `/exam17/noticeview.php`의 `board_id`는 별도의 입력입니다. 목록의 `PASS`를 전체 서비스의 결과로 읽으면 상세 페이지의 JavaScript 문자열 반사를 놓칩니다.

## 새 흐름

1. 운영자가 제공한 원본 목록 GET을 Harness `http_request`로 저장하고, 같은 실행의 `xss_surface_map`으로 입력 후보를 만듭니다.
2. 원본 HTML의 링크와 surface map(`xss_surface_map`이 정리한 입력 후보 목록)을 교차 확인합니다. 같은 출처, 명시적으로 허용된 정확한 경로, 단순한 비밀 아닌 쿼리 값, GET 링크만 후보에 넣습니다. 상세 링크의 기존 레코드 값(`board_id=17` 등)을 유지합니다.
3. 우선 지정한 목록 파라미터를 포함해 모든 후보에 실행 프로브를 한 번씩 먼저 시험합니다. 남은 요청·시간 예산으로 각 후보의 나머지 구문을 심화합니다.
   - 두 단계의 Harness 실행은 각각 기준 응답 → 마커 → 프로브 계획 → HTTP 프로브 → 브라우저 관찰 → 검증을 수행합니다.
   - 첫 단계에서 시험한 구문은 두 번째 단계에서 제외합니다.
   - 한 후보의 `PASS`나 `REVIEW`가 다음 후보의 첫 시도를 막지 않습니다.
4. 함수 안의 단순한 작은따옴표 JavaScript 문자열 반사와 단일 숫자 표현식 반사에는 고유한 `window.__xss_probe...=1`만 실행하는 균형 잡힌 프로브를 사용합니다. 기존 숫자 값은 유지합니다. DOM 요소가 없어도 같은 HTTP 증거와 브라우저 실행·재방문이 연결되면 `FAIL`이 가능합니다. 주석, 중첩 블록, 복수 반사 등 분석이 모호한 경우에는 `REVIEW`를 유지합니다.
5. 후보별 `PASS / FAIL / REVIEW`와 JSONL 증거 경로를 남깁니다. 하나라도 `FAIL`이면 탐색 결과가 `FAIL`입니다. 모든 후보가 `PASS`여도 발견하지 못한 경로가 있을 수 있으므로 서비스 전체 판정은 `REVIEW`입니다.

## 실행 예시

로그인된 실습 계정이 필요하면 `--auth-cookie-prompt`에서 Cookie 값을 숨김 입력합니다. 명령에는 실제 URL을 작은따옴표로 감싸 넣습니다. `--allow-linked-path`는 실제로 반복 조회해도 상태가 바뀌지 않는 정확한 경로만 지정합니다.

시드 URL의 일반 검색 파라미터는 원본 값을 보존하지 않고 독립적으로 프로브합니다. 상세 링크에서 발견한 레코드 키는 기존 값을 보존합니다. 시드 URL 자체가 레코드 키를 포함하고 기존 값을 유지해야 한다면 `--preserve-seed-parameter NAME`을 명시합니다.

아래 코드 블록의 `/Users/kevin/...` 경로와 `lab.eqst.co.kr` 호스트는 예시입니다. 실제 환경의 경로와 승인된 대상으로 바꿔 실행합니다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/explore_xss_url.py \
  --seed-url 'https://lab.eqst.co.kr:8083/exam17/noticelist.php?pageIndex=1&sorting=BOARD_ID&sortingAd=DESC&startDt=&endDt=&searchType=all&keyword=a' \
  --parameter keyword \
  --allow-linked-path /exam17/noticeview.php \
  --repeat-safe \
  --auth-cookie-prompt \
  --max-candidates 8 \
  --auto-static-recovery
```

브라우저가 정적 파일을 차단하면 `--browser-asset-paths-file`, `--browser-versioned-font-path`, `--browser-external-static-origin` 옵션으로 **정확한** 파일이나 출처만 추가합니다. 요청은 최대 후보 수와 후보당 3회 정적 파일 복구 시도로 제한합니다. 동적 경로나 상태 변경 GET은 자동으로 확장하지 않습니다.

`--payload-portfolio expanded --max-probes all`로 구문을 깊게 시험할 수 있습니다. 예산은 세 가지입니다.

`--probe-request-budget`(기본 64)은 후보 전체의 실행 구문 전송 횟수를 제한합니다.

`--network-request-budget`(기본 256)은 하네스 HTTP 호출과 브라우저 라우트가 허용한 기준·마커·보정·프로브 GET, 탐색·새로고침·자산 요청을 전송 전에 계수합니다. 브라우저 라우트는 Playwright가 브라우저 요청을 가로채 허용·차단·기록하는 지점입니다. 정책에 막혀 전송되지 않은 요청과 예산 시작 전의 로그인 프록시 트래픽은 포함되지 않습니다. Playwright 라우트가 모든 리다이렉트 단계를 관찰한다고 보장할 수 없으므로 이 수치는 전송 총량의 절대 상한을 뜻하지 않습니다.

`--time-budget-seconds`(기본 600)는 인증 준비 뒤부터 새 구문 시험을 시작할 수 있는 시간 제한이며 이미 진행 중인 관찰을 강제로 끊지 않습니다.

후보 수가 예산보다 많거나 첫 단계 중 시간이 만료되면 뒤 후보는 미점검으로 남습니다. 사용량과 남은 범위는 `untested_candidates`, `budget_stop_reason`, `network_requests_used`, `network_requests_by_source`에서 확인합니다.

## 결과 읽는 법

- 후보 판정 요약(`candidate_verdict`): 이번에 실제로 점검한 후보들의 요약입니다. `PASS`도 이 후보들에만 해당합니다.
- 탐색 전체 결론(`campaign_verdict`): `FAIL` 증거가 있으면 `FAIL`, 그렇지 않으면 `REVIEW`입니다.
- 서비스 전체 탐색 여부(`service_coverage_complete: false`): 모든 서비스 경로와 입력을 탐색했다는 주장은 하지 않습니다.
- 후보 상한 도달(`candidate_limit_reached`): 제한이나 surface map 출력 상한으로 미점검 후보가 남았는지 표시합니다.
- 후보 목록(`candidates[]`): 후보별 대상, 파라미터, 판정, 이유, 증거 파일을 제공합니다.
- 단계 기록(`candidates[].phase_history`): 1차 탐색과 심화 실행 각각의 판정·요청 수·증거 경로를 보존합니다. 첫 구문의 `PASS`만으로 심화 구문의 결과를 `PASS`로 합치지 않습니다.

`--goal-path /exam18/location.php`를 지정하면 확인된 XSS 뒤 같은 출처의 정확한 경로 이동을 별도로 관찰합니다. `goal_navigation.status`는 `candidate_verdict`와 분리합니다. 목표 화면 본문과 플래그는 수집하지 않습니다.

이번 기능의 실행 확인은 무해한 브라우저 변수 프로브를 사용합니다. 무해한 브라우저 변수 프로브는 네트워크나 쿠키를 건드리지 않고 페이지 안의 고유 변수만 바꿔 실행을 확인하는 프로브입니다. 플래그 획득, 쿠키 접근·전송, 세션 탈취 시도는 포함하지 않습니다.
