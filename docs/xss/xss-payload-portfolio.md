# XSS 실행 확인 구문 포트폴리오

사용자가 제공한 667줄의 구문을 검토해 자동 실행에 적합한 변형만 `payload_portfolio.py`에 반영했다. 원문은 출처와 라이선스가 확인되지 않아 로컬 참고 자료로만 보관하며 저장소에 게시하지 않는다. 스캐너도 원문을 읽거나 실행하지 않는다.

## 자동 점검 범위

`core`는 기존 1~3개 구문을 유지한다. `expanded`는 HTML 본문·따옴표 속성·DOM 삽입 문맥에 따라 `<script>`, `<img onerror>`, `<svg onload>`, `<audio onerror>`, `<video onerror>`, `<iframe onload>`의 공백·대소문자·속성 표기 변형을 추가한다. 모든 구문은 `alert`나 외부 전송 대신 실행별 고유 `window.__xss_probe…=1` 신호를 사용한다.

구문 목록은 최대 16개다. DOM 삽입에서는 `<script>`를 후보로 넣지 않고, 로컬 `innerHTML` 시험에서 실행되지 않은 SVG 변형도 확장 목록에서 제외한다. 자동 저장형 GET은 별도 쓰기·복구 절차가 필요하므로 확장 목록을 적용하지 않는다. 클릭·포커스가 필요한 `<a>` 구문은 브라우저 동작 및 증거 관찰 기능이 준비되기 전까지 자동 실행하지 않는다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'https://example.invalid/search?q=hello' \
  --parameter q --mode reflected --repeat-safe \
  --payload-portfolio expanded --max-probes 16
```

`check_xss_auto.py`와 `explore_xss_url.py`도 같은 옵션을 받는다. 여러 후보를 점검할 때 `max-candidates × max-probes`는 64 이하로 제한한다. `max-probes`는 상한이며 한 구문에서 브라우저 실행이 확인되면 해당 입력의 추가 구문 시도는 종료한다. 결과의 `probe_attempts`와 `attempted_template_ids`에 실제 시도 순서가 남는다.

## 검증 범위

로컬 네트워크 차단 Chromium 문서에서 HTML 본문 16종, 따옴표 속성 16종, DOM `innerHTML` 삽입 7종의 고유 실행 신호를 확인했다. 로컬 HTTP fixture에서는 처음 세 구문을 이스케이프하고 네 번째 구문만 허용했을 때 Harness가 다음 구문으로 넘어가 `XSS_BROWSER_EXECUTION`을 기록했다. 실제 서비스에서의 필터 우회나 목표 달성은 별도 증거가 있어야 한다.
