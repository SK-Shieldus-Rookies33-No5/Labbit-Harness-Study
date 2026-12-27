# XSS 점검에서 프록시로 PHPSESSID 전달

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 로그인이 필요한 PHP 사이트를 XSS로 점검하려는 운영자를 위한 안내다. 핵심은 이미 로그인한 브라우저 세션의 `PHPSESSID` 하나만 로컬 프록시로 받아 XSS 점검에 넘기고, 기존 Chrome 프로필의 쿠키나 운영체제 전체 프록시 설정은 바꾸지 않는다는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **`PHPSESSID`**: PHP가 로그인 세션을 식별하려고 쓰는 쿠키 이름입니다.
- **로컬 프록시**: 하네스와 같은 컴퓨터에서 돌며 브라우저 요청을 받아 캡처하는 중간 서버입니다.
- **임시 CA**: HTTPS를 가로채 보려고 프록시가 그 자리에서 만든 일회용 인증서와 그 발급 기관입니다.
- **인증 마커**: 로그인 후 HTML 응답에만 나타나는 비밀이 아닌 문구입니다. 로그인이 끝났는지 확인할 때 씁니다.
- **상태 변경 GET**: GET 요청이지만 서버 상태를 바꾸는 동작입니다. 이 CLI는 이런 GET에 쓰지 않습니다.

기본 모델 교환 기록과 호환되지 않는 예제 명령이 있습니다. `model_exchange_capture_failed`는 기본 설정에서 내장 모델 호출을 관측하지 못해 첫 모델 호출 전에 실행이 멈췄다는 사유 코드이며, 대상 점검 결과가 아닙니다. [해당 예제와 중단 시점](../../README.md#xss-url-점검-선택)을 먼저 확인합니다.

기존 로그인 브라우저가 **정확한 점검 GET**을 Harness의 로컬 프록시로 보내면, 프록시는 그 요청의 `PHPSESSID` 하나를 실행 중 메모리의 `AuthContextStore`에 등록합니다. `AuthContextStore`는 인증 쿠키를 메모리에 보관하고 도구에는 식별자만 넘기는 저장소입니다. XSS 도구에는 쿠키 원문 대신 `auth_context_id`만 전달합니다.

## URL 하나로 실행하기

전체 URL에 점검할 쿼리 파라미터가 있다면 다음 명령 하나로 시작할 수 있습니다. 명령에는 실제 주소를 작은따옴표로 감싸 넣습니다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/check_xss_auto.py \
  'https://approved.example.test/search?keyword=test'
```

위 코드 블록의 `/Users/kevin/...` 경로는 예시입니다. 실제 환경의 경로로 바꿔 실행합니다.

CLI에서 반복 GET이 상태를 바꾸지 않는지 확인하면 전용 브라우저가 열립니다. 그 브라우저에서 직접 로그인하고 점검 URL이 보이는지 확인한 뒤 터미널에서 Enter를 누릅니다. 그러면 CLI가 같은 브라우저 세션의 `PHPSESSID` **하나만** 로컬 프록시로 캡처해 XSS 탐색기에 전달합니다.

프록시와 임시 CA는 CLI가 전용 브라우저에 자동 설정하고 종료할 때 정리합니다. 기존 Chrome 프로필의 쿠키를 읽거나 OS 전체 프록시 설정을 변경하지 않습니다.

HTTPS 캡처에는 짧게 실행되는 별도 브라우저를 사용합니다. 그 브라우저만 프록시의 임시 인증서를 허용하며, 프록시는 대상 서버의 인증서를 검증합니다. Python 기본 CA가 비어 있으면 프록시는 `certifi`의 공개 CA 번들로 대상 서버 인증서를 검증합니다.

기본적으로 입력한 URL의 쿼리 파라미터 중 최대 8개 후보를 순서대로 점검합니다. URL에는 최대 12개의 단순하고 비밀이 아닌 쿼리 파라미터가 허용되며, `--max-candidates`의 기본값이 8입니다. 같은 출처의 다른 GET 경로도 점검하려면 `--allow-linked-path /exact/path`를 명시해야 합니다. 상태를 바꾸는 GET에는 이 CLI를 사용하지 않습니다.

로그인 성공과 쿠키를 얻었다고 해서 그 계정의 권한까지 확인된 것은 아닙니다. 각 결과의 `PASS`는 실제로 점검한 입력 지점과 표시 경로(입력값이 사용자 화면에 나타나는 페이지·경로)에만 적용됩니다.

## 실행 순서

이 절차는 브라우저에 프록시와 인증서를 직접 설정하는 수동 흐름입니다. 위 "URL 하나로 실행하기"의 자동 흐름과 구분합니다.

1. 전용 테스트 브라우저 프로필에서 먼저 대상 서비스에 로그인합니다. 캡처 프록시는 로그인 POST를 허용하지 않습니다.
2. 아래 명령을 실행합니다. `--capture-auth-marker`에는 **로그인 후 HTML 응답에만 나타나는 비밀이 아닌 문구**를 지정합니다. JavaScript로 나중에 생성되는 문구는 사용할 수 없습니다.
3. 터미널에 표시된 `127.0.0.1` 프록시 주소와 임시 CA 파일을 해당 브라우저 프로필의 HTTP/HTTPS 프록시 및 인증서 신뢰 설정에 적용합니다. 제공한 URL을 정확히 한 번 방문합니다. 프록시는 해당 호스트와 경로만 허용하며, 정확히 일치하는 URL의 `200` HTML 응답과 지정 문구를 확인합니다.
4. 캡처가 끝나면 프록시가 종료되고 XSS 점검이 시작됩니다. 브라우저의 프록시 및 임시 CA 신뢰 설정을 제거합니다.

반사형은 요청 값이 응답 HTML에 실려 돌아올 때, DOM형은 페이지 JavaScript가 응답 문자열을 DOM에 넣을 때 실행되는 유형입니다. 반사형/DOM 점검:

```bash
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'https://approved.example.test/search?keyword=test' \
  --parameter keyword --mode reflected --repeat-safe \
  --capture-phpsessid-proxy --capture-auth-marker '로그아웃' \
  --capture-timeout 300
```

연결된 입력 지점 탐색:

```bash
PYTHONPATH=src .venv/bin/python examples/explore_xss_url.py \
  --seed-url 'https://approved.example.test/notices?keyword=test' \
  --parameter keyword --repeat-safe \
  --allow-linked-path /noticeview \
  --capture-phpsessid-proxy --capture-auth-marker '로그아웃' \
  --capture-timeout 300
```

저장형 XSS는 서버가 입력값을 저장한 뒤 그 값을 보여 주는 화면에서 스크립트가 실행되는 유형입니다. 상태 변경 GET을 사용하는 저장형 점검은 **쓰기 전에** 조회 URL에서 쿠키를 캡처합니다. 기존의 `--allow-one-write`와 `--repeat-safe-display`는 계속 필요합니다.

```bash
PYTHONPATH=src .venv/bin/python examples/check_xss_stored_get.py \
  --write-url 'https://approved.example.test/memo?memo=hello' \
  --parameter memo --read-url 'https://approved.example.test/memo' \
  --allow-one-write --repeat-safe-display \
  --capture-phpsessid-proxy --capture-auth-marker '로그아웃'
```

## 판정 및 데이터 범위

- 쿠키와 로그인 후 HTML 문구를 관찰해도 계정의 역할이나 권한까지 확인한 것은 아닙니다. `PASS`는 실행된 입력 지점·렌더링 경로에만 적용합니다.
- 캡처용 트래픽 저장소는 메모리 SQLite이며, 저장 전에 `Cookie` 값이 마스킹됩니다. 쿠키 원문은 CLI 출력·도구 인자·JSON/Markdown 보고서에 넣지 않습니다.
- 요청의 `Cookie` 헤더만으로 원래 쿠키의 `Path` 속성(어느 경로까지 전송되는지)을 알 수 없습니다. 그래서 인증 컨텍스트는 같은 출처에만 적용합니다. XSS 점검의 허용 경로는 `PolicyConfig`와 탐색 CLI의 `--allow-linked-path`로 제한됩니다.
- 정확한 URL, `200` HTML, `--capture-auth-marker`로 지정한 마커, `PHPSESSID` 중 하나라도 없으면 캡처가 제한 시간 내에 끝나지 않습니다. 이 경우 임의로 익명 점검을 이어 가지 않습니다.
