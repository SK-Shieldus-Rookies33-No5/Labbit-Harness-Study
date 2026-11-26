# XSS 점검에서 프록시로 PHPSESSID 전달

수정 일시: 2026-11-26 10:40 KST (UTC+09:00)

기본 모델 교환 기록과 호환되지 않는 예제 명령이 있다. `model_exchange_capture_failed`는 대상 점검 결과가 아니다. [해당 예제와 중단 시점](../../README.md#xss-url-점검-선택)을 먼저 확인한다.

기존 로그인 브라우저가 **정확한 점검 GET**을 Harness의 로컬 프록시로 보내면,
프록시는 그 요청의 `PHPSESSID` 하나를 실행 중 메모리의 `AuthContextStore`에
등록한다. XSS 도구에는 쿠키 원문 대신 `auth_context_id`만 전달한다.

## URL 하나로 실행하기

전체 URL에 점검할 쿼리 파라미터가 있다면 다음 명령 하나로 시작할 수 있다.
URL은 Markdown 링크 문법 없이 작은따옴표로 감싼 실제 주소를 입력한다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/check_xss_auto.py \
  'https://approved.example.test/search?keyword=test'
```

CLI에서 반복 GET이 상태를 바꾸지 않는지 확인하면 전용 브라우저가 열린다.
그 브라우저에서 직접 로그인하고 점검 URL이 보이는지 확인한 뒤 터미널에서
Enter를 누른다. CLI가 같은 브라우저 세션의 `PHPSESSID` **하나만** 로컬
프록시로 캡처하여 XSS 탐색기에 전달한다. 프록시와 임시 CA는 CLI가 전용
브라우저에 자동 설정하고 종료할 때 정리한다. 기존 Chrome 프로필의 쿠키를
읽거나 OS 전체 프록시 설정을 변경하지 않는다.
HTTPS 캡처에는 짧게 실행되는 별도 브라우저를 사용한다. 그 브라우저만
프록시의 임시 인증서를 허용하며, 프록시는 대상 서버의 인증서를 검증한다.
Python 기본 CA가 비어 있으면 프록시는 `certifi`의 공개 CA 번들로 대상
서버 인증서를 검증한다.

기본적으로 **입력한 URL의 쿼리 파라미터 최대 8개**를 순서대로 점검한다.
같은 출처의 다른 GET 경로도 점검하려면 `--allow-linked-path /exact/path`를
명시해야 한다. 저장 동작이 있는 GET에는 이 CLI를 사용하지 않는다.
로그인 완료 확인과 쿠키 획득만으로 계정 권한이 검증되는 것은 아니며,
각 결과의 `PASS`는 실제로 점검한 입력 지점과 표시 경로에만 적용된다.

## 실행 순서

1. 전용 테스트 브라우저 프로필에서 먼저 대상 서비스에 로그인한다. 캡처
   프록시는 로그인 POST를 허용하지 않는다.
2. 아래 명령을 실행한다. `--capture-auth-marker`에는 **로그인 후 HTML
   응답에만 나타나는 비밀이 아닌 문구**를 지정한다. JavaScript로 나중에
   생성되는 문구는 사용할 수 없다.
3. 터미널에 표시된 `127.0.0.1` 프록시 주소와 임시 CA 파일을 해당
   브라우저 프로필의 HTTP/HTTPS 프록시 및 인증서 신뢰 설정에 적용한다.
   제공한 URL을 정확히 한 번 방문한다. 프록시는 해당 호스트와 경로만
   허용하며, 일치하는 URL의 `200` HTML 응답과 지정 문구를 확인한다.
4. 캡처가 끝나면 프록시가 종료되고 XSS 점검이 시작된다. 브라우저의 프록시
   및 임시 CA 신뢰 설정을 제거한다.

반사형/DOM 점검:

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

상태 변경 GET을 사용하는 저장형 점검은 **쓰기 전에** 조회 URL에서
쿠키를 캡처한다. 기존의 `--allow-one-write`와 `--repeat-safe-display`는
계속 필요하다.

```bash
PYTHONPATH=src .venv/bin/python examples/check_xss_stored_get.py \
  --write-url 'https://approved.example.test/memo?memo=hello' \
  --parameter memo --read-url 'https://approved.example.test/memo' \
  --allow-one-write --repeat-safe-display \
  --capture-phpsessid-proxy --capture-auth-marker '로그아웃'
```

## 판정 및 데이터 범위

- 쿠키와 로그인 후 HTML 문구를 관찰해도 계정의 역할이나 권한까지 확인한
  것은 아니다. `PASS`는 실행된 입력 지점·렌더링 경로에만 적용한다.
- 캡처용 트래픽 저장소는 메모리 SQLite이며, 저장 전에 `Cookie` 값이
  마스킹된다. 쿠키 원문은 CLI 출력·도구 인자·JSON/Markdown 보고서에
  넣지 않는다.
- 요청의 `Cookie` 헤더만으로 원래 쿠키의 `Path` 속성을 알 수 없다.
  인증 컨텍스트는 같은 출처에만 적용되고, XSS 점검의 허용 경로는
  `PolicyConfig` 및 탐색 CLI의 `--allow-linked-path`로 제한된다.
- 정확한 URL, `200` HTML, 마커, `PHPSESSID` 중 하나라도 없으면 캡처가
  제한 시간 내에 끝나지 않는다. 이 경우 임의로 익명 점검을 이어가지 않는다.
