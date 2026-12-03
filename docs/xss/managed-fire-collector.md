# 관리형 XSS 발화 수집기 사용법
작성 일시: 2026-12-03 09:27 KST (UTC+09:00)
수정 일시: 2026-12-03 09:37 KST (UTC+09:00)

관리형 프로브는 워커가 발급하고, 대상 브라우저에서 JavaScript가 실행되면 별도 수집기가 발화 이벤트를 받는다. 워커가 직접 제어한 브라우저의 기존 XSS 검증 판정과 외부 브라우저가 자체 보고한 콜백은 증거 종류가 다르다.

## 로컬 실행

수집기·워커·작업 UI 서버는 **같은 SQLite 파일**을 사용해야 한다. 각 프로세스의 작업 디렉터리가 다르면 `LABBIT_XSS_FIRE_DB`에 절대 경로를 지정한다.

```powershell
$env:LABBIT_XSS_FIRE_DB = "runs/xss-fires.sqlite3"
$env:LABBIT_XSS_FIRE_PUBLIC_BASE_URL = "http://127.0.0.1:8787"
& .\.venv\Scripts\python.exe -m base_harness.xss_fire.collector --host 127.0.0.1 --port 8787 --db $env:LABBIT_XSS_FIRE_DB --public-base-url $env:LABBIT_XSS_FIRE_PUBLIC_BASE_URL
```

다른 터미널에서 같은 두 환경 변수를 설정한 뒤 평소처럼 작업 서버와 UI를 시작한다. 대상 페이지를 여는 브라우저가 수집기 주소에 접근할 수 있어야 콜백이 도착한다. 원격 브라우저를 점검할 때는 수집기를 HTTPS 역방향 프록시 뒤에 두고 `LABBIT_XSS_FIRE_PUBLIC_BASE_URL`에 그 공개 HTTPS origin을 지정한다. 하네스의 조회 API와 UI는 로컬에 둔다.

`remote_ip`는 수집기가 직접 연결에서 관측한 IP다. 역방향 프록시가 루프백에서 접속한다면 기본값은 프록시 IP다. 실제 클라이언트 IP를 기록하려면 프록시가 기존 `X-Forwarded-For` 값을 제거하고 직접 관측한 클라이언트 IP로 새 헤더를 설정하게 한 뒤, 수집기에 `--trusted-proxy 127.0.0.1/32`처럼 **실제 프록시 연결 주소만** 지정한다. 신뢰 프록시를 지정하지 않으면 전달 헤더는 무시된다.

## 워커와 결과 화면의 역할

1. XSS 워커는 관찰된 입력 후보에 대해 `xss_fire_issue`로 고유 프로브를 발급한다. 발급만으로 대상에 요청이 전송되거나 XSS가 증명되지는 않는다.
2. 워커는 기존 HTTP 도구와 승인 범위로 페이로드를 전송한다. `xss_fire_bind`는 실제 캡처한 같은 워커의 요청에서 선택 필드에 고유 ID가 있는지 확인하고, 마스킹한 요청 요약을 프로브에 연결한다.
3. 대상 브라우저의 프로브 스크립트는 실행 URI·origin·Referer·User-Agent·시각·iframe 여부를 먼저 보낸다. 이어 브라우저에서 접근 가능한 쿠키, 전체 HTML DOM, 가능한 범위의 전체 화면 이미지를 보낸다. 수집기는 연결 IP와 수신 시각을 자체 기록하고 SQLite에 증거를 gzip 압축해 저장한다.
4. 작업 상세의 **XSS 발화** 탭은 대기 중 프로브와 지연 발화를 모두 조회한다. 입력 요청과 실행 페이지, 캡처 상태, DOM·쿠키 텍스트, 화면 이미지를 확인하고 현재 발화 요약을 내보낼 수 있다. 공유용 JSON·Markdown 보고서의 URL은 경로·쿼리·프래그먼트를 제외한 origin만 남긴다. 원본 DOM·쿠키·이미지는 워커의 LLM 출력이나 일반 공개 보고서에 넣지 않는다.

콜백은 브라우저가 자체 보고한 실행 증거다. 프로브 스크립트의 단순 GET은 발화로 세지 않으며, 콜백이 없다는 이유만으로 안전 판정을 하지 않는다. 페이지 CSP가 수집기 스크립트나 네트워크 요청을 막을 수 있고, 캔버스 캡처는 교차 출처 리소스 등으로 일부가 빠지거나 실패할 수 있다. 수집기는 각 증거의 상태를 따로 기록한다.

## 보존 기간

기본 프로브 유효 기간과 캡처 상한은 수집기 코드에서 제한한다. 오래된 원시 DOM·쿠키·이미지만 지우고 발화 메타데이터를 유지하려면 다음 명령을 실행한다.

```powershell
& .\.venv\Scripts\python.exe -m base_harness.xss_fire.collector --db $env:LABBIT_XSS_FIRE_DB --prune-artifacts --retention-days 30
```

수집기는 활성 SQLite 파일에 `secure_delete`를 적용하고 정리 후 WAL을 비운다. 다른 프로세스가 WAL 정리를 막으면 오류를 반환하므로 나중에 재실행해야 한다. 이미 만든 백업·스냅샷의 바이트까지 삭제하지는 않는다.
