# XSS 점검 도구 업그레이드

이번 변경은 후보 수집부터 증거 판정까지의 흐름을 강화한다. 후보, 계획, HTTP 반사와 실제 브라우저 실행은 서로 다른 단계다. 기본 점검은 대상에 정해진 범위와 요청 예산을 적용하고, 상태 변경은 정확한 대상과 횟수에 대한 승인 기록을 요구한다.

| 단계 | 새 기능 | 출력의 의미 |
| --- | --- | --- |
| 후보 정리 | `xss_surface_map` | 저장된 HTTP/HTML·JS 단서를 합쳐 입력 후보와 근거 ID를 정리한다. 우선순위 점수는 조사 순서이며 취약점 확률이 아니다. |
| 프로브 계획 | `xss_probe_plan` | 반사 문맥에 맞는 제한된 프로브를 제안한다. 저장형 `GET`은 반복 안전한 조회 경로와 별도 쓰기 대상을 요구하고 계획만 반환한다. |
| 브라우저 점검 | `xss_browser_probe`, `xss_browser_observe_stored_generic` | 실제 표시 경로에서 DOM 생성·고유 변수 변경·새로고침 재현을 관찰한다. 차단된 하위 요청은 오류로 기록한다. |
| 재관찰 | `examples/reobserve_xss_stored_get.py` | 저장된 baseline/write/read를 이용해 브라우저 관찰과 verifier만 다시 실행한다. 원본 대상 출처와 반복 조회의 안전성을 별도로 확인해야 한다. |
| 판정 | 저장형·반사형·DOM형 verifier의 공통 브라우저 신호 규칙 | 같은 입력·표시 경로의 `PASS`/`FAIL`만 내고, 증거 누락·충돌은 `REVIEW`로 둔다. |
| 보고서 | `write_scan_report`의 XSS 증거 연결 | Tool 호출, 승인, HTTP 원본, 브라우저 기록을 다시 대조한다. 연결이 끊기면 `REVIEW`로 내린다. |
| 운영 지표 | `examples/summarize_xss_performance.py` | HTTP 요청량, 브라우저 실패, 근거가 연결된 판정, REVIEW 사유를 집계한다. 정밀도·재현율은 사람 판정 데이터가 있어야 계산한다. |

`cve_applicability`는 별도의 오프라인 CVE 후보 분류 Tool이다. 제품·버전·필수 기능·인증 조건을 입력받아 적용 가능성을 검토하지만 취약점 `FAIL`이나 exploit 성공을 출력하지 않는다. advisory URL은 자동 조회·검증하지 않으므로 원문과 환경 조건을 사람이 확인해야 한다.

## 판정 경계

구체적인 PASS/FAIL/REVIEW 조건은 [XSS 판정 근거 기준](xss-verdict-criteria.md)을 따른다. `PASS`는 테스트한 입력값·경로·관찰 시간에 한정된다. `FAIL`은 같은 실행의 브라우저 실행 신호와 HTTP 원본이 연결될 때만 유지된다. `REVIEW`에는 부족한 증거와 사유 코드를 남긴다.

## 저장형 GET 재관찰 예시

기존 실행에서 브라우저 요청 차단으로 `REVIEW`가 된 경우에만, 저장된 실행 폴더의 원본 HTTP 기록을 다시 사용한다. 이 명령에는 쓰기 Tool이 등록되지 않지만, 조회 `GET` 자체의 부작용은 도구가 입증하지 않는다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/reobserve_xss_stored_get.py \
  --run-dir work/xss-stored-get-checks/실행폴더 \
  --expected-origin 'http://example.invalid:8080' \
  --repeat-safe-display \
  --browser-asset-path /static/app.css
```

`실행폴더`, 출처, 자산 경로는 본인 실습의 실제 값으로 바꾼다. 추가 자산은 정적 파일 확장자를 가진 정확한 경로만 허용한다. 브라우저가 필요한 경로를 차단하거나 관찰이 끝나지 않으면 결과는 `REVIEW`로 남긴다.
