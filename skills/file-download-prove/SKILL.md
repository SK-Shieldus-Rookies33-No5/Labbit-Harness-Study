---
name: file-download-prove
description: Verify an assigned file-download path traversal candidate from an observed attachment using the repository's bounded candidate finder, planner, and verifier.
---

# 파일 다운로드 경로 변형 검증

지정된 호스트·계정·승인된 요청 범위에서, 실제로 관찰한 첨부파일 다운로드를 기준으로 제한된 경로 변형을 검사한다. 파일 선택자 이름이나 URL은 추측하지 않는다. 큰 JavaScript·HTML에서 URL 구성을 찾을 때는 `http_extract`의 `part=search`(부분 문자열, 필요하면 `regex=true`)로 위치를 찾아 필요한 구간만 읽는다.

1. **관찰**: 앞선 작업의 페이지·API 증거를 이 워커에서 다시 수집하고 `file_download_discover_urls`에 그 HTTP ID와 출처를 넘겨 완전한 URL 후보를 찾는다(도구는 추측하거나 요청하지 않는다). 후보가 없으면 관찰한 JavaScript의 실제 URL 구성이나 브라우저 네트워크 요청을 확인하고 발견 실패를 기록한다. 인증이 필요하면 로그인하지 말고 `auth_context_handoff`의 `action="ensure"`에 출처와 플래너가 알려 준 계정 라벨을 넘겨 `auth_context_id`를 얻는다. 리스가 만료됐으면 호스트가 신원 확인 GET을 한 번 보내 게시까지 마친다(`state="revalidated"`). `ensure`가 없으면 `auth_context_handoff`의 `action="acquire"`로 얻고, 리스 만료로 거부되면 `revalidate`→신원 확인 GET→`publish` 순서로 한다. 거부 문구가 알려 준 상태(대기 중, 무효화, 알 수 없는 계정)를 그대로 미확인 사유로 기록한다. GET의 반복 안전성과 승인을 확인한 뒤 관찰한 URL을 `http_request` GET으로 받아 같은 워커의 다운로드 트랜잭션 ID를 확보한다.
2. **후보**: `file_download_find_candidates`에 그 ID를 넘기고, 반환된 입력 위치 중 파일명 형태의 값을 우선한다. `equivalent_surface_already_verified`가 반환되면 전체 시험을 반복하지 않고 별도 판정 없는 추가 관찰 사례로만 기록한다. 후보나 다운로드가 확인되지 않으면 추측으로 진행하지 않고 미확인 이유를 남긴다.
3. **계획**: `file_download_plan`에 `baseline_transaction_id`, `mutation_location`, `parameter` 또는 `path_segment_index`를 넘긴다(도구는 요청을 보내지 않는다). 실험에 `file_download` 대상이 설정돼 있으면 도구가 시험값을 만들므로 `probe_values`를 지정하지 않고, 설정이 없으면 관찰한 파일 값에서 파생된 허용 범위의 변형만 쓴다.
4. **실행**: 정상 요청 → 모든 시험 요청 → 정상 복원 요청을 같은 워커·같은 인증 문맥으로 순서대로 보낸다. 앞의 시험 응답이 400·404여도 다음 요청을 건너뛰지 않는다. 계획에 없는 URL은 요청하지 않고, 차단·실패한 호출도 기록한다. `required_http_evidence_count`는 최초 관찰 GET까지 포함한 필요 증거 수다.
5. **검증**: `file_download_verify`에 최초 관찰 다운로드와 성공한 관련 HTTP 트랜잭션 ID를 수집 순서대로 넘긴다. 검증기가 결과를 직접 기록하므로 `report_finding`을 다시 호출하지 않는다. `incomplete_download_plan` 오류는 판정이 아니다. 빠진 단계를 덧붙여 순서를 꾸미지 말고, 다른 워커가 정상 다운로드부터 전체 계획을 다시 실행해야 한다.

**한 번 호출 경로(`file_download_verify_flow`가 도구 목록에 있을 때 권장)**: 1·2단계 뒤 3~5단계 대신 `file_download_verify_flow`를 한 번 호출한다. 인자는 `file_download_plan`과 같다(`baseline_transaction_id`, `mutation_location`, `parameter` 또는 `path_segment_index`, 대상 미설정 시에만 `probe_values`). 호스트가 계획한 GET을 이 워커의 `http_request`와 같은 범위·승인·인증 문맥으로 순서대로 직접 보내고(GET마다 승인 1회 소비), `file_download_verify`와 같은 검증기로 판정을 기록한다. 판정·URL·시험 요청 ID는 넘기지 않는다. 이 경로와 `file_download_plan`→`http_request`→`file_download_verify` 경로를 한 워커에서 섞지 않는다. 다운로드 엔드포인트에 관찰 GET 외 시도가 이미 있거나 다른 계획·기록된 판정이 있으면 아무것도 보내지 않고 거부한다. `incomplete_download_plan`은 판정이 아니며 기록도 없다(승인 부족 등). 충분한 승인을 가진 새 워커가 처음부터 다시 실행해야 한다.

운영자가 제어 파일과 정상·차단 마커를 지정한 `TraversalCase`를 제공한 작업은 후보 탐색 대신 `file_download_plan`을 인자 없이 호출하고, 반환된 요청만 실행한 뒤 같은 워커의 HTTP ID를 `file_download_verify`에 넘긴다. 이 절차는 그 제어 파일의 범위에만 적용한다.

## 판정과 기록

- `FAIL`: 설정된 대상 파일의 내용 마커가 시험 응답에 있고 정상·복원 응답에는 없다는 검증기 근거가 있을 때만 해당한다. 응답 코드·크기·파일명만으로 노출을 단정하지 않는다.
- `REVIEW`: 다운로드·선택자·요청 순서·인증 문맥·본문 증거가 부족하거나 서로 맞지 않을 때다. `PASS`는 검증기가 명시적으로 지원한 범위에서만 쓴다.
- 실행한 요청과 실행하지 못한 후보를 구분하고 HTTP 트랜잭션 ID, 요청·응답 차이, 차단 사유, 검증기 판정을 요약한다. 민감한 파일 내용·자격 증명·토큰은 복사하지 않는다.
