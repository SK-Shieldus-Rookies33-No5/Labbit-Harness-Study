---
name: file-download-prove
description: Verify an authorized file-download path traversal candidate from an observed attachment using the repository's bounded candidate finder, planner, and verifier.
---

# 파일 다운로드 경로 변형 검증

작업에 지정된 호스트, 계정, 승인된 요청 범위만 사용한다. 이 스킬은 실제로 관찰한 첨부파일 다운로드를 기준으로 제한된 경로 변형을 검사한다. 파일 선택자 이름이나 URL을 추측하지 않는다.

## 실행 순서

큰 JavaScript 번들이나 긴 HTML에서 URL 구성이나 경로를 찾을 때는 `http_extract`의 `part=body`로 처음부터 순서대로 읽지 말고 `part=search`(부분 문자열, 필요하면 `regex=true`)로 검색해 일치 위치와 앞뒤 문맥을 확인한 뒤 필요한 구간만 읽는다.

1. 앞선 작업의 페이지·API 증거를 이 워커에서 다시 수집하고 `file_download_discover_urls`에 그 HTTP ID와 출처를 전달해 완전한 URL 후보를 찾는다. 이 도구는 URL을 추측하거나 요청하지 않으며, 후보가 없는 경우 관찰한 JavaScript의 실제 URL 구성 또는 브라우저 네트워크 요청을 확인하고 발견 실패를 기록한다. 인증이 필요하면 앞선 인증 작업이 반환한 `auth_context_id`를 전달받는다. 관찰한 URL을 정상 `http_request` GET으로 요청해 다운로드 응답과 같은 워커의 HTTP 트랜잭션 ID를 확보한다. GET의 반복 안전성과 요청 승인을 먼저 확인한다.
2. `file_download_find_candidates`에 그 ID를 전달한다. 도구가 반환한 실제 URL의 입력 위치 중 파일명 형태의 값을 우선 검토한다. `equivalent_surface_already_verified`가 반환되면 같은 다운로드 형태의 전체 시험을 반복하지 않고, 이 첨부파일은 별도 판정 없이 추가 관찰 사례로만 기록한다. 후보가 없거나 다운로드가 확인되지 않으면 추측한 경로나 파라미터로 진행하지 않고 미확인 이유를 남긴다.
3. 선택한 `baseline_transaction_id`와 `mutation_location`, `parameter` 또는 `path_segment_index`를 `file_download_plan`에 전달한다. 실험에 `file_download` 대상이 설정되었다면 도구가 제한된 시험값을 생성하므로 `probe_values`를 지정하지 않는다. 설정이 없다면 관찰한 파일 값에서 파생된 허용 범위의 변형만 사용한다. 계획 도구 자체는 HTTP 요청을 보내지 않는다.
4. 계획이 제시한 정상 요청 → 모든 시험 요청 → 정상 복원 요청을 같은 워커에서 순서대로 실행한다. 앞의 시험 응답이 400·404여도 다음 요청을 건너뛰지 않는다. `required_http_evidence_count`는 최초 관찰 GET까지 포함한 필요 증거 수다. 모든 요청에서 동일한 인증 문맥을 사용하고, 계획에 없는 URL을 요청하지 않는다. 차단·실패한 호출도 누락하지 말고 기록한다.
5. `file_download_verify`에 최초 관찰 다운로드와 계획 실행 중 성공한 관련 HTTP 트랜잭션 ID를 수집 순서대로 전달한다. `incomplete_download_plan` 오류는 판정이 아니며, 빠진 단계를 임의로 덧붙여 순서를 꾸미지 않는다. 다른 워커에서 정상 다운로드부터 새로 수집하고 전체 계획을 재실행한다. 검증기가 결과를 직접 기록하므로 같은 건에 `report_finding`을 다시 호출하지 않는다.

운영자가 제어 파일과 정상·차단 마커를 지정한 `TraversalCase`를 별도로 제공한 작업은 관찰 URL 후보 탐색 대신 `file_download_plan`을 인자 없이 호출한다. 반환된 요청만 실행한 뒤 같은 워커의 HTTP ID를 `file_download_verify`에 전달한다. 이 절차는 운영자가 제공한 제어 파일의 범위에만 적용한다.

## 판정과 기록

- `FAIL`은 설정된 대상 파일의 내용 마커가 시험 응답에 나타나고 정상·복원 응답에는 없다는 검증기 근거가 있을 때만 해당한다. 응답 코드, 크기, 파일명만으로 정보 노출을 단정하지 않는다.
- `REVIEW`는 다운로드·선택자·완전한 요청 순서·인증 문맥·본문 증거가 부족하거나 서로 맞지 않을 때 해당한다. `PASS`는 검증기가 명시적으로 지원한 범위에서만 쓴다.
- 실행한 요청과 실행하지 못한 후보를 구분하고, HTTP 트랜잭션 ID, 요청·응답 차이, 차단 사유와 검증기 판정을 요약한다. 민감한 파일 내용, 자격 증명, 토큰을 보고서나 요약에 복사하지 않는다.
