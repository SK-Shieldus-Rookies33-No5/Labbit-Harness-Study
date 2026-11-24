# 공개 보고서 정정·응답 경계: 독립 재검토 인계
작성 일시: 2026-11-24 17:49 KST (UTC+09:00)

**상태:** Astra가 Claude의 `REVISE` 항목을 수정했다. 동일한 14건을 먼저 재현한 뒤, 고정한 작업 트리에서 **272건 통과, 2건 선택 제외**를 확인했다. 독립 재검토 결과는 아직 없다.

## 판정 및 공개 계약

- `SettlementStore.correct`는 부모 판정에 필수 미수행 항목이 남아 있으면 `assessment="complete"`를 거부한다. 게시자는 부모 ID가 보고서 head의 판정과 맞는지, 보고서 자체에 `required_work_unfinished`가 남아 있지 않은지도 확인한다. 최초 보고서가 아직 없으면 정정하지 않는다. 이 경우 정정 행, 현재 판정 포인터, 리비전 head가 모두 그대로다. 최초 문서 게시 후에는 같은 요청을 다시 제출할 수 있다.
- 허용된 정정은 기존 리비전을 보존하면서 한 트랜잭션 안에서 새 판정과 두 형식의 새 리비전을 게시한다. JSON에는 정정의 부모·사유가, Markdown에는 운영자 정정 구역·판정 ID·종료 코드가 표시된다. 헤더의 목표 판정만 바꾸며 증거 표의 동명 행은 수정하지 않는다. 다시 정정하면 이전 정정 구역은 **이전 리비전**에 남고 새 문서에 중복 표시되지 않는다.
- 기본 API 내보내기는 지정된 리비전의 공개 바이트를 검증한 뒤 그대로 반환한다. 사용자 지정 `export_run`이 있으면 실제 산출물의 경로·크기를 검사하고 게시본과 대조한다. 지원 형식, 실행 ID, 공개 정제 결과를 통과하지 못하면 `500 invalid_export`이며 후보 본문은 반환하지 않는다. `TrafficStoreBusy`는 조회 및 게시 경로 모두 `503 traffic_store_busy`와 사유·후속 조치를 반환한다. API가 저장소 소유자를 대신해 롤백 저널을 복구하지 않는다.

## 14개 회귀의 개별 판별

아래 모두 고정 스냅샷에서 통과했다. 1–10은 `tests/test_reporter_workflow.py`, 11은 `tests/test_revision_views.py`, 12–14는 `tests/test_xss_candidate_feedback.py`이다.

| 번호 | 시험 | 원인과 확인한 불변 조건 |
|---|---|---|
| 1 | `test_report_unknown_vulnerability_id_is_bad_request` | 예전에는 빈 이력, 현재는 초기 리비전 0. 잘못된 요청은 400이고 전후 이력 전체가 동일하다. |
| 2 | `test_max_auto_candidates_and_empty_history` | 초기 게시와 후속 보고서 작업을 구분했다. 이력은 `[0]`, 후속 작업 결과는 없음, 첫 후속 게시가 1이다. |
| 3 | `test_concurrent_update_report_revisions_strictly_increase` | `revisions/` 폴더 유무 대신 1·2의 JSON 리비전 번호와 각 Markdown의 실재를 DB에서 확인한다. 기존 순번·중복 근거 검사는 유지했다. |
| 4 | `test_public_outputs_preserve_evidence_and_omit_rejected_quotes` | 테스트가 `audit_fixture` DB에 `run_one` ID를 전달했다. 실제 실행 ID로 같은 공개 증거, 비밀·거절된 인용 누락, 임의 파일 불변을 검증한다. |
| 5 | `test_audit_active_wal_reads_committed_rows_without_mutating_sources` | 별도 `has_traffic` 조회가 원본 SHM의 읽기 표식을 변경했다. 한 번 확보한 트래픽 읽기 스냅샷 안에서 스키마 부재까지 구분한다. 원본 바이트 비교를 유지했다. |
| 6 | `test_custom_export_fails_closed[json]` | 사용자 지정 출력을 건너뛰던 경로를 수정했다. 잘못된 JSON은 500, 비공개 바이트를 반환하지 않는다. |
| 7 | `test_custom_export_fails_closed[markdown]` | 같은 우회로 잘못된 Markdown도 200이었다. 이제 500이며 원본 파일은 변하지 않는다. |
| 8 | `test_audit_zero_bytes_and_rollback_journal` | 게시 경로에 busy 예외 매핑이 없었다. 비어 있지 않은 롤백 저널은 503, 손상 DB는 실패하며 어느 경우에도 잘못된 리비전을 쓰지 않는다. |
| 9 | `test_audit_rechecks_source_after_private_wal_copy` | 원본을 다시 여는 사전 조회를 제거했다. 복사 후 소스 재검사 및 DB/WAL/SHM 바이트 불변을 그대로 검증한다. |
| 10 | `test_audit_expired_private_copy_budget` | 시간 한도 초과 시에도 사전 조회로 SHM이 바뀌었다. 이제 원본 불변·503·임시 사본 정리를 모두 확인한다. |
| 11 | `test_position_selected_rejected_or_left_ambiguous` | 합성 거래를 옛 `traffic.sqlite3`에 쓰고 다른 DB에서 읽었다. `run.sqlite3`에 넣고 중복 문자열의 명시/모호/불일치 위치와 중복 접수 검사를 유지했다. |
| 12 | `test_surface_map_candidates_reach_next_planner_round_and_both_get_checked` | 폐지된 실행 결과의 JSON 파일 경로 대신 현재 게시된 JSON 바이트에서 같은 후보·판정 목록을 비교한다. |
| 13 | `test_candidate_assessment_requires_a_probe_of_the_selected_parameter` (keyword fixture) | 같은 읽기 경로 교체. 기존 FAIL·사유 및 근거 검사는 그대로다. |
| 14 | 같은 시험 (pageIndex fixture) | 같은 읽기 경로 교체. 기존 REVIEW·사유 및 근거 검사는 그대로다. |

추가 시험은 원본을 삭제한 후 복사본을 새 관리자에 마운트해 허용/거절 정정, 최초 바이트, 역사 및 현재 JSON·Markdown, API/라이브러리 조회, 종료 코드를 확인한다. 출력 경계는 올바른 사용자 지정 바이트, 형식은 같지만 미게시 내용이 추가된 바이트, 저장된 비공개 필드/헤더를 각각 검사한다.

**별도: immutable 경쟁 가설.** 기존 스트레스 시험에서 찢어진 행이 실제 관찰된 것은 아니다. 새 시험은 읽기 시작과 종료 사이에 메인 파일이 실제 변경되는 순서를 강제한다. 관리 중인 실행의 아카이브 조회는 SQLite의 일반 읽기 잠금을 사용하고, 종료 사본의 immutable 최적화는 읽기 전후 파일 정체성·크기·ctime을 검사해 변화를 감지하면 결과를 폐기한다. 이는 모든 파일시스템이나 정전 복구를 입증한 결과가 아니다.

## 정확한 시험 대상과 명령

기준 커밋 `32a4655b9bc1401c50db29ba50cc4a7914bc0a79`. 테스트 전 `git ls-files --cached --others --exclude-standard`의 존재하는 391개 파일을 `/tmp/opencode/settlement-rereview-72qsyfcb/tree/`로 복사했다. 별도 프로세스에서 패키지 로드 위치도 이 복사본으로 확인했다. 사용자 작업 트리의 인덱스나 커밋을 변경하지 않았다.

- 파일 매니페스트 SHA-256: `42794e90e69b69be050547f99c1251d677b25af8509b2f549eea14b19ee5b91f`. 파일명 바이트순, 행은 `git-mode + 공백 + 파일 SHA-256 + 두 공백 + 상대경로 + LF`.
- 동결 사본 전체와 HEAD 사이 `git diff --cached --no-ext-diff --binary HEAD` SHA-256: `dd18b5642140580b82fd7e49bcfd244f4a57acd0b3e10034485414081a18efa1`. 임시 인덱스·객체 디렉터리에서 새 파일까지 포함했다. 이 문서는 시험 후에 추가했으므로 해당 해시에 없다.
- 매니페스트, 전체 diff, `triage.xml`, `compat.xml`은 위 `tree/`의 상위 임시 디렉터리에 있다. diff에는 기존 미커밋 사용자 작업도 포함되므로 외부로 배포하지 않는다.

```sh
# tree/에서 기존 가상환경 python 사용; 자식 프로세스도 사본의 src를 우선한다.
export PYTHONPATH="$PWD/src:$PWD"
python -m pytest tests/test_reporter_workflow.py tests/test_revision_views.py::test_position_selected_rejected_or_left_ambiguous tests/test_xss_candidate_feedback.py tests/test_objective_settlement.py tests/test_portable_run.py --tb=short --junitxml=../triage.xml
# 90 passed (6.52s)
python -m pytest tests/test_run_db_cli.py tests/test_time_budgets.py tests/test_manager_operations.py tests/test_architecture.py tests/test_planner_defects.py tests/test_reporter.py tests/test_evidence_output_boundaries.py -k 'not http_result' --tb=short --junitxml=../compat.xml
# 182 passed, 2 deselected (3.69s)
```

대상이나 프록시를 실행하지 않았다. API 경계 시험은 로컬 제어 서비스와 합성 레코드만 사용했다. 전체 시험 모음, 앞선 검토의 HTTP 대상 기반 백엔드 3건, 백업 4 GiB/60초 한도 및 정전은 이번 범위에서 재검증하지 않았다. 동시 진행 중인 `capture_graph` 구현의 동작을 검토하거나 수정하지 않았다.
