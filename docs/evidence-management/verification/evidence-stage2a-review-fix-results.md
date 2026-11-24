# 저장 증거 2A 재검증 결과

작성 일시: 2026-11-23 11:46 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

감사 읽기에서 안정된 사본을 얻지 못하면 API는 `503 traffic_store_busy`, 보고서는 `storage=busy`와 `coverage=not_searched`를 반환한다. 지원 스키마가 있고 행이 없는 저장소는 정확히 0건이다. 기존 0바이트 파일·손상 데이터·지원하지 않는 스키마는 `500 traffic_store_unreadable`이다.

## 검증한 계약

| 리뷰 항목 | 조건과 관찰값 |
| --- | --- |
| D1·G2 | 별도 프로세스가 SQLite에 연속 커밋하는 동안 사본 복사와 실제 커밋을 겹치게 했다. 조회는 2초 이내 503으로 끝났고 임시 파일은 0개였다. writer 종료 후 정확한 커밋 수와 검색 결과가 일치했다. 열린 writer의 안정된 WAL도 200으로 조회되었고, 원본 DB·WAL·SHM의 바이트 보존을 별도 사례로 확인했다. 체크포인트가 조회 도중 완료된 경우에도 503을 검증했다. |
| D1 시간 상한 | 최대 5회 시도하고, 1초 단조 시계 예산 안에서 최대 10·20·40·80ms씩 대기한다. 1MiB 단위로 최초 크기까지만 복사한다. 합성 시계로 복사 기한을 소진했을 때 추가 대기 없이 503, 원본 바이트 일치, 임시 디렉터리 0개였다. |
| D2·D3·G4 | 미구성, 유효한 빈 DB, 0바이트 파일, 손상 DB를 분리했다. 0바이트와 손상은 500, 미구성은 200·미지의 전체 수, 빈 DB는 200·0건이었다. 명시 바인딩에서는 미구성·손상·경합 사유와 저장 상태를 각각 검증했다. |
| D4·G1·G3 | 35건 중 10건 페이지의 SQL `scanned`는 10이었다. 같은 DB의 두 run에서 다른 run의 행을 고정 순번 앞뒤에 넣고 SQL 전체 수, 텍스트 5,000행 끝의 다음 행 존재 여부, 실행별 고정 순번을 검증했다. 고정 순번을 지원하지 않는 매니저는 501을 반환했다. |
| G5 | 자동 검색 2,000행 불일치는 `no_evidence/complete`, 2,001번째에만 있는 근거는 `no_evidence/scan_limited`였다. 마지막 허용 행에 근거가 있는 대조군도 통과했다. 응답 없는 거래 3건은 별도로 집계했다. |
| G6 | DELETE 저널 모드에서 수정 페이지가 디스크에 기록된 직후 자식 프로세스를 종료해 hot journal을 만들었다. API와 보고서 조회 뒤 DB·저널 바이트가 일치했다. 이후 별도 SQLite 클라이언트가 롤백한 데이터를 검증하고 200 조회가 재개됨을 확인했다. |
| G7 | 실행별 순번을 읽은 직후 writer가 새 거래를 커밋했다. 같은 리비전에서 이전 거래의 명시 바인딩은 승인되고 새 거래의 명시 바인딩은 거절되었다. 내장 읽기 트랜잭션이 자동 검색과 명시 조회의 시점을 공유한다. |

## 스냅샷과 실행 명령

작업 디렉터리는 `base-harness/`, HEAD는 `0969ad7cd4965416cb0d8c7b6bcd46ff2ebda810`이었다. Linux, Python 3.12.14, SQLite 3.53.1을 사용했다. 임시 합성 DB와 루프백 API로 시험했다.

| KST (2026-11-23) | 대상 | 결과 |
| --- | --- | --- |
| 11:39:52 | 수정 전 작업 트리 `git diff --binary` SHA-256 | `c11b7c1cc7fa2fb323b1dbce897511c8473441e75e8355703c6305f49cfabe76` |
| 11:41 | 수정 전 reporter_workflow·traffic·server 세 파일 `--collect-only` | 57건 수집 |
| 11:42:21 | 초기 계약 시험 `-k 'zero_bytes or checkpoint_during or two_run_shared'` | 1 통과, 2 실패. rollback journal을 읽어 200을 반환하고 체크포인트 경합을 500으로 반환했다. 이후 journal fixture를 실제 crash journal로 강화했다. |
| 11:45:13–11:45:20 | 아래 7개 파일, 최종 실행 직전 tracked diff SHA-256 `6189fecf3b01acbc5ba34a92844e95f00b1db54acb369d1cea5f882c11fda078` | **118 통과, 0 실패**, 6.35초 |
| 11:45:20–11:45:22 | 그중 2A 집중 선택 | **11 통과, 0 실패**, 29 deselected, 2.29초 |
| 11:45 | Ruff, diff 공백 검사, 패치 역방향 적용 가능성 검사 | 모두 통과 |

```bash
.venv/bin/python -m pytest -o addopts='' --collect-only -q tests/{test_reporter_workflow,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py
.venv/bin/python -m pytest -o addopts='' -q tests/{test_reporter_workflow,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py
.venv/bin/python -m pytest -o addopts='' -q tests/test_reporter_workflow.py -k 'audit or last_allowed'
.venv/bin/ruff check src/base_harness/{traffic/store.py,errors.py,app.py,server/api.py,report/reporter.py} tests/test_reporter_workflow.py
git diff --check
git apply -R --check docs/evidence-management/patches/evidence-stage2a-review-fix.patch
```

2A 시작 시점의 파일 사본을 기준으로 만든 [이번 수정의 diff](../patches/evidence-stage2a-review-fix.patch) SHA-256은 `b7c5139cc6b719722769566ad3a39d7529fd8651cf5d31beef72a73716968d49`다. `git diff --binary`는 추적 파일만 포함하고, 이번 수정 패치는 당시 미추적이었던 로드맵의 변경분도 포함한다. 패치에 포함된 파일은 다음과 같다.

- `docs/evidence-management/evidence-improvement-roadmap.md`
- `docs/api/reporter.md`
- `docs/api/server.md`
- `src/base_harness/app.py`
- `src/base_harness/errors.py`
- `src/base_harness/report/reporter.py`
- `src/base_harness/server/api.py`
- `src/base_harness/traffic/store.py`
- `tests/test_reporter_workflow.py`

## 잔여 위험과 검증 범위

포화 쓰기나 느린 저장 장치에서 안정된 사본을 확보하려면 후속 조회가 필요할 수 있다. 복사 예산은 청크 사이에서 확인하므로 운영체제 파일 I/O 호출 하나가 장시간 멈추는 상황의 벽시계 지연까지 강제로 중단하지는 못한다. 내용이 남은 rollback journal은 보수적으로 busy 처리한다. PERSIST 방식의 남은 비활성 저널도 여기에 포함된다. SQLite 복구는 저장소 소유자가 수행한다.

이번 2A 범위의 미해결 인수 기준은 없다. 전체 suite와 1단계 독립 재검토는 이번 실행 집합에 포함되지 않았다. 기존 리뷰의 178건 집합 및 전체 suite 수치는 이전 작업 트리의 기록이다.

<details>
<summary>최종 실행에서 수집된 118개 pytest node ID</summary>

```text
tests/test_reporter_workflow.py::test_per_vulnerability_search_via_manager_and_http
tests/test_reporter_workflow.py::test_report_workflow_end_to_end_over_http
tests/test_reporter_workflow.py::test_cross_run_transaction_from_second_run_rejected
tests/test_reporter_workflow.py::test_report_payload_validation[payload0]
tests/test_reporter_workflow.py::test_report_payload_validation[payload1]
tests/test_reporter_workflow.py::test_report_payload_validation[payload2]
tests/test_reporter_workflow.py::test_report_payload_validation[payload3]
tests/test_reporter_workflow.py::test_report_payload_validation[payload4]
tests/test_reporter_workflow.py::test_report_payload_validation[payload5]
tests/test_reporter_workflow.py::test_report_payload_validation[payload6]
tests/test_reporter_workflow.py::test_report_payload_validation[payload7]
tests/test_reporter_workflow.py::test_report_payload_validation[payload8]
tests/test_reporter_workflow.py::test_report_payload_validation[payload9]
tests/test_reporter_workflow.py::test_report_payload_validation[payload10]
tests/test_reporter_workflow.py::test_report_payload_validation[payload11]
tests/test_reporter_workflow.py::test_report_unknown_vulnerability_id_is_bad_request
tests/test_reporter_workflow.py::test_max_auto_candidates_and_empty_history
tests/test_reporter_workflow.py::test_concurrent_update_report_revisions_strictly_increase
tests/test_reporter_workflow.py::test_concurrent_report_posts_each_carry_their_own_revision
tests/test_reporter_workflow.py::test_concurrent_revalidate_posts_each_carry_their_own_revision
tests/test_reporter_workflow.py::test_manager_without_operation_methods_reports_revision_unavailable
tests/test_reporter_workflow.py::test_public_outputs_preserve_evidence_and_omit_rejected_quotes
tests/test_reporter_workflow.py::test_legacy_zip_download_checks_disk_members_and_preserves_source
tests/test_reporter_workflow.py::test_audit_search_boundaries_and_readonly_snapshot
tests/test_reporter_workflow.py::test_audit_sql_pages_and_report_candidate_metadata
tests/test_reporter_workflow.py::test_missing_empty_corrupt_and_response_only_audit_states
tests/test_reporter_workflow.py::test_audit_active_wal_reads_committed_rows_without_mutating_sources
tests/test_reporter_workflow.py::test_report_last_allowed_row_is_inspected
tests/test_reporter_workflow.py::test_custom_export_fails_closed[csv-private_column\ncanary-custom-csv\n]
tests/test_reporter_workflow.py::test_custom_export_fails_closed[json-{"run_id":"run_one","schema_version":"custom","private":"canary-custom-json"}]
tests/test_reporter_workflow.py::test_custom_export_fails_closed[markdown-# private format\ncanary-custom-markdown]
tests/test_reporter_workflow.py::test_custom_export_fails_closed[evidence_zip-not a zip: canary-custom-archive]
tests/test_reporter_workflow.py::test_public_archive_member_bytes_match_clean_source
tests/test_reporter_workflow.py::test_export_rejects_symlinked_parent_inside_run
tests/test_reporter_workflow.py::test_audit_two_run_shared_database_scope
tests/test_reporter_workflow.py::test_audit_zero_bytes_and_rollback_journal
tests/test_reporter_workflow.py::test_audit_checkpoint_during_immutable_read
tests/test_reporter_workflow.py::test_audit_saturated_writer_and_private_copy_cleanup
tests/test_reporter_workflow.py::test_audit_explicit_binding_shares_automatic_snapshot
tests/test_reporter_workflow.py::test_audit_expired_private_copy_budget
tests/test_traffic.py::test_schema_creation_restart_retrieval_and_version_checks
tests/test_traffic.py::test_schema_mismatch_or_corrupt_table_raises_traffic_schema_error[<lambda>0]
tests/test_traffic.py::test_schema_mismatch_or_corrupt_table_raises_traffic_schema_error[<lambda>1]
tests/test_traffic.py::test_schema_mismatch_or_corrupt_table_raises_traffic_schema_error[<lambda>2]
tests/test_traffic.py::test_schema_mismatch_or_corrupt_table_raises_traffic_schema_error[<lambda>3]
tests/test_traffic.py::test_corrupt_non_sqlite_file_raises_traffic_schema_error
tests/test_traffic.py::test_redaction_before_persistence_removes_all_url_header_and_body_secrets
tests/test_traffic.py::test_body_bounding_truncates_utf8_safely_before_persistence
tests/test_traffic.py::test_scoped_bounded_search_isolation_and_immutability
tests/test_traffic.py::test_atomic_uniqueness_and_get_semantics
tests/test_traffic.py::test_concurrent_append_and_search_thread_safety
tests/test_traffic.py::test_transaction_store_backwards_compat_and_durable_bind_worker
tests/test_traffic.py::test_traffic_and_redaction_respect_architecture_boundaries
tests/test_reporter.py::test_search_durable_traffic_after_worker_discard_and_bind_immutable_snapshots
tests/test_reporter.py::test_cross_run_and_cross_worker_isolation_rejected
tests/test_reporter.py::test_invalid_target_pointer_and_quote_rejected
tests/test_reporter.py::test_secret_redaction_and_atomic_revision_history_retention
tests/test_reporter.py::test_auto_discover_scoped_binding_without_explicit_specs
tests/test_reporter.py::test_concrete_traffic_store_and_bound_transaction_store_end_to_end
tests/test_reporter.py::test_report_history_run_id_validation_query_masking_and_concurrent_revisions
tests/test_reporter.py::test_revision_markdown_embeds_bound_stored_http_below_verdict
tests/test_reporter.py::test_multi_vulnerability_each_searches_own_scope_and_no_hit
tests/test_reporter.py::test_auto_discovery_disabled_without_candidates_is_no_evidence
tests/test_reporter.py::test_all_candidates_rejected_is_rejected_with_reason_codes
tests/test_reporter.py::test_vulnerability_ids_selects_subset_and_rejects_unknown
tests/test_reporter.py::test_max_auto_candidates_truncation_and_validation
tests/test_reporter.py::test_repeated_invocation_is_already_bound_without_duplicates
tests/test_reporter.py::test_mapping_bindings_validated
tests/test_reporter.py::test_history_round_trip_and_old_history_compat
tests/test_reporter.py::test_new_revision_keeps_legacy_history_artifact_paths
tests/test_reporter.py::test_snapshot_id_collision_is_avoided
tests/test_reporter.py::test_bindings_for_unselected_known_vulnerability_raise
tests/test_reporter.py::test_auto_discovery_uses_bounded_single_pass_store_scan
tests/test_reporter.py::test_revision_report_exposes_objective_outcome_and_synthesis
tests/test_manager_operations.py::test_updates_serialized_and_reflected_in_snapshots_events
tests/test_manager_operations.py::test_identity_change_rejected_and_cleanup_on_failure
tests/test_manager_operations.py::test_active_run_cannot_update_and_cleanup_precedes_wait
tests/test_manager_operations.py::test_operation_methods_return_result_and_own_revision
tests/test_manager_operations.py::test_revision_result_is_unwrapped_recorded_and_summarised_in_event
tests/test_manager_operations.py::test_unsupported_callback_return_and_missing_history_callback
tests/test_manager_operations.py::test_search_traffic_by_vulnerability_derives_scope
tests/test_exports.py::test_initial_engine_markdown_shows_bound_http_below_verdict
tests/test_exports.py::test_engine_markdown_escapes_binary_controls_in_http_evidence
tests/test_exports.py::test_exporter_protocol_formats_and_structured_result
tests/test_exports.py::test_csv_formula_injection_defense_and_redaction
tests/test_exports.py::test_evidence_zip_deterministic_structure_redaction_and_safe_member_names
tests/test_exports.py::test_path_defense_cross_run_isolation_and_atomic_write
tests/test_exports.py::test_revision_seam_and_run_manager_integration
tests/test_server.py::test_server_full_lifecycle_events_artifacts_and_exports
tests/test_server.py::test_sse_streaming_cursor_resume_terminal_finish_timeout_and_disconnect_cleanup
tests/test_server.py::test_cancel_via_http_and_concurrent_run_isolation
tests/test_server.py::test_negative_requests_bounds_loopback_and_path_defense
tests/test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds
tests/test_server.py::test_ownership_and_shutdown_semantics
tests/test_server.py::test_traffic_report_and_revalidation_endpoints
tests/test_server.py::test_shutdown_aborts_partial_request_and_joins_handler_threads
tests/test_server.py::test_sse_continuous_backlog_respects_absolute_stream_deadline
tests/test_server.py::test_http_constraints_accept_time_fields_and_planner_caps_strictly
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[model]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[tools]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[policy]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[audit]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[report]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[loop]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[safety]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[planner]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[engine]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[traffic]
tests/test_architecture.py::test_module_depends_only_on_shared_contracts[server]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[config]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[deadline]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[errors]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[prompts]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[protocols]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[redaction]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[types]
tests/test_architecture.py::test_shared_contracts_do_not_depend_on_modules[worker_profiles]
tests/test_architecture.py::test_only_config_reads_environment
```

</details>
