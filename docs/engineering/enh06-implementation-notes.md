# ENH-06 라운드 체크포인트·충돌 복구 구현 기록

작성 일시: 2026-12-12 10:57 KST (UTC+09:00)

[RFC 5판](enh06-sqlite-checkpoint-rfc.md)(설계 승인)을 `ctype-lab/enh06-sqlite-checkpoints`
브랜치(기준 `main` `60bccb7`)에 구현한 기록이다. 구현자는 Opus 5.5 워커다.
**독립 구현 검토는 아직 받지 않았다.** 설계 승인만으로 구현을 검토 완료로 표시하지 않는다.

## 1. 정보 흐름

| 무엇 | 생성자 | 기록 위치 | 조회·검증자 |
|---|---|---|---|
| 라운드 저장소 | `CheckpointWriter`(엔진 루프 상단, 매니저가 생성) | `<run_dir>/private/run_checkpoint.sqlite3` (0600, 디렉터리 0700) | 복구 사전 점검(`engine/recovery.py`)이 비공개 임시 사본으로만 읽는다 |
| 닫힘 증인 `checkpoint_closed{reason}` | 작성기 `finish_close` | 공개 아카이브 `run.sqlite3`의 `public_events` | 사전 점검 5.4 행 7, UI·감사 |
| 복구 증인 `run_recovered` | `RunManager._admit`(한 아카이브 트랜잭션) | `public_events` | 두 번째 복구 거부(행 8) |
| 작성기 잠금 `.run.lock` | `RunManager.start_run`(`run_lock.acquire_new`) | 실행 디렉터리 | 복구(`acquire_existing`), UI 생존 확인 |
| 유효 설정 다이제스트 | 진입점(`run_plan.run_experiment`) | 저장소 `checkpoint_meta.effective_sha256` | 복구 시 같은 설정으로 다시 렌더링한 바이트의 다이제스트와 비교(행 15) |
| 비공개 로그 | 작성기 | `private/checkpoint.log` (닫힘 사유·shadow 결과만, 값 없음) | 운영자 |

## 2. 구현 범위

- 저장소·작성기·증명·닫힘 절차: `run_checkpoint.py`, 경로 신뢰 `private_files.py`, 잠금
  `run_lock.py`. 늦은 비밀은 `TransactionStore.set_run_secret_observer`로 받는다(잠금 해제 후 전달).
- 엔진(`runtime.py`): 호출 지점 1·2(루프 반복의 첫 문장, H6 `refresh_release`는 존재할 때만),
  3(`_execute_round_intents` 상단 디스패치 기록), 4(루프 종료 직후 `loop_exit` 닫힘), 루프 종료
  확인(`COMPLETED`인 실행만 `checkpoint_close_unrecorded`로 취소), 복구 분기(J-5 순서).
- 참여자·검증기: `engine/checkpoint.py`(상태 분류 표, 꼬리 표, 5.4 행 4–17), 사전 점검
  `engine/recovery.py`, 승인·재개 `RunManager.recover_run`/`recovery_preflight`.
- 진입점: `run-plan run <config> --resume-run RUN_ID [--resume-check]`, 서버
  `GET /runs/{id}/recovery`, `POST /runs/{id}/recover`(`/resume`은 일시정지 의미 유지).

## 3. RFC와 다르게 한 부분

1. **저장소 생성 시점.** `start_run`이 아니라 `_execute_run`에서 엔진 팩토리 직후 만든다. 저장소가
   엔진의 capability digest와 assurance policy를 묶어야 하기 때문이다. 잠금은 RFC대로 `run.sqlite3`
   생성 전에 잡는다.
2. **증명의 경로 마스킹.** `sanitize_output_text(text, redact_paths=False)`를 쓴다. 워커 산출물의
   `log_path`가 호스트 경로라서 기본값이면 모든 커밋이 `unproven_text`로 닫힌다. 경로는 비밀이 아니고,
   비밀 창 검사는 그대로 적용된다.
3. **유효 설정 로더.** 기록을 다시 읽어 설정을 복원하는 로더 대신, 같은 설정·플래그·환경으로 기록을
   다시 렌더링해 그 다이제스트를 비교한다. 무엇이든 달라지면 `checkpoint_spec_mismatch`(RFC가 정한
   안전한 실패)다.
4. **서버 복구.** 서버는 작업(job)에서 스펙을 다시 만드는 경로가 아직 없어 바인딩을 넘기지 않는다.
   그래서 서버 실행에는 저장소가 없고(`unbound_source`), 두 경로는 코드만 답한다. CLI 실행은
   `cli_run_read_only`(행 1), 행 2–14를 통과한 서버 실행은 `recovery_config_unavailable`이다.
   서버에서의 승인(POST 성공)은 구현하지 않았다.
5. **Iter43 C 단계 부재.** `discovery_release`·`refresh_release`는 존재할 때만 호출한다. 현재
   `main`에는 없으므로 해당 상태는 정지 상태로 본다. AT-25는 검증하지 않았다.
6. **`_run_lifecycle` 시그니처 유지.** 기존 테스트가 위치 인자로 대체하므로 바꾸지 않았다. 바인딩은
   `RunManager.bind_recovery(run_id, digest)`로 넘기고, 복구는 `_recover_lifecycle`을 쓴다.
   `run_plan._acquire_run_lock`은 더 이상 `run_experiment`가 부르지 않는다(매니저가 소유).
7. **첫 커밋 전에 이미 실패한 실행.** 루프 전에 정산 결정이 정해진 실행(예: 모델 교환 캡처 실패)은
   첫 커밋이 비정지 상태를 거부해 `checkpoint_closed{state_not_quiescent}`를 남기고 저장소를 지운다.
   안전하지만 증인 사유가 실제 원인을 가린다(개선 제안 6.2).

## 4. 검증

환경: Linux, Python(uv 잠금), 스크립트 모델만 사용. 실제 제공자·대상은 호출하지 않았다.

| 명령 | 결과 |
|---|---|
| `uv run --locked pytest -q tests/test_enh06_checkpoint_contract.py tests/test_enh06_recovery.py tests/test_enh06_entry_points.py tests/test_run_secret_coverage.py tests/test_run_secret_coverage_rule.py` | 전부 통과 |
| `uv run --locked ruff check` (변경·신규 파일) | 새 지적 없음. `run_plan.py` 3건, `ui_jobs.py`의 기존 지적은 `HEAD`에도 있다 |
| 관련 기존 테스트 파일 60개를 파일별로 실행 | 회귀 없음. 실패 5건(`test_bola_coverage_ledger`, `test_checklist_pdf_wiring`, `test_claude_cli_provider`, `test_experiment::test_private_sqlmap_reaches_only_sqli_proof_worker`, `test_planner_terminal_boundaries` 2건)은 `HEAD` 내보내기에서도 같게 실패한다 |

`test_enh06_recovery.py`의 충돌 픽스처는 자식 프로세스를 실제 SIGKILL로 죽인다(라운드 2 진행 중).
복구는 새 매니저에서 라운드 3부터 이어 가고, `w2`를 `interrupted`로 기록하며, 두 번째 복구를
거부한다. 거부 행마다 실행 디렉터리의 모든 파일 바이트가 그대로인지 비교한다.

### AT 대응

| 검증함 | 일부만 | 검증하지 않음 |
|---|---|---|
| AT-02, 05, 06, 07, 11, 17, 24, 27, 29, 30, 32 | AT-03(라운드·일시정지 시간), 09(아카이브 접두부 불변), 13(`resumed` 공백), 16, 19(CLI 거부·점검만), 20, 21, 22 | AT-01, 04, 08, 10, 12, 14, 15, 18, 23, 25, 26(shadow 모드는 작성기에만 있고 배선 안 함), 28, 31 |

## 5. 남은 일

- 서버 복구 승인 경로와 서버 실행의 바인딩(작업 스냅샷에서 스펙 재구성).
- `ui_jobs`의 생존 판정을 모든 출처로 확장(현재는 CLI 출처만 `.run.lock`을 본다).
- 위 표의 미검증 AT, 특히 AT-01(같은 판정), AT-12(lineage 거부 행), AT-18(저장소 충돌 일관성),
  AT-26(shadow 모드 배선과 N1 측정).
- 독립 구현 검토(설계와 구현을 따로 평가).

## 6. 개선 제안

1. `ExplorationEngine.run`은 루프 전 지역 변수 58개를 가진 함수다. AT-17 조사가 이를 기계적으로
   지키지만, 루프 상태를 데이터 클래스로 묶으면 내보내기·복원이 이름 목록 대신 필드가 된다.
2. 첫 커밋 전에 이미 정해진 종료(`final_status`가 기본값이 아님)는 커밋 대신 `loop_exit`로 닫는 편이
   증인 사유를 정확하게 남긴다.
3. 서버 `_start_job`은 스펙 구성, 키 해석, 예약 기록을 한 함수에서 한다. "준비"와 "시작"을 나누면
   복구가 같은 준비 단계를 재사용할 수 있다.
4. `_RunAccumulator`의 비공개 컬렉션을 참여자가 밖에서 바꾼다(J-2 때문). 누적기에 내보내기·복원
   메서드를 두는 소유권 조정을 다음 계약 변경에서 검토할 만하다.
