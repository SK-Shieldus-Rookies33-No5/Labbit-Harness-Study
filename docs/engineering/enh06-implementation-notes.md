# ENH-06 라운드 체크포인트·충돌 복구 구현 기록

작성 일시: 2026-12-12 10:57 KST (UTC+09:00)
수정 일시: 2026-12-12 12:25 KST (UTC+09:00)

[RFC 5판](enh06-sqlite-checkpoint-rfc.md)(설계 승인)을 `ctype-lab/enh06-sqlite-checkpoints`
브랜치에 구현한 기록이다. Claude Opus 5.5의 독립 구현 검토(`60bccb7..17adcd1`)에서
비밀 재증명 누락과 Iter43 C 연동 누락으로 병합이 보류됐다. `main` `047dd01`로 리베이스한 뒤
재등장한 텍스트는 변경 행과 디스패치마다 다시 증명하고(`9367d21`), 발견 기록은 J-4~J-6에 따라
내보내고 복원한다(`3a4a506`). 복구 파일 검사, 닫기 시도 집계와 디스패치 기록기 수명도
수정했다(`94621f1`). **수정본의 독립 구현 재검토는 아직 받지 않았다.**

## 1. 정보 흐름

| 무엇 | 생성자 | 기록 위치 | 조회·검증자 |
|---|---|---|---|
| 라운드 저장소 | `CheckpointWriter`(엔진 루프 상단, 매니저가 생성) | `<run_dir>/private/run_checkpoint.sqlite3` (0600, 디렉터리 0700) | 복구 사전 점검(`engine/recovery.py`)이 비공개 임시 사본으로만 읽는다 |
| 닫힘 증인 `checkpoint_closed{reason}` | 작성기 `finish_close` | 공개 아카이브 `run.sqlite3`의 `public_events` | 사전 점검 5.4 행 7, UI·감사 |
| 복구 증인 `run_recovered` | `RunManager._admit`(한 아카이브 트랜잭션) | `public_events` | 두 번째 복구 거부(행 8) |
| 작성기 잠금 `.run.lock` | `RunManager.start_run`(`run_lock.acquire_new`) | 실행 디렉터리 | 복구(`acquire_existing`), UI 생존 확인 |
| 유효 설정 다이제스트 | 진입점(`run_plan.run_experiment`, UI `UiJobService._start_job`) | 저장소 `checkpoint_meta.effective_sha256` | 복구 시 같은 설정으로 다시 렌더링한 바이트의 다이제스트와 비교(행 15) |
| 비공개 로그 | 작성기 | `private/checkpoint.log` (닫힘 사유·shadow 결과만, 값 없음) | 운영자 |

## 2. 구현 범위

- 저장소·작성기·증명·닫힘 절차: `run_checkpoint.py`, 경로 신뢰 `private_files.py`, 잠금
  `run_lock.py`. 늦은 비밀은 `TransactionStore.set_run_secret_observer`로 받는다(잠금 해제 후 전달).
- 엔진(`runtime.py`): 호출 지점 1·2(루프 반복의 첫 문장, H6 `refresh_release` 후 커밋),
  3(`_execute_round_intents` 상단 디스패치 기록), 4(루프 종료 직후 `loop_exit` 닫힘), 루프 종료
  확인(`COMPLETED`인 실행만 `checkpoint_close_unrecorded`로 취소), 복구 분기(J-5 순서).
- 참여자·검증기: `engine/checkpoint.py`(상태 분류 표, 꼬리 표, 5.4 행 4–17), 사전 점검
  `engine/recovery.py`, 승인·재개 `RunManager.recover_run`/`recovery_preflight`.
- 진입점: `run-plan run <config> --resume-run RUN_ID [--resume-check]`, UI 작업 서버와
  `server/api.py`의 `GET /runs/{id}/recovery`, `POST /runs/{id}/recover`(`/resume`은 일시정지
  의미 유지).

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
4. **서버 복구 — 해소.** 이전에는 UI 서버가 바인딩을 넘기지 않아 서버 실행에 저장소가 없었고
   두 경로는 코드만 답했다. 이제 다음과 같이 동작한다.
   - **바인딩.** `UiJobService._prepare_run`(시작 준비를 분리한 함수)이 `experiment.effective.json`
     바이트를 만들고, `_start_job`이 그 바이트를 쓴 뒤 `RunManager.bind_recovery`로 다이제스트를
     넘긴다. UI 실행도 `.run.lock`을 잡고 `private/run_checkpoint.sqlite3`에 라운드를 커밋한다.
     일회용 UI 키와 다른 비밀은 기록에 들어가지 않는다(키는 모델 입력에만 해석된다).
   - **로더.** 복구는 기록을 경계 있는 no-follow 리더(`_read_bounded_sidecar`)로 읽고,
     `_config_from_effective_record`가 기록에서 설정을 복원한다(파생 키 제거, `config` 출처
     provider 경로만 되돌림, `env` 출처는 현재 환경). 같은 `_prepare_run`으로 기록을 다시 렌더링해
     **읽은 바이트와 같아야** 하며, 그 다이제스트와 재구성한 스펙의 형태·기준 다이제스트를 저장소가
     비교한다. 키는 현재 프로세스(환경 변수, 캐시된 카탈로그 키)에서만 온다. CLI의 3번(작업 파일을
     다시 렌더링)과 달리 UI는 RFC 3.6대로 기록에서 복원한다.
   - **실패 시.** 기록이 없거나 읽을 수 없거나(심볼릭 링크 포함) 다시 렌더링한 바이트와 다르면 행 15
     `checkpoint_spec_mismatch`, provider·키·오라클·XSS 관찰기 준비가 실패하면
     `recovery_config_unavailable`이다. 두 경우 모두 실패하는 바인딩을 사전 점검에 넘겨 행 2–14가
     먼저 판정한다.
   - **승인 단계.** 단계 0은 소유자 기록(없으면 404, 다른 소유자는 403)과 CLI 실행 거부
     (`cli_run_read_only`)다. 이 서비스의 매니저가 아직 실행 중이면 `run_active`다. GET은 운영자
     승인을 묻지 않고 `describe_engine`까지 평가한 뒤 하네스를 닫는다. POST는 시작과 같이 승인을
     다시 묻고 `RunManager.recover_run`에 위임한다. 성공은 202와 스냅샷, 거부는 409와 5.4 코드이며
     거부는 서비스 상태 DB의 `start_audit`에 `recovery_refused`로 남는다.
   - **`server/api.py`.** `LocalRunServer(recovery_loader=...)`가 `(spec, effective_sha256)`을
     돌려주면 같은 두 경로가 `recovery_preflight`/`recover_run`을 부른다. 로더가 없는 서버는 손으로
     만든 스펙만 받으므로(저장소 없음) 모르는 실행은 404, 이 매니저가 가진 실행은 `run_active`다.
     POST는 `/pause`·`/resume`·`/cancel`과 같은 교차 사이트 검사를 거친다.
   - **RFC와 남은 차이.** provider 준비 실패는 행 15의 비교보다 먼저 `recovery_config_unavailable`로
     답한다(행 17이 행 15보다 앞선다). 사전 점검의 임시 디렉터리는 RFC가 정한 서비스 상태 디렉터리가
     아니라 시스템 임시 디렉터리다(실행 디렉터리 밖이라는 조건은 지킨다).
5. **Iter43 C 연동 완료.** 보류된 ID가 있거나 공개가 중단되면 커밋을 거부한다. 공개 상태 중
   `withdrawals`만 저장한다. 복구 시 첫 스냅샷 전에 복원한 모든 발견 ID를 보류한다.
6. **`_run_lifecycle` 시그니처 유지.** 기존 테스트가 위치 인자로 대체하므로 바꾸지 않았다. 바인딩은
   `RunManager.bind_recovery(run_id, digest)`로 넘기고, 복구는 `_recover_lifecycle`을 쓴다.
   `run_plan._acquire_run_lock`은 더 이상 `run_experiment`가 부르지 않는다(매니저가 소유).
7. **첫 커밋 전에 이미 실패한 실행.** 루프 전에 정산 결정이 정해진 실행(예: 모델 교환 캡처 실패)은
   첫 커밋이 비정지 상태를 거부해 `checkpoint_closed{state_not_quiescent}`를 남기고 저장소를 지운다.
   안전하지만 증인 사유가 실제 원인을 가린다(개선 제안 6.2).

## 4. 검증

Linux, Python 3.12.14, `UV_OFFLINE=1`, 코드 기준 `94621f1`. 스크립트 모델만 사용했다.
실제 제공자·대상은 호출하지 않았다.

```sh
uv run --locked pytest \
  tests/test_enh06_checkpoint_contract.py \
  tests/test_enh06_recovery.py \
  tests/test_enh06_entry_points.py \
  tests/test_recovery_discovery_handoff.py \
  tests/test_discovery_release.py \
  tests/test_run_secret_coverage.py \
  tests/test_run_secret_coverage_rule.py \
  tests/test_auth_context_handoff*.py \
  tests/test_manager_operations.py \
  tests/test_run_pause_resume.py \
  tests/test_ui_cli_runs.py \
  tests/test_ui_cli_run_liveness.py \
  tests/test_run_api_inventory.py --tb=short -ra
uv run --locked ruff check $(git diff --name-only e8d0f3e 94621f1 -- '*.py')
uv run --locked ruff check $(git diff --name-only 047dd01 94621f1 -- '*.py')
```

테스트 246개가 통과했다. 수정한 Python 파일 7개의 Ruff 지적은 없다. 브랜치 전체에서는
`run_plan.py` 3건, `ui_jobs.py` 47건이 남았다. `047dd01` 두 파일의 규칙별 건수와 같다.

`test_enh06_recovery.py`의 충돌 픽스처는 자식 프로세스를 실제 SIGKILL로 죽인다(라운드 2 진행 중).
복구는 새 매니저에서 라운드 3부터 이어 가고, `w2`를 `interrupted`로 기록하며, 두 번째 복구를
거부한다. 거부 행마다 실행 디렉터리의 모든 파일 바이트가 그대로인지 비교한다.

### AT 대응

| 검증함 | 일부만 | 검증하지 않음 |
|---|---|---|
| AT-05(g'), 06, 08, 11, 17, 24, 25, 27(d5), 30, 32 | AT-02, 03(라운드·일시정지 시간), 05, 07, 09(아카이브 접두부 불변), 13(`resumed` 공백), 16, 19(CLI 거부·점검만), 20, 21, 22, 27, 29 | AT-01, 04, 10, 12, 14, 15, 18, 23, 26, 28, 31 |

- AT-05(g')에서 저장소를 떠난 뒤 비밀로 등록된 문자열은 라운드·디스패치 모두 수정 전에는
  기록됐고 수정 후에는 거부됐다. AT-05(h)와 비공개·임시 파일 전체 검사는 남았다.
- AT-25는 보류·중단 시 저장 거부, 정상 실행과 SQLite 백업 복원의 첫 스냅샷·플래너 요청·워커
  전달값 차이, 복원 후 철회 횟수를 확인한다. 복구 계획은 테스트가 백업에서 직접 구성한다.
- AT-27(d5)는 루프 종료 시 비우기·증인·삭제가 전부 실패하면 합성 전에 취소됨을 확인한다.
  (a)~(c)는 미검증이다. AT-02의 `result_lost`와 단일 요청, AT-07 동시성, AT-21 획득·디스패치
  차단 검사, AT-29의 활성 저널과 `checkpoint_changed` 결함 주입도 남았다.

### 서버 시작 시 실행 상태 조회 (AT-08)

`UiJobService`는 매니저가 없는 UI·CLI 실행의 공개 아카이브와 작성기 잠금을 조회한다. UI 실행의
정산이 없으면 서비스 재시작 후 `terminated`는 `interrupted` / `process_terminated`, 다른
프로세스의 잠금은 `live` / `running`, 잠금이 없는 경우는 `unknown`과 기존 상태로 표시한다.
기존 CLI 실행의 잠금이 없을 때는 종전의 아카이브 갱신 시각 판정을 유지한다.

`main` `59f0afb`에서는 추가한 AT-08 사례 3개가 실패했다. 변경 후에는 세 사례 모두 실행
디렉터리의 경로 목록과 파일 SHA-256이 조회 전후에 일치했다. 비공개 저널의 테스트 데이터도
비교에 포함했다. 아래 회귀 테스트는 Linux, Python 3.12.14, `UV_OFFLINE=1`에서 129개가
통과했다. Ruff는 `main`과 동일한 `ui_jobs.py`의 기존 `E501` 47건을 보고했다.

```sh
uv run --locked pytest tests/test_enh06_checkpoint_contract.py tests/test_enh06_recovery.py \
  tests/test_enh06_entry_points.py tests/test_ui_cli_runs.py tests/test_ui_cli_run_liveness.py \
  tests/test_manager_operations.py --basetemp=.pytest_cache/enh06-verification
uv run --locked ruff check src/base_harness/ui_jobs.py tests/test_ui_cli_run_liveness.py
```

### UI 서버 복구 (3절 4번)

`32a229b`에서는 새 테스트 14개가 모두 실패했다. UI 실행에 저장소가 없어 픽스처의 전제가 깨지고,
응답에 `state`가 없고, `LocalRunServer`에 `recovery_loader`가 없었다. 변경 후에는 모두 통과했다.
충돌 픽스처(`tests/enh06_ui_scenario.py`)는 `UiJobService.start_job`으로 시작한 자식 프로세스를
라운드 2 진행 중 SIGKILL로 죽인다. 복구는 새 서비스에서 라운드 3부터 계획하고 완료되며,
`run_recovered`는 한 번 기록되고 저장소는 지워진다. 실행 중 두 번째 POST는 `run_active`, 완료 뒤
GET·POST는 `run_settled`다. 거부 사례(`run_active`, `run_settled`, `recovery_limit_reached`,
`checkpoint_missing`, 변조·심볼릭 링크·삭제된 기록의 `checkpoint_spec_mismatch`)마다 GET 코드와
POST 코드가 같고, 실행 디렉터리의 모든 파일 모드와 SHA-256이 호출 전후에 같았다. UI 키 문자열은 기록과
실행 디렉터리의 어떤 파일에도 없었다. 기존 `test_enh06_entry_points.py`의 기대값은 응답에 추가된
`state` 필드만 반영했다.

Linux, Python 3.12.14, `UV_OFFLINE=1`, 스크립트 모델만 사용했다. 서버는 테스트 안에서 루프백 임시
포트로만 띄웠다.

```sh
uv run --locked pytest tests/test_enh06_checkpoint_contract.py tests/test_enh06_recovery.py \
  tests/test_enh06_entry_points.py tests/test_ui_cli_runs.py tests/test_ui_cli_run_liveness.py \
  tests/test_manager_operations.py tests/test_ui_recovery.py -n0     # 143 passed
uv run --locked pytest tests/test_ui_*.py tests/test_oracle_ui_jobs.py tests/test_server.py \
  tests/test_run_api_inventory.py tests/test_run_pause_resume.py \
  tests/test_recovery_discovery_handoff.py tests/test_backend_e2e.py \
  tests/test_judge_provider_config.py tests/test_assets_ui.py tests/test_asset_observations.py -n0
  # 565 passed, 4 skipped
uv run --locked ruff check src/base_harness/ui_jobs.py src/base_harness/server/api.py \
  tests/test_ui_recovery.py tests/enh06_ui_scenario.py tests/test_enh06_entry_points.py
```

Ruff는 `ui_jobs.py`의 기존 `E501` 47건만 보고했다(`main`과 같은 건수). 미검증: 실제 provider
키로 시작한 UI 실행의 복구, `config` 출처 provider 파일과 캐시된 카탈로그 키를 쓰는 작업의 복구,
첨부(PDF)가 있는 실행의 복구, 판사(judge)를 켠 실행의 복구 후 게시, 두 POST의 진짜 동시 경합.

## 5. 남은 일

- 위 미검증 항목. 특히 캐시된 카탈로그 키: 복원한 설정의 provider 경로가 절대 경로라서
  `_declared_key_for`의 경로 검사가 키를 주지 않으면 환경 변수 키만 남는다.
- 위 표의 미검증 AT, 특히 AT-01(같은 판정), AT-12(lineage 거부 행), AT-18(저장소 충돌 일관성),
  AT-26(shadow 모드 배선과 N1 측정).
- 수정본 독립 구현 재검토.

## 6. 개선 제안

1. `ExplorationEngine._run_observed`는 루프 전 지역 변수가 많다. AT-17 조사가 이를 기계적으로
   지키지만, 루프 상태를 데이터 클래스로 묶으면 내보내기·복원이 이름 목록 대신 필드가 된다.
2. 첫 커밋 전에 이미 정해진 종료(`final_status`가 기본값이 아님)는 커밋 대신 `loop_exit`로 닫는 편이
   증인 사유를 정확하게 남긴다.
3. 서버 `_start_job`의 준비 단계는 `_prepare_run`으로 나눴다(3절 4번). 그래도 `_prepare_run` 자체가
   300줄이 넘는다. provider 키 해석, 자격 증명 범위 필터, 스펙 메타데이터 구성을 각각 함수로 빼면
   복구와 시작의 차이(승인 질문 여부, 첨부 검증)가 인자 하나로 드러난다.
4. `_RunAccumulator`의 비공개 컬렉션을 참여자가 밖에서 바꾼다(J-2 때문). 누적기에 내보내기·복원
   메서드를 두는 소유권 조정을 다음 계약 변경에서 검토할 만하다.
5. UI 실행 디렉터리는 판사가 꺼져 있으면 `0o777`(umask 적용)로 만든다. umask가 그룹 쓰기를
   허용하면(예: `002`) 경로 신뢰 검사가 실패해 그 실행에는 저장소가 없다(`path_untrusted`). CLI처럼
   항상 `0o700`으로 만들지 결정이 필요하다.
6. 유효 설정 기록은 출력 디렉터리와 작업 파일의 절대 경로를 담는다. 상태·출력 디렉터리를 옮기면 기록을
   다시 렌더링한 바이트가 달라져 복구가 `checkpoint_spec_mismatch`로 거부된다(안전한 실패). 옮길
   수 있어야 한다면 기록의 경로를 루트 기준 상대 경로로 바꾸는 계약 변경이 필요하다.
