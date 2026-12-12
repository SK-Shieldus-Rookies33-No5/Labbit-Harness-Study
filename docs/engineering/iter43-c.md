# Iter43 단계 C 검증 기록
작성 일시: 2026-12-12 10:55 KST (UTC+09:00)

기준은 단계 0 병합 `e84ea5a`를 포함한 `738e023`이다. [RFC 6판](iter43-rfc.md) 3.3절, 4.1절, 6.2절과
8.5절 J-1~J-8을 구현 범위로, 9절 C-1~C-15·C-17·C-18을 인수 기준으로 삼았다. C-16은 J-7에 따라
ENH-06 R3가 소유한다. 환경은 Linux x86_64, Python 3.12.14, uv 0.13.14, pytest 9.2.0, Ruff 0.17.5다.
실서버, 모델 제공자, 대상은 접촉하지 않았다.

## 누가 무엇을 만들고 누가 읽는가

- **호스트 정책**(`discovery_release.DiscoveryReleasePolicy`)은 애플리케이션이 실행마다 `_RunLineageHost`
  옆에서 만든다. 실행의 `TransactionStore`, 인증 문맥 ID, 알려진 비밀 목록을 읽고 엔진 실행 ID에 묶인다.
  값을 저장하지 않는다. 생성할 때 그 실행의 빈 비밀 색인을 만들어, `index_present`가 거짓이면
  색인이 지워졌다는 뜻이 되게 했다.
- **원장**(`DiscoveryLedger`)은 정책의 일부다. `record_discovery` 핸들러가 호출하고, 워커 요약
  (`app._summarize_worker`)이 워커 종료 시 꺼내 간다. 응답 ID와 저장 레코드가 같은 객체에서 나온다.
- **해제 상태**(`ReleaseController`)는 누산기(`_RunAccumulator.release`)가 소유한다. H1(요약 기록),
  H2(라이브 스냅샷), H3(결과 산출물), H4(라운드 시작), H5(워커 시작 직전), H7(`planner_decision`)과
  봉인에서 갱신한다. H6은 ENH-06의 커밋 호출 자리이며 `export_release_checkpoint`,
  `restore_release_checkpoint`를 제공한다.
- **공개 사본**: 라이브 상태·결과·보고서·결과 산출물은 `release_public_state` 또는
  `withhold_all_discoveries`를 거친다. 비공개 상태와 워커 JSONL, 모델 교환 DB는 바뀌지 않는다.
- **소유자 추적 화면**은 실행의 공개 상태를 읽어 플래너 차례의 결정문을 닫힌 투영으로 바꾼다.

## 실행과 결과

```sh
export UV_OFFLINE=1
uv run --locked pytest -q -o addopts= -p no:cacheprovider \
  tests/test_discovery_release.py tests/test_discovery_planner_request.py \
  tests/test_discovery_publication.py tests/test_discovery_snapshot_order.py \
  tests/test_discoveries.py tests/test_ui_node_trace.py \
  tests/test_planner_round_session.py tests/test_planner_replay_session.py \
  tests/test_planner_round_delta.py tests/test_executor_output_bound.py \
  tests/test_executor_output_contracts.py tests/test_intent_lineage_integration.py
uv run --locked ruff check <수정·신규 Python 파일>
```

- 위 묶음은 319건 통과, 3건 실패다. 실패 3건(`test_not_modified_paths_equal_298520b_in_the_working_tree`,
  `test_i1_legacy_bytes_repeated_on_final_files`, `test_i1_legacy_execution_is_byte_equal_to_the_baseline_tree`)은
  `738e023`을 `git worktree`로 분리한 기준 트리에서도 같은 이름으로 실패했다.
- 회귀 비교: `tests/test_engine*.py`, `tests/test_planner*.py`, `tests/test_intent_lineage*.py`와
  엔진·누산기를 쓰는 16개 파일(약 3,100건)을 두 트리에서 실행해 실패 집합을 비교했다.
  변경 전 실패 21건과 변경 후 실패 21건이 같은 이름이다. 처음 비교에서는 경로 기반 시험 두 건
  (`test_ae4_1_...`, `test_ch3_...`)이 새로 실패했다. 정책 없는 엔진이 발견을 공개하지 않게 되어
  라우팅이 거부됐기 때문이며, RFC대로 시험 도우미 `_engine_run`에 정책을 넘겨 해결했다.
- Ruff는 수정·신규 파일 모두 통과했다. `ui_jobs.py`의 E501 47건은 기준 트리에도 같은 수로 있다.
- 리뷰 지적 두 가지를 돌연변이로 확인했다. 정책이 `index_present`를 보지 않게 바꾸면
  `test_c5_a_cleared_index_is_not_verified_coverage`가, 정책 없는 엔진이 허용하게 바꾸면
  `test_c5_an_engine_without_a_policy_releases_nothing`이 실패했다. 원래 코드로 되돌린 뒤 통과했다.
  C-10의 표식 재전송 돌연변이(카운터만 쓰는 도장)는 시험 안에 고정했다.

## 인수 기준별 위치

| 기준 | 시험 |
|---|---|
| C-1~C-5, C-7, C-9, C-11, C-12, C-15, C-17, J-6 | `tests/test_discovery_release.py` |
| C-6, C-18 | `tests/test_discovery_snapshot_order.py` |
| C-8, C-13, C-14(추적 포함) | `tests/test_discovery_publication.py`, `tests/test_ui_node_trace.py` |
| C-10 | `tests/test_discovery_planner_request.py` (재개 클라이언트와 재생 클라이언트 각각) |

C-13과 C-14의 SQLite 검증은 애플리케이션 경로(사용자 도구 조립, 실제 플래너와 워커 루프)로 실행한
`run.sqlite3`를 다른 폴더로 복사해 다시 열어 읽었다.

## RFC와 다르게 하거나 범위를 좁힌 점

- **추적 화면의 열림 조건**: RFC는 공개 상태가 있고 `discovery_withheld_count`가 없으면 열린 추적으로
  본다. 관리자 예외 경로가 게시하는 수령증 상태에는 결정도 수도 없어서, 그 상태로는 C-14 (c)를
  지킬 수 없었다. 그래서 결정이 하나 이상 있는 공개 상태만 열린 추적으로 본다. 결정이 없는
  기존 보관본은 플래너 차례가 닫힌 투영으로 보인다(표시 비용만 있다).
- **C-14 (b)**: 실패한 워커 자신의 오류 문구는 요약의 `error`, `incomplete_work[].detail`,
  `activity[].detail`에 남는다. RFC 6.2절과 S-2가 규칙 D 밖으로 둔 "다른 구역의 모델 문장"이다.
  결과의 `error`, 발견 레코드·ID·노드는 시험으로 막았다.
- **C-13의 이전 보관본 바이트 비교**: 별도 고정 파일 대신 240자 미리보기 형태의 값을 기록한 실행을
  게시해 원본과 복사본의 보고서 바이트가 같은지 확인했다.
- **사용자 도구 실행**: 사용자 카탈로그의 `record_discovery`는 그 실행의 원장에 다시 묶는다.
  원장을 쓰지 않는 다른 이름의 사용자 도구는 발견을 남기지 못한다.
- **`record_discovery` 설명**: 거부 사유 두 문장을 더했다(`prompts/CHANGELOG.md`). 워커 도구 배열이
  211바이트 늘었다. 인자 스키마는 그대로다.

## 검증하지 않은 범위

- 전체 시험 모음, 실서버, 실제 제공자 모델은 실행하지 않았다.
- 정책 갱신 비용(스냅샷마다 영구 저장소 건수 조회 두 번)은 측정하지 않았다.
- `manager.py`의 `entry.lock`을 쥔 채 엔진의 `notify_state`에 닿는 경로가 없는지는 읽지 않았다
  (RFC 13절과 같은 미확인 항목).
- H5의 일시 정지 대기는 워커 체크포인트를 단계 0으로 한 번 부르는 방식이며, 일시 정지 중 철회 사례는
  시험하지 않았다. 대기열에서 기다리는 동안의 철회는 C-12에서 확인했다.
- 설계 승인과 별개로 이 구현의 독립 검토는 아직 없다.

## 후속 개선 제안

- **공개 상태 타입(S-3, S-18)**: 지금은 `ExplorationState` 하나가 비공개·공개를 겸해서, 공개 경로마다
  투영 호출을 빠뜨리지 않았는지 사람이 확인해야 한다. `build_public_state`와 봉인만 만들 수 있는
  `PublicState`를 두면 C-15 구조 시험이 타입 검사로 바뀐다.
- **관리자 예외 경로의 수령증**: 예외로 끝난 실행은 결정과 수를 잃은 상태를 게시해, 추적 화면이
  열림·닫힘을 판단할 근거가 없다(이번에 결정 유무를 조건으로 더한 이유). 관리자(ENH-06 소유)가
  엔진이 설치한 마지막 스냅샷을 그대로 게시하면 이 예외 조건을 지울 수 있다.
- **모델 문장 관문 하나(S-24)**: 규칙 D는 결정문과 `error`만 덮는다. 실패한 워커의 오류 문구가
  `incomplete_work[].detail`·요약 `error`에 값을 그대로 옮긴다(C-14 (b)에서 관찰). 공개 자유 문장
  필드를 한 함수로 모으고 구조 시험으로 목록을 고정하는 편이 다음 누락을 막는다.
- **정책 갱신 비용 측정**: 스냅샷마다 영구 저장소 건수를 두 번 읽는다. 단계 E 보고서에 갱신 횟수와
  소요 시간을 넣어 기억 키를 넓힐지 판단할 근거를 만들어야 한다.
- **`ExplorationEngine.run` 분할(S-12)**: 관찰자를 감싸려고 본문을 `_run_observed`로 옮겼다.
  핸드오프가 줄 번호로 문서화되는 구조라, `RoundLoopState` 같은 단위로 나누는 작업이 다음 변경의
  위험을 가장 많이 줄인다.
