# 2A 페이지 I/O 최적화 후보 독립 검토

작성 일시: 2026-11-23 14:11 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

대상: 실제 변경인 `src/base_harness/traffic/page_snapshot.py`와 [측정 기록](evidence-stage2a-page-io-results.md)이다. 이전에 검토한 [사본 공유 설계안](traffic-snapshot-coordinator-design.md)과는 **다른 산출물**로 취급했다. 설계안의 승인 시험 표는 비교 기준으로만 인용했다. 구현은 바꾸지 않았고 배포도 하지 않았다. 2B는 시작하지 않았다. 실험은 세션 스크래치에서 합성 DB로만 했다.

## 1. 판정

**비기본(opt-in) 실험으로만 채택한다. 기본 활성화는 보류한다.**

- 정합성·원본 비변경·run 격리는 재현되었다.
- 연속 페이지(warm) 이득이 실재한다(p50 7.04→1.39 ms).
- 단건 cold p50이 0.81 ms 늘었다.
- 동시 요청의 HTTP p95 비교는 측정 장치(서버 listen backlog) 때문에 판단할 수 없다(**미확인**).
- 후보에는 끄는 스위치가 없고 기본으로 켜져 있다.
- 실행 중인 run에서는 같은 디렉터리의 다른 파일이 쓰일 때마다 무효화되어, 이득 구간이 측정 조건보다 좁다.

## 2. 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff (`git diff --binary \| sha256sum`) | `5c6c74b9…e774938` (14:08·14:11 KST 동일) |
| 후보 묶음(경로 포함, `app.py`·`traffic/store.py`·`traffic/page_snapshot.py`·`tests/test_traffic_page_snapshots.py`·`tests/support/bench_audit_pages.py`) | `b34e411d…b514e0`. 결과 문서와 일치 |
| `page_snapshot.py` | SHA-256 `c3873c3e…241136`, 265줄, mtime 14:01:39 |
| 측정기 | `ff9a195a…632af`. 결과 문서와 일치 |
| 기준 | 2A R1–R3 후보 `2a63d9f3`(묶음 `8353ba26`). `store.py` 차이는 `_connect` 분리, `private_snapshot_info`(`store.py:274`), `private_reader`(`:284`), `_PrivateTrafficReader`(`:813`)뿐이다. |

## 3. 구현 검토

| 관점 | 근거 (파일:줄) | 평가 |
| --- | --- | --- |
| **기본 활성 여부** | `app.py:190`에서 `TrafficPageSnapshots()`를 무조건 생성하고, `app.py:689`의 `/traffic` 조회가 항상 이 경로를 탄다. 설정 스위치가 없다. Linux 로컬 tmpfs/ext4/xfs/btrfs에서 WAL이 남아 있으면 활성화된다(`page_snapshot.py:51-80`). | **기본 활성이고 끌 방법이 없다.** 설계안이 요구한 "기능을 끄면 기존 경로로 복귀"(설계 `:40`) 조건이 없다. |
| SQLite 연결·anchor·SHM 잠금 | 캐시 엔트리는 사본을 만든 `TrafficStore` 연결과 그 `BEGIN` 읽기 트랜잭션을 그대로 보유한다(`page_snapshot.py:90`, `store.py`의 읽기 전용 `BEGIN`). 소비자마다 `_PrivateTrafficReader`가 `mode=ro`, `timeout=0`(`store.py:185`)으로 별도 연결과 트랜잭션을 연다(`page_snapshot.py:177`). | anchor가 wal-index를 유지한다. 프로브에서 10스레드 × 20라운드 warm 동시 조회의 오류는 0, 재생성은 0이었다. 설계 검토에서 지적한 timeout=0 잠금 위험(앵커가 없을 때 262/300)은 **이 후보에서는 해소되었다.** |
| 원본 변경 경합·저널 | 대여 전과 질의 후 모두 `current()`(`:98-110`)로 원본과 사본의 dev·ino·size·ctime·mtime, 양쪽 저널, inotify 이벤트를 확인한다. 실패하면 엔트리를 만료시키고 원본에서 다시 조회한다(`:175-185`). 첫 생성 시에는 watch를 등록한 뒤 질의 후 `current()`가 성립할 때만 게시한다(`:215-247`). | 커밋 후 재조회에서 새 행이 보였다(3000→3001, 재생성 1회). 원본 해시는 불변이었다. 저널 우선 시험(`tests/test_traffic_page_snapshots.py:77`)이 있다. |
| **과잉 무효화** | 디렉터리 watch(`:75-76`)는 run 디렉터리 안 모든 자식의 MODIFY·CREATE 등을 받는다. | 프로브: 같은 디렉터리의 `engine.events.jsonl`에 한 줄을 추가하자 **재생성되었다.** 하위 디렉터리(`workers/`) 쓰기는 영향이 없었다. 엔진 이벤트 파일이 DB와 같은 디렉터리에 있으므로(`app.py`의 `run_dir/"engine.events.jsonl"`), 실행 중인 run에서는 이벤트가 날 때마다 캐시가 깨진다. 안전한 방향이지만, 결과 문서의 warm 이득은 형제 파일 쓰기가 없는 조건의 값이다. |
| run 격리 | 키가 `(run_id, 절대경로)`다(`:166`). | 같은 경로의 다른 run_id는 별도 생성(1회)되고, 기존 run의 히트에 영향을 주지 않았다. |
| 예산·수명 | 엔트리 2개, 64 MiB(DB+WAL+SHM 실측 길이, `store.py:274`), 생성 후 2초. 히트로 연장하지 않는다(`:22-25`, `:241`, `:248-263`). 대여 중이면 마지막 해제 시 삭제한다(`:156-161`). | 프로브: TTL 경과 후 사설 디렉터리 0개, Timer 스레드 0개. 페이지 캐시와 inotify 인스턴스 수는 예산 밖이다. inotify 생성이 실패하면 기존 경로로 간다(`:71-72`). |
| **강제 종료 잔류** | 사본은 `TemporaryDirectory`다. | SIGKILL 재현에서 `traffic-audit-*` 1개가 남았다(**확인**). 결과 문서도 같은 내용을 밝혔다. 캐시가 수명을 최대 2초 늘리므로 노출 창이 커진다. 청소 절차는 없다. |
| 동시 cold 합류 | 키당 리더 1명, follower는 최대 50 ms 대기(`:192-203`, `_JOIN_SECONDS`). 대기 중인 키는 최대 2개다. | 결과 문서에서 동시 10건 cold의 생성은 300→38이었다. 배치당 1회(30)를 넘으므로, 50 ms 안에 리더가 끝나지 못한 배치가 있었다는 뜻이다. |
| 이득 구간 | 정상 종료된 run은 WAL이 사라져 직접 읽는다(설계 검토 §3.2). | 대상은 실행 중인 run의 쓰기 정지 구간과 비정상 종료 run이다. 운영 비율은 결과 문서도 **미검증**으로 남겼다. |

## 4. 회귀 확인

| 명령 (`base-harness/`) | 결과 |
| --- | --- |
| 결과 문서의 10개 파일 집합(`test_reporter_workflow`, `test_traffic_audit_wait_reasons`, `test_traffic_snapshot_copy`, `test_traffic_page_snapshots`, `test_traffic`, `test_reporter`, `test_manager_operations`, `test_exports`, `test_server`, `test_architecture`) | 3회 중 2회 147 통과. 1회는 `test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds` 1건만 실패했다. 이 간헐 실패는 page_snapshot 도입 전 후보(`2a63d9f3`, 13:48)의 전체 실행에서도 관찰되었으므로 후보 원인으로 보지 않는다. 원인은 여전히 미확인이다. |
| `tests/test_traffic_audit_wait_reasons.py` (wait-reason 7건) | 7/7 통과. HTTP 사례는 첫 요청이 cold라 사본 훅이 실행되며, 캐시가 이를 가리지 않는다. 보고서 사례는 `/traffic` 캐시 경로 밖이다. |
| 신규 `tests/test_traffic_page_snapshots.py` 13개 함수(14건) | 재사용·run 범위(`:63`), 커밋 중 재시도·저널 우선(`:77`), 체크포인트·교체(`:100`), 비대상(`:125`), 만료(`:139`), 준비 공유(`:157`), 사설 WAL 손실(`:186`), 대여 중 만료(`:196`), stat 동일 시 watch(`:229`), 생성자 정체(`:243`), 사설 리더 실패(`:267`), 예산(`:280`), 지속 변경(`:292`). 범위가 충분하다. 다만 **형제 파일 쓰기에 의한 무효화**와 **강제 종료 잔류**는 시험이 없다. |

## 5. HTTP 30배치 측정의 해석

| 결과 문서의 지표 | 해석 |
| --- | --- |
| 연속 후속 페이지 p50/p95 7.04/7.78 → 1.39/1.99 ms, 사본 150→0 | **warm 이득 확인.** 응답 해시도 같다. |
| 단건 cold p50 7.22 → 8.03 ms(+0.81), p95 25.91 → 13.13 | **p50 악화.** watch 등록, 게시 검사, 질의 후 재검사 비용으로 보인다. p95 개선은 기준선 꼬리(25.9 ms)가 튄 값으로, 개선의 근거로 쓰기 어렵다. |
| 동시 10건 cold/warm, 두 run 5+5: 요청 p95 ≈ 1,018–1,064 ms(전후 모두) | **서버 연결 대기가 지배한다. 후보 효과는 미확인이다.** `_BoundedHTTPServer`(`server/api.py:704`)는 `request_queue_size`를 재정의하지 않아 socketserver 기본값 5를 쓴다. 최소 HTTP 서버로 재현하면 10개 동시 접속의 p95가 backlog 5에서 **1,023 ms**(300건 중 59건이 900 ms 초과), backlog 64에서 **1.8 ms**였다. 즉 약 1초 꼬리는 SYN 재전송이다. 1,042.81→1,063.74 ms의 "악화"도, 개선도 이 잡음 안에 있다. |
| 저장소 구간(동시 10건 cold): 준비 p95 15.51→5.27, SQL p95 0.84→2.24, 합류 대기 p95 0→6.81 ms | 준비는 줄었지만 SQL과 합류 대기가 늘었다. 이 열들은 겹치는 wall time이라 더해서 요청 지연을 만들 수 없다. **SQLite 내부 비용과 HTTP 비용(접속, 직렬화, 스케줄링)이 분리 측정되지 않아 동시 cold의 순효과는 미확인이다.** |

**합격 기준 대조** (설계안 `:50`을 비교 기준으로 사용):

| 기준 | 결과 |
| --- | --- |
| 30배치 이상, 교대 측정 | 충족(6쌍 × 5라운드) |
| 같은 DB 동시 10건 복사량 1회분 | **미충족.** 38회 > 30회 |
| 동시 p95 개선 | **판단 불가.** backlog 잡음 때문이다. |
| 단건 퇴행 보고 | 보고는 됐다. 악화(+0.81 ms p50)가 있다. |
| 다른 run 지연 | 두 run 5+5 cold 요청 p95가 1,023.88→1,017.31 ms이지만 같은 잡음 범위다. **미확인** |
| 오류율 | 충족(0/1,380 → 0/1,380) |

## 6. 결정과 조건

**비기본 실험으로 채택한다.** 이 판정은 기본 활성 상태의 현재 후보를 승인하지 않는다. 기본 활성화를 다시 심사하려면 다음이 필요하다.

1. 설정 스위치를 추가하고 기본값을 off로 둔다. on/off 양쪽에서 2A 집합과 wait-reason 7건을 통과해야 한다.
2. 측정 장치를 바로잡는다. 서버 backlog를 동시 수보다 크게 하거나(별도 변경), 서버 처리 구간을 핸들러 안에서 따로 잰다. 그 상태에서 동시 cold/warm p95를 다시 측정한다. SQLite 구간과 HTTP 구간을 분리해 기록한다.
3. 단건 cold 퇴행에 허용 한도를 정한다(예: p50 +0.5 ms 이하). 또는 퇴행 원인(watch 등록, 질의 후 재검사)을 측정한다.
4. 동시 10건의 생성 횟수가 배치당 1회를 넘는 원인을 밝힌다(50 ms 합류 창). 1회분을 기준으로 삼을지 다시 정한다.
5. 실행 중인 run에서 형제 파일(`engine.events.jsonl`) 쓰기로 생기는 무효화를 반영한 이득을 측정한다. 디렉터리 watch를 DB·WAL·SHM 이름 이벤트로 한정할지 검토한다. 축소하면 정확성 위험이 생기므로 별도 시험이 필요하다.
6. 강제 종료로 남은 `traffic-audit-*` 정리 절차와 그 시험을 갖춘다.
7. 운영에서 WAL 경로를 타는 요청 비율을 근거로 제시한다.

조건 1만 충족되어도 opt-in 실험은 유지할 수 있다. 조건 2·3이 충족되지 않으면 기본 활성화는 보류한다.

## 7. 재현 명령

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/{test_reporter_workflow,test_traffic_audit_wait_reasons,test_traffic_snapshot_copy,test_traffic_page_snapshots,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_traffic_audit_wait_reasons.py
```

다음 스크립트는 세션 스크래치에 있으며 저장소에 커밋하지 않았다.

- `pagesnap/probe.py`: warm 동시 조회, run 격리, 형제·하위 디렉터리 쓰기, 커밋, TTL 정리
- `pagesnap/kill.py`: SIGKILL 잔류
- `backlog/b.py`: backlog 5와 64에서 10개 동시 접속

환경은 Linux, tmpfs, Python 3.12.14, SQLite 3.53.1이다.
