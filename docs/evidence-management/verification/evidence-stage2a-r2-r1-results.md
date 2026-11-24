# 2A 사후 감사 읽기에서 저널 대기 사유와 포화 쓰기 비용

작성 일시: 2026-11-23 13:44 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

사후 감사 API와 저장 보고서에서 비어 있지 않은 rollback journal을 발견하면 저장소 소유자에게 확인하도록 안내한다. 포화 쓰기 중에는 일관된 사본을 확보한 경우만 제공한다. 합성 시험에서 메인 DB 복사 중 이미 바뀐 WAL을 건너뛰면서 포화 중 3회 모두 503, 쓰기 종료 직후 같은 요청은 200이었다. 126건의 관련 회귀가 통과했다.

## 변경된 계약

| 관찰 | 기존 호환 값 | 추가 사유와 후속 조치 |
| --- | --- | --- |
| 비어 있지 않은 일반 rollback journal 파일이 있음 | API `503 traffic_store_busy`, 보고서 `storage=busy`, 명시 바인딩 `TRAFFIC_STORE_BUSY` | `reason=rollback_journal_present`, `next_action=consult_store_owner`. 정상 종료 후 PERSIST 저널, 비정상 종료 후 hot journal, 내용을 판별할 수 없는 파일을 모두 이 관찰로 표현한다. |
| 변경·잠금·예산 소진으로 안정된 사본을 확보할 수 없음 | 같은 503·busy | `reason=snapshot_unavailable`, `next_action=retry_after_writes_settle`. 사후 감사자는 쓰기 종료 후 같은 조회를 재시도할 수 있다. |
| 유효한 빈 DB / 손상 파일·0바이트 | 각각 200·정확히 0건 / 500 `traffic_store_unreadable` | 정상 및 손상 경로의 기존 응답을 유지한다. |

API는 `error` 안에, 보고서 JSON은 각 항목의 `search` 안에 두 필드를 기록한다. 보고서 Markdown에서도 사유와 행동을 확인할 수 있다. 저널의 존재만으로 복구 필요 여부나 쓰기 진행 여부를 단정하지 않는다. 읽기 경로는 원본의 저널이나 데이터베이스를 수정하지 않는다. [API 계약](../../api/server.md) · [보고서 계약](../../api/reporter.md)

메인 DB를 임시 디렉터리에 복사한 직후 최초 DB·WAL 식별값(파일 inode, 크기, 변경 시각)을 다시 검사한다. 둘 중 하나가 달라졌으면 그 시도의 WAL 복사를 생략한다. 이 검사는 사본을 더 일찍 거부하는 데만 쓴다. WAL 복사 후의 쌍 재검사, 저널 검사, 최대 5회와 1초 복사 예산, 청크 단위 기한·최초 크기 제한은 계속 적용한다.

## 포화 writer 비교

2026-11-23 13:39 KST 수정 전과 13:42 KST 수정 후에 같은 합성 계측기를 사용했다. 별도 프로세스의 기존 `_audit_saturated_writer`가 append한다. 각 메인 DB 복사 직후 실제 커밋이 하나 더 완료된 시점을 확인한다. 같은 run·worker 필터와 `limit=1`로 연속 세 번 호출한 뒤 writer를 종료하고 다음 요청의 전체 수를 실제 커밋 수와 대조했다. 매 요청 직후 사설 디렉터리의 잔류 항목은 0개였다.

| 시점·부하 | HTTP 순서 | 요청별 경과(ms) | 요청별 완료된 파일 복사량(bytes) | 그중 WAL(bytes) |
| --- | --- | --- | --- | --- |
| 수정 전, 포화 | 503 / 503 / 503 | 345.9 / 1055.5 / 1077.4 | 1,162,823,896 / 4,437,107,200 / 4,096,931,624 | 1,162,598,616 / 4,436,926,976 / 4,096,841,512 |
| 수정 후, 포화 | 503 / 503 / 503 | 174.3 / 156.9 / 156.0 | 225,280 / 225,280 / 225,280 | 0 / 0 / 0 |
| 쓰기 종료 직후, 전 / 후 | 200 / 200 | 6.0 / 2.7 | 0 / 0 | 0 / 0 |

복사량은 완료된 복사 호출의 목적지 파일 길이 합이다. 중단된 청크, 커널 선읽기와 실제 디스크 I/O는 집계하지 않았다. 쓰기량과 WAL 크기는 독립 프로세스의 진행 속도에 따라 달라진다. 이 표는 변경이 관찰된 시도의 WAL 복사 비용을 보여 준다. 운영 성공률은 별도 측정이 필요하다. 같은 조건을 저장소 회귀 시험 `test_audit_saturated_writer_and_private_copy_cleanup`도 검사한다.

## 회귀 및 독립 검토 자료

- 13:40 KST에 기존 구현에 새 기대값을 적용한 4개 사례가 모두 실패했다. 원인은 API에 대기 사유가 없다는 것이었다. 수정 후 정상 종료된 PERSIST 저널, 합성 미확인 파일, 실제 프로세스 종료 후 hot journal 모두 별도 사유로 거부됐다. 각 원본 파일과 부속 파일의 전후 바이트가 같았고, hot journal은 외부 소유자 역할의 SQLite 클라이언트가 복구한 뒤 API 200으로 바뀌었다.
- API 조회 중 저널이 나타나는 경우와 체크포인트만 일어난 경우의 사유를 따로 확인했다. WAL 복사 직후마다 새 행을 커밋시키면 보고서가 busy로 기록됐다. 쓰기가 안정되면 같은 DB의 커밋된 행들이 정확히 한 번씩 순서대로 보였고 DB·WAL·SHM 바이트가 보존됐다.
- 13:41:53–13:41:59 KST에 8개 파일 **126 통과, 0 실패**. 실행별 격리, 고정 순번, 미구성·빈 DB·손상, R3의 청크 기한·복사량 검사를 포함한다. 13:43 KST의 집중 선택은 이 집합 중 **19 통과, 29 선택 제외**였다. 변경 Python 파일과 R3 시험에 대한 Ruff, `git diff --check`도 통과했다.
- 13:42 KST 임시 소스에서 WAL 복사 후 최종 비교를 생략했을 때 보고서가 available을 반환해 해당 시험 1건이 실패했다. 저널 사유만 일반 경합으로 바꾸면 PERSIST·미확인 저널 2건이 실패했다. 최초 임시 환경에는 프롬프트 리소스가 없어 fixture 설정 오류가 났으며, 기존 리소스를 연결한 정상 대조군 통과 후 위 변형을 비교했다.

실행 위치는 `base-harness/`, Linux, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0, HEAD `0969ad7cd4965416cb0d8c7b6bcd46ff2ebda810`이다. 추적 파일 diff SHA-256은 시작 `d513f25f0ee00928a50f32a17985b6d3902d430e74ae3987c2f0c88bf48d4094`, 최종 확인 `2a63d9f3410e542276b94e58d1e46af854d2a8a95ac7dc7bb125d5b54ab48b85`이다. 아래 파일 해시 묶음은 미추적 R3 시험도 포함한다.

```bash
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/{test_reporter_workflow,test_traffic_snapshot_copy,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_reporter_workflow.py tests/test_traffic_snapshot_copy.py -k 'audit or last_allowed or test_copy_'
.venv/bin/ruff check src/base_harness/{app.py,errors.py,report/reporter.py,traffic/store.py,server/api.py} tests/{test_reporter_workflow,test_traffic_snapshot_copy}.py
git diff --check
sha256sum src/base_harness/{app.py,errors.py,traffic/store.py,report/reporter.py,server/api.py} tests/{test_reporter_workflow,test_traffic_snapshot_copy}.py | sha256sum
# 8353ba26bc5ccfa5f4408c843638de29f294c962bf01b10916cc31584d16705c
```

수정한 파일은 `errors.py`, `traffic/store.py`, `app.py`, `server/api.py`, `report/reporter.py`의 사후 읽기 관련 부분, `tests/test_reporter_workflow.py`, 세 계약 문서와 이 결과 문서다. 강제로 커밋이 겹친 구간의 일시적 503 비율은 여전히 3/3이다. 하나의 OS I/O 호출을 중단하는 절대 기한, 장시간 포화 중 실시간 조회 성공, 남은 저널의 자동 복구는 보장하지 않는다. 전체 제품 스위트와 배포는 이번 검증 범위 밖이며 2B 차단은 유지한다.
