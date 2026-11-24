# 1548/10 통합 차단 해소 대안 및 2A 잔여 위험(R1–R3) 보완 계획 (Antigravity)

작성 일시: 2026-11-23 12:00 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

기준 상태: `base-harness` HEAD `0969ad7cd4965416cb0d8c7b6bcd46ff2ebda810`, 작업 트리 `git diff --binary` SHA-256 `6189fecf3b01acbc5ba34a92844e95f00b1db54acb369d1cea5f882c11fda078`  
근거 문서: [1단계 독립 리뷰 및 부록 R1](../verification/evidence-implementation-review-stage1.md) · [1단계 후속 수정 결과](../verification/evidence-stage1-review-fix-results.md) · [2A 독립 리뷰 및 §12 재검토](../verification/evidence-implementation-review-stage2a.md) · [2A 수정 결과](../verification/evidence-stage2a-review-fix-results.md) · [증거 개선 로드맵](../evidence-improvement-roadmap.md) · [테스트 전략](../../engineering/test-strategy.md) · [서버 및 다운로드 계약](../../api/server.md)
범위 및 제약: 본 문서는 **사후 감사 저장소·출력 경계·릴리스 게이트·호환성 계약**의 계획만 다룬다. [test-strategy.md](../../engineering/test-strategy.md)를 준수하며 **오프라인 일반 감사 자료(합성 JSONL·SQLite·보고서·내보내기 fixture)**만 사용한다. 취약점 자동 검증·증거 연결·판정 개선 방법 및 재현 시나리오, 코드/테스트 변경, 다른 차단 해소 초안 참조는 제외한다.

---

## 1. 최신 1548/10 통합 차단 현황 및 근거 분해

### 1.1 검증 수치 및 출처

| 관측 항목 | 수치 및 상태 | 근거 출처 및 재현 범위 |
| --- | --- | --- |
| HEAD `0969ad7` 기준선 | **1,506 통과, 0 실패** | [1단계 리뷰 §2](../verification/evidence-implementation-review-stage1.md#L32) (`git archive` 사본 기준) |
| 현재 작업 트리 전체 스위트 | **1,548 통과, 10 실패** | [2A 재검토 §12.1](../verification/evidence-implementation-review-stage2a.md#L163) (이전 `1,503/11`에서 `test_app.py:101` 로컬 보고서 `run.log_path` 복구로 1건 해소, 신규 시험 추가 반영) |
| 2A 단독 검증 묶음 (7개 파일) | **118 통과, 0 실패** (2A 집중 `11/11`) | [2A 수정 결과](../verification/evidence-stage2a-review-fix-results.md#L28-L29), [2A 재검토 §12.1](../verification/evidence-implementation-review-stage2a.md#L157-L158) (패치 `b7c5139c…968d49` 역적용 통과) |
| 1단계 후속 검증 묶음 | **180 통과, 0 실패** (2A 혼합 트리) | [1단계 리뷰 부록 R1.1](../verification/evidence-implementation-review-stage1.md#L164) (패치 `6040dcaa…d084` 역적용 통과) |
| 본 계획 작성 시 안전 일반 감사 확인 | **67 통과, 0 실패** (`0.93초`) | 본 세션 직접 실행: `.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_evidence_download_guards.py tests/test_evidence_output_boundaries.py tests/test_audit.py tests/test_architecture.py` (취약점/스캔 재현 시험 미실행) |

### 1.2 차단 실패 10건의 원인 분리

| 구분 | 실패 건수 | 원인 파일 (코드 근거) | 성격 및 본 계획에서의 취급 |
| --- | --- | --- | --- |
| **차단 A: 내부 감사 로그 계약 충돌** | **9건** | [`src/base_harness/audit/jsonl.py#L51`](../../../src/base_harness/audit/jsonl.py#L51) (`sanitize_output(record)`), [`src/base_harness/audit/reader.py#L18`](../../../src/base_harness/audit/reader.py#L18) (`sanitize_output(json.loads(line))`) | 공개 API·내보내기용 투영 함수 `sanitize_output`(기본 `redact_paths=True`, `out_dir`/`events_path`/`transactions_path`/`log_path` 키 삭제, 민감 키 비스칼라 축약)을 **저수준 내부 진단 JSONL 저장소의 쓰기·읽기에 그대로 적용**해 기존 내부 이벤트 소비자 계약을 깨뜨림. [1단계 리뷰 §3.1](../verification/evidence-implementation-review-stage1.md#L50)의 격리 실험에서 이 두 파일만 HEAD로 되돌렸을 때 9건 모두 회복됨이 확인되었다. 본 계획은 이를 **내부 감사 저장소 vs 공개 출력 경계 계약 문제**로만 다룬다. |
| **차단 B: 증거 로드맵 외 설정 변경** | **1건** | [`experiments/bank-file-download.json`](../../../experiments/bank-file-download.json) (`timeouts.run_s: 600 → 2400` 등) | `tests/test_experiment.py::test_bank_download_experiment_is_valid_and_time_limited` 실패. 증거 개선 작업과 무관한 작업 트리 혼입물. |

### 1.3 병행 미결 항목 (비차단·정책 확인)
1. **1단계 리뷰 R1.4 잔여 결정 2건**:
   - `auth_context_id` 공개 형식(`redaction.py:544-550`): 현재 `ctx-1`~`ctx-999999`만 공개하고 그 외 문자열은 모두 `[masked]` 처리한다. 실제 호출자 식별자 규약과의 괴리를 수용할지, 허용 정책을 명시할지 승인 필요.
   - 서술 문자열 내 시스템 경로 치환(`test_evidence_output_boundaries.py:32`, `test_evidence_download_guards.py:168`): `GET /etc/passwd 확인` → `GET [path] 확인` 동작을 로드맵 A.0에 확정할지 승인 필요.
   - 참고: 1단계 리뷰 R1.4의 **C1–C4 개별 다운로드 가드**는 [`tests/test_evidence_download_guards.py`](../../../tests/test_evidence_download_guards.py) 6건(허용 대조군 + 단일 조건 위반)으로 추가되어 본 세션 67건 확인에서 통과했다.
2. **2A 비차단 잔여 위험 R1–R3**: [2A 재검토 §12.5](../verification/evidence-implementation-review-stage2a.md#L221)에서 기록된 (R1) 포화 쓰기 기아, (R2) 잔존 rollback journal 영구 503, (R3) `_copy_snapshot_file` 내부 청크 기한·초기 크기 제한 미검출 공백(§3에서 상세 계획 제시).

---

## 2. 1548/10 상황 해소 대안 비교 (보류 · 분리 릴리스 · 호환성 계약 재설계)

> **공통 선결 위생 조치(모든 대안 공통):** 증거 로드맵과 무관한 `experiments/bank-file-download.json`(+ `experiments/bank-file-download-*.json`, `prompts/*` 등 타 작업분)은 먼저 별도 브랜치/스태시로 분리해 **1건의 무관한 실패를 즉시 제거**한다.

### 2.1 대안별 설계, 위험, 노력 및 승인 근거

#### 대안 1. 전체 병합 보류 (Full Merge Hold)
- **내용**: 혼합 작업 트리의 병합·배포를 전면 동결한다. `audit/jsonl.py`·`audit/reader.py` 계약 결정 및 수정과 1단계 단독 전체 스위트 재검증이 끝나 `0 실패`가 확인될 때까지 1단계 공개 보호와 승인된 2A 모두 병합하지 않고 2B/3 착수도 대기한다.
- **위험**:
  - **회귀·계약 유입 위험(낮음)**: 깨진 내부 감사 로그 계약이 주 브랜치로 들어갈 가능성이 없다.
  - **트리 부패·일정 지연 위험(높음)**: 이미 승인된 2A(`118/0`)와 검증된 공개 출력 보호(`final_synthesis`, 거절 인용 생략, 다운로드 가드 C1–C4)가 미커밋 혼합 트리에 계속 묶여 있어 diff 충돌·추적성 저하·재검증 비용이 누적된다.
- **노력**: 단기 구현 공수 0. 단, 대기 기간이 길어질수록 후속 rebase 및 통합 재검증 비용이 증가한다.
- **승인 근거 (채택 조건)**: 단일 원자적 릴리스(all-or-nothing) 정책만 허용하거나, 내부 진단 로그 보호 정책에 대한 오너 결정이 지연되어 분리 릴리스의 잔여 위험조차 명시적으로 승인받을 수 없을 때 선택한다.

#### 대안 2. 분리 릴리스 (Split Release — 공개 출력 경계 + 2A 선행, 내부 진단 로그 경계 후속)
- **내용**: 혼합 트리를 **책임 경계별로 3개 패치/커밋으로 분리**한다.
  1. **단위 S0 (무관 변경 격리)**: `experiments/*`, `prompts/*` 등 증거 로드맵 외 변경 제거.
  2. **단위 S1 (공개 출력 보호 1단계-Public + 2A 검색 완전성 선행 병합)**:
     - HEAD `0969ad7` 위에 1단계 **공개 출력 경계**(로드맵 A.0–A.2 본래 범위: `redaction.py`, `server/api.py`, `report/{exporter,reporter,revalidation,json_reporter,markdown_reporter}.py`, `types.py`, `app.py`·`engine/manager.py`의 엔진 이벤트/API 경계, `docs/api/server.md`, `tests/test_evidence_download_guards.py`, `tests/test_evidence_output_boundaries.py` 중 공개 출력 시험)와 **이미 승인된 2A 변경**(`traffic/store.py`, `errors.py`, `app.py`, `engine/manager.py`, `report/reporter.py`, `server/api.py`, `docs/{server,reporter,evidence-improvement-roadmap}.md`, `tests/test_reporter_workflow.py`)만 cleanly 적용한다.
     - **`src/base_harness/audit/jsonl.py`와 `src/base_harness/audit/reader.py`는 HEAD 상태로 유지**하고, 워커 디스크 로그 시험(`test_worker_log_credentials_are_removed_on_disk`)은 단위 S2로 이관한다.
  3. **단위 S2 (후속 — 내부 진단 JSONL 보호 정책, 대안 3으로 진행)**: 별도 계약 설계·승인·검증 후 독립 병합한다.
- **위험**:
  - **회귀 위험(낮음)**: 1단계 리뷰 격리 실험에서 확인됐듯 `audit/jsonl.py`·`audit/reader.py` 및 `experiments/`를 제외하면 HEAD 기준 기존 회귀 실패가 0건이 된다.
  - **잔여 보안 위험(중하 — 범위 내 명시 수용 필요)**: S2 병합 전까지 워커 원시 `.events.jsonl`은 기존 `0969ad7`과 동일하게 로컬 진단 로그 경계로 남는다([docs/api/server.md](../../api/server.md) 및 [docs/engineering/test-strategy.md](../../engineering/test-strategy.md#L66)가 이미 API·내보내기 바깥의 로컬 진단 파일로 규정한 경계). 반면 모든 공개 API(`/result`, `/events`, `/report`, `/exports/*`), 엔진 이벤트(`engine.events.jsonl`), 디스크 보고서·이력·재검증 이력·ZIP은 S1에서 완전히 보호된다.
  - **패치 분리 실수 위험(낮음)**: `app.py`, `engine/manager.py`, `server/api.py`, `report/reporter.py`에 1단계와 2A 변경이 함께 있으므로 분리 커밋 직후 `test_architecture.py`·공개 경계 결함 주입(M1–M10, M12–M14, C1–C4)·2A 118건으로 누락 여부를 반드시 재확인해야 한다.
- **노력**: 낮음~중간 (0.5~1 작업 단위). 제외할 코드가 `audit/jsonl.py`(3줄) + `audit/reader.py`(4줄) + 테스트 1건으로 물리적 경계가 매우 좁다.
- **승인 근거 (채택 조건)**:
  - [증거 개선 로드맵 §A.0–A.2](../evidence-improvement-roadmap.md#L45-L95)의 1단계 원래 범위가 **공개 출력 경계**이며, 2A(`118/0` 승인)와 공개 출력 보호(67건 + 180건 통과)를 즉시 안정 브랜치에 착지시켜 2B 착수 차단을 풀 수 있다.
  - **필수 승인 게이트**: (a) S0 분리 완료, (b) S1 트리에서 전체 스위트 신규 실패 0건 확인(별도 CI/오너 실행), (c) S1 릴리스 노트와 [test-strategy.md](../../engineering/test-strategy.md) 미검증 범위에 "워커 원시 `.events.jsonl`은 S2로 분리됨"을 명시.

#### 대안 3. 호환성 계약 재설계 (Compatibility Contract Redesign — 내부 저장소 vs 공개 투영 이원화)
- **내용**: 내부 진단 저장소(`audit/jsonl.py`, `audit/reader.py`)에 공개 투영 함수 `sanitize_output`을 재사용하던 결합을 끊고, **`base_harness.redaction`(`SHARED`) 수준에서 2개 정제 계약을 명시적으로 분리**한다(취약점 검증·연결·판정 로직은 일절 변경하지 않음).
  1. **내부 진단 저장소 쓰기 계약 (`sanitize_internal_event` 가칭, `redaction.py`)**:
     - `JsonlEventLog.emit` 시점에 **자격증명 값만 마스킹**한다(`Bearer`/`Basic` 토큰, 비밀 HTTP 헤더 값, URL userinfo 및 민감 쿼리, JSON/KV 비밀 스칼라 값).
     - **절대 금지(호환성 불변식)**: `redact_paths=False` 고정, 구조 경로 키(`out_dir`, `events_path`, `transactions_path`, `log_path`) **삭제 금지**, 비스칼라 `dict`/`list` 구조 **통째 축약 금지**, 일반 진단 식별자·문자열 경로 **변경 금지**.
  2. **저수준 감사 리더 계약 (`audit/reader.py::read_events`)**:
     - `read_events`는 디스크 JSONL 레코드를 **무변형(lossless)으로 역직렬화**해 반환한다(HEAD 계약 복원). 공개 API·보고서·내보내기로 노출하는 상위 경계에서만 기존 `sanitize_output(..., redact_paths=True)` 공개 투영을 수행한다.
  3. **미결 정책 2건의 계약 명문화 (1단계 리뷰 R1.4 해소)**:
     - `auth_context_id`: 내부 진단 이벤트에서는 원본 식별자를 보존하고, 공개 출력(`sanitize_output`)에서만 승인된 불투명 표기(`ctx-N`) 정책을 유지함을 로드맵 A.0에 명시.
     - 공개 서술의 시스템 경로 치환(`/etc/…` 등): 공개 서술에서는 `[path]` 치환, 구조적 HTTP 증거 필드(`target`, `field`, `quote`, `request`/`response`)에서는 경로 보존이라는 현행 계약을 coordinator 승인 후 로드맵 A.0에 고정.
- **위험**:
  - **계약 정밀도 위험(중간)**: `is_sensitive_name`이 내부 이벤트의 비비밀 구조 키(예: 일반 메타데이터 키)를 오탐으로 마스킹할 위험이 있으므로, 내부용 자격증명 정제 규칙표에 허용/거부 대조군 단위 테스트(구조·경로·중첩 객체 보존 + 자격증명 제거 + 멱등성)를 반드시 고정해야 한다.
  - **보안 위험(낮음)**: 워커 디스크 `.events.jsonl`의 자격증명 보호(M11)와 기존 내부 소비자 호환성(9건 회귀 해소)을 동시에 달성한다.
- **노력**: 중간 (1~2 작업 단위). `redaction.py` 내부용 정제 함수 분리 + `audit/jsonl.py`·`audit/reader.py` 2파일 수정 + 일반 감사 단위 테스트 추가 + 로드맵 A.0/`server.md` 갱신 + 전체 스위트 재검증.
- **승인 근거 (채택 조건)**:
  - **구조적 근본 해법**: [test-strategy.md](../../engineering/test-strategy.md#L66)가 구분한 "저수준 진단 감사 저장소"와 "공개 출력 경계"의 책임 분리를 코드 계약으로 영구 고정한다.
  - **필수 승인 게이트**: (a) `JsonlEventLog` + `read_events` 단위 테스트에서 9종 구조 보존(경로 키·문자열 경로·중첩 dict/list·무해 텍스트) + 자격증명 제거(M11) + 결함 주입(자격증명 마스킹 제거 시 실패) 통과, (b) `test_architecture.py` 통과, (c) 전체 스위트 HEAD 대비 신규 실패 0건 확인.

### 2.2 대안 비교 매트릭스 및 권고안

| 평가 축 | 대안 1. 전체 보류 | 대안 2. 분리 릴리스 (S1 선행) | 대안 3. 호환성 계약 재설계 | **권고: 단계적 결합 (대안 2 → 대안 3)** |
| --- | --- | --- | --- | --- |
| **1548/10 즉시 해소** | 미해소 (동결) | **즉시 해소** (S0+S1) | 수정·재검증 후 해소 | **즉시 해소** (S1 선행 후 S2로 완결) |
| **워커 원시 JSONL 자격증명 보호(M11)** | 대기 | S2로 명시적 연기 (현행 `0969ad7` 유지) | **충족** (구조 보존 + 자격증명만 마스킹) | S1에서 공개 출력 즉시 보호 → S2에서 M11 완결 |
| **구현·검증 노력** | 단기 0 / 장기 높음 | **낮음~중간** (0.5~1 단위) | 중간 (1~2 단위) | 단계 분산으로 각 패치 크기·리뷰 부담 최소화 |
| **회귀·혼합 트리 리스크** | 트리 부패 위험 높음 | 낮음 (명확한 분리 커밋) | 중간 (내부 정제 규칙 검증 필요) | **최저** (깨끗한 기준선 위에서 계약 재설계 검증) |
| **2B 착수 시점** | 지연 | **즉시 착수 가능** | 계약 재설계 완료 후 | **S1 병합 직후 2B 병행 착수 가능** |

**종합 권고:**
- **즉시 2B 착수와 2A 착지가 우선이면 `대안 2 → 대안 3` 2단계 실행**을 권고한다(S0 무관 변경 분리 → S1 공개 출력 보호 + 2A 병합으로 0-실패 기준선 확보 → S2로 대안 3의 내부 감사 저장소 계약을 독립 패치로 적용).
- **단일 통합 릴리스가 필수라면 `S0 분리 + 대안 3`**을 적용해 공개 경계와 내부 감사 저장소 계약을 한 번에 확정한다. **대안 1(장기 보류)**은 오너 정책 결정이 지연될 때의 최후 안전장치로만 사용한다.

---

## 3. 2A 잔여 위험 R1–R3 보완 계획 (오프라인 일반 감사 자료 기반)

[2A 재검토 §12.3–§12.5](../verification/evidence-implementation-review-stage2a.md#L182-L222)가 식별한 비차단 잔여 위험 3건은 모두 [`src/base_harness/traffic/store.py`](../../../src/base_harness/traffic/store.py)의 읽기 전용 스냅샷·저널 검사 계층에 국한된다. 모든 보완은 **"원본 DB·WAL·SHM·저널 파일의 바이트 무변경(sidecar-free / zero-mutation audit)"** 불변식을 유지하며, [증거 개선 로드맵](../evidence-improvement-roadmap.md#L43) 원칙에 따라 **계약 변경이 필요한 항목은 부록 A.3·A.6을 먼저 갱신한 뒤** 구현한다.

### 3.1 R1 — 포화 쓰기(Saturated Writer) 하 감사 읽기 기아(지속 `503`)

- **현행 코드 원인 (`traffic/store.py:239-263`)**:
  - `_private_wal_snapshot`이 `traffic.sqlite3`와 `traffic.sqlite3-wal`을 복사한 뒤 `before == (version(path), version(wal))`(inode·size·ctime_ns 완전 일치)을 요구한다. 대기 없이 연속 append하는 writer가 있으면 복사 도중 `-wal` 크기가 매번 커져 5회 시도(1초 예산)가 모두 `503 traffic_store_busy`로 실패한다(2A 재검토 §12.2: 포화 writer에서 15/15 503; 초당 50건 writer에서는 135/135 성공).
- **보완 설계 (2개 옵션 비교 및 권고)**:
  - **권고안 (R1-A: WAL Prefix-Consistent 스냅샷 허용)**:
    1. 복사 전 `before_db = stat(path)`, `before_wal = stat(wal)`, 그리고 **`wal` 앞 32바이트 헤더(`magic`, `format`, `page_size`, `checkpoint_seq`, `salt-1`, `salt-2`)**를 `O_RDONLY | O_NOFOLLOW`로 읽는다.
    2. `traffic.sqlite3`(길이 `before_db.st_size`)와 `traffic.sqlite3-wal`(길이 `before_wal.st_size`)을 사설 임시 디렉터리로 복사한다.
    3. 복사 후 재검증 조건을 다음과 같이 정교화한다:
       - **메인 DB 완전 불변**: `after_db.(ino, size, ctime_ns) == before_db.(ino, size, ctime_ns)` (체크포인트·교체 미발생 보장).
       - **WAL 리셋 미발생 + 단조 증가 허용**: `after_wal.st_ino == before_wal.st_ino` AND `after_wal.st_size >= before_wal.st_size` AND **`after_wal_header[:32] == before_wal_header[:32]`**(`salt-1`/`salt-2` 불변 → 기존 `before_wal.st_size`까지의 프레임이 덮어쓰이지 않음).
       - rollback journal 부재 확인(`_check_rollback_journal`).
    4. SQLite는 사설 사본의 `-wal` 끝부분에 불완전한 트랜잭션이 있더라도 마지막 완전 커밋 프레임(commit marker + 누적 checksum 일치)까지만 안전하게 재생하므로, 체크포인트 없는 포화 append 중에도 **원본 파일에 단 1바이트도 쓰지 않고 일관된 시점 스냅샷을 1회 시도로 확보**할 수 있다.
    5. 체크포인트·WAL 리셋(`salt` 변경, 크기 축소, 메인 DB stat 변경) 시에만 기존대로 백오프 재시도 → `503 traffic_store_busy`(+ `Retry-After: 1`)로 fail-closed 한다.
  - **보수적 대안 (R1-B: 프로토콜/문서 완화만)**:
    - 현행 완전 불변 비교를 유지하고, `503` 응답에 `Retry-After` 헤더와 `error.detail`에 일시 경합 사유를 명시하며 "포화 쓰기 중에는 실행 종료 후 재조회"를 운영 제약으로 문서화한다. 구현 위험은 0이나 liveness 기아는 남는다.
- **오프라인 일반 감사 테스트 (`test-strategy.md` 준수)**:
  - **계약·놓칠 결함**: "체크포인트 없는 포화 append 중에도 사설 WAL prefix 스냅샷으로 일관된 커밋 행을 읽되, 체크포인트·WAL 리셋 시에는 반드시 거부한다."
  - **허용 대조군(포화 append)**: `PRAGMA wal_autocheckpoint=0` 연속 append 자식 프로세스 동작 중 `Harness.search_traffic_page` 호출 → `200`, `matched_total > 0`, `as_of_seq <= writer.progress`, 반환 행 스키마 유효, 원본 DB·WAL·SHM 바이트 불변, 임시 디렉터리 0개.
  - **거부 대조군(체크포인트/salt 리셋)**: 복사 중 강제 `PRAGMA wal_checkpoint(TRUNCATE)`로 WAL 헤더 `salt`와 메인 DB를 변경 → `503 traffic_store_busy`, 임시 디렉터리 0개, 원본 불변.
  - **결함 주입(음성 대조군)**: WAL 32바이트 헤더(`salt`) 비교를 제거하면 체크포인트/salt 리셋 거부 시험이 실패함을 확인.

### 3.2 R2 — 잔존/비활성 Rollback Journal(`PERSIST` 또는 미복구 crash)의 영구 `503` 오분류

- **현행 코드 원인 (`traffic/store.py:210-221`)**:
  - `_check_rollback_journal`이 `traffic.sqlite3-journal`의 `st_size > 0` 여부만 보고 무조건 `TrafficStoreBusy` (`503`, "재시도 가능")를 발생시킨다.
  - 결과적으로 (1) `PRAGMA journal_mode=PERSIST`가 정상 커밋 뒤 남기는 **0-채움 비활성 저널(cold journal, `st_size > 0`, 첫 28바이트 `0x00`)**까지 영구 `503`으로 차단하며, (2) writer가 다시 열지 않는 **미복구 crash hot journal(매직 `d9d505f920a163d7`)**을 "잠시 후 재시도하면 풀리는 일시 경합(`traffic_store_busy`)"과 동일하게 오분류한다.
- **보완 설계 (원본 무변경 유지 + 로드맵 A.3/A.6 선갱신)**:
  1. **저널 헤더 28바이트 읽기 전용 판별 (`_check_rollback_journal`)**:
     - `O_RDONLY | O_NOFOLLOW`로 정규 파일 `traffic.sqlite3-journal`의 앞 28바이트만 읽는다(원본 파일 무변경).
     - **Case 1 — 비활성 `PERSIST` 저널 (`header == b"\x00" * 28` 또는 28바이트 미만 전부 `0x00`)**:
       - 복구할 hot journal이 아니므로 `immutable=1` + `verify_snapshot`(읽기 전후 메인 DB stat + 저널 헤더 28B 재확인)으로 정상 `200` 감사 읽기를 허용한다.
     - **Case 2 — 활성/미복구 Hot Rollback Journal (매직 `d9d505f920a163d7` 일치)**:
       - 감사자가 원본을 쓰기 복구하지 않는 원칙은 유지하되, **일시적 쓰기 경합**과 **소유자 복구 필요 상태**를 구분해 보고한다:
         - 호환성 유지안(권고): HTTP `503`, `error.code = "traffic_store_busy"` 계약을 유지하되 `error.reason = "rollback_journal_recovery_required"`(일시 WAL 경합은 `error.reason = "wal_write_contention"`)를 추가하고, 보고서 `vulnerability_outcomes[].search`에 `busy_reason`을 병기한다. (별도 `503 traffic_store_recovery_required` 코드 분리가 필요하면 로드맵 A.3·A.6 및 기존 `:1055` 단언을 명시적 사유와 함께 먼저 개정한다.)
     - **Case 3 — 알 수 없는 비-0 저널 헤더 (0도 매직도 아님)**:
       - 손상 저널로 간주해 보수적으로 fail-closed(`TrafficSchemaError` → `500 traffic_store_unreadable` 또는 명시적 차단, 원본 불변).
- **오프라인 일반 감사 테스트 (`test-strategy.md` 준수)**:
  - **허용 대조군 (`PERSIST` 비활성 저널)**: `PRAGMA journal_mode=PERSIST`로 커밋 완료된 합성 DB(`traffic.sqlite3-journal` 존재, `st_size > 0`, 첫 28B `0x00`)에서 `/traffic` `200`, 커밋 행 수 일치, 원본 DB·저널 바이트 불변 확인.
  - **거부 경로 (crash hot journal)**: `os._exit(0)`으로 만든 매직 `d9d505f920a163d7` hot journal에서 `503` + `rollback_journal_recovery_required` 구분 + 원본 DB·저널 바이트 불변 + 별도 SQLite 클라이언트 복구 후 `200` 회복 확인.
  - **경계/손상 저널**: 무작위 28B 비-매직 저널 파일에서 fail-closed 오류 + 원본 바이트 불변 확인.
  - **결함 주입(음성 대조군)**: 28B 헤더 판별을 제거하면 `PERSIST` 허용 대조군이 `503`으로 실패하고, hot journal 검사를 제거하면 crash 거부 경로가 실패함을 확인.

### 3.3 R3 — `_copy_snapshot_file` 내부 가드(청크 단위 기한 · 최초 크기 상한) 미검출 공백 해소

- **현행 결함 원인 ([2A 재검토 §12.3](../verification/evidence-implementation-review-stage2a.md#L190-L191))**:
  - `test_audit_expired_private_copy_budget` (`test_reporter_workflow.py:1216`)은 WAL이 1 MiB 미만(단일 청크)이라 `_copy_snapshot_file`의 청크 기한 검사(`store.py:231-232`)를 삭제해도 상위 `_private_wal_snapshot`의 시도 종료 검사(`store.py:255`)가 같은 `503`을 돌려주어 **결함이 미검출**된다.
  - 또한 `size` 상한(`store.py:230, 233`)을 삭제해 EOF까지 읽게 바꿔도 파일 증가 시 `before == after` stat 비교(`store.py:255`)가 같은 `503`을 돌려주어 **복사량 폭주 방어가 미검출**된다.
  - 아울러 [2A 재검토 §3](../verification/evidence-implementation-review-stage2a.md#L43)이 지적한 대로 새 `TrafficStore` 감사 API의 **직접 단위 테스트가 `tests/test_traffic.py`에 부재**하다.
- **보완 계획 (구현 변경 0줄 또는 최소 상수 노출로 직접 단위 테스트 신설)**:
  - **`tests/test_traffic.py`에 저장소 단위 테스트 3종 추가**:
    1. **`test_copy_snapshot_file_aborts_between_chunks_when_deadline_expires`**:
       - **입력**: 실제 3 MiB(3 × 1 MiB 청크) 고정 패턴 합성 파일 + 합성 단조 시계(1청크째 시작 시 `0.0 < deadline(1.0)`, 2청크째 진입 시 `1.5 >= deadline(1.0)`).
       - **직접 관찰값**: `TrafficStore._copy_snapshot_file(src, dst, 3 * 1024 * 1024, 1.0)` 호출 시 `TrafficStoreBusy("snapshot copy deadline exceeded")` 예외 + **`dst.stat().st_size == 1024 * 1024` (정확히 1청크에서 중단, 2·3청크 미복사)** 단언.
       - **허용 대조군**: 기한이 충분한 시계(`0.0`, `0.1`, `0.2`)에서는 예외 없이 `dst.read_bytes() == src.read_bytes()` (3 MiB 완전 일치).
       - **결함 주입 검증**: `store.py:231-232` 삭제 시 예외 미발생 + `dst` 크기 `3 MiB`로 **즉시 실패**.
    2. **`test_copy_snapshot_file_stops_at_initial_size_even_if_source_grows`**:
       - **입력**: 초기 크기 `1.5 MiB` 파일이 첫 청크 이후 `+2 MiB` 더 커진 상태(총 `3.5 MiB` 파일에 `size = 1.5 MiB` 전달, 또는 1청크 완료 후 실제 파일에 `+2 MiB`를 append하는 래퍼로 동시 성장 재현).
       - **직접 관찰값**: `_copy_snapshot_file` 정상 반환 후 **`dst.stat().st_size == int(1.5 * 1024 * 1024)`**이고, 내용 앞 `1.5 MiB`가 원본 초기 범위와 바이트 일치하며, 뒤에 추가된 `2 MiB`는 **단 1바이트도 복사되지 않았음**을 단언.
       - **결함 주입 검증**: `min(size, 1024 * 1024)` / `while size:` 상한을 제거하고 EOF까지 복사하도록 바꾸면 `dst.stat().st_size == 3.5 MiB`로 **즉시 실패**.
    3. **`test_readonly_store_unit_contracts` (2A 저장소 단위 보강)**:
       - `read_only=True`, `open_on_append=True`, `last_seq`, `has_after`, 확장 `count`, `verify_snapshot`, 심볼릭 링크 거부(`traffic.sqlite3` / `-wal` / `-shm` / `-journal`)를 HTTP 계층 없이 직접 단언.
  - **미검증 한계 명시 (`test-strategy.md` 5조)**:
    - 청크 간 기한 검사는 단일 `read(1 MiB)` 시스템 콜이 느린 디스크/네트워크 파일시스템에서 커널 블로킹되는 벽시계 지연을 강제 인터럽트하지 못한다. 이 한계는 테스트 문서와 `docs/api/traffic.md`에 계속 명시한다.

### 3.4 R1–R3 우선순위·노력·위험 요약

| 항목 | 심각도 | 노력 | 구현 변경 필요성 | 우선순위 및 배치 |
| --- | --- | --- | --- | --- |
| **R3** (청크 기한·크기 상한 테스트 공백) | 낮음~중 | **매우 낮음** (단위 테스트 추가만) | 0줄 (기존 `_copy_snapshot_file` 직접 시험) | **즉시 (S1 또는 2A-patch2)** — 비용 대비 결함 검출력 보강 효과가 가장 큼 |
| **R2** (`PERSIST` 비활성 저널 및 hot journal 사유 분리) | 낮음~중 | 낮음 (`_check_rollback_journal` 28B 검사 + 로드맵 A.3/A.6 갱신) | 소규모 (`store.py`, `api.py`, `reporter.py`, 문서) | **단기 (2A-patch2)** — 영구 `503` 오판 해소 |
| **R1** (포화 쓰기 시 WAL prefix-consistent 스냅샷) | 중 | 중간 (WAL 32B 헤더 검증 + 포화/체크포인트 대조 시험) | 중간 (`store.py`, `tests/test_traffic.py`, `tests/test_reporter_workflow.py`) | **단기~중기 (2A-patch2 또는 2B 병행)** — 실시간 실행 중 감사 liveness가 필요하면 R1-A 채택, 종료 후 감사로 충분하면 R1-B로 문서화 |

---

## 4. 권장 실행 순서, 승인 게이트 및 검증 기준

### 4.1 단계별 진행 흐름

```mermaid
flowchart LR
    G0["Gate 0: 무관 변경 분리\n(experiments/, prompts/ 별도 브랜치 이관)"]
    G1["Gate 1: 분리 릴리스 S1 (권고)\n(공개 출력 보호 1단계 + 승인된 2A + R3 단위 시험\naudit/jsonl.py & reader.py는 HEAD 유지)"]
    G2["Gate 2: 호환성 계약 재설계 S2\n(내부 진단 로그 전용 자격증명 정제 계약\n+ R1.4 미결 정책 2건 확정)"]
    G3["Gate 3: 2A-patch2 (R1·R2 보완)\n(로드맵 A.3/A.6 선갱신 → R2 28B 저널 판별\n→ R1 WAL prefix 스냅샷 또는 운영 제약 고정)"]
    G4["Gate 4: 2B 리비전별 조회 착수\n(안정된 0-실패 기준선 위에서 진행)"]

    G0 --> G1
    G1 --> G4
    G1 --> G2
    G1 --> G3
```

### 4.2 코디네이터 승인 결정 체크리스트

| # | 결정 항목 | 선택지 | 본 계획 권고 |
| --- | --- | --- | --- |
| **D-1** | 1548/10 해소 경로 | (1) 전체 보류 / (2) 분리 릴리스 S1 → S2 / (3) 계약 재설계 후 단일 통합 | **(2) 분리 릴리스 S1 → S2** (단일 릴리스 정책이면 (3)) |
| **D-2** | 무관 변경 분리 | `experiments/bank-file-download.json` 별도 브랜치 이관 또는 원복 확인 | **즉시 분리(S0)** — 증거 로드맵 브랜치 오염 제거 |
| **D-3** | `auth_context_id` 공개 형식 (R1.4 #4) | 현행 `ctx-1..999999` 유지 vs 실제 호출자 규약 변경 | **현행 공개 규약(`ctx-N`)을 로드맵 A.0에 명시 승인**, 내부 진단 로그에서는 S2에서 원본 식별자 보존 |
| **D-4** | 서술 내 시스템 경로 치환 (R1.4 #5) | 현행(`/etc/…` 포함 서술 치환, 구조 HTTP 필드 보존) 승인 vs 홈/작업 경로 한정 | **현행 유지 승인 및 로드맵 A.0 명문화** (`test_evidence_download_guards.py:159`로 이미 고정) |
| **D-5** | R1 포화 쓰기 정책 | R1-A (WAL 32B 헤더 검증 prefix 스냅샷) vs R1-B (종료 후 재조회 제약 문서화) | 실시간 감사가 목표면 **R1-A**, 사후(종료 후) 감사만 목표면 **R1-B** + `Retry-After` |

### 4.3 `test-strategy.md` 준수 검증 기준 (일반 오프라인 감사 자료 한정)

모든 단계(S1, S2, 2A-patch2)의 완료 판정은 테스트 통과 개수만으로 하지 않으며, [test-strategy.md](../../engineering/test-strategy.md) 1–5조에 따라 다음을 모두 충족해야 한다.

1. **계약과 놓칠 결함 명시(1조)**: 신규·수정 시험마다 docstring에 보호 계약과 검출 대상 결함 1줄을 기록한다(예: R3 청크 기한, R3 크기 상한, R2 `PERSIST` vs hot journal, R1 WAL salt 리셋, S2 내부 감사 구조 보존 + 자격증명 제거).
2. **독립 기대값(2조)**: 기대값은 고정된 합성 입력(카나리 문자열, 3 MiB 고정 바이트, 커밋 수, 28B 저널 헤더)에서 직접 계산하며, 구현 함수를 다시 호출해 기대값을 만들지 않는다.
3. **거부 경로의 부작용 + 허용 대조군(3조)**: 모든 거부 사례(`503`, `500`, `403`, 심볼릭 링크 거부)에서 오류 응답·원본 파일 바이트 불변·임시 디렉터리 0개를 함께 단언하고, 같은 구조의 허용 대조군(`200`)으로 과도 거부를 구별한다.
4. **호환성 계약 보존(4조)**: `tests/test_architecture.py`, `tests/test_audit.py`, `tests/test_traffic.py`, `tests/test_exports.py`, `tests/test_server.py`, `tests/test_reporter.py`, `tests/test_reporter_workflow.py`, `tests/test_evidence_output_boundaries.py`, `tests/test_evidence_download_guards.py`가 기존 단언을 임의로 약화시키지 않고 모두 통과해야 한다. 최종 병합 게이트에서는 별도 CI/오너가 전체 스위트 HEAD 대비 신규 실패 0건을 확인한다.
5. **독립 실행 기록·결함 주입·미검증 범위 명시(5조)**:
   - 실행 시 사용 Python(`.venv/bin/python`), 작업 트리 `git diff --binary | sha256sum`, 패치 SHA-256, 실행 명령, 통과/실패 결과, 스크래치 사본 결함 주입 결과를 함께 기록한다.
   - **오프라인 일반 감사 검증 명령(본 계획 범위)**:
     ```bash
     cd base-harness
     .venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q \
       tests/test_architecture.py \
       tests/test_audit.py \
       tests/test_traffic.py \
       tests/test_reporter.py \
       tests/test_reporter_workflow.py \
       tests/test_manager_operations.py \
       tests/test_exports.py \
       tests/test_server.py \
       tests/test_revalidation.py \
       tests/test_evidence_output_boundaries.py \
       tests/test_evidence_download_guards.py
     ```
   - **미검증 범위 명시**: 본 계획의 일반 감사 검증 명령은 오프라인 합성 자료와 로컬 루프백 서버만 다루며, 실제 운영 자료 노출 조사, 외부 네트워크 트래픽, 단일 OS 파일 I/O의 커널 수준 장시간 블로킹, 다중 프로세스 동시 리비전 쓰기·비정상 종료 복구, 취약점 자동 검증·재현 시나리오는 검증 범위에 포함하지 않는다.
