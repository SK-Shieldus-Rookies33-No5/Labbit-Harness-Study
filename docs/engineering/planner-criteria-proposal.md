# 실행 전 보고 기준 초안과 명시적 채택
작성 일시: 2026-11-26 11:25 KST (UTC+09:00)
수정 일시: 2026-12-04 16:14 KST (UTC+09:00)

기준 커밋은 `ab58dc4`다. 기존 초안에 대한 Claude의 B1–B5 지적을 반영했다. B6 자동 채택의 설계와 구현은 2026-11-26 Claude가 별도로 검토했다.

## 운영 절차

1. 운영자는 `run-plan propose-criteria SOURCE --output PROPOSAL`을 실행한다. 명령은 실험 JSON을 로컬에서 검증하고 목표가 지원 표의 문구와 정확히 일치할 때만 고정 템플릿을 적용한다. 작성한 JSON 초안에는 템플릿 ID, 버전, 목표 문구, 원본의 SHA-256, 구조적 검증 범위, 제안된 기준이 들어간다. 운영자가 지정한 경로에 새 비공개 파일로 저장한다.
2. 운영자는 초안의 목표와 구조적 범위를 읽고 채택 여부를 결정한다. 플래너·모델·제공자·대상 호출은 0회다. 모델 교환 감사 기록을 생성할 입력이나 호출이 없다.
3. 운영자가 채택할 때 `run-plan adopt-criteria SOURCE PROPOSAL --output NEW_CONFIG`를 실행한다. 명령은 현재 원본으로 초안 바이트를 다시 계산하여 제출 초안과 정확히 대조한다. 원본이 변경됐거나 초안에 편집이 들어갔으면 초안을 다시 작성해 검토해야 한다. 채택 명령은 원본 JSON의 모든 기존 필드를 복사하고 `criteria`만 추가한다. 새 설정은 상대 경로 해석을 보존하기 위해 실제 원본과 같은 디렉터리에 쓴다. 출력 경로가 이미 존재하면 두 명령 모두 거부한다.
4. 운영자는 채택 뒤 별도로 새 설정을 실행할 수 있다. 기존 실행기는 명시적 `criteria`를 읽고 현재 `start_run` 계약으로 고정한다. 원본 및 초안 경로는 일반 실행의 입력이 아니다. 설정 파일 이력과 운영자가 보관하는 초안을 사용해 출처를 대조할 수 있다.

실행 시 자동 채택은 `experiment-1` 설정의 불리언 `auto_criteria` 필드(`true`/`false`, 기본값 `false`)로 제어한다. `auto_criteria: true`이고 `criteria`가 없으면 목표 문구와 무관하게 기준을 실행 전에 자동 채택한다(`auto_criteria: true`와 명시적 `criteria`의 동시 선언은 검증에서 거부한다). `file_download` 대상 설정이 있으면 `file-download-verification-v1` 기준을 선택하여 같은 실행의 전용 검증기 증거를 요구한다. 그 외에는 `evidence-inventory-v1` 고정 템플릿을 선택한다. 실행기는 선택한 기준을 실행 명세와 `experiment.effective.json`에 기록하고, `criteria_approval`에 선택한 템플릿을 남긴다. 실행 명세는 공개 보고서에도 기록된다. 원본 설정은 수정하지 않는다. `auto_criteria`가 `false`이거나 생략된 경우와 명시적 `criteria`는 자동 채택 대상이 아니다. `--auto-approve-in-scope`는 HTTP 요청 승인에만 영향을 주며 기준을 선택하지 않는다.

## 표현 가능한 범위

| 운영자가 선언한 `objective` | 결과와 근거 |
| --- | --- |
| `Produce a nonempty inventory of evidence snapshot IDs for this run.` | `evidence-inventory-v1` 템플릿. 정산의 `evidence_inventory` 생산자가 같은 실행의 스냅샷 ID로 구성한 비어 있지 않은 `snapshot_id` CSV 한 개를 요구한다. 판정 등급을 기록하는 실행에서는 엔진이 고정한 승인 수집 기록 ID(`collected-…`)가 그 열에 들어간다([전달 형식](portable-run-storage.md)). |
| 자유 문장, 내용·커버리지·보안 조건, 또는 위 문장에 조건을 덧붙인 목표 | `unrepresentable`. 현재 문법은 대상·스냅샷 내용·종류·완전성을 판정하지 않는다. |

증거 목록 템플릿의 범위는 같은 실행 소속 스냅샷 ID 1개 이상의 구조적 존재성이다. `file_download` 설정이 있는 실험은 전용 검증기의 완전한 요청 순서와 근거 있는 판정을 요구하며, 다른 사이트 기능 탐색의 완전성을 대신 판정하지 않는다. `worker_output`은 모델이 쓴 텍스트를 사용하고 일반 `receipt`에는 현재 이 흐름의 운영 생산자가 없다.

## 검토 지적과 인수 기준

- **B1 · 생략과 명시적 입력.** 관리 명령으로 초안을 작성·채택한다. 일반 `run`에서 기준을 생략하면 `criteria_unspecified`/2로 정산되며, B6의 자동 채택만 예외다. 명시한 기준은 빈 객체, 빈 규칙 배열 및 선택 방식까지 포함해 보존한다. 두 관리 명령은 원본에 `criteria` 키가 존재하면 거부한다. `check`와 유효 설정 직렬화는 기존 계약을 사용한다.
- **B2 · 표현력.** 위 표로 허용 범위를 고정한다. 합성 스냅샷을 넣었을 때 채택된 설정이 충족되는 경우와, 스냅샷이 없거나 다른 실행에 속해 충족되지 않는 경우를 기존 생산자와 정산으로 대조한다. 미채택 원본은 같은 실행 소속 스냅샷을 줘도 `criteria_unspecified`다.
- **B3 · 고정 시점.** 두 관리 명령은 `start_run` 이전의 독립된 로컬 작업이다. 실행 ID 예약, 실행 디렉터리 생성, SQLite 쓰기, 제공자 설정 읽기가 없다. JSON을 완성한 뒤 같은 출력 디렉터리의 임시 파일을 사용해 기존 경로와 충돌하지 않을 때만 결과를 게시한다.
- **B4 · 출처와 호환성.** SHA-256과 템플릿 버전은 초안 파일에만 기록한다. 채택 설정의 `criteria`는 기존 규칙 스키마를 사용한다. 기존 정산 해시, 평가 버전, SQLite 스키마, 감사 요구사항과 게시 보고서는 기존 경로에서 처리한다.
- **B5 · 종료와 산출물.** 아래 표의 상태는 관리 명령의 결과다. 두 명령은 어떤 경우에도 실행 판정이나 감사 행을 게시하지 않는다. 명령 인자 구문 오류는 argparse 종료 코드 2를 사용한다.
- **B6 · 자동 채택.** `run --auto-approve-in-scope`와 지원 목표·`criteria` 생략을 함께 주면 실행 시작 전에 템플릿 기준이 고정된다. 유효 설정과 공개 보고서에는 자동 채택 출처가 남고 원본은 유지된다. 명시적 빈 기준 및 지원하지 않는 목표는 덮어쓰지 않으며, 기존 정산 판정을 따른다. 실제 SQLite 정산에서 필수 증거가 없을 때 `required_evidence_unverified`를, 옵션을 끄면 `criteria_unspecified`를 확인한다.

| 관리 명령 결과 | 종료 코드 | 해당 호출이 남기는 산출물 |
| --- | ---: | --- |
| `proposed` | 0 | 검토용 초안 한 개 |
| `adopted` | 0 | 명시 기준이 추가된 새 설정 한 개 |
| `unrepresentable` | 64 | 없음 |
| `criteria_already_present` | 64 | 없음 |
| `invalid_config`, `invalid_proposal`, `invalid_output`, `output_exists`, `output_error` | 64 | 없음. 충돌 시 기존 경로를 보존한다. |
| 키보드 인터럽트 `interrupted` | 130 | 게시 전이면 없음. 게시가 끝났으면 완성된 파일 한 개가 남는다. |

두 명령의 계약은 실제 CLI 진입점에서 합성 설정으로 검증한다. 성공·거부 모두 원본 바이트와 생성된 경로를 대조하고, 기존 설정 로더와 실제 SQLite 정산에서 기준의 동작을 검증한다.

## B6 검토 및 검증 기록

- 기준: `ab58dc4`와 2026-11-26 작업 트리 스냅샷. 최초 Claude 독립 검토에서 **설계 조건부 통과, 구현 미통과**: 자동 채택 출처가 공개 보고서에 없고, 옵션 비활성 대조·SQLite 판정 조회·원본 바이트 보존 검사가 빠졌다.
- 반영: 실행 명세 메타데이터를 통해 출처를 공개 보고서에 남겼다. README와 플래너 문서를 갱신했다. 옵션 비활성, 명시적 기준, 원본 바이트, 닫힌 실행 DB의 게시 판정을 테스트했다. 수정본의 Claude 독립 재검토 결과는 **설계 통과, 구현 통과**다. 남은 낮은 위험 항목은 직접 생성한 `ExperimentConfig`의 `criteria_declared` 기본값과 저장·복원 계약까지는 다루지 않는 제자리 SQLite 조회다.
- 실행: `PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -q -o addopts='' tests/test_criteria_drafting.py tests/test_experiment.py tests/test_objective_settlement.py` → 96개 통과. `.venv/bin/ruff check src/base_harness/run_plan.py tests/test_experiment.py` 및 `git diff --check` 통과. 합성 모델·로컬 SQLite만 검증했으며 실제 제공자 실행은 검증하지 않았다.
