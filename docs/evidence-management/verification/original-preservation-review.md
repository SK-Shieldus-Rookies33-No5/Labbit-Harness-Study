# 명시 제출 원본 보관 후보 — 독립 검토

작성 일시: 2026-11-23 15:37 KST (UTC+09:00)

대상은 현재의 원본 보존 후보(`src/base_harness/reviewer_vault.py`, `src/base_harness/original_receipts.py`, 서버·보고서 연결, `tests/test_original_preservation.py`)다. [결과 문서](original-preservation-results.md)(SHA-256 앞 16자 `7f6345de63872e83`)와 함께 [test-strategy.md](../../engineering/test-strategy.md)에 대조했다. 일반 합성 fixture(임시 디렉터리, 무작위 32바이트 합성 키, 고유 canary가 든 합성 바이트, loopback HTTP)만 사용했다. 실제 비밀·운영 자료·실제 키는 열지 않았고, 구현과 실행 도구도 바꾸지 않았다. 결함 주입은 스크래치 사본에서만 수행했다.

## 1. 판정

**기능 승인(조건부, 비차단).** 재시작 후 바이트 동일 복구, 미제출·부재·실패 표시, 키와 경로 경계, 서명·run 격리, 공개 경로의 비노출, 기존 보고서 호환성을 독립 프로브로 확인했다. 시험 공백 2건과 운영상 전제(§5)는 배치 전에 문서화하고 보강해야 한다. 이 판정은 작업 트리 전체의 병합 차단(1단계 원인, [단계 1 리뷰 부록 R2](evidence-implementation-review-stage1.md))이나 배포 금지를 바꾸지 않는다.

## 2. 후보 지문

| 항목 | 값 |
| --- | --- |
| 추적 diff (`git diff --binary \| sha256sum`) | `0a07a430…98b1765` (15:35·15:37 KST 동일) |
| `reviewer_vault.py` | `703c2e9e…fb68046`, 239줄 |
| `original_receipts.py` | `3178bc33…88bef5d2`, 72줄 |
| `tests/test_original_preservation.py` | `eb867164…409f9400c70`, 6건 |
| 서버 연결 | `app.py:183-199`(32바이트 공개키 고정), `:596`·`:599`(리비전 조회·내보내기에 공개키 전달), `server/api.py:1250-1280`(`original_evidence_ids`·`original_unavailable_reason`), `:1713-1772`(보관 참조 재검증), `report/revision_view.py:339-365` |

## 3. 독립 확인 (합성, 오프라인)

| 관점 | 관찰 | 판정 |
| --- | --- | --- |
| 재시작 후 바이트 동일 | NUL·CRLF·비 UTF-8·가짜 쿠키 canary를 담은 바이트를 새 프로세스로 `submit`했다(`preserved`, ID 113자). 서버를 새로 만들어도 리비전은 `receipt_verified`였다. 새 프로세스의 `read`가 만든 파일은 **입력과 바이트가 같고 권한은 0400**이었다. vault 파일 어디에도 평문 canary는 없었다. | 충족 |
| 미제출·부재·실패 표시 | 리비전 0은 `legacy_unknown`, ID와 함께 제출하면 `receipt_verified`, ID 없이 제출하면 `not_submitted`, `original_unavailable_reason=already_masked`이면 `unavailable`이다. ID와 사유를 동시에 보내면 400이다. CLI에서 `already_masked` 종류, 빈 입력은 `original_unavailable`로 객체를 만들지 않았다. 16 MiB+1 입력은 `submission_too_large`(종료 1)였고 봉인 객체 수는 0이었다. | 충족 |
| 키 경계 | 키를 FD 0으로 주면 `reviewer_key_required`, 키 파일이 0644면 `unsafe_key`, 키가 공개 runs 안에 있으면 `unsafe_key`, vault가 runs 안이면 `unsafe_storage`였다. 다른 runs 루트로 vault를 열면 `access_denied`(HKDF info에 루트가 결합됨), 틀린 키면 `access_denied`였고 복구 파일은 생성되지 않았다. | 충족 |
| 복구 출력 경계 | 출력 경로가 runs 안이거나 공개(0755) 디렉터리면 `private_output_required`였다. 이미 있는 출력 이름이면 실패(덮어쓰지 않음)지만, 코드는 `storage_or_input_failure`로 일반화되어 있다. | 충족(오류 코드는 §5 권고) |
| 서명·run 격리 | run_one 영수증을 run_two 리포트에 넣으면 400, 서명 한 글자를 바꾸면 400, `read --run run_two`는 `access_denied`(출력 없음)였다. 서로 다른 두 봉인 객체의 바이트를 맞바꾸면 `integrity_failure`(출력 없음)였다. GCM AAD에 run과 ID가 결합되어 있기 때문이다. | 충족 |
| 공개 서버 권한 경계 | 서버는 공개 검증키만 받는다(`app.py:183-199`). 원본 조회 경로는 `/runs/run_one/originals/{id}`와 리비전 하위 경로 모두 404다. 서버 쪽 import는 `original_receipts`(검증 전용)뿐이고 `reviewer_vault`는 import하지 않는다. `test_architecture`가 이를 공유 계약으로 등록했다. | 충족 |
| 공개 API·로그·ZIP 비노출 | `/result`, `/events`, 리비전 목록·본문, 기본 JSON·Markdown·CSV, 리비전 JSON, `/traffic`, 기본 ZIP과 리비전 ZIP의 모든 멤버(모두 200)에서 canary 0건, 공개 runs 트리의 모든 파일에서도 0건이었다. | 충족 |
| 보관 참조 위조 | 리비전 파일의 `original_evidence`를 `{"status":"receipt_verified","ids":[]}`나 추가 키가 있는 형태로 바꾸면 GET이 422 `revision_unreadable`이었다. 허용되지 않은 사유는 422 `original_reference_unverifiable`이었다. | 충족(시험 공백은 §4) |
| 기존 보고서 호환성 | ID 없이 POST하는 기존 흐름은 200이고 `not_submitted`로 표시된다. 리비전 0은 `legacy_unknown`이다. 관련 203건(기본 ZIP 골든, `test_exports`, 2B·3 시험 포함)이 통과했다. | 충족 |
| **공개키 없이 재시작** | 공개키를 설정하지 않은 매니저로 재시작하면, ID가 있는 리비전은 **422 `original_reference_unverifiable`**이고 ID가 없는 리비전은 200이다. 안전한 방향의 실패지만, 키 설정을 잃거나 바꾸면 해당 리비전 조회·내보내기가 모두 멈춘다. | 운영 전제 §5-2 |

## 4. 시험 범위와 결함 주입

- 결과 문서의 15개 파일 명령을 3회 실행해 **3회 모두 203 통과**(11.20–11.30초)였다. 203건은 원본 보존 6건과 2A·2B·3·출력 경계 관련 회귀를 합친 선택 범위이며 **전체 제품 스위트가 아니다.**
- 결함 주입(스크래치 사본, `tests/test_original_preservation.py` 6건):

| 변형 | 결과 |
| --- | --- |
| 서버 측 영수증 서명 검증 생략 | 2건 실패(검출) |
| 키 파일 권한 검사 제거 | 1건 실패(검출) |
| 암호화 AAD에서 run·ID 제거(복호 측은 유지) | 1건 실패(검출, 비대칭 변형) |
| **복구 출력의 runs 내부 금지 제거** | **6건 통과(미검출).** 출력 상위 디렉터리의 소유자·0700 검사가 같은 결과를 내는 중복 방어 덕분이다. 검토자가 쓸 수 있는 0700 하위 디렉터리를 runs 안에 둔 배치에서는 평문 복구 파일이 공개 트리에 생길 수 있다. |
| **리비전 조회의 저장 참조 동일성 검사 제거**(`revision_view.py`의 `reference != checked`) | **6건 통과(미검출).** 본 검토의 위조 프로브를 같은 변형에 실행하자 `{"status":"receipt_verified","ids":[]}` 위조가 **200으로 제공**되었다(현재 코드는 422). 거짓 "영수증 확인" 표시를 막는 유일한 검사인데 시험이 없다. |

## 5. 운영상 전제와 권고 (비차단)

1. **OS 격리는 시험되지 않았다.** 결과 문서도 같은 UID에서는 악성 로컬 코드와의 격리가 없다고 밝힌다. 합성 시험은 같은 계정에서 경로·권한 검사만 확인했다. 배치 조건(검토자 별도 계정 또는 격리 마운트, vault·키·복구 디렉터리 소유권)을 운영 체크리스트로 고정하고, 별도 계정에서 서버 프로세스가 키·vault를 읽지 못함을 배치 전에 확인하라.
2. **공개키 설정 의존.** 공개키 누락·교체 시 ID가 있는 리비전 전체가 422가 된다. 키 교체와 다중 검토자를 지원하지 않는다는 점, 그리고 공개키를 백업·고정하는 절차를 server.md 운영 절에 명시하라.
3. **시험 보강:** (a) 저장된 `original_evidence`의 상태 위조(`receipt_verified`+빈 ids, 추가 키)가 422인지 단언하는 시험을 추가하라. (b) 검토자 소유의 0700 디렉터리를 runs 안에 두고 복구를 시도했을 때 `private_output_required`인지 단언하는 시험을 추가하라.
4. **오류 코드:** 기존 출력 이름 충돌이 `storage_or_input_failure`로 나온다. 결과 문서의 "이미 있으면 실패"와 같은 의미의 전용 코드(예: `output_exists`)를 고려하라.
5. **영수증의 의미:** 영수증은 보관 당시 그 run에 객체가 봉인되었다는 서명일 뿐이다. 내용 해시를 공개하지 않으므로 공개 측은 어떤 원본인지 대조할 수 없고, 현재 존재 여부도 보증하지 않는다. 문서화된 설계이며, 검토자 UI와 보고서 문구가 이를 넘는 의미로 읽히지 않게 하라.

## 6. 명령

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_original_preservation.py tests/test_revision_export_limits.py tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py   # 203 (전체 스위트 아님)
```

독립 프로브는 세션 스크래치에 있으며 저장소에는 커밋하지 않았다. 실행 방식은 `PYTHONPATH=tests` 상태에서 저장소 시험의 `call`/`server` 헬퍼를 재사용한다.

- `orig/test_probe_orig.py` 2건: 흐름·재시작·격리·비노출, 키·경로 경계
- `orig/test_probe_forge.py`: 보관 참조 위조
- 결함 주입 5종
