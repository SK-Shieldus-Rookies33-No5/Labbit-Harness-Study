# 1단계 출력 보호 후속 수정과 검증 결과

작성 일시: 2026-11-23 11:36 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

**후속 회귀 시험 180건 통과. 전체 스위트의 실패 수는 이번 작업에서 측정하지 않았다.** 로컬 스캔 JSON 보고서의 `run.log_path`를 복구했고, 공개 JSON 정제 시 같은 필드가 제거됨을 확인했다. 워커 진단 JSONL로 브라우저 관찰과 거래 기록을 연결해 자동 취약점 판정을 복원하는 변경은 진행하지 않았다. 독립 리뷰가 보고한 해당 9건의 해결 여부는 미확인이다. [독립 리뷰](evidence-implementation-review-stage1.md)

## 실행 환경과 전후 비교

실행 위치는 `base-harness`, 환경은 Linux 7.3.5-arch1-1, Python 3.12.14, pytest 9.2.0이다. 저장소의 `.venv/bin/python`을 사용했다. 기존 사용자 변경과 완료된 2A 변경이 포함된 작업 트리에서 시험했다. 새 fixture에는 가상 자격증명과 임시 디렉터리만 사용했다.

| 측정 시점(KST) | 트리와 범위 | 결과 |
| --- | --- | --- |
| 11:27 독립 리뷰 기록 | HEAD `0969ad7`, 전체 `tests` | 리뷰 보고값 1,506 통과, 0 실패 |
| 11:27 독립 리뷰 기록 | 리뷰어가 재구성한 1단계 트리, 전체 `tests` | 리뷰 보고값 1,498 통과, 11 실패. 10건은 1단계 회귀, 1건은 별도 실험 설정 변경 |
| 이전 1단계 완료 receipt | 아래 열 개 파일, 당시 2A 시험 추가 전 | 142 통과, 0 실패 |
| 11:30 후속 수정 전 | 현재 트리, 같은 열 개 파일 | 147 통과, 0 실패. 2A의 5건 포함 |
| 11:30 / 11:35 | 전체 `tests` 수집만 수행 | 수정 전 1,514건, 수정 후 1,546건 수집 |
| 11:35 후속 수정 후 | 같은 열 개 파일 | 153 통과, 0 실패 |
| 11:35:22–11:35:28 후속 수정 후 | 열 개 파일 + 신규 출력 경계 시험 + 기존 `test_app` 한 건 | 180 통과, 0 실패 |

이전 receipt의 142건은 다음 명령의 대상이다. 후속 실행에서는 pytest 캐시를 끄고 같은 파일을 지정했다.

```bash
.venv/bin/pytest -o addopts='' -q tests/test_{reporter,reporter_workflow,server,exports,report,architecture,audit,manager_operations,revalidation,auth_incomplete}.py
```

최종 180건 실행 명령은 다음과 같다.

```bash
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q \
  tests/test_{reporter,reporter_workflow,server,exports,report,architecture,audit,manager_operations,revalidation,auth_incomplete}.py \
  tests/test_evidence_output_boundaries.py \
  tests/test_app.py::test_scan_flow_links_finding_log_and_http_record
```

전체 수집은 위 명령의 대상 대신 `--collect-only tests`로 수행했다. 전체 실행 명령은 `.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests`이다. 이번에는 취약점 재현·자동 검증 시나리오를 실행하지 않아 전체 실패 수와 HEAD 대비 실패 수 증감은 **미측정**이다. 기존 10건 중 로컬 보고서 경로 회귀 1건은 원래 단언을 유지한 채 통과했다.

## 출력 경계와 음성 대조군

- 목표의 URL 쿼리, 최종 요약의 Windows 경로, 이벤트의 Bearer 값, 판단 근거의 JSON 비밀번호, 개정 메모의 토큰을 각각 다른 합성 표식으로 검사했다. CSV의 대상·인용 열과 Markdown의 대상·필드 줄에서 HTTP 경로를 확인했고, 서술에 들어간 같은 경로는 치환됨을 별도로 확인했다.
- 공개 정제의 멱등성, 거절 인용의 보조 키 제거, 숫자 예산 보존을 검사했다. 공개용 불투명 식별자는 `ctx-1`부터 `ctx-999999`까지의 예약된 표기를 선택했다. 임의 텍스트·목록 형태의 `auth_context_id`는 마스킹한다. 이 계약은 수집 시점의 인증 문맥 등록 방식을 변경하지 않는다.
- 사용자 정의 CSV·JSON·Markdown·ZIP에서 해석할 수 없는 산출물은 일반 오류로 응답하고 원본 파일은 보존했다. 정상 ZIP은 전달 전후의 멤버 순서와 각 멤버 바이트가 일치했다. 심볼릭 링크, 잘못된 JSON, 객체가 아닌 초기 보고서를 거부할 때 새 리비전 본문이 생기지 않는지 확인했다. [다운로드 계약](../../api/server.md)

독립 리뷰에서 놓친 다섯 가지 변형을 별도 Python 프로세스에서 주입한 뒤 해당 시험 하나만 실행했다. 소스 파일은 변경하지 않았다.

| 결함 | 주입한 동작 | 실패한 신규 시험 | 결과 |
| --- | --- | --- | --- |
| M3 | 라이브러리 바인딩 객체의 생성 직후 정제 생략 | `test_library_binding_omits_rejected_quote` | 1 실패 |
| M9 | 초기 Markdown 보관 시 원문 전달 | `test_baseline_archive_has_clean_copies` | 1 실패. 정상 실행에서는 JSON도 별도 합성값으로 검사 |
| M10 | 재검증 이력을 그대로 JSON 변환 | `test_revalidation_history_redacts_at_write` | 1 실패 |
| M11 | 워커 JSONL 기록 시 원문 전달 | `test_worker_log_credentials_are_removed_on_disk` | 1 실패 |
| M13 | 스캔 Markdown의 텍스트 정제 생략 | `test_internal_report_log_reference_and_public_markdown` | 1 실패 |

변경한 Python 파일의 Ruff 검사와 `git diff --check`도 통과했다. 운영 자료와 실제 대상은 검증 범위 밖이다.

## 후속 패치 경계

후속 작업 시작 시 HEAD 대비 추적 파일 diff의 SHA-256은 `4f08149023a6c6ecbed16f47b23fb38e87d73ebc985686eaab0108c4a8f19881`이었다. 이 스냅샷을 별도 인덱스에 적용해 만든 시작 트리는 `3e8e4bd5ab1dab268394b51fd890cd9ea382d69d`이다. 그 트리에서 이 작업으로 바뀐 소스·계약·시험만 추린 패치의 SHA-256은 `6040dcaae55ea823fb770a4a358b7e0cabfd9f09c4c8c8b0e91e3fe27abcd084`이다. 현재 작업 트리에서 `git apply --reverse --check docs/evidence-management/patches/evidence-stage1-review-fix.patch`가 통과했다. 이 결과 문서는 패치 바깥에 있다. [후속 변경 패치](../patches/evidence-stage1-review-fix.patch)
