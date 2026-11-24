# 명시 제출 원본의 보관·공개 보고서 참조·권한 조회

작성 일시: 2026-11-23 15:32 KST (UTC+09:00)

검토자 프로그램은 `submit --kind original`의 표준 입력에서 받은 바이트를 암호화한다. 수집기·프록시·에이전트에서 원본을 가져오지 않는다. 공개 보고서는 선택한 run의 서명된 ID만 받는다. 과거 파일을 탐색하거나 마스킹된 문장을 되돌리는 과정은 없다. [유즈케이스 UML](../../diagrams/original-preservation-usecases.svg) · [PlantUML 원본](../../diagrams/original-preservation-usecases.puml) · [HTTP 명세](../../server.md)

### 권한 경계

- Linux에서 검토자 계정의 전용 저장 위치를 준비한다. 서로 신뢰하지 않는 일반 서버·에이전트와 검토자는 **별도 OS 계정 또는 격리된 마운트**를 사용해 일반 프로세스가 검토자 키·vault·복구 파일에 접근하지 못하게 한다. 같은 UID가 같은 파일과 프로세스 FD에 접근 가능한 환경은 악성 로컬 코드와의 격리를 제공하지 않는다. 합성 시험은 새 Linux 계정을 만들지 않고 키 없는 경로와 틀린 키를 검증했다.
- vault와 실제 서비스의 공개 runs 루트를 중첩시키지 않는다. 초기화할 부모는 검토자 소유이고 다른 사용자가 쓸 수 없어야 한다. vault는 0700, 게시 파일은 0400이다. 디렉터리 구성요소를 링크 추종 없이 연다. 복구도 vault와 runs 밖의 검토자 소유 0700 디렉터리에 새 0400 파일로만 게시한다.
- 무작위 32바이트 키는 별도 개인 파일 또는 개인 파이프로 FD 3 이상에서 전달한다. 키 파일은 자기 소유·단일 링크·그룹/기타 권한 없음이며 vault와 runs 밖이어야 한다. 키를 명령행 문자열·환경 변수·HTTP에 넣지 않는다. 일반 서버에는 초기화 결과의 **공개 검증키**만 설정한다.
- HKDF-SHA256으로 무작위 vault salt, 설정한 공개 루트와 용도 값에서 Ed25519 서명용 키와 AES-256-GCM 키를 분리한다. 객체마다 무작위 128비트 ID와 96비트 nonce를 생성한다. GCM 인증 데이터와 영수증 서명은 run 및 ID에 결합된다. 공개 ID에는 내용 해시·경로·파일명·원문이 없다.
- 보관 바이트를 기록하고 파일·디렉터리를 fsync한 뒤에만 영수증을 출력한다. 원자적 링크 게시는 기존 이름을 덮어쓰지 않는다. 조회는 전체 인증을 통과한 뒤에만 복구 파일을 쓴다. 표준 출력은 JSON 상태, 오류 출력은 고정 코드다. 영수증은 보관 당시 성공을 증명한다. 현재도 파일이 존재하는지는 권한 조회 때 확인한다.

### 사용법

검토자 계정에서 실행한다. 예시의 공개 runs 경로는 서비스의 정규 절대 경로로 설정한다. 입력 파일을 여는 주체는 검토자다.

```bash
umask 077
review_base="$HOME/.local/share/base-harness-review"
mkdir -p -m 700 "$review_base" "$review_base/recovered"
review_key="$review_base/reviewer.key"
vault="$review_base/vault"
public_runs=/srv/harness/runs

# 최초 한 번. 기존 키가 있으면 덮어쓰지 않는다.
python -c 'import os,sys; from pathlib import Path; f=Path(sys.argv[1]).open("xb"); f.write(os.urandom(32)); f.close()' "$review_key"
reviewer() {
  .venv/bin/python -m base_harness.reviewer_vault \
    --vault "$vault" --runs-root "$public_runs" --key-fd 3 "$@" 3<"$review_key"
}
reviewer init
reviewer submit --run run_one --kind original < "$approved_original_file"
```

`init` 결과의 64자리 16진수 `public_verification_key`를 운영자가 신뢰된 구성 경로로 고정한다. HTTP 요청은 검증키를 지정할 수 없다.

```python
harness = Harness(config, original_receipt_public_key=bytes.fromhex(pinned_public_hex))
manager = harness.create_manager(out_dir=public_runs)
```

제출 성공 응답의 `evidence_id`를 기존 `POST /runs/run_one/report`의 배열에 넣는다. 아래 자리표시자는 수령한 전체 ID로 대체한다.

```json
{"auto_discover": false, "original_evidence_ids": ["<evidence_id>"]}
```

새 리비전 JSON·Markdown 및 리비전 지정 trace에 참조가 남는다. 연결 단위는 명시적으로 선택한 **run의 보고서 리비전**이다. 영수증은 개별 판정·인용의 진위를 증명하지 않는다. 이후 리비전에도 같은 참조를 넣으려면 그 ID를 다시 제출한다. 이미 발행된 리비전에는 소급해 쓰지 않는다.

다시 시작한 검토자 프로세스에서 같은 키와 vault를 사용한다. 일반 서버나 트래픽 DB는 필요하지 않다.

```bash
reviewer read --run run_one --evidence-id "$evidence_id" \
  --output "$review_base/recovered/review-001.bin"
```

복구 출력이 이미 있으면 실패한다. 복구 파일은 검토자가 명시적으로 만든 평문이며 보관·반출 권한을 별도로 관리한다. 강제 종료 시 미완성 임시 파일이 남을 수 있어 복구용 디렉터리 전체에 개인 권한이 필요하다.

### 부재와 실패

| 입력 또는 상태 | 관찰할 수 있는 결과 |
|---|---|
| 이미 정제된 자료 또는 미수집 | `submit --kind already_masked` 또는 `--kind not_collected`는 `original_unavailable`을 반환하고 객체·ID를 만들지 않는다. |
| 빈 입력, 공개 runs/자체 vault 안 일반 파일을 표준 입력으로 지정 | `empty_submission` 또는 `stored_copy`. 파이프를 통해 들어오는 바이트의 출처는 검토자의 명시 선언에 의존한다. |
| 16 MiB 초과 | 단일 객체 메모리 경계다. `failed/submission_too_large` 및 종료 코드 1을 반환하고 일부만 보관한 영수증은 발급하지 않는다. |
| 객체 쓰기·게시·동기화 실패 | `failed/storage_failed`. ID를 반환하지 않는다. 게시 후 영수증 전달 전 중단되면 연결되지 않은 암호문이 남을 수 있다. 이를 자동 삭제하지 않는다. |
| 보고서에 ID 없음 | `not_submitted`는 이번 리비전에 영수증이 제출되지 않았다는 뜻이다. 원인을 알면 POST의 `original_unavailable_reason`으로 `unavailable`과 사유를 기록한다. 사유와 ID를 동시에 쓸 수 없다. 과거 미기록은 조회 시 `legacy_unknown`이다. |
| 틀린 검토자 키·다른 run, 객체 소실, 암호문 변조 | 각각 `access_denied`, `original_missing`, `integrity_failure`. 인증 실패 시 복구 파일을 생성하지 않는다. 불안전한 경로·파일 권한도 거절한다. |

객체 추가와 권한 복구만 제공한다. OS 관리자나 검토자의 직접 삭제, 장치 고장, 키 분실을 막는 WORM 장치·백업·키 교체·검토자별 역할 관리는 구현하지 않았다. 장기 복구를 위해 키와 설정·암호문의 백업을 별도로 관리해야 한다. 설정한 runs 루트나 키를 바꾸고 재초기화하는 방식으로 기존 객체를 복구할 수는 없다.

### 오프라인 시험 결과

NUL·비 UTF-8·CRLF와 고유 가짜 자격증명이 포함된 합성 입력, 임시 파일시스템과 loopback HTTP를 사용했다. 운영 자료·실제 로그·실제 키는 열지 않았다.

| 검증 조건 | 결과 |
|---|---|
| 원본 제출 → 보고서 → 재시작 → 복구 | 각 CLI 호출은 새 프로세스였다. 새 매니저는 공개키만으로 서명된 참조를 검증했다. 복구 파일의 바이트는 입력과 완전히 같고 권한은 0400이었다. |
| 공개 출력 | 합성 run 트리, 이벤트·보고서, 일반 JSON/Markdown/CSV/ZIP 및 리비전 ZIP의 모든 멤버에서 원문 canary를 찾지 못했다. 원본 HTTP 필드는 400, 원본 조회 URL은 404였다. private CLI 모듈 import를 차단한 일반 보고서도 정상 발행됐다. |
| 타 run·위조·변조 | 다른 run에서 같은 영수증 첨부·복구를 거부했다. 서명 1글자 변경 시 리비전 발행을 거부했다. 조작한 합성 보관본의 GET·내보내기는 422였다. 암호문 1바이트 변경과 다른 정상 암호문 치환 모두 인증 실패였다. |
| 불변성과 실패 | 난수 ID 충돌과 게시 오류 주입 시 기존 봉인 파일 바이트가 유지됐고 실패한 제출에는 ID가 없었다. 앞선 리비전과 기존 복구 파일도 보존됐다. 마스킹·미수집·빈 입력·초과 입력은 객체를 만들지 않았다. |
| 키·경로 권한 | 잘못된 키, 공개 루트 안의 키·vault·복구 파일, 그룹/기타 권한이 열린 키·vault, 링크로 바뀐 객체를 거부했다. |

```sh
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_original_preservation.py tests/test_revision_export_limits.py tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py
.venv/bin/ruff check src/base_harness/{app,reviewer_vault,original_receipts,server/api,report/reporter,report/revision_view,report/revision_export}.py tests/{test_original_preservation,test_architecture}.py
git diff --check
```

2026-11-23 15:30 KST 관련 15개 파일 **203 통과, 실패 0건(11.36초)**. Ruff와 diff 검사 통과. UML은 로컬 PlantUML의 Smetana 레이아웃으로 SVG를 렌더해 XML과 액터 레이블을 검사했다. 전체 제품 스위트·실운영 배치·독립 보안 검토는 미실시다.
