# 저장된 증거 개선 계획 3안 독립 평가 및 종합 권고 (Antigravity)

작성 일시: 2026-11-23 10:56 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

평가 대상: [evidence-plan-claude.md](evidence-plan-claude.md) · [evidence-plan-opencode2.md](evidence-plan-opencode2.md) · [evidence-plan-codex.md](evidence-plan-codex.md)  
평가 기준: `base-harness` `0969ad7` 실제 코드·테스트 계약([`test_architecture.py`](../../../tests/test_architecture.py), [`test_exports.py`](../../../tests/test_exports.py), [`test_reporter.py`](../../../tests/test_reporter.py), [`test_reporter_workflow.py`](../../../tests/test_reporter_workflow.py), [`test_server.py`](../../../tests/test_server.py)) 및 [planner-objective-and-session-goals.md](../background/planner-objective-and-session-goals.md)의 사후 감사 요구사항.  
범위: **사후 감사(저장된 증거의 보호·검색·과거 리비전 조회·인용/ZIP 추적성) 설계 평가 전용**. 신규 수집·스캐너 자동화 및 코드 변경은 제외한다.

---

## 1. 3안 총괄 비교

| 항목 | Claude 안 | OpenCode2 안 | Codex 안 |
| --- | --- | --- | --- |
| **문서 성격·밀도** | 172줄. 코드 라인(`G1`~`G9`), API 경로, 테스트 `T1`~`T12`까지 가장 구현 친화적 | 39줄. 감사 불변식·정확성 원칙 중심의 고밀도 개념 설계 | 49줄. DB 시점 고정·보안 fail-closed·버전 분리가 균형 잡힌 아키텍처 설계 |
| **거절 인용문 처리** | 마스킹 + 원문 길이·SHA-256 앞 12자 보존 (**오라클 위험**) | 비밀·경로 제거, 불가능 시 이유 코드만 기록 | 사유 코드·항목만 남기고 불필요한 원문 **생략** (가장 안전) |
| **호스트 경로 vs HTTP 경로 구분** | `_mask_text_full` 일괄 준용 (LFI 증거 오탐 위험) | 무해한 대조 문구 생존 시험 명시 (구분 규칙은 추상적) | 호스트 절대 경로 치환 vs HTTP 필드 경로·상대 멤버명 보존 **명시** |
| **검색 범위·`exact total`** | `total` 페이지 길이 유지, COUNT 전면 기각(SQL 경로도 연기), `has_more=null` 허용 | `total` 유지 + `matched_total`(미상 시 `null`), 2,000/2,001 경계 peek | `total` 유지 + 상한 `seq` 고정 + 계산 가능 시 `matched_total`, 2,000/2,001 peek |
| **인용 검증 정밀도** | `quote_found_in_field: true`, 자동 관찰은 `quote` 유무로 라벨 구분 | 유니코드 반열림 구간 `[start, end)`, `[masked]`-only 인용 무효화 | 정제 후 위치 재대조, `[masked]`-only·모호 위치 무효화, 항목 간 스냅샷 공유 명시 |
| **과거 리비전·legacy 조회** | 비재작성 + 읽기 시 정제 + `script/` 점검 도구; 미지 스키마도 본문 반환(`restorable=false`, **위험**) | 비재작성 + 읽기 시 정제, `legacy_unknown`, 현 DB 제거 자급성 시험 | 비재작성 + 읽기 시 정제, 미지·손상 형식 fail-closed, 메타만 남으면 사유 반환 |
| **ZIP 호환성·비파괴성** | `verdicts.json` 신설 (**기존 5종 멤버 계약 파손**), `exports/run-r{n}.evidence.zip` | 단일 읽기 모델 + 임시 조립(기존 멤버 호환 전략 미명시) | 기존 ZIP 계약 유지 + 확장 별도 버전, 바이트 스트림 생성 (프로토콜 연결 미명시) |
| **공통 누락 코드 결함** | `api.py:1581` JSON export `raw_bytes` 무시, `api.py:1569` CSV 경로 미제거, `app.py:709` `revalidate_run` 빈 DB 생성, `test_architecture.py` 경계, `CSV_COLUMNS` `objective_outcome` 누락 | 위 코드 지점 전부 미매핑 + `test_reporter.py:1195` 레거시 경로 계약 미분석 | `api.py:1581` JSON export 버그, `app.py:709` `revalidate_run` 빈 DB 생성, `test_architecture.py` 경계, `text_query` 5,000건 상한 시험, `CSV_COLUMNS` 누락 |

---

## 2. Claude 안 평가 ([`evidence-plan-claude.md`](evidence-plan-claude.md))

### 2.1 고유 제안
1. **거절 인용문 대조용 지문 보존**: 거절된 `quote`를 마스킹하되 **원문 길이 + SHA-256 앞 12자리**를 함께 남겨 요청자가 자기 입력과 대조할 수 있게 함(§3 단계 1).
2. **취약점 단건 드릴다운 API**: `GET /runs/{id}/report/revisions/{n}/vulnerabilities/{vid}`로 특정 리비전의 판정 항목·`vulnerability_outcomes`·스냅샷 발췌를 한 번에 조회(§3 단계 3).
3. **읽기 전용 오프라인 노출 점검 스크립트(`script/` 하위)**: 기존 디스크 파일을 재작성하지 않고 평문 후보 파일 목록만 보고해 운영자가 재작성 여부를 별도 결정하게 함(§4.1).
4. **기계 사실 중심 ZIP 멤버(`verdicts.json`)**: "검증됨" 대신 `quote_found_in_field: true`만 기록해 파일 검증과 논리적 입증 판단을 언어적으로 분리(§3 단계 4).
5. **실행 전 수동 동선 선검증 + 단계 2/3 병렬화**: 기존 보고서 1건으로 결론→근거 동선을 수동 확인한 뒤 착수하고, 단계 1 이후 2·3을 병렬 추진(§8).
6. **알 수 없는 리비전 스키마의 부분 응답**: 미지 `REPORT_REVISION_SCHEMA_VERSION`에서 본문은 정제해 돌려주고 `restorable=false` 표기(§3 단계 3, T10).

### 2.2 강점
- **현행 코드 결함(`G1`~`G9`) 매핑이 가장 구체적**: `api.py:298-307`, `reporter.py:585-651`, `reporter.py:1255-1300`, `app.py:576-672`, `manager.py:535-552`, `exporter.py:618-690` 등 실제 결함 위치를 정확히 짚어 구현 리스크가 낮다.
- **기존 확장 seam 활용**: `resolve_export_result(revised_result=...)`와 `exports/` 하위 격리(`run-r{n}.evidence.zip`)·Reporter 소유 파일 덮어쓰기 거부 등 코드베이스 관용구를 잘 이해하고 있다.
- **기계적 사실 라벨링**: `quote_found_in_field: true` 표현은 사후 감사 도구가 결론의 타당성까지 보증하는 듯한 과잉 해석을 효과적으로 막는다.

### 2.3 결함 및 위험 (코드 근거 검증)
1. **[보안 결함] 거절 인용문 원문 길이 + SHA-256 앞 12자(48비트) 노출**: 짧은 비밀값(패스워드, 세션/OTP 토큰, 예측 가능한 API 키 형식)의 길이와 48비트 해시 접두사를 리비전 JSON·이력·API에 저장하면 오프라인 사전/무차별 대입 오라클로 평문을 복원할 수 있다. 출력 보호(단계 1) 원칙에 정면 위배된다.
2. **[보안 결함] 미지 스키마 버전 리비전의 본문 그대로 노출(`restorable=false`)**: 알 수 없는 스키마 버전은 어떤 구조화 필드에 비밀값·호스트 경로가 들어 있는지 정제기가 보장할 수 없으므로, 본문 반환은 fail-open이다.
3. **[정확성 결함] 호스트 경로 정규식 일괄 적용 시 HTTP 증거 오탐**: `api.py:66-70`의 `_HOST_PATH_RE`를 그대로 공통화하면 파일 다운로드/LFI 취약점의 정당한 `finding.target`·본문·인용(`/etc/passwd` 등)이 `[path]`로 치환될 수 있다. 반대로 "채택 인용문은 정제하지 않는다"는 무조건 예외는 과거 마스킹이 불완전했던 리비전 로드 시 비밀값 통과 위험을 남긴다.
4. **[호환성 파손] `verdicts.json` 기본 ZIP 추가와 `tests/test_exports.py:330` 충돌**: 현행 `test_exports.py:330-336`은 `build_evidence_zip_bytes`의 멤버 목록이 정확히 5종 패턴(`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/*`, `evidence/*`, `manifest.json`)임을 단언한다. 별도 버전 분리나 테스트/소비자 마이그레이션 명세 없이 기본 ZIP에 새 멤버를 추가했다.
5. **[의미 결함] `status="no_evidence"` 유지 + 렌더링 유도**: 2,001번째 잘림을 `status="no_evidence"`에 남긴 채 표시 문자열만 「판단 보류(검색 범위 제한)」로 유도하면, JSON 요약(`summary.evidence_workflow_statuses["no_evidence"]`)이 여전히 미확인 항목을 "증거 없음"으로 오집계한다. 또한 정확히 2,000건 소진 vs 2,001건 잘림 경계 판별(peek)이 누락되었고, `T5`의 `has_more: null`은 미탐색 행 존재 사실과 모순된다.
6. **[누락된 코드 결함 및 경계]**:
   - `server/api.py:1581-1585`: HTTP JSON export가 디스크 `raw_bytes`를 무시하고 `_serialize_result(result)`를 재호출해 리비전 데이터 유실·`final_synthesis` 유출이 발생하는 버그 누락.
   - `server/api.py:1569`: CSV export의 `redact_paths=False` 누락.
   - `app.py:709`: `revalidate_run`의 무조건 `open_traffic_store(db_path)`에 따른 빈 DB 생성 누락.
   - `reporter.py:1855/1883`: `report.history.json`의 절대 `json_path`/`markdown_path` 및 `test_reporter.py:1195` 레거시 경로 호환성 충돌 미분석.
   - `tests/test_architecture.py`: `server`→`report` 금지, `exporter`→`reporter` 금지, `RunManager` 콜백 주입 경계 미설계.

### 2.4 채택 / 수정 / 보류
- **채택**: 단계 1 최우선 순서, 쓰기+읽기 이중 정제 원칙, `GET /runs/{id}/report/revisions/{n}/vulnerabilities/{vid}` 단건 드릴다운(편의 API), `quote_found_in_field: true` 기계 사실 표기, `exports/` 격리 + 정본 덮어쓰기 거부, `script/` 읽기 전용 노출 점검 스크립트, 착수 전 실제 보고서 1건 동선 선검증.
- **수정**:
  - 거절 인용문 SHA-256 앞 12자·원문 길이 기록 → **제거**(Codex 안의 생략 또는 사유 코드만 기록으로 교체).
  - 미지 스키마 `restorable=false` 본문 반환 → **fail-closed**(메타데이터+오류 상태만 반환).
  - `_mask_text_full` 일괄 적용 → 자격증명 마스킹과 호스트 경로 치환 분리(`preserve_evidence_paths=True`).
  - `no_evidence` 유지 → 기계적 요약 집계도 미확인을 분리하도록 `UNVERIFIED` 상태 또는 `search_coverage`별 별도 카운터 도입.
  - `verdicts.json` 기본 ZIP 무조건 추가 → 기존 5종 멤버 내 가산 내장 또는 명시적 v2 분리(§5.3).
  - SQL 경로 `exact total` 전면 연기 → SQL 직접 경로는 `count()`로 제공(§5.1).
- **보류**: 단계 2·3 완전 병렬화(단계 2의 검색 상태·검증 수준 계약을 먼저 고정해야 단계 3 로더·API 재작업을 막음), `total` 필드 메이저 제거.

### 2.5 검증 기준 (Claude 안 채택·수정 항목용)
- 거절 인용문에 6자 합성 비밀번호(`pw1234`)를 넣었을 때 디스크·API 어디에도 원문, 길이, 해시 접두사가 남지 않고 사유 코드(`QUOTE_MISMATCH`)만 남는다.
- LFI 대조군(`file=/etc/passwd`)에서 자격증명은 `[masked]` 처리되되 `/etc/passwd`와 `quote_found_in_field: true`가 보존된다.
- 단건 드릴다운 API(`.../revisions/1/vulnerabilities/v1`)가 리비전 2 추가 스냅샷 없이 리비전 1의 `field`·`quote`·`search_coverage`만 반환한다.
- 미지 스키마 버전(`"base-harness-report-rev-99"`) fixture 조회 시 본문 바이트를 반환하지 않고 명시적 오류 상태를 반환한다.

---

## 3. OpenCode2 안 평가 ([`evidence-plan-opencode2.md`](evidence-plan-opencode2.md))

### 3.1 고유 제안
1. **유니코드 코드포인트 반열림 구간 `[start, end)` 인용 위치 고정**: 동일 인용문이 응답 본문에 여러 번 나타날 때도 정확히 어떤 출현을 근거로 삼았는지 재현·검증 가능하게 함.
2. **마스킹 후 자리표시자(`[masked]`)만 남는 인용의 무효화**: 비밀값이 마스킹되어 `[masked]`만 남으면 사람이 확인 가능한 인용으로 집계하지 않음.
3. **단일 읽기 모델(Single Read Model) 공유 + 결론 ID / 필수 항목 ID 부여**: API와 ZIP이 정확히 하나의 읽기 모델을 소비해 항목 ID·상태·인용 위치의 불일치를 원천 차단.
4. **현 DB 제거 후 과거 리비전 자급자족 시험**: 최신 `traffic.sqlite3`를 디렉터리에서 치운 뒤에도 리비전 1·2의 JSON과 ZIP이 기대값과 완전히 일치함을 검증.
5. **무해한 대조 문구 생존 검사(과도 마스킹 검출)**: 비밀값 0건뿐 아니라 정상 대조 문구가 유지됨을 명시적 통과 기준에 포함.
6. **저장소 상태 3분화 + 장애 격리 공개 조건**: DB 미구성(디렉터리 무변화), 빈 DB(검색 완료·0건), 손상 DB(읽기 오류)를 구분하고, 후속 단계 실패 시 새 조회·내보내기만 비활성화하되 출력 보호는 유지.

### 3.2 강점
- **사후 감사 논리의 허점을 가장 예리하게 짚음**: 반복 문자열 내 위치 모호성, `[masked]`-only 거짓 검증, 최신 DB 소거 시 과거 리비전 자급성, 과도 마스킹 대조군, 구버전 `legacy_unknown`(자유문 추측·현 DB 재구성 금지)은 실제 감사 신뢰성을 좌우하는 핵심 불변식이다.
- **2,000건 경계 판별의 정확성**: "상한과 정확히 같은 건수로 끝났다면 후속 행 존재 여부로 잘림을 구분"을 명시해 2,000 vs 2,001 오판 결함을 정확히 막는다.
- **ZIP 무결성 vs 인용 검증 분리 시험 설계가 명쾌함**: 잘못된 필드로 바꾸고 해시를 재계산한 변조 사본으로 바이트 통과·인용 실패를 명확히 증명한다.

### 3.3 결함 및 위험 (코드 근거 검증)
1. **[과설계/범위 충돌] 미존재 도메인 모델("결론 ID", "필수 항목 ID") 도입**: 현행 `base-harness` (`types.py:1068-1116`)에는 `conclusion_id`나 `required_item_id`가 없으며, `EngineRunResult`는 단일 `final_synthesis` + `vulnerabilities: tuple[VulnerabilityRecord, ...]`(`vulnerability_id`) + `incomplete_work`로 구성된다. "필수 항목 ID"를 새로 부여하려면 플래너/목표 명세(`ObjectiveSpec`) 구조를 바꾸거나 임의 분해를 해야 하므로 사후 감사 범위를 넘거나 기존 `vulnerability_id`와 이원화될 위험이 크다.
2. **[기술 공백] 유니코드 `[start, end)` 구간의 비문자열 포인터 미대응**: `revalidation.py:1156`은 `field="/response/headers"`(JSON 배열, 비문자열)에 JSON 직렬화 `quote`를 사용하고, `reporter.py:84-109`는 JSON 본문 내부 문자열을 디코딩해 매칭(`_in_json_strings`)한다. 반열림 유니코드 구간은 해석 값이 평문 `str`이고 직접 부분문자열이 일치할 때만 정의 가능하므로, 비문자열·JSON 내부 매칭 시의 폴백 규칙이 빠져 있다.
3. **[구현 매핑 부재]**: 코드베이스의 구체적 결함 지점(`api.py:1581` JSON export의 `raw_bytes` 무시, `app.py:709` `revalidate_run` 빈 DB 생성, `reporter.py:1855` `report.history.json` 절대 경로, `test_architecture.py` 모듈 경계, `RunManager` 콜백 주입, `test_reporter.py:1195` 레거시 경로 호환)에 대한 매핑이 빠져 있어 구현 시 해석 편차가 크다.
4. **[호환성 명세 부족] ZIP 멤버 레이아웃과 기존 계약 충돌 미검토**: "ZIP에 마스킹한 보고서, 스냅샷, 항목별 연결표와 사유, 명세를 싣는다"고만 적어 `test_exports.py:330`의 기존 5종 멤버 계약·`CSV_COLUMNS`·`EXPORT_SCHEMA_VERSION`을 어떻게 유지할지 결정이 비어 있다.
5. **[표현 모호성]**: "원문을 되살릴 수 없는 경우에는 인용 대신 이유 코드를 남긴다"(L10)는 문구가 마스킹의 본래 목적(원문 복원 불가)과 혼동될 수 있어, "마스킹 후 유의미한 인용이 남지 않거나 거절된 경우"로 명확히 재서술해야 한다.

### 3.4 채택 / 수정 / 보류
- **채택**: `[masked]`-only 인용 무효화, 현 DB 제거 후 과거 리비전 자급성 시험, 무해 대조 문구 생존 검사, DB 미구성/빈 DB/손상 DB 3분화, 2,000/2,001 경계 후속 행 확인, API·ZIP 단일 읽기 모델 원칙, `legacy_unknown`(자유문 추측·현 DB 재구성 금지), 출력 보호 우선 장애 격리 원칙.
- **수정**:
  - 신규 `결론 ID`/`필수 항목 ID` → `(run_id, revision)` 결론 루트 + 기존 `vulnerability_id`·`incomplete_work`에 직접 매핑하도록 단순화.
  - 유니코드 `[start, end)` 구간 → `str` 직접 매칭 시 선택적 `quote_span: [start, end]`로 기록하고, 비문자열(`/response/headers`) 및 `_in_json_strings` 매칭용 `match_kind` 분기 추가.
  - 추상적 ZIP·API 명세 → `test_architecture.py` 콜백 경계와 `test_exports.py:330` 5종 멤버 호환성(§5.3)으로 구체화.
- **보류**: 목표를 필수 체크 항목 ID로 구조화하는 스키마 확장(플래너 목표 모델 개선 영역).

### 3.5 검증 기준 (OpenCode2 안 채택·수정 항목용)
- 동일 문자열 `"error"`가 2회 등장하는 응답 본문에서 두 번째 출현 `[start, end)`를 지정한 채택 인용이 JSON·ZIP 양쪽에서 정확히 동일한 구간으로 검증된다.
- 비밀 토큰 전체를 인용해 마스킹 후 `"[masked]"`만 남은 바인딩은 `quote_verified`가 아니라 `placeholder_only` / 미확인으로 집계된다.
- 리비전 1·2 생성 후 `run_dir / "traffic.sqlite3"`를 삭제한 상태에서 리비전 1·2 상세 조회와 ZIP 내보내기가 모두 성공하고 각 시점의 스냅샷만 반환한다.
- 손상된 비-SQLite `traffic.sqlite3` 파일은 `storage_unconfigured`나 `0건 완료`가 아닌 명시적 읽기 오류로 보고된다.

---

## 4. Codex 안 평가 ([`evidence-plan-codex.md`](evidence-plan-codex.md))

### 4.1 고유 제안
1. **검사 시작 시 상한 순번(`seq`) 고정**: 검색 시작 시점의 최대 `seq`를 고정하고 그 범위 안에서 페이지 조회·다음 행 존재 확인·`matched_total`을 산출해 조회 중 유입 행으로 인한 오프셋 밀림·총건수 불일치를 방지(§2).
2. **거절 인용문 원문 생략 원칙**: 거절 결과에는 사유 코드와 판정 항목만 남기고 원문 보관이 불필요한 인용문은 생략해 평문 잔존과 해시 오라클 위험을 동시에 제거(§1).
3. **호스트 절대 경로 치환 vs HTTP 필드 경로·상대 멤버명 보존의 명시적 분리**: 유출 차단과 웹/LFI 증거 보존을 명시적 설계 원칙으로 수립(§1).
4. **정제 후 인용 위치 재대조 + 모호·치환 표지 일치 무효화**: 채택 인용을 정제된 표현에서도 재대조해 `[masked]`만 일치하거나 위치가 모호하면 `정제 후 인용 확인 불가`로 표시하고, 다수 항목의 동일 스냅샷 공유 및 항목 간 독립성을 명시(§3).
5. **요청 시 바이트 스트림으로 리비전 ZIP 생성**: 디스크에 사전 ZIP을 쌓지 않고 요청 시 바이트 스트림으로 조립해 저장 보고서뿐 아니라 최신 내보내기 파일까지 덮어쓰지 않음(§4, 대안).
6. **초기 보고서 `rev 0` 보관 및 과거 이력 재직렬화 경로의 정제 명시**: `reporter.py:1808`의 초기 보고서 보관·이력 재직렬화를 누출 경로로 정확히 포착(§1).
7. **기존 ZIP 계약 유지 + 확장 형식의 별도 버전 분리**: 기존 ZIP 경로·멤버 계약을 깨지 않고 확장 형식을 버전 분리(§4).
8. **구형·손상 리비전 실패 모드 3분화**: 미등록 번호(404), 등록됐으나 유실·손상·식별자 충돌(명시적 읽기 오류), 메타데이터만 안전하게 남은 구형 자료(본문 확인 불가 사유) 구분(§3, T5).

### 4.2 강점
- **보안·일관성·호환성 균형이 3안 중 가장 우수**: 거절 인용문 생략, 호스트 경로 vs HTTP 경로 분리, `seq` 상한 고정, 미지/손상 구형 자료 fail-closed, 심볼릭 링크·타 run 파일·최신 본문 대체 금지까지 사후 감사에서 발생 가능한 보안·정합성 함정을 가장 빠짐없이 방어한다.
- **현행 코드의 미묘한 경로 포착**: `reporter.py:1808` 초기 보고서 보관 시점과 이력 재직렬화 시점까지 정제 대상에 포함한 점은 다른 두 안보다 더 꼼꼼하다.
- **증거 수와 달성 판정의 분리 명시**: "증거 수로 달성 판정을 재계산하지 않는다"는 불변식을 명확히 선언해 `planner-objective-and-session-goals.md`의 핵심 철학을 지킨다.

### 4.3 결함 및 위험 (코드 근거 검증)
1. **[프로토콜/아키텍처 미연결] 바이트 스트림 ZIP 생성과 `RunExporter`/`server` 경계 충돌**: 현행 `protocols.py:191` (`RunExporter.export(...) -> ExportArtifact(path=...)`)과 `server/api.py:1527` (`_read_safe_export_bytes`)은 디스크 파일 경로 계약이고, `test_architecture.py`에 따라 `server`는 `report`를 import할 수 없다. 바이트 스트림 생성을 도입하려면 `RunManager`에 선택적 바이트 반환 콜백(`export_revision_bytes`)을 두거나 `RunExporter` 확장 프로토콜을 정의해야 하는데, 이 경계 설계가 빠져 있다.
2. **[호환성 세부 미정] 거절 인용문 "생략"과 기존 `EvidenceBindingOutcome.quote` 계약**: `reporter.py:178`의 `EvidenceBindingOutcome.quote: str`는 필수 필드다. "생략" 시 빈 문자열(`""`)로 둘지 별도 `quote_omitted` 플래그를 둘지와 기존 테스트 영향 분석이 빠져 있다.
3. **[호환성 세부 미정] 확장 ZIP "별도 버전"의 활성화 경로 모호**: 기존 ZIP 계약을 유지하면서 별도 버전을 둔다고 했으나, 소비자가 언제·어떤 파라미터로 확장 ZIP을 받는지와 기본 `GET /runs/{id}/exports/evidence_zip`에서도 ZIP 단독 검토가 가능한지가 불명확하다.
4. **[누락된 코드 결함 및 시험 경계]**:
   - `server/api.py:1581-1585` HTTP JSON export의 `raw_bytes` 무시 버그와 `app.py:709` `revalidate_run` 빈 DB 생성, `CSV_COLUMNS` `objective_outcome` 누락이 미지적.
   - `T3`가 2,000건 자동 탐색 상한은 검증하지만 `app.py:153`의 `text_query` 5,000건 상한 경계 시험이 빠져 있다.
   - `test_reporter.py:1195`의 레거시 이력 절대 경로 보존 계약과의 조율 방안이 명시되지 않았다.
5. **[문서 규칙 미세 위반]**: `docs/AGENTS.md`는 `작성 일시: YYYY-MM-DD HH:mm KST (UTC+09:00)`를 규정하나, Codex 안 L3은 `작성 시각 2026-11-23 10:41:56 KST (UTC+09:00)` 형식을 사용했다.

### 4.4 채택 / 수정 / 보류
- **채택**: 검색 시작 시 상한 `seq` 고정, 거절 인용문 원문 생략(사유 코드만 유지), 호스트 절대 경로 vs HTTP 필드 경로/상대 멤버명 보존 분리, 정제 후 인용 재대조 및 `[masked]`-only/모호 위치 무효화, `rev 0` 보관·이력 재직렬화 정제, 구형 자료 실패 모드 3분화 및 fail-closed, 다수 항목의 동일 스냅샷 공유 및 항목 간 독립성, 심볼릭 링크·손상 JSON·타 run 위조·최신 대체 금지 시험(T5).
- **수정**:
  - 거절 인용문 생략 → `EvidenceBindingOutcome.quote = ""` + `quote_omitted = True`(기본 `False`)로 기존 dataclass 호환성 확보.
  - 바이트 스트림 ZIP 생성 → `RunManager`의 선택적 `export_revision_bytes` 콜백(HTTP 서빙용, 디스크 무변화)과 `exports/rev-NNNN/` 격리(파일 경로가 필요한 `export_run` 라이브러리 호출자용)로 이중화해 `test_architecture.py`와 `RunExporter` 프로토콜 준수.
  - 확장 ZIP 별도 버전 → 기본 ZIP에서도 기존 5종 멤버 내 가산 필드로 추적성을 제공해 기본·리비전 경로 모두 단독 검토 가능하게 통합(§5.3).
  - `T3`에 `text_query` 5,000건 경계(5,000 exact vs 5,001 truncated) 추가.
- **보류**: 전 리비전 사전 ZIP 캐싱, 대용량 캐시/암호학적 서명, 다중 프로세스·크래시 복구.

### 4.5 검증 기준 (Codex 안 채택·수정 항목용)
- 검색 도중(페이지 1과 페이지 2 사이) 동일 run에 새 거래가 추가되어도 고정된 상한 `seq` 기준으로 중복·누락 없이 페이지네이션이 일관된다.
- 거절된 바인딩(`QUOTE_MISMATCH`)의 `EvidenceBindingOutcome.quote`는 `""`이고 사유 코드와 판정 항목은 유지된다.
- 두 취약점(V1, V2)이 동일 스냅샷 `S1`의 서로 다른 포인터를 인용할 때 V1의 채택·거절이 V2의 상태에 영향을 주지 않는다.
- 리비전 1 ZIP을 HTTP로 다운로드한 전후로 `run-report.*`, `revisions/*`, 그리고 기존 최신 `run.evidence.zip` 파일의 목록·해시가 전혀 변하지 않는다.

---

## 5. 핵심 쟁점 3건에 대한 명시적 이견

### 5.1 `exact total` — SQL 직접 경로의 정확한 `matched_total`을 연기하지 말아야 한다
- **3안 분포**: 세 안 모두 기존 API의 `total`(페이지 길이) 의미는 호환용으로 유지하고 `returned_count`/`has_more`를 추가하는 데 합의했다. 그러나 전체 일치 수(`matched_total`)에 대해 Claude 안은 SQL 경로까지 전면 연기했고, OpenCode2·Codex 안은 "알 수 있을 때만 `matched_total` 제공, 모르면 `null`"로 조건부 허용(단 첫 버전은 보수적)했다.
- **본 검토의 이견**:
  1. **기존 `total` 의미 유지 + `returned_count` 신설에는 동의**한다. 기존 HTTP 클라이언트의 페이로드 파싱을 깨뜨리지 않으면서 `total`은 호환 별칭으로 문서화하는 편이 안전하다.
  2. **그러나 SQL 필터 경로의 `matched_total`까지 연기하는 Claude 안에는 반대**한다. `traffic/store.py:241-260`에는 이미 `(run_id, seq)`, `(run_id, intent_id, seq)`, `(run_id, worker_run_id, seq)`, `(run_id, transaction_id, seq)`, `(run_id, source, seq)` 인덱스와 `TrafficStore.count()`(L517)가 구현되어 있다. `count()`의 WHERE 절을 `search()`와 공유하고 Codex 안의 **상한 `seq` 고정**을 결합하면, `text_query`가 없는 모든 SQL 조회에서 무제한 스캔 없이 정확한 `matched_total`과 `total_exact: true`를 저비용으로 즉시 제공할 수 있다.
  3. **`text_query` 경로에서만 상한(`5,000`) 기반 조건부 계산을 적용**한다. 상한 안에서 전체 범위가 실제로 소진된 경우(Codex·OpenCode2 안의 1건 peek으로 확인)에는 `matched_total: int`, `total_exact: true`, `scan_truncated: false`를 주고, 상한 도달 후 미탐색 행이 남은 경우에만 `matched_total: null`, `total_exact: false`, `scan_truncated: true`를 반환한다. Claude 안 `T5`의 `has_more: null`은 부적절하며, 미탐색 행 존재를 확인했으므로 `has_unscanned: true`(및 `has_more: true`)로 명시해야 한다.

### 5.2 `legacy 조회` — 미지 스키마는 fail-closed, 구버전 부재 필드는 빈 배열이 아닌 `legacy_unknown`
- **3안 분포**: 세 안 모두 기존 디스크 파일을 제자리 재작성하지 않고 읽기 시 정제하는 데 합의했다. 그러나 (a) 미지 스키마 처리에서 Claude 안은 정제 후 본문 반환(`restorable=false`)을 택한 반면 Codex 안은 상태만 반환하는 fail-closed를 택했고, (b) `rev 0`·구버전의 부재 필드 처리에서 Claude 안은 빈 배열 정규화를, OpenCode2·Codex 안은 `legacy_unknown`/`당시 범위 미기록` 표기를 택했다.
- **본 검토의 이견**:
  1. **미지 스키마 본문 반환(Claude 안)에 반대하고 fail-closed(Codex 안)를 채택**한다. 알 수 없는 스키마 버전은 정제기가 비밀 키 구조를 보증할 수 없으므로 본문 노출 자체를 차단하고 메타데이터 + `unreadable_schema` 오류만 반환해야 한다.
  2. **구버전 부재 필드의 빈 배열 정규화(Claude 안)에 반대하고 `legacy_unknown` / `not_recorded`(OpenCode2·Codex 안)를 채택**한다. `rev-0000.json`(`base-harness-export-1` 또는 레거시 `run.report.json`)이나 구 `report.history.json`에는 `binding_outcomes`·`search_coverage`가 아예 기록되지 않았으므로, 이를 빈 배열·`no_evidence`와 구분해 "당시 미기록"으로 명시해야 사후 감사 오판을 막는다.
  3. **세 안 모두 빠뜨린 코드 호환 2건을 추가 필수 조건으로 명시**한다.
     - `test_reporter.py:1195` 호환: 기존 `report.history.json` 항목에 남아 있는 레거시 절대 경로(`run.report.rev-0001.json` 등)는 디스크 이력에서 유지하고 로더가 `run_dir` 하위 격리·비심볼릭 링크·`run_id` 일치를 검증해 읽되, **신규 생성 이력 항목만 run-dir 상대 POSIX 경로**로 저장하고 HTTP 응답에서는 경로 키를 완전 제거한다.
     - `test_reporter_workflow.py:350` 호환: 리비전 1 실행 전 `GET /report/revisions`는 `[]`를 유지하고 `GET /report/revisions/0`은 `404`를 반환한다(최신 본문으로 대체 금지).
  4. **운영자 선택형 오프라인 점검 도구**: Claude 안의 `script/` 읽기 전용 노출 점검 스크립트는 기존 디스크 파일의 평문 잔존 여부를 비파괴적으로 파악할 수 있어 보조 수단으로 채택한다.

### 5.3 `ZIP 호환성` — 기존 5종 멤버 레이아웃을 깨지 않고 추적성을 기본 ZIP에 내장한다
- **3안 분포**: Claude 안은 기본 ZIP에 `verdicts.json`을 추가했고, OpenCode2 안은 연결표 포함 원칙만 밝혔으며, Codex 안은 기존 ZIP 계약 유지 + 별도 버전 확장 + 바이트 스트림 생성을 택했다.
- **본 검토의 이견**:
  1. **Claude 안의 기본 ZIP `verdicts.json` 무조건 추가에는 반대**한다. `tests/test_exports.py:330-336`은 `build_evidence_zip_bytes`의 정확한 5종 멤버 목록(`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/NNNN_*.json`, `evidence/NNNN_*.json`, `manifest.json`)을 강제하고 있어 기존 테스트와 소비자를 파손한다.
  2. **Codex 안의 "확장 형식 별도 버전"만으로는 기본 ZIP의 사후 감사 공백이 남는다**. 검토자가 별도 버전 플래그를 지정하지 않아도 기본 Evidence ZIP만으로 결론→항목→인용 또는 확인 불가 사유를 대조할 수 있어야 한다.
  3. **권고안(무파괴 가산 내장 + 바이트 스트림 HTTP 서빙)**:
     - **멤버 레이아웃 유지**: 기존 5종 멤버 목록과 `vulnerabilities.json == [member]` 불변식(`test_exports.py:357`)을 그대로 유지하고, `manifest.json`(결론·`revision`·`incomplete_work`·`integrity_scope`·`traceability` 매핑), `vulnerabilities/*.json`(`evidence_links`·`evidence_workflow`), `evidence/*.json`(`verification_level`·`quote_verification`·`quote_found_in_field`·`quote_span`·`placeholder_only`)에 **가산 필드**로 추적성을 내장한다(`base-harness-export-1` 완전 하위 호환). 별도 `verdicts.json` 멤버는 명시적 v2 요구가 생길 때만 버전 분리해 제공한다.
     - **바이트 스트림과 아키텍처 경계 양립**: HTTP 리비전 내보내기는 Codex 안의 바이트 스트림 원칙을 채택하되 `test_architecture.py`(`server ⊥ report`)를 지키기 위해 `RunManager`에 선택적 `export_revision_bytes` 콜백을 주입한다(원본 보고서·리비전·최신 내보내기 파일 무변경 보장). 파일 경로가 필요한 라이브러리 `export_run(..., revision=...)` 호출만 `run_dir / "exports" / f"rev-{n:04d}"`로 격리하고, `DefaultRunExporter`는 `revisions/report.history.json`이 있는 디렉터리 루트의 정본 `run-report.{json,md}` 덮어쓰기를 거부한다.
     - **필수 누락 버그 동시 수정**: `server/api.py:1581-1585`(HTTP JSON export가 `raw_bytes`를 버리고 최신 `EngineRunResult`만 재직렬화하는 버그)와 `exporter.py:50-70`(`docs/api/server.md:165`와 어긋나 누락된 `objective_outcome` 등 CSV 후미 가산 열)을 함께 바로잡는다.

---

## 6. 종합 권고: 사후 감사 통합 설계안

3안의 강점을 결합하고 코드 검증에서 드러난 누락 지점을 보완한 통합 실행 기준은 다음과 같다.

1. **Phase 1 — 출력 및 영속 증거 보호 (선행 필수)**:
   - `base_harness.redaction`(`SHARED`)에 단일 정제 함수를 집약하되 **호스트 절대 경로 치환과 HTTP 증거 경로 보존을 분리**(Codex 안 + OpenCode2 무해 대조군 검증).
   - `api.py:304` `final_synthesis` 덮어쓰기, `api.py:1581` HTTP JSON export 재직렬화, `api.py:1569` CSV 경로 미제거, `reporter.py` `rev 0` 보관·리비전 JSON/MD·`report.history.json` 재직렬화 경로를 일괄 봉쇄.
   - 거절 인용문은 **원문 생략**(`quote=""`, `quote_omitted=True`, 사유 코드만 보존 — Codex 안 채택, Claude 안의 SHA-256 접두사 기각).
   - 신규 `report.history.json` 항목은 run-dir 상대 POSIX 경로로 기록하고, 기존 디스크 파일은 재작성하지 않으며 읽기 시 정제 + 선택적 `script/` 점검 도구(Claude 안) 제공.
2. **Phase 2 — 검색 완전성 및 검증 수준 구분**:
   - `TrafficStore` 읽기 전용/비생성 모드로 `search_traffic`, `update_report`, 프로브 0건 `revalidate_run`의 빈 DB 생성 차단. DB 미구성 / 빈 DB / 손상 DB 3분화(OpenCode2 안).
   - 검색 시작 시 상한 `seq` 고정(Codex 안) + 2,000/5,000 경계 1건 peek(OpenCode2·Codex 안).
   - `total`(호환 별칭) 유지 + `returned_count`, `has_more`, `scan_truncated`, `search_status`, `matched_total`(SQL 직접 경로 및 `text_query` 완전 소진 시 정확한 정수, 스캔 잘림 시 `null`).
   - `UNVERIFIED` 상태 + 직교 `search_status`·`unresponsive_match_count` + `verification_level`(`quote_verified` vs `observation_only` vs `revalidation_probe`) 도입; 정제 후 `[masked]`만 남거나 위치가 모호한 인용은 검증 성공에서 제외(OpenCode2·Codex 안).
3. **Phase 3 — 과거 리비전 조회 및 비파괴 내보내기**:
   - `RunManager` 콜백 주입(`test_architecture.py` 준수)으로 `GET /runs/{id}/report/revisions/{n}`(JSON/Markdown), `GET /runs/{id}/report/revisions/{n}/vulnerabilities/{vid}`(Claude 안), 리비전 지정 내보내기 경로 제공.
   - API·ZIP 단일 읽기 모델(OpenCode2 안)로 `rev-0000` 및 `rev-NNNN` 로드, 구버전 부재 필드는 `legacy_unknown`, 미지 스키마·손상·식별자 충돌·심볼릭 링크는 fail-closed(Codex 안).
   - HTTP 리비전 내보내기는 바이트 스트림(Codex 안), 파일 기반 호출은 `exports/rev-NNNN/` 격리(Claude 안)로 정본·이력·최신 내보내기 비파괴 보장.
4. **Phase 4 — 결론–인용–ZIP 추적성 및 오프라인 인수 검증**:
   - 리프 모듈 `report/_traceability.py`로 `exporter ⊥ reporter` 경계를 유지하면서 포인터·인용 재대조(`quote_found_in_field`, 평문 `str` 시 유니코드 `[start, end)` 구간, 비문자열/JSON 폴백)를 단일화.
   - 기존 5종 ZIP 멤버 레이아웃(`test_exports.py:330`)을 유지한 채 `manifest.json`·`vulnerabilities/*.json`·`evidence/*.json`에 추적성·확인 불가 사유·`integrity_scope`를 가산 내장하고, CSV 끝에 `objective_outcome`·`evidence_status`·`verification_level`·`revision`을 가산.
   - 오프라인 인수 시험은 **카나리 9종 + 무해/LFI 대조군**, **DB 미구성/빈 DB/손상 DB**, **1,999/2,000/2,001 및 4,999/5,000/5,001 경계 + 상한 `seq` 고정**, **`[masked]`-only·반복 문자열 `[start, end)`·항목 간 스냅샷 공유 독립성**, **현 DB 삭제 후 리비전 0/1/2 자급성 + 레거시/심볼릭 링크/미지 스키마 fail-closed**, **ZIP 바이트 변조 vs 해시 재계산 인용 변조 분리**, **`test_architecture.py` 회귀**를 필수 게이트로 삼는다.

> **연기 유지(범위 외)**: 신규 트래픽 수집·스캐너 자동화, 재실행(replay), 다일 목표·run 재개 정책, 대용량 FTS5 인덱스, 다중 프로세스 락·크래시 복구, ZIP 전자서명, `LocalRunServer` 인증·인가.
