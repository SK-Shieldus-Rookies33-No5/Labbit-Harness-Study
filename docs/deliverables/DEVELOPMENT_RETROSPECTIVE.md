# Labbit Loop 개발 회고: Phase 1 ~ 8 주요 이슈 및 개선 기록

> **문서 성격**: `base-harness` 개발 전 기간(2026-11-13 ~ 2026-12-15) 동안 각 Phase에서 겪은 장애, 성능·비용 병목, 보안 경계 문제와 해결 과정을 핵심 코드·다이어그램·정량 지표와 함께 정리한 별도 초안입니다. *(차후 Word 최종 개발 보고서 통합용)*

---

## 0. 주요 개선 성과 요약 (Before → After)

Phase 1부터 Phase 8까지 개발과 실전 테스트를 반복하며 확인한 주요 병목과 개선 전후 실측 수치입니다.

| 병목 / 장애 영역 | 초기 문제 (Before) | 해결 후 실측 (After) | 핵심 해결 기법 |
| :--- | :--- | :--- | :--- |
| **Claude CLI 워커 프롬프트 캐시** | 매 턴 새 세션 → 캐시 **22.8%** (비용 급증) | **61 ~ 95%** (`9862463f` 워커 **78.7%**) | `--session-id`/`--resume` 델타 + 32-세션 LRU 풀 (Iter33) |
| **플래너 크로스-라운드 캐시** | 매 라운드 300K 재전송 → 캐시 **~8.9%** | 리플레이 **~87%**, 실측 R2·R3 **100% 히트** | `PlannerRoundSession` 증분(Delta) + 조건부 리베이스 (Iter35-B) |
| **Layer 3 Judge 증거 탈락률** | `NO_ADMISSIBLE_EVIDENCE` **32%** 탈락 | Opus 5.5 기준 **0% (완전 해소)** | 0바이트/`HEAD` 허용, `http_extract` 재바인딩 (Iter32) |
| **Anthropic API 도구 스키마 오류** | 4개 워커 프로필 **HTTP 400** 연속 실패 | 라이브 폴백 185회 호출 **HTTP 400 0건** | `_sanitize_anthropic_input_schema` 전송 사본 정규화 (`d86ee34`) |
| **CLI 한도 소진 시 중단 사고** | `"You've hit your limit"` (`status=null`) → 런 종료 | 429 정규화 → **Anthropic API 무중단 자동 전환** | `_QUOTA_LIMIT_MESSAGES` 감지 + 폴백 쿨다운 (`e5e1885`) |
| **단일 실행 취약점 탐지 규모** | 초기 단일 루프·단발 스캔 수 건 수준 | **본문 FAIL 17건 + Judge 신규 1건 = 18건** | Mythos 5.2 API 플래너 + Opus 5.5 CLI 워커 (`9862463f`, 36R) |
| **로컬 오픈모델 장기 완주** | 35B 모델 프로토콜 소진으로 FAIL 0건 정체 | **73라운드 완주, 본문 FAIL 14건 + Judge 1건** | `auth_handoff ensure`, 검증 사다리, `intent_lineage` (`2b81ebca`) |

```mermaid
flowchart LR
    P1["Phase 1~2\n증거 우선 엔진 &\n4대 결정적 검증기"] --> P3["Phase 3~4\nWeb UI · 프로필 라우팅 &\nLayer 3 Judge"]
    P3 --> P5["Phase 5\n브라우저 E2E &\nintent_context_lineage"]
    P5 --> P6["Phase 6~7\n프론티어 CLI 캐시 개선\n(워커 95% · 플래너 87%)"]
    P6 --> P8["Phase 8\nAPI 스키마 · 폴백 · UI 동기화 &\nHTML/DOCX 보고서 구현"]
```

---

## Phase 1. 최소 에이전트 하네스 & 반복 플래너 기초 (11/13 ~ 11/17)

### 겪었던 난관과 시행착오
1. **단일 에이전트 루프의 환각(False Positive)과 조기 종료**
   - 최초 프로토타입은 단일 LLM 루프가 HTTP 도구를 직접 호출하고 최종 보고서까지 쓰는 구조였습니다. 하지만 모델은 HTTP `200 OK` 응답이나 단순 에러 메시지만 보고도 "SQLi 취약점 확인"이라고 단정하거나, 3~4번 요청만 보내고 스스로 점검을 종료해 버리는 문제가 반복되었습니다.
2. **HTTPS 검사 프록시와 CA 신뢰 경계 충돌**
   - 모델의 주장이 아니라 **실제 오간 HTTP 원문**을 증거로 남기기 위해 검사 프록시(`traffic/proxy.py`)를 붙였으나, 각 도구 내부 HTTP 클라이언트가 프록시 자체 서명 CA를 거부하며 HTTPS 대상에서 SSL 핸드셰이크 오류가 쏟아졌습니다.
3. **자격증명·토큰의 프롬프트 및 로그 유출**
   - 인증 요청 이후 응답 헤더(`Set-Cookie`, `Authorization`)가 그대로 워커 결과에 실려 다음 턴 컨텍스트와 로그 파일에 노출되는 보안 위험이 드러났습니다.

### 해결 과정
- **계획과 실행의 분리 (`d3ea043`)**: 단일 루프를 **`Iterative Planner(전략·라운드 배정) → Isolated Worker(제한된 도구 실행)`** 구조로 분리했습니다.
- **영속 트래픽 & 자동 CA 신뢰 (`0b0ac14`, `a55c7ac`)**: 모든 HTTP/HTTPS 트랜잭션을 SQLite에 영속 저장하고, 호스트 경계 안에서만 도구용 프록시 CA를 자동 신뢰하도록 캡슐화했습니다.
- **출력 경계 크리덴셜 마스킹 (`8602db3`)**: 워커 결과가 엔진·로그로 넘어가는 경계에서 민감 토큰을 자동 마스킹하는 1차 방어선을 구축했습니다.

---

## Phase 2. 4대 결정적 검증기 & 감사·정산 파이프라인 (11/18 ~ 11/27)

### 겪었던 난관과 시행착오
1. **"페이로드 반사"와 "실제 XSS 실행"의 혼동**
   - HTML 응답에 `<script>` 문자열이 반사되거나 DOM 노드만 생성되어도 모델이 `FAIL`을 선언하는 오탐이 잦았습니다.
2. **BOLA/IDOR의 단일 계정 착시와 SQLi 빈 응답 오판**
   - 단일 계정 응답만 보고 인가 결함을 추측하거나, 애초에 검색 결과가 0건인 빈 응답을 기준선(baseline)으로 삼아 SQLi를 오판하는 문제가 발생했습니다.
3. **장기 실행 취소(Cancel) 시 SQLite WAL 손상 레이스**
   - 수십 분짜리 스캔을 도중에 취소하면 백그라운드 워커 쓰기와 SQLite 종료가 겹쳐 WAL 파일의 마지막 변경분이 유실되거나 DB가 깨지는 사고를 겪었습니다.
4. **미완료 점검이 `achieved`로 둔갑하는 정산 허점**
   - 필수 점검 항목이 빠져 있는데도 플래너가 "완료"를 선언하면 전체 목표가 성공(`achieved`)으로 기록되는 문제가 있었습니다.

### 해결 과정
- **4대 결정적 호스트 검증기 구축**:
  - **XSS**: Playwright 실제 브라우저에서 기준 화면 vs 프로브 화면의 JS 실행 신호·새로고침 재현을 대조(`xss_browser_probe` + `xss_verify_*`).
  - **BOLA/IDOR**: Owner A / Requester B 2-주체 교차 접근(A→A, B→B, B→A, 비인증→A)을 호스트가 검증(`bola_verify_case`).
  - **파일 다운로드**: 제어된 경로 탐색 프로브와 응답 마커 대조(`file_download_verify`).
  - **SQLi**: Boolean Blind 차분 + `sqlmap` 연동 + DBMS 에러 핑거프린트 판정.
- **감사 볼트 · 정산(Settlement) · WAL 보호 (`51cfc01`, `338813a`, `9d98ec6`)**: 필수 작업 정산 없이는 `achieved` 판정을 금지하고, SQLite WAL last-close 보호와 취소 시 안전 복구 경로를 추가했습니다.

---

## Phase 3. Web UI 통합, 프로필 아키텍처 & 자격증명 분리 (11/28 ~ 12/03)

### 겪었던 난관과 시행착오
1. **오픈소스 Web UI(`artex-web`) 통합과 Next.js 16.4.6 HMR 정지**
   - `artex-web`을 하네스 저장소에 통합하면서 곳곳에 남아 있던 중국어 UI 문자열을 전수 한국어화해야 했고, Next.js 16.4.6 개발 모드에서 HMR 하이드레이션이 멈추는 버그를 직접 디버깅해 수정했습니다(`e15592d`, `4c5cb3f`).
2. **20개 도구를 한꺼번에 쥔 워커의 혼선과 토큰 낭비**
   - 모든 워커에 전체 도구를 열었더니 탐색 워커가 엉뚱하게 `sqlmap`을 부르거나, 도구 스키마만으로 수천 토큰을 낭비했습니다.
3. **테스트 비밀번호 평문 노출 우려**
   - 실험 JSON이나 프롬프트에 테스트 계정 비밀번호를 적으면 LLM API 전송 이력과 로그에 그대로 남는 치명적 문제가 있었습니다.

### 해결 과정
- **워커 프로필 & 프로필별 모델 라우팅 (`b0148d8`, `0a21170`)**: 탐색·SQLi·XSS·BOLA별로 허용 도구와 전용 프롬프트 레이어를 분리하고, 프로필마다 서로 다른 LLM 모델을 배정할 수 있게 만들었습니다.
- **`.env` 기반 `credential_id` 참조 로그인 (`8a2f52a`, `c457511`)**: 비밀번호를 `.env`의 `HARNESS_CREDENTIAL_*`로 분리해, 워커는 `credential_id` 이름만 넘기고 실제 비밀번호는 호스트가 주입·마스킹하도록 설계했습니다.

---

## Phase 4. Layer 3 Judge, 체크리스트 PDF & 호스트 검증기 고도화 (12/04 ~ 12/07)

### 겪었던 난관과 시행착오
1. **엄격한 검증기가 만든 역설 — 패시브 취약점 사각지대**
   - 4대 검증기를 엄격하게 만들수록, 보안 헤더 누락·CORS 반사·민감정보 과다 반환·DB 에러 노출 같은 패시브 취약점은 전용 검증기가 없어 전부 `REVIEW`로 묻혀 버렸습니다.
2. **`sqlmap 1.10.11` 실전 갭 & `pentest_oracle` `max_calls=50` 병목**
   - 실제 `sqlmap` 출력 형식과 파서 불일치, 그리고 `pentest_oracle`의 50회 하드캡 때문에 대형 앱 중반 이후 검증기가 멈추는 현상이 발생했습니다.
3. **워커마다 SPA JS 번들을 중복 다운로드하는 시간 낭비**
   - 격리된 워커들이 매 라운드 같은 JS 번들을 다시 내려받으며 턴을 소모했습니다.

### 해결 과정
- **Detached Layer 3 LLM Judge (`9cb2072`, `70f56db`)**: 실행이 끝나고 `run.sqlite3`가 닫힌 직후, 독립 LLM이 저장된 원시 HTTP 트래픽을 사후 심사해 패시브·설정 결함을 `llm_assessed`로 보완 보고하는 2단계 판정 체계를 완성했습니다(원본 정산 불변).
- **원콜 검증기 승격 & 전역 API 인벤토리 캐시 (`0ebe1bc`, `f162412`)**: `sqlmap_sqli_scan`을 주력 원콜 검증기로 승격하고, `pentest_oracle` 상한 해제 + POST JSON/Form 지원, 실행 전역 읽기 전용 `run_api_inventory` 캐시로 중복 수집을 없앴습니다.

---

## Phase 5. 브라우저 E2E 자동화 & `intent_context_lineage` (12/08 ~ 12/09)

### 겪었던 난관과 시행착오
1. **클라이언트 암호화 폼과 SPA 동적 입력의 벽**
   - 프런트엔드 JS가 특정 필드를 암호화해 전송하는 폼은 일반 HTTP 도구로는 프로브가 불가능했습니다.
2. **컨텍스트 리니지 구현 중 비밀 전파와 바이트 상한 딜레마**
   - 이전 라운드 결과를 다음 워커에 전달할 때 비밀 값이 섞이거나, 반대로 뷰를 너무 좁게 자르면 `Focus.render`가 `FocusTooSmall` 예외를 내며 깨지는 문제가 발생했습니다.
3. **3차례의 적대적 보안 리뷰**
   - 암호화 필드 프로브(`e2e_crypto_field_probe`)와 RFC v6 `intent_context_lineage` 구현에서 총 30건 이상의 보안·경계 이슈(리다이렉트, 승인 게이트, 단조 에폭 마스킹 등)를 적대적 리뷰로 잡아내며 전량 해소했습니다.

### 해결 및 핵심 구현
- **`Focus.render(snapshot_last=True)` 프리픽스 캐시 안정화** (`src/base_harness/planner/projection.py`, `src/base_harness/lineage_pkg_bridge.py`):
  - 매 라운드 바뀌는 `snapshot` 지문을 JSON 앞단이 아닌 **맨 뒤(`snapshot_last=True`)** 에 배치하고, 남은 바이트 예산에 맞춰 이진 탐색으로 최근 원장 접미사를 안전하게 맞추도록 구현했습니다.

```python
# src/base_harness/planner/projection.py (L609-L633)
def _attach_focus(
    self,
    out: dict[str, Any],
    *,
    limit: int | None = None,
    system_bytes: int = 0,
) -> dict[str, Any]:
    if not self.attach_lineage_focus or _FOCUS_KEY in out:
        return out
    from base_harness.lineage_pkg_bridge import build_planner_focus

    max_bytes = self.focus_max_bytes
    if limit is not None:
        key_overhead = len(f', "{_FOCUS_KEY}": '.encode())
        remaining = limit - (system_bytes + _size(out)) - key_overhead
        if remaining < 128:
            return out
        max_bytes = min(max_bytes, remaining)
    # 변하는 snapshot 지문을 rows 뒤에 배치해 프롬프트 프리픽스 캐시 유지
    focus = build_planner_focus(out, max_bytes=max_bytes, snapshot_last=True)
    if focus is None:
        return out
    candidate = {**out, _FOCUS_KEY: focus}
    if limit is not None and system_bytes + _size(candidate) > limit:
        return out
    return candidate
```

---

## Phase 6. 프론티어 모델 연동 & 대규모 실전 병목 해소 (12/10)

### 겪었던 난관과 시행착오
1. **Claude Code CLI 워커 캐시 22.8%($604 수준) 비용 급증**
   - 초기 `claude_cli` 연동은 매 턴 `--no-session-persistence`로 새 세션을 열어 대화 전체를 매번 새로 캐싱했고, 캐시 적중률이 22.8%에 머물며 비용과 지연이 커졌습니다.
2. **Judge `NO_ADMISSIBLE_EVIDENCE` 32% 대량 탈락**
   - 0바이트 응답·`HEAD` 응답·`http_extract` 재바인딩 누락 때문에 수집한 정상 증거의 약 1/3이 Judge 단계에서 제외되었습니다.
3. **65자 Mythos `run_id` UI 목록 미표시**
   - UI 정규식이 `run_id`를 64자로 제한해 65자짜리 Mythos 실행이 UI 목록에서 보이지 않는 문제가 있어 128자로 확장했습니다.

### 해결 및 구조 개선 (Iter32 ~ Iter34)

```mermaid
sequenceDiagram
    participant W as Worker Loop
    participant P as Session LRU Pool (32개)
    participant CLI as Claude Code CLI

    Note over W,CLI: Before (Iter31): 매 턴 --no-session-persistence → 캐시 22.8%
    Note over W,CLI: After (Iter33): 턴 1 생성 후 턴 2~N은 --resume 델타만 전송 → 캐시 61~95%

    W->>P: Turn 1 (초기 시스템 프롬프트 + 작업)
    P->>CLI: --session-id <uuid> (Full Context → Cache Write)
    CLI-->>W: tool_calls
    W->>P: Turn 2 (직전 tool_result 델타만 전달)
    P->>CLI: --resume <uuid> (이전 전체 Context → Cache Read Hit!)
    CLI-->>W: 다음 tool_calls / 최종 판정
```

- **Iter33 결과**: 워커 캐시 적중률이 **22.8% → 61~95%** 로 개선되었습니다.
- **Iter32 결과**: Judge 증거 바인딩 수정으로 Opus 5.5 기준 **`NO_ADMISSIBLE_EVIDENCE` 32% → 0%** 를 달성했습니다.
- **Iter34 결과**: 그래프 노드 더블클릭 시 워커의 턴별 사고(thinking)·응답·툴콜을 바로 조회하는 `/node-trace` 팝업을 추가해 디버깅 시간을 크게 줄였습니다.

---

## Phase 7. 하이브리드 실전 튜닝 & Iter35 안정화 (12/10 ~ 12/11)

### 겪었던 난관과 시행착오
1. **UI 실행 시 로그인 자격증명 유실 (Iter35-A)**
   - CLI에서는 정상 로그인되던 테스트 계정이 Web UI 작업 서버(`ui_jobs.py`)에서 실행하면 `browser_login` 스키마에서 `credential_id` 자체가 빠지는 문제가 발생했습니다.
   - 원인 확인 결과 `ui_jobs.py`가 `.env`에서 읽은 `base_config.login_credentials`를 UI 폼의 빈 `bearer_credentials`로 덮어쓰고 있었습니다.
2. **플래너 크로스-라운드 캐시 8.9% 추락 (Iter35-B)**
   - 워커 캐시를 잡았는데도 플래너는 매 라운드 전체 상태 JSON을 새 메시지로 덮어쓰고 매 라운드 새 스레드에서 실행돼, 매 라운드 300K 토큰을 `1h cache write`로 태우고 있었습니다.

### 해결 및 핵심 구현
- **Iter35-A: Fail-Closed 자격증명 병합 (`src/base_harness/ui_jobs.py`, L671-L693)**
  - UI 호출자가 임의 호스트로 `.env` 비밀번호를 빼돌리지 못하도록 **기본값 `_ORIGIN` 일치 필수(fail-closed)** 정책을 강제한 상태에서 `.env` 자격증명과 UI 작업 자격증명을 안전하게 병합했습니다.

```python
# src/base_harness/ui_jobs.py (L671-L693)
def _job_login_credentials(
    operator_credentials: Mapping[str, CredentialReference],
    job_credentials: Mapping[str, CredentialReference],
    allowed_hosts: tuple[str, ...],
    *,
    allow_originless: bool = False,
) -> dict[str, CredentialReference]:
    policy = PolicyConfig(allowed_hosts=allowed_hosts)
    in_scope = {
        credential_id: ref
        for credential_id, ref in operator_credentials.items()
        if _credential_in_job_scope(ref.origin, policy, allow_originless=allow_originless)
    }
    return {**in_scope, **job_credentials}
```

- **Iter35-B: 플래너 크로스-라운드 `--resume` 델타 세션 (`planner/round_session.py`, `planner/round_delta.py`)**
  - 1라운드만 전체 스냅샷을 보내고 2라운드부터는 직전 대비 변경분(`round_delta`)만 전송하되, 압축·가이던스 철회·실패 라운드·8라운드 경과·60% 예산 도달 시 자동으로 풀 스냅샷을 리베이스하도록 설계해 **플래너 캐시 읽기를 ~7% → ~87%** 로 끌어올렸습니다.

---

## Phase 8. 실전 풀스캔 안정화, CLI/UI 동기화 및 보고서 생성기 구현 (12/11 ~ 12/15)

### 겪었던 난관과 시행착오
1. **Full Mythos 5.2 API 실행 중 Anthropic HTTP 400 연쇄 실패 (`73bdd70d`)**
   - 31라운드 실전 실행 중 `sandbox_recon`, `bola_idor`, `xss_proof`, `file_download_proof` 4개 프로필이 Anthropic API의 *"input_schema does not support oneOf, allOf, or anyOf at the top level"* HTTP 400 오류로 연속 실패했습니다.
2. **Claude Code CLI 구독 한도 소진 시 폴백 미작동**
   - CLI 사용량이 한도에 걸려 `"You've hit your limit"` 메시지가 반환됐으나 `api_error_status: null`이어서, 폴백 엔진이 이를 429 한도 초과로 인식하지 못하고 실행이 중단되었습니다.
3. **일부 블로커 발생 시 플래너의 조기 중단**
   - 일부 엔드포인트가 쓰기 정책이나 도구 오류에 걸리면 플래너가 미방문 경로까지 모두 막혔다고 추측하고 일찍 `abort`하는 문제가 확인되었습니다.
4. **플래너 `5m` 캐시 TTL 만료 (`9862463f`)**
   - Mythos 5.2 API 플래너 + Opus 5.5 CLI 워커 결합 실행에서 단일 실행 최다인 **18건(중복 제외)** 의 취약점을 탐지했으나, 라운드 간격이 3~5분을 넘으면서 `5m` TTL을 쓴 플래너 캐시 적중률이 25.9%에 머물렀습니다(워커 78.7%).
5. **CLI 전용 옵션의 작업 서버 실행 차단 및 UI 표시 누락**
   - `write_policy`, `checklist_pdf`, `contract_checks`가 켜진 작업 파일은 `run-jobs-server`가 HTTP 400으로 거부해 CLI에서만 실행할 수 있었습니다.
   - 웹 UI 상단 `AI_CANDIDATE` 카드가 `0`으로 표시되어 본문 `LLM FAIL` 7건과 `Judge FAIL` 3건이 드러나지 않았고, Markdown 보고서는 606개 증거 스냅샷을 추적하기 불편했습니다. 최초 DOCX 생성 시에는 긴 `점검 목표` 행에 `<w:cantSplit/>`이 걸려 페이지 경계에서 잘리는 문제도 있었습니다.

### 해결 및 핵심 구현

#### ① Anthropic API 도구 스키마 자동 정규화 (`src/base_harness/model/anthropic.py`, `d86ee34`)
호스트 `ToolExecutor`의 엄격한 원본 JSON Schema 검증은 그대로 유지하면서, Anthropic API로 전송하는 사본에서만 최상위 `oneOf`/`allOf`/`anyOf`를 제거하고 분기 속성을 병합했습니다. → **라이브 폴백 185회 호출에서 HTTP 400 오류 0건 달성.**

```python
# src/base_harness/model/anthropic.py (L1100-L1127)
def _sanitize_anthropic_input_schema(schema: dict[str, Any]) -> dict[str, Any]:
    cleaned = copy.deepcopy(schema)
    if not any(key in cleaned for key in _TOP_LEVEL_FORBIDDEN_SCHEMA_KEYS):
        return cleaned
    props = cleaned.get("properties")
    merged_props: dict[str, Any] = dict(props) if isinstance(props, dict) else {}
    for key in _TOP_LEVEL_FORBIDDEN_SCHEMA_KEYS:
        branches = cleaned.pop(key, None)
        if not isinstance(branches, list):
            continue
        for branch in branches:
            if not isinstance(branch, dict):
                continue
            branch_props = branch.get("properties")
            if isinstance(branch_props, dict):
                for prop_name, prop_schema in branch_props.items():
                    if prop_name not in merged_props:
                        merged_props[prop_name] = copy.deepcopy(prop_schema)
    cleaned.setdefault("type", "object")
    cleaned["properties"] = merged_props
    return cleaned
```

#### ② Claude Code CLI 구독 한도 감지 → HTTP 429 정규화 및 자동 API 폴백 (`src/base_harness/model/claude_cli.py`, `e5e1885`)
`api_error_status`가 `None`이더라도 결과 문자열에서 한도 초과 문구를 감지하면 `status_code=429`인 재시도 가능 `ModelError`로 승격해, 폴백 체인(`claude-cli-opus-5-5-api-fallback.json`)이 Anthropic API로 즉시 무중단 전환하도록 수정했습니다.

```python
# src/base_harness/model/claude_cli.py (L85-L94, L874-L877)
_QUOTA_LIMIT_MESSAGES = (
    "hit your limit", "usage limit", "rate limit", "rate_limit",
    "too many requests", "out of extra usage", "quota exceeded", "limit reached",
)
...
if any(pattern in lowered for pattern in _QUOTA_LIMIT_MESSAGES):
    quota_exc = ModelError(f"{label}: {detail}", retryable=True)
    quota_exc.status_code = 429  # FailoverModelClient가 즉시 대체 프로바이더로 전환
    raise quota_exc
```

#### ③ 작업 서버 옵션 차단 해소 및 CLI/UI 동기화 (`2eeba1f`)
- `ui_jobs.py`에서 `write_policy`, `checklist_pdf`, `contract_checks` 거부 분기를 제거하고 `run_plan.py`와 동일하게 바인딩·실행되도록 통합했습니다(`experiments/*.json` 25개 프리셋 전체 시작 거부 0건 확인).
- `experiment-config-sheet.tsx`와 `ui_job_config.py`에 `core_compat`, `write_policy`, `checklist_pdf`, `contract_checks`, `xss_browser` 세부 옵션, 실행별 `judge_on_cancel` / `xss_browser_enabled`를 연동해 CLI와 UI 설정 차이를 해소했습니다.

#### ④ 제출용 HTML(양방향 증거 앵커) 및 Word(DOCX) 보고서 생성기 (`1766e08`, `cbcfec0`, `3d9728e`)
- **HTML 보고서 (`html_report.py`)**: 취약점 옆 `[E-001]` 클릭 → 하단 증거 표(`#evidence-E-001`) 이동, 증거 표의 역인덱스(`↩ V-001`) 및 동적 `↩ 방금 본 위치로` 버튼으로 즉시 복귀할 수 있게 구현했습니다.
- **DOCX 보고서 (`docx_report.py`)**: 외부 패키지 없이 Python 표준 라이브러리(`zipfile` + OOXML)만으로 Word 문서를 생성하고, 긴 본문 행(`점검 목표`, `최종 요약`, `판정 근거`, `HTTP 원문`)에는 `allow_split=True`를 적용해 페이지 경계 행 나눔이 자연스럽게 처리되도록 수정했습니다.
- **웹 UI 연동 (`f664a55`, `cbcfec0`)**: `게시 보고서` 상단에 **`HTML 보고서 보기` · `HTML 다운로드` · `DOCX 다운로드`** 버튼을 추가하고, `AI_CANDIDATE` 카드와 원클릭 필터(`9722372`)를 반영했습니다.
