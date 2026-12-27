# Labbit Loop 개발 회고: Phase 1 ~ 8 주요 이슈 및 개선 기록

> **문서 성격**: 이 문서는 `base-harness`를 개발한 기간(2026-11-13 ~ 2026-12-15) 동안 각 Phase에서 겪은 장애, 성능·비용 병목, 보안 경계 문제와 해결 과정을 정리한 별도 초안입니다. 핵심 코드, 그림, 측정 수치를 함께 담았습니다. 나중에 Word 최종 개발 보고서에 합칠 예정입니다. (기준 시점: 2026-12-15)  
> **수정 일시**: 2026-12-27 12:23 KST (UTC+09:00)

> **이 문서에서 쓰는 말**
> - **하네스(harness)**: AI 모델이 제안한 행동을 프로그램이 정해진 권한 안에서 대신 실행하고 기록하는 바깥 틀입니다.
> - **계획기(Planner) · 워커(Worker)**: 계획기는 한 라운드에 점검할 작업을 나눠 정하고, 워커는 맡은 작업 하나를 자기 대화와 허용된 도구로 실행합니다.
> - **프롬프트 캐시**: 모델 제공자가 같은 입력 앞부분을 저장해 다음 호출에서 다시 계산하지 않게 하는 기능입니다. 캐시 적중률은 입력 토큰 중 캐시에서 읽어 온 비율입니다.
> - **토큰(token)**: 모델이 입력·출력을 세고 비용을 매기는 단위입니다.
> - **Judge(사후 심사)**: 실행이 끝나고 기록이 닫힌 뒤 별도 모델이 저장된 기록을 다시 읽어 내는 참고 의견입니다. 원본 정산과 판정을 바꾸지 않습니다.
> - **정산(settlement)**: 필수 작업과 기준을 다 채웠는지 호스트가 판단해 확정하는 최종 결정입니다.
> - **Phase(단계)**: 개발 기간을 나눈 여덟 단계입니다. 이 문서에서는 절 제목이 단계 이름입니다.

---

## 0. 주요 개선 성과 요약 (Before → After)

이 표는 Phase 1부터 Phase 8까지 개발과 실전 테스트를 반복하며 찾아낸 주요 병목과, 고치기 전후의 측정값을 정리한 것입니다. 각 줄의 자세한 경위는 해당 Phase 절에서 설명합니다. 표에 나오는 Iter 번호는 같은 주제로 되풀이한 실험 회차입니다(예: Iter33은 33차 실험).

| 병목 / 장애 영역 | 초기 문제 (Before) | 해결 후 실측 (After) | 핵심 해결 기법 |
| :--- | :--- | :--- | :--- |
| **Claude CLI 워커 프롬프트 캐시** | 매 턴 새 세션 → 캐시 **22.8%** (비용 급증) | **61 ~ 95%** (`9862463f` 워커 **78.7%**) | `--session-id`/`--resume` 델타 + 32-세션 LRU 풀 (Iter33) |
| **플래너 크로스-라운드 캐시** | 매 라운드 300K 재전송 → 캐시 **~8.9%** | 리플레이 **~87%**, 실측 R2·R3 **100% 히트** | `PlannerRoundSession` 증분(Delta) + 조건부 리베이스 (Iter35-B) |
| **Layer 3 Judge 증거 탈락률** | `NO_ADMISSIBLE_EVIDENCE` **32%** 탈락 | Opus 5.5 기준 **0% (완전 해소)** | 0바이트/`HEAD` 허용, `http_extract` 재바인딩 (Iter32) |
| **Anthropic API 도구 스키마 오류** | 4개 워커 프로필 **HTTP 400** 연속 실패 | 라이브 폴백 185회 호출 **HTTP 400 0건** | `_sanitize_anthropic_input_schema` 전송 사본 정규화 (`d86ee34`) |
| **CLI 한도 소진 시 중단 사고** | `"You've hit your limit"` (`status=null`) → 런 종료 | 429 정규화 → **Anthropic API 무중단 자동 전환** | `_QUOTA_LIMIT_MESSAGES` 감지 + 폴백 쿨다운 (`e5e1885`) |
| **단일 실행 취약점 탐지 규모** | 초기 단일 루프·단발 스캔 수 건 수준 | **본문 FAIL 17건 + Judge 신규 1건 = 18건** | Mythos 5.2 API 플래너 + Opus 5.5 CLI 워커 (`9862463f`, 36R) |
| **로컬 오픈모델 장기 완주** | 35B 모델 프로토콜 소진으로 FAIL 0건 정체 | **73라운드 완주, 본문 FAIL 14건 + Judge 1건** | `auth_handoff ensure`, 검증 사다리, `intent_lineage` (`2b81ebca`) |

표의 낯선 말을 짚어 두겠습니다. LRU는 가장 오래 쓰지 않은 것부터 비워 내는 캐시 관리 방식입니다. 델타는 직전과 비교해 바뀐 부분만 보내는 것입니다. 리베이스는 바뀐 부분만 보내던 것을 멈추고 전체 상태를 새로 보내 기준을 다시 잡는 일입니다. `NO_ADMISSIBLE_EVIDENCE`는 Judge가 인용할 수 있는 형태의 증거를 찾지 못했다는 사유 코드입니다.

아래 그림은 Phase 1~8을 시간 순서로 묶어, 어느 단계에서 무엇이 좋아졌는지 보여 줍니다.

```mermaid
flowchart LR
    P1["Phase 1~2\n증거 우선 엔진 &\n4대 결정적 검증기"] --> P3["Phase 3~4\nWeb UI · 프로필 라우팅 &\nLayer 3 Judge"]
    P3 --> P5["Phase 5\n브라우저 E2E &\nintent_context_lineage"]
    P5 --> P6["Phase 6~7\n프론티어 CLI 캐시 개선\n(워커 95% · 플래너 87%)"]
    P6 --> P8["Phase 8\nAPI 스키마 · 폴백 · UI 동기화 &\nHTML/DOCX 보고서 구현"]
```

---

## Phase 1. 최소 에이전트 하네스 & 반복 플래너 기초 (11/13 ~ 11/17)

이 단계에서는 처음 만든 단일 AI 점검 루프가 자주 틀리는 문제를 확인했습니다. 그리고 계획과 실행을 나누는 기본 구조를 만들었습니다.

### 겪었던 난관과 시행착오

1. **단일 에이전트 루프의 환각(False Positive)과 조기 종료**
   - 처음 만든 시제품에서는 AI 모델 하나가 대화를 이어 가며 HTTP 도구를 직접 호출하고 보고서까지 썼습니다. 그런데 모델은 정상 응답(`200 OK`)이나 간단한 오류 메시지만 보아도 'SQLi 취약점을 확인했다'고 단정했습니다. SQLi는 입력값이 데이터베이스 명령의 일부로 해석되게 하는 결함입니다. 요청을 3~4번만 보내고 스스로 점검을 끝내 버리기도 했습니다. 이런 문제가 반복되었습니다.
2. **HTTPS 검사 프록시와 CA 신뢰 경계 충돌**
   - 모델의 주장이 아니라 실제로 오간 HTTP 원문을 증거로 남기려고 검사 프록시(`traffic/proxy.py`)를 붙였습니다. 그랬더니 각 도구 안의 HTTP 클라이언트가 프록시가 스스로 만든 서명 CA(인증서 발급 기관)를 믿지 않았습니다. 그래서 HTTPS 대상에서 SSL 핸드셰이크 오류가 쏟아졌습니다.
3. **자격증명·토큰의 프롬프트 및 로그 유출**
   - 로그인 요청 뒤에 오는 응답 헤더(`Set-Cookie`, `Authorization`)가 워커 결과에 그대로 실렸습니다. 그 값이 다음 턴 대화와 로그 파일에 노출되는 보안 위험이 드러났습니다.

### 해결 과정

- **계획과 실행의 분리 (`d3ea043`)**: 단일 루프를 **`Iterative Planner(전략·라운드 배정) → Isolated Worker(제한된 도구 실행)`** 구조로 나눴습니다. 계획기가 라운드마다 작업을 정하고, 격리된 워커가 허용된 도구만으로 맡은 작업을 실행합니다.
- **영속 트래픽 & 자동 CA 신뢰 (`0b0ac14`, `a55c7ac`)**: 모든 HTTP/HTTPS 트랜잭션을 SQLite에 저장했습니다. 또 호스트 경계 안에서만 도구용 프록시 CA를 자동으로 신뢰하도록 캡슐화했습니다.
- **출력 경계 크리덴셜 마스킹 (`8602db3`)**: 워커 결과가 엔진과 로그로 넘어가는 경계에서 민감한 토큰을 자동으로 가리는 첫 번째 방어선을 만들었습니다.

---

## Phase 2. 4대 결정적 검증기 & 감사·정산 파이프라인 (11/18 ~ 11/27)

이 단계에서는 실제 요청과 응답을 근거로 판정하는 전용 검증기 네 개를 만들었습니다. 그리고 필수 점검을 마치지 않으면 성공으로 기록되지 않게 하는 정산 절차를 갖췄습니다.

### 겪었던 난관과 시행착오

1. **"페이로드 반사"와 "실제 XSS 실행"의 혼동**
   - HTML 응답에 `<script>` 문자열이 되돌아오거나 DOM 노드만 만들어져도 모델이 `FAIL`을 선언하는 오탐이 잦았습니다. 여기서 XSS는 입력값이 웹 페이지에서 스크립트로 실행되는 결함입니다. 페이로드는 취약점이 있는지 시험하려고 요청에 넣는 값입니다.
2. **BOLA/IDOR의 단일 계정 착시와 SQLi 빈 응답 오판**
   - 계정 하나의 응답만 보고 BOLA/IDOR(다른 사용자의 객체에 접근할 수 있는 권한 검증 결함)를 추측하거나, 검색 결과가 0건인 빈 응답을 기준선으로 삼아 SQLi를 잘못 판정했습니다. 기준선은 비교 기준으로 먼저 보내는 정상 요청과 그 응답입니다.
3. **장기 실행 취소(Cancel) 시 SQLite WAL 손상 레이스**
   - 수십 분짜리 스캔을 도중에 취소하면 백그라운드 워커의 쓰기와 SQLite 종료가 겹쳤습니다. 그 결과 WAL 파일의 마지막 변경분이 사라지거나 DB가 깨지는 사고를 겪었습니다. WAL은 SQLite가 변경분을 별도 로그 파일에 먼저 쓴 뒤 본 파일에 합치는 방식입니다.
4. **미완료 점검이 `achieved`로 둔갑하는 정산 허점**
   - 필수 점검 항목이 빠져 있는데도 플래너가 "완료"를 선언하면, 전체 목표가 성공(`achieved`)으로 기록되는 문제가 있었습니다.

### 해결 과정

- **4대 결정적 호스트 검증기 구축**: 네 가지 판정을 모델이 아니라 호스트 코드가 확정하게 했습니다.
  - **XSS**: Playwright로 실제 브라우저를 띄워 기준 화면과 프로브 화면의 JS 실행 신호·새로고침 재현을 대조했습니다(`xss_browser_probe` + `xss_verify_*`). 프로브는 시험하려고 일부러 넣어 보는 요청이나 입력입니다.
  - **BOLA/IDOR**: 소유자 A와 요청자 B, 두 주체로 교차 접근을 시험했습니다. A가 자기 객체에 접근(A→A), B가 자기 객체에 접근(B→B), B가 A의 객체에 접근(B→A), 로그인 없이 A의 객체에 접근(비인증→A)을 호스트가 검증했습니다(`bola_verify_case`).
  - **파일 다운로드**: 경로를 제어한 탐색 프로브와 응답 표식(마커)을 대조했습니다(`file_download_verify`).
  - **SQLi**: 참·거짓 응답의 차이(Boolean Blind 차분), `sqlmap` 연동, DBMS(데이터베이스 관리 시스템) 오류 메시지로 제품 유형을 알아내는 판정(핑거프린트)을 합쳤습니다.
- **감사 볼트 · 정산(Settlement) · WAL 보호 (`51cfc01`, `338813a`, `9d98ec6`)**: 감사 볼트는 분리된 검토자가 서명된 원본 증거만 조회하도록 따로 둔 보관 공간입니다. Labbit Loop는 필수 작업을 정산하지 않으면 `achieved` 판정을 내리지 못하게 막았습니다. 또 SQLite WAL을 닫을 때 마지막 변경분을 지키는 보호 장치와, 취소가 일어나도 안전하게 복구하는 경로를 넣었습니다.

---

## Phase 3. Web UI 통합, 프로필 아키텍처 & 자격증명 분리 (11/28 ~ 12/03)

이 단계에서는 공개 웹 UI를 저장소에 합쳤습니다. 그리고 워커마다 역할별 도구와 모델을 따로 주는 구조를 만들고, 테스트 비밀번호를 저장소와 프롬프트에서 떼어 냈습니다.

### 겪었던 난관과 시행착오

1. **오픈소스 Web UI(`artex-web`) 통합과 Next.js 16.4.6 HMR 정지**
   - `artex-web`을 하네스 저장소에 합치면서 곳곳에 남아 있던 중국어 UI 문구를 모두 한국어로 바꿔야 했습니다. 또 Next.js 16.4.6 개발 모드에서 HMR(코드를 고치면 화면을 바로 새로 그려 주는 기능) 하이드레이션이 멈추는 버그를 직접 찾아 고쳤습니다(`e15592d`, `4c5cb3f`).
2. **20개 도구를 한꺼번에 쥔 워커의 혼선과 토큰 낭비**
   - 모든 워커에 전체 도구를 열어 주었더니, 탐색을 맡은 워커가 엉뚱하게 `sqlmap`을 불렀습니다. 도구 설명(스키마)만 읽는 데에도 수천 토큰이 들었습니다.
3. **테스트 비밀번호 평문 노출 우려**
   - 실험 JSON이나 프롬프트에 테스트 계정 비밀번호를 적으면 LLM API로 보낸 이력과 로그에 그대로 남는 심각한 문제가 있었습니다.

### 해결 과정

- **워커 프로필 & 프로필별 모델 라우팅 (`b0148d8`, `0a21170`)**: 탐색·SQLi·XSS·BOLA 역할마다 허용 도구와 전용 프롬프트 층을 나눴습니다. 그리고 프로필마다 서로 다른 LLM 모델을 배정할 수 있게 했습니다. 프로필은 워커 역할별로 허용할 도구와 추가 지시를 정한 설정 묶음입니다.
- **`.env` 기반 `credential_id` 참조 로그인 (`8a2f52a`, `c457511`)**: 비밀번호를 `.env`의 `HARNESS_CREDENTIAL_*`로 옮겼습니다. 워커는 `credential_id` 이름만 넘기고, 실제 비밀번호는 호스트가 넣고 가리도록 설계했습니다.

---

## Phase 4. Layer 3 Judge, 체크리스트 PDF & 호스트 검증기 고도화 (12/04 ~ 12/07)

이 단계에서는 목록 점검표(체크리스트 PDF)를 기준으로 점검 항목을 묶었습니다. 그리고 모델이 못 잡는 패시브 결함을 사후 심사로 보완하는 구조를 만들었습니다.

### 겪었던 난관과 시행착오

1. **엄격한 검증기가 만든 역설 — 패시브 취약점 사각지대**
   - 네 가지 검증기를 엄격하게 만들수록 전용 검증기가 없는 패시브 취약점이 모두 `REVIEW`로 묻혔습니다. 패시브 취약점은 공격 요청을 따로 보내지 않고 응답만 보고 찾는 결함입니다. 보안 헤더 누락, CORS 반사, 민감정보 과다 반환, DB 오류 노출 같은 것이 여기에 듭니다. CORS는 브라우저가 다른 출처의 응답을 읽어도 되는지 서버가 알려 주는 규칙이고, CORS 반사는 요청의 출처를 그대로 허용해 되돌려주는 설정입니다.
2. **`sqlmap 1.10.11` 실전 갭 & `pentest_oracle` `max_calls=50` 병목**
   - 실제 `sqlmap` 출력 형식과 파서가 맞지 않았습니다. 또 `pentest_oracle`에 걸어 둔 50회 상한 때문에, 규모가 큰 앱에서는 점검 중반 이후 검증기가 멈추는 일이 생겼습니다.
3. **워커마다 SPA JS 번들을 중복 다운로드하는 시간 낭비**
   - 격리된 워커들이 매 라운드 같은 JS(자바스크립트) 번들 파일을 다시 내려받느라 턴을 썼습니다. SPA는 한 페이지 안에서 화면을 바꾸는 웹 앱입니다.

### 해결 과정

- **Detached Layer 3 LLM Judge (`9cb2072`, `70f56db`)**: 실행이 끝나고 `run.sqlite3`가 닫힌 직후, 독립된 LLM이 저장된 원시 HTTP 트래픽(가공하지 않은 요청·응답 기록)을 사후 심사합니다. 이 심사가 패시브·설정 결함을 참고 의견으로 보탰고, Judge는 원본 정산을 바꾸지 않습니다. 이 사후 심사는 본문의 `llm_assessed` 평가와 다른 층입니다. 본문 `llm_assessed`는 점검 루프와 엔진이 확정한 결과이고, Judge는 자기 산출물에 별도의 `llm_assessed` 또는 `unassessed` 표기를 씁니다.
- **원콜 검증기 승격 & 전역 API 인벤토리 캐시 (`0ebe1bc`, `f162412`)**: `sqlmap_sqli_scan`을 주력 원콜 검증기로 올렸습니다. 원콜은 도구를 한 번 호출해 검증한다는 뜻입니다. 또 `pentest_oracle`의 상한을 풀고 POST JSON·Form을 지원하게 했습니다. 실행 전체에서 한 번만 읽어 두는 `run_api_inventory` 캐시를 두어, 같은 수집을 반복하지 않게 했습니다. API 인벤토리는 점검 대상 API 목록입니다.

---

## Phase 5. 브라우저 E2E 자동화 & `intent_context_lineage` (12/08 ~ 12/09)

이 단계에서는 브라우저로 화면을 직접 조작하는 점검을 자동화했습니다. 그리고 라운드가 넘어가도 앞선 작업 기록을 안정적으로 이어 주는 `intent_context_lineage`를 만들었습니다.

### 겪었던 난관과 시행착오

1. **클라이언트 암호화 폼과 SPA 동적 입력의 벽**
   - 프런트엔드 JS가 특정 입력 칸을 암호화해 보내는 폼은 일반 HTTP 도구로는 시험(프로브)할 수 없었습니다.
2. **컨텍스트 리니지 구현 중 비밀 전파와 바이트 상한 딜레마**
   - 이전 라운드 결과를 다음 워커로 넘길 때 비밀 값이 섞였습니다. 반대로 전달할 화면을 너무 좁게 자르면 `Focus.render`가 `FocusTooSmall` 예외를 내며 깨졌습니다. 컨텍스트 리니지는 라운드를 거치며 쌓이는 작업 기록과 맥락을 구조화해 관리하는 방식입니다.
3. **3차례의 적대적 보안 리뷰**
   - 암호화 필드 프로브(`e2e_crypto_field_probe`)와 RFC v6 `intent_context_lineage`를 구현할 때 적대적 검토를 세 번 했습니다. 적대적 검토는 일부러 공격자 관점에서 문제를 찾는 검토입니다. 그 과정에서 리다이렉트, 승인 관문, 번호가 줄어들지 않게 붙이는 마스킹(단조 에폭 마스킹) 같은 보안·경계 문제를 30건 넘게 찾아 모두 고쳤습니다.

### 해결 및 핵심 구현

- **`Focus.render(snapshot_last=True)` 프리픽스 캐시 안정화** (`src/base_harness/planner/projection.py`, `src/base_harness/lineage_pkg_bridge.py`):
  - 매 라운드 바뀌는 `snapshot` 지문을 JSON 앞이 아니라 **맨 뒤(`snapshot_last=True`)** 에 배치합니다. 그러면 매 호출에서 반복되는 앞부분(프리픽스)이 그대로 남아 프롬프트 캐시가 유지됩니다. 남은 바이트 예산에 맞춰 최근 작업 기록의 꼬리 부분을 이진 탐색으로 안전하게 맞춥니다. 스냅샷은 어느 시점의 증거와 출처를 나중에 바꿀 수 없게 묶어 둔 기록입니다.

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

이 단계에서는 성능이 가장 높은 상용 모델(프론티어 모델)을 붙였습니다. 그리고 실전 규모의 실행에서 드러난 비용, 증거 탈락, 화면 표시 문제를 고쳤습니다.

### 겪었던 난관과 시행착오

1. **Claude Code CLI 워커 캐시 22.8%($604 수준) 비용 급증**
   - 처음 붙인 `claude_cli` 연동은 매 턴 `--no-session-persistence`로 새 세션을 열었습니다. 그래서 대화 전체를 매번 새로 캐시에 썼고, 캐시 적중률이 22.8%에 머물러 비용과 지연이 커졌습니다.
2. **Judge `NO_ADMISSIBLE_EVIDENCE` 32% 대량 탈락**
   - 0바이트 응답, `HEAD` 응답, `http_extract` 재바인딩 누락 때문에 모았던 정상 증거의 약 1/3이 Judge 단계에서 인용 조건을 못 채워 빠졌습니다.
3. **65자 Mythos `run_id` UI 목록 미표시**
   - UI 정규식이 `run_id`를 64자로 제한했습니다. 그래서 65자짜리 Mythos 실행이 UI 목록에 보이지 않았고, 제한을 128자로 늘렸습니다.

### 해결 및 구조 개선 (Iter32 ~ Iter34)

아래 순서도는 워커가 세션 풀을 거쳐 Claude Code CLI와 대화하는 방식이 어떻게 바뀌었는지 보여 줍니다. 바꾸기 전에는 매 턴 새 세션을 열었고, 바꾼 뒤에는 첫 턴에 만든 세션을 `--resume`으로 이어 갑니다.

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

- **Iter33 결과**: 워커 캐시 적중률이 **22.8% → 61~95%** 로 좋아졌습니다.
- **Iter32 결과**: Judge 증거 바인딩을 고친 뒤 Opus 5.5 기준 **`NO_ADMISSIBLE_EVIDENCE` 32% → 0%** 를 달성했습니다.
- **Iter34 결과**: 그래프 노드를 두 번 누르면 워커의 턴별 사고(thinking)·응답·툴콜을 바로 볼 수 있는 `/node-trace` 팝업을 추가했습니다. 덕분에 디버깅 시간이 크게 줄었습니다.

---

## Phase 7. 하이브리드 실전 튜닝 & Iter35 안정화 (12/10 ~ 12/11)

이 단계에서는 웹 UI로 실행했을 때 로그인이 풀리는 문제와, 플래너 캐시가 매 라운드 새로 쓰이던 문제를 고쳤습니다. 하이브리드는 계획기와 워커에 서로 다른 모델을 나눠 쓰는 구성을 말합니다.

### 겪었던 난관과 시행착오

1. **UI 실행 시 로그인 자격증명 유실 (Iter35-A)**
   - CLI에서는 정상 로그인되던 테스트 계정이 Web UI 작업 서버(`ui_jobs.py`)에서 실행하면 로그인에 실패했습니다. `browser_login` 스키마에서 `credential_id` 자체가 빠진 것이 원인이었습니다. 확인해 보니 `ui_jobs.py`가 `.env`에서 읽은 `base_config.login_credentials`를 UI 폼의 빈 `bearer_credentials`로 덮어쓰고 있었습니다.
2. **플래너 크로스-라운드 캐시 8.9% 추락 (Iter35-B)**
   - 워커 캐시는 잡았는데도 플래너는 매 라운드 전체 상태 JSON을 새 메시지로 덮어썼습니다. 게다가 매 라운드 새 스레드에서 실행됐습니다. 그래서 라운드마다 300K 토큰을 `1h cache write`로 써 버렸습니다.

### 해결 및 핵심 구현

- **Iter35-A: Fail-Closed 자격증명 병합 (`src/base_harness/ui_jobs.py`, L671-L693)**
  - 웹 UI에서 실행을 시작하는 쪽이 `.env`의 비밀번호를 엉뚱한 호스트로 빼돌리지 못하게 막았습니다. 자격 정보에 적힌 허용 출처(`_ORIGIN`)가 맞을 때만 쓰도록 강제했습니다(fail-closed: 확인할 수 없으면 허용하지 않고 막는 원칙). 이 상태에서 `.env` 자격 증명과 UI 작업 자격 증명을 안전하게 합쳤습니다.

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
  - 1라운드에만 전체 스냅샷을 보냅니다. 2라운드부터는 직전과 비교해 달라진 부분(`round_delta`)만 보냅니다. 다만 다음 경우에는 전체 스냅샷을 다시 보내 기준을 새로 잡습니다(리베이스).
    - 압축이 일어났을 때
    - 가이던스가 철회됐을 때(안내 문구가 바뀌었을 때)
    - 실패한 라운드가 있었을 때
    - 8라운드가 지났을 때
    - 예산의 60%에 도달했을 때
  - 이렇게 해서 **플래너 캐시 읽기를 ~7% → ~87%** 로 끌어올렸습니다.

---

## Phase 8. 실전 풀스캔 안정화, CLI/UI 동기화 및 보고서 생성기 구현 (12/11 ~ 12/15)

이 단계에서는 실제 전체 점검(풀스캔)을 돌리는 동안 막힌 부분을 풀었습니다. 그리고 명령줄과 웹 UI의 설정을 맞추고, 제출용 HTML·Word 보고서 생성기를 만들었습니다.

### 겪었던 난관과 시행착오

1. **Full Mythos 5.2 API 실행 중 Anthropic HTTP 400 연쇄 실패 (`73bdd70d`)**
   - 31라운드 실전 실행에서 `sandbox_recon`, `bola_idor`, `xss_proof`, `file_download_proof` 네 프로필이 연달아 실패했습니다. Anthropic API가 돌려준 오류는 *"input_schema does not support oneOf, allOf, or anyOf at the top level"* 였습니다. 도구 입력 형식의 맨 바깥에 `oneOf`·`allOf`·`anyOf`를 쓸 수 없다는 뜻입니다.
2. **Claude Code CLI 구독 한도 소진 시 폴백 미작동**
   - CLI 사용량이 한도에 걸려 `"You've hit your limit"` 메시지가 돌아왔습니다. 그런데 `api_error_status: null`이어서 폴백 엔진이 이를 429 한도 초과로 알아보지 못했고, 실행이 멈췄습니다.
3. **일부 블로커 발생 시 플래너의 조기 중단**
   - 일부 엔드포인트가 쓰기 정책이나 도구 오류에 걸리면, 플래너는 아직 가 보지 않은 경로까지 모두 막혔다고 짐작하고 일찍 `abort`했습니다. 블로커는 진행을 막는 요인입니다.
4. **플래너 `5m` 캐시 TTL 만료 (`9862463f`)**
   - Mythos 5.2 API 플래너와 Opus 5.5 CLI 워커를 결합한 실행에서 단일 실행 최다인 **18건(중복 제외)** 의 취약점을 찾았습니다. 그러나 라운드 간격이 3~5분을 넘으면서, `5m` TTL(캐시를 다시 쓸 수 있는 유효 시간, 5분)을 쓴 플래너의 캐시 적중률은 25.9%에 머물렀습니다(워커 78.7%).
5. **CLI 전용 옵션의 작업 서버 실행 차단 및 UI 표시 누락**
   - `write_policy`, `checklist_pdf`, `contract_checks`가 켜진 작업 파일은 `run-jobs-server`가 HTTP 400으로 거부했습니다. 그래서 CLI에서만 실행할 수 있었습니다. 또 웹 UI 상단의 `AI_CANDIDATE` 카드가 `0`으로 표시되어, 본문 `LLM FAIL` 7건과 `Judge FAIL` 3건이 드러나지 않았습니다. Markdown 보고서는 606개 증거 스냅샷을 추적하기 불편했습니다. 처음 DOCX를 만들 때는 긴 `점검 목표` 행에 `<w:cantSplit/>`이 걸려 페이지 경계에서 행이 잘리기도 했습니다.

### 해결 및 핵심 구현

#### ① Anthropic API 도구 스키마 자동 정규화 (`src/base_harness/model/anthropic.py`, `d86ee34`)

하네스 안의 도구 실행기(`ToolExecutor`)는 원래의 엄격한 JSON Schema(JSON 데이터 형식을 정의하는 문법) 검증을 그대로 유지합니다. 다만 Anthropic API로 보내는 사본에서만 맨 바깥의 `oneOf`/`allOf`/`anyOf`를 없애고, 각 갈래에 있던 속성을 하나로 합쳤습니다. 그 결과 자동 전환(폴백)으로 실제 호출한 185회에서 HTTP 400 오류가 0건이었습니다.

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

`api_error_status`가 `None`이어도 결과 문자열에서 한도 초과 문구를 찾으면, 코드는 그 오류를 `status_code=429`인 다시 시도 가능한 `ModelError`로 바꿉니다. 그러면 폴백 체인(`claude-cli-opus-5-5-api-fallback.json`)이 즉시 Anthropic API로 갈아타, 실행이 끊기지 않습니다.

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

- `ui_jobs.py`에서 `write_policy`, `checklist_pdf`, `contract_checks`를 거부하던 분기를 없앴습니다. 이제 `run_plan.py`와 같은 방식으로 설정을 잇고 실행합니다(`experiments/*.json` 프리셋 25개를 모두 시작해 거부 0건임을 확인했습니다).
- `experiment-config-sheet.tsx`와 `ui_job_config.py`에 `core_compat`, `write_policy`, `checklist_pdf`, `contract_checks`, `xss_browser` 세부 옵션과 실행별 `judge_on_cancel` / `xss_browser_enabled`를 연결했습니다. 그래서 CLI와 UI의 설정 차이를 없앴습니다.

#### ④ 제출용 HTML(양방향 증거 앵커) 및 Word(DOCX) 보고서 생성기 (`1766e08`, `cbcfec0`, `3d9728e`)

- **HTML 보고서 (`html_report.py`)**: 취약점 옆의 `[E-001]`을 누르면 화면 아래 증거 표의 `#evidence-E-001` 위치로 이동합니다. 증거 표의 역인덱스(`↩ V-001`, 증거 번호에서 취약점 번호로 되짚는 색인)와, 필요할 때 나타나는 `↩ 방금 본 위치로` 버튼을 누르면 보던 자리로 바로 돌아옵니다. 앵커는 문서 안의 특정 위치로 바로 이동하게 해 주는 링크 대상을 말합니다.
- **DOCX 보고서 (`docx_report.py`)**: 외부 패키지 없이 Python 표준 라이브러리(`zipfile` + Word 문서 형식 OOXML)만으로 Word 문서를 만듭니다. 또 긴 본문 행(`점검 목표`, `최종 요약`, `판정 근거`, `HTTP 원문`)에는 `allow_split=True`를 적용해, 페이지 경계에서 행이 자연스럽게 나뉘게 했습니다.
- **웹 UI 연동 (`f664a55`, `cbcfec0`)**: `게시 보고서` 화면 위에 **`HTML 보고서 보기` · `HTML 다운로드` · `DOCX 다운로드`** 버튼을 넣었습니다. `AI_CANDIDATE` 카드와 원클릭 필터(`9722372`)도 반영했습니다.
