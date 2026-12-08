# intent-context-lineage RFC 수정 기록

작성 일시: 2026-12-09 03:01 KST (UTC+09:00)

[RFC v6](intent-context-lineage-rfc-v6.md)을 구현한 뒤 반복(Iteration)마다 바뀐 절과 이유를 적는다. RFC 본문은 고치지 않고 여기서 덮어쓴다. 같은 절에 대해 이 문서와 RFC가 다르면 이 문서의 가장 최근 반복이 정본이다. 각 반복의 설계 원문은 Mythos 설계 메모(`mythos_iter1_design.md` 등)이고, 저장소에는 커밋과 [프롬프트 변경 기록](../../prompts/CHANGELOG.md)이 남아 있다.

## Iteration 1 — `e586a0a` (Astra R7 반영)

| RFC 위치 | 변경 | 이유 |
|---|---|---|
| §3.2 가시성 우선 | 카드의 `vis`(공개 자격)와 `clean`(품질 신호)을 분리했다. `vis`는 `intent_context.artifact_disclosable`이 산출물 단위로 정하고, `clean`은 "오류로 끝난 호출 0개이고 워커 자체 오류가 없이 완료"라는 카드의 실제 값이다. `clean=false`인 shareable 카드도 `prior_intent_refs`로 참조할 수 있다 | 일부 도구 호출 오류만으로 결과 전체가 `not_clean`이 되어 R4·R6·R9에서 `producer_not_clean` 거부가 반복됐다(실행 `5ce5989c`) |
| I5 | "깨끗하게 끝나지 않은 생산자는 공개하지 않는다"를 `vis` 기준으로 읽는다. 비공개 작업의 규칙(식별자와 고정 표식만)은 그대로다 | 위와 같다 |
| §3.4 제외 상태 | 자기 ID·라벨 검사의 진입점을 `ExclusionState.excluded_identifier`로 모았다. `prior_decisions[].intent_ids`도 같은 규칙으로 걸러 제외된 ID를 플래너에 다시 보이지 않는다 | 결정 기록 경로로 제외 ID가 새는 구멍을 닫았다 |
| R14 비밀 색인 | 실행별 비밀 색인(`tools/secret_index.py`, HMAC 지문만 보관)이 부재를 보증하지 못하게 된 이유를 `CoverageGap` 열거형(로그·보고서 호환 계약)으로 기록한다. W=32자보다 긴 비밀은 앞 32자 앵커로 색인해 거짓 음성 없이 탐색 비용을 묶는다. `sqlmap`은 원본 HAR에서 비밀을 먼저 등록해 증명하고 그 캡처를 `pre_attested`로 표시한다 | 색인이 불완전하면 값을 숨기는 쪽으로 닫히며(R14), 무엇 때문에 숨겨졌는지 남긴다 |
| 자산 위생 | 도구가 워커 대신 만든 거래(`producer_call_id`가 있는 sqlmap HAR 가져오기, 오라클 탐침 등)는 `discovered_assets`에 넣지 않고, 쿼리 값만 다른 URL은 처음 기록된 하나로 묶는다. `http_request`·`http_send`는 비ASCII URL을 퍼센트 인코딩하고 비ASCII 헤더는 정책 검사 전에 `invalid_args`로 거부한다(`tests/test_asset_hygiene.py`) | 도구 내부 요청과 값 변형이 플래너가 보는 자산 목록을 부풀렸다 |

## Iteration 2 — `371e601` (Astra R3 APPROVE)

| RFC 위치 | 변경 | 이유 |
|---|---|---|
| §6.1 키 순서 | 정적 `*_guidance` 키(`bola`, `xss`, `sqli`, `file_download`, `oracle`, `login`) 중 있는 것을 이 순서로 `intent_lineage_guidance` 바로 앞으로 옮긴다. 그 밖의 키 순서와 I9(`intent_ledger`의 닫는 `]` 직전까지가 다음 라운드의 바이트 접두사)는 그대로다 | 레거시 위치에서는 라운드마다 바뀌는 키 뒤에 있어 캐시 접두사에 들어가지 못했다 |
| §6.5 `findings` | "그대로 둔다"를 고쳤다. 결정 페이로드에서만, 생산 기록이 두 라운드보다 오래된 PASS·REVIEW 행을 식별 키·판정·`call_ids`로 접고 `findings` 바로 뒤의 `findings_folded`에 개수를 적는다. FAIL 행, 귀속이 모호한 행, 기록을 찾지 못한 행은 접지 않는다. 접힌 행이 없으면 키를 내지 않는다 | 장기 실행에서 `findings`가 가장 큰 변동 키였다 |
| §6.5 `prior_decisions` | 최근 3개를 뺀 결정의 `summary`가 300자를 넘으면 앞 300자와 `...[folded]`만 남긴다. 300번째 글자가 `[masked]` 같은 가림 표식 안에 걸리면 표식 앞에서 자른다 | 같은 이유. 가림 표식을 반쪽으로 남기지 않는다 |
| §6.2 상한 | `intent_ledger`에는 새 상한을 두지 **않았다**. 카드는 압축(§7)의 rollup으로만 줄어든다 | 원장은 I9 접두사의 끝이고 플래너의 유일한 전체 기록이다 |

Iteration 2는 문장 프롬프트를 바꾸지 않았다. 플래너가 `findings_folded`와 `...[folded]`의 뜻을 듣지 못한 상태는 Iteration 3에서 지침 한 문장으로 메웠다.

## Iteration 3 — 계획(`371e601` 기준, 병렬 슬라이스)

이 절의 코드 항목은 작성 시점에 다른 슬라이스가 구현 중이며, 이 문서는 그 결과를 검증하지 않았다.

| 위치 | 변경 | 상태 |
|---|---|---|
| §6.5 접힌 `findings` 행 | 행의 소유자가 기존 `_finding_owners`·`_finding_round` 규칙으로 하나로 정해지고 충돌하지 않을 때만 `intent_id`·`worker_run_id`를 접힌 행에 붙인다. tombstone이거나 `excluded_identifier`가 거부하는 ID는 붙이지 않는다 | S3. 실행 `886215f7` 38라운드에서 접힌 184행을 포함한 201행 모두에 소유자 ID가 없어 플래너가 카드와 연결할 수 없었다 |
| 레거시 `context_compaction._dedupe_summary_findings` | 공유 도우미를 만들지 않는다. lineage 페이로드에는 `prior_summaries`가 없어 레거시 경로가 돌지 않고, 레거시 바이트는 I1로 고정이다 | S3(주석과 테스트 하나) |
| `tools/builtin/sqli/sqlmap.py` | 동작을 바꾸지 않는 정리. 특성 테스트를 먼저 고정한 뒤 base64 해석 함수 네 개를 하나의 원시 함수 위 정책으로, HAR 비밀 수집을 하나의 원천 함수로 모은다. 모듈 분할은 Iteration 4로 미룬다 | S2 |
| 지침 문장 | `prompts/planner/intent_lineage_guidance.md`의 `findings` 항목에 접힌 행과 `...[folded]`의 뜻을 한 문장으로 더했다 | S4(이 문서와 같은 작업) |
| 캐시 경계 | 아래 측정에 따라, 프롬프트 캐시 경계를 사용자 메시지 안에 두는 설계(S1)는 10회 요청 탐침으로 효과를 확인한 뒤에만 켠다 | S1, 탐침 미실행 |

### 측정 기록: 플래너 프롬프트 캐시(Mythos 설계 §1)

비공개 `model_exchanges.sqlite3`의 `planner_decision` 요청을 읽어, 라운드마다 첫 사용자 메시지를 직전 라운드와 비교하고 제공자 응답의 `cached_tokens`를 읽었다. 출력한 것은 길이, 키 이름, 사용량 수치뿐이다.

| 실행 | 플래너 요청 | 입력 토큰 | 캐시 적중 | 공통 접두사를 모두 재사용했다면 |
|---|---|---|---|---|
| gpt-6.2-sol `a81f70ac` | 37 | 1,416,392 | 14.2% | 55.4% |
| gpt-6-sol `97808de5` | 41 | 498,623 | 14.4% | 57.9% |
| basalt-qwen4 `886215f7` | 52 | 5,459,109 | 31.9% | 57.2% |

- Iteration 2가 만든 접두사는 바이트가 안정적이다. `a81f70ac`에서 공통 접두사는 17.8 KB(R2)에서 69.3 KB(R36)로 단조 증가했고, 갈라지는 지점은 항상 `intent_ledger` 끝(새 카드)이었다.
- **OpenAI 14.2%는 시스템 프롬프트만 적중한 값이다.** 라운드 첫 요청 36개 중 35개의 `cached_tokens`가 매번 4229로 같았고 이는 19,139자 시스템 메시지와 맞다. 같은 라운드의 후속 요청(입력 항목 4개)은 53,590 중 52,893이 적중했다. 라우팅은 이미 따뜻한 캐시에 닿고 있으며, 재사용되지 않는 것은 하나의 입력 항목 **중간**에서 끝나는 접두사다. 캐시 지점이 입력 항목·내용 조각 경계에 있다는 것은 추론이며 제공자 문서로 확인하지 않았다. 따라서 실행별 `prompt_cache_key`는 이번 반복에서 연결하지 않는다.
- **정정: Iteration 2 보고의 basalt 개선(13.7% → 31.9%)은 지침 이동 덕이 아니었다.** 라운드 첫 요청 40개 중 적중은 2개뿐이었고, 같은 라운드의 후속 요청 12개가 모두 적중(각 약 159 K 토큰)해 캐시 합계 대부분을 만들었다. 워커가 도는 동안 서버가 시스템 프롬프트를 포함한 플래너 접두사를 내보낸다. 페이로드로는 바뀌지 않는 서버 쪽 KV 축출이다.

### 문서로만 남기는 사항: `context_mode` 입력 위치

`server/api.py`는 최상위 `context_mode`를 받고, `ui_jobs`는 `budgets.context_mode`만 받으며 모르는 최상위 필드는 거부한다(`ui_jobs._merge_context_mode`). 거부 쪽으로 닫혀 있고 웹 클라이언트는 이미 `budgets` 형식으로 보내므로 코드를 바꾸지 않는다. 두 입력 경로를 하나로 맞출지는 다음 계약 변경 때 정한다.

### 검증하지 않은 것

- 지침 문장에 대한 실제 제공자 모델의 반응. 스크립트 모델 테스트(`tests/test_intent_lineage_w2b.py`)로 조립만 확인한다.
- 위 캐시 수치는 실행 세 건의 사후 분석이다. 캐시 경계 탐침과 실제 실행 재측정은 아직 없다.
- S2·S3의 구현과 검토 결과. 각 슬라이스의 보고와 커밋에서 확인한다.
- 실제 sqlmap을 사용한 S2 전후 비교 실행.
