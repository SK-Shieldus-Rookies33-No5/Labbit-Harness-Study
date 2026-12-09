# intent-context-lineage RFC 수정 기록

작성 일시: 2026-12-09 03:01 KST (UTC+09:00)
수정 일시: 2026-12-09 18:36 KST (UTC+09:00)

[RFC v6](intent-context-lineage-rfc-v6.md)을 구현한 뒤 반복(Iteration)마다 바뀐 절과 이유를 적는다. RFC 본문은 고치지 않고 여기서 덮어쓴다. 같은 절에 대해 이 문서와 RFC가 다르면 이 문서의 가장 최근 반복이 정본이다. 반복별 설계 메모와 감사 보고는 저장소 밖에 있다. 저장소 안에서는 각 반복의 커밋(메시지와 diff), [결함 원장](../reviews/defect-register.md)의 해당 항목, [프롬프트 변경 기록](../../prompts/CHANGELOG.md)으로 근거를 확인한다.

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

## Iteration 3 — `dfad005` (Astra R2 APPROVE)

`371e601` 기준으로 계획한 병렬 슬라이스(S2·S3·S4)는 `dfad005`로 커밋됐고 Astra R2에서 승인됐다. S1(캐시 경계)은 이 반복에서 켜지 않았다. 아래 실제 실행 수치는 Mythos 5.2 아침 준비 감사(저장소 밖)가 보고한 값이며, 이 문서를 고친 작업에서 실행 DB를 다시 읽지는 않았다.

| 위치 | 변경 | 상태 |
|---|---|---|
| §6.5 접힌 `findings` 행 | 행의 소유자가 기존 `_finding_owners`·`_finding_round` 규칙으로 하나로 정해지고 충돌하지 않을 때만 `intent_id`·`worker_run_id`를 접힌 행에 붙인다. tombstone이거나 `excluded_identifier`가 거부하는 ID는 붙이지 않는다 | S3, 반영됨. 계기는 실행 `886215f7` 38라운드에서 접힌 184행을 포함한 201행 모두에 소유자 ID가 없어 플래너가 카드와 연결할 수 없었던 것이다. 이후 실제 실행 `1761c972`에서 126/126(100%), `9f3928dc`에서 128/128(100%) 행이 소유자 ID를 가졌다 |
| 레거시 `context_compaction._dedupe_summary_findings` | 공유 도우미를 만들지 않는다. lineage 페이로드에는 `prior_summaries`가 없어 레거시 경로가 돌지 않고, 레거시 바이트는 I1로 고정이다 | S3, 반영됨(주석과 테스트 하나) |
| `tools/builtin/sqli/sqlmap.py` | 동작을 바꾸지 않는 정리. 특성 테스트 60개(`tests/test_sqlmap_characterization.py`)를 먼저 고정한 뒤 base64 해석 함수를 하나의 원시 함수 위 정책으로, HAR 비밀 수집을 하나의 원천 함수로 모으고 스캔 결과를 `_ScanResult` 데이터 클래스로 묶었다 | S2, 반영됨. 실제 `sqlmap 1.10.11.91`로 정리 전후 동작이 같음을 확인했다. 모듈 분할은 Iteration 4가 아니라 다음 스프린트로 미뤘다 |
| 지침 문장 | `prompts/planner/intent_lineage_guidance.md`의 `findings` 항목에 접힌 행(`findings_folded`)과 `...[folded]`의 뜻을 한 문장으로 더했다. RFC v6 사본과 이 수정 기록도 저장소에 넣었다 | S4, 반영됨 |
| 캐시 경계 | 아래 측정에 따라, 프롬프트 캐시 경계를 사용자 메시지 안에 두는 설계(S1)는 탐침으로 효과를 확인한 뒤에만 켠다 | S1, 켜지 않음. 탐침 스크립트와 첫 결과는 Iteration 4 절에 있다 |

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

## Iteration 4 — `34339ff` (Astra R4 APPROVE)

| 위치 | 변경 | 이유 |
|---|---|---|
| `tools/builtin/sqli/sqlmap.py` 형식 오류 HAR | HAR 항목의 `request`·`response`가 사전이 아니면 `_sanitize_har`가 그 구간을 `{}`로 덮어쓰고 응답 본문을 내보내지 않는다. 그 구간의 텍스트는 `_malformed_section_secrets`가 헤더 줄·bearer 토큰·민감 JSON 키로 읽어 자격 증명을 수집하고, 다른 항목에 반사된 사본을 그 값으로 가린다. 범위를 넘는 JSON 수(`1e400`)가 만드는 `OverflowError`를 잡고, 비유한 값은 걸러 `allow_nan=False`로 쓴다 | 외부 도구가 만든 HAR은 형식을 믿을 수 없다. 읽지 못한 구간을 그대로 공개하거나 예외로 끝내지 않고, 증명(`_attestable_entry`)은 엄격하게 둔 채 산출물만 안전하게 만든다 |
| `planner/lineage_payload.py` `findings` 귀속 | 접기 자격(라운드)과 소유자 표시(`intent_id`·`worker_run_id`)를 `_resolve_finding_attribution` 하나에서 정한다. 행과 소유 요약이 다른 의도나 워커를 가리키거나 행의 두 의도 별칭이 다르면 귀속을 모름(None)으로 두고 행을 접지 않는다 | 두 판단이 다른 경로로 ID를 읽으면 접힌 행이 자기 라운드를 정한 것과 다른 ID로 표시될 수 있었다. 무작위 입력 200K건과 Astra의 20.9K건에서 통합 전 경로와 결과가 같음을 확인했다 |
| `script/probe_prompt_cache.py`(새 파일) | Responses API 제공자에 합성 요청만 보내는 독립 탐침. 다섯 요청 모양(V0 현재 모양, V1 내용 조각 경계, V2 입력 항목 경계, V3 `prompt_cache_key`, V4 덧붙이기 원장)을 각각 두 번 보내고 `req2_cached`로 `PREFIX_HIT`·`SYSTEM_ONLY`·`COLD`를 판정한다. 출력은 엔드포인트를 `endpoint_origin`(scheme://host[:port])으로만 적고, 오류 미리보기는 비밀을 가린 뒤 자른다 | Iteration 3 S1의 0단계. 실행 기록이나 프롬프트 파일은 요청에 넣지 않는다 |

### 측정 기록: 캐시 탐침 첫 결과(Iteration 4)

- `basalt-qwen4`: 다섯 모양 모두 `SYSTEM_ONLY`였다(`req2_cached = 5,338`, `req2` 입력의 38.3%). 시스템 프롬프트만 재사용됐고 사용자 메시지 접두사는 경계 모양과 무관하게 재사용되지 않았다.
- **이 결과의 한계:** 모양마다 `N=1`, 두 요청 사이 간격 2초였고, Iteration 4 탐침에는 접두사 적중이 가능함을 보여 주는 양성 대조가 없었다. 따라서 "이 제공자에서는 어떤 경계도 사용자 접두사 캐시를 만들지 못한다"로 일반화하지 않는다. 서버 쪽 KV 축출(Iteration 3 측정의 basalt 정정)이나 탐침 조건 때문일 수 있다.
- OpenAI 제공자 탐침은 API 크레딧 소진으로 실행하지 못했다.
- 캐시 경계 설계(S1)는 계속 켜지 않는다.

## Iteration 5 — `b105561`(기준 `34339ff`; Astra Iter5 R1·R2, Mythos R3·R5 반영)

기준은 `34339ff`이고, 이 절은 그 위의 Iteration 5 변경을 적는다. 지적 번호 F1–F9는 Mythos 5.2 아침 준비 감사, R1 #n·R2 #n은 Astra Iter5 1·2차 검토, R3-n은 Mythos 5.2 3차 검토의 번호다(모두 저장소 밖). R3-1..R3-3(공유 `_is_valid_har_field` HAR 1.2 허용 목록, `_dropped_leaf_secrets` 메타데이터 제외 재귀 수집기, 240-shape 시드 잎 부재 속성 테스트)과 실제 `sqlmap 1.10.11.91#dev` 루프백 연기 시험까지 반영했다.

| 위치 | 변경 | 근거 |
|---|---|---|
| `sqlmap.py` 필드 허용 목록 (F1, R1 #1, R2 #1, R3-1) | `_attestable_entry`(증명)와 `_sanitize_har`(산출물)가 헤더·쿠키·폼 매개변수를 **같은 닫힌 HAR 1.2 필드 허용 목록**으로 읽는다. `name: str`과 `value: str`이 모두 있어야 하고, 그 밖에는 HAR 1.2가 정한 멤버만 허용한다. 허용 목록을 벗어난 항목은 증명하지 않고(거부 쪽), 산출물에서 떨어뜨린 뒤 그 항목의 응답을 내보내지 않는다. `urlsplit`이 읽지 못하는 URL(`http://[::1/a`)도 증명하지 않는다 | 문자열이 아닌 `name`·`value`(목록·객체·수·null)는 Python repr로 수집돼 보낸 자격 증명과 다른 값이 가림 목록에 들어갔다(R1 #1). 두 판단이 다른 규칙을 쓰면 증명된 항목과 산출물에 남는 항목이 갈린다 |
| `sqlmap.py` 형식 오류 컨테이너 (R1 #2) | 최상위 `log`가 객체가 아니거나 `entries`가 목록이 아니면 빈 컨테이너(`{"entries": []}`/`[]`)로 바꿔 쓴다. 바꾸기 전에 `_malformed_container_secrets`가 그 텍스트에서 자격 증명을 수집해 다른 산출물의 반사본을 가린다. 사전이 아닌 항목도 같은 방식으로 수집한 뒤 떨어뜨린다 | Iteration 4는 형식 오류 `log`/`entries`를 읽지도 바꾸지도 않아 그대로 공개될 수 있었다 |
| `sqlmap.py` 떨어뜨린 항목의 수집 (F2, F3, R2 #1, R3-2) | 떨어뜨린 헤더·쿠키·매개변수·형식 오류 `postData`/`postData.text`의 값을 **재귀적 스칼라 잎 수집기**로 읽는다. 문자열과 수(텍스트)만 잎이고 불리언·null·객체 키는 잎이 아니다. HAR 메타데이터 속성(`domain`, `path`, `expires` 등)과 Python repr은 수집하지 않는다. 쿠키 필드가 목록이 아닌 사상(`{"name": "account", "sid": "..."}`)이면 예약어 `name`·`value`도 이름으로 읽는다(R2 #1 회귀 수정). `_MIN_AUTH_CREDENTIAL` 미만 값은 뺀다(F3) | 수집한 값은 HAR 전체의 가림 목록이 되므로, 메타데이터·불리언·짧은 값이 들어가면 무관한 텍스트까지 가리고, repr은 실제 값과 맞지 않는다 |
| `sqlmap.py` 남은 예외 지점 (F4, R1 #3) | `_techniques`는 `data`가 목록일 때만 읽는다(`None`·수·불리언이 `_run_scan` 밖으로 `TypeError`를 냈다). `_report_items`로 보고서 `data`, `meta`가 객체가 아닌 경우, `_query`·`_canonicalize_har`의 `urlsplit` `ValueError`, `_send_benign_control`·`_har_records`의 형식 오류 `log`를 막는다 | 형식 오류 산출물이 도구 호출 전체를 예외로 끝내지 않게 한다 |
| `tests/test_sqlmap_characterization.py` (R3-3) | 잎 부재 속성 테스트: 생성한 형식 오류 HAR에 넣은 자격 증명 잎이 쓰인 산출물에 남지 않음을 검사한다 | 사례 테스트만으로는 새 형식 오류 모양의 누출을 잡지 못한다 |
| `script/probe_prompt_cache.py` (F9, R1 #4) | 양성 대조 `V_POS`(req2가 req1을 바이트 그대로 반복)를 더하고, `V_POS`가 `PREFIX_HIT`가 아니면 다른 모양의 `COLD`/`SYSTEM_ONLY`를 결론 없음으로 표시한다. HTTP **400과 422**는 그 모양의 결과(`HTTP_400`/`HTTP_422`)로만 기록하고 다음 모양을 계속 보낸다. 401·403·404·429는 실행을 멈춘다. 종료 코드는 0(모두 측정), 1(실패·거부), 3(모든 요청이 응답했으나 `NO_USAGE`가 하나 이상)이다. 오류 본문은 자르기 **전에** `_secret_pattern`으로 가린다. 이 패턴은 원문과 JSON 문자열 인코딩(`\"`, `\\`, `\/`, 대소문자 `\uXXXX`, BMP 밖 대리 쌍)을 모두 찾는다 | Iteration 4 결과는 양성 대조가 없어 해석이 제한됐고, 사용량 카운터 없는 응답이 성공 종료로 보였다. 키를 JSON 오류 본문에 되비추는 제공자는 키를 이스케이프해 쓰므로 원문 치환만으로는 남았다(R1 #4) |
| `planner/iterative.py` 결정 재시도 문장 (F6) | `_lineage_id_errors`의 위치 표기 `intent #{index}`를 `intents[{index}]`로 바꾼다(자기 ID의 `id_malformed`·`id_excluded`·`id_final`, `depends_on[<n>]:id_malformed`, `prior_intent_refs rejected for intents[<i>]: ...`). `permission_intents.<k>[<n>]` 줄은 그대로다. **RFC v6 §5.4 표의 a′행과 e행(`intent-context-lineage-rfc-v6.md:844,847`)을 이 표기로 덮어쓴다** | 실행 `9f3928dc` R24에서 `"intent #2"`를 받은 모델이 `intents[1]`을 고쳤다. 0부터 세는 배열 위치임을 결정 JSON의 키 이름과 같은 표기로 드러낸다. 같은 파일의 다른 lineage 오류 문장(b, c행)은 이미 `intents[<i>]`를 쓴다. 문장 변화는 [프롬프트 변경 기록](../../prompts/CHANGELOG.md)에 있다 |

### 검증 범위(Iteration 5, 구현 슬라이스·검토 보고 기준)

- 작업 트리(`34339ff` + Iteration 5 변경)에서 관련 테스트 16개 파일을 `pytest`로 실행해 **1,300개 통과, 3개 건너뜀**을 확인했다(Mythos 5.2 Round 5 `APPROVE`: 90-case 값 행렬, 20+13 적대적 HAR, 64 KB 선형 시간 6,514 ms → 3 ms, 60,000-case 퍼즈 예외 0건, 5,842-case 무작위 누출 탐색 누출 0건).
- 수정한 소스·테스트 9개 파일에 `ruff check`(오류 0건), 작업 트리에 `git diff --check` 통과.
- 실제 `sqlmap 1.10.11.91#dev`로 루프백 대상(GET `Authorization`+`Cookie`, POST form `X-Auth-Token`, 50/49 entries) 연기 시험(smoke test)을 돌려 `pre_attested` 유지 및 누출 0건을 확인했다. 형식이 올바른 실제 HAR 경로만 거치며, 형식 오류 HAR은 테스트 입력으로만 확인한다.

## Iteration 6 — `b105561` + 미커밋 작업 트리(Mythos 5.2 Iter6 R1 `REQUEST_CHANGES` 반영)

기준은 `b105561`(Iteration 5 커밋)이다. 슬라이스 6A(`sqlmap.py`), 6B(탐침·salvage), 6C(`judge.py`)의 1차 구현을 Mythos 5.2 Iteration 6 1차 검토(저장소 밖)가 `REQUEST_CHANGES`(P1 2건, P2 5건)로 돌려보냈다. 아래 표는 1차 구현과 2차(Round 2) 반영을 함께 적는다. 이 절을 쓴 시점(12월 9일 08:38)에 Round 2의 6A(P1-2, P2-1)와 6C(P1-1, P2-3, P2-4)는 병렬 슬라이스가 구현 중이었고, 이 문서를 고친 작업은 테스트를 실행하지 않았다. 지적 번호별 반영 여부는 [결함 원장](../reviews/defect-register.md)의 12월 9일 Layer 3 Judge 항목에 있다.

| 위치 | 변경 | 근거 |
|---|---|---|
| **RFC 비목표 개정: `src/base_harness/judge.py`(사용자 승인)** | RFC v6 비목표 표(`intent-context-lineage-rfc-v6.md:95`, "Never in this RFC")와 "Not modified by any wave" 목록(`:1409`)이 금지한 `judge.py` 변경을 이 반복에 한해 허용한다. 범위는 Layer 3 judge의 응답 파싱과 인용 검증이다. (1) 한 항목(핸들)을 서로 다른 인용으로 여러 번 근거로 삼을 수 있다. 같은 `(handle, field, quote)`의 반복은 계속 `JUDGE_UNGROUNDED_CITATION`이다. 1차 구현은 `(handle, field)` 기준이었고 Round 2(P2-3)에서 `quote`까지 포함한다. `cited_handles`는 처음 인용한 순서의 중복 없는 핸들이며 `decisive_evidence_refs`는 인용마다 하나다. (2) `PASS`·`FAIL`이 `missing_evidence` 키를 생략하면 `""`로 읽는다. `REVIEW`는 **키**가 있어야 하고(값 `""`은 `JUDGE_ABSTAINED`), 다른 키의 누락·추가 키·마크다운 코드 울타리·뒤따르는 문장은 그대로 `JUDGE_INVALID_FORMAT`이다. (3) 프롬프트 `judge-prompt-3` → `judge-prompt-4`, 정책 `judge-policy-2` → `judge-policy-3`. 브랜치 보호 테스트(`tests/test_intent_lineage_integration.py`)에는 `PROTECTED_ITER1_EXCEPTIONS` 옆에 이름과 이유를 단 개정 예외 `PROTECTED_ITER6_EXCEPTIONS = ("src/base_harness/judge.py",)`를 두고(P1-1), 나머지 보호 경로는 그대로 `298520b`와 바이트 비교한다 | 실행 `9f3928dc`에서 근거가 유효한 Layer 3 판정 9건이 `REVIEW`로 강등됐다. 예: `public_catalog_debug_info_exposure`(`FAIL`, `missing_evidence` 생략 → `JUDGE_INVALID_FORMAT`), `stored_keyword_echo_surface`(`FAIL`, `E1`의 여러 필드 인용 → `JUDGE_UNGROUNDED_CITATION`). 사용자 지시로 이 수정을 intent-lineage 브랜치에 포함했다(검토자의 첫 권고는 별도 브랜치였다). 9건 중 원인이 귀속된 것은 8건(`UNGROUNDED` 3, `INVALID_FORMAT` 5)이고, 나머지 1건(여섯째 `INVALID_FORMAT`)의 원인은 밝히지 못했다. 문장 변화는 [프롬프트 변경 기록](../../prompts/CHANGELOG.md)에 있다 |
| `sqlmap.py` 선형화 | `_HEADER_LINE`을 게으른 값 + 뒤 공백 패턴에서 "줄 끝까지 잡고 Python에서 다듬기"(`_header_line_value`)로 바꿨다. `_line_secrets`의 쌍 값 중복 제거를 목록 검사에서 `set`으로 바꿨다 | Mythos 5.2 R5 지적. 64 KB 공백 줄 5.9 s → 2.2 ms, 서로 다른 쌍 512 KB 4.5 s → 약 0.1 s. Iter6 R1이 이전 패턴과의 20,000건 차등 비교에서 차이 0건을 확인했다 |
| `sqlmap.py` `_list_frames` 키 아래 2원소 리스트(P1-2) | 1차 구현은 키 아래의 2원소 리스트를 `[name, value]` 쌍으로 읽지 않게 했다(`{"Authorization": ["Custom T", "x"]}`). 이것이 `headers={"jar": [["Authorization", "Custom T"]]}`, `{"0": ["Authorization", "Custom T"]}`, `[{"name": "h", "value": ["Authorization", "Custom T"]}]`에서 맨 토큰 `T`를 놓치고 `"Authorization"`을 가림 목록에 넣는 회귀였다. Round 2는 키 아래에서 **두 해석의 합집합**을 읽는다: 첫 원소 이름 아래의 둘째 원소(쌍 해석)와 키 아래의 원소들. 첫 원소가 알려진 헤더·필드 이름이면 키 자체가 자격 증명 이름일 때만 그것을 값으로 읽는다 | 한쪽 해석만 고르면 반대 모양에 사각지대가 생긴다. Iter6 R1의 6,000건 차등에서 1차 구현은 19건에서 맨 토큰을 잃고 182건에서 자격 증명이 아닌 단어를 새로 수집했다 |
| `sqlmap.py` `postData`·`response.content` 외부 멤버 폐쇄(P2-1) | 두 객체를 HAR 1.2 멤버로 닫는다(`postData`: `mimeType`, `params`, `text`, `comment` / `content`: `size`, `compression`, `mimeType`, `text`, `encoding`, `comment`). `encoding`(`None`·`""`·`"base64"`)과 `truncated`(실제 불리언)는 이 모듈이 읽는 값일 때만 허용한다. 실제 `sqlmap 1.10.11.91`의 `lib/utils/har.py`는 UTF-8이 아닌 요청 본문에 `postData.encoding = "base64"`를 쓰고, `truncated`는 이 모듈이 본문 불완전 표시로 읽고 쓴다. Round 2는 **값 타입**도 닫는다: `mimeType`·`comment`는 문자열 또는 null, `size`·`compression`은 불리언이 아닌 정수 또는 null. 벗어난 멤버는 증명하지 않고 `_dropped_leaf_secrets`로 수집한 뒤 산출물에서 떨어뜨리며, 그 항목의 응답을 내보내지 않는다. 객체가 아닌 `content`도 수집한 뒤 `{}`로 바꾼다 | 본문 옆 멤버(`"sid": ...`)와 잘못된 타입의 허용 멤버(`content.compression = {"sid": T}`, `postData.mimeType = {"Authorization": "Bearer T"}`)가 증명되고 산출물에 그대로 쓰였다(Mythos R5, Iter6 R1 P2-1) |
| `script/probe_prompt_cache.py` `"conclusive"` | `--json` 출력 최상위에 `"conclusive"`(true/false/null), 표 출력 끝에 `Conclusive: yes\|no\|n/a` 줄을 더한다. `V_POS`가 `PREFIX_HIT`이면 true, 다른 결과(건너뜀 포함)면 false, `V_POS`를 요청하지 않았으면 null이다. 종료 코드는 바꾸지 않고, 드라이런에는 이 필드가 없다 | 결과를 해석할 수 있는지를 표를 읽지 않고 판단하게 한다. `"conclusive": true`와 종료 코드 1(다른 모양 실패)은 함께 나올 수 있으므로 소비자는 둘 다 읽어야 한다 |
| `planner/iterative.py` salvage 사유 위치 | `salvage_continue_intents`가 거부된 배치의 의도를 하나씩 단독 결정(`intents[0]`)으로 다시 검증하는 동안 `ContextVar` `_SALVAGE_INTENT_POSITION`에 원래 배치 위치를 두고 `finally`에서 되돌린다. 의미 검사 문장(`_lineage_id_errors`의 `intents[<i>]`, `validate_decision_payload`의 `#<i>`)이 이 위치를 쓰므로 `("intents[1]", "prior_intent_refs rejected for intents[1]: ...")`처럼 라벨과 사유가 같은 위치를 가리킨다. 스키마 오류 경로(`intents.<i>.<key>`)와 권한 요청 번호는 여전히 단독 결정 기준이다 | 이전에는 라벨 `intents[1]` 옆 사유가 `intents[0]`을 가리켜, 모델이 다른 의도를 고칠 수 있었다(Iteration 5 F6와 같은 부류) |

### 측정 기록: 캐시 탐침 양성 대조(Iteration 6)

아래 수치는 Iteration 6 조정 과정에서 보고된 실제 탐침 결과이며, 이 문서를 고친 작업에서 탐침을 다시 실행하지는 않았다.

| 제공자 | 조건 | `V_POS` | `V0`~`V3` | `V4` |
|---|---|---|---|---|
| `basalt-qwen4`(`qwen4-35b-a3b`) | 모양마다 1회, 두 요청 간격 2초 | `req2_cached` **13,942 / 13,946**(100.0%, `PREFIX_HIT`) | **5,339**(req2 입력의 38.3%, `SYSTEM_ONLY`) | **5,339**(34.9%, `SYSTEM_ONLY`) |

- 양성 대조가 통과했으므로 같은 조건의 다른 모양 결과는 해석할 수 있다. Basalt는 바이트가 같은 요청 전체는 재사용하지만, 사용자 메시지의 **부분 접두사**는 경계 모양(내용 조각, 입력 항목, `prompt_cache_key`, 덧붙이기 원장)과 관계없이 재사용하지 않고 시스템 프롬프트까지만 적중한다. Iteration 4의 "결론 없음" 한계는 이 제공자와 조건에서 해소됐다.
- 따라서 사용자 메시지 안에 캐시 경계를 두는 설계(S1)는 Basalt에서 효과가 없고, 켜지 않는다. 이 결론은 한 제공자·모양당 1회·2초 간격의 관측이며, OpenAI 제공자에는 적용하지 않는다.

### 검증 범위(Iteration 6, 구현 슬라이스·검토 보고 기준)

- 1차 구현(슬라이스 보고): 6A는 지정 테스트 3개 파일 통과, 새 회귀 28개 중 27개가 `b105561`에서 실패, 실제 `sqlmap 1.10.11.91` 루프백 연기 시험(GET `Authorization`+`Cookie` 49 entries, POST `X-Auth-Token` 48 entries)에서 `pre_attested` 유지, 외부 멤버 0, 누출 0. 6B는 지정 4개 파일 314개 통과. 6C는 지정 4개 파일 328개 통과, 새·수정 테스트 10개가 `b105561`의 `judge.py`에서 실패.
- Mythos 5.2 Iter6 R1: 19개 파일 `pytest` 1개 실패(브랜치 보호 테스트, P1-1), 1,670개 통과, 3개 건너뜀. 수정 `.py` 8개 `ruff check` 오류 0건, `git diff --check` 통과. 검토자는 실제 sqlmap 연기 시험을 다시 돌리지 않고 `har.py`만 읽어 새 허용 목록이 sqlmap이 쓰는 멤버를 받음을 확인했다.
- Mythos 5.2 Iter6 R2: 19개 파일 `pytest` **1,693개 통과, 3개 건너뜀, 0개 실패**, `ruff check` 오류 0건, `git diff --check` 통과. R1 지적(P1-1·P1-2·P2-1·P2-3·P2-4·P2-5) 전부 해소 확인, 단 `_list_frames` 합집합이 중첩 컨테이너를 두 번 넣어 $O(2^{\text{depth}})$가 되는 P1-R2-1을 포착해 컨테이너는 1회만 순회하도록 수정하고 깊이 200·900 선형 시간 회귀 테스트를 추가했다.

## 검증하지 않은 것(2026-12-09 08:38 기준)

- **인증된 실제 실행이 한 번도 없다(F8).** 전체 실제 실행 다섯 건(`646a08a1`, `886215f7`, `a81f70ac`, `1761c972`, `9f3928dc`)은 모두 `failed` / `planner_aborted`로 끝났고 정산은 `settlement.assessment = incomplete`(`coverage_unfinished` 또는 `criteria_unspecified`)였다. 다섯 건 모두 로그인하지 못했다. `browser_login`이 `page_navigation` 단계에서 22 ms 만에 실패했고, 원인은 샌드박스 프록시의 CA를 Chromium이 거부한 것이다. 따라서 세션에 의존하는 lineage 경로인 `pinned_facts.accounts`, `auth_context_handoff`, `CONSUMER_PRIVATE`, 인증 컨텍스트 이름·자격 증명 값의 ID 제외, 인증된 `pre_attested` sqlmap HAR은 실제 실행 검증이 전혀 없다. 위 실행들의 수치(소유자 표시 비율, `id_excluded` 0건 등)는 인증 없는 경로에 대한 것이다. 다음 인증 실행은 프록시 CA(`antigravity CA`)를 넣은 임시 NSS DB로 Chromium이 그 CA를 신뢰하게 한 뒤 시작할 예정이며, 이 기록 시점에 결과는 없다. Iteration 5·6의 sqlmap 연기 시험도 인증 없는 루프백 대상이다.
- 지침 문장(Iteration 1·3, Iteration 5 F6 재시도 문장, Iteration 6 salvage 사유 위치)에 대한 실제 제공자 모델의 반응. 스크립트 모델 테스트(`tests/test_intent_lineage_w2b.py` 등)로 조립만 확인한다. F6의 효과는 `9f3928dc` R24 한 사례에 근거한다.
- Layer 3 judge(Iteration 6): `9f3928dc`의 judge 교환을 새 코드로 오프라인 재생하지 않았고 실제 judge 제공자도 호출하지 않았다. 강등 9건 중 귀속된 8건이 회복되는지는 단위 테스트의 재구성 사례로만 확인했으며, 9번째 강등(여섯째 `INVALID_FORMAT`)의 원인은 모른다. `judge-prompt-4` 문장에 대한 실제 모델의 반응도 검증하지 않았다.
- 캐시: **`V_POS`를 더한 탐침의 실제 Basalt 실행은 이제 검증됐다**(위 Iteration 6 측정 기록). 남은 것은 OpenAI 제공자 탐침(API 크레딧이 돌아올 때까지 미룸)과, 캐시 경계를 바꾼 뒤의 실제 실행 재측정이다. Basalt 결과는 모양마다 1회·2초 간격이다.
- Iteration 6 Round 2(6A P1-2·P2-1, 6C P1-1·P2-3·P2-4) 반영 뒤의 테스트, 실제 sqlmap 연기 시험 재실행, Mythos 재검토 결과는 이 기록 시점에 없다.
- 전체 저장소 테스트 스위트는 실행하지 않았다. 반복마다 관련 파일만 돌았다.
- 아직 손대지 않은 것: `sqlmap.py` 모듈 분할(다음 스프린트), 예산 한도로 멈춘 생산자 처리(F7), `request`·`response`·`entry`·`log` 수준의 열린 멤버(Iter6 R1 P2-2, 기존 결함), salvage 사유의 스키마 오류 경로·권한 요청 번호 위치, 512 KB 입력에서 수집 값 3.7만 개일 때 9.3 s 걸리는 `_redact_text`(6A 보고).

## Iteration 9 — `ab4ae4c` + 슬라이스 9A/9B (Mythos 5.2 설계 검토 + Astra 적대적 설계 검증 반영)

기준은 `ab4ae4c`(Iteration 8 커밋)이다. 실행 `2cf46676`에서 `FAIL` 4건이 `REVIEW`로 강등된 원인을 Mythos 5.2 설계 검토가 둘로 나눴다. 3건은 정책(`target_mismatch`가 `FAIL`도 막음)이고 1건(`error_disclosure_r11`)은 `judge_cli.py`의 앵커 결함이다. Astra 검증(`REQUEST_DESIGN_CHANGES`)은 `target_mismatch` 완화가 `FAIL`의 함의를 보장하지 못한다고 지적했다(P1). 9A는 정책 완화 없이 어휘를 닫고 앵커 결함만 고친다. 두 설계 문서는 저장소 밖에 있다.

| 변경 | 내용 | 근거 |
|---|---|---|
| **RFC 비목표 개정: `src/base_harness/judge.py`(사용자 승인, Iteration 9)** | Iteration 6 개정과 같은 이름 붙은 예외(`PROTECTED_ITER6_EXCEPTIONS`)로 `judge.py`를 다시 고친다. 범위는 생략 사유 어휘와 `validate_judge_proposal`의 생략 판정이다. 모듈 상수 `_BENIGN_OMISSIONS`(`foreign`, `discarded`, `source_not_tool`, `duplicate_capture`: 어떤 판정도 막지 않음), `_COVERAGE_OMISSIONS`(`delivery`, `empty_response`, `invalid_record`, `ambiguous_id`, `partial_traffic`, `partial_snapshot`, `partial_worker_summary`: `PASS`만 막음), `_CHAIN_FAULTS`(`target_mismatch`, `missing_anchor`, `snapshot_mismatch`, `unaccepted_activity`, `partial_item_traffic`: 모든 판정을 막음)를 두고, 괄호 없이 섞인 `or`/`and` 조건을 이름 붙은 술어(`_chain_broken`, `_coverage_gap`, `_response_lost`)로 바꿨다. **두 허용 집합 밖의 사유는 알 수 없는 것을 포함해 `PASS`와 `FAIL`을 모두 `JUDGE_INCOMPLETE_EVIDENCE`로 막는다.** `partial_*`를 통째로 허용하지 않고 세 종류만 고정했다. 상한(`capped_count`)은 계속 `PASS`만 막는다. 직렬화된 사유 철자는 그대로다. 정책 `judge-policy-3` → `judge-policy-4`, 프롬프트는 `judge-prompt-4` 그대로다 | 이전에는 알 수 없는 사유(예: `unknown_future_integrity_fault`)와 유효한 본문 인용이 함께 있으면 `FAIL`이 `JUDGE_ASSESSED`였다(Astra P2, 기존 결함). **`target_mismatch`는 완화하지 않았다(Astra P1).** 인용 출처가 확인돼도 생략된 대조 응답이 주장을 뒤집을 수 있고, `judge_cli`는 해석할 수 없는 URL·빈 바인딩도 `target_mismatch`로 적어 "다른 대상으로 확인됨"을 보장하지 않는다. 따라서 `2cf46676`의 정책성 강등 3건은 이번 반복에서 회복되지 않는다 |
| `judge_cli.py` 중복 인용·형식 오류 `call_id` (보호 경로 아님) | (1) `_summary_slice`와 `_packets`가 `call_id`를 집합·사전 키로 쓰기 전에 비어 있지 않은 문자열인지 확인한다. `None`, `""`, 숫자, 목록, 객체, 객체가 아닌 참조는 `TypeError` 없이 유지되고 `missing_anchor`가 된다(지우거나 바꾸지 않음). (2) 한 발견이 같은 호출을 여러 번 인용하면(`field`·`quote`·`note`만 다름) 첫 인용만 후보로 들인다. (3) 그 호출의 스냅샷을 **모두** 검사한다. 일치하는 스냅샷이 없거나 하나라도 거래가 투영된 traffic에 없으면 `missing_anchor`, 하나라도 `run_id`·`worker_run_id`·`transaction_id == call_id`·가린 request/response/execution이 캡처 거래와 다르면 참조 전체가 `snapshot_mismatch`다. 첫 유효 스냅샷만 고르지 않는다. `field`·`quote`·`note`·`snapshot_id` 차이는 충돌이 아니다. 내보내는 사슬 결함 사유는 `judge._CHAIN_FAULTS`에 있어야 한다(`_fault`) | `2cf46676`의 `missing_anchor` 18건 중 8건(발견 3개, `error_disclosure_r11` 포함)은 같은 호출을 2–4번 인용해 스냅샷이 여럿 생긴 경우였고, `len(matches) == 1` 요구 때문에 모두 버려졌다. 목록·객체 `call_id`는 `TypeError`로 실행 전체가 멈췄다(Astra P2). 나머지 10건(거래가 traffic에 없음)은 원인을 조사하지 않았다 |
| 브랜치 보호 테스트 주석 | `tests/test_intent_lineage_integration.py`의 `PROTECTED_ITER6_EXCEPTIONS` 주석에 Iteration 9 승인 범위를 적었다. 예외 목록 자체는 바꾸지 않았다 | 기계적 검사가 통과하는 것만으로 승인을 대신하지 않는다(Astra) |

### 검증 범위(Iteration 9 슬라이스 9A)

- 지정 명령과 결과는 [결함 원장](../reviews/defect-register.md)의 12월 9일 Iteration 9 항목에 있다.
- 실제 judge 제공자 호출과 `2cf46676` 재심사는 하지 않았다. Mythos 5.2 구현 리뷰 오프라인 패킷 재구성 결과 `error_disclosure_r11` 패킷에는 대상 거래 `GET /api/catalog/search` (`call_960e48b7`, 400)가 `missing_anchor` 없이 포함되지만(전체 `missing_anchor` 16→9건), 여전히 `target_mismatch` 2건이 남아 있어 `judge-policy-4` 하에서는 결정론적으로 `REVIEW`를 유지한다(이 실행에서 9A로 회복되는 `FAIL`은 0건).
- `judge-policy-4`는 패킷 매니페스트에 들어가므로 같은 증거라도 패킷 다이제스트가 바뀐다. 프롬프트 문장이 바뀌지 않아 [프롬프트 변경 기록](../../prompts/CHANGELOG.md)은 고치지 않았다.

## Iteration 17 — `91c5f50` + 미커밋 작업 트리(Mythos 5.2 Design v5, Astra 6.2 필수 수정 4건)

기준은 `91c5f50`(Iteration 16 커밋)이다. Orca 작업 `task_25db27479594`의 구현이며 커밋하지 않았다. 설계 문서는 저장소 밖에 있다. **독립 구현 검토는 아직 없다.** 설계 승인만 받은 상태이므로 검토 완료로 표시하지 않는다.

| 변경 | 내용 | 근거 |
|---|---|---|
| **RFC 비목표 개정: E2E 세 도구와 `builtin/__init__.py`(이름 붙은 예외)** | `tests/test_intent_lineage_integration.py`에 `PROTECTED_ITER17_EXCEPTIONS`(`browser_e2e_discover.py`, `browser_e2e_probe.py`, `browser_e2e_flow.py`, `tools/builtin/__init__.py`)를 더했다. 레거시 경로는 `gate is None` 분기로 그대로 두고, 플래그가 꺼진 실행의 도구 스펙·스키마 오류 바이트·카탈로그 바이트를 `91c5f50`의 `git archive` 사본과 대조한다(`tests/test_browser_e2e_session.py` T-L1·T-E2·T-L3) | 세션 재사용은 이 세 도구 안에서만 끼워 넣을 수 있다 |
| 실행 게이트(`lineage_capabilities.py`) | lineage 모드이고 실효 프록시·사용자 도구·스캔 선택·플래너 도구가 없으며 `allowed_tools`가 없는(무제한) 프로필이 하나도 없을 때만 켠다. 적격 프로필은 닫힌 집합 `{bola_idor, general}`이고 스냅샷 오버레이는 덧붙이기만 하며 새 다이제스트를 만든다. 구성 뒤 `assert_session_boundary`가 형제 도구를 받는 프로필을 다시 검사한다 | 세션 도구가 적격 밖 워커에게 보이지 않게 한다(T-G1~G3) |
| 세션 게이트(`tools/browser_session.py`) | `AuthContextStore.session_section`의 잠금 안에서 생존 검사와 승인 소비를 함께 한다. 페이지에는 가짜 토큰(sentinel)만 두고 호스트가 요청마다 실제 bearer·쿠키를 넣는다. `forward_without_redirect`는 수정하지 않고 감싼 route로 호출한다. 응답이 bearer를 되비추면 빈 502로 바꾼다. 출력은 `Seal.apply`가 바깥 try 안에서 가리고 검증하며(가드레일 1·2), 카탈로그 행은 삽입 전에 가리고 검증한다(가드레일 3) | 실제 자격 증명이 페이지·출력·카탈로그로 나가지 않게 한다 |
| 조용한 스키마 오류(`executor.py`) | `quiet_schema_tools`에 든 도구만 선언된 이름·키워드만 내보낸다. 기본값은 빈 집합이다 | 가드레일 4(T-T8) |
| `companion_status_url`(코디네이터 추가 요청 `msg_7e2adcd11ed6`) | 세션 모드 세 도구가 선택 인자로 받고 `url_params`에 넣어 가드가 범위를 검사한다. 요청은 수정하지 않은 `route_companion_status`가 처리하되 `SessionGate.companion`이 감싼 route로 `Authorization`·`Cookie`를 지우고 sentinel·비밀 형태가 든 URL·헤더는 보내지 않으며 응답의 `Set-Cookie`를 지운다 | 루프백 동반 프로세스가 앱 사용을 여는 SPA를 세션 재사용에서도 지원한다 |

### 설계와 다른 점

- `BrowserSessions`는 `default_tools` 안이 아니라 `app.py`에서 만들어 넘긴다(워커 바인딩이 같은 객체를 써야 한다).
- 동시 요청 잠금은 bearer를 바꿔 넣는 요청에만 건다. 병렬 인증 XHR은 대기하지 않고 중단되어 `concurrent_aborted_count`로 남는다(Playwright 1.65.2가 `route.fetch` 중 핸들러를 다시 부른다, T-R9).
- 페이지의 인증 판정은 주 인벤토리 직후에 읽는다. 탭 표면은 표면마다 그 문서의 실적을 따로 확인한다(R2 #5).
- `browser_e2e_flow`의 세션 모드는 `login_credentials`가 있는 실행에서만 등록된다(레거시 스펙이 그 조건에서만 존재).
- `catalog.get(owner=None)`은 모든 소유자를 찾는다. 조회 전용이다.

### Astra 6.2 독립 구현 검토 1차(`REQUEST_CHANGES`) 반영 — R2

검토 대상은 `91c5f50` 위의 미커밋 작업 트리다(검토 보고는 저장소 밖). 지적 8건(High 6, Medium 2)을 모두 반영했다. **반영 결과의 재검토는 아직 없다.**

| 지적 | 내용 | 반영 |
|---|---|---|
| 1 (High) | 선별 창을 넘는 응답 꼬리가 선별 없이 렌더러로 나갔다 | `_AuthRoute.fulfill`이 본문 전체를 선별한 뒤에만 넘긴다. `_MAX_SCREEN_BODY`(8 MiB)를 넘는 본문은 빈 502로 보류한다 |
| 2 (High) | 동반 요청이 브라우저 컨텍스트의 쿠키 저장소를 함께 썼다 | `_CompanionRoute.fetch`가 `host_companion_fetch`(요청마다 새 `httpx.Client`, 리다이렉트 없음, `trust_env=False`, 본문 64 KiB 상한)로 호스트에서 보낸다. `route_companion_status`·`forward_without_redirect`는 수정하지 않았다 |
| 3 (High) | 마지막 생존 검사와 자격 증명 전송 사이에 브라우저 I/O가 있었다 | `_AuthRoute.fetch`는 쿠키 저장소 비우기를 생존 검사 앞으로 옮겼다. 검사와 `route.fetch` 사이에는 지역 헤더 조립만 남는다 |
| 4 (High) | 동반 승인이 `SessionGate.authorize` 밖에서 소비됐다 | `_CompanionGuard`가 핸들러에 넘기는 가드를 감싸 모든 소비를 `authorize(..., companion=True)`(생존 검사와 소비를 한 저장소 구간에서)로 보낸다. `browser_permissions.py`는 수정하지 않았다 |
| 5 (High) | 나중 탭 문서가 앞 문서의 인증 실적을 물려받았다 | 탭 표면마다 `_tab_document_credited`로 클릭 전후 같은 탐색 세대·같은 URL이고 그 문서 자체에 실적이 있어야 카탈로그에 넣는다. 아니면 `unverified_tab_surface_count`만 센다 |
| 6 (High) | 카탈로그 봉인 뒤 원시 대상 URL을 덧붙였다 | `_observe`가 관찰을 반영한 행 초안 전체를 `seal_row`(가림+검증)로 봉인한 뒤 교체한다. 봉인에 실패하면 상태만 바꾸고 대상은 `[REDACTED]`로 남긴다 |
| 7 (Medium) | 민감 폼 값(`value_env`·`sensitive`)이 세션 송신 검사에서 빠졌다 | probe·flow가 값을 입력하기 전에 `gate.add_sensitive`로 봉인과 송신 검사에 넣는다. URL·헤더·동반 요청에서는 항상 거부하고, 본문은 그 값을 제출하는 요청에서만 허용한다 |
| 8 (Medium) | 세션 손실·보류된 대상 응답이 완료 증거로 기록됐다 | flow가 대상 전달 결과를 읽어 `session_lost`·`withheld`·`not_delivered`이면 `failed_stage: "session"`과 `target_response_state`를 담은 `indeterminate`로 끝낸다 |

- **회귀 시험:** `tests/test_browser_session.py`의 `test_r2_1`~`test_r2_7`, `tests/test_browser_e2e_session_live.py`의 `test_r2_5`·`test_r2_7`·`test_r2_8`(실제 Chromium, 서버 요청 기록이 기대값).
- **변이 확인:** 수정 전 소스는 미추적 파일이라 남아 있지 않다. 대신 지적마다 수정을 되돌리는 변이를 넣고 해당 시험만 돌렸다. 8건 모두 실패했고, 원래 파일로 되돌린 뒤 다시 통과했다.

### Astra 6.2 독립 구현 검토 2차 반영 — R3

검토 대상은 R2를 반영한 미커밋 작업 트리다(검토 보고는 저장소 밖, Orca `task_b65c1d79d82b`). 지적 5건(High 3, Medium 2)을 모두 반영했다. **반영 결과의 재검토는 아직 없다.**

| 지적 | 내용 | 반영 |
|---|---|---|
| R3-1 (High) | 전송 여부를 게이트 공유 속성 `last_forward_sent`에 두어, 대상 POST가 `route.fetch`에서 기다리는 동안 재진입한 다른 라우트가 그 값을 지울 수 있었다 | 속성을 없앴다. `SessionGate.forward_dispatch`가 호출마다 `(outcome, sent)`를 돌려주고, `sent`는 그 호출의 `_AuthRoute.sent`에서 온다. `forward`는 문자열 결과만 돌려주는 기존 계약을 유지한다. flow는 `forward_dispatch`의 `sent`로 대상 전송을 판정한다 |
| R3-2 (High) | 응답 선별(`sensitive=False`)과 본문 허용(`allow`)의 입력값 제외가 같은 문자열의 세션 자격 증명까지 선별 목록에서 뺐다 | `Seal`이 자격 증명(`add`)과 민감 입력값(`add_sensitive`)을 따로 보관한다. `_carries_secret`은 `seal.credential_values()`를 항상 선별하고, 제외는 입력값에만 적용한다 |
| R3-3 (High) | 카탈로그 봉인이 예외를 던지면 행 상태가 정리되지 않았다 | `_observe`가 `seal_row` 예외를 잡아 행을 `unsealed`로 바꾼다. 대상은 `[REDACTED]`, `transport_verified: false`, `observation_refused: true`이고 `matches`는 ID 재실행을 거부한다. 봉인 거부(`None`)는 R2대로 상태 변경을 유지한다 |
| R3-4 (Medium) | 대상 POST를 보낸 뒤 응답을 시간 초과로 잃으면 `failed_stage: "session"`·`not_delivered`로 분류될 수 있었다 | 전송 뒤 `route.fetch`·응답 읽기가 실패하면 게이트가 `response_lost`(sent=True)를 돌려준다. flow는 세션 손실이 없고 대상 결과가 없거나 `response_lost`일 때 시간 초과(`TimeoutError`·`deadline`)면 `failed_stage: "timeout"`, 그 밖에는 `"target_response"`로 쓰고 `target_response_state: "response_lost"`를 남긴다 |
| R3-5 (Medium) | 4자 미만 민감 입력값은 송신 검사에서, 8자 미만은 봉인(출력·카탈로그 행)에서 빠졌다 | `add_sensitive`의 길이 하한(`_MIN_EGRESS_LENGTH`)을 없앴다. 명시적 민감 값은 길이와 관계없이 송신 검사와 봉인에 들어간다. 자격 증명의 8자 하한은 그대로다 |

- **새 열거형 문자열(호환성 계약):** 카탈로그 상태 `unsealed`, 게이트 결과·flow `target_response_state`의 `response_lost`, flow `failed_stage`의 `timeout`·`target_response`.
- **회귀 시험:** `tests/test_browser_session.py`의 `test_r3_1`~`test_r3_5`, `tests/test_browser_e2e_session_live.py`의 `test_r3_1`·`test_r3_2`·`test_r3_4`·`test_r3_5`(실제 Chromium, 서버 요청 기록이 기대값).
- **변이 확인:** 작업 트리의 `src`를 임시 폴더에 복사해 지적별 수정을 되돌리고(공유 전송 플래그 복원, 입력값 제외·길이 하한 복원, 봉인 예외 재전파, `response_lost` 분류 제거) 같은 시험을 돌렸다. 단위 5개와 실제 Chromium 4개가 모두 실패했고, 수정한 소스에서는 통과했다.
- **알려진 대가:** 짧은 민감 값은 우연히 같은 문자열이 든 URL·헤더를 거부하고, 출력의 문자열 잎(예: 해시 16진 문자열)을 가릴 수 있다. 보호를 줄이는 쪽이 아니라 과하게 거부·가리는 쪽으로 실패한다. 4자 미만 민감 값은 기존 E2E 판정(`_SHORT_VALUE_THRESHOLD`)이 대상 본문을 보류하므로 flow가 완료되지 않는다.

### Astra 6.2 R3 변경분 검증(`REQUEST_CHANGES`) 반영 — R4

검토 대상은 R3을 반영한 미커밋 작업 트리다(검토 보고는 저장소 밖, Orca `task_44f0491cb313`). 지적 6건(High 4, Medium 2)을 모두 반영했다. **반영 결과의 재검토는 아직 없다.**

| 지적 | 내용 | 반영 |
|---|---|---|
| R4-1 (High) | 8자 미만 세션 쿠키 값이 봉인에서 조용히 빠졌다 | 하한을 없애는 대신 거부한다. `short_credential`이 비어 있지 않은 8자 미만 쿠키 값을 찾으면 preflight와 `_open`이 `SESSION_UNAVAILABLE`로 거부하고, 열린 뒤 그런 값이 나타나면 `credential_changed`로 세션을 잃는다. 짧은 값을 가리면 일반 텍스트까지 맞으므로 열지 않는 쪽을 택했다 |
| R4-2 (High) | 송신·응답 선별(`contains_secret_form`)이 기존 출력 가림기(`expand_literal_secrets`)와 달리 대문자 본문 옆 소문자 16진 퍼센트 인코딩(`%c3%a9`) 등을 몰랐다 | `value_forms`가 두 함수의 형태를 합치고 `carries_value_form`이 이를 쓴다. 송신 선별, 응답 선별, 가림, 검증이 같은 형태 집합을 본다 |
| R4-3 (High) | 가림이 사상의 키까지 바꿔 민감 값 `did`가 `candidate_id` 키를 바꾸고 다음 목록 조회가 `KeyError`로 끝났다 | 키는 다시 쓰지 않는다. 키에 값이 남으면 `verify_tree`가 거부한다(출력은 보류, 행은 거절). 키 검사에는 자격 증명과 8자 이상 민감 값만 쓴다. `seal_row`는 키 집합이나 구조 필드(`candidate_id`·`status`·`kind` 등) 값이 바뀌면 행을 거절한다 |
| R4-4 (High) | flow가 대상 POST 전송을 `forward` 호출 전에 기록해 전송 전 예외도 전송으로 보고했다 | `forward_dispatch(..., on_dispatch=)`가 그 호출 자신의 요청을 `route.fetch`에 넘기기 직전(모든 선별과 생존 검사 뒤)에만 콜백을 부른다. 로그인 모드는 `_DispatchProbe`가 같은 시점에 기록한다. 중간 POST도 같은 방식이다 |
| R4-5 (Medium) | `_AuthRoute.fulfill`이 렌더러 전달 전에 `finished`를 세워, 전달이 실패하면 `response_lost`가 아니라 예외가 됐고 flow는 예외 클래스 이름을 단계로 썼다 | `finished`는 `route.fulfill`이 성공한 뒤에만 선다. flow는 `response_lost`이면 시간 초과는 `timeout`, 그 밖은 `target_response`로 정규화한다 |
| R4-6 (Medium) | 삽입 봉인 예외가 탐색 전체를 끝냈다 | `add_page`가 그 행만 거절하고 나머지 행을 넣는다 |

- **회귀 시험:** `tests/test_browser_session.py`의 `test_r4_1`~`test_r4_6`, `tests/test_browser_e2e_session_live.py`의 `test_r4_4`·`test_r4_5`(두 경우, 실제 Chromium). 기존 `test_m1`(키도 가린다)과 `test_g1`(구조 출력은 `verify`)은 새 계약에 맞게 고쳤다.
- **변이 확인:** `src` 사본에서 지적별 수정을 되돌리고 새 시험 9개를 돌렸다. 7개가 실패했다. 단위 `test_r4_4`는 새 `on_dispatch` 계약 시험이라 flow 되돌림과 무관하고(flow 쪽은 실제 Chromium `test_r4_4`가 실패), 실제 Chromium `test_r4_5[False]`는 시간 초과 대조 사례다.
- **새로 관찰한 것(미수정):** 라우트 핸들러 안에서 페이지가 닫히면 Chromium이 같은 POST를 라우트 없이 직접 보낼 수 있다(`test_r4_5[True]` 6회 중 2회). 그 사본은 sentinel만 싣고 실제 bearer·쿠키는 없지만, 승인 1회에 서버 쓰기 시도가 2건이 될 수 있다.

### Astra 6.2 R4 검토(`REQUEST_CHANGES`) 반영 — R5

검토 대상은 R4를 반영한 미커밋 작업 트리다(검토 보고는 저장소 밖, Orca `task_a2b558e5261e`). 남은 지적 3건(High 1, Medium 2)을 모두 반영했다. **반영 결과의 재검토는 아직 없다.**

| 지적 | 내용 | 반영 |
|---|---|---|
| R5-1 (High) | 대상 POST가 가로채기에 멈춘 채 페이지가 닫히면 Chromium이 그 요청을 라우트 없이 다시 보냈다(R4에서 관찰, 6회 중 2회) | 원인은 Chromium이 닫히는 페이지의 멈춘 요청을 풀어 주는 동작이다(`_inner_continue` 대체 경로가 아님을 계측으로 확인). 게이트는 처리 중인 라우트를 `_open_routes`로 추적한다. `abort_inflight`는 그 라우트를 모두 중단하고, `close_page`는 중단한 뒤에만 페이지를 닫는다. 전송 전 예외는 라우트를 중단한 뒤 다시 던지고, 세션 모드 라우트 핸들러는 `guard_route`로 감싸 예외 시 라우트를 중단한다. flow·discover·probe의 정리 단계는 `browser.close()` 전에 `abort_inflight`만 부르고 페이지를 따로 닫지 않는다 |
| R5-2 (Medium) | Playwright 1.65.2의 `route.fulfill`은 페이지가 닫히거나 충돌한 뒤에도 정상 반환해 전달로 기록됐다 | 게이트가 페이지 `close`·`crash` 이벤트와 `page.is_closed()`를 본다(`renderer_gone`). `fulfill`이 돌아온 뒤 페이지가 살아 있을 때만 `finished`를 세우고, 아니면 `response_lost`로 끝나 flow가 `failed_stage: "target_response"`를 쓴다 |
| R5-3 (Medium) | `seal_row`가 바뀐 `account_id` 출처를 받아들였고, `verify_tree`의 키 검사가 짧은 민감 값을 건너뛰었다 | `_open`이 `seal.bind_provenance(auth_mode, account_id, session_ref)`를 묶고, 그와 다른 값을 가진 행은 `seal_row`가 거절한다. `account_id`는 구조 필드에도 넣었다. `add_page`는 출처의 `account_id`가 소유자 계정과 다르면 페이지의 행을 모두 거절한다. 키 검사는 모든 값을 본다. 8자 미만 값은 영숫자 연속 안이 아닌 구분된 토큰으로 나타날 때 거부한다(`pin_4821`·`did`는 거부, `candidate_id`는 통과) |

- **회귀 시험:** `tests/test_browser_session.py`의 `test_r5_1` 2개, `test_r5_2`(close·crash), `test_r5_3` 2개, `tests/test_browser_e2e_session_live.py`의 `test_r4_5_r5_1_2`(실제 Chromium, 네 경우 × 5회). 서버가 관찰한 POST는 전체가 정확히 1건이어야 한다(2건은 허용하지 않음). 기존 `test_t6`는 소유자와 다른 계정의 출처를 쓰고 있어 소유자 계정으로 고쳤다.
- **변이 확인:** `src` 사본에서 R5 수정을 되돌리고 돌렸다. 단위 5개 모두와 실제 Chromium 20개 중 15개가 실패했다. 통과한 5개는 페이지를 닫지 않는 `fulfill_error` 대조 사례다.
- **검증 중 발견한 회귀:** 처음 구현은 정리 단계에서 `page.close()`를 불렀다. 그러자 전송 전 예외로 멈춘 채 남은 라우트가 풀려 `test_r4_4`가 POST 1건을 관찰했다. 그래서 위의 라우트 중단 규칙을 넣고, 정리 단계에서 페이지를 닫는 호출은 뺐다.
- **남은 위험:** 사이트가 스스로 `window.close()`를 부르는 경우와, 게이트 밖(로그인 모드) 핸들러가 남긴 라우트는 이번 수정이 다루지 않는다. 렌더러 충돌은 시험한 범위(CDP `Page.crash`)에서 다시 보내지 않았다.

### Astra 6.2 R5 검토 반영 — R6

R5 검토(저장소 밖 보고, Orca `task_7123d44d6a3c`)는 140개 통과와 실제 Chromium POST 1건 시험 20/20을 확인하고 2건을 남겼다. 모두 반영했다. **반영 결과의 재검토는 아직 없다.**

| 지적 | 내용 | 반영 |
|---|---|---|
| R6-1 (High) | `abort_inflight`가 `route.abort()` 실패를 삼키고 `close_page`가 멈춘 라우트 위로 페이지를 닫았다 | `_open_routes`가 라우트와 `_AuthRoute`를 함께 보관하고, `resolved`(fulfil 또는 abort를 브라우저가 받음)인 라우트는 건너뛴다. 중단에 실패한 라우트가 하나라도 있으면 나머지를 모두 시도한 뒤 `RouteUnresolved`를 던지고, `close_page`는 페이지를 닫지 않는다. 정리 단계는 `abort_inflight(strict=False)` 뒤 `browser.close()`를 부른다(브라우저 종료는 멈춘 요청을 풀지 않는다. 푸는 것은 페이지 닫기다) |
| R6-2 (Medium) | 묶인 출처 필드가 행에 없으면 받아들여 `session_ref` 없는 행이 저장될 수 있었다 | 출처가 묶이면 `seal_row`는 묶인 필드(`auth_mode`·`account_id`·`session_ref`)가 모두 같은 값으로 있어야 받는다. `add_page`는 출처에 비어 있지 않은 `session_ref`와 소유자 계정의 `account_id`가 없으면 페이지의 행을 모두 거절한다 |

- **회귀 시험:** `tests/test_browser_session.py`의 `test_r6_1`·`test_r6_2`. `test_r3_5`의 직접 `seal_row` 호출은 게이트의 출처를 싣도록 고쳤다.
- **변이 확인:** `src` 사본에서 두 수정을 되돌리면 두 시험이 모두 실패한다.
- **R7(R6 검토 반영, Orca `task_e0a618f2f8fb`):** `_forward`의 `finally`가 해결되지 않은 라우트까지 등록에서 지워, 핸들러가 돌아간 뒤의 `close_page`가 멈춘 라우트 위로 페이지를 닫을 수 있었다. 이제 브라우저가 해결을 확인한 라우트(`fulfill` 반환 또는 `_AuthRoute.try_abort` 성공)만 지운다. `fulfill`과 `abort`가 모두 실패한 라우트는 등록에 남아 `close_page`가 `RouteUnresolved`를 던진다. `test_r6_1`에 이 경우와 짝(`abort` 성공 시 등록 해제 후 페이지 닫힘)을 더했다. 수정을 되돌린 사본에서는 이 시험이 실패한다.

### 검증하지 않은 것

- 실제 제공자 모델과 실제 대상 앱. 검증은 스크립트 모델과 로컬 루프백 서버, 실제 Chromium(Playwright 1.65.2, chromium-1255)까지다.
- R2~R7 반영의 독립 재검토. 명령과 결과는 [결함 원장](../reviews/defect-register.md)의 12월 9일 Iteration 17 항목에 있다.
