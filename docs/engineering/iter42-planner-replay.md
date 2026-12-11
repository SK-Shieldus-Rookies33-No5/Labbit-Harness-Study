# Iter42 synthetic cache probe verification
작성 일시: 2026-12-11 23:46 KST (UTC+09:00)
수정 일시: 2026-12-12 00:28 KST (UTC+09:00)

The probe CLI implements RFC §3.6 item 9. Select `--variants V5,V6` to include the new measurements. V5 sends a pair of requests with a shared prefix and inserts four independently salted requests between them by default. `--churn-requests` sets the count and `--churn-chars` sets the user filler length (default 24,000). V6 appends a synthetic assistant reply and user update to the original request. The CLI reports the two measured requests’ raw cached-token counts and the verdict for each pair.

## Verification

Base commit `f11462a`, Python 3.12.14, locked uv environment.

- Before implementation, the two new interleaving and transcript tests failed because the CLI rejected V5 and V6.
- `uv run --locked pytest tests/test_planner_round_session.py tests/test_model_responses.py tests/test_probe_prompt_cache.py tests/test_config.py` returned **457 passed in 2.78s**. Mock HTTP requests verified the wire order, distinct churn salts, filler lengths and measured counters. Dry-run built seven payloads for a three-request churn test. A credential matching a churn salt stopped the probe before its first HTTP request.
- `uv run --locked ruff check script/probe_prompt_cache.py tests/test_probe_prompt_cache.py` returned **All checks passed!**
- The requested five-file pytest invocation exited 4 before collection because `tests/test_planner_replay_session.py` is absent. Runtime replay, round-shape events and their acceptance tests remain outstanding. Actual provider cache retention is unmeasured.

## Step 1: transcript replay for stateless Responses clients

Base commit `82c372f`. RFC §3.4 Step 1, §3.5 and §3.6 items 1–8 and 10.

### What changed, and who reads it

- **Operator → provider file.** `cross_round_delta: true` (default `false`) and optionally `cross_round_delta_rounds` (integer 1–8, default 4) are added to a provider-1 file. `config.parse_model_config` accepts them only with `api_format: "openai_responses"`. The `claude_cli` parser rejects them as unknown fields. `ModelConfig.__post_init__` checks the same rules, so a config built in code cannot bypass them. No checked-in file under `providers/` sets either key, and a test enforces this.
- **UI provider editor (`ui_jobs.save_provider`).** The form cannot set either key. An unrelated edit keeps the values stored in the file, as it does for `auth_mode` and `access_programs`. Switching `api_format` away from `openai_responses` drops both keys. Without this, the first UI edit of an opted-in file would have silently removed the opt-in. `tests/test_ui_provider_config.py::test_every_optional_provider_field_has_a_fixture_value` caught the gap.
- **Client → planner.** `OpenAICompatClient.replays_transcript` returns the flag. `replay_rounds` returns the bound, or `None` when the flag is off. The exchange-capture wrapper `_AuditedModel` forwards both. Without the wrapper forwarding, the capability would disappear whenever capture is on, which is the default. `protocols.model_replays_transcript` and `protocols.model_replay_rounds` are the only readers. `model_resumes_sessions` is unchanged.
- **Planner (`planner/round_session.py`).** `PlannerRoundSession` is enabled for a client that resumes sessions or replays the transcript. A client that declares both is treated as resuming. For a replay client:
  - No per-run `prompt_cache_key` is sent. The provider file's own static key, if any, is still sent by `ResponsesAdapter`.
  - The round bound is `model_replay_rounds`, or `MAX_REPLAY_ROUNDS = 4` when the client gives none (`planner_delta_rounds`, passed by `Planner.__init__`).
  - A round is not continued when the continued message characters exceed `MAX_REPLAY_GROWTH = 2.0` times its own snapshot's characters. The check is a strict `>`, and it runs before the budget check.

  Every other reset rule (RFC §3.5) is the existing client-independent code. The session-resuming (`claude_cli`) path takes none of the new branches.
- **Run event log.** For a replay client only, `Planner._decide` emits one event per request the client actually sends, as the client reports it (see the two "Review fixes" sections below; the first version emitted one per round, before the request, and the second one per model step charged): `guard` with `kind="planner_round_shape"`, `scope="planner"`, `round_index`, `request`, `projected`, `mode`, `delta_rounds`, `prefix_chars` and `total_chars`.
  - `mode` is `"snapshot"` or `"delta"`. These strings are a log contract (`round_session.SHAPE_SNAPSHOT` / `SHAPE_DELTA`).
  - `request` is the 1-based order of the HTTP send within the round. An adapter retry of the same model step is a send of its own, and so is a correction retry.
  - `prefix_chars` counts the message-content characters carried over unchanged from the previous round's request and its reply. It is 0 for a snapshot and after a rebase inside the round. `total_chars` counts all message content of the request.
  - `projected` is true once a request of the round was a compacted projection (`PlannerContextRecovery.projected`). `total_chars` then counts the messages before projection, not the projected request.
  - Both are content characters, not wire bytes or tokens. Compare them with the provider's `cached_tokens` in `private/model_exchanges.sqlite3` to tell expected from observed reuse.
  - `types.py` is unchanged. Resuming and plain clients emit no such event, so their event streams are unchanged.

### Verification (2026-12-12, Python 3.12.14, locked uv environment, Linux)

- `uv run --locked pytest tests/test_planner_replay_session.py tests/test_planner_round_session.py tests/test_model_responses.py tests/test_probe_prompt_cache.py tests/test_config.py` → **502 passed in 2.95s** (457 before this step, plus 45 new).
- `uv run --locked pytest tests/test_ui_provider_config.py` → all passed, including the new preservation test.
- `uv run --locked ruff check` on every touched Python file except `ui_jobs.py` → **All checks passed!** `ui_jobs.py` has 48 E501 findings both before and after this change, none of them in changed lines.
- **Mutation check.** Six deliberate breaks were each caught by at least one new test, and each was reverted:
  - growth bound removed
  - per-run key sent to replay clients
  - wrapper forwarding dropped
  - "both" not treated as resuming
  - off-by-one in `prefix_chars`
  - replay bound ignored
- **Regression sweep.** Each `tests/test_*.py` ran in its own process (`xargs -P 12`) at HEAD with the change and in a detached worktree at `82c372f`, and the FAILED/ERROR sets were diffed. HEAD had 72 failures and the base had 73. No failure is new. The one extra base failure, `test_proxy.py::test_read_proxy_rejects_wrong_auth_and_duplicate_call_before_upstream[None]`, passed 3 of 3 reruns, so it is flaky.
- **RFC §3.6 mapping.** All tests are in `tests/test_planner_replay_session.py` unless noted.

  | Item | Tests |
  |---|---|
  | 1 | The body is compared byte for byte with `ResponsesAdapter.payload` of the host-built `[system, user(state)]`. This is derived from the recorded snapshot, not from a stored fixture file. |
  | 2 | Wire-level check through the real `OpenAICompatClient` on a mocked SDK. |
  | 3 | One parametrized break/keep pair per §3.5 row, plus the ending, abandoned, planner-tools and failed-round tests. |
  | 4 | The cache-key tests. |
  | 5 | The wrapper tests, plus `test_model_responses.py`. |
  | 6 | The CLI and "both" tests, plus `test_planner_round_session.py`. |
  | 7 | An exact boundary test at 2.0×. |
  | 8 | `test_config.py`, plus the provider-file guard. |
  | 10 | A synthetic seven-round sequence, in which at least 5 rounds continue, each with a stable-prefix share ≥ 0.75. |

### Not verified

- No provider was contacted. Retention across the worker phase (RFC §3.2, Step 0 `V5`) is unmeasured, so the replay flag must stay off until `script/probe_prompt_cache.py --variants V_POS,V0,V5,V6` has been run against the target server. Record the command, endpoint origin and date.
- How well a local model plans from change lists has not been measured, including invalid-decision rate, `retry_of` rejections and repeated intents. This needs an A/B run before any provider file is switched on.
- The 2.0× growth bound and the default of 4 rounds come from the RFC. They are not tuned on a real run.
- **Independent review.** This step has not been reviewed. Per AGENTS.md, it is not marked reviewed until a separate implementation review happens.

### Follow-ups found while implementing

- **The update prompt bounds small states.** Every update carries `how_to_read` (`prompts/planner/round_update.md`, 1,342 bytes). With the 2.0× growth bound, a state under a few KB therefore never continues. Real planner states are 58–160 KB (RFC §3.2), so this is harmless there. It does mean the update text is paid once per continued round, not once per conversation.
- **Rounds that send planner tools.** These are always snapshots, as for the CLI.
- **The UI cannot show the opt-in.** `ui_jobs._provider_summary` does not report `cross_round_delta`, so the provider editor cannot show that a file opted in. Add it to the summary, read-only, when the flag is first used.
- **The worker wrapper is out of scope.** `app._CancellableModelClient` wraps worker clients only and does not forward `resumes_sessions` or `replays_transcript`. That is correct today, because only the planner uses them. A future planner wrapper must forward both, the way `_AuditedModel` does.

## Review fixes: Astra 6.2 on `4de3d22`

Reviewer: Astra 6.2. Base commit: `4de3d22`. It reported three BLOCK findings, and all three are addressed in the commit after it. That commit has **not** been re-reviewed. Under AGENTS.md this step is still not marked as reviewed.

| Finding | Change | Test (before → after) |
|---|---|---|
| Host briefs appended after `turn.start` (`planning.py`) entered the accepted transcript without being checked: a brief that a later round withdrew stayed in the conversation. Only payload guidance was checked (`_state_changes`). | `_decide` collects the briefs in `briefs` and calls `turn.start(..., instructions=briefs)` after building them. `RoundTurn` sends them last in both forms and stores them in `_Base.instructions`. `_continued` returns a snapshot when a brief of the base round is missing from the new round (withdrawn, reworded or replaced). The growth bound and budget check count the briefs. This applies to resuming clients as well. | Unit: `test_a_brief_the_next_round_withdraws_or_changes_sends_the_state_whole` (repeated or added → delta; withdrawn, reworded or replaced → snapshot; replay and resuming). Planner: `test_a_planner_round_whose_brief_changed_does_not_keep_the_withdrawn_one` (BOLA `discovery_blocker`; at `4de3d22` round 2 sent 6 messages and kept the "remains REVIEW" brief next to the new detail-stage brief; now it sends 3) |
| `planner_round_shape` was emitted at `turn.start`. A deadline preflight refusal produced one event with no request. A round without a run ID produced a request with no event. | The event is emitted from `_CostTally` once per model step charged by `run_planner_conversation`, which is once per request sent. A `DeadlineExceeded` preflight, a `pre_send` context-limit refusal and an input too large to send are not charged. `RoundTurn.shape()` is read when the request is sent and also describes inert turns (no run ID) as snapshots. | `test_a_request_refused_before_it_was_sent_records_no_shape_event` (deadline and pre-send → 0 events; a failure after sending → 1), `test_a_round_without_a_run_id_records_a_snapshot_shape_for_its_request` (at `4de3d22`: 0 events; now 1 per request), `test_each_request_sent_records_one_shape_event_that_matches_it` (events = requests, correction included) |
| V6 probe items had no `"type"` (`script/probe_prompt_cache.py`), unlike `ResponsesAdapter.payload` (BUG-13). | `TYPED_VARIANTS = {V5, V6}`: every message item of their measured requests carries `"type": "message"`, and `validate_payload` enforces it. V_POS, V0–V4 and the V5 churn requests keep the untyped items their recorded measurements used. | `test_v5_and_v6_message_items_carry_type_message_like_the_production_client` compares the items with `ResponsesAdapter.payload` for the same messages and checks that the validator rejects an untyped item. The V5/V6 mock-HTTP test is updated. |

### Verification (2026-12-12, Python 3.12.14, locked uv environment, Linux)

- `uv run --locked pytest -q tests/test_planner_replay_session.py tests/test_planner_round_session.py tests/test_model_responses.py tests/test_config.py tests/test_ui_provider_config.py tests/test_probe_prompt_cache.py` → **542 passed in 3.02s**. `ruff check` on every touched Python file → **All checks passed!**
- **Wider planner sweep.** `tests/test_planner.py`, `test_planner_context_folding.py`, `test_intent_lineage_integration.py`, `test_engine.py`, `test_bola_route_neutrality.py`, `test_bola_three_functional_workers_integration.py`, `test_planner_defects.py` and `test_time_budgets.py` → 3 failed, 390 passed. The same three `test_intent_lineage_integration.py` baseline-tree checks fail at `4de3d22`, so no failure is new.
- **Mutation check.** With the brief comparison removed from `_continued`, the withdrawn, reworded and replaced unit cases fail for both clients, and so does the planner-level BOLA test. The comparison was then restored.
- **Byte identity of the moved briefs.** `tests/support/bola_route_message_scenarios.run_all()` was dumped at `4de3d22` and with the change. The two 1,184,913-byte JSON dumps are identical (`cmp`), so every message the planner sends in the 17 BOLA scenarios is unchanged. `tests/test_bola_route_message_fixtures.py` cannot show this today: its prompt-manifest checks already fail at `4de3d22` (`iterative_system.md differs from the reviewed post-refactor manifest`), with the same failures before and after the change.
- **Before the fix.** The new tests were run against `4de3d22`. The planner-level brief test, the deadline-refusal test and the no-run-ID test fail there for the reported reasons. The unit brief tests fail there because `start` has no `instructions` parameter.

### Not verified

- No provider was contacted. Whether V5/V6 with typed items are accepted by the target vLLM server, and what it caches, is still unmeasured.

## Review fixes: Astra 6.2 on `db5a640`

Reviewer: Astra 6.2. Base commit: `db5a640`. Items 1 and 3 passed. Item 2 was a BLOCK: `planner_round_shape` was counted from the model steps `run_planner_conversation` charges, which differ from what the adapter sends. The commit after it addresses Item 2 and has **not** been re-reviewed, so under AGENTS.md this step is still not marked as reviewed.

| Finding | Change | Test (before → after) |
|---|---|---|
| One event per charged model step diverged from the adapter's HTTP sends in three cases: an adapter retry (2 sends, 1 event), a deadline that ends during the retry backoff (1 send, 0 events), and an OAuth token preflight that fails (0 sends, 1 event). | The client reports its own sends. `OpenAICompatClient.observe_sends(on_send)` is a context manager. Inside it, `_send` calls `on_send` right before it hands the request to the SDK, after the deadline preflight (`_request_options`) and, under OAuth, after `_bearer()` returned a token. The call happens once per attempt of the bounded retry. The observer is held in a `ContextVar` together with the client instance, so another client's requests in the same context are not counted. `protocols.observe_model_sends` is the only caller. `_AuditedModel` forwards it. A client without `observe_sends` gets a `nullcontext` and no event, because no send is inferred. `Planner._decide` wraps `run_planner_conversation` in that context. `_CostTally` no longer emits events: `on_request` was removed, and it again only counts cost. `iterative.py` and `types.py` are unchanged. | On the real client and SDK with a mocked `httpx2` transport: `test_shape_events_follow_the_http_sends_of_the_real_client` (500 then 200: at `db5a640` 1 event, now 2 = sends), `test_a_deadline_ending_in_the_retry_backoff_keeps_the_event_of_the_send_made` (at `db5a640` 0 events, now 1 = sends), `test_an_oauth_token_that_cannot_be_obtained_sends_nothing_and_records_no_event` (token never obtained: at `db5a640` 1 event, now 0 = sends; paired with a token obtained on the retry: 1 send, 1 event, both before and after). Also `test_send_observation_is_scoped_to_one_client_and_forwarded_by_the_capture_wrapper` and `test_a_replay_client_that_does_not_report_its_sends_records_no_shape_event`. |
| (Optional hygiene) The V5 churn requests were untyped. A strict server that rejects untyped multi-turn items could therefore reject the filler between the typed V5 pair. | Churn requests use the shape `CHURN_SHAPE = "V5_CHURN"`: V0 content, items typed `"message"`, part of `TYPED_VARIANTS`. It cannot be selected with `--variants`, and `run_variant` still measures only the V5 pair. | The V5/V6 mock-HTTP test now requires typed churn items (it required untyped ones before). |

### What the event means now

- **Producer.** The client (`OpenAICompatClient._send`, through `observe_sends`) reports a send. The planner (`request_sent` in `Planner._decide`) writes the event to the run event sink, with the shape that `RoundTurn.shape()` gives at that moment.
- **Reader.** An operator compares it with the `cached_tokens` of the same requests in `private/model_exchanges.sqlite3`.
- **Timing.** The event is written before the request is handed over. A send that then fails, whether a connection error or a 5xx, keeps its event.
- **Count.** Events, HTTP sends and `request` correspond 1:1 within a round when the SDK client is the one `OpenAICompatClient` builds, because it has `max_retries=0`.
- **Limit.** An injected SDK client that retries on its own is observed once per adapter attempt, not once per SDK retry.
- **Redirects.** A redirect the SDK follows is part of one send.

### Verification (2026-12-12, Python 3.12.14, locked uv environment, Linux)

- `uv run --locked pytest -q tests/test_planner_replay_session.py tests/test_planner_round_session.py tests/test_model_responses.py tests/test_config.py tests/test_ui_provider_config.py tests/test_probe_prompt_cache.py` → **549 passed** (JUnit count). `ruff check` on every touched Python file → **All checks passed!**
- **Before the fix.** The new tests were copied into a worktree at `db5a640`, with `observe_model_sends` stubbed to a `nullcontext` so the file imports. The retry, deadline-backoff and OAuth-failure cases fail there for the three reported reasons (1 ≠ 2, 0 ≠ 1, 1 ≠ 0). The scoping test and the non-reporting-client test also fail there. The OAuth success case passes at both commits.
- **Wider sweep, same tests at `db5a640` and with the change.** `test_engine`, `test_exchanges_readonly`, `test_intent_lineage_integration`, `test_model_responses`, `test_openai_oauth`, `test_planner_context_folding`, `test_planner_defects`, `test_planner`, `test_probe_prompt_cache`, `test_time_budgets` and every other test file that uses exchange capture (`test_loop`, `test_private_model_exchanges`, `test_app`, `test_judge*`, `test_claude_cli_provider`, among others): the same five failures at both commits (three `test_intent_lineage_integration` baseline-tree checks, `test_loop::test_budget_warnings_channel_four_request_only_and_not_saved`, `test_claude_cli_provider::test_run_plan_check_and_config_need_no_anthropic_key`). No failure is new.

### Not verified

- No provider was contacted. The 1:1 correspondence is shown on a mocked transport, not on a real vLLM or OpenAI endpoint.
- The SDK-retry limit and redirects above are documented, not tested.
- A `ModelError` that an adapter raises before sending but without `pre_send` is still charged a model step, so it would still produce an event. No adapter path is known to do this.
