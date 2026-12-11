# Iter42 synthetic cache probe verification
작성 일시: 2026-12-11 23:46 KST (UTC+09:00)

The probe CLI implements RFC §3.6 item 9. Select `--variants V5,V6` to include the new measurements. V5 sends a pair of requests with a shared prefix and inserts four independently salted requests between them by default. `--churn-requests` sets the count and `--churn-chars` sets the user filler length (default 24,000). V6 appends a synthetic assistant reply and user update to the original request. The CLI reports the two measured requests’ raw cached-token counts and the verdict for each pair.

## Verification

Base commit `f11462a`, Python 3.12.14, locked uv environment.

- Before implementation, the two new interleaving and transcript tests failed because the CLI rejected V5 and V6.
- `uv run --locked pytest tests/test_planner_round_session.py tests/test_model_responses.py tests/test_probe_prompt_cache.py tests/test_config.py` returned **457 passed in 2.78s**. Mock HTTP requests verified the wire order, distinct churn salts, filler lengths and measured counters. Dry-run built seven payloads for a three-request churn test. A credential matching a churn salt stopped the probe before its first HTTP request.
- `uv run --locked ruff check script/probe_prompt_cache.py tests/test_probe_prompt_cache.py` returned **All checks passed!**
- The requested five-file pytest invocation exited 4 before collection because `tests/test_planner_replay_session.py` is absent. Runtime replay, round-shape events and their acceptance tests remain outstanding. Actual provider cache retention is unmeasured.
