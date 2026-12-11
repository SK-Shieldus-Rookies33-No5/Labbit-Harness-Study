"""script/probe_prompt_cache.py: payload shapes, concatenation invariants, CLI, usage parsing.

Contract (Mythos Iter3 design, S1 Step 0): six synthetic request shapes V_POS and V0..V4, each
sent as req1 = P + T1 and req2 = P + T2 (V4: P + C + T2; V_POS, the positive control, repeats
req1 exactly). Every shape must concatenate to the same user text as the V0 single string, only
V3 carries prompt_cache_key, no payload carries a secret, and --dry-run builds all twelve payloads
without any network call. A 400/422 is recorded for its variant only and later variants still
run; 401/403/404/429 stop the run. Exit 0 means every variant was measured (Mythos 5.2 audit
F9). A live run reports `conclusive`: true only when V_POS reported PREFIX_HIT, false for any
other V_POS verdict, null when V_POS was not requested; it never changes the exit code. HTTP is
mocked with httpx.MockTransport; no test reaches a live provider.
"""

from __future__ import annotations

import importlib.util
import io
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from base_harness.config import ModelConfig

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "script" / "probe_prompt_cache.py"
FAKE_KEY = "sk-test-probe-secret-0123456789"


def _load():
    spec = importlib.util.spec_from_file_location("probe_prompt_cache", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve annotations through sys.modules
    spec.loader.exec_module(module)
    return module


probe = _load()


@pytest.fixture
def texts():
    return probe.build_texts("fixedsalt-v0")


@pytest.fixture
def config():
    return ModelConfig(
        base_url="https://provider.invalid/v1",
        model="probe-model",
        api_key=FAKE_KEY,
        reasoning_effort="medium",
    )


def _provider_file(tmp_path: Path, **extra) -> Path:
    document = {
        "schema_version": "provider-1",
        "base_url": "https://provider.invalid/v1",
        "model": "probe-model",
        "api_key_env": "PROBE_TEST_KEY",
        "reasoning": {"effort": "medium"},
        **extra,
    }
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _user_items(payload):
    return [item for item in payload["input"] if item["role"] == "user"]


# --- synthetic content -----------------------------------------------------------------------


def test_synthetic_sizes_match_the_design_targets(texts):
    # ~4 chars per token: system ~4K, P ~6K tokens; the two tails differ almost at once.
    assert 15_000 <= len(texts.system) <= 17_000
    assert 23_000 <= len(texts.prefix) <= 26_000
    diverge = next(
        i for i, (a, b) in enumerate(zip(texts.tail1, texts.tail2, strict=True)) if a != b
    )
    assert diverge < 16  # T1/T2 share nothing beyond a short heading
    assert texts.system.startswith("probe-salt: fixedsalt-v0\n")


def test_synthetic_content_is_deterministic_except_for_the_salt():
    a, b, c = probe.build_texts("s1"), probe.build_texts("s1"), probe.build_texts("s2")
    assert a == b
    assert a.prefix == c.prefix and a.tail1 == c.tail1 and a.growth == c.growth
    assert a.system != c.system  # salt isolates caches between variants and runs


def test_each_variant_gets_its_own_salt():
    salts = {probe.variant_salt("run", v) for v in probe.VARIANTS}
    assert len(salts) == len(probe.VARIANTS)


@pytest.mark.parametrize("bad", ["", "has space", "ünï", "a/b"])
def test_unsafe_salt_is_rejected(bad):
    with pytest.raises(ValueError):
        probe.build_texts(bad)


# --- payload shapes --------------------------------------------------------------------------


def test_v0_is_one_user_string(texts, config):
    for request, tail in ((1, texts.tail1), (2, texts.tail2)):
        payload = probe.build_payload("V0", texts, request, config)
        assert payload["input"] == [
            {"role": "system", "content": texts.system},
            {"role": "user", "content": texts.prefix + tail},
        ]
        assert "prompt_cache_key" not in payload
        assert payload["store"] is False
        assert payload["reasoning"] == {"effort": "medium"}
        assert payload["max_output_tokens"] == 16


def test_v1_is_one_user_item_with_two_input_text_parts(texts, config):
    for request, tail in ((1, texts.tail1), (2, texts.tail2)):
        users = _user_items(probe.build_payload("V1", texts, request, config))
        assert users == [
            {
                "role": "user",
                "content": [
                    {"type": "input_text", "text": texts.prefix},
                    {"type": "input_text", "text": tail},
                ],
            }
        ]


def test_v2_is_two_user_items(texts, config):
    for request, tail in ((1, texts.tail1), (2, texts.tail2)):
        users = _user_items(probe.build_payload("V2", texts, request, config))
        assert users == [
            {"role": "user", "content": texts.prefix},
            {"role": "user", "content": tail},
        ]


def test_v3_is_v0_plus_a_safe_prompt_cache_key(texts, config):
    for request in (1, 2):
        v0 = probe.build_payload("V0", texts, request, config)
        v3 = probe.build_payload("V3", texts, request, config)
        key = v3.pop("prompt_cache_key")
        assert v3 == v0
        assert key == "bh-probe-fixedsalt-v0" and FAKE_KEY not in key
    # Same key on both requests, so both route alike.
    assert (
        probe.build_payload("V3", texts, 1, config)["prompt_cache_key"]
        == probe.build_payload("V3", texts, 2, config)["prompt_cache_key"]
    )


def test_v4_parts_grows_the_prefix_with_boundaries_at_old_and_new_end(texts, config):
    req1 = _user_items(probe.build_payload("V4", texts, 1, config))
    req2 = _user_items(probe.build_payload("V4", texts, 2, config))
    assert [p["text"] for p in req1[0]["content"]] == [texts.prefix, texts.tail1]
    assert [p["text"] for p in req2[0]["content"]] == [texts.prefix, texts.growth, texts.tail2]
    assert len(req1) == len(req2) == 1


def test_v_pos_req2_repeats_req1_exactly(texts, config):
    # The positive control: an exact repeat is the best case any prefix cache can serve, so a
    # provider whose cache the probe can observe must report PREFIX_HIT for it.
    req1 = probe.build_payload("V_POS", texts, 1, config)
    req2 = probe.build_payload("V_POS", texts, 2, config)
    assert req1 == req2
    assert req1["input"] == [
        {"role": "system", "content": texts.system},
        {"role": "user", "content": texts.prefix + texts.tail1},
    ]
    assert "prompt_cache_key" not in req1
    # Same wire shape as V0 req1; only the salt (system prompt) differs between variants.
    v0 = probe.build_payload("V0", texts, 1, config)
    assert req1 == v0


def test_v_pos_is_a_default_variant_with_its_own_valid_salt():
    assert probe.VARIANTS[0] == probe.POSITIVE_CONTROL == "V_POS"
    assert probe.DEFAULT_VARIANTS[1:] == ("V0", "V1", "V2", "V3", "V4")
    assert probe.parse_variants("v_pos,V0") == ["V_POS", "V0"]
    salt = probe.variant_salt("run", "V_POS")
    assert salt == "run-v-pos"
    assert probe.build_texts(salt).system.startswith("probe-salt: run-v-pos\n")


def test_v4_items_shape(texts, config):
    req2 = _user_items(probe.build_payload("V4", texts, 2, config, v4_shape="items"))
    assert [item["content"] for item in req2] == [texts.prefix, texts.growth, texts.tail2]


@pytest.mark.parametrize("variant", sorted(probe.TYPED_VARIANTS))
def test_v5_and_v6_message_items_carry_type_message_like_the_production_client(
    texts, config, variant,
):
    # BUG-13: a strict Responses server (vLLM) rejects a multi-turn input whose message items
    # have no "type". The measured V5/V6 requests stand for the replayed planner conversation,
    # so each item must be what ResponsesAdapter.payload writes for the same messages.
    from test_model_responses import fake_client

    from base_harness.model import OpenAICompatClient
    from base_harness.types import Message

    adapter = OpenAICompatClient(config, client=fake_client()[0])._responses
    for request in (1, 2):
        payload = probe.build_payload(variant, texts, request, config)
        assert payload["input"] and all(item["type"] == "message" for item in payload["input"])
        messages = [Message(item["role"], item["content"]) for item in payload["input"]]
        assert payload["input"] == adapter.payload(messages, [])["input"]
        assert probe.validate_payload(payload, variant, texts, request) == []
        untyped = json.loads(json.dumps(payload))
        del untyped["input"][-1]["type"]
        assert probe.validate_payload(untyped, variant, texts, request)
    assert [item["role"] for item in payload["input"]] == (
        ["system", "user", "assistant", "user"] if variant == "V6" else ["system", "user"])


def test_reasoning_none_adds_temperature_like_the_adapter(texts):
    cfg = ModelConfig(model="m", api_key=FAKE_KEY, reasoning_effort="none", temperature=0.0)
    payload = probe.build_payload("V0", texts, 1, cfg)
    assert payload["reasoning"] == {"effort": "none"} and payload["temperature"] == 0.0
    cfg = ModelConfig(model="m", api_key=FAKE_KEY, reasoning_effort="")
    assert "reasoning" not in probe.build_payload("V0", texts, 1, cfg)


# --- invariants and validation ---------------------------------------------------------------


@pytest.mark.parametrize("variant", probe.VARIANTS)
@pytest.mark.parametrize("request_no", [1, 2])
@pytest.mark.parametrize("v4_shape", probe.V4_SHAPES)
def test_every_shape_concatenates_to_the_v0_string(texts, config, variant, request_no, v4_shape):
    payload = probe.build_payload(variant, texts, request_no, config, v4_shape=v4_shape)
    expected = probe.expected_user_text(variant, texts, request_no)
    assert probe.joined_user_text(payload) == expected
    if variant not in {"V4", "V6"}:
        v0_request = 1 if variant == probe.POSITIVE_CONTROL else request_no
        v0 = probe.build_payload("V0", texts, v0_request, config)
        assert expected == v0["input"][1]["content"]
    assert probe.validate_payload(payload, variant, texts, request_no, secrets=[FAKE_KEY]) == []
    assert FAKE_KEY not in json.dumps(payload)


def test_req2_shares_the_prefix_and_diverges_only_after_it(texts, config):
    for variant in probe.VARIANTS:
        if variant in {probe.POSITIVE_CONTROL, "V6"}:
            continue  # exact repeat or extension, both tested separately
        one = probe.joined_user_text(probe.build_payload(variant, texts, 1, config))
        two = probe.joined_user_text(probe.build_payload(variant, texts, 2, config))
        common = next(i for i, (a, b) in enumerate(zip(one, two, strict=False)) if a != b)
        assert common >= len(texts.prefix)
        assert one[: len(texts.prefix)] == two[: len(texts.prefix)] == texts.prefix


def test_validator_rejects_broken_payloads(texts, config):
    good = probe.build_payload("V1", texts, 1, config)

    broken = json.loads(json.dumps(good))
    broken["input"][1]["content"][1]["text"] = texts.tail2  # concatenation mismatch
    assert any("concatenated" in p for p in probe.validate_payload(broken, "V1", texts, 1))

    keyed = {**good, "prompt_cache_key": "x"}
    assert any("prompt_cache_key" in p for p in probe.validate_payload(keyed, "V1", texts, 1))

    leaked = json.loads(json.dumps(good))
    leaked["input"][1]["content"][1]["text"] += FAKE_KEY
    assert any(
        "secret" in p for p in probe.validate_payload(leaked, "V1", texts, 1, secrets=[FAKE_KEY])
    )

    wrong_part = json.loads(json.dumps(good))
    wrong_part["input"][1]["content"][0]["type"] = "text"
    assert probe.validate_payload(wrong_part, "V1", texts, 1)

    v3_without_key = probe.build_payload("V0", texts, 1, config)
    assert probe.validate_payload(v3_without_key, "V3", texts, 1)


# --- usage parsing and verdict ---------------------------------------------------------------


def test_parse_usage_responses_and_chat_shapes():
    body = {"usage": {"input_tokens": 9000, "input_tokens_details": {"cached_tokens": 4224}}}
    assert probe.parse_usage(body) == probe.Usage(9000, 4224)
    chat = {"usage": {"prompt_tokens": 100, "prompt_tokens_details": {"cached_tokens": 0}}}
    assert probe.parse_usage(chat) == probe.Usage(100, 0)
    assert probe.parse_usage({"usage": {"input_tokens": 50}}) == probe.Usage(50, None)
    assert probe.parse_usage({}) == probe.Usage(None, None)
    assert probe.parse_usage([]) == probe.Usage(None, None)
    bad = {"usage": {"input_tokens": True, "input_tokens_details": {"cached_tokens": -1}}}
    assert probe.parse_usage(bad) == probe.Usage(None, None)


def _judged(texts, req2_in, req2_cached, req1_cached=0, variant="V0"):
    result = probe.VariantResult(
        variant, req1_in=req2_in, req1_cached=req1_cached, req2_in=req2_in,
        req2_cached=req2_cached,
    )  # fmt: skip
    return probe.judge(result, texts)


def test_verdict_thresholds(texts):
    req2_in = 10_500
    # System share of req2 ~ 16000/42000 chars -> ~4000 tokens; prefix share ~6000.
    system_only = _judged(texts, req2_in, 4000)
    assert system_only.verdict == "SYSTEM_ONLY"
    assert system_only.req2_cache_pct == pytest.approx(38.1)
    assert _judged(texts, req2_in, 9984).verdict == "PREFIX_HIT"
    assert _judged(texts, req2_in, 0).verdict == "COLD"
    assert _judged(texts, req2_in, None).verdict == "NO_USAGE"
    warm = _judged(texts, req2_in, 4000, req1_cached=4000)
    assert warm.notes and "warm" in warm.notes[0]


def test_positive_control_verdict_and_miss_note(texts):
    hit = _judged(texts, 10_500, 10_368, variant="V_POS")
    assert hit.verdict == "PREFIX_HIT" and hit.notes == []
    for cached, verdict in ((4000, "SYSTEM_ONLY"), (0, "COLD")):
        miss = _judged(texts, 10_500, cached, variant="V_POS")
        assert miss.verdict == verdict
        assert len(miss.notes) == 1 and miss.notes[0].startswith("positive control missed")
    # The note belongs to the control only: the same counters on V0 carry no note.
    assert _judged(texts, 10_500, 4000, variant="V0").notes == []


@pytest.mark.parametrize(
    ("verdicts", "code"),
    [
        (["PREFIX_HIT", "SYSTEM_ONLY", "COLD"], 0),
        (["PREFIX_HIT", "NO_USAGE"], 3),
        (["PREFIX_HIT", "HTTP_400"], 1),
        (["COLD", "HTTP_422"], 1),
        (["PREFIX_HIT", "ERROR"], 1),
        (["NO_USAGE", "ERROR"], 1),  # a failure outranks a missing counter
        (["PENDING"], 1),  # never judged is never "measured"
    ],
)
def test_exit_code_is_zero_only_when_every_variant_was_measured(verdicts, code):
    results = [probe.VariantResult(f"V{i}", verdict=v) for i, v in enumerate(verdicts)]
    assert probe.exit_code(results) == code


# --- CLI ------------------------------------------------------------------------------------


def _no_network(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
    raise AssertionError(f"unexpected network call to {request.url}")


def test_dry_run_builds_twelve_payloads_without_network_or_key(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    client = httpx.Client(transport=httpx.MockTransport(_no_network))
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path)), "--dry-run", "--json", "--salt", "abc"],
        env={},  # the key variable is absent: a dry run must not need it
        client=client,
        stdout=out,
        stderr=err,
    )
    assert code == 0, err.getvalue()
    document = json.loads(out.getvalue())
    assert document["payloads"] == 12 and document["valid"] is True
    assert document["variants"] == list(probe.DEFAULT_VARIANTS)


def test_dry_run_cli_subprocess_exit_zero(tmp_path):
    import subprocess

    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--provider-file", str(_provider_file(tmp_path)),
         "--dry-run"],
        capture_output=True,
        text=True,
        env={"PATH": "", "PYTHONPATH": str(ROOT / "src")},
        timeout=60,
    )  # fmt: skip
    assert completed.returncode == 0, completed.stderr
    assert "12 payloads built and validated" in completed.stdout


def test_cli_rejects_non_responses_provider_and_bad_variants(tmp_path):
    err = io.StringIO()
    path = _provider_file(tmp_path, api_format="anthropic")
    assert probe.main(["--provider-file", str(path), "--dry-run"], env={}, stderr=err) == 2
    assert "not a Responses-API provider" in err.getvalue()
    with pytest.raises(SystemExit):
        probe.main(["--provider-file", str(path), "--variants", "V9", "--dry-run"], env={})


def test_live_run_without_key_fails_before_any_request(tmp_path):
    err = io.StringIO()
    client = httpx.Client(transport=httpx.MockTransport(_no_network))
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path))], env={}, client=client, stderr=err
    )
    assert code == 2 and "PROBE_TEST_KEY" in err.getvalue()


def _usage_body(input_tokens, cached):
    return {
        "status": "incomplete",
        "output": [],
        "usage": {"input_tokens": input_tokens, "input_tokens_details": {"cached_tokens": cached}},
    }


def test_live_run_with_mocked_http_reports_table_and_never_prints_the_key(tmp_path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://provider.invalid/v1/responses"
        assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
        payload = json.loads(request.content)
        seen.append(payload)
        first = len(seen) % 2 == 1
        if first:
            return httpx.Response(200, json=_usage_body(10_000, 0))
        users = _user_items(payload)
        split = len(users) > 1 or isinstance(users[0]["content"], list)
        repeat = payload["input"][0]["content"].startswith("probe-salt: s-v-pos\n")
        return httpx.Response(200, json=_usage_body(10_500, 9984 if split or repeat else 4096))

    out, err = io.StringIO(), io.StringIO()
    sleeps: list[float] = []
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path)), "--salt", "s"],
        env={"PROBE_TEST_KEY": FAKE_KEY},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleeps.append,
        stdout=out,
        stderr=err,
    )
    text = out.getvalue()
    assert code == 0, err.getvalue()
    assert len(seen) == 12 and sleeps == [probe.DEFAULT_GAP_S] * 6
    assert seen[0] == seen[1]  # the positive control repeats req1 exactly
    assert [("prompt_cache_key" in p) for p in seen] == [False] * 8 + [True] * 2 + [False] * 2
    assert FAKE_KEY not in text + err.getvalue()
    header = text.splitlines()[1].split()
    assert header == list(probe.COLUMNS)
    # The summary line closes the table; every line between the rule and it is a variant row.
    assert text.splitlines()[-1] == "Conclusive: yes"
    rows = {line.split()[0]: line.split() for line in text.splitlines()[3:-1]}
    assert rows["V0"][-1] == "SYSTEM_ONLY" and rows["V3"][-1] == "SYSTEM_ONLY"
    assert rows["V1"][-1] == rows["V2"][-1] == rows["V4"][-1] == "PREFIX_HIT"
    assert rows["V_POS"][-1] == "PREFIX_HIT"
    assert list(rows) == list(probe.DEFAULT_VARIANTS)  # no note lines: the control hit
    assert rows["V0"][1:5] == ["10000", "0", "10500", "4096"]


def test_live_run_json_output_and_fatal_error_redaction(tmp_path):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, text=f"insufficient_quota for key {FAKE_KEY}")

    out, err = io.StringIO(), io.StringIO()
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path)), "--json", "--variants", "V0,V1"],
        env={"PROBE_TEST_KEY": FAKE_KEY},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        stdout=out,
        stderr=err,
    )
    assert code == 1
    assert calls == 1  # 429 is fatal: later variants are skipped, not sent
    assert FAKE_KEY not in out.getvalue() + err.getvalue()
    document = json.loads(out.getvalue())
    verdicts = [r["verdict"] for r in document["results"]]
    assert verdicts == ["ERROR", "ERROR"]
    assert "[REDACTED]" in document["results"][0]["notes"][0]
    assert document["results"][1]["notes"][0].startswith("skipped:")


def test_server_error_is_recorded_and_next_variant_still_runs(tmp_path):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, text="overloaded")
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    out = io.StringIO()
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path)), "--json", "--variants", "V0,V2"],
        env={"PROBE_TEST_KEY": FAKE_KEY},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        stdout=out,
    )
    results = json.loads(out.getvalue())["results"]
    assert code == 1 and calls == 3
    assert [r["verdict"] for r in results] == ["ERROR", "SYSTEM_ONLY"]


def _uses_content_parts(payload) -> bool:
    return any(isinstance(item["content"], list) for item in _user_items(payload))


def _has_cache_key(payload) -> bool:
    return "prompt_cache_key" in payload


@pytest.mark.parametrize(
    ("status", "rejects", "rejected"),
    [(400, _uses_content_parts, "V1"), (422, _has_cache_key, "V3"), (400, _has_cache_key, "V3")],
)
@pytest.mark.parametrize("output", ["table", "json"])
def test_bad_request_is_variant_local_and_later_variants_still_run(
    tmp_path, status, rejects, rejected, output
):
    # A provider that rejects only one shape (content parts, prompt_cache_key) must not hide the
    # verdicts of the shapes it accepts (Mythos 5.2 audit F9).
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        sent.append(payload)
        if rejects(payload):
            return httpx.Response(status, text=f"unsupported parameter; key {FAKE_KEY}")
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0,V1,V3,V2", *flags)
    assert code == 1
    _assert_no_key_material(out + err)
    # Every variant was sent; the rejected one stopped after its first request.
    assert len(sent) == 7
    assert sum(1 for payload in sent if rejects(payload)) == 1
    expected = {"V0": "SYSTEM_ONLY", "V1": "SYSTEM_ONLY", "V3": "SYSTEM_ONLY", "V2": "SYSTEM_ONLY"}
    expected[rejected] = f"HTTP_{status}"
    if output == "json":
        results = {r["variant"]: r for r in json.loads(out)["results"]}
        assert {name: r["verdict"] for name, r in results.items()} == expected
        notes = results[rejected]["notes"]
        assert notes[0] == f"HTTP {status}: unsupported parameter; key [REDACTED]"
        assert notes[1] == "rejected for this variant only; later variants still run"
        assert not any(n.startswith("skipped:") for r in results.values() for n in r["notes"])
    else:
        rows = {line.split()[0]: line.split()[-1] for line in out.splitlines()[3:7]}
        assert rows == expected
        assert f"{rejected}: HTTP {status}: unsupported parameter; key [REDACTED]" in out


@pytest.mark.parametrize("status", [401, 403])
def test_auth_errors_stay_fatal_and_skip_later_variants(tmp_path, status):
    # The pair of the variant-local case: the same handler shape with an auth status stops the
    # run, so the 400/422 continuation is not an "always continue" implementation.
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        sent.append(payload)
        if _uses_content_parts(payload):
            return httpx.Response(status, text=f"invalid key {FAKE_KEY}")
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    code, out, err = _run_live(tmp_path, handler, "--variants", "V0,V1,V2", "--json")
    assert code == 1
    _assert_no_key_material(out + err)
    assert len(sent) == 3  # V0 twice, V1 once, V2 never sent
    results = json.loads(out)["results"]
    assert [r["verdict"] for r in results] == ["SYSTEM_ONLY", "ERROR", "ERROR"]
    assert results[1]["notes"] == [f"HTTP {status}: invalid key [REDACTED]"]
    assert results[2]["notes"] == [f"skipped: HTTP {status}: invalid key [REDACTED]"]


@pytest.mark.parametrize("output", ["table", "json"])
def test_missing_usage_counter_exits_non_zero(tmp_path, output):
    # Exit 0 promises every variant was measured; a 200 without cached_tokens measured nothing.
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if _uses_content_parts(payload):
            return httpx.Response(200, json={"status": "incomplete", "output": []})
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0,V1", *flags)
    assert code == 3, err
    if output == "json":
        verdicts = [r["verdict"] for r in json.loads(out)["results"]]
    else:
        verdicts = [line.split()[-1] for line in out.splitlines()[3:5]]
    assert verdicts == ["SYSTEM_ONLY", "NO_USAGE"]
    # The same run with every counter present exits 0.
    full = _run_live(tmp_path, lambda _r: httpx.Response(200, json=_usage_body(10_500, 4096)),
                     "--variants", "V0,V1")  # fmt: skip
    assert full[0] == 0


def test_missing_usage_together_with_a_failure_exits_one(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if _uses_content_parts(json.loads(request.content)):
            return httpx.Response(503, text="overloaded")
        return httpx.Response(200, json={"output": []})

    code, out, _err = _run_live(tmp_path, handler, "--variants", "V0,V1", "--json")
    assert code == 1
    assert [r["verdict"] for r in json.loads(out)["results"]] == ["NO_USAGE", "ERROR"]


# --- machine-readable conclusiveness (Mythos 5.2 R3/R5 stewardship, Iteration 6 6B) --------


def _is_positive_control(payload) -> bool:
    return payload["input"][0]["content"].startswith("probe-salt: s-v-pos\n")


def _control_handler(control_reply: Callable[[int], httpx.Response]):
    """V0 and the other variants answer SYSTEM_ONLY; V_POS req<n> answers control_reply(n)."""
    sent: dict[bool, int] = {True: 0, False: 0}

    def handler(request: httpx.Request) -> httpx.Response:
        control = _is_positive_control(json.loads(request.content))
        sent[control] += 1
        if control:
            return control_reply(sent[control])
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    return handler


def _cached_req2(cached: int) -> Callable[[int], httpx.Response]:
    return lambda n: httpx.Response(200, json=_usage_body(10_000 if n == 1 else 10_500,
                                                          0 if n == 1 else cached))


# (V_POS reply, expected V_POS verdict, expected exit code): the exit code stays as before.
_CONTROL_CASES = {
    "prefix_hit": (_cached_req2(9984), "PREFIX_HIT", 0),
    "system_only": (_cached_req2(4096), "SYSTEM_ONLY", 0),
    "cold": (_cached_req2(0), "COLD", 0),
    "no_usage": (lambda _n: httpx.Response(200, json={"status": "incomplete", "output": []}),
                 "NO_USAGE", 3),
    "http_400": (lambda _n: httpx.Response(400, text="unsupported"), "HTTP_400", 1),
}


@pytest.mark.parametrize("case", list(_CONTROL_CASES))
@pytest.mark.parametrize("output", ["table", "json"])
def test_conclusive_follows_the_positive_control_verdict(tmp_path, case, output):
    reply, verdict, exit_expected = _CONTROL_CASES[case]
    expected = verdict == "PREFIX_HIT"
    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(
        tmp_path, _control_handler(reply), "--variants", "V_POS,V0", *flags)
    assert code == exit_expected, err
    if output == "json":
        document = json.loads(out)
        assert document["conclusive"] is expected
        assert [r["verdict"] for r in document["results"]] == [verdict, "SYSTEM_ONLY"]
    else:
        lines = out.splitlines()
        assert [line.split()[-1] for line in lines[3:5]] == [verdict, "SYSTEM_ONLY"]
        assert lines[-1] == f"Conclusive: {'yes' if expected else 'no'}"
        assert lines.count(lines[-1]) == 1


@pytest.mark.parametrize("output", ["table", "json"])
def test_conclusive_is_null_when_the_positive_control_was_not_requested(tmp_path, output):
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=_usage_body(10_500, 9984))

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0", *flags)
    assert code == 0, err
    assert len(sent) == 2 and not any(_is_positive_control(p) for p in sent)
    if output == "json":
        document = json.loads(out)
        # Present and null, never absent: a missing control is not a passed one.
        assert "conclusive" in document and document["conclusive"] is None
        assert '"conclusive": null' in out
        assert [r["verdict"] for r in document["results"]] == ["PREFIX_HIT"]
    else:
        assert out.splitlines()[-1] == "Conclusive: n/a"


def test_a_skipped_positive_control_is_not_conclusive(tmp_path):
    # A fatal error before V_POS skips it: it was requested but never measured, so the run is
    # inconclusive (false), not "not requested" (null).
    code, out, _err = _run_live(
        tmp_path, lambda _r: httpx.Response(401, text="invalid key"),
        "--variants", "V0,V_POS", "--json")
    document = json.loads(out)
    assert code == 1
    assert [r["verdict"] for r in document["results"]] == ["ERROR", "ERROR"]
    assert document["results"][1]["notes"][0].startswith("skipped:")
    assert document["conclusive"] is False


def test_dry_run_has_no_conclusive_field(tmp_path):
    out = io.StringIO()
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path)), "--dry-run", "--json"],
        client=httpx.Client(transport=httpx.MockTransport(_no_network)), stdout=out)
    assert code == 0 and "conclusive" not in json.loads(out.getvalue())


# --- secret redaction in every output path (Astra Iter4 findings 4 and 5) ------------------


def _run_live(tmp_path, handler, *extra_args, base_url="https://provider.invalid/v1", key=FAKE_KEY):
    out, err = io.StringIO(), io.StringIO()
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path, base_url=base_url)), "--salt", "s",
         *extra_args],
        env={"PROBE_TEST_KEY": key},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        stdout=out,
        stderr=err,
    )  # fmt: skip
    return code, out.getvalue(), err.getvalue()


def _assert_no_key_material(text):
    assert FAKE_KEY not in text
    assert FAKE_KEY[:8] not in text  # not even the prefix a truncation could leave behind


def test_interleaved_and_transcript_probes_use_only_the_measured_pair(tmp_path):
    seen = []

    def handler(request):
        assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
        assert FAKE_KEY.encode() not in request.content
        seen.append(json.loads(request.content)["input"])
        cached = [0, 101, 102, 9984, 0, 4096][len(seen) - 1]
        return httpx.Response(200, json=_usage_body(10_500, cached))

    code, out, err = _run_live(
        tmp_path, handler, "--variants", "V5,V6", "--churn-requests", "2",
        "--churn-chars", "384", "--json",
    )
    assert code == 0, err
    first, churn1, churn2, second, initial, continued = seen
    v5 = probe.build_texts("s-v5")
    assert first == [
        {"type": "message", "role": "system", "content": v5.system},
        {"type": "message", "role": "user", "content": v5.prefix + v5.tail1},
    ]
    assert second == [
        first[0], {"type": "message", "role": "user", "content": v5.prefix + v5.tail2}
    ]
    salts = [items[0]["content"].splitlines()[0] for items in (first, churn1, churn2)]
    assert len(set(salts)) == 3
    assert churn1[1] != churn2[1]
    assert all(len(churn[1]["content"]) == 384 for churn in (churn1, churn2))
    v6 = probe.build_texts("s-v6")
    assert initial == [
        {"type": "message", "role": "system", "content": v6.system},
        {"type": "message", "role": "user", "content": v6.prefix},
    ]
    assert continued == [
        *initial, {"type": "message", "role": "assistant", "content": "OK"},
        {"type": "message", "role": "user", "content": v6.tail2},
    ]
    # The churn requests are V0 content with typed items, so a strict server accepts them too.
    for churn in (churn1, churn2):
        assert [(item["type"], item["role"]) for item in churn] == [
            ("message", "system"), ("message", "user")]
        assert isinstance(churn[1]["content"], str)  # one string, as V0 sends it
    results = json.loads(out)["results"]
    assert [(r["variant"], r["req1_cached"], r["req2_cached"], r["verdict"]) for r in results] == [
        ("V5", 0, 9984, "PREFIX_HIT"), ("V6", 0, 4096, "SYSTEM_ONLY")
    ]


def test_interleaved_and_transcript_dry_run_validates_churn_offline(tmp_path):
    out = io.StringIO()
    with httpx.Client(transport=httpx.MockTransport(_no_network)) as client:
        code = probe.main(
            ["--provider-file", str(_provider_file(tmp_path)), "--dry-run", "--json",
             "--variants", "V5,V6", "--churn-requests", "3"],
            env={}, client=client, stdout=out,
        )
    document = json.loads(out.getvalue())
    assert code == 0 and document["valid"] and document["payloads"] == 7


def test_secret_in_churn_filler_blocks_the_entire_pair_before_sending(tmp_path):
    code, out, err = _run_live(
        tmp_path, _no_network, "--variants", "V5", "--churn-requests", "1",
        key="s-v5-churn-0",
    )
    assert code == 2 and "payload contains a secret value" in err
    assert "s-v5-churn-0" not in out + err


@pytest.mark.parametrize("option,value", [("--churn-requests", "-1"), ("--churn-chars", "0")])
def test_invalid_churn_sizes_are_rejected_before_sending(tmp_path, option, value):
    code, _, err = _run_live(tmp_path, _no_network, "--variants", "V5", option, value)
    assert code == 2 and option in err


@pytest.mark.parametrize("output", ["table", "json"])
def test_base_url_carrying_the_key_is_redacted_in_banner_and_json(tmp_path, output):
    # Some gateways put the credential in the URL path; the provider file accepts that URL,
    # so output names the endpoint only by its origin.
    keyed_url = f"https://provider.invalid/v1/{FAKE_KEY}"
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0", *flags, base_url=keyed_url)
    assert code == 0, err
    # The request itself still goes to the configured (unredacted) URL.
    assert seen_urls == [f"{keyed_url}/responses"] * 2
    _assert_no_key_material(out + err)
    if output == "json":
        document = json.loads(out)
        assert document["endpoint_origin"] == "https://provider.invalid"
        assert "base_url" not in document
        assert document["results"][0]["verdict"] == "SYSTEM_ONLY"
    else:
        banner = out.splitlines()[0]
        assert banner == "model probe-model at https://provider.invalid (salt s)"


@pytest.mark.parametrize("output", ["table", "json"])
def test_key_crossing_the_error_preview_boundary_is_redacted_before_truncation(tmp_path, output):
    # 292 padding chars put the key across the 300-char preview cut: truncating first would
    # keep its first 8 characters, which no longer match the full secret and escape redaction.
    padding = "." * 292
    assert len(padding) < probe.HTTP_ERROR_PREVIEW < len(padding) + len(FAKE_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text=padding + FAKE_KEY + " trailing detail")

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0,V1", *flags)
    assert code == 1
    _assert_no_key_material(out + err)
    if output == "json":
        results = json.loads(out)["results"]
        assert [r["verdict"] for r in results] == ["HTTP_400", "HTTP_400"]
        notes = [r["notes"][0] for r in results]
    else:
        notes = [line for line in out.splitlines() if line.startswith(("V0: HTTP", "V1: HTTP"))]
    assert len(notes) == 2  # 400 is variant-local: V0 and V1 were each sent and each rejected
    for note in notes:
        assert "HTTP 400: " + padding in note
        assert "[REDACTED]"[: probe.HTTP_ERROR_PREVIEW - len(padding)] in note


def test_error_preview_stays_bounded_after_redaction(config):
    body = "x" * 1000 + FAKE_KEY

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(probe.ProbeHTTPError) as caught:
        probe.post_response(client, config, {"model": "m"})
    assert str(caught.value) == "HTTP 500: " + "x" * probe.HTTP_ERROR_PREVIEW
    assert caught.value.fatal is False


# --- JSON-escaped echoes of the key (Astra Iter5 R1 P2) ---------------------------------------

# A key whose JSON encoding differs from its raw form: a quote, a backslash and a slash. It stays
# ASCII because it travels in the Authorization header; wider characters are covered below.
ESCAPED_KEY = 'sk-te"st\\probe/secret-0123456789'
# Differs from ESCAPED_KEY in one character: an echo of it must survive redaction intact.
NEAR_MISS_KEY = ESCAPED_KEY.replace("probe", "prove")


def _utf16_escapes(text, upper=False):
    """Every character as ``\\uXXXX`` (a surrogate pair beyond the BMP), the most verbose form."""
    units = text.encode("utf-16-be")
    hex_digits = [units[i : i + 2].hex() for i in range(0, len(units), 2)]
    return "".join("\\u" + (h.upper() if upper else h) for h in hex_digits)


def _key_encodings(key):
    """The key raw, JSON-escaped and escaped again (as the CLI's own JSON writes a note), for the
    whole key and for the 8-character prefix a truncation could leave behind."""
    forms = {key, key[:8]}
    for _ in range(2):
        forms |= {json.dumps(f)[1:-1] for f in forms}
        forms |= {json.dumps(f, ensure_ascii=False)[1:-1] for f in forms}
    return forms


def _assert_no_escaped_key(text, key=ESCAPED_KEY):
    leaked = sorted(form for form in _key_encodings(key) if form in text)
    assert not leaked, leaked


_ESCAPED_ECHO = json.dumps(ESCAPED_KEY)[1:-1]
_BOUNDARY_PREFIX = '{"error": {"message": "' + "." * 270
_ESCAPED_KEY_BODIES = {
    # Python json.dumps, ASCII and non-ASCII output.
    "json_ascii": json.dumps({"error": {"message": f"bad key: {ESCAPED_KEY}", "code": 400}}),
    "json_unicode": json.dumps(
        {"error": {"message": f"bad key: {ESCAPED_KEY}"}}, ensure_ascii=False
    ),
    # Go/PHP-style escapes: \u0022 for the quote, \/ for the slash.
    "json_u_escapes": '{"error": {"message": "bad key: '
    + _ESCAPED_ECHO.replace('\\"', "\\u0022").replace("/", "\\/")
    + '"}}',
    # Every character escaped, upper-case hex.
    "json_all_escaped": '{"error": "' + _utf16_escapes(ESCAPED_KEY, upper=True) + '"}',
    # Cut off mid-string by the provider and never closed: not parseable JSON.
    "json_truncated": '{"error": {"message": "bad key: ' + _ESCAPED_ECHO + " and then the bo",
    # Malformed JSON: unbalanced quotes before the echo shift every string boundary.
    "json_malformed": '{"error": "x" "y: \\"' + _ESCAPED_ECHO + '\\" }}',
    # The escaped echo crosses the 300-character preview cut.
    "json_across_preview": _BOUNDARY_PREFIX + _ESCAPED_ECHO + '"}}',
}


def test_boundary_body_puts_the_escaped_key_across_the_preview_cut():
    assert len(_BOUNDARY_PREFIX) < probe.HTTP_ERROR_PREVIEW
    assert len(_BOUNDARY_PREFIX) + len(_ESCAPED_ECHO) > probe.HTTP_ERROR_PREVIEW
    assert '\\"' in _ESCAPED_ECHO and "\\\\" in _ESCAPED_ECHO  # the escaped form differs from raw
    assert ESCAPED_KEY not in _ESCAPED_ECHO


@pytest.mark.parametrize("body_kind", sorted(_ESCAPED_KEY_BODIES))
@pytest.mark.parametrize("output", ["table", "json"])
def test_json_escaped_key_in_a_400_body_is_redacted_in_every_output(tmp_path, body_kind, output):
    # A provider echoing a key that holds a quote or backslash inside a JSON error body writes it
    # escaped; raw replacement alone left that encoding, which decodes back to the key, in the
    # CLI notes (Astra Iter5 R1 P2).
    body = _ESCAPED_KEY_BODIES[body_kind]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {ESCAPED_KEY}"
        return httpx.Response(400, text=body, headers={"content-type": "application/json"})

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(tmp_path, handler, "--variants", "V0,V1", *flags, key=ESCAPED_KEY)
    assert code == 1
    _assert_no_escaped_key(out + err)
    if output == "json":
        results = json.loads(out)["results"]
        assert [r["verdict"] for r in results] == ["HTTP_400", "HTTP_400"]
        notes = [r["notes"][0] for r in results]
        for note in notes:  # the decoded note, not only the serialized document
            _assert_no_escaped_key(note)
    else:
        notes = [line for line in out.splitlines() if line.startswith(("V0: HTTP", "V1: HTTP"))]
    assert len(notes) == 2  # 400 stays variant-local: both variants were sent and rejected
    marker = "[REDACTED]"
    if body_kind == "json_across_preview":
        marker = marker[: probe.HTTP_ERROR_PREVIEW - len(_BOUNDARY_PREFIX)]
        assert all("HTTP 400: " + _BOUNDARY_PREFIX in note for note in notes)
    assert all(marker in note for note in notes)


def test_echo_of_a_different_key_is_kept_verbatim(tmp_path):
    # Paired allow case: a near miss of the key is provider text, not the secret, so redaction
    # must not swallow it (an implementation that blanks every error body would fail here).
    near_echo = json.dumps(NEAR_MISS_KEY)[1:-1]
    body = '{"error": {"message": "bad key: ' + near_echo + '"}}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text=body)

    code, out, err = _run_live(tmp_path, handler, "--variants", "V0", "--json", key=ESCAPED_KEY)
    assert code == 1
    note = json.loads(out)["results"][0]["notes"][0]
    assert note == "HTTP 400: " + body
    assert "[REDACTED]" not in out


# Every character class whose JSON encoding varies: quote, backslash, slash, a control
# character, non-ASCII, U+2028 (escaped by Go) and a character outside the BMP.
_WIDE_KEY = 'sk-"\\/\t\u00e9\u2028\U0001f511-tail'


@pytest.mark.parametrize(
    "encoded",
    [
        _WIDE_KEY,
        json.dumps(_WIDE_KEY)[1:-1],
        json.dumps(_WIDE_KEY, ensure_ascii=False)[1:-1],
        re.sub(
            r"\\u[0-9a-f]{4}", lambda m: m[0].upper().replace("U", "u"), json.dumps(_WIDE_KEY)[1:-1]
        ).replace("/", "\\/"),
        _utf16_escapes(_WIDE_KEY),
        _utf16_escapes(_WIDE_KEY, upper=True),
    ],
    ids=["raw", "ascii", "unicode", "upper_hex_and_slash", "all_u", "all_u_upper"],
)
def test_redact_matches_every_json_encoding_of_the_key(encoded):
    assert encoded == _WIDE_KEY or json.loads('"' + encoded + '"') == _WIDE_KEY
    assert probe.redact(f"before {encoded} after", [_WIDE_KEY]) == "before [REDACTED] after"


def test_redact_keeps_text_that_only_resembles_the_key():
    near = _WIDE_KEY.replace("tail", "tale")
    text = "a " + json.dumps(near)[1:-1] + " b " + near + " c " + _WIDE_KEY[:-1]
    assert probe.redact(text, [_WIDE_KEY]) == text


# --- dry-run never discloses a credential-bearing endpoint (Astra Iter4 R2 finding 4) ------

# The provider-file parser rejects userinfo, query and fragment, so the path is where an
# accepted URL can carry a credential (some gateways put the key there).
_KEYED_URLS = {
    "last_segment": f"https://provider.invalid:8443/v1/{FAKE_KEY}",
    "inner_segment": f"https://provider.invalid:8443/{FAKE_KEY}/v1",
    "partial_segment": f"https://provider.invalid:8443/v1/key-{FAKE_KEY}-end",
}


@pytest.mark.parametrize("key_env", ["unset", "set"])
@pytest.mark.parametrize("output", ["table", "json"])
@pytest.mark.parametrize("where", sorted(_KEYED_URLS))
def test_dry_run_cli_never_prints_a_key_carried_in_the_provider_url(
    tmp_path, where, output, key_env
):
    # Astra's reproduction: the real CLI, --dry-run (with and without --json), a provider URL
    # carrying the synthetic key, and the key variable both absent and set. A dry run cannot
    # redact (it never reads the key), so only the origin may be printed.
    import subprocess

    env = {"PATH": "", "PYTHONPATH": str(ROOT / "src")}
    if key_env == "set":
        env["PROBE_TEST_KEY"] = FAKE_KEY
    path = _provider_file(tmp_path, base_url=_KEYED_URLS[where])
    flags = ["--json"] if output == "json" else []
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--provider-file", str(path), "--dry-run", *flags],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,  # no .env file can be picked up
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    _assert_no_key_material(completed.stdout + completed.stderr)
    if output == "json":
        document = json.loads(completed.stdout)
        assert document["dry_run"] is True and document["valid"] is True
        assert document["endpoint_origin"] == "https://provider.invalid:8443"
        assert "base_url" not in document
    else:
        assert "12 payloads built and validated" in completed.stdout
        assert "at https://provider.invalid:8443 " in completed.stdout


@pytest.mark.parametrize("output", ["table", "json"])
@pytest.mark.parametrize("where", sorted(_KEYED_URLS))
def test_live_run_prints_only_the_origin_of_a_keyed_provider_url(tmp_path, where, output):
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, json=_usage_body(10_500, 4096))

    flags = ["--json"] if output == "json" else []
    code, out, err = _run_live(
        tmp_path, handler, "--variants", "V0", *flags, base_url=_KEYED_URLS[where]
    )
    assert code == 0, err
    assert len(seen_urls) == 2  # the request still uses the configured URL
    _assert_no_key_material(out + err)
    if output == "json":
        assert json.loads(out)["endpoint_origin"] == "https://provider.invalid:8443"
    else:
        assert out.splitlines()[0] == "model probe-model at https://provider.invalid:8443 (salt s)"


@pytest.mark.parametrize(
    "url",
    [
        f"https://user:{FAKE_KEY}@provider.invalid/v1",
        f"https://provider.invalid/v1?api_key={FAKE_KEY}",
        f"https://provider.invalid/v1#{FAKE_KEY}",
    ],
)
def test_dry_run_rejects_userinfo_query_and_fragment_without_echoing_them(tmp_path, url):
    out, err = io.StringIO(), io.StringIO()
    path = _provider_file(tmp_path, base_url=url)
    code = probe.main(["--provider-file", str(path), "--dry-run"], env={}, stdout=out, stderr=err)
    assert code == 2 and "without credentials, query, or fragment" in err.getvalue()
    _assert_no_key_material(out.getvalue() + err.getvalue())


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("https://provider.invalid/v1", "https://provider.invalid"),
        ("HTTPS://Provider.Invalid:443/v1/", "https://provider.invalid:443"),
        (f"http://u:{FAKE_KEY}@10.0.0.5:8080/v1?k={FAKE_KEY}#{FAKE_KEY}", "http://10.0.0.5:8080"),
        (f"https://[::1]:9000/{FAKE_KEY}", "https://[::1]:9000"),
        # Unparseable shapes never fall back to echoing the input.
        (f"provider.invalid/{FAKE_KEY}", probe.UNPARSEABLE_ORIGIN),
        (f"https://provider.invalid:{FAKE_KEY}/v1", probe.UNPARSEABLE_ORIGIN),
        (f"https://[{FAKE_KEY}/v1", probe.UNPARSEABLE_ORIGIN),
        ("", probe.UNPARSEABLE_ORIGIN),
    ],
)
def test_endpoint_origin_keeps_only_scheme_host_and_port(url, origin):
    assert probe.endpoint_origin(url) == origin
