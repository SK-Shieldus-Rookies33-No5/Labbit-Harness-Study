"""script/probe_prompt_cache.py: payload shapes, concatenation invariants, CLI, usage parsing.

Contract (Mythos Iter3 design, S1 Step 0): five synthetic request shapes V0..V4, each sent as
req1 = P + T1 and req2 = P + T2 (V4: P + C + T2). Every shape must concatenate to the same user
text as the V0 single string, only V3 carries prompt_cache_key, no payload carries a secret, and
--dry-run builds all ten payloads without any network call. HTTP is mocked with
httpx.MockTransport; no test reaches a live provider.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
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


def test_v4_items_shape(texts, config):
    req2 = _user_items(probe.build_payload("V4", texts, 2, config, v4_shape="items"))
    assert [item["content"] for item in req2] == [texts.prefix, texts.growth, texts.tail2]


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
    if variant != "V4":
        v0 = probe.build_payload("V0", texts, request_no, config)
        assert expected == v0["input"][1]["content"]
    assert probe.validate_payload(payload, variant, texts, request_no, secrets=[FAKE_KEY]) == []
    assert FAKE_KEY not in json.dumps(payload)


def test_req2_shares_the_prefix_and_diverges_only_after_it(texts, config):
    for variant in probe.VARIANTS:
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


# --- CLI ------------------------------------------------------------------------------------


def _no_network(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
    raise AssertionError(f"unexpected network call to {request.url}")


def test_dry_run_builds_ten_payloads_without_network_or_key(tmp_path):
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
    assert document["payloads"] == 10 and document["valid"] is True
    assert document["variants"] == list(probe.VARIANTS)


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
    assert "10 payloads built and validated" in completed.stdout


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
        return httpx.Response(200, json=_usage_body(10_500, 9984 if split else 4096))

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
    assert len(seen) == 10 and sleeps == [probe.DEFAULT_GAP_S] * 5
    assert [("prompt_cache_key" in p) for p in seen] == [False] * 6 + [True] * 2 + [False] * 2
    assert FAKE_KEY not in text + err.getvalue()
    header = text.splitlines()[1].split()
    assert header == list(probe.COLUMNS)
    rows = {line.split()[0]: line.split() for line in text.splitlines()[3:]}
    assert rows["V0"][-1] == "SYSTEM_ONLY" and rows["V3"][-1] == "SYSTEM_ONLY"
    assert rows["V1"][-1] == rows["V2"][-1] == rows["V4"][-1] == "PREFIX_HIT"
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


# --- secret redaction in every output path (Astra Iter4 findings 4 and 5) ------------------


def _run_live(tmp_path, handler, *extra_args, base_url="https://provider.invalid/v1"):
    out, err = io.StringIO(), io.StringIO()
    code = probe.main(
        ["--provider-file", str(_provider_file(tmp_path, base_url=base_url)), "--salt", "s",
         *extra_args],
        env={"PROBE_TEST_KEY": FAKE_KEY},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _s: None,
        stdout=out,
        stderr=err,
    )  # fmt: skip
    return code, out.getvalue(), err.getvalue()


def _assert_no_key_material(text):
    assert FAKE_KEY not in text
    assert FAKE_KEY[:8] not in text  # not even the prefix a truncation could leave behind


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
        notes = [r["notes"][0] for r in json.loads(out)["results"]]
    else:
        notes = [line for line in out.splitlines() if line.startswith(("V0:", "V1:"))]
    assert len(notes) == 2  # V0 failed (400 is fatal), V1 was skipped with the same message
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
        assert "10 payloads built and validated" in completed.stdout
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
