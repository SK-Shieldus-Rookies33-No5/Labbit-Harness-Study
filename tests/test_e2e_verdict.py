"""Unit tests for per-field E2E transformation verdict evaluation."""

from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import quote, quote_plus

import pytest

from base_harness.tools.builtin.common.e2e_verdict import (
    VERDICT_NOT_SENT,
    VERDICT_PLAIN,
    VERDICT_TRANSFORMED,
    VERDICT_UNKNOWN,
    FieldInput,
    evaluate_e2e_verdict,
    is_high_entropy_ciphertext,
    read_request_body_bytes,
    sanitize_observation_url,
    unknown_e2e_verdict,
)

URL = "https://bank.test/auth/login/password?next=/home#frag"
SECRET = "MySecret/Pass 123!"
USER = "test1_user"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _b64_cipher_bytes() -> str:
    # 32 pseudo-random bytes from SHA-256 digest -> high-entropy base64 (>= 44 chars)
    digest = hashlib.sha256(b"cipher-key-seed").digest() + hashlib.sha256(b"tag").digest()[:8]
    return base64.b64encode(digest).decode("ascii")


def test_sanitize_observation_url_strips_query_and_fragment():
    assert sanitize_observation_url(URL) == "https://bank.test/auth/login/password"
    assert sanitize_observation_url("https://user:pw@bank.test/login") == ""
    assert sanitize_observation_url("ftp://bank.test/login") == ""


def test_read_request_body_bytes_prefers_buffer_and_handles_errors():
    req_buf = SimpleNamespace(post_data_buffer=b"\x80\xff", post_data="ignored")
    assert read_request_body_bytes(req_buf) == (b"\x80\xff", True)

    req_fallback = SimpleNamespace(post_data_buffer=None, post_data='{"a":1}')
    assert read_request_body_bytes(req_fallback) == (b'{"a":1}', True)

    class BadRequest:
        @property
        def post_data_buffer(self):
            raise RuntimeError("boom")

    assert read_request_body_bytes(BadRequest()) == (None, False)


@pytest.mark.parametrize(
    ("content_type", "encoded_secret"),
    [
        ("application/json", SECRET),
        ("application/json", quote(SECRET, safe="")),
        ("application/json", quote_plus(SECRET)),
        ("application/json", base64.b64encode(SECRET.encode()).decode()),
        ("application/json", base64.b64encode(SECRET.encode()).decode().rstrip("=")),
        ("application/json", base64.urlsafe_b64encode(SECRET.encode()).decode()),
        ("application/json", base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("=")),
        ("application/json", SECRET.encode().hex()),
        ("application/json", SECRET.encode().hex().upper()),
        ("application/json", SECRET.replace("/", r"\/")),
        ("application/x-www-form-urlencoded", SECRET),
    ],
)
def test_plain_encodings_detected_and_withheld(content_type: str, encoded_secret: str):
    if content_type == "application/json":
        if r"\/" in encoded_secret:
            raw = '{"username":"' + USER + '","password":"' + encoded_secret + '"}'
        else:
            raw = json.dumps({"username": USER, "password": encoded_secret})
    else:
        raw = f"username={quote_plus(USER)}&password={quote_plus(encoded_secret)}"

    result = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", USER, sensitive=False, dom_name="username"),
            FieldInput("#password", SECRET, sensitive=True, dom_name="password"),
        ],
        body_bytes=raw.encode("utf-8"),
        content_type=content_type,
    )
    assert result.url == "https://bank.test/auth/login/password"
    assert [(f.selector, f.verdict) for f in result.fields] == [
        ("#user", VERDICT_PLAIN),
        ("#password", VERDICT_PLAIN),
    ]
    assert result.body_withheld is True


def test_json_unicode_escape_plain_detected_and_withheld():
    escaped = "".join(f"\\u{ord(c):04x}" for c in SECRET)
    raw = f'{{"username":"{USER}","password":"{escaped}"}}'
    result = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#password", SECRET, sensitive=True, dom_name="password")],
        body_bytes=raw.encode("utf-8"),
        content_type="application/json",
    )
    assert result.fields[0].verdict == VERDICT_PLAIN
    assert result.body_withheld is True


def test_encrypted_base64_hex_and_nested_labbit_envelope():
    # 1) Base64 ciphertext + non-sensitive plain username -> body NOT withheld
    b64_cipher = _b64_cipher_bytes()
    res_b64 = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", USER, sensitive=False, dom_id="user"),
            FieldInput("#password", SECRET, sensitive=True, dom_id="password"),
        ],
        body_bytes=json.dumps({"username": USER, "encryptedPassword": b64_cipher}).encode(),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in res_b64.fields] == [
        ("#user", VERDICT_PLAIN),
        ("#password", VERDICT_TRANSFORMED),
    ]
    assert res_b64.body_withheld is False

    # 2) Hex SHA-256 (entropy <= 4.0) -> still detected as transformed
    hex_digest = _sha256_hex(SECRET)
    res_hex = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#password", SECRET, sensitive=True, dom_id="password")],
        body_bytes=json.dumps({"passwordHash": hex_digest}).encode(),
        content_type="application/json",
    )
    assert res_hex.fields[0].verdict == VERDICT_TRANSFORMED
    assert res_hex.body_withheld is False

    # 3) Nested Labbit JSON envelope
    envelope = {
        "username": USER,
        "encryptedPassword": {
            "keyId": "k1",
            "encryptedKey": b64_cipher,
            "iv": base64.b64encode(b"123456789012").decode(),
            "ciphertext": b64_cipher,
            "tag": base64.b64encode(hashlib.sha256(b"t").digest()[:16]).decode(),
        },
    }
    res_env = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", USER, sensitive=False, dom_id="user"),
            FieldInput("#password", SECRET, sensitive=True, dom_id="password"),
        ],
        body_bytes=json.dumps(envelope).encode(),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in res_env.fields] == [
        ("#user", VERDICT_PLAIN),
        ("#password", VERDICT_TRANSFORMED),
    ]
    assert res_env.body_withheld is False


def test_short_value_not_false_plain_and_conservative_unknown():
    # "1" and "a" appear inside "keyId" or ciphertext, must NOT be flagged as plain
    cipher = "a1" + _b64_cipher_bytes()
    result = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", "a", sensitive=False, dom_id="user"),
            FieldInput("#password", "1", sensitive=True, dom_id="password"),
        ],
        body_bytes=json.dumps({"keyId": "k1", "encryptedPassword": cipher}).encode(),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in result.fields] == [
        ("#user", VERDICT_UNKNOWN),
        ("#password", VERDICT_UNKNOWN),
    ]
    assert result.body_withheld is True  # Fail-closed on sensitive unknown


def test_csrf_jwt_uuid_with_normalized_username_not_false_transformed():
    jwt_val = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    uuid_val = "550e8400-e29b-41d4-a716-446655440000"
    csrf_val = _b64_cipher_bytes()
    result = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", "AdminUser", sensitive=False, dom_name="username"),
            FieldInput("#password", SECRET, sensitive=True, dom_name="password"),
        ],
        body_bytes=json.dumps(
            {
                "username": "adminuser",  # lowercased, not encrypted
                "password": SECRET,
                "csrf_token": csrf_val,
                "device_id": uuid_val,
                "session_jwt": jwt_val,
            }
        ).encode(),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in result.fields] == [
        ("#user", VERDICT_UNKNOWN),
        ("#password", VERDICT_PLAIN),
    ]
    assert result.body_withheld is True


def test_not_sent_when_field_omitted_and_no_unattributed_cipher():
    result = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", USER, sensitive=False, dom_name="username"),
            FieldInput("#extra", "omitted_value", sensitive=False, dom_name="extra"),
        ],
        body_bytes=json.dumps({"username": USER}).encode(),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in result.fields] == [
        ("#user", VERDICT_PLAIN),
        ("#extra", VERDICT_NOT_SENT),
    ]
    assert result.body_withheld is False


@pytest.mark.parametrize(
    ("content_type", "content_encoding", "body_bytes"),
    [
        ("application/json", "gzip", b'{"password":"x"}'),
        ("multipart/form-data; boundary=----abc", "", b"------abc\r\n"),
        ("application/json", "", b"\x80\xff\xfe"),
        ("application/json", "", b"{invalid-json"),
        ("application/octet-stream", "", b"binary"),
    ],
)
def test_unparseable_or_compressed_returns_unknown_and_withholds_sensitive(
    content_type: str, content_encoding: str, body_bytes: bytes
):
    result = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#password", SECRET, sensitive=True, dom_id="password")],
        body_bytes=body_bytes,
        content_type=content_type,
        content_encoding=content_encoding,
    )
    assert result.fields[0].verdict == VERDICT_UNKNOWN
    assert result.body_withheld is True


def test_c1_rejects_duplicate_json_key_form_fragment_json_key_and_prefixed_encodings():
    cipher = _b64_cipher_bytes()
    pw = "Secret123!"
    fields = [FieldInput("#password", pw, sensitive=True, dom_id="password")]

    # 1) Duplicate JSON key: plain first, ciphertext second
    dup_json = f'{{"password":"{pw}","password":"{cipher}"}}'.encode()
    res_dup = evaluate_e2e_verdict(
        url=URL, fields=fields, body_bytes=dup_json, content_type="application/json"
    )
    assert res_dup.fields[0].verdict == VERDICT_PLAIN
    assert res_dup.body_withheld is True

    # 2) Form segment without '=' holding secret (outside attributed leaf -> unknown + withheld)
    no_eq_form = f"{pw}&username=alice".encode()
    res_form = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=no_eq_form,
        content_type="application/x-www-form-urlencoded",
    )
    assert res_form.fields[0].verdict == VERDICT_UNKNOWN
    assert res_form.body_withheld is True

    # 3) Secret inside JSON key (not leaf value -> unknown + withheld)
    key_secret = json.dumps({pw: "x", "username": "alice"}).encode()
    res_key = evaluate_e2e_verdict(
        url=URL, fields=fields, body_bytes=key_secret, content_type="application/json"
    )
    assert res_key.fields[0].verdict == VERDICT_UNKNOWN
    assert res_key.body_withheld is True

    # 4) Prefixed base64 under attributed password key
    prefixed_b64 = base64.b64encode(f"alice.smith@example.co:{pw}".encode()).decode()
    res_pref_pw = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"password": prefixed_b64}).encode(),
        content_type="application/json",
    )
    assert res_pref_pw.fields[0].verdict == VERDICT_PLAIN
    assert res_pref_pw.body_withheld is True

    # 5) Prefixed base64 / base64url (with and without padding) under unattributed key
    for encoded_val in (
        base64.b64encode(f"bob:{pw}".encode()).decode(),
        base64.urlsafe_b64encode(f"x{pw}".encode()).decode().rstrip("="),
        base64.b64encode(json.dumps({"password": pw}).encode()).decode(),
    ):
        res_unattrib_b64 = evaluate_e2e_verdict(
            url=URL,
            fields=fields,
            body_bytes=json.dumps({"credentials": encoded_val}).encode(),
            content_type="application/json",
        )
        assert res_unattrib_b64.fields[0].verdict == VERDICT_UNKNOWN
        assert res_unattrib_b64.body_withheld is True

    # 6) Prefixed hex under unattributed key
    prefixed_hex = f"x{pw}".encode().hex()
    res_hex = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"data": prefixed_hex}).encode(),
        content_type="application/json",
    )
    assert res_hex.fields[0].verdict == VERDICT_UNKNOWN
    assert res_hex.body_withheld is True

    # 7) Lowercase percent encoding under unattributed key
    slash_pw = "pa/ss/word"
    res_pct = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#password", slash_pw, sensitive=True, dom_id="password")],
        body_bytes=json.dumps({"credential": "pa%2fss%2fword"}).encode(),
        content_type="application/json",
    )
    assert res_pct.fields[0].verdict == VERDICT_UNKNOWN
    assert res_pct.body_withheld is True


def test_c1d_genuine_sensitive_not_sent_does_not_withhold_body():
    res = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", USER, sensitive=False, dom_name="username"),
            FieldInput("#password", SECRET, sensitive=True, dom_name="password"),
        ],
        body_bytes=json.dumps({"username": USER}).encode("utf-8"),
        content_type="application/json",
    )
    assert [(f.selector, f.verdict) for f in res.fields] == [
        ("#user", VERDICT_PLAIN),
        ("#password", VERDICT_NOT_SENT),
    ]
    assert res.body_withheld is False


def test_n1_deep_json_returns_unknown_without_recursion_error():
    fields = [FieldInput("#password", SECRET, sensitive=True, dom_id="password")]
    for body in (
        ('{"a":' * 1200 + '"x"' + "}" * 1200).encode("utf-8"),
        ("[" * 1500 + "]" * 1500).encode("utf-8"),
    ):
        res = evaluate_e2e_verdict(
            url=URL, fields=fields, body_bytes=body, content_type="application/json"
        )
        assert res.fields[0].verdict == VERDICT_UNKNOWN
        assert res.body_withheld is True

    fallback = unknown_e2e_verdict(URL, fields, "application/json")
    assert fallback.fields[0].verdict == VERDICT_UNKNOWN
    assert fallback.body_withheld is True


def test_n2_attribution_only_uses_leaf_or_direct_wrapper():
    cipher = _b64_cipher_bytes()
    # Ancestor "user" must NOT attribute "deviceToken" to #username
    res_ancestor = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#username", "Alice", sensitive=False, dom_id="username")],
        body_bytes=json.dumps({"user": {"id": "alice", "deviceToken": cipher}}).encode(),
        content_type="application/json",
    )
    assert res_ancestor.fields[0].verdict == VERDICT_UNKNOWN

    # Direct wrapper {"password": {"ciphertext": cipher}} and common B-2 wrapper keys
    for wrapper in (
        {"ciphertext": cipher},
        {"ct": cipher, "iv": "0011223344556677"},
        {"encryptedData": cipher},
        {"encrypted_data": cipher},
        {"encryptedValue": cipher},
        {"enc_value": cipher},
    ):
        res_direct = evaluate_e2e_verdict(
            url=URL,
            fields=[FieldInput("#password", SECRET, sensitive=True, dom_id="password")],
            body_bytes=json.dumps({"password": wrapper}).encode(),
            content_type="application/json",
        )
        assert res_direct.fields[0].verdict == VERDICT_TRANSFORMED
        assert res_direct.body_withheld is False

    # Grandparent wrapper {"password": {"nested": {"ciphertext": cipher}}} is NOT direct
    res_grand = evaluate_e2e_verdict(
        url=URL,
        fields=[FieldInput("#password", SECRET, sensitive=True, dom_id="password")],
        body_bytes=json.dumps({"password": {"nested": {"ciphertext": cipher}}}).encode(),
        content_type="application/json",
    )
    assert res_grand.fields[0].verdict == VERDICT_UNKNOWN
    assert res_grand.body_withheld is True


def test_n3_merge_e2e_observations_preserves_definitive_and_lru_order():
    from base_harness.types import E2EFieldVerdict, E2EObservation, merge_e2e_observations

    existing = (
        E2EObservation(
            url="https://bank.test/login",
            fields=(E2EFieldVerdict("#password", "transformed"),),
        ),
        E2EObservation(
            url="https://bank.test/other",
            fields=(E2EFieldVerdict("#user", "plain"),),
        ),
    )
    incoming = (
        E2EObservation(
            url="https://bank.test/login",
            fields=(E2EFieldVerdict("#password", "unknown"),),
        ),
        E2EObservation(
            url="https://bank.test/login",
            fields=(E2EFieldVerdict("#user", "not_sent"),),
        ),
    )
    merged = merge_e2e_observations(existing, incoming, limit=2)
    # https://bank.test/login was re-observed so it moves after /other; transformed is preserved
    assert [obs.url for obs in merged] == ["https://bank.test/other", "https://bank.test/login"]
    assert merged[1].fields == (
        E2EFieldVerdict("#password", "transformed"),
        E2EFieldVerdict("#user", "not_sent"),
    )

    # Limit=1 keeps the recently re-observed URL rather than evicting it
    limited = merge_e2e_observations(
        existing,
        (
            E2EObservation(
                url="https://bank.test/login",
                fields=(E2EFieldVerdict("#password", "plain"),),
            ),
        ),
        limit=1,
    )
    assert len(limited) == 1
    assert limited[0].url == "https://bank.test/login"
    # plain <-> transformed uses latest
    assert limited[0].fields == (E2EFieldVerdict("#password", "plain"),)


def test_n8_is_high_entropy_ciphertext_rejects_alpha_only_strings():
    assert is_high_entropy_ciphertext("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef") is False
    assert is_high_entropy_ciphertext(_b64_cipher_bytes()) is True
    assert is_high_entropy_ciphertext(_sha256_hex(SECRET)) is True


def test_n10_secret_named_password_preserves_observation_after_masking(tmp_path):
    from base_harness.app import _ForwardingEventSink
    from base_harness.audit.jsonl import JsonlEventLog
    from base_harness.types import (
        EventType,
        ToolCall,
        ToolContext,
        ToolResult,
        ToolStatus,
        merge_e2e_observations,
    )

    events_file = tmp_path / "events.jsonl"
    with JsonlEventLog(events_file, "run") as jsonl:
        sink = _ForwardingEventSink(
            jsonl,
            "worker-1",
            None,
            known_secrets=lambda: ("password",),
        )
        raw_content = json.dumps(
            {
                "method": "POST",
                "url": "https://bank.test/auth/login/password",
                "content_type": "application/json",
                "post_sent": False,
                "field_verdicts": [{"selector": "#password", "verdict": "transformed"}],
                "body_withheld": False,
                "body": json.dumps({"encryptedPassword": _sha256_hex("password")}),
                "sensitive_inputs_absent": True,
            }
        )
        call = ToolCall("c1", "prepare_e2e_body", {"mode": "prepare"})
        result = ToolResult("c1", "prepare_e2e_body", ToolStatus.OK, raw_content)
        sink.capture_tool_result(result, ToolContext("run", "c1"), call)
        sink.emit(
            EventType.TOOL_RESULT,
            step=1,
            call_id="c1",
            name="prepare_e2e_body",
            status=ToolStatus.OK,
            content=raw_content,
        )

    assert len(sink.e2e_observations) == 1
    obs = sink.e2e_observations[0]
    assert obs.url == "https://bank.test/auth/login/password"
    assert [(f.selector, f.verdict) for f in obs.fields] == [("#password", "transformed")]
    # Persisted event JSONL masks "password" via known_secrets while observation remains intact
    persisted = events_file.read_text(encoding="utf-8")
    assert "password" not in persisted
    assert "[masked]" in persisted
    merged = merge_e2e_observations((), sink.e2e_observations, limit=50)
    assert merged == (obs,)


def test_n4_run_accumulator_counts_only_first_e2e_observation_as_progress():
    from base_harness.engine.run_state import _RunAccumulator
    from base_harness.types import (
        E2EFieldVerdict,
        E2EObservation,
        IntentExecutionSummary,
        IntentTask,
        ObjectiveSpec,
        StopReason,
    )

    acc = _RunAccumulator("r1", ObjectiveSpec("check"))
    intent = IntentTask(
        id="i1",
        intent="login",
        target="https://bank.test/login",
        task="check",
        instructions="",
        tools=(),
        max_steps=1,
        max_tool_calls=1,
    )

    def make_summary(obs: E2EObservation) -> IntentExecutionSummary:
        return IntentExecutionSummary(
            intent_id="i1",
            worker_run_id="w1",
            round_index=0,
            intent="login",
            target="https://bank.test/login",
            stop_reason=StopReason.COMPLETED,
            final_text="",
            steps=1,
            tool_calls=1,
            e2e_observations=(obs,),
        )

    # 1) First observation of (url, #password) -> progressed
    assert (
        acc.record_summary(
            intent,
            make_summary(
                E2EObservation(
                    url="https://bank.test/login",
                    fields=(E2EFieldVerdict("#password", "unknown"),),
                )
            ),
        )
        is True
    )
    # 2) Verdict change on same (url, #password) updates state, NOT progressed
    assert (
        acc.record_summary(
            intent,
            make_summary(
                E2EObservation(
                    url="https://bank.test/login",
                    fields=(E2EFieldVerdict("#password", "transformed"),),
                )
            ),
        )
        is False
    )
    assert acc.e2e_observations[0].fields == (E2EFieldVerdict("#password", "transformed"),)
    # 3) Repeated identical observation -> NOT progressed
    assert (
        acc.record_summary(
            intent,
            make_summary(
                E2EObservation(
                    url="https://bank.test/login",
                    fields=(E2EFieldVerdict("#password", "transformed"),),
                )
            ),
        )
        is False
    )
    # 4) First observation of new selector (url, #username) -> progressed
    assert (
        acc.record_summary(
            intent,
            make_summary(
                E2EObservation(
                    url="https://bank.test/login",
                    fields=(E2EFieldVerdict("#username", "plain"),),
                )
            ),
        )
        is True
    )


def test_multilayer_decode_detects_double_base64_and_triple_mixed():
    from urllib.parse import quote

    pw = "SuperSecret!99"
    fields = [
        FieldInput("#user", USER, sensitive=False, dom_name="username"),
        FieldInput("#password", pw, sensitive=True, dom_name="password"),
    ]
    double_b64 = base64.b64encode(base64.b64encode(pw.encode())).decode()
    res_double = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"encryptedPassword": double_b64}).encode("utf-8"),
        content_type="application/json",
    )
    assert res_double.fields[1].verdict == VERDICT_PLAIN
    assert res_double.body_withheld is True

    triple_mixed = quote(
        base64.b64encode(pw.encode().hex().encode("ascii")).decode("ascii"),
        safe="",
    )
    res_triple = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"encryptedPassword": triple_mixed}).encode("utf-8"),
        content_type="application/json",
    )
    assert res_triple.fields[1].verdict == VERDICT_PLAIN
    assert res_triple.body_withheld is True

    # Five layers exceed the 3-layer decode bound (cannot reach b64(pw)) and do not hang.
    layer = pw.encode()
    for _ in range(5):
        layer = base64.b64encode(layer)
    five_b64 = layer.decode()
    res_five = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"encryptedPassword": five_b64}).encode(),
        content_type="application/json",
    )
    assert res_five.fields[1].verdict in {VERDICT_TRANSFORMED, VERDICT_UNKNOWN}


def test_b1_decode_variants_zlib_utf16_jwt_prefixed_and_printable_ascii_rejection():
    import zlib

    pw = "Secret123!"
    fields = [
        FieldInput("#user", "alice", sensitive=False, dom_name="username"),
        FieldInput("#password", pw, sensitive=True, dom_name="password"),
    ]

    # 1) Prefixed + double-b64 under attributed key -> PLAIN, withheld
    pref_double = "v1." + base64.b64encode(
        base64.b64encode(f"u:{pw}".encode())
    ).decode()
    res_pref = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"password": pref_double}).encode(),
        content_type="application/json",
    )
    assert res_pref.fields[1].verdict == VERDICT_PLAIN
    assert res_pref.body_withheld is True

    # 2) b64(form-pct) under attributed key -> PLAIN, withheld
    b64_form = base64.b64encode(f"user=a&password={quote(pw, safe='')}".encode()).decode()
    res_form = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"password": b64_form}).encode(),
        content_type="application/json",
    )
    assert res_form.fields[1].verdict == VERDICT_PLAIN
    assert res_form.body_withheld is True

    # 3) b64(zlib(json)) under unattributed key -> UNKNOWN, withheld
    zlib_b64 = base64.b64encode(
        zlib.compress(json.dumps({"p": pw}).encode())
    ).decode()
    res_zlib = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"data": zlib_b64}).encode(),
        content_type="application/json",
    )
    assert res_zlib.fields[1].verdict == VERDICT_UNKNOWN
    assert res_zlib.body_withheld is True

    # 4) b64(utf16le(pw)) under unattributed key -> UNKNOWN, withheld
    u16_b64 = base64.b64encode(pw.encode("utf-16-le")).decode()
    res_u16 = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"data": u16_b64}).encode(),
        content_type="application/json",
    )
    assert res_u16.fields[1].verdict == VERDICT_UNKNOWN
    assert res_u16.body_withheld is True

    # 5) JWT payload containing pw -> UNKNOWN, withheld
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"pw": pw}).encode()).decode().rstrip("=")
    jwt_tok = f"{hdr}.{pld}.sig12345"
    res_jwt = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"token": jwt_tok}).encode(),
        content_type="application/json",
    )
    assert res_jwt.fields[1].verdict == VERDICT_UNKNOWN
    assert res_jwt.body_withheld is True

    # 6) Attributed leaf that decodes to printable ASCII text (even without pw) -> UNKNOWN
    ascii_b64 = base64.b64encode(b"some-printable-ascii-payload-12345").decode()
    res_ascii = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"password": ascii_b64}).encode(),
        content_type="application/json",
    )
    assert res_ascii.fields[1].verdict == VERDICT_UNKNOWN
    assert res_ascii.body_withheld is True

    # 7) Allow pairs: CryptoJS Salted__ + random bytes, sha256 hex, 32B b64 cipher -> TRANSFORMED
    salted_cipher = base64.b64encode(b"Salted__" + bytes(range(24))).decode()
    for cipher_val in (salted_cipher, _sha256_hex(pw), _b64_cipher_bytes()):
        res_ok = evaluate_e2e_verdict(
            url=URL,
            fields=fields,
            body_bytes=json.dumps({"username": "alice", "password": cipher_val}).encode(),
            content_type="application/json",
        )
        assert res_ok.fields[1].verdict == VERDICT_TRANSFORMED
        assert res_ok.body_withheld is False


def test_false_plain_key_name_and_same_username_password_return_unknown():
    cipher = _b64_cipher_bytes()
    # 1) pw="pass" matches JSON key "password" -> UNKNOWN (not PLAIN), withheld=True
    res_key = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", "alice", sensitive=False, dom_name="username"),
            FieldInput("#password", "pass", sensitive=True, dom_name="password"),
        ],
        body_bytes=json.dumps({"username": "alice", "password": cipher}).encode(),
        content_type="application/json",
    )
    assert res_key.fields[1].verdict == VERDICT_UNKNOWN
    assert res_key.body_withheld is True

    # 2) username == password == "test1234" -> UNKNOWN (not PLAIN), withheld=True
    res_same = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", "test1234", sensitive=False, dom_name="username"),
            FieldInput("#password", "test1234", sensitive=True, dom_name="password"),
        ],
        body_bytes=json.dumps({"username": "test1234", "password": cipher}).encode(),
        content_type="application/json",
    )
    assert res_same.fields[1].verdict == VERDICT_UNKNOWN
    assert res_same.body_withheld is True


def test_known_gap_unattributed_char_array_remains_not_sent():
    res = evaluate_e2e_verdict(
        url=URL,
        fields=[
            FieldInput("#user", "alice", sensitive=False, dom_name="username"),
            FieldInput("#password", "Secret123!", sensitive=True, dom_name="password"),
        ],
        body_bytes=json.dumps({"username": "alice", "pwchars": list("Secret123!")}).encode(),
        content_type="application/json",
    )
    assert res.fields[1].verdict == VERDICT_NOT_SENT
    assert res.body_withheld is False


def test_c3_decode_candidate_cap_exceeded_fails_closed():
    pw = "Zq8!rT2#pLm"
    b64_twice = base64.b64encode(base64.b64encode(pw.encode()).decode().encode()).decode()
    junk = " ".join(f"junkword{i:03d}" for i in range(70))
    fields = [
        FieldInput("#username", "test1", sensitive=False),
        FieldInput("#password", pw, sensitive=True),
    ]

    # 1) Single-leaf candidate cap exceeded on unattributed leaf -> UNKNOWN + withheld
    res_unattr = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"userId": "test1", "data": f"{junk} {b64_twice}"}).encode(),
        content_type="application/json",
    )
    assert res_unattr.fields[1].verdict == VERDICT_UNKNOWN
    assert res_unattr.body_withheld is True

    # 2) Total 1024 candidate cap exceeded across many leaves -> UNKNOWN + withheld
    many_leaves = {
        "userId": "test1",
        **{f"k{i}": " ".join(f"w{i}x{j:04d}zz" for j in range(70)) for i in range(20)},
        "data": b64_twice,
    }
    res_total = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps(many_leaves).encode(),
        content_type="application/json",
    )
    assert res_total.fields[1].verdict == VERDICT_UNKNOWN
    assert res_total.body_withheld is True

    # 3) Attributed leaf exceeding candidate cap never yields TRANSFORMED
    res_attr = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"userId": "test1", "password": f"{junk} {b64_twice}"}).encode(),
        content_type="application/json",
    )
    assert res_attr.fields[1].verdict == VERDICT_UNKNOWN
    assert res_attr.body_withheld is True

    # 4) Control below cap still detects plaintext and withholds
    res_ctrl = evaluate_e2e_verdict(
        url=URL,
        fields=fields,
        body_bytes=json.dumps({"userId": "test1", "data": f"junkword001 {b64_twice}"}).encode(),
        content_type="application/json",
    )
    assert res_ctrl.fields[1].verdict == VERDICT_UNKNOWN
    assert res_ctrl.body_withheld is True


def test_n8_recovers_outer_ascii_encoded_high_entropy_ciphertext_and_blocks_nested_plain():
    import os
    from urllib.parse import quote

    pw = "Zq8!rT2#pLm"
    fields = [
        FieldInput("#username", "test1", sensitive=False),
        FieldInput("#password", pw, sensitive=True),
    ]
    rsa_b64 = base64.b64encode(os.urandom(256)).decode()
    jwe_hdr = (
        base64.urlsafe_b64encode(b'{"alg":"RSA-OAEP-256","enc":"A256GCM"}')
        .decode()
        .rstrip("=")
    )
    jwe_tok = ".".join(
        [jwe_hdr]
        + [base64.urlsafe_b64encode(os.urandom(n)).decode().rstrip("=") for n in (256, 12, 32, 16)]
    )

    for payload in (
        quote(rsa_b64, safe=""),
        base64.b64encode(rsa_b64.encode()).decode(),
        rsa_b64.encode().hex(),
        jwe_tok,
    ):
        res = evaluate_e2e_verdict(
            url=URL,
            fields=fields,
            body_bytes=json.dumps({"userId": "test1", "password": payload}).encode(),
            content_type="application/json",
        )
        assert res.fields[1].verdict == VERDICT_TRANSFORMED
        assert res.body_withheld is False

    # Plaintext check must still run first and withhold nested plaintext encodings
    b64_1 = base64.b64encode(pw.encode()).decode()
    b64_2 = base64.b64encode(b64_1.encode()).decode()
    b64_3 = base64.b64encode(b64_2.encode()).decode()
    b64_4 = base64.b64encode(b64_3.encode()).decode()
    b64_hex = base64.b64encode(pw.encode().hex().encode()).decode()
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    jwt_pld = base64.urlsafe_b64encode(json.dumps({"p": pw}).encode()).decode().rstrip("=")
    jwt_tok = f"{jwt_hdr}.{jwt_pld}.sig12345"

    for leak_body in (
        {"userId": "test1", "password": b64_2},
        {"userId": "test1", "password": b64_3},
        {"userId": "test1", "password": b64_4},
        {"userId": "test1", "data": b64_hex},
        {"userId": "test1", "data": jwt_tok},
    ):
        res_leak = evaluate_e2e_verdict(
            url=URL,
            fields=fields,
            body_bytes=json.dumps(leak_body).encode(),
            content_type="application/json",
        )
        assert res_leak.fields[1].verdict != VERDICT_TRANSFORMED
        assert res_leak.body_withheld is True
