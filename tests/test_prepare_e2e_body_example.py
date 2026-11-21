"""예제 5(prepare_e2e_body) 검증: 합성 키 E2E 왕복, 일반 필드 보존, 스키마, 충돌/실패 경로.
로컬 전용 — 네트워크, 로그인, 실제 인증 정보, 스캐너·플래너 없음."""

from __future__ import annotations

import base64
import importlib.util
import json
import socket
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "examples" / "05_prepare_e2e_body" / "prepare_e2e_body.py"

# 로컬 픽스처 전용 합성 키 — 예제 기본 키와 다른 값으로도 왕복을 확인한다.
FIXTURE_KEY = bytes([0xA5]) * 32
FIXTURE_KEY_ID = "fixture-synthetic-key"
FIXED_NONCE = bytes(range(100, 112))


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("prepare_e2e_body_example_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


m = _load()


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("network access is not allowed in this example")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def body() -> dict[str, Any]:
    return dict(m.SYNTHETIC_BODY)


@pytest.fixture
def ctx() -> Any:
    return m.E2EContext(FIXTURE_KEY_ID, FIXTURE_KEY, nonce_factory=lambda n: FIXED_NONCE[:n])


def fixture_decrypt(prepared: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    """예제의 역변환과 독립적인 픽스처 검증기."""
    nonce = base64.b64decode(prepared["e2e_nonce"])
    payload = base64.b64decode(prepared["e2e_payload"])
    aad = f"AES-256-GCM|{prepared['e2e_key_id']}".encode()
    return json.loads(AESGCM(key).decrypt(nonce, payload, aad))


# --- 왕복 ---------------------------------------------------------------------------------


def test_round_trip_with_fixture_key_recovers_original_inputs(body: dict, ctx: Any) -> None:
    prepared = m.prepare_e2e_body(body, context=ctx)
    expected = {"account_no": body["account_no"], "pin": body["pin"]}
    assert fixture_decrypt(prepared, FIXTURE_KEY) == expected
    assert m.decrypt_e2e_fields(prepared, FIXTURE_KEY) == expected
    assert prepared["e2e_key_id"] == FIXTURE_KEY_ID
    assert base64.b64decode(prepared["e2e_nonce"]) == FIXED_NONCE


def test_round_trip_with_default_synthetic_key_and_random_nonce(body: dict) -> None:
    a = m.prepare_e2e_body(body)
    b = m.prepare_e2e_body(body)
    assert a["e2e_payload"] != b["e2e_payload"]  # 매번 새 nonce
    for prepared in (a, b):
        assert fixture_decrypt(prepared, m.SYNTHETIC_KEY) == {
            "account_no": "0000111122223333",
            "pin": "1234",
        }


def test_plaintext_secrets_are_removed_from_prepared_body(body: dict, ctx: Any) -> None:
    prepared = m.prepare_e2e_body(body, context=ctx)
    assert "account_no" not in prepared and "pin" not in prepared
    encoded = json.dumps(prepared)
    assert body["account_no"] not in encoded and f'"{body["pin"]}"' not in encoded


def test_wrong_key_or_tampering_fails_round_trip(body: dict, ctx: Any) -> None:
    prepared = m.prepare_e2e_body(body, context=ctx)
    with pytest.raises(InvalidTag):
        fixture_decrypt(prepared, bytes(32))
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.decrypt_e2e_fields(prepared, bytes(32))
    assert err.value.code == "decrypt_failed"

    tampered = dict(prepared, e2e_key_id="other-key")  # AAD 불일치
    with pytest.raises(m.PrepareE2EBodyError):
        m.decrypt_e2e_fields(tampered, FIXTURE_KEY)

    raw = bytearray(base64.b64decode(prepared["e2e_payload"]))
    raw[0] ^= 1
    with pytest.raises(m.PrepareE2EBodyError):
        m.decrypt_e2e_fields(
            dict(prepared, e2e_payload=base64.b64encode(raw).decode()), FIXTURE_KEY
        )


# --- 일반 필드 보존 / 스키마 ------------------------------------------------------------------


def test_ordinary_fields_preserved_and_input_not_mutated(body: dict, ctx: Any) -> None:
    snapshot = json.loads(json.dumps(body))
    prepared = m.prepare_e2e_body(body, context=ctx)
    for key in ("amount", "currency", "memo"):
        assert prepared[key] == body[key]
        assert type(prepared[key]) is type(body[key])
    assert body == snapshot
    assert set(prepared) == {
        "amount",
        "currency",
        "memo",
        "e2e_scheme",
        "e2e_key_id",
        "e2e_nonce",
        "e2e_payload",
    }


def test_nested_ordinary_field_is_preserved_by_value_not_reference(ctx: Any) -> None:
    body = {"secret": "s", "meta": {"tags": ["a", "b"]}}
    prepared = m.prepare_e2e_body(
        body,
        [m.TransformSpec("e2e_encrypt_fields", ("secret",))],
        context=ctx,
        input_schema=None,
        output_schema=None,
    )
    assert prepared["meta"] == {"tags": ["a", "b"]}
    prepared["meta"]["tags"].append("c")
    assert body["meta"] == {"tags": ["a", "b"]}


@pytest.mark.parametrize(
    "patch",
    [
        {"pin": "12"},  # 패턴 위반
        {"amount": 0},
        {"currency": "EUR"},
        {"extra": "x"},  # additionalProperties
    ],
)
def test_input_schema_rejects_invalid_body(body: dict, ctx: Any, patch: dict) -> None:
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body({**body, **patch}, context=ctx)
    assert err.value.code == "input_schema"


def test_input_schema_rejects_missing_required(body: dict, ctx: Any) -> None:
    del body["pin"]
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(body, context=ctx)
    assert err.value.code == "input_schema"


def test_output_schema_is_enforced(body: dict, ctx: Any) -> None:
    def odd_fields(inputs: Mapping[str, Any], c: Any) -> Mapping[str, Any]:
        return {"unexpected": "x"}

    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body,
            [m.TransformSpec("odd", ("pin",))],
            context=ctx,
            app_functions={"odd": odd_fields},
        )
    assert err.value.code == "output_schema"


def test_schemas_are_valid_draft_2020_12() -> None:
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(m.INPUT_SCHEMA)
    Draft202012Validator.check_schema(m.OUTPUT_SCHEMA)


# --- 충돌 / 실패 ----------------------------------------------------------------------------


def _const(fields: Mapping[str, Any]) -> Any:
    def fn(inputs: Mapping[str, Any], c: Any) -> Mapping[str, Any]:
        return dict(fields)

    return fn


def test_collision_with_existing_field_is_rejected_even_if_same_value(body: dict, ctx: Any) -> None:
    for value in (body["memo"], "different"):
        with pytest.raises(m.PrepareE2EBodyError) as err:
            m.prepare_e2e_body(
                body,
                [m.TransformSpec("f", ("pin",))],
                context=ctx,
                output_schema=None,
                app_functions={"f": _const({"memo": value})},
            )
        assert err.value.code == "field_collision"
        assert "memo" in err.value.detail


def test_collision_between_two_transforms_is_rejected(body: dict, ctx: Any) -> None:
    steps = [
        m.TransformSpec("e2e_encrypt_fields", ("account_no",)),
        m.TransformSpec("e2e_encrypt_fields", ("pin",)),
    ]
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(body, steps, context=ctx)
    assert err.value.code == "field_collision"


def test_output_cannot_reintroduce_consumed_plaintext_field(body: dict, ctx: Any) -> None:
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body,
            [m.TransformSpec("f", ("pin",))],
            context=ctx,
            output_schema=None,
            app_functions={"f": _const({"pin": "1234"})},
        )
    assert err.value.code == "field_collision"


def test_unknown_function_is_rejected(body: dict, ctx: Any) -> None:
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(body, [m.TransformSpec("eval_js", ("pin",))], context=ctx)
    assert err.value.code == "unknown_function"


def test_registry_is_fixed_and_immutable() -> None:
    assert set(m.APP_FUNCTIONS) == {"e2e_encrypt_fields"}
    with pytest.raises(TypeError):
        m.APP_FUNCTIONS["evil"] = lambda i, c: {}  # type: ignore[index]


def test_missing_and_duplicate_inputs_are_rejected(body: dict, ctx: Any) -> None:
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(body, [m.TransformSpec("e2e_encrypt_fields", ("nope",))], context=ctx)
    assert err.value.code == "missing_input"
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body, [m.TransformSpec("e2e_encrypt_fields", ("pin", "pin"))], context=ctx
        )
    assert err.value.code == "duplicate_input"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "string",
        ["e2e_payload"],
        {},
        {1: "x"},
        {"": "x"},
        {"k": b"bytes"},
        {"k": float("nan")},
        {"k": object()},
    ],
)
def test_invalid_return_values_are_rejected(body: dict, ctx: Any, bad: Any) -> None:
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body,
            [m.TransformSpec("f", ("pin",))],
            context=ctx,
            output_schema=None,
            app_functions={"f": lambda i, c: bad},
        )
    assert err.value.code == "invalid_return"


def test_function_exception_is_wrapped(body: dict, ctx: Any) -> None:
    def boom(inputs: Mapping[str, Any], c: Any) -> Mapping[str, Any]:
        raise RuntimeError("synthetic failure")

    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body, [m.TransformSpec("boom", ("pin",))], context=ctx, app_functions={"boom": boom}
        )
    assert err.value.code == "function_failed"
    assert isinstance(err.value.__cause__, RuntimeError)


def test_bad_nonce_from_context_fails_inside_app_function(body: dict) -> None:
    bad_ctx = m.E2EContext(FIXTURE_KEY_ID, FIXTURE_KEY, nonce_factory=lambda n: b"short")
    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(body, context=bad_ctx)
    assert err.value.code == "function_failed"


def test_app_function_receives_read_only_inputs(body: dict, ctx: Any) -> None:
    def mutate(inputs: Mapping[str, Any], c: Any) -> Mapping[str, Any]:
        inputs["pin"] = "0000"  # type: ignore[index]
        return {"x": 1}

    with pytest.raises(m.PrepareE2EBodyError) as err:
        m.prepare_e2e_body(
            body,
            [m.TransformSpec("mutate", ("pin",))],
            context=ctx,
            output_schema=None,
            app_functions={"mutate": mutate},
        )
    assert err.value.code == "function_failed"


# --- CLI ----------------------------------------------------------------------------------


def test_main_prints_round_trip_ok(capsys: pytest.CaptureFixture[str]) -> None:
    assert m.main([]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["round_trip_ok"] is True
    assert out["prepared"]["memo"] == "synthetic-qa"


def test_script_runs_standalone_from_other_cwd(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["round_trip_ok"] is True
