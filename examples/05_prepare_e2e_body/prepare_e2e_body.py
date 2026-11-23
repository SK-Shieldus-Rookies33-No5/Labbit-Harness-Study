"""예제 5 — prepare_e2e_body: 고정 테스트 앱 함수로 E2E 본문 필드를 만드는 독립 로컬 QA 예제.

앱이 클라이언트 측에서 민감 필드를 암호화(E2E)해 요청 본문을 만드는 흐름을 **로컬에서만** 흉내 낸다.
변환은 이 파일에 등록된 고정 Python 함수(`APP_FUNCTIONS`)만 이름으로 호출할 수 있다 — 임의 JS 실행,
라이브 대상, 로그인, 외부 요청, 실제 인증 정보, 스캐너·플래너 연결은 없다. 키는 합성 테스트 키다.

흐름:
  1. 입력 본문을 입력 스키마(Draft 2020-12)로 검증한다.
  2. 각 변환 단계마다 `inputs` 필드를 본문에서 꺼내(평문 제거) 등록된 앱 함수에 넘긴다.
  3. 반환값(필드 매핑)을 검증하고 본문에 합친다. 이미 있는 키와 겹치면 값이 같아도 충돌로 거부한다.
  4. 결과 본문을 출력 스키마로 검증한다. 변환에 쓰이지 않은 일반 필드는 그대로 보존된다.

`decrypt_e2e_fields` 는 역변환(검증용)으로, 합성 키로 복호화해 원래 입력 필드를 되돌린다.

실행:  uv run python examples/05_prepare_e2e_body/prepare_e2e_body.py
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jsonschema import Draft202012Validator

# 합성 테스트 전용 키 — 실제 앱/환경의 키가 아니다.
SYNTHETIC_KEY_ID = "synthetic-test-key-1"
SYNTHETIC_KEY = bytes(range(32))
NONCE_SIZE = 12
E2E_SCHEME = "AES-256-GCM"


class PrepareE2EBodyError(ValueError):
    """본문 준비 실패. `code` 로 실패 단계를 구분한다."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class E2EContext:
    """앱 함수에 넘기는 합성 키 컨텍스트."""

    key_id: str
    key: bytes
    nonce_factory: Callable[[int], bytes] = os.urandom


@dataclass(frozen=True, slots=True)
class TransformSpec:
    """변환 단계 하나: 등록된 앱 함수 이름과 그 함수가 소비할 본문 필드."""

    function: str
    inputs: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "inputs", tuple(self.inputs))


AppFunction = Callable[[Mapping[str, Any], E2EContext], Mapping[str, Any]]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _aad(key_id: str) -> bytes:
    return f"{E2E_SCHEME}|{key_id}".encode()


def e2e_encrypt_fields(inputs: Mapping[str, Any], ctx: E2EContext) -> Mapping[str, Any]:
    """고정 테스트 앱 함수: 입력 필드를 AES-GCM 으로 묶어 암호문 필드를 만든다."""
    nonce = ctx.nonce_factory(NONCE_SIZE)
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
        raise ValueError("nonce must be 12 bytes")
    ciphertext = AESGCM(ctx.key).encrypt(nonce, _canonical(dict(inputs)), _aad(ctx.key_id))
    return {
        "e2e_scheme": E2E_SCHEME,
        "e2e_key_id": ctx.key_id,
        "e2e_nonce": _b64(nonce),
        "e2e_payload": _b64(ciphertext),
    }


# 고정 레지스트리 — 이름으로만 호출된다. 런타임에 수정할 수 없다.
APP_FUNCTIONS: Mapping[str, AppFunction] = MappingProxyType(
    {"e2e_encrypt_fields": e2e_encrypt_fields}
)

INPUT_SCHEMA: Mapping[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["account_no", "pin", "amount", "currency", "memo"],
    "properties": {
        "account_no": {"type": "string", "pattern": "^[0-9]{6,20}$"},
        "pin": {"type": "string", "pattern": "^[0-9]{4,6}$"},
        "amount": {"type": "integer", "minimum": 1},
        "currency": {"type": "string", "enum": ["KRW", "USD"]},
        "memo": {"type": "string", "maxLength": 64},
    },
    "additionalProperties": False,
}

OUTPUT_SCHEMA: Mapping[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "amount",
        "currency",
        "memo",
        "e2e_scheme",
        "e2e_key_id",
        "e2e_nonce",
        "e2e_payload",
    ],
    "properties": {
        "amount": {"type": "integer", "minimum": 1},
        "currency": {"type": "string", "enum": ["KRW", "USD"]},
        "memo": {"type": "string", "maxLength": 64},
        "e2e_scheme": {"const": E2E_SCHEME},
        "e2e_key_id": {"type": "string", "minLength": 1},
        "e2e_nonce": {"type": "string", "contentEncoding": "base64", "minLength": 16},
        "e2e_payload": {"type": "string", "contentEncoding": "base64", "minLength": 1},
    },
    "additionalProperties": False,
}

DEFAULT_TRANSFORMS: tuple[TransformSpec, ...] = (
    TransformSpec("e2e_encrypt_fields", ("account_no", "pin")),
)


def _validate(schema: Mapping[str, Any], instance: Any, code: str) -> None:
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    if errors:
        first = errors[0]
        where = "/".join(str(p) for p in first.absolute_path) or "<root>"
        raise PrepareE2EBodyError(code, f"{where}: {first.message}")


def _check_return(name: str, result: Any) -> dict[str, Any]:
    if not isinstance(result, Mapping):
        raise PrepareE2EBodyError(
            "invalid_return", f"{name} returned {type(result).__name__}, not a mapping"
        )
    out: dict[str, Any] = {}
    for key, value in result.items():
        if not isinstance(key, str) or not key:
            raise PrepareE2EBodyError("invalid_return", f"{name} returned a non-string field name")
        try:
            json.dumps(value, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise PrepareE2EBodyError(
                "invalid_return", f"{name} field {key!r} is not JSON-serializable"
            ) from exc
        out[key] = value
    if not out:
        raise PrepareE2EBodyError("invalid_return", f"{name} returned no fields")
    return out


def prepare_e2e_body(
    body: Mapping[str, Any],
    transforms: Sequence[TransformSpec] = DEFAULT_TRANSFORMS,
    *,
    context: E2EContext | None = None,
    input_schema: Mapping[str, Any] | None = INPUT_SCHEMA,
    output_schema: Mapping[str, Any] | None = OUTPUT_SCHEMA,
    app_functions: Mapping[str, AppFunction] = APP_FUNCTIONS,
) -> dict[str, Any]:
    """등록된 앱 함수로 E2E 필드를 만들어 본문에 합친 새 dict 를 돌려준다. 입력은 바꾸지 않는다."""
    if not isinstance(body, Mapping):
        raise PrepareE2EBodyError("input_schema", "body must be an object")
    ctx = context or E2EContext(SYNTHETIC_KEY_ID, SYNTHETIC_KEY)
    if input_schema is not None:
        _validate(input_schema, dict(body), "input_schema")

    working: dict[str, Any] = json.loads(json.dumps(dict(body)))  # 깊은 복사(JSON 값)
    consumed: set[str] = set()
    for step in transforms:
        fn = app_functions.get(step.function)
        if fn is None:
            raise PrepareE2EBodyError("unknown_function", step.function)
        if len(set(step.inputs)) != len(step.inputs):
            raise PrepareE2EBodyError("duplicate_input", f"{step.function}: {step.inputs}")
        missing = [k for k in step.inputs if k not in working]
        if missing:
            raise PrepareE2EBodyError("missing_input", f"{step.function}: {missing}")
        inputs = {k: working.pop(k) for k in step.inputs}
        consumed.update(step.inputs)
        try:
            raw = fn(MappingProxyType(inputs), ctx)
        except PrepareE2EBodyError:
            raise
        except Exception as exc:  # 앱 함수 실패는 단계 정보를 붙여 감싼다
            raise PrepareE2EBodyError(
                "function_failed", f"{step.function}: {type(exc).__name__}: {exc}"
            ) from exc
        produced = _check_return(step.function, raw)
        collisions = sorted(k for k in produced if k in working or k in consumed)
        if collisions:  # 값이 같아도 덮어쓰지 않는다
            raise PrepareE2EBodyError("field_collision", f"{step.function}: {collisions}")
        working.update(produced)

    if output_schema is not None:
        _validate(output_schema, working, "output_schema")
    return working


def decrypt_e2e_fields(prepared: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    """역변환(검증용): E2E 필드를 복호화해 원래 입력 필드를 돌려준다."""
    try:
        if prepared["e2e_scheme"] != E2E_SCHEME:
            raise PrepareE2EBodyError("decrypt_failed", "unsupported scheme")
        nonce = base64.b64decode(prepared["e2e_nonce"], validate=True)
        payload = base64.b64decode(prepared["e2e_payload"], validate=True)
        plain = AESGCM(key).decrypt(nonce, payload, _aad(prepared["e2e_key_id"]))
    except PrepareE2EBodyError:
        raise
    except Exception as exc:
        raise PrepareE2EBodyError("decrypt_failed", type(exc).__name__) from exc
    result = json.loads(plain)
    if not isinstance(result, dict):
        raise PrepareE2EBodyError("decrypt_failed", "payload is not an object")
    return result


SYNTHETIC_BODY: Mapping[str, Any] = MappingProxyType(
    {
        "account_no": "0000111122223333",
        "pin": "1234",
        "amount": 1000,
        "currency": "KRW",
        "memo": "synthetic-qa",
    }
)


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.parse_args(argv)
    prepared = prepare_e2e_body(SYNTHETIC_BODY)
    recovered = decrypt_e2e_fields(prepared, SYNTHETIC_KEY)
    ok = recovered == {k: SYNTHETIC_BODY[k] for k in ("account_no", "pin")}
    print(json.dumps({"prepared": prepared, "round_trip_ok": ok}, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
