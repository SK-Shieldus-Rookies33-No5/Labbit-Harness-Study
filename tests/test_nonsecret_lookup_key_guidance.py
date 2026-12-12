"""BUG-08: worker guidance separates real secrets from disposable test-record lookup keys.

Contract: a worker that can send HTTP reads is told that a lookup key of a synthetic record
created earlier in the run (applicationNo, checkCode, ...) may go as-is into an approved
baseline GET http_request without another http_extract pass, while passwords, PINs, session
cookies, bearer/JWT tokens and API keys stay secrets and a [masked] value is never
reconstructed. Observable breakage: workers again spend tool calls re-extracting lookup keys,
or the new allowance reads as permission to pass a credential.
"""

from __future__ import annotations

import re

import pytest

from base_harness import worker_profiles
from base_harness.app import _static_prompt_parts
from base_harness.prompts import DEFAULT_SYSTEM_PROMPT, load_prompt
from base_harness.redaction import MASK, is_sensitive_name

RULE_HEAD = "- Secrets and record lookup keys are different."
LOOKUP_KEYS = ("applicationNo", "checkCode", "inquiryId", "fileId", "orderId")
SECRET_CLASSES = (
    "Passwords", "PINs", "session cookies", "Authorization", "bearer", "JWT", "API keys"
)
# Existing secret rules this change must leave intact, byte for byte.
BASE_HEAD_SECRET_RULE = (
    "- Never place passwords, PINs, bearer tokens, session values, sensitive response bodies, or\n"
    "  personal data into tool arguments, reports, or summaries; use configured credential "
    "references\n  and evidence IDs."
)
BASE_OUTPUT_SECRET_RULE = (
    "Never copy credentials, cookies, tokens or personal data from URLs, headers, bodies or "
    "tool arguments."
)
SKILL_BULLET_HEAD = "- **조회 키는 비밀이 아니다**:"
HTTP_PROFILES = ("bola_idor", "file_download_proof", "sqli_proof", "xss_proof")
DOCUMENT_PROFILES = ("document_summary", "document_comparison", "capture_graph_review")


def _rule() -> str:
    text = load_prompt("worker/layers/web_common.md")
    start = text.index(RULE_HEAD)
    end = text.find("\n- ", start + 1)
    return text[start:] if end < 0 else text[start:end]


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.])\s+", " ".join(text.split())) if s]


def _skill_bullet() -> str:
    text = (worker_profiles.ROOT / "skills" / "sqli-prove" / "SKILL.md").read_text("utf-8")
    start = text.index(SKILL_BULLET_HEAD)
    return text[start:text.index("\n", start)]


def test_rule_names_lookup_keys_secrets_and_masked_values():
    rule = " ".join(_rule().split())
    for key in LOOKUP_KEYS:
        assert key in rule
    for secret in SECRET_CLASSES:
        assert secret in rule
    assert "baseline GET http_request" in rule
    assert "do not call http_extract again only to re-read it" in rule
    assert f"A value shown as {MASK} stays a secret: never guess or reconstruct it." in rule
    assert "never echo, copy or extract them" in rule
    assert "credential references or auth_context_id" in rule


def test_pass_as_is_allowance_never_covers_a_secret():
    # The only sentence that allows passing a value directly must name no secret class,
    # and the secret sentence must forbid copying.
    rule = _rule()
    allowing = [s for s in _sentences(rule) if "as-is" in s]
    assert len(allowing) == 1
    lowered = allowing[0].lower()
    for word in ("password", "pin", "cookie", "token", "jwt", "api key", "authorization"):
        assert word not in lowered, word
    assert "unmasked" in lowered and "read-only" in lowered
    secret_sentence = next(s for s in _sentences(rule) if s.startswith("Passwords"))
    assert "never echo, copy or extract" in secret_sentence


def test_examples_agree_with_harness_masking():
    # The guidance must not call something a lookup key that the harness masks as a credential,
    # and every secret class it names must still be masked by name.
    for key in LOOKUP_KEYS:
        assert not is_sensitive_name(key), key
    for name in ("password", "sessionId", "Authorization", "Cookie", "apiKey", "accessToken",
                 "jwt", "bearerToken"):
        assert is_sensitive_name(name), name


@pytest.mark.parametrize("profile_id", HTTP_PROFILES)
def test_http_profiles_carry_rule_and_keep_secret_rules(profile_id):
    snapshot = worker_profiles.load_snapshot()
    system = _static_prompt_parts(snapshot.profiles[profile_id], snapshot).system()
    assert system.count(_rule()) == 1
    assert system.count(BASE_HEAD_SECRET_RULE) == 1
    assert system.count(BASE_OUTPUT_SECRET_RULE) == 1


def test_default_prompt_carries_rule_and_keeps_secret_rules():
    assert DEFAULT_SYSTEM_PROMPT.count(_rule()) == 1
    assert DEFAULT_SYSTEM_PROMPT.count(BASE_HEAD_SECRET_RULE) == 1
    assert DEFAULT_SYSTEM_PROMPT.count(BASE_OUTPUT_SECRET_RULE) == 1


@pytest.mark.parametrize("profile_id", DOCUMENT_PROFILES)
def test_document_profiles_without_http_omit_rule(profile_id):
    snapshot = worker_profiles.load_snapshot()
    system = _static_prompt_parts(snapshot.profiles[profile_id], snapshot).system()
    assert RULE_HEAD not in system
    assert system.count(BASE_HEAD_SECRET_RULE) == 1


def test_sqli_prove_skill_bullet_reaches_sqli_proof_worker():
    bullet = _skill_bullet()
    for key in LOOKUP_KEYS:
        assert f"`{key}`" in bullet
    for secret in ("비밀번호", "PIN", "세션 쿠키", "`Authorization` Bearer/JWT 토큰", "API 키"):
        assert secret in bullet
    assert "여전히 비밀이다" in bullet
    assert "`auth_context_id`나 자격 증명 참조로만 넘긴다" in bullet
    assert f"`{MASK}`로 보이는 값은 추측하거나 복원하지 않는다" in bullet
    assert "`http_extract`를 반복 호출하지 않는다" in bullet
    snapshot = worker_profiles.load_snapshot()
    parts = _static_prompt_parts(snapshot.profiles["sqli_proof"], snapshot)
    assert parts.system().count(bullet) == 1
    # The skill's existing auth rule follows the new bullet unchanged.
    skill = (worker_profiles.ROOT / "skills" / "sqli-prove" / "SKILL.md").read_text("utf-8")
    auth_rule = "- **인증**: 토큰을 적지 않고 `auth_context_id`로 넘긴다."
    assert skill.count(auth_rule) == 1
    assert skill.index(bullet) < skill.index(auth_rule)
