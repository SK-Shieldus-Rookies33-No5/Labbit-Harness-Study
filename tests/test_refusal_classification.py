"""Attack block versus the application's own rejection of an input form.

Contract owner: tools/builtin/common/refusal.py, read by the oracle verdict (row 12) and the
sqlmap scan finding. If it breaks, a parameter that rejects every non-integer value is reported
as a WAF block, or a real WAF block is reported as input validation. Each rejection case has a
block case beside it.
"""

from __future__ import annotations

import pytest

from base_harness.tools.builtin.common.refusal import names_a_waf, rejected_like_control


@pytest.mark.parametrize(
    "body",
    [
        '{"code":"WAF_BLOCKED"}',
        "Web Application Firewall",
        "Blocked by ModSecurity",
        "Attention Required! | Cloudflare",
        "보안 정책에 의해 차단된 요청입니다.",
        "Request was blocked by the security gateway",
    ],
)
def test_waf_markers(body):
    assert names_a_waf(body)


@pytest.mark.parametrize("body", ["", "{}", "Forbidden", '{"code":"INVALID_PARAMETER"}'])
def test_plain_refusals_are_not_waf_markers(body):
    assert not names_a_waf(body)


def test_same_refusal_as_control_is_rejection_and_any_difference_is_a_block():
    assert rejected_like_control([(403, ""), (403, "")], [(403, "")])
    assert rejected_like_control([(406, "no")], [(406, "no"), (406, "no")])
    # A benign value that was accepted makes the refusal about the attack.
    assert not rejected_like_control([(406, "no")], [(406, "no"), (200, "ok")])
    assert not rejected_like_control([(403, "")], [])
    assert not rejected_like_control([], [(403, "")])
    assert not rejected_like_control([(403, "")], [(200, "")])
    assert not rejected_like_control([(403, "")], [(403, "other")])
    assert not rejected_like_control([(403, ""), (406, "")], [(403, "")])
    assert not rejected_like_control([(429, "")], [(429, "")])
    assert not rejected_like_control([(403, "WAF_BLOCKED")], [(403, "WAF_BLOCKED")])
