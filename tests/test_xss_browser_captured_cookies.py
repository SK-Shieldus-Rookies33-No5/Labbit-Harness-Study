"""Browser evidence replays captured cookies without widening their scope."""

from __future__ import annotations

import pytest

from base_harness.auth_contract import CapturedCookie
from base_harness.config import PolicyConfig
from base_harness.tools.builtin.xss.browser_runtime import (
    BrowserObservationRequest,
    _captured_browser_cookie_items,
    playwright_browser_observer,
)
from base_harness.tools.builtin.xss.canary_transfer import (
    CANARY_COOKIE_NAME,
    CanaryTransferRequest,
    _add_browser_cookies,
)
from base_harness.tools.builtin.xss.goal_navigation import (
    GoalNavigationRequest,
    _add_session_cookies,
)

ORIGIN = "https://example.invalid"
BASELINE = ORIGIN + "/noticeview.php?board_id=17"
PROBE = ORIGIN + "/noticeview.php?board_id=probe"
GOAL = ORIGIN + "/location.php"
COOKIE = CapturedCookie(
    name="APPSESSID",
    value="captured_private_session",
    domain="example.invalid",
    path="/noticeview.php",
    secure=True,
    expires=None,
    http_only=True,
    same_site="Strict",
    host_only=True,
)
POLICY = PolicyConfig(
    allowed_hosts=("example.invalid:443",),
    allowed_url_paths=("/noticeview.php", "/location.php"),
    repeat_safe_get_targets=(ORIGIN + "/noticeview.php",),
)


class _Context:
    def __init__(self) -> None:
        self.added: list[dict[str, object]] = []

    def add_cookies(self, items: list[dict[str, object]]) -> None:
        self.added.extend(items)


def test_captured_cookie_replay_keeps_path_secure_and_http_only() -> None:
    items = _captured_browser_cookie_items((COOKIE,), PROBE)
    assert items == [{
        "name": "APPSESSID",
        "value": "captured_private_session",
        "domain": "example.invalid",
        "path": "/noticeview.php",
        "secure": True,
        "httpOnly": True,
        "sameSite": "Strict",
    }]
    assert "captured_private_session" not in repr(
        BrowserObservationRequest(PROBE, "__xss_probe", "value", POLICY,
                                  browser_cookies=(COOKIE,))
    )
    with pytest.raises(ValueError, match="outside browser target"):
        _captured_browser_cookie_items((COOKIE,), "https://other.invalid/noticeview.php")


def test_canary_and_goal_use_scoped_captured_cookie_in_browser() -> None:
    canary_context = _Context()
    canary_request = CanaryTransferRequest(
        baseline_url=BASELINE,
        probe_url=PROBE,
        policy=POLICY,
        browser_cookies=(COOKIE,),
    )
    _add_browser_cookies(canary_context, canary_request, "a" * 32)
    assert canary_context.added[0] == _captured_browser_cookie_items((COOKIE,), PROBE)[0]
    assert canary_context.added[1]["name"] == CANARY_COOKIE_NAME
    assert canary_context.added[1]["httpOnly"] is False

    goal_context = _Context()
    goal_request = GoalNavigationRequest(
        baseline_url=BASELINE,
        probe_url=PROBE,
        goal_url=GOAL,
        policy=POLICY,
        browser_cookies=(COOKIE,),
    )
    _add_session_cookies(goal_context, goal_request)
    assert goal_context.added == _captured_browser_cookie_items((COOKIE,), PROBE)


def test_raw_cookie_header_and_captured_cookie_cannot_be_combined() -> None:
    with pytest.raises(ValueError, match="conflict"):
        _add_browser_cookies(
            _Context(),
            CanaryTransferRequest(
                BASELINE, PROBE, POLICY,
                auth_headers={"Cookie": "PHPSESSID=legacy_session"},
                browser_cookies=(COOKIE,),
            ),
            "a" * 32,
        )
    with pytest.raises(ValueError, match="conflict"):
        _add_session_cookies(
            _Context(),
            GoalNavigationRequest(
                BASELINE, PROBE, GOAL, POLICY,
                auth_headers={"Cookie": "PHPSESSID=legacy_session"},
                browser_cookies=(COOKIE,),
            ),
        )
    with pytest.raises(ValueError, match="conflict"):
        playwright_browser_observer(
            BrowserObservationRequest(
                PROBE, "__xss_probe", "value", POLICY,
                auth_headers={"Cookie": "PHPSESSID=legacy_session"},
                browser_cookies=(COOKIE,),
            )
        )
