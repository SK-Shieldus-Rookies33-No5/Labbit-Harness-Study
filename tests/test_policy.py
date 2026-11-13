"""정책 범위와 검사 오류의 차단 동작을 검증한다."""

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from base_harness.config import PolicyConfig
from base_harness.policy import DefaultPolicyGuard
from base_harness.policy import guard as guard_module
from base_harness.protocols import PolicyGuard
from base_harness.types import PolicyDecision, ToolSpec


def spec(**kwargs: Any) -> ToolSpec:
    return ToolSpec("test", "test", {"type": "object"}, lambda args, ctx: "", **kwargs)


@pytest.mark.parametrize("allowed", [False, True])
def test_mutating(allowed: bool) -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allow_mutating=allowed))
    assert isinstance(guard, PolicyGuard)
    assert guard.check(spec(mutating=True), {}).allowed is allowed
    assert guard.check(spec(), {}).allowed


@pytest.mark.parametrize(
    "hosts, url, allowed",
    [
        (("localhost",), "http://LOCALHOST:8123/path", True),
        (("LOCALHOST",), "https://localhost", True),
        (("localhost",), "http://other.test", False),
        (("localhost:8000",), "http://localhost:8000", True),
        (("localhost:8000",), "http://localhost:8001", False),
        (("localhost:80",), "http://localhost", True),
        (("localhost:443",), "https://localhost", True),
        (("localhost:80",), "https://localhost", False),
        (("localhost",), "http://user@localhost", False),
        (("localhost",), "http://user:pass@localhost", False),
        (("localhost",), "ftp://localhost", False),
        (("localhost",), "http://evil-localhost", False),
        (("localhost",), "http://localhost.evil.test", False),
        ((), "http://localhost", False),
        (("localhost",), "http://localhost:invalid", False),
        (("localhost",), "http:///path", False),
        (("localhost",), 123, False),
        (("localhost",), None, False),
        (("[::1]:80",), "http://[::1]", True),
    ],
)
def test_url_scope(hosts: tuple[str, ...], url: Any, allowed: bool) -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=hosts))
    result = guard.check(spec(url_params=("url",)), {"url": url})
    assert result.allowed is allowed
    if not allowed:
        assert result.rule == "url_scope"


def test_missing_scope_arguments() -> None:
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=(), allowed_paths=()))
    assert guard.check(spec(url_params=("url",), path_params=("path",)), {}).allowed


def test_multiple_urls_are_all_checked() -> None:
    guard = DefaultPolicyGuard(PolicyConfig())
    assert not guard.check(
        spec(url_params=("a", "b")), {"a": "http://localhost", "b": "http://evil.test"}
    ).allowed


def test_path_scope(tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    root.mkdir()
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(root),)))
    tool = spec(path_params=("path",))
    assert guard.check(tool, {"path": str(root / "inside.txt")}).allowed
    assert guard.check(tool, {"path": str(root)}).allowed
    assert not guard.check(tool, {"path": str(tmp_path / "outside")}).allowed
    assert not guard.check(tool, {"path": str(root / ".." / "outside")}).allowed
    assert not guard.check(tool, {"path": 123}).allowed
    assert not DefaultPolicyGuard(PolicyConfig()).check(tool, {"path": str(root)}).allowed


def test_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(root),)))
    assert not guard.check(spec(path_params=("path",)), {"path": str(root / "link" / "a")}).allowed


def test_allowed_paths_are_resolved(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    guard = DefaultPolicyGuard(PolicyConfig(allowed_paths=(str(link),)))
    assert guard.check(spec(path_params=("path",)), {"path": str(root / "a")}).allowed


def test_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(
        spec: ToolSpec, arguments: dict[str, Any], config: PolicyConfig
    ) -> PolicyDecision | None:
        raise RuntimeError("rule failed")

    monkeypatch.setattr(guard_module, "RULES", (broken,))
    result = DefaultPolicyGuard(PolicyConfig()).check(spec(), {})
    assert not result.allowed
    assert result.rule == "broken"
    assert "rule failed" in result.reason


def test_first_deny() -> None:
    tool = replace(spec(url_params=("url",)), mutating=True)
    decision = DefaultPolicyGuard(PolicyConfig()).check(tool, {"url": "ftp://bad"})
    assert decision.rule == "mutating"
