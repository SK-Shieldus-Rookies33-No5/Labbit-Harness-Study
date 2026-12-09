"""Contract of `base_harness.tools.har_sanitize` as a module of its own (Iteration 10, slice 10C).

The HAR 1.2 validation, body codec, dropped-item leaf harvester and artifact sanitizer were
moved out of `tools/builtin/sqli/sqlmap.py` with no behaviour change. Their behaviour stays
pinned where it was, through sqlmap's names (tests/test_sqlmap_characterization.py and
tests/test_sqlmap_attestation.py, unchanged). This file protects what the move added:

* the boundary. `har_sanitize` is a leaf (it loads without the sqlmap tool), `__all__` is
  exactly the surface sqlmap.py imports, no definition exists in both modules, and what is
  not in `__all__` is not reachable through sqlmap's name. If this breaks, a later edit has
  forked a rule the attestation and the sanitizer must share, or grown the coupling silently.
* re-export parity. Every name sqlmap.py offers is the object `har_sanitize` defines, so a
  test that reads the name from either module exercises the same code.
* the Iteration 5 and 6 invariants, read from the new module directly: the closed field
  allowlist shared with `sqlmap._attestable_entry`, harvesting before sanitizing, linear
  regexes, constant-time dedup and the single walk of nested containers.

Owner: `src/base_harness/tools/har_sanitize.py`. Expected values come from the contract
comments in that module and from the cases already pinned in the characterization suite.
"""

from __future__ import annotations

import ast
import subprocess
import sys
import time
from pathlib import Path

import pytest

from base_harness.tools import har_sanitize
from base_harness.tools.builtin.sqli import sqlmap as sqlmap_module

HAR_SANITIZE = "base_harness.tools.har_sanitize"


def _top_level_names(module: object) -> set[str]:
    """Names a module's own source defines at top level (not the ones it imports)."""
    found: set[str] = set()
    for node in ast.parse(Path(module.__file__).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            found.add(node.target.id)
    return found


def _imported_from_har_sanitize(module: object) -> set[str]:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    return {
        alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == HAR_SANITIZE
        for alias in node.names
    }


DEFINED = _top_level_names(har_sanitize) - {"__all__"}
INTERNAL = DEFINED - set(har_sanitize.__all__)


# --- boundary -------------------------------------------------------------------------------


def test_har_sanitize_loads_without_the_sqlmap_tool() -> None:
    # In a fresh interpreter: this process has already imported sqlmap.py.
    script = (
        "import sys\n"
        f"import {HAR_SANITIZE}\n"
        "print(sorted(m for m in sys.modules if m.startswith('base_harness.tools.builtin')))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=60,
    )
    assert done.stdout.strip() == "[]"


def test_all_is_exactly_what_sqlmap_imports() -> None:
    assert len(har_sanitize.__all__) == len(set(har_sanitize.__all__))
    assert set(har_sanitize.__all__) <= DEFINED
    assert _imported_from_har_sanitize(sqlmap_module) == set(har_sanitize.__all__)


def test_no_definition_lives_in_both_modules() -> None:
    assert _top_level_names(sqlmap_module) & DEFINED == set()


def test_internal_names_are_not_reachable_through_sqlmap() -> None:
    # The allowed side of this pair is test_reexport_is_the_same_object.
    assert INTERNAL, "the module keeps helpers of its own"
    assert {"_list_frames", "_line_secrets", "_typed_body_member"} <= INTERNAL
    assert sorted(name for name in INTERNAL if hasattr(sqlmap_module, name)) == []


@pytest.mark.parametrize("name", har_sanitize.__all__)
def test_reexport_is_the_same_object(name: str) -> None:
    assert getattr(sqlmap_module, name) is getattr(har_sanitize, name)


# --- closed HAR 1.2 allowlist, shared with the attestation ----------------------------------

TOKEN = "tok-9f8e7d6c5b4a"


def _entry(headers: list[object], *, content: dict | None = None) -> dict:
    return {
        "startedDateTime": "2026-12-01T00:00:00Z", "time": 2,
        "request": {"method": "GET", "url": "http://127.0.0.1:9/a", "httpVersion": "HTTP/1.1",
                    "headers": headers, "cookies": []},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                     "headers": [], "cookies": [],
                     "content": {"text": "ok"} if content is None else content},
    }


def test_closed_field_is_attested_and_kept_whole() -> None:
    header = {"name": "Accept", "value": "*/*", "comment": "c"}
    entry = _entry([dict(header)])
    assert har_sanitize._is_valid_har_field(header, "headers") is True
    assert sqlmap_module._attestable_entry(entry) is True
    saved = har_sanitize._sanitize_har({"log": {"entries": [entry]}}, [])["log"]["entries"][0]
    assert saved["request"]["headers"] == [header]
    assert saved["response"]["content"] == {"text": "ok"}


def test_unclosed_field_is_unattested_harvested_then_dropped_and_its_response_withheld() -> None:
    header = {"name": "Accept", "value": "*/*", "sid": TOKEN}
    entry = _entry([dict(header)], content={"text": f"echo {TOKEN}"})
    assert har_sanitize._is_valid_har_field(header, "headers") is False
    assert sqlmap_module._attestable_entry(entry) is False
    # Harvest first: the sanitizer drops the item, so its value is unreadable afterwards.
    dropped = har_sanitize._section_dropped_items(entry["request"], request=True)
    harvested = [
        secret
        for field in dropped.values()
        for item in field.items
        for secret in har_sanitize._dropped_leaf_secrets(
            item, whole=field.whole, metadata=field.metadata)
    ]
    assert TOKEN in harvested
    saved = har_sanitize._sanitize_har({"log": {"entries": [entry]}}, harvested)
    saved_entry = saved["log"]["entries"][0]
    assert saved_entry["request"]["headers"] == []
    assert saved_entry["response"]["content"] == {"text": har_sanitize._MASK, "truncated": True}
    assert TOKEN not in repr(saved)
    assert har_sanitize._section_dropped_items(saved_entry["request"], request=True) == {}


@pytest.mark.parametrize(("kind", "member", "value", "extra"), [
    ("postData", "mimeType", "text/plain", False),
    ("postData", "mimeType", {"Authorization": f"Bearer {TOKEN}"}, True),
    ("postData", "sid", TOKEN, True),
    ("content", "size", 2, False),
    ("content", "size", True, True),
    ("content", "compression", {"sid": TOKEN}, True),
    ("content", "encoding", "base64", False),
    ("content", "encoding", "gzip", True),
    ("content", "truncated", True, False),
    ("content", "truncated", TOKEN, True),
])
def test_body_members_are_closed_by_name_and_type(
    kind: str, member: str, value: object, extra: bool,
) -> None:
    body = {"text": "ok", member: value}
    assert har_sanitize._extra_body_members(body, kind) == ({member: value} if extra else {})


# --- leaf harvest across authentication schemes ---------------------------------------------


@pytest.mark.parametrize("scheme", ["Basic", "Bearer", "Token", "ApiKey", "Negotiate", "NTLM"])
def test_scheme_credential_is_harvested_apart_from_its_scheme(scheme: str) -> None:
    found = har_sanitize._dropped_leaf_secrets({"Authorization": [f"{scheme} {TOKEN}"]}, whole=True)
    assert found == [TOKEN, f"{scheme} {TOKEN}"]


def test_metadata_benign_headers_and_labels_are_not_harvested() -> None:
    harvest = har_sanitize._dropped_leaf_secrets
    assert harvest({"Host": "127.0.0.1:9"}, whole=True) == []
    assert harvest([{"name": "Host", "value": "127.0.0.1:9"}], whole=False) == []
    cookie = {"name": "sid", "value": TOKEN, "domain": "127.0.0.1", "path": "/account"}
    assert harvest(cookie, whole=False) == [TOKEN]


# --- linear cost on hostile input -----------------------------------------------------------


def test_text_pair_is_linear_on_a_64_kb_run_without_equals() -> None:
    leaf = "a" * (64 << 10)
    started = time.perf_counter()
    assert list(har_sanitize._TEXT_PAIR.finditer(leaf)) == []
    assert time.perf_counter() - started < 0.5
    assert [m.groups() for m in har_sanitize._TEXT_PAIR.finditer("ab cd=ef")] == [("cd", "ef")]


def test_header_line_is_linear_on_a_64_kb_whitespace_run() -> None:
    line = "X-Trace: a" + " " * (64 << 10) + "b"
    started = time.perf_counter()
    match = har_sanitize._HEADER_LINE.fullmatch(line)
    assert time.perf_counter() - started < 0.5
    assert match is not None
    assert har_sanitize._header_line_value(match) == "a" + " " * (64 << 10) + "b"


def test_pair_values_dedup_is_not_quadratic_on_512_kb() -> None:
    values = [f"v{index:09d}" for index in range((512 << 10) // 14)]
    leaf = "&".join(f"k{index}={value}" for index, value in enumerate(values))
    assert len(leaf) >= 512 << 10
    started = time.perf_counter()
    found = har_sanitize._dropped_leaf_secrets([leaf], whole=False)
    assert time.perf_counter() - started < 1.0
    assert found == values


@pytest.mark.parametrize("with_dict", [False, True])
def test_nested_containers_are_walked_once_at_depth_900(with_dict: bool) -> None:
    node: object = TOKEN
    for _ in range(900):
        node = {"k": ["a", node]} if with_dict else ["a", node]
    payload: object = node if with_dict else {"k": node}
    started = time.perf_counter()
    found = har_sanitize._dropped_leaf_secrets(payload, whole=True)
    assert time.perf_counter() - started < 0.5
    assert TOKEN in found
