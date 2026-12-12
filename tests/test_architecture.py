"""README의 의존 규칙을 강제한다. 모듈이 서로를 import하면 여기서 실패한다."""

import ast
import os
import subprocess
import sys
from importlib.util import resolve_name
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src" / "base_harness"
SHARED = {
    "types",
    "protocols",
    "errors",
    "config",
    "redaction",
    "prompts",
    "deadline",
    "worker_profiles",
    "text_tools",
    "original_receipts",
    "settlement",
    "run_db",
    "public_result_codec",
    "sqlite_snapshot",
    "traffic_schema",
    "publication_fields",
    "revision_json",
    "json_pairs",
    "capture_generation",
    "documents",
    "auth_contract",
    "xss_workflow",
    "xss_browser_evidence",
    "xss_png_fixture",
    "context_compaction",
    "contracts",
    "checklist_pdf",
    "pdf_process",
    "judge",
    "check_families",
    "verdict_tiers",
    "intent_context",
    "retry_requests",
}
MODULES = [
    "model",
    "tools",
    "policy",
    "audit",
    "report",
    "loop",
    "safety",
    "planner",
    "engine",
    "traffic",
    "server",
]


def _internal_imports(path: Path) -> set[str]:
    """파일이 import하는 base_harness 최상위 하위 모듈 이름."""
    package = ".".join(("base_harness", *path.relative_to(SRC).parent.parts))
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom):
            target = resolve_name("." * node.level + (node.module or ""), package)
            targets = (
                [f"{target}.{alias.name}" for alias in node.names]
                if target == "base_harness" else [target]
            )
        elif isinstance(node, ast.Import):
            targets = [alias.name for alias in node.names]
        else:
            continue
        for target in targets:
            parts = target.split(".")
            if parts[0] == "base_harness" and len(parts) > 1:
                found.add(parts[1])
    return found


@pytest.mark.parametrize("module", MODULES)
def test_module_depends_only_on_shared_contracts(module):
    for path in (SRC / module).rglob("*.py"):
        allowed = {module, "engine"} if module == "server" else {module}
        illegal = _internal_imports(path) - SHARED - allowed
        assert not illegal, f"{path.relative_to(SRC)} imports {sorted(illegal)}"


@pytest.mark.parametrize("name", sorted(SHARED))
def test_shared_contracts_do_not_depend_on_modules(name):
    allowed = SHARED
    if name == "public_result_codec":
        allowed = {"types", "verdict_tiers", "supersession"}
    assert _internal_imports(SRC / f"{name}.py") <= allowed


def test_public_run_storage_does_not_import_approval_implementation():
    imports = _internal_imports(SRC / "run_db.py")
    assert not {name for name in imports if name.startswith("approval_")}


def test_sqlite_snapshot_dependency_points_to_shared_helper():
    for path in (SRC / "run_db.py", SRC / "traffic" / "store.py"):
        assert "sqlite_snapshot" in _internal_imports(path)
    assert _internal_imports(SRC / "sqlite_snapshot.py") <= {"errors"}


def test_only_config_reads_environment():
    offenders = [
        str(path.relative_to(SRC))
        for path in SRC.rglob("*.py")
        if path.name != "config.py" and "os.environ" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_types_import_does_not_pull_config():
    code = (
        "import sys, base_harness.types; "
        "assert 'base_harness.config' not in sys.modules, 'types imported config'"
    )
    env = {**os.environ, "PYTHONPATH": str(SRC.parent), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
