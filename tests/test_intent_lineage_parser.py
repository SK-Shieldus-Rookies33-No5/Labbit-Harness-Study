"""Wave 3 enabling commit: the `context_mode` branch of both input parsers (RFC v6 section 8).

Row INT-2 of section 10. Contract owners: `run_plan.py` (experiment JSON `budgets.context_mode`
and `ExperimentConfig.to_dict`) and `server/api.py` (HTTP `constraints`). Accepted values are
exactly the enum strings `"legacy"` and `"intent_lineage"` (`type(v) is str and v in
CONTEXT_MODES`); anything else is rejected with a fixed message that never echoes the value. A
default plan omits the key on export, so existing serializations are unchanged; a lineage plan
exports it and round-trips. Expected values are written here from section 8.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.errors import EngineError
from base_harness.run_plan import ExperimentError, load_experiment
from base_harness.server import LocalRunServer, api
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODES,
    RunConstraints,
    to_jsonable,
)

LINEAGE = CONTEXT_MODE_INTENT_LINEAGE
SENTINEL = "modeSENTINEL4471"
MESSAGE = "context_mode must be one of legacy, intent_lineage"
INVALID = (None, 0, 1, 1.5, True, False, "unknown", SENTINEL, "", "LEGACY", " legacy",
           "intent_lineage\n", ["legacy"], {"mode": "legacy"})
PLAN = {
    "schema_version": "experiment-1", "name": "parser", "objective": "Audit {base_url}/",
    "target": {"base_url": "http://127.0.0.1:9/", "allowed_hosts": ["127.0.0.1:9"]},
    "budgets": {"max_rounds": 3, "max_intents_per_round": 1, "max_concurrency": 1},
    "provider_file": "prov/p.json", "output": {"dir": "out"},
}


def test_the_enum_is_the_two_modes_of_section_8():
    assert CONTEXT_MODES == (CONTEXT_MODE_LEGACY, LINEAGE) == ("legacy", "intent_lineage")


# --------------------------------------------------------------------------- HTTP constraints


@pytest.mark.parametrize("value", CONTEXT_MODES)
def test_http_constraints_accept_each_mode(value):
    parsed = api._parse_constraints({"context_mode": value, "max_rounds": 2})
    assert parsed.context_mode == value and parsed.max_rounds == 2
    serialized = to_jsonable(parsed)
    # The default is omitted from serialized constraints; the opt-in value is published.
    assert serialized.get("context_mode") == (LINEAGE if value == LINEAGE else None)


def test_http_constraints_default_is_legacy_and_unchanged():
    assert api._parse_constraints(None) == RunConstraints()
    assert api._parse_constraints({}) == RunConstraints()
    assert "context_mode" not in to_jsonable(api._parse_constraints({}))


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_http_constraints_reject_other_values_without_echo(value):
    with pytest.raises(api._HttpApiError) as caught:
        api._parse_constraints({"context_mode": value})
    error = caught.value
    assert (error.status, error.code, str(error)) == (400, "invalid_constraints", MESSAGE)
    assert SENTINEL not in str(error)


def test_http_start_run_carries_the_mode_in_both_request_forms():
    for payload in (
        {"objective": "o", "constraints": {"context_mode": LINEAGE}},
        {"spec": {"objective": "o", "constraints": {"context_mode": LINEAGE}}},
    ):
        spec, _run_id, _background = api._parse_start_run(payload)
        assert spec.constraints.context_mode == LINEAGE
    spec, _, _ = api._parse_start_run({"objective": "o"})
    assert spec.constraints.context_mode == CONTEXT_MODE_LEGACY


class _CapturingManager:
    """Records the spec the server would start; starting itself is refused."""

    def __init__(self) -> None:
        self.specs: list[Any] = []

    def start_run(self, spec, *, run_id=None, out_dir=None, background=False):
        self.specs.append(spec)
        raise EngineError("start refused by the test manager")

    def shutdown(self, *, wait=True):
        return None

    def _unused(self, *args, **kwargs):
        raise AssertionError("not used")

    list_runs = get_snapshot = cancel_run = get_events = get_state = _unused
    get_result = get_artifacts = search_traffic = update_report = _unused
    revalidate_run = export_run = _unused


def test_http_server_round_trip_accepts_the_mode_and_rejects_without_echo():
    manager = _CapturingManager()
    with (
        LocalRunServer(manager) as server,  # type: ignore[arg-type]
        httpx.Client(base_url=server.url, trust_env=False, timeout=5.0) as client,
    ):
        client.post("/runs", json={"objective": "o", "constraints": {"context_mode": LINEAGE}})
        assert [spec.constraints.context_mode for spec in manager.specs] == [LINEAGE]
        bad = client.post(
            "/runs", json={"objective": "o", "constraints": {"context_mode": SENTINEL}})
        assert bad.status_code == 400
        error = bad.json()["error"]
        assert error["code"] == "invalid_constraints" and error["message"] == MESSAGE
        assert SENTINEL not in bad.text
        assert len(manager.specs) == 1   # the rejected request started nothing


# --------------------------------------------------------------------------- run plan JSON


def _write(tmp_path: Path, name: str, data: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def test_run_plan_default_omits_the_key_and_round_trips(tmp_path):
    cfg = load_experiment(_write(tmp_path, "default.json", PLAN))
    assert cfg.constraints.context_mode == CONTEXT_MODE_LEGACY
    doc = cfg.to_dict()
    assert "context_mode" not in doc["budgets"]
    assert load_experiment(_write(tmp_path, "export.json", doc)).to_dict() == doc


@pytest.mark.parametrize("value", CONTEXT_MODES)
def test_run_plan_accepts_each_mode_and_round_trips(tmp_path, value):
    data = copy.deepcopy(PLAN)
    data["budgets"]["context_mode"] = value
    cfg = load_experiment(_write(tmp_path, "mode.json", data))
    assert cfg.constraints.context_mode == value
    doc = cfg.to_dict()
    if value == LINEAGE:
        assert doc["budgets"]["context_mode"] == LINEAGE
    else:
        # An explicit legacy value exports exactly like a plan that never named the key.
        assert "context_mode" not in doc["budgets"]
        assert doc == load_experiment(_write(tmp_path, "plain.json", PLAN)).to_dict()
    again = load_experiment(_write(tmp_path, "export.json", doc))
    assert again.constraints.context_mode == value and again.to_dict() == doc


@pytest.mark.parametrize("value", INVALID, ids=repr)
def test_run_plan_rejects_other_values_without_echo(tmp_path, value):
    data = copy.deepcopy(PLAN)
    data["budgets"]["context_mode"] = value
    path = _write(tmp_path, "bad.json", data)
    with pytest.raises(ExperimentError) as caught:
        load_experiment(path)
    assert str(caught.value) == f"{path}: $.budgets.context_mode: must be one of legacy, intent_lineage"  # noqa: E501
    assert SENTINEL not in str(caught.value)


def test_run_plan_still_rejects_other_unknown_budget_keys(tmp_path):
    data = copy.deepcopy(PLAN)
    data["budgets"]["zz_unknown_key"] = "legacy"
    with pytest.raises(ExperimentError, match="unknown field"):
        load_experiment(_write(tmp_path, "unknown.json", data))
