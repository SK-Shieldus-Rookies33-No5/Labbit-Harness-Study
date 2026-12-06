"""`private_tools.pentest_oracle» and `llm_admission» of an experiment, and the checks before a
run starts.

Contract owner: run_plan.py (design 9). The values come from the experiment JSON and two
command-line options only. If this breaks, an operator's run starts an interpreter that was
not written in the experiment, or publishes LLM-only findings under a rule nobody chose.
Expected values are the table of design 9.1. Each refusal sits beside the accepted declaration
it differs from by one field. `check» must start no process; the version probe before a run is
exercised with real child processes (shell scripts standing in for the interpreter).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from oracle_support import fake_interpreter, install_oracle_profile

from base_harness import run_plan as exp
from base_harness.config import Approval, PentestOracleSettings
from base_harness.run_plan import (
    CONFIG_ERROR_EXIT,
    ExperimentError,
    PrivateOracleConfig,
    load_experiment,
    require_oracle_profile,
    require_ptai_install,
    run_experiment,
)
from base_harness.tools.builtin.oracle.catalog import kinds_for_bundles, replay_count
from base_harness.tools.builtin.oracle.runner_process import (
    VERSION_PROBE,
    installed_ptai_version,
)
from tests.test_experiment import mutated, write

ORIGIN = "http://127.0.0.1:9"
BUNDLES = ["sqli", "xss", "redirect", "injection"]
REQUIRED = ("LLM_ADMISSION", "BASE_HARNESS_LLM_ADMISSION", "PENTEST_ORACLE_PYTHON",
            "BASE_HARNESS_PENTEST_ORACLE_PYTHON", "PTAI_PYTHON", "PTAI_VERSION")


def oracle(python: Any, /, **changes: Any) -> dict[str, Any]:
    declared = {"python": str(python), "ptai_version": "1.6.2",
                "approval_url": f"{ORIGIN}/app/*", "bundles": list(BUNDLES)}
    declared.update(changes)
    return {key: value for key, value in declared.items() if value is not ...}


def document(
    python: Any, /, *, admission: Any = "review_only", **changes: Any
) -> dict[str, Any]:
    data = mutated(private_tools={"pentest_oracle": oracle(python, **changes)})
    if admission is not ...:
        data["llm_admission"] = admission
    return data


@pytest.fixture
def python(tmp_path: Path) -> Path:
    return fake_interpreter(tmp_path)


def _needed(bundles: list[str], intensity: str) -> int:
    n = replay_count(intensity)
    return max(spec.max_requests(n) for spec in kinds_for_bundles(bundles)) + 1


# --------------------------------------------------------------------------- the declaration


def test_declaration_is_read_with_the_table_defaults_and_recorded(tmp_path, python) -> None:
    cfg = load_experiment(write(tmp_path, document(python)))
    assert cfg.private_oracle == PrivateOracleConfig(
        settings=PentestOracleSettings(
            python=str(python), ptai_version="1.6.2", bundles=tuple(BUNDLES),
            intensity="normal", max_requests=40, timeout_s=120.0,
        ),
        approval_url=f"{ORIGIN}/app/*", methods=("GET",), max_calls=5,
    )
    assert (cfg.llm_admission, cfg.llm_admission_declared) == ("review_only", "review_only")
    # One approval record per method, spent one tool call at a time (design 5.8).
    assert cfg.oracle_approvals() == (
        Approval("EXPERIMENT-ORACLE-GET", "pentest_oracle", "GET", f"{ORIGIN}/app/*", max_calls=5),
    )
    assert cfg.oracle_settings() == cfg.private_oracle.settings
    recorded = cfg.to_dict()
    assert recorded["llm_admission"] == "review_only"
    assert recorded["private_tools"] == {"pentest_oracle": {
        "python": str(python), "ptai_version": "1.6.2", "approval_url": f"{ORIGIN}/app/*",
        "methods": ["GET"], "bundles": BUNDLES, "intensity": "normal", "max_requests": 40,
        "timeout_s": 120.0, "max_calls": 5,
    }}


def test_stated_values_replace_the_defaults(tmp_path, python) -> None:
    cfg = load_experiment(write(tmp_path, document(
        python, bundles=["xss"], methods=["GET"], intensity="safe", max_requests=100,
        timeout_s=600, max_calls=50, admission="admit",
    )))
    settings = cfg.private_oracle.settings
    assert (settings.bundles, settings.intensity, settings.max_requests, settings.timeout_s) == (
        ("xss",), "safe", 100, 600.0)
    assert (cfg.private_oracle.max_calls, cfg.llm_admission) == (50, "admit")
    high = load_experiment(write(tmp_path, document(python, max_calls=500)))
    assert high.private_oracle.max_calls == 500
    low = load_experiment(write(tmp_path, document(python, timeout_s=10, max_calls=1)))
    assert (low.private_oracle.settings.timeout_s, low.private_oracle.max_calls) == (10.0, 1)


@pytest.mark.parametrize("methods", [["GET"], ["POST"], ["GET", "POST"], ["POST", "GET"]])
def test_methods_are_a_unique_subset_of_get_and_post_with_one_approval_each(
    tmp_path, python, methods
) -> None:
    """Contract: run_plan._load_private_oracle and oracle_approvals. If it breaks, a run is
    refused a POST oracle it declared, or holds an approval for a method it did not."""
    cfg = load_experiment(write(tmp_path, document(python, methods=methods, max_calls=3)))
    assert cfg.private_oracle.methods == tuple(methods)
    assert cfg.oracle_approvals() == tuple(
        Approval(f"EXPERIMENT-ORACLE-{method}", "pentest_oracle", method, f"{ORIGIN}/app/*",
                 max_calls=3)
        for method in methods
    )
    assert cfg.to_dict()["private_tools"]["pentest_oracle"]["methods"] == methods


def _not_executable(tmp_path: Path) -> str:
    path = tmp_path / "plain"
    path.write_text("x", encoding="utf-8")
    path.chmod(0o644)
    return str(path)


@pytest.mark.parametrize(("changes", "where", "why"), [
    ({"python": "python3"}, "python", "absolute path"),              # no PATH lookup
    ({"python": "bin/python"}, "python", "absolute path"),
    ({"python": "~/venv/bin/python"}, "python", "absolute path"),    # no ~ expansion
    ({"python": "/opt/$VENV/bin/python"}, "python", "absolute path"),  # no variable expansion
    ({"python": "/nonexistent/ptai/bin/python"}, "python", "existing executable"),
    ({"python": "DIR"}, "python", "existing executable"),
    ({"python": "PLAIN"}, "python", "existing executable"),
    ({"python": ...}, "pentest_oracle", "missing required field"),
    ({"python": 7}, "python", "must be a string"),
    ({"ptai_version": "1.6.3"}, "ptai_version", "not the pinned"),
    ({"ptai_version": ...}, "pentest_oracle", "missing required field"),
    ({"approval_url": "http://127.0.0.1:10/app/*"}, "approval_url", "target origin"),
    ({"approval_url": f"{ORIGIN}/app/*?x=1"}, "approval_url", "target origin"),
    ({"approval_url": "https://127.0.0.1:9/app/*"}, "approval_url", "target origin"),
    ({"approval_url": ...}, "pentest_oracle", "missing required field"),
    ({"bundles": []}, "bundles", ""),
    ({"bundles": ["sqli", "sqli"]}, "bundles", "without duplicates"),
    ({"bundles": ["sqli", "rce"]}, "bundles", "unknown oracle bundle"),
    ({"bundles": ...}, "pentest_oracle", "missing required field"),
    ({"methods": ["PUT"]}, "methods", "only unique GET and POST"),
    ({"methods": ["GET", "PUT"]}, "methods", "only unique GET and POST"),
    ({"methods": ["GET", "GET"]}, "methods", "only unique GET and POST"),
    ({"methods": ["POST", "GET", "POST"]}, "methods", "only unique GET and POST"),
    ({"methods": ["get"]}, "methods", "only unique GET and POST"),
    ({"methods": []}, "methods", "array of 1..50 strings"),
    ({"methods": "POST"}, "methods", "array of 1..50 strings"),
    ({"intensity": "aggressive"}, "intensity", "safe"),
    ({"max_requests": 0}, "max_requests", "out of range"),
    ({"max_requests": 101}, "max_requests", "out of range"),
    ({"max_requests": True}, "max_requests", "integer"),
    ({"timeout_s": 9}, "timeout_s", "out of range"),
    ({"timeout_s": 601}, "timeout_s", "out of range"),
    ({"max_calls": 0}, "max_calls", "out of range"),
    ({"runner": "/tmp/r.py"}, "pentest_oracle", "unknown field"),    # the runner is not a setting
    ({"executable": "/usr/bin/ptai"}, "pentest_oracle", "unknown field"),
])
def test_one_wrong_field_is_refused(tmp_path, python, changes, where, why) -> None:
    replacements = {"DIR": str(tmp_path), "PLAIN": _not_executable(tmp_path)}
    changes = {k: replacements.get(v, v) if isinstance(v, str) else v for k, v in changes.items()}
    with pytest.raises(ExperimentError) as caught:
        load_experiment(write(tmp_path, document(python, **changes)))
    message = str(caught.value)
    assert "private_tools.pentest_oracle" in message and where in message and why in message


@pytest.mark.parametrize(("bundles", "intensity"), [
    (BUNDLES, "normal"), (BUNDLES, "safe"), (["xss"], "normal"), (["redirect"], "safe"),
])
def test_request_budget_must_fit_a_run_without_a_signal(
    tmp_path, python, bundles, intensity
) -> None:
    """The largest enabled kind at that intensity, plus the baseline replay (design 9.1)."""
    needed = _needed(bundles, intensity)
    fits = document(python, bundles=bundles, intensity=intensity, max_requests=needed)
    assert load_experiment(write(tmp_path, fits)).private_oracle.settings.max_requests == needed
    short = document(python, bundles=bundles, intensity=intensity, max_requests=needed - 1)
    with pytest.raises(ExperimentError, match=rf"max_requests.*less than the {needed} requests"):
        load_experiment(write(tmp_path, short))


def test_private_tools_takes_either_tool_or_both_and_nothing_else(tmp_path, python) -> None:
    (tmp_path / "sqlmap.py").write_text("# fixture\n", encoding="utf-8")
    scan = {"executable": "sqlmap.py", "approval_url": f"{ORIGIN}/*", "methods": ["GET"]}
    only_scan = load_experiment(write(tmp_path, mutated(private_tools={"sqlmap_sqli_scan": scan})))
    assert only_scan.private_sqlmap is not None and only_scan.private_oracle is None
    both = document(python)
    both["private_tools"]["sqlmap_sqli_scan"] = scan
    cfg = load_experiment(write(tmp_path, both))
    assert cfg.private_sqlmap is not None and cfg.private_oracle is not None
    assert set(cfg.to_dict()["private_tools"]) == {"sqlmap_sqli_scan", "pentest_oracle"}
    with pytest.raises(ExperimentError, match="must declare sqlmap_sqli_scan or pentest_oracle"):
        load_experiment(write(tmp_path, mutated(private_tools={})))
    with pytest.raises(ExperimentError, match="unknown field"):
        load_experiment(write(tmp_path, mutated(private_tools={"nmap": {}})))


def test_coverage_checks_stay_allowed_beside_the_oracle(tmp_path, python) -> None:
    """The ban on coverage_checks is sqlmap's; oracle traffic goes through the recorded send
    path (design 9.1)."""
    data = document(python)
    data["coverage_checks"] = {"bola": {"methods": ["GET"]}}
    assert load_experiment(write(tmp_path, data)).private_oracle is not None


# --------------------------------------------------------------------------- llm_admission


def test_llm_admission_must_be_stated_beside_the_oracle(tmp_path, python) -> None:
    with pytest.raises(ExperimentError, match=r"\$\.llm_admission: llm_admission_required"):
        load_experiment(write(tmp_path, document(python, admission=...)))
    for mode in ("admit", "review_only"):
        cfg = load_experiment(write(tmp_path, document(python, admission=mode)))
        assert cfg.llm_admission == mode
    for wrong in ("strict", "", None, True):
        with pytest.raises(ExperimentError, match=r"\$\.llm_admission"):
            load_experiment(write(tmp_path, document(python, admission=wrong)))


def test_without_the_oracle_the_default_is_admit_and_nothing_new_is_recorded(tmp_path) -> None:
    plain = load_experiment(write(tmp_path, mutated()))
    assert (plain.llm_admission, plain.llm_admission_declared) == ("admit", None)
    assert "llm_admission" not in plain.to_dict() and "private_tools" not in plain.to_dict()
    assert plain.oracle_approvals() == () and plain.oracle_settings() is None
    stated = load_experiment(write(tmp_path, mutated(llm_admission="review_only")))
    assert stated.llm_admission == "review_only"
    assert stated.to_dict()["llm_admission"] == "review_only"


def test_environment_variables_change_nothing(tmp_path, python, monkeypatch) -> None:
    for name in REQUIRED:
        monkeypatch.setenv(name, "review_only" if "ADMISSION" in name else str(python))
    with pytest.raises(ExperimentError, match="llm_admission_required"):
        load_experiment(write(tmp_path, document(python, admission=...)))
    with pytest.raises(ExperimentError, match="missing required field"):
        load_experiment(write(tmp_path, document(python, python=...)))
    monkeypatch.setenv("PTAI_VERSION", "1.6.3")
    monkeypatch.setenv("LLM_ADMISSION", "admit")
    cfg = load_experiment(write(tmp_path, document(python)))
    assert (cfg.llm_admission, cfg.private_oracle.settings.ptai_version) == ("review_only", "1.6.2")


# --------------------------------------------------------------------------- profiles


def test_a_profile_selection_must_include_the_oracle_profile(tmp_path, python) -> None:
    with pytest.raises(ExperimentError, match="must include pentest_oracle because "
                                              "private_tools.pentest_oracle is declared"):
        load_experiment(write(tmp_path, {**document(python), "worker_profiles": ["general"]}))
    chosen = {**document(python), "worker_profiles": ["general", "pentest_oracle"]}
    cfg = load_experiment(write(tmp_path, chosen))
    assert cfg.oracle_settings() is not None and len(cfg.oracle_approvals()) == 1


def test_the_oracle_profile_must_be_installed(tmp_path, python, monkeypatch) -> None:
    cfg = load_experiment(write(tmp_path, document(python)))
    install_oracle_profile(tmp_path / "without", monkeypatch, present=False)
    with pytest.raises(ExperimentError, match="worker profile pentest_oracle is not installed"):
        require_oracle_profile(cfg)
    assert exp.main(["check", str(tmp_path / "exp.json")]) == CONFIG_ERROR_EXIT
    install_oracle_profile(tmp_path / "with", monkeypatch)
    require_oracle_profile(cfg)
    require_oracle_profile(load_experiment(write(tmp_path, mutated(), "plain.json")))


# --------------------------------------------------------------------------- run-plan check


def test_check_prints_the_effective_declaration_and_starts_no_process(
    tmp_path, monkeypatch, capsys
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    started = tmp_path / "started"
    python = fake_interpreter(tmp_path, probe=f'echo x > "{started}"; echo 1.6.2')
    path = write(tmp_path, document(python))
    assert exp.main(["check", str(path)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["llm_admission"] == "review_only"
    assert printed["private_tools"]["pentest_oracle"]["python"] == str(python)
    assert not started.exists()
    # Paired: the probe before a run does start that interpreter.
    require_ptai_install(load_experiment(path))
    assert started.exists()


def test_check_refuses_a_declaration_without_llm_admission(tmp_path, python, capsys) -> None:
    path = write(tmp_path, document(python, admission=...))
    assert exp.main(["check", str(path)]) == CONFIG_ERROR_EXIT
    captured = capsys.readouterr()
    assert "llm_admission_required" in captured.err and captured.out == ""


def test_command_line_options_take_precedence_over_the_json(
    tmp_path, python, monkeypatch, capsys
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    other = fake_interpreter(tmp_path, name="python-other")
    path = write(tmp_path, document(python, admission="admit"))
    assert exp.main(["check", str(path), "--llm-admission", "review_only",
                     "--pentest-oracle-python", str(other)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["llm_admission"] == "review_only"
    assert printed["private_tools"]["pentest_oracle"]["python"] == str(other)
    # The option alone satisfies the requirement to state the mode.
    unstated = write(tmp_path, document(python, admission=...), "unstated.json")
    assert exp.main(["check", str(unstated), "--llm-admission", "admit"]) == 0
    assert json.loads(capsys.readouterr().out)["llm_admission"] == "admit"
    # The same rules apply to the option's value.
    assert exp.main(["check", str(path), "--pentest-oracle-python", "python3"]) == CONFIG_ERROR_EXIT
    assert "--pentest-oracle-python" in capsys.readouterr().err
    plain = write(tmp_path, mutated(), "plain.json")
    assert exp.main(
        ["check", str(plain), "--pentest-oracle-python", str(other)]) == CONFIG_ERROR_EXIT
    assert "requires private_tools.pentest_oracle" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        exp.main(["check", str(path), "--llm-admission", "strict"])


# --------------------------------------------------------------------------- before a run


def test_version_probe_runs_the_configured_interpreter_isolated(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOST_ONLY_SECRET", "host-secret-value")
    seen = tmp_path / "seen"
    python = fake_interpreter(
        tmp_path, probe=f'{{ echo "$@"; env; pwd; }} > "{seen}"; echo 1.6.2')
    assert installed_ptai_version(str(python)) == ("1.6.2", "")
    text = seen.read_text("utf-8")
    assert text.splitlines()[0] == f"-I -c {VERSION_PROBE}"
    assert "host-secret-value" not in text and "PTAI_INSTALL_ID=000000000000" in text
    # A real interpreter without ptai is a problem, not a version.
    assert installed_ptai_version(sys.executable)[0] == ""


@pytest.mark.parametrize(("probe", "problem"), [
    ("echo 1.6.1", "has ptai '1.6.1', not '1.6.2'"),
    ("exit 3", "exit code 3"),
    ("echo", "unreadable version output"),
])
def test_a_run_does_not_start_when_the_interpreter_lacks_the_pinned_ptai(
    tmp_path, monkeypatch, probe, problem
) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    cfg = load_experiment(write(tmp_path, document(fake_interpreter(tmp_path, probe=probe))))
    with pytest.raises(ExperimentError, match=problem):
        require_ptai_install(cfg)

    class Model:
        calls = 0

        def complete(self, messages, tools):
            Model.calls += 1
            raise AssertionError("no model call is expected")

    out = tmp_path / "runs"
    with pytest.raises(ExperimentError, match=problem):
        run_experiment(cfg, model=Model(), auto_approve_in_scope=True, out_dir=out,
                       capture_model_exchanges=False)
    assert Model.calls == 0 and not out.exists()


def test_a_probe_that_does_not_answer_is_stopped(tmp_path) -> None:
    python = fake_interpreter(tmp_path, probe="sleep 30")
    version, problem = installed_ptai_version(str(python), timeout_s=0.5)
    assert (version, problem) == ("", "no answer within 0.5s")
    assert installed_ptai_version(str(tmp_path / "missing"))[1].startswith(
        "interpreter could not be started")


def test_a_run_needs_the_oracle_approval(tmp_path, monkeypatch) -> None:
    install_oracle_profile(tmp_path, monkeypatch)
    started = tmp_path / "started"
    python = fake_interpreter(tmp_path, probe=f'echo x > "{started}"; echo 1.6.2')
    cfg = load_experiment(write(tmp_path, document(python)))
    asked: list[tuple[Approval, ...]] = []

    def refuse(approvals):
        asked.append(approvals)
        return False

    for reviewer in (None, refuse):
        with pytest.raises(ExperimentError, match="private pentest_oracle approval was not"):
            run_experiment(cfg, model=object(), permission_reviewer=reviewer,
                           out_dir=tmp_path / "runs", capture_model_exchanges=False)
    # The reviewer was shown exactly the records the run would hold; nothing was started.
    assert asked == [cfg.oracle_approvals()]
    assert not started.exists() and not (tmp_path / "runs").exists()


def test_a_post_oracle_is_refused_behind_the_bola_forward_proxy(tmp_path, monkeypatch) -> None:
    """Contract: run_plan.run_experiment. The forward proxy holds no approval for the oracle's
    POST requests, so each call would spend its pentest_oracle approval and be refused (reported
    as a target block) or spend an http_send approval mirrored to the proxy. Refused before any
    process, reviewer or directory; a GET-only oracle stays allowed past this check."""
    install_oracle_profile(tmp_path, monkeypatch)
    started = tmp_path / "started"
    python = fake_interpreter(tmp_path, probe=f'echo x > "{started}"; echo 1.6.2')
    review = tmp_path / "review"
    review.mkdir()
    asked: list[tuple[Approval, ...]] = []

    def refuse(approvals):
        asked.append(approvals)
        return False

    post = load_experiment(write(tmp_path, document(python, methods=["GET", "POST"])))
    with pytest.raises(ExperimentError, match="POST cannot run with --bola-use-http-proxy"):
        run_experiment(post, model=object(), permission_reviewer=refuse,
                       out_dir=tmp_path / "runs", capture_model_exchanges=False,
                       bola_use_http_proxy=True, bola_operator_review_dir=str(review))
    assert asked == [] and not started.exists() and not (tmp_path / "runs").exists()
    # The paired GET-only run passes this check and stops at the approval it was refused.
    get = load_experiment(write(tmp_path, document(python, methods=["GET"])))
    with pytest.raises(ExperimentError, match="private pentest_oracle approval was not"):
        run_experiment(get, model=object(), permission_reviewer=refuse,
                       out_dir=tmp_path / "runs", capture_model_exchanges=False,
                       bola_use_http_proxy=True, bola_operator_review_dir=str(review))
    assert asked == [get.oracle_approvals()]
