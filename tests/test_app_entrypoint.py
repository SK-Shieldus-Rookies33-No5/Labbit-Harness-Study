"""Root app.py delegates to the experiment runner without changing its arguments."""

import app


def test_app_defaults_to_run(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "run_plan_main", lambda args: calls.append(args) or 7)
    assert app.main(["experiments/bank-file-download.json", "--out-dir", "runs/bank"]) == 7
    assert calls == [["run", "experiments/bank-file-download.json", "--out-dir", "runs/bank"]]


def test_app_forwards_auto_approval_flag(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "run_plan_main", lambda args: calls.append(args) or 0)
    app.main(["experiments/bank-file-download.json", "--auto-approve-in-scope"])
    assert calls == [["run", "experiments/bank-file-download.json", "--auto-approve-in-scope"]]


def test_app_keeps_explicit_check_and_run(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "run_plan_main", lambda args: calls.append(args) or 0)
    assert app.main(["check", "experiments/bank-file-download.json"]) == 0
    assert app.main(["run", "experiments/bank-file-download.json"]) == 0
    assert calls == [
        ["check", "experiments/bank-file-download.json"],
        ["run", "experiments/bank-file-download.json"],
    ]
