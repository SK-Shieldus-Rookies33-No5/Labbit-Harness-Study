import io
import json
import sys

import pytest

from base_harness.review_approvals import main


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize(
    ("stream", "expected"),
    [
        (Terminal("y\n"), 0),
        (Terminal("n\n"), 1),
        (Terminal("\n"), 1),
        (Terminal(""), 1),
        (io.StringIO("y\n"), 1),
    ],
)
def test_review_decision(tmp_path, monkeypatch, capsys, stream, expected):
    draft = tmp_path / "draft.json"
    request = {
        "approval_ref": "review-1",
        "tool": "save_note",
        "method": "",
        "url": "",
        "note": "note\x1b[2J",
    }
    original = json.dumps([request])
    draft.write_text(original)
    monkeypatch.setattr(sys, "stdin", stream)
    assert main([str(draft)]) == expected
    captured = capsys.readouterr()
    receipt = json.loads(captured.out)
    assert receipt["decision"] == ("approved" if expected == 0 else "denied")
    assert receipt["reviewed_requests"][0]["tool"] == "save_note"
    assert "\x1b" not in captured.err
    assert draft.read_text() == original


@pytest.mark.parametrize("invalid", [{"approval_ref": "  "}, {"expires_at": None}])
def test_review_rejects_invalid_file_before_prompt(tmp_path, monkeypatch, capsys, invalid):
    draft = tmp_path / "draft.json"
    original = json.dumps(
        [{"approval_ref": "review-1", "tool": "save_note", "method": "", "url": "", **invalid}]
    )
    draft.write_text(original)
    terminal = Terminal("y\n")
    monkeypatch.setattr(sys, "stdin", terminal)

    assert main([str(draft)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert next(iter(invalid)) in captured.err
    assert terminal.tell() == 0
    assert draft.read_text() == original
