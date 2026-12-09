"""Judge selection, round-robin order, wall-clock budget and accounting (judge_cli).

Contracts protected here (owner: judge_cli.run / _selected / main):
- the max_items cap spends only on packets that reach the model; empty and undecidable
  packets are always recorded without a request;
- model-reaching packets are judged round-robin across owner workers, so the cap and the
  deadline cut that order, not one worker's tail;
- every eligible packet is either assessed or listed in capped_item_ids, and the summary
  counts reason codes and linked model calls;
- incoherent limits are refused before any provider request.
"""

import hashlib
import json
import re
import time
from argparse import Namespace

import pytest
from test_judge import ANSWER, RUN, archive, cli_args, encoded, record
from test_private_model_exchanges import body, model, response

from base_harness import judge, judge_cli, judge_post_run
from base_harness.judge import JudgeCandidate, build_judge_packet, packet_reaches_model
from base_harness.model.exchanges import ExchangeCapture

ITEM = re.compile(r"w[a-z]/finding/\d+")


def make(worker, ordinal, *, fault=None, empty=False):
    """One packet of `worker`: decidable, chain-faulted (`fault`) or without entries."""
    tx = f"{worker}-{ordinal}"
    data = record() | {"run_id": RUN, "transaction_id": tx}
    if empty:
        data |= {"execution": {"error": "transport"}}
    stored = encoded(data)
    p = build_judge_packet(
        run_id=RUN,
        source_revision=0,
        owner_worker_run_id=worker,
        owner_intent_id=f"intent-{worker}",
        item_id=f"{worker}/finding/{ordinal}",
        check="denial",
        subject_summary="Expected denial",
        transactions=[JudgeCandidate(RUN, worker, f"intent-{worker}", tx, "tool", stored, stored)],
        omitted_reasons=[fault] if fault else [],
    )
    assert packet_reaches_model(p) == (not fault and not empty)
    assert bool(p.entries) == (not empty)
    return p


class _Clock:
    """time stand-in: the real monotonic clock plus a shift the test controls."""

    def __init__(self):
        self.shift = 0.0
        self.read = False

    def monotonic(self):
        self.read = True
        return time.monotonic() + self.shift

    def __getattr__(self, name):
        return getattr(time, name)


def judge_run(tmp_path, monkeypatch, packets, *extra, expire_after=None):
    """Run the real judge CLI over `packets`; returns (document, markdown, request item IDs)."""
    root, _, _ = archive(tmp_path)
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(judge_cli, "_packets", lambda *a: iter(packets))
    sent = []

    def handler(request):
        (item,) = set(ITEM.findall(request.content.decode()))
        sent.append(item)
        return response(body(json.dumps(ANSWER)))

    monkeypatch.setattr(judge_cli, "build_model_client", lambda *a, **k: model(handler))
    if expire_after is not None:
        clock, start = _Clock(), _Clock()
        monkeypatch.setattr(judge, "time", clock)
        # judge_cli reads the clock once, for the pass deadline; it shares the same shift.
        monkeypatch.setattr(judge_cli, "time", start)

        class Expiring(ExchangeCapture):
            """Moves the clock past the pass deadline once `expire_after` calls were linked."""

            linked = 0

            def check(self):
                super().check()
                # Only once the pass deadline is set (prepare() checks before that).
                if start.read and self.linked >= expire_after:
                    clock.shift = 10.0**7

            def finish_judge(self, *a, **k):
                result = super().finish_judge(*a, **k)
                self.linked += result is not None
                return result

        monkeypatch.setattr(judge_cli, "ExchangeCapture", Expiring)
    assert judge_cli.main(args + list(extra)) == 0
    document = json.loads((out / "judge_assessment.json").read_bytes())
    markdown = (out / "judge_assessment.md").read_bytes()
    # The Markdown stays the exact rendering of the JSON (judge_post_run compares bytes).
    assert markdown == judge_cli._markdown(document).encode()
    return document, markdown.decode(), sent


def codes(document):
    return {a["item_id"]: a["reason_code"] for a in document["assessments"]}


def accounted(document):
    """eligible == assessments + capped, every capped packet named, manifests line up."""
    summary = document["summary"]
    assert summary["eligible_items"] == len(document["assessments"]) + summary["capped_items"]
    assert len(document["capped_item_ids"]) == summary["capped_items"]
    assert [m["item_id"] for m in document["packet_manifests"]] == [
        a["item_id"] for a in document["assessments"]
    ]
    assert summary["model_calls"] == sum(
        a["exchange_call_id"] is not None for a in document["assessments"]
    )
    assert sum(summary["reason_codes"].values()) == len(document["assessments"])
    assert document["selection_policy"] == judge_cli.SELECTION_POLICY


# (a) The cap spends only on packets that reach the model.


def test_cap_counts_only_model_reaching_packets(tmp_path, monkeypatch):
    packets = [
        make("wa", 0, empty=True),
        make("wa", 1),
        make("wb", 0, fault="target_mismatch"),
        make("wb", 1),
        make("wc", 0, empty=True),
        make("wc", 1, fault="missing_anchor"),
        make("wc", 2),
    ]
    document, _, sent = judge_run(tmp_path, monkeypatch, packets, "--max-items", "3")
    accounted(document)
    summary = document["summary"]
    assert (summary["eligible_items"], summary["capped_items"], summary["model_calls"]) == (7, 0, 3)
    assert document["capped_item_ids"] == []
    assert summary["reason_codes"] == {
        "JUDGE_ASSESSED": 3,
        "JUDGE_INCOMPLETE_EVIDENCE": 2,
        "JUDGE_NO_ADMISSIBLE_EVIDENCE": 2,
    }
    assert sorted(sent) == ["wa/finding/1", "wb/finding/1", "wc/finding/2"]
    # Recorded in source order; undecidable ones carry no exchange link.
    assert [a["item_id"] for a in document["assessments"]] == [p.item_id for p in packets]
    for a in document["assessments"]:
        assert (a["exchange_call_id"] is None) == (a["reason_code"] != "JUDGE_ASSESSED")


def test_one_fewer_slot_caps_exactly_one_model_reaching_packet(tmp_path, monkeypatch):
    # Paired with the case above: the same input with max_items 2 caps one item, so the
    # implementation is not simply "never cap".
    packets = [make("wa", 0, empty=True), make("wa", 1), make("wb", 1), make("wc", 2)]
    document, markdown, sent = judge_run(tmp_path, monkeypatch, packets, "--max-items", "2")
    accounted(document)
    assert document["summary"]["capped_items"] == 1 and len(sent) == 2
    assert "상한 제외 1건)" in markdown


# (b) Round-robin order across owner workers.

# Source order: worker summary order, then finding ordinal. wa has ordinals 2 and 10 to show
# that a worker's own order is its source order, not the string order of item IDs.
ROUND_ROBIN_INPUT = [
    ("wc", 0, None),
    ("wc", 1, None),
    ("wa", 2, None),
    ("wa", 10, None),
    ("wa", 11, "snapshot_mismatch"),
    ("wa", 12, None),
    ("wb", 0, None),
    ("wc", 3, None),
]
ROUND_ROBIN_EXPECTED = [
    # round 0, by item_id
    "wa/finding/2",
    "wb/finding/0",
    "wc/finding/0",
    # round 1 (wb has no second model-reaching finding)
    "wa/finding/10",
    "wc/finding/1",
    # round 2 (wa/finding/11 is undecidable and takes no turn)
    "wa/finding/12",
    "wc/finding/3",
]


def _round_robin_packets():
    return [make(w, n, fault=f) for w, n, f in ROUND_ROBIN_INPUT]


def test_round_robin_order_is_the_stored_sequence():
    packets = _round_robin_packets()
    order = [packets[i].item_id for i in judge_cli._round_robin(packets)]
    assert order == ROUND_ROBIN_EXPECTED
    # The cap keeps the head of that order and leaves source order otherwise intact.
    kept = [p.item_id for p in judge_cli._selected(packets, 4)]
    assert kept == [
        "wc/finding/0",
        "wa/finding/2",
        "wa/finding/10",
        "wa/finding/11",
        "wb/finding/0",
    ]


def test_requests_are_sent_in_round_robin_order(tmp_path, monkeypatch):
    document, _, sent = judge_run(tmp_path, monkeypatch, _round_robin_packets())
    assert sent == ROUND_ROBIN_EXPECTED
    accounted(document)
    assert [a["item_id"] for a in document["assessments"]] == [
        f"{w}/finding/{n}" for w, n, _ in ROUND_ROBIN_INPUT
    ]


# (c) The wall-clock deadline cuts the round-robin order.


@pytest.mark.parametrize("calls", [0, 2])
def test_deadline_marks_only_the_remaining_model_reaching_packets(tmp_path, monkeypatch, calls):
    packets = [
        make("wa", 0),
        make("wa", 1),
        make("wb", 0, empty=True),
        make("wb", 1),
        make("wb", 2, fault="unaccepted_activity"),
        make("wc", 0),
        make("wc", 1, empty=True),
    ]
    order = ["wa/finding/0", "wb/finding/1", "wc/finding/0", "wa/finding/1"]
    document, markdown, sent = judge_run(tmp_path, monkeypatch, packets, expire_after=calls)
    accounted(document)
    assert sent == order[:calls]
    expected = {item: "JUDGE_ASSESSED" for item in order[:calls]} | {
        item: "JUDGE_BUDGET_EXCEEDED" for item in order[calls:]
    }
    # With calls == 0 the deadline has passed before any packet: undecidable and empty
    # packets still keep their own codes.
    expected |= {
        "wb/finding/0": "JUDGE_NO_ADMISSIBLE_EVIDENCE",
        "wc/finding/1": "JUDGE_NO_ADMISSIBLE_EVIDENCE",
        "wb/finding/2": "JUDGE_INCOMPLETE_EVIDENCE",
    }
    assert codes(document) == expected
    budget = len(order) - calls
    summary = document["summary"]
    assert summary["reason_codes"]["JUDGE_BUDGET_EXCEEDED"] == budget
    assert (summary["capped_items"], summary["model_calls"]) == (0, calls)
    for a in document["assessments"]:
        if a["reason_code"] == "JUDGE_BUDGET_EXCEEDED":
            assert (a["verdict"], a["exchange_call_id"]) == ("REVIEW", None)
    # Cap and deadline are reported apart, in the detached Markdown and the report section.
    assert f"(적격 7건 · 상한 제외 0건 · 시간 예산 초과 {budget}건)" in markdown
    section = judge_post_run._section(document)
    assert (
        f"상한 초과로 생략 0건, 시간 예산 초과로 미판정(`JUDGE_BUDGET_EXCEEDED`) {budget}건\n"
        in section
    )


# (d) capped_item_ids names exactly the dropped packets.


def test_capped_item_ids_name_the_dropped_packets(tmp_path, monkeypatch):
    packets = [
        make("wa", 0),
        make("wa", 1),
        make("wa", 2, empty=True),
        make("wb", 0),
        make("wb", 1),
        make("wb", 2, fault="partial_item_traffic"),
    ]
    document, markdown, sent = judge_run(tmp_path, monkeypatch, packets, "--max-items", "2")
    accounted(document)
    assert sent == ["wa/finding/0", "wb/finding/0"]
    dropped = [packets[1], packets[4]]
    assert document["capped_item_ids"] == [
        {"item_id": p.item_id, "check": p.check, "packet_digest": p.packet_digest}
        for p in dropped
    ]
    assert {c["item_id"] for c in document["capped_item_ids"]}.isdisjoint(codes(document))
    assert document["summary"]["capped_items"] == 2
    assert "상한 제외 2건)" in markdown and "시간 예산 초과" not in markdown
    assert "상한 초과로 생략 2건\n" in judge_post_run._section(document)


# (e) Incoherent limits are refused before anything is read or sent.


def test_pass_timeout_below_item_timeout_is_refused(tmp_path, monkeypatch, capsys):
    root, path, _ = archive(tmp_path)
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    args, out = cli_args(root, tmp_path, monkeypatch)
    monkeypatch.setattr(
        judge_cli,
        "build_model_client",
        lambda *a, **k: pytest.fail("unexpected provider client"),
    )
    with pytest.raises(SystemExit) as exc:
        judge_cli.main(args + ["--timeout-s", "59", "--item-timeout-s", "60"])
    assert exc.value.code == 2
    assert "timeout_s is below item_timeout_s" in capsys.readouterr().err
    assert not out.exists()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    # A caller that bypasses argument parsing gets the same refusal.
    with pytest.raises(ValueError):
        judge_cli.run(
            Namespace(**(judge_post_run.LIMITS | {"timeout_s": 30.0}), run_dir=root)
        )
    assert not out.exists()


def test_equal_pass_and_item_timeouts_are_accepted(tmp_path, monkeypatch):
    document, _, sent = judge_run(
        tmp_path, monkeypatch, [make("wa", 0)], "--timeout-s", "60", "--item-timeout-s", "60"
    )
    assert codes(document) == {"wa/finding/0": "JUDGE_ASSESSED"} and len(sent) == 1


def test_post_run_limits_are_the_cli_defaults_and_coherent(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(judge_cli, "run", lambda args: seen.append(args) or "out")
    assert judge_cli.main(
        [
            str(tmp_path),
            "--judge-provider-file",
            "p.json",
            "--revision",
            "0",
            "--expected-snapshot-sha256",
            "0" * 64,
        ]
    ) == 0
    (args,) = seen
    assert {key: getattr(args, key) for key in judge_post_run.LIMITS} == judge_post_run.LIMITS
    assert judge_post_run.LIMITS["timeout_s"] == 900.0
    assert judge_cli._limits_error(Namespace(**judge_post_run.LIMITS)) is None


# (f) An oversized packet is graded without a request and never takes a max_items slot.


def _oversized(worker, ordinal):
    """A real packet of `worker` whose serialized evidence exceeds judge.MAX_INPUT_BYTES."""
    rows = []
    for n in range(judge.MAX_HANDLES):
        tx = f"{worker}-{ordinal}-{n}"
        data = record() | {"run_id": RUN, "transaction_id": tx}
        data["response"]["body"]["text"] = "denied " + "x" * 1000
        stored = encoded(data)
        rows.append(JudgeCandidate(RUN, worker, f"intent-{worker}", tx, "tool", stored, stored))
    p = build_judge_packet(
        run_id=RUN,
        source_revision=0,
        owner_worker_run_id=worker,
        owner_intent_id=f"intent-{worker}",
        item_id=f"{worker}/finding/{ordinal}",
        check="denial",
        subject_summary="Expected denial",
        transactions=rows,
        max_transactions=judge.MAX_HANDLES,
    )
    assert p.entries and not p.omitted_reasons and not packet_reaches_model(p)
    return p


def test_oversized_packet_does_not_displace_a_callable_packet(tmp_path, monkeypatch):
    # Before the size test joined packet_reaches_model, the oversized packet won round 0 by
    # item_id, spent the only slot without a request and the callable packet was capped.
    packets = [_oversized("wa", 0), make("wb", 0)]
    document, _, sent = judge_run(tmp_path, monkeypatch, packets, "--max-items", "1")
    accounted(document)
    assert sent == ["wb/finding/0"]
    assert codes(document) == {
        "wa/finding/0": "JUDGE_INPUT_TOO_LARGE",
        "wb/finding/0": "JUDGE_ASSESSED",
    }
    summary = document["summary"]
    assert (summary["capped_items"], summary["model_calls"]) == (0, 1)
    big = document["assessments"][0]
    assert (big["verdict"], big["exchange_call_id"]) == ("REVIEW", None)
    assert "evidence above the judge input limit" in document["selection_policy"]
