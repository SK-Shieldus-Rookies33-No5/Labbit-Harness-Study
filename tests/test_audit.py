"""이벤트 저장소의 파일·메모리 동작과 실패 격리를 검증한다."""

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from base_harness.audit import JsonlEventLog, MemoryEventLog, read_events
from base_harness.audit.events import to_jsonable
from base_harness.protocols import EventSink
from base_harness.types import EventType, Verdict

NOW = datetime(2026, 11, 13, 12, 30, tzinfo=UTC)


def clock() -> datetime:
    return NOW


def test_jsonl_record_shape_and_flush(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "events.jsonl"
    with JsonlEventLog(path, "run-1", clock=clock) as log:
        assert log.path == path
        assert isinstance(log, EventSink)
        log.emit(EventType.RUN_START, task="한글")
        assert read_events(path) == [
            {
                "seq": 1,
                "ts": NOW.isoformat(),
                "run_id": "run-1",
                "event": "run_start",
                "data": {"task": "한글"},
            }
        ]
        log.emit(EventType.RUN_END)
    records = read_events(path)
    assert [record["seq"] for record in records] == [1, 2]
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2
    assert "한글" in path.read_text(encoding="utf-8")


def test_serialization() -> None:
    @dataclass
    class Payload:
        verdict: Verdict
        path: Path
        tags: set[str]
        nested: tuple[dict[str, frozenset[int]], ...]

    value = Payload(Verdict.FAIL, Path("로그"), {"b", "a"}, ({"ids": frozenset({2, 1})},))
    assert to_jsonable(value) == {
        "verdict": "FAIL",
        "path": "로그",
        "tags": ["a", "b"],
        "nested": [{"ids": [1, 2]}],
    }


def test_odd_objects_and_broken_repr(tmp_path: Path) -> None:
    class Odd:
        def __repr__(self) -> str:
            return "odd-data"

    class Broken:
        def __repr__(self) -> str:
            raise ValueError("broken")

    with JsonlEventLog(tmp_path / "events.jsonl", "r") as log:
        log.emit(EventType.GUARD, odd=Odd(), broken=Broken())
    data = read_events(log.path)[0]["data"]
    assert data == {"odd": "odd-data", "broken": "<unrepresentable>"}


def test_emit_after_close(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = JsonlEventLog(tmp_path / "events.jsonl", "r")
    log.close()
    log.emit(EventType.RUN_START)
    log.close()
    assert "warning" in capsys.readouterr().err
    assert read_events(log.path) == []


def test_unwritable_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # A directory is unwritable as a file even when tests run as root.
    log = JsonlEventLog(tmp_path, "r")
    capsys.readouterr()
    log.emit(EventType.RUN_START)
    assert "warning" in capsys.readouterr().err
    log.close()


def test_write_and_clock_failures_never_raise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class BrokenFile:
        closed = False

        def write(self, text: str) -> None:
            raise OSError("full")

        def close(self) -> None:
            pass

    log = JsonlEventLog(tmp_path / "events.jsonl", "r")
    log.close()
    monkeypatch.setattr(log, "_file", BrokenFile())
    log.emit(EventType.RUN_START)
    assert capsys.readouterr().err.count("\n") == 1

    def broken_clock() -> datetime:
        raise ValueError("clock")

    with JsonlEventLog(tmp_path / "clock.jsonl", "r", clock=broken_clock) as log:
        log.emit(EventType.RUN_START)
    assert capsys.readouterr().err.count("\n") == 1


def test_append_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    for run_id in ("first", "second"):
        with JsonlEventLog(path, run_id) as log:
            log.emit(EventType.RUN_START)
    records = read_events(path)
    assert [record["run_id"] for record in records] == ["first", "second"]
    assert [record["seq"] for record in records] == [1, 1]


def test_read_truncated_last_line(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('\n{"seq": 1}\n\n{"seq":', encoding="utf-8")
    assert read_events(path) == [{"seq": 1}]


def test_read_rejects_corruption_before_last_line(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('not-json\n{"seq": 1}\n', encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        read_events(path)


def test_physical_lines_preserve_unicode_separators(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    value = "a\u2028b\u2029c\u0085d"
    path.write_bytes(('\r\n{"seq":1}\n \t\n{"text":"' + value + '"}\r\n{"seq":3}').encode())
    assert read_events(path) == [{"seq": 1}, {"text": value}, {"seq": 3}]


@pytest.mark.parametrize("cut", [1, 2])
def test_only_unterminated_final_utf8_truncation_is_recoverable(tmp_path, cut):
    path = tmp_path / "events.jsonl"
    prefix = b'{"seq":1}\r\n{"seq":2}\n'
    incomplete = prefix + b'{"text":"' + "한".encode()[:cut]
    path.write_bytes(incomplete)
    assert read_events(path) == [{"seq": 1}, {"seq": 2}]
    for suffix in (b"\n", b'\r\n{"seq":4}\n', b"\xff"):
        path.write_bytes(incomplete + suffix)
        with pytest.raises(UnicodeDecodeError, match="line 3"):
            read_events(path)


def test_unterminated_json_prefixes_and_corruption_are_distinct(tmp_path):
    path = tmp_path / "events.jsonl"
    prefix = b'{"seq":1}\n'
    complete = br'{"data":[true,false,null,-3.25e-10,"\u1234"]}'
    for end in range(1, len(complete)):
        path.write_bytes(prefix + complete[:end])
        assert read_events(path) == [{"seq": 1}]
    for bad in (b'{"seq":\n', b'{"seq":trX', b'{"seq":}', b'{"seq":1}{"seq":2}'):
        path.write_bytes(prefix + bad)
        with pytest.raises(json.JSONDecodeError, match="physical line 2"):
            read_events(path)


@pytest.mark.parametrize("tail", [b"", b'{"seq":2}', b'{"seq":', b'{"text":"\xed\x95'])
def test_reopen_preserves_boundary_and_raw_tail(tmp_path, tail):
    path = tmp_path / "events.jsonl"
    prefix = b'{"seq":1}\n'
    path.write_bytes(prefix + tail)
    with JsonlEventLog(path, "r", clock=clock) as log:
        log.emit(EventType.RUN_END)
    expected = [{"seq": 1}]
    if tail == b'{"seq":2}':
        expected.append({"seq": 2})
    assert read_events(path) == [*expected, {
        "seq": 1, "ts": NOW.isoformat(), "run_id": "r", "event": "run_end", "data": {},
    }]
    fragments = list(tmp_path.glob(f"events.jsonl.tail-{len(prefix)}-*"))
    assert [p.read_bytes() for p in fragments] == (
        [tail] if tail and not tail.endswith(b"}") else []
    )


def test_reopen_never_discards_terminated_corruption(tmp_path):
    path = tmp_path / "events.jsonl"
    corrupt = b'{"seq":\n{"seq":2}\n'
    path.write_bytes(corrupt)
    with JsonlEventLog(path, "r") as log:
        log.emit(EventType.RUN_END)
    assert path.read_bytes().startswith(corrupt)
    with pytest.raises(json.JSONDecodeError, match="line 1"):
        read_events(path)


def test_repair_requires_exclusive_writer(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    with JsonlEventLog(path, "r") as owner, JsonlEventLog(path, "other") as other:
        other.emit(EventType.RUN_START)
        owner.emit(EventType.RUN_END)
    assert "warning" in capsys.readouterr().err
    assert [row["run_id"] for row in read_events(path)] == ["r"]


def test_failed_tail_backup_keeps_original_and_disables_append(tmp_path, monkeypatch, capsys):
    path = tmp_path / "events.jsonl"
    original = b'{"seq":1}\n{"text":"' + b"x" * 9000
    path.write_bytes(original)

    def fail_sync(_fd):
        raise OSError("full")

    monkeypatch.setattr("base_harness.audit.jsonl.os.fsync", fail_sync)
    with JsonlEventLog(path, "r") as log:
        log.emit(EventType.RUN_END)
    assert "warning" in capsys.readouterr().err
    assert path.read_bytes() == original


def test_failed_write_needs_reopen_before_append(tmp_path, monkeypatch):
    path = tmp_path / "events.jsonl"
    with JsonlEventLog(path, "r") as log:
        stream = log._file
        write = stream.write

        def torn_write(line):
            write(line[:4])
            raise OSError("full")

        with monkeypatch.context() as patch:
            patch.setattr(stream, "write", torn_write)
            log.emit(EventType.RUN_START)
        log.emit(EventType.RUN_END)
        assert stream.closed
    assert path.read_bytes() == b'{"se'
    with JsonlEventLog(path, "r") as reopened:
        reopened.emit(EventType.RUN_END)
    assert [row["event"] for row in read_events(path)] == ["run_end"]


def test_memory_parity(tmp_path: Path) -> None:
    memory = MemoryEventLog("r", clock=clock)
    assert isinstance(memory, EventSink)
    with JsonlEventLog(tmp_path / "events.jsonl", "r", clock=clock) as disk:
        for log in (memory, disk):
            log.emit(EventType.RUN_START, verdict=Verdict.PASS, paths={Path("b"), Path("a")})
            log.emit(EventType.RUN_END)
    assert memory.records == read_events(disk.path)
    assert memory.of_type(EventType.RUN_START) == memory.records[:1]
    assert memory.of_type(EventType.MODEL_ERROR) == []


def test_thread_safe_sequence(tmp_path: Path) -> None:
    with (
        JsonlEventLog(tmp_path / "events.jsonl", "r") as log,
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        list(pool.map(lambda n: log.emit(EventType.GUARD, n=n), range(100)))
    assert [record["seq"] for record in read_events(log.path)] == list(range(1, 101))


@pytest.mark.parametrize(
    "value",
    [
        NOW.astimezone(timezone(timedelta(hours=9))),
        NOW.replace(tzinfo=None),
    ],
)
def test_clock_is_normalized_to_utc(value: datetime) -> None:
    memory = MemoryEventLog("r", clock=lambda: value)
    memory.emit(EventType.RUN_START)
    assert memory.records[0]["ts"] == NOW.isoformat()


def test_mixed_set_is_deterministic() -> None:
    value: set[Any] = {1, "one", None}
    assert to_jsonable(value) == ["one", 1, None]
    assert to_jsonable({10, 2, 1}) == [1, 2, 10]
    json.dumps(to_jsonable(value))


def test_serialization_failure_warns_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> str:
        raise TypeError("serialization failed")

    with JsonlEventLog(tmp_path / "events.jsonl", "r", clock=clock) as log:
        with monkeypatch.context() as patch:
            patch.setattr(json, "dumps", fail)
            log.emit(EventType.RUN_START)
        assert capsys.readouterr().err.count("\n") == 1
        log.emit(EventType.RUN_END)
    assert [record["event"] for record in read_events(log.path)] == ["run_end"]
