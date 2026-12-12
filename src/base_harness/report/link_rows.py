"""Public evidence link rows for a browser observation and its source transaction."""

from pathlib import Path


def browser_link_rows(
    *, finding_index: int, run_id: str, log_path: str, call_id: str, source_id: object,
    valid: bool, calls: list[int], outcomes: list[int], source_calls: list[int],
    source_results: list[int], http: list[int], observations_path: Path, transactions: Path,
    observation_line: int | None,
) -> list[dict]:
    base = {
        "finding_index": finding_index,
        "run_id": run_id,
        "call_id": call_id,
        "source_call_id": source_id if isinstance(source_id, str) else "",
        "source_tool_call_line": source_calls[0] if len(source_calls) == 1 else None,
        "source_tool_result_line": source_results[0] if len(source_results) == 1 else None,
        "status": "linked" if valid else "unresolved",
        "events_path": str(Path(log_path).resolve()),
        "tool_call_line": calls[0] if len(calls) == 1 else None,
        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
    }
    return [
        {**base, "transactions_path": str(path.resolve()), "transaction_line": line}
        for path, line in (
            (observations_path, observation_line),
            (transactions, http[0] if len(http) == 1 else None),
        )
    ]
