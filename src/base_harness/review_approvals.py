"""터미널에서 권한 초안을 검토하고 실행 권한과 별개인 검토 결과를 출력한다."""

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import TextIO

from base_harness.config import Approval, load_approvals
from base_harness.errors import ConfigError
from base_harness.run_db import RunDB


def _hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _strict_json(path: Path) -> object:
    if path.stat().st_size > 1 << 20:
        raise ValueError("revision input exceeds 1 MiB")

    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate revision key")
        return value

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def _request(value: object) -> dict:
    if (
        not isinstance(value, dict)
        or set(value) != {"tool", "method", "url", "max_calls"}
        or any(
            not isinstance(value[key], str) or not value[key] for key in ("tool", "method", "url")
        )
        or value["tool"] not in {
            "http_request", "http_send", "xss_send_marker_post",
            "xss_send_planned_post", "xss_browser_probe_post", "browser_login",
            "browser_e2e_flow",
            "browser_e2e_discover",
            "browser_e2e_probe",
            "xss_browser_cookie_login",
            "xss_send_png_attachment",
            "bola_send_normal_post_preview",
        }
        or value["method"] not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
        or type(value["max_calls"]) is not int
        or not 1 <= value["max_calls"] <= 100
    ):
        raise ValueError("revision candidate needs exact permission request fields")
    return value


def _comparison(original: dict, candidate: dict) -> str:
    if original == candidate:
        return "unchanged"
    if (
        all(original[key] == candidate[key] for key in ("tool", "method", "url"))
        and candidate["max_calls"] < original["max_calls"]
    ):
        return "narrower"
    return "changed_or_unverified"


def prepare_revision(
    planner: object,
    private_record_path: Path,
    *,
    run_id: str,
    denial_seq: int,
    request_index: int,
    intent_id: str,
) -> dict:
    """Explicit post-run model draft; callers save it in their private workspace."""
    if private_record_path.stat().st_size > 1 << 20:
        raise ValueError("private review record exceeds 1 MiB")
    rows = [json.loads(line) for line in private_record_path.read_text().splitlines()]
    matches = [
        row
        for row in rows
        if row.get("status") == "original_denial"
        and row.get("run_id") == run_id
        and row.get("denial_seq") == denial_seq
    ]
    if len(matches) != 1:
        raise ValueError("original denial is unavailable or ambiguous")
    record = matches[0]
    batch = record.get("original_batch")
    if (
        type(request_index) is not int
        or not isinstance(batch, list)
        or not 0 <= request_index < len(batch)
        or intent_id not in record.get("permission_intents", {}).get(str(request_index), ())
    ):
        raise ValueError("revision task is not linked to the denied request")
    original = _request(batch[request_index])
    revise = getattr(planner, "revise_permission", None)
    if not callable(revise):
        raise ValueError("planner cannot write a permission revision")
    candidate = _request(
        revise(
            original,
            request_index=request_index,
            reason_code=record["reason_code"],
            purpose=intent_id,
        )
    )
    return {
        "source": {
            "run_id": run_id,
            "round": record["round"],
            "denial_seq": denial_seq,
            "request_index": request_index,
            "intent_id": intent_id,
            "original_hash": _hash(original),
        },
        "candidate": candidate,
    }


def review_revision(
    draft_path: Path,
    private_record_path: Path,
    archive_path: Path,
    terminal: TextIO,
    display: TextIO,
) -> dict:
    """Review a closed run's candidate without writing a grant or altering the archive."""
    draft = _strict_json(draft_path)
    if not isinstance(draft, dict) or set(draft) != {"source", "candidate"}:
        raise ValueError("revision draft needs source and candidate")
    source = draft["source"]
    if (
        not isinstance(source, dict)
        or set(source)
        != {"run_id", "round", "denial_seq", "request_index", "intent_id", "original_hash"}
        or not isinstance(source["run_id"], str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", source["run_id"])
        or not isinstance(source["intent_id"], str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", source["intent_id"])
        or any(
            type(source[key]) is not int or source[key] < 0
            for key in ("round", "denial_seq", "request_index")
        )
        or not isinstance(source["original_hash"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", source["original_hash"])
    ):
        raise ValueError("invalid revision source")
    candidate = _request(draft["candidate"])
    if private_record_path.stat().st_size > 1 << 20:
        raise ValueError("private review record exceeds 1 MiB")
    originals = [json.loads(line) for line in private_record_path.read_text().splitlines()]
    matched = [
        row
        for row in originals
        if row.get("status") == "original_denial"
        and all(
            row.get(key) == source[key]
            for key in ("run_id", "round", "denial_seq", "request_index")
        )
    ]
    if len(matched) != 1:
        raise ValueError("original denial is unavailable or ambiguous")
    record = matched[0]
    index = source["request_index"]
    batch = record.get("original_batch")
    if (
        not isinstance(batch, list)
        or index >= len(batch)
        or source["intent_id"] not in record.get("permission_intents", {}).get(str(index), ())
    ):
        raise ValueError("revision task is not linked to the denied request")
    original = _request(batch[index])
    if _hash(original) != source["original_hash"] or _hash(batch) != record.get("original_hash"):
        raise ValueError("original permission hash mismatch")
    archive = RunDB(archive_path)
    if archive.run_id() != source["run_id"] or archive.outcome(source["run_id"]) is None:
        raise ValueError("closed public run is unavailable")
    events = archive.events(source["run_id"])
    if len([event for event in events if event["event"] == "engine_run_finished"]) != 1:
        raise ValueError("public run has no unique terminal event")
    if not any(
        event["seq"] == source["denial_seq"]
        and event["event"] == "permission_decision"
        and event["data"].get("approved") is False
        and event["data"].get("request_hash") == record["original_hash"]
        for event in events
    ):
        raise ValueError("public denial reference does not match")
    comparison = _comparison(original, candidate)
    candidate_hash = _hash(candidate)
    print(
        json.dumps(
            {
                "source": source,
                "candidate_hash": candidate_hash,
                "comparison": comparison,
                "original": {**original, "url": "[masked]"},
                "candidate": {**candidate, "url": "[masked]"},
            },
            ensure_ascii=True,
            indent=2,
        ),
        file=display,
    )
    print("검토 결과를 승인합니까? [y/N] ", end="", file=display, flush=True)
    approved = terminal.isatty() and terminal.readline().strip().lower() == "y"
    return {
        "source": source,
        "candidate_hash": candidate_hash,
        "comparison": comparison,
        "review_status": "approved" if approved else "denied",
    }


def review(requests: tuple[Approval, ...], terminal: TextIO, display: TextIO) -> bool:
    if not requests:
        raise ValueError("검토할 권한 요청이 없습니다.")
    for request in requests:
        # Escape control codes and bidi overrides from untrusted proposal fields.
        print(json.dumps(asdict(request), ensure_ascii=True, indent=2), file=display)
    print("위 요청 전체에 동의합니까? [y/N] ", end="", file=display, flush=True)
    return terminal.isatty() and terminal.readline().strip().lower() == "y"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path, help="승인 기록 형식의 JSON 초안")
    parser.add_argument("--revision", action="store_true", help="종료된 실행의 별도 수정안 검토")
    parser.add_argument("--private-record", type=Path)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args(argv)
    if args.revision:
        if args.private_record is None or args.archive is None:
            parser.error("--revision requires --private-record and --archive")
        try:
            receipt = review_revision(
                args.draft, args.private_record, args.archive, sys.stdin, sys.stderr
            )
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"입력 오류 {ascii(str(exc))}", file=sys.stderr)
            return 2
        print(json.dumps(receipt, ensure_ascii=True))
        return 0 if receipt["review_status"] == "approved" else 1
    try:
        requests = load_approvals(args.draft)
    except (ConfigError, ValueError, OSError) as exc:
        print(f"입력 오류 {ascii(str(exc))}", file=sys.stderr)
        return 2
    try:
        approved = review(requests, sys.stdin, sys.stderr)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        approved = False
    print(
        json.dumps(
            {
                "decision": "approved" if approved else "denied",
                "reviewed_requests": [asdict(request) for request in requests],
            },
            ensure_ascii=True,
        )
    )
    return 0 if approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
