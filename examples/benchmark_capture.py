"""Incremental HTTP journal plus exact application-body byte archives."""

import json
import os
import ssl
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx

from base_harness.tools.transactions import TransactionStore, mask_record


class JournalStore(TransactionStore):
    def __init__(self, directory: Path):
        super().__init__()
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True)

    def add(self, run_id, record):
        super().add(run_id, record)
        with (self.directory / f"{run_id}.journal.jsonl").open("a") as f:
            f.write(json.dumps(mask_record(record), ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())


class CaptureTransport(httpx.BaseTransport):
    def __init__(self, directory: Path, ca: Path):
        self.directory = directory
        self.context = ssl.create_default_context(cafile=str(ca))

    def handle_request(self, request):
        directory = self.directory / uuid4().hex
        directory.mkdir(parents=True)
        (directory / "request.body").write_bytes(request.read())
        metadata = {
            "started_at": datetime.now(UTC).isoformat(),
            "method": request.method,
            "url": str(request.url),
            "headers": dict(request.headers),
        }
        (directory / "request.json").write_text(json.dumps(metadata, indent=2))
        try:
            with httpx.HTTPTransport(verify=self.context) as transport:
                response = transport.handle_request(request)
                raw = response.read()
                (directory / "response.body").write_bytes(raw)
                (directory / "response.json").write_text(
                    json.dumps(
                        {
                            "status": response.status_code,
                            "headers": list(response.headers.multi_items()),
                            "finished_at": datetime.now(UTC).isoformat(),
                            "bytes": len(raw),
                        },
                        indent=2,
                    )
                )
                return httpx.Response(
                    response.status_code,
                    headers=response.headers,
                    content=raw,
                    request=request,
                    extensions=response.extensions,
                )
        except Exception as exc:
            (directory / "error.json").write_text(
                json.dumps(
                    {
                        "type": type(exc).__name__,
                        "message": str(exc),
                        "finished_at": datetime.now(UTC).isoformat(),
                    }
                )
            )
            raise
