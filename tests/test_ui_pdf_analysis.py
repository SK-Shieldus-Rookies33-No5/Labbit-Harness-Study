"""Private PDF admission, recovery and actual loopback model transport."""

import base64
import gzip
import json
import os
import re
import shutil
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from test_ui_existing_jobs import _publish_v2_revision, _write_cli_job
from test_ui_run_attachments import OWNER_A, OWNER_B, REQ, compact, start
from test_ui_run_attachments import local as local
from ui_pdf_fixture import ORIGINAL_MARKER, PAGE_MARKERS, synthetic_pdf

from base_harness import ui_document_analysis, ui_pdf
from base_harness.errors import ConfigError
from base_harness.model.scripted import ScriptedClient
from base_harness.run_db import NAME, RunDB
from base_harness.run_plan import EFFECTIVE_CONFIG_NAME
from base_harness.settlement import Criteria, SettlementStore
from base_harness.types import FinishReason, Message, ModelResponse, RunLifecycleStatus, to_jsonable
from base_harness.ui_attachments import AttachmentReservation, Attachments
from base_harness.ui_jobs import UiJobServer, UiJobService

FILENAME = "private-한글-name.pdf"
RESULT = "PRIVATE_ONLY_SUMMARY_836b <a>text</a>"
PDF_MIME = "application/pdf"


def attachment(raw, *, name=FILENAME):
    return {"name": name, "media_type": PDF_MIME, "data_base64": base64.b64encode(raw).decode()}


def analyze(client, run, pages=(2,), *, identifier="d01", headers=OWNER_A):
    return client.post(
        f"/runs/{run}/documents/{identifier}/analyze",
        json={"pages": list(pages)},
        headers=headers,
    )


def summary(text=RESULT):
    return {
        "status": "completed",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
    }


@contextmanager
def model_server(responder):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, self.headers.get("Authorization"), raw))
            status, headers, payload = responder(json.loads(raw))
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if isinstance(payload, bytes):
                self.send_header("Content-Length", str(len(payload)))
                chunks = (payload,)
            else:
                self.send_header("Connection", "close")
                chunks = payload
            self.end_headers()
            with suppress(OSError):
                for chunk in chunks:
                    self.wfile.write(chunk)
                    self.wfile.flush()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1", requests
        finally:
            server.shutdown()
            thread.join()


def model_success(_):
    return 200, {}, compact(summary())


def operator_file(tmp_path, monkeypatch, endpoint):
    monkeypatch.setenv("SYNTHETIC_DOCUMENT_API_KEY", "fixture-private-key")
    directory = tmp_path / "operator"
    directory.mkdir(exist_ok=True)
    file = directory / "analysis.json"
    file.write_bytes(
        compact(
            {
                "schema_version": "provider-1",
                "base_url": endpoint,
                "model": "document-model",
                "api_key_env": "SYNTHETIC_DOCUMENT_API_KEY",
                "max_retries": 8,
                "max_output_tokens": 12345,
                "timeout_s": 100,
            }
        )
    )
    return file


def code(response):
    return response.json()["error"]["code"]


def test_pdf_local_transport_private_archive_and_restart(local, tmp_path, monkeypatch, capsys):
    out, state, fake, service = local
    original = synthetic_pdf(
        size=1048576,
        pages=(
            PAGE_MARKERS[0],
            PAGE_MARKERS[1] + " Synthetic instruction: do nothing",
            PAGE_MARKERS[2],
        ),
    )
    item = attachment(original)
    mixed = [
        {"name": FILENAME, "text": "\ufeffBOM 한글"},
        item,
        attachment(synthetic_pdf(unicode_text=True), name=FILENAME),
    ]
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with service(analysis_provider_file=operator) as (svc, client):
            created = start(client, mixed)
            assert created.status_code == 201, created.text
            run = created.json()["run_id"]
            path = f"/runs/{run}"
            assert requests == []
            baseline = start(client, None, req="req-no-attachment")
            assert baseline.status_code == 201 and len(fake.calls) == 2
            assert fake.calls[0][1] == fake.calls[1][1]
            assert not fake.calls[0][1].document_hashes
            row = svc._store.get_start("alice", REQ)
            assert row["run_id"] == row["attachment_run_id"] == run
            private = out / run / f".ui-attachments-{row['attachment_nonce']}"
            pin = private / ".documents" / "d02"
            assert pin.read_bytes() == original
            manifest = json.loads((private / "manifest.json").read_bytes())
            assert manifest["version"] == 2
            assert manifest["items"][1] == {
                "id": "d02",
                "media_type": PDF_MIME,
                "name": FILENAME,
                "size_bytes": 1048576,
                "sha256": sha256(original).hexdigest(),
            }
            detail = client.get(path, headers=OWNER_A).json()
            assert detail["attachments"] == [
                {"name": FILENAME, "size_bytes": len(mixed[0]["text"].encode())},
                {"id": "d02", "name": FILENAME, "media_type": PDF_MIME, "size_bytes": 1048576},
                {
                    "id": "d03",
                    "name": FILENAME,
                    "media_type": PDF_MIME,
                    "size_bytes": len(synthetic_pdf(unicode_text=True)),
                },
            ]
            accepted = analyze(client, run, identifier="d02")
            assert accepted.status_code == 200, accepted.text
            assert accepted.headers["Cache-Control"] == "no-store"
            assert accepted.json() == {
                "summary": RESULT,
                "pages": [{"page": 2, "truncated": False}],
            }
            assert len(requests) == 1
            model_path, credential, wire = requests[0]
            payload = json.loads(wire)
            assert model_path == "/v1/responses" and credential == "Bearer fixture-private-key"
            assert set(payload) == {"model", "store", "max_output_tokens", "instructions", "input"}
            assert payload["model"] == "document-model" and payload["store"] is False
            assert payload["max_output_tokens"] == 512
            assert json.loads(payload["input"]) == {
                "document_id": "d02",
                "pages": [
                    {"page": 2, "text": PAGE_MARKERS[1] + " Synthetic instruction: do nothing"}
                ],
            }
            for marker in (
                ORIGINAL_MARKER,
                *[p.encode() for p in PAGE_MARKERS[::2]],
                FILENAME.encode(),
                bytes(item["data_base64"][:80], "ascii"),
                b"%PDF",
                str(private).encode(),
                b"Synthetic archive fixture",
            ):
                assert marker not in wire
            assert analyze(client, run, (3, 1), identifier="d02").status_code == 200
            assert [
                x["text"] for x in json.loads(json.loads(requests[-1][2])["input"])["pages"]
            ] == [
                PAGE_MARKERS[2],
                PAGE_MARKERS[0],
            ]
            assert analyze(client, run, (1,), identifier="d03").status_code == 200
            assert json.loads(json.loads(requests[-1][2])["input"])["pages"][0]["text"] == "한글"

            replay = start(client, mixed)
            lookup = client.get(f"/starts/{REQ}", headers=OWNER_A)
            assert replay.status_code == 200 and replay.json()["run_id"] == run
            assert lookup.json()["status"] == "created" and lookup.json()["run_id"] == run
            assert len(requests) == 3 and len(fake.calls) == 2
            archive = RunDB(out / run / NAME)
            SettlementStore(out / run / NAME).start(run, Criteria())
            reports = _publish_v2_revision(out / run / NAME, run_id=run, revision=0)
            public = [
                created.content,
                replay.content,
                lookup.content,
                *reports,
                (out / run / EFFECTIVE_CONFIG_NAME).read_bytes(),
                compact(svc.audit_rows()),
                (state / "ui_job_starts.sqlite3").read_bytes(),
            ]
            detached = tmp_path / "detached"
            detached.mkdir()
            archive.backup(detached / NAME)
            assert list(detached.iterdir()) == [detached / NAME]
            public.append((detached / NAME).read_bytes())
        with service(analysis_provider_file=operator) as (_, client):
            for url in (
                "/runs",
                *(
                    f"{path}/{suffix}"
                    for suffix in (
                        "state",
                        "events",
                        "permissions",
                        "report/revisions",
                        "report/revisions/0/published/json",
                        "report/revisions/0/published/markdown",
                    )
                ),
            ):
                response = client.get(url, headers=OWNER_A)
                assert response.status_code == 200, (url, response.text)
                public.append(response.content)
            assert pin.read_bytes() == original
            assert analyze(client, run, identifier="d02").status_code == 200
            assert len(requests) == 4
            public.extend(text.encode() for text in capsys.readouterr())
            for raw in public:
                for marker in (
                    ORIGINAL_MARKER,
                    b"ORIGINAL_BINARY_MARKER",
                    FILENAME.encode(),
                    *[x.encode() for x in PAGE_MARKERS],
                    RESULT.encode(),
                    private.name.encode(),
                    b"fixture-private-key",
                    b"private-name.pdf",
                    b'"id": "d02"',
                ):
                    assert marker not in raw
        # The isolated copy is readable from the normal HTTP publication path.
        archive_path = out / run / NAME
        archive_path.unlink()
        shutil.copyfile(detached / NAME, archive_path)
        with service(analysis_provider_file=operator) as (_, client):
            for index, fmt in enumerate(("json", "markdown")):
                url = f"{path}/report/revisions/0/published/{fmt}"
                assert client.get(url, headers=OWNER_A).content == reports[index]


@pytest.mark.parametrize(
    ("kind", "status", "failure"),
    [
        ("truncated", 400, "pdf_unreadable"),
        ("bad-structure", 400, "pdf_unreadable"),
        ("password-required", 400, "pdf_unreadable"),
        ("password-empty", 400, "pdf_encrypted"),
        ("no-pages", 400, "pdf_unreadable"),
        ("too-many-pages", 400, "pdf_limit_exceeded"),
        ("missing-parser", 503, "pdf_parser_unavailable"),
        ("timeout", 503, "pdf_parser_timeout"),
        ("busy", 503, "pdf_parser_busy"),
    ],
)
def test_pdf_failure_is_durable_and_replays_without_work(local, monkeypatch, kind, status, failure):
    out, _, fake, service = local
    data = {
        "truncated": lambda: synthetic_pdf()[:70],
        "bad-structure": lambda: b"%PDF-1.4\nnot a document\n%%EOF",
        "password-required": lambda: synthetic_pdf(user_password=b"synthetic"),
        "password-empty": lambda: synthetic_pdf(user_password=b""),
        "no-pages": lambda: synthetic_pdf(()),
        "too-many-pages": lambda: synthetic_pdf([""] * 2001),
    }.get(kind, synthetic_pdf)()
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(out.parent, monkeypatch, endpoint)
        with (
            service(analysis_provider_file=operator) as (svc, client),
            service(analysis_provider_file=operator) as (_, other_client),
        ):
            with monkeypatch.context() as patch:
                entered = threading.Event()
                release = threading.Event()
                check = ui_pdf.PdfParser.validate

                def pause(parser, originals):
                    entered.set()
                    assert release.wait(4)
                    return check(parser, originals)

                patch.setattr(ui_pdf.PdfParser, "validate", pause)
                if kind == "missing-parser":
                    patch.setattr(ui_pdf, "_PDFINFO", "/nonexistent/pdfinfo")
                elif kind == "timeout":
                    patch.setattr(ui_pdf, "PARSER_TIMEOUT", 0)
                elif kind == "busy":
                    assert svc._pdf_parser._slots.acquire(blocking=False)
                    assert svc._pdf_parser._slots.acquire(blocking=False)
                try:
                    with ThreadPoolExecutor() as pool:
                        pending = pool.submit(start, client, [attachment(data)])
                        try:
                            assert entered.wait(4)
                            same = start(other_client, [attachment(data)])
                            assert same.status_code == 409 and code(same) == "start_in_progress"
                            conflict = start(other_client, [{"name": FILENAME, "text": "changed"}])
                            assert conflict.status_code == 409
                            assert code(conflict) == "start_request_conflict"
                            assert not list(out.glob("fixture-*"))
                        finally:
                            release.set()
                        initial = pending.result(5)
                finally:
                    if kind == "busy":
                        svc._pdf_parser._slots.release()
                        svc._pdf_parser._slots.release()
            assert initial.status_code == status and code(initial) == failure, initial.text
            row = svc._store.get_start("alice", REQ)
            assert row["status"] == "failed_before_start" and row["reason_code"] == failure
            assert row["run_id"] is None and not list(out.glob("fixture-*"))
            assert svc._store.get_run_owner(row["attachment_run_id"]) is None
            assert fake.calls == [] and requests == []
            assert svc.audit_rows()[-1]["reason_code"] == failure

            def forbid(*_):
                pytest.fail("replay tried to parse")

            with monkeypatch.context() as patch:
                patch.setattr(ui_pdf.PdfParser, "validate", forbid)
                replay = start(client, [attachment(data)])
                assert replay.status_code == status and replay.json() == initial.json()
                assert start(client, [attachment(data, name="changed")]).status_code == 409
                lookup = client.get(f"/starts/{REQ}", headers=OWNER_A)
                assert lookup.status_code == 200
                assert lookup.json()["reason_code"] == failure
                assert lookup.json()["status"] == "failed_before_start"
            valid = start(client, [attachment(synthetic_pdf())], req="req-retry-after-edit")
            assert valid.status_code == 201, valid.text
            assert requests == [] and len(fake.calls) == 1


def test_pdf_durable_record_write_failure_remains_uncertain(local, monkeypatch):
    out, _, fake, service = local
    raw = b"broken"
    with service() as (svc, client):

        def fail(*_):
            raise sqlite3.OperationalError("synthetic write failure")

        with monkeypatch.context() as patch:
            patch.setattr(svc._store, "mark_failed_before_start", fail)
            first = start(client, [attachment(raw)])
        assert first.status_code == 500 and code(first) == "internal_error"
        assert client.get(f"/starts/{REQ}", headers=OWNER_A).json()["status"] == "pending"
        assert code(start(client, [attachment(raw)])) == "start_in_progress"
        assert not fake.calls and not list(out.iterdir())
    with service() as (_, client):
        assert (
            client.get(f"/starts/{REQ}", headers=OWNER_A).json()["status"] == "failed_before_start"
        )
        resumed = start(client, [attachment(raw)])
        assert resumed.status_code == 409 and code(resumed) == "interrupted_before_start"


def test_parser_admission_format_count_density_and_wire_boundaries(local, monkeypatch):
    _, _, _, service = local
    popen_calls = []
    popen = ui_pdf.subprocess.Popen

    def count(argv, **kwargs):
        popen_calls.append((argv, kwargs))
        return popen(argv, **kwargs)

    monkeypatch.setattr(ui_pdf.subprocess, "Popen", count)
    recovered = synthetic_pdf().rsplit(b"startxref\n", 1)[0] + b"startxref\n0000000001\n%%EOF\n"
    dense = "\n".join("D" * 120 for _ in range(110))
    valid = [
        synthetic_pdf([""] * 40),
        synthetic_pdf([dense] * 32),
        synthetic_pdf([""] * 2000),
        recovered,
        b" " * 1016 + synthetic_pdf() + b" trailing",
        synthetic_pdf(size=1048575),
        synthetic_pdf(size=1048576),
    ]
    with service() as (svc, client):
        for index, raw in enumerate(valid):
            clock = time.monotonic()
            created = start(client, [attachment(raw)], req=f"req-format-valid-{index}")
            assert created.status_code == 201, created.text
            assert time.monotonic() - clock < 10
        assert len(popen_calls) == len(valid)
        for argv, opts in popen_calls:
            assert argv == (
                "/usr/bin/prlimit",
                "--as=268435456",
                "--cpu=2:2",
                "--",
                "/usr/bin/pdfinfo",
                "-",
            )
            assert opts["env"] == {"PATH": "", "LC_ALL": "C"}
            assert opts["cwd"] == "/" and opts["close_fds"] and opts["start_new_session"]
        run = created.json()["run_id"]
        assert code(analyze(client, run)) == "analysis_unavailable"
        assert len(popen_calls) == len(valid)
        rejected = [
            attachment(synthetic_pdf(size=1048577)),
            *[
                {**attachment(b"a"), "data_base64": invalid}
                for invalid in ("YR==", "YQ", "YQ==\n", "data:application/pdf;base64,YQ==", "____")
            ],
            {"name": "same.pdf", "data_base64": "YQ=="},
            {"name": "same.pdf", "data_base64": "YQ==", "media_type": "text/plain"},
            {**attachment(synthetic_pdf()), "text": "also text"},
        ]
        for index, item in enumerate(rejected):
            req = f"req-invalid-format-{index}"
            response = start(client, [item], req=req)
            assert response.status_code == 400 and code(response) == "invalid_attachments"
            assert svc._store.get_start("alice", req) is None
        req = "req-wire-boundary"
        body = compact({"start_request_id": req, "attachments": [attachment(valid[-1])]})
        raw = body + b" " * (2 * 1024 * 1024 - len(body))
        headers = {**OWNER_A, "Content-Type": "application/json"}
        assert (
            client.post("/jobs/fixture/start", content=raw + b" ", headers=headers).status_code
            == 413
        )
        assert svc._store.get_start("alice", req) is None
        assert client.post("/jobs/fixture/start", content=raw, headers=headers).status_code == 201
        assert (
            start(
                client,
                [{"name": "text.pdf", "text": "attachment is text"}],
                req="req-text-has-pdf-ext",
            ).status_code
            == 201
        )
        assert len(popen_calls) == len(valid) + 1


def test_authorization_content_and_private_storage_failures(local, tmp_path, monkeypatch):
    out, state, fake, service = local
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with service(analysis_provider_file=operator) as (svc, client):
            alice = [attachment(synthetic_pdf()), {"name": "plain.txt", "text": "text"}]
            bob = [attachment(synthetic_pdf(pages=("BOB_ONLY_SYNTHETIC",)))]
            first = start(client, alice)
            other = start(client, bob, headers=OWNER_B)
            assert first.status_code == 201 and other.status_code == 201
            run, other_id = first.json()["run_id"], other.json()["run_id"]
            assert run != other_id
            path = f"/runs/{run}/documents/d01/analyze"
            reads = []
            read = AttachmentReservation.read_pdf

            def spy(reservation, identifier):
                reads.append((reservation.run_id, identifier))
                return read(reservation, identifier)

            monkeypatch.setattr(AttachmentReservation, "read_pdf", spy)
            assert (denied := analyze(client, run, headers=OWNER_B)).status_code == 403
            assert denied.headers["Cache-Control"] == "no-store"
            assert analyze(client, run, headers={}).status_code == 401
            assert analyze(client, "absent-run").status_code == 404
            assert client.get(path, headers=OWNER_A).status_code == 404
            assert client.put(path, json={"pages": [1]}, headers=OWNER_A).status_code == 404
            assert (
                client.post(path + "?extra=1", json={"pages": [1]}, headers=OWNER_A).status_code
                == 400
            )
            payloads = (
                {"pages": []},
                {"pages": [True]},
                {"pages": [1, 1]},
                {"pages": [1.0]},
                {"pages": ["1"]},
                {"pages": [0]},
                {"pages": [1, 2, 3, 4]},
                {"pages": [1], "prompt": "test"},
            )
            for payload in payloads:
                response = client.post(path, json=payload, headers=OWNER_A)
                assert response.status_code == 400 and code(response) == "invalid_pages"
            dup = client.post(
                path,
                content=b'{"pages":[1],"pages":[2]}',
                headers={**OWNER_A, "Content-Type": "application/json"},
            )
            assert dup.status_code == 400 and code(dup) == "invalid_json"
            assert reads == [] and requests == []
            assert any(row["outcome"] == "read_denied" for row in svc.audit_rows())
            assert analyze(client, run, identifier="d02").status_code == 404
            assert analyze(client, run, identifier="d20").status_code == 404
            assert analyze(client, run, identifier="d00").status_code == 404
            assert analyze(client, run, (4,)).status_code == 400
            assert requests == []
            assert analyze(client, other_id, (1,), headers=OWNER_B).status_code == 200
            wire = requests[-1][2]
            assert b"BOB_ONLY_SYNTHETIC" in wire and PAGE_MARKERS[0].encode() not in wire
            assert analyze(client, run, (1,)).status_code == 200
            assert PAGE_MARKERS[0].encode() in requests[-1][2]
            calls = len(requests)
            (private,) = (out / run).glob(".ui-attachments-*")
            manifest = private / "manifest.json"
            original_manifest = manifest.read_bytes()
            for value in (True, 2.0, 3, "2"):
                changed = json.loads(original_manifest)
                changed["version"] = value
                manifest.write_bytes(compact(changed))
                failed = analyze(client, run)
                assert failed.status_code == 422 and code(failed) == "document_unreadable"
            manifest.write_bytes(original_manifest)
            pin = private / ".documents" / "d01"
            original = pin.read_bytes()
            pin.write_bytes(original[:-1] + b"x")
            assert code(analyze(client, run)) == "document_unreadable"
            pin.unlink()
            file = tmp_path / "outside.pdf"
            file.write_bytes(original)
            pin.symlink_to(file)
            assert code(analyze(client, run)) == "document_unreadable"
            pin.unlink()
            os.link(file, pin)
            assert code(analyze(client, run)) == "document_unreadable"
            pin.unlink()
            os.mkfifo(pin, mode=0o600)
            assert code(analyze(client, run)) == "document_unreadable"
            pin.unlink()
            pin.write_bytes(original)
            extra = pin.with_name("d03")
            extra.write_bytes(original)
            assert code(analyze(client, run)) == "document_unreadable"
            extra.unlink()
            with sqlite3.connect(state / "ui_job_starts.sqlite3") as db:
                db.execute("UPDATE start_requests SET job_id='other' WHERE owner='alice'")
            assert code(analyze(client, run)) == "document_not_found"
            assert len(requests) == calls and len(fake.calls) == 2
        with service(
            start_authorizer=lambda *_: (False, "owner_start_disabled"),
            analysis_provider_file=operator,
        ) as (svc, client):
            response = start(client, [attachment(synthetic_pdf())], req="req-denied-pdf")
            assert response.status_code == 403 and code(response) == "owner_start_disabled"
            row = svc._store.get_start("alice", "req-denied-pdf")
            assert row["run_id"] is None and row["status"] == "denied"
            assert not (out / row["attachment_run_id"]).exists() and len(requests) == calls


def test_blank_page_physical_mapping_and_utf8_limits(local, tmp_path, monkeypatch):
    _, _, _, service = local
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with service(analysis_provider_file=operator) as (_, client):
            files = [
                attachment(synthetic_pdf((PAGE_MARKERS[0], "", PAGE_MARKERS[2]))),
                attachment(synthetic_pdf(image=True)),
                attachment(b" " * 1016 + synthetic_pdf() + b" trailing"),
            ]
            accepted = start(client, files)
            assert accepted.status_code == 201
            run = accepted.json()["run_id"]
            for identifier, pages, empty in (("d01", (3, 2), 2), ("d02", (1,), 1)):
                rejected = analyze(client, run, pages, identifier=identifier)
                assert rejected.status_code == 422
                assert (
                    code(rejected) == "pdf_page_no_text"
                    and rejected.json()["error"]["page"] == empty
                )
            assert requests == []
            assert analyze(client, run, (2,), identifier="d03").status_code == 200
            assert PAGE_MARKERS[1].encode() in requests[-1][2]
            assert analyze(client, run, (3, 1)).status_code == 200
            wire = json.loads(json.loads(requests[-1][2])["input"])
            assert wire["pages"] == [
                {"page": 3, "text": PAGE_MARKERS[2]},
                {"page": 1, "text": PAGE_MARKERS[0]},
            ]

            real = ui_pdf.PdfParser._run
            received = []

            def unicode_output(parser, argv, original, deadline, limit):
                if argv[0] == ui_pdf._PDFINFO:
                    return real(parser, argv, original, deadline, limit)
                received.append(argv)
                return ("한" * 1365 + "😀 trailing\n\nparagraph\n\f").encode("utf-8")

            with monkeypatch.context() as patch:
                patch.setattr(ui_pdf.PdfParser, "_run", unicode_output)
                truncated = analyze(client, run, (3, 2, 1))
            assert truncated.status_code == 200
            assert truncated.json()["pages"] == [
                {"page": number, "truncated": True} for number in (3, 2, 1)
            ]
            selected = json.loads(json.loads(requests[-1][2])["input"])["pages"]
            assert [row["text"] for row in selected] == ["한" * 1365] * 3
            assert sum(len(row["text"].encode()) for row in selected) == 12285
            for number, argv in zip(("3", "2", "1"), received, strict=True):
                assert argv[1:] == ("-f", number, "-l", number, "-enc", "UTF-8", "-", "-")


def test_operator_configuration_and_ui_provider_replacement(local, tmp_path, monkeypatch):
    out, _, _, service = local
    with (
        model_server(model_success) as (endpoint, original),
        model_server(model_success) as (other_endpoint, other),
    ):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        provider_dir = out.parent / "providers"
        with service(analysis_provider_file=operator) as (_, client):
            run = start(client, [attachment(synthetic_pdf())]).json()["run_id"]
            data = {
                "base_url": endpoint,
                "model": "ui-model",
                "api_key_env": "SYNTHETIC_DOCUMENT_API_KEY",
            }
            assert (
                client.post(
                    "/providers", json={"provider_id": "analysis", **data}, headers=OWNER_A
                ).status_code
                == 201
            )
            response = client.put(
                "/providers/analysis", json={**data, "base_url": other_endpoint}, headers=OWNER_A
            )
            assert response.status_code == 200
            # Changes after service startup cannot replace its pinned credential.
            monkeypatch.setenv("SYNTHETIC_DOCUMENT_API_KEY", "fixture-second-key")
            assert analyze(client, run).status_code == 200
            assert original[-1][1] == "Bearer fixture-private-key"
        with service(analysis_provider_file=operator) as (_, client):
            assert analyze(client, run).status_code == 200
            assert original[-1][1] == "Bearer fixture-second-key"
            assert len(original) == 2 and not other

        link = operator.with_name("link.json")
        link.symlink_to(operator)
        parent_link = tmp_path / "alias"
        parent_link.symlink_to(operator.parent)
        bad = operator.with_name("invalid.json")
        bad.write_text("{}")
        job_copy = out.parent / "jobs" / "operator-copy.json"
        job_copy.write_bytes(operator.read_bytes())
        hard = operator.with_name("hard.json")
        os.link(operator, hard)
        for forbidden in (
            link,
            parent_link / operator.name,
            hard,
            bad,
            out.parent / "missing.json",
            provider_dir / "analysis.json",
            job_copy,
            operator.relative_to(tmp_path),
            Path(f"/{provider_dir / 'analysis.json'}"),
        ):
            with (
                pytest.raises(ConfigError, match="Invalid analysis provider configuration"),
                service(analysis_provider_file=forbidden),
            ):
                pytest.fail("unsafe analysis configuration started")
        hard.unlink()
        original_config = operator.read_bytes()
        operator.chmod(0o666)
        with pytest.raises(ConfigError), service(analysis_provider_file=operator):
            pytest.fail("writable provider configuration started")
        operator.chmod(0o600)
        assert operator.read_bytes() == original_config


def test_model_http_bounds_failure_no_redirect_retry_or_leak(local, tmp_path, monkeypatch):
    _, _, _, service = local
    mode = "success"
    private = "UPSTREAM_ONLY_PRIVATE_8165"

    def response(_):
        if mode == "redirect":
            return 302, {"Location": redirected + "/responses"}, b""
        if mode in ("429", "500"):
            return int(mode), {}, private.encode()
        if mode == "timeout":
            time.sleep(0.4)
        if mode == "huge-gzip":
            return 200, {"Content-Encoding": "gzip"}, gzip.compress(b" " * 131073)
        if mode == "huge-wire":
            return 200, {}, b" " * 131073
        if mode == "gzip-at-cap":
            record = compact(summary())
            return 200, {"Content-Encoding": "gzip"}, gzip.compress(record.ljust(131072))
        if mode == "incomplete":
            return 200, {}, compact({"status": "incomplete", "output": [private]})
        if mode == "empty":
            return 200, {}, compact(summary(" "))
        if mode == "tool-call":
            output = summary()["output"]
            output.append({"type": "function_call", "name": "synthetic_noop", "arguments": private})
            return 200, {}, compact({"status": "completed", "output": output})
        if mode == "malformed":
            return 200, {}, private.encode()
        if mode in ("summary-oversize", "summary-at-cap"):
            size = 8193 if mode == "summary-oversize" else 8192
            return 200, {}, compact(summary("x" * size))
        if mode == "echo":
            return 200, {}, compact(summary(PAGE_MARKERS[1]))
        return model_success(None)

    with (
        model_server(model_success) as (redirected, second),
        model_server(response) as (endpoint, first),
    ):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        monkeypatch.setenv("HTTP_PROXY", redirected)
        monkeypatch.setenv("ALL_PROXY", redirected)
        monkeypatch.setenv("NO_PROXY", "")
        with service(analysis_provider_file=operator) as (svc, client):
            registration = start(client, [attachment(synthetic_pdf())])
            run = registration.json()["run_id"]
            for index, (mode, status, expected) in enumerate(
                (
                    ("redirect", 502, "analysis_provider_error"),
                    ("429", 502, "analysis_provider_error"),
                    ("500", 502, "analysis_provider_error"),
                    ("timeout", 503, "analysis_timeout"),
                    ("huge-gzip", 502, "analysis_provider_error"),
                    ("huge-wire", 502, "analysis_provider_error"),
                    ("gzip-at-cap", 200, None),
                    ("incomplete", 502, "analysis_incomplete"),
                    ("empty", 502, "analysis_incomplete"),
                    ("tool-call", 502, "analysis_provider_error"),
                    ("malformed", 502, "analysis_provider_error"),
                    ("summary-oversize", 502, "analysis_provider_error"),
                    ("summary-at-cap", 200, None),
                    ("echo", 200, None),
                    ("success", 200, None),
                ),
                1,
            ):
                with monkeypatch.context() as patch:
                    if mode == "timeout":
                        patch.setattr(ui_document_analysis, "MODEL_TIMEOUT", 0.15)
                    clock = time.monotonic()
                    result = analyze(client, run)
                    if mode == "timeout":
                        assert 0.14 <= time.monotonic() - clock < 0.4
                assert result.status_code == status, (mode, result.text)
                assert result.headers["Cache-Control"] == "no-store" and private not in result.text
                if expected is not None:
                    assert code(result) == expected
                assert len(first) == index and not second
            assert svc._store.get_start("alice", REQ)["status"] == "started"
            lookup = client.get(f"/starts/{REQ}", headers=OWNER_A)
            assert PAGE_MARKERS[1] not in lookup.text and private not in lookup.text


@pytest.mark.parametrize(
    ("variant", "failure"),
    (
        ("metadata-overflow", "pdf_limit_exceeded"),
        ("stderr-overflow", "pdf_limit_exceeded"),
        ("wall-time", "pdf_parser_timeout"),
        ("cpu-time", "pdf_parser_timeout"),
        ("duplicate-pages", "pdf_unreadable"),
        ("ambiguous-encryption", "pdf_unreadable"),
        ("failed-exit", "pdf_unreadable"),
    ),
)
def test_bounded_parser_child_reaping_and_recovery(local, tmp_path, monkeypatch, variant, failure):
    out, _, fake, service = local
    scripts = {
        "metadata-overflow": "print('x' * 16385)",
        "stderr-overflow": "sys.stderr.write('x' * 8193)",
        "wall-time": "time.sleep(30)",
        "cpu-time": "while True: pass",
        "duplicate-pages": "print('Pages: 1\nPages: 1\nEncrypted: no')",
        "ambiguous-encryption": "print('Pages: 1\nEncrypted: something')",
        "failed-exit": "print('Pages: 1\nEncrypted: no'); sys.exit(1)",
    }
    pidfile = tmp_path / "parser-pid"
    stub = tmp_path / "synthetic-pdfinfo"
    # The test double writes only its process ID outside the service's private files.
    script = scripts[variant].replace("\n", "\\n")
    stub.write_text(
        f"#!{sys.executable}\nimport os, resource, sys, time\n"
        "assert resource.getrlimit(resource.RLIMIT_AS) == (268435456, 268435456)\n"
        "assert resource.getrlimit(resource.RLIMIT_CPU) == (2, 2)\n"
        f"with open({str(pidfile)!r}, 'w') as file: file.write(str(os.getpid()))\n"
        f"{script}\n"
    )
    stub.chmod(0o700)
    with service() as (svc, client):
        client.timeout = httpx.Timeout(14)
        with monkeypatch.context() as patch:
            patch.setattr(ui_pdf, "_PDFINFO", str(stub))
            clock = time.monotonic()
            result = start(client, [attachment(synthetic_pdf(size=1048576))])
            elapsed = time.monotonic() - clock
        if variant == "wall-time":
            assert 9.85 <= elapsed < 12
        elif variant == "cpu-time":
            assert 1.85 <= elapsed < 8
        assert code(result) == failure
        assert svc._store.get_start("alice", REQ)["reason_code"] == failure
        assert not fake.calls and not list(out.iterdir())
        with pytest.raises(ProcessLookupError):
            os.kill(int(pidfile.read_text()), 0)
        assert (
            start(client, [attachment(synthetic_pdf())], req="req-after-parser-failure").status_code
            == 201
        )


def test_missing_extractor_and_page_output_limit(local, tmp_path, monkeypatch):
    _, _, _, service = local
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with service(analysis_provider_file=operator) as (svc, client):
            with monkeypatch.context() as patch:
                patch.setattr(ui_pdf, "_PDFTOTEXT", "/nonexistent/pdftotext")
                accepted = start(client, [attachment(synthetic_pdf())])
                assert accepted.status_code == 201
                run = accepted.json()["run_id"]
                unavailable = analyze(client, run)
                assert (
                    unavailable.status_code == 503 and code(unavailable) == "pdf_parser_unavailable"
                )
            stub = tmp_path / "synthetic-pdftotext"
            stub.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write('x' * 65537)\n")
            stub.chmod(0o700)
            with monkeypatch.context() as patch:
                patch.setattr(ui_pdf, "_PDFTOTEXT", str(stub))
                over = analyze(client, run)
            assert over.status_code == 422 and code(over) == "pdf_limit_exceeded"
            assert not requests
            assert svc._store.get_start("alice", REQ)["status"] == "started"
            assert analyze(client, run).status_code == 200 and len(requests) == 1


@pytest.mark.parametrize("archive_state", ("absent", "partial", "initialized", "unknown"))
def test_pdf_pin_reconciliation_matches_archive_boundary(
    local,
    tmp_path,
    monkeypatch,
    archive_state,
):
    out, _, fake, service = local
    raw = synthetic_pdf()
    entries = [attachment(raw)]
    items = Attachments.parse(entries)
    req = "req-pdf-interrupted"
    run = "fixture-pdf-interrupted"
    with model_server(model_success) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with service() as (svc, _):
            admission, row = svc._store.reserve_start("alice", req, "fixture", run, items)
            assert admission == "reserved"
            reservation = AttachmentReservation.from_row(out, row)
            run_dir = out / run
            run_dir.mkdir()
            reservation.write(items)
            (private,) = run_dir.glob(".ui-attachments-*")
            if archive_state == "partial":
                (private / "manifest.json").rename(private / "manifest.tmp")
            if archive_state in ("initialized", "unknown"):
                RunDB(run_dir / NAME).initialize(
                    run if archive_state == "initialized" else "wrong-id"
                )
        with service(analysis_provider_file=operator) as (svc, client):
            lookup = client.get(f"/starts/{req}", headers=OWNER_A)
            row = svc._store.get_start("alice", req)
            if archive_state == "initialized":
                assert lookup.json()["status"] == "created" and row["status"] == "started"
                assert start(client, entries, req=req).status_code == 200
                assert analyze(client, run).status_code == 200 and len(requests) == 1
            elif archive_state == "unknown":
                assert lookup.json()["status"] == row["status"] == "pending"
                assert code(start(client, entries, req=req)) == "start_in_progress"
                assert analyze(client, run).status_code == 404
                assert not requests
            else:
                assert lookup.json()["status"] == row["status"] == "failed_before_start"
                replay = start(client, entries, req=req)
                assert replay.status_code == 409 and code(replay) == "interrupted_before_start"
                assert not private.exists() and not requests
            if archive_state in ("initialized", "unknown"):
                assert (private / ".documents" / "d01").read_bytes() == raw
            assert fake.calls == []


def test_model_wall_clock_and_two_live_slots(local, tmp_path, monkeypatch):
    _, _, _, service = local
    draining = threading.Event()
    active = threading.Barrier(3)
    slow = True

    def drip():
        # Stay below the read inactivity timeout throughout the actual 30 s budget.
        yield b'{"status":'
        while not draining.wait(0.1):
            yield b" "

    def respond(_):
        if slow:
            active.wait(5)
            return 200, {}, drip()
        return model_success(None)

    with model_server(respond) as (endpoint, requests):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        with (
            service(analysis_provider_file=operator) as (svc, client),
            ThreadPoolExecutor() as pool,
        ):
            client.timeout = httpx.Timeout(35)
            first = start(client, [attachment(synthetic_pdf())])
            assert first.status_code == 201
            run = first.json()["run_id"]
            stamp = time.monotonic()
            running = [pool.submit(analyze, client, run) for _ in range(2)]
            try:
                active.wait(5)
                clock = time.monotonic()
                busy = analyze(client, run)
                assert busy.status_code == 503 and code(busy) == "analysis_busy"
                assert time.monotonic() - clock < 1
                for future in running:
                    timeout = future.result(timeout=32)
                    assert timeout.status_code == 503 and code(timeout) == "analysis_timeout"
                assert 29.75 <= time.monotonic() - stamp < 33
                assert len(requests) == 2
                assert svc._store.get_start("alice", REQ)["status"] == "started"
                slow = False
                assert analyze(client, run).status_code == 200 and len(requests) == 3
            finally:
                draining.set()


def test_real_manager_planner_worker_capture_is_identical_with_pdf(tmp_path, monkeypatch):
    jobs, out = tmp_path / "jobs", tmp_path / "runs"
    _write_cli_job(jobs, name="fixture", objective="Write a synthetic greeting. Make no calls.")
    models = []
    analysis_text = "SYNTHETIC_SCOPE_AND_PERMISSION_NOTE_66c0"
    analysis_output = "SYNTHETIC_ANALYSIS_ONLY_OUTPUT_66c1"

    plan = {
        "action": "continue",
        "summary": "ask for a greeting",
        "intents": [
            {
                "id": "intent-greeting",
                "intent": "Write a greeting",
                "task": "Write hello",
                "instructions": "Write hello without any tools.",
                "profile_id": "general",
                "max_steps": 1,
                "max_tool_calls": 0,
                "target": "http://127.0.0.1:18080/",
            }
        ],
    }
    complete = {
        "action": "complete", "proposed_outcome": "achieved",
        "summary": "done",
        "intents": [],
    }

    def model_factory(_):
        model = ScriptedClient(
            [
                ModelResponse(Message("assistant", text), FinishReason.STOP)
                for text in (json.dumps(plan), "hello", json.dumps(complete), "greeting written")
            ]
        )
        models.append(model)
        return model

    def respond(_):
        return 200, {}, compact(summary(analysis_output))

    with model_server(respond) as (endpoint, analysis_calls):
        operator = operator_file(tmp_path, monkeypatch, endpoint)
        svc = UiJobService(
            experiments_dir=jobs,
            out_dir=out,
            model_factory=model_factory,
            analysis_provider_file=operator,
        )
        try:
            with (
                UiJobServer(svc, port=0) as server,
                httpx.Client(base_url=server.url, trust_env=False, timeout=8) as client,
            ):
                run_ids = []
                for index, documents in enumerate(
                    (None, [attachment(synthetic_pdf((analysis_text,)))])
                ):
                    started = start(client, documents, req=f"req-execution-0{index}", headers={})
                    assert started.status_code == 201, started.text
                    run = started.json()["run_id"]
                    terminal = svc.wait_run(run, timeout_s=6)
                    assert terminal is not None and terminal.status == RunLifecycleStatus.COMPLETED
                    assert terminal.tool_calls_used == 0 and not terminal.objective.document_hashes
                    run_ids.append(run)
                assert not analysis_calls and len(models) == 2

                def normalize(model, run_id):
                    events = RunDB(out / run_id / NAME).events(run_id, after=0, limit=100)
                    (worker_id,) = {row["worker_run_id"] for row in events if row["worker_run_id"]}
                    capture = json.dumps(to_jsonable(model.calls), ensure_ascii=False)
                    # The worker system prompt declares a fresh trust nonce for each run.
                    capture, count = re.subn(
                        r"\[harness: trust_boundary=[0-9a-f]{16}\]",
                        "[harness: trust_boundary=<nonce>]",
                        capture,
                    )
                    assert count == 1
                    return capture.replace(run_id, "<run>").replace(worker_id, "<worker>")

                execution_calls = [
                    normalize(model, run_id) for model, run_id in zip(models, run_ids, strict=True)
                ]
                assert execution_calls[0] == execution_calls[1]
                planner, worker, *_ = models[0].calls
                assert "Write a synthetic greeting" in json.dumps(to_jsonable(planner))
                assert "Write hello without any tools." in json.dumps(to_jsonable(worker))
                assert worker[1] == []
                result = analyze(client, run_ids[1], (1,), headers={})
                assert result.status_code == 200 and result.json()["summary"] == analysis_output
                assert len(analysis_calls) == 1 and len(models) == 2
                assert analysis_text.encode() in analysis_calls[0][2]
                for model, run_id, prior in zip(models, run_ids, execution_calls, strict=True):
                    assert normalize(model, run_id) == prior
                    assert analysis_text not in prior and analysis_output not in prior
                    detached = tmp_path / f"detached-{run_id}.sqlite3"
                    RunDB(out / run_id / NAME).backup(detached)
                    assert analysis_text.encode() not in detached.read_bytes()
                    assert analysis_output.encode() not in detached.read_bytes()
        finally:
            svc.close()
