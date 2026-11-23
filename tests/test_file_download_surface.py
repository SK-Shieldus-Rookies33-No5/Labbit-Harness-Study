"""Observed download URLs can be inspected without Labbit-specific names."""

import json

import pytest

from base_harness.tools.builtin.file_download.surface import (
    file_download_find_candidates_tool,
    inspect_download_url,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_query_and_path_downloads_expose_possible_inputs():
    query = inspect_download_url("https://one.test/api/export?documentKey=abc&lang=ko")
    path = inspect_download_url("https://two.test/files/42/content")
    assert [(point.location, point.parameter) for point in query] == [
        ("query", "documentKey"),
        ("query", "lang"),
    ]
    assert [(point.location, point.parameter) for point in path] == [("path_segment", "42")]
    assert [
        (point.location, point.parameter)
        for point in inspect_download_url("https://three.test/export?width=42")
    ] == [("query", "width")]


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "https://user:pass@example.test/download",
        "https://example.test/a#part",
    ],
)
def test_invalid_observed_url_is_rejected(url):
    with pytest.raises(ValueError):
        inspect_download_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://@host.test/a",
        "https://:private@host.test/a",
        "https://host.test:bad/a",
        "https://host.test/a?file=x&api%4Bey=private",
        "https://host.test/a?X-Amz-Signature=private",
        "https://host.test/a;sid=private",
        "https://host.test/%2e%2e/a",
        "https://host.test/a%2Fb",
        "https://host.test/a?file=%0a",
        "https://host.test/a?file=%ff",
    ],
)
def test_private_or_ambiguous_url_is_rejected_without_echo(url):
    with pytest.raises(ValueError) as exc:
        inspect_download_url(url)
    assert url not in str(exc.value) and "private" not in str(exc.value)


def test_candidate_output_hides_file_values_and_requires_same_run_evidence():
    store = TransactionStore()
    store.add(
        "run",
        {
            "run_id": "run",
            "transaction_id": "http-1",
            "request": {
                "method": "GET",
                "url": "https://host.test/files/private-filename.pdf?documentKey=private-value",
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/pdf"}],
                "body": {"state": "captured", "text": "pdf", "truncated": False},
            },
        },
    )
    tool = file_download_find_candidates_tool(store)
    ctx = ToolContext("run", "inspect", frozenset({"http-1"}))
    output = tool.handler({"transaction_ids": ["http-1"]}, ctx)
    assert not output.is_error
    points = json.loads(output.content)["candidates"][0]["possible_inputs"]
    assert [(p["location"], p["parameter"], p["path_segment_index"]) for p in points] == [
        ("query", "documentKey", None),
        ("path_segment", None, 2),
    ]
    assert "private" not in json.dumps(tool.function_schema()) + output.content
    assert tool.handler({"transaction_ids": ["http-1"]}, ToolContext("other", "inspect")).is_error


def test_duplicate_decoded_names_and_segments_are_not_unique():
    assert not inspect_download_url("https://host.test/files/a/%61?file=one&%66ile=two")


def test_filename_value_precedes_directory_without_parameter_name_rules():
    points = inspect_download_url(
        "https://host.test/get?location=/public/docs/&resource=report.pdf&locale=ko"
    )
    assert [(point.parameter, point.basis) for point in points] == [
        ("resource", "filename-shaped value"),
        ("location", "path-shaped value"),
        ("locale", "observed query value"),
    ]
