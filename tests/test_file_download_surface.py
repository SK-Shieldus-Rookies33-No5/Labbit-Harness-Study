"""Observed download URLs can be inspected without Labbit-specific names."""

import json

import pytest

from base_harness.tools.builtin.file_download.surface import (
    inspect_download_url,
    surface_tools,
)
from base_harness.types import ToolContext


def test_query_and_path_downloads_expose_possible_inputs():
    query = inspect_download_url("https://one.test/api/export?documentKey=abc&lang=ko")
    path = inspect_download_url("https://two.test/files/42/content")
    assert [(point.location, point.parameter) for point in query] == [("query", "documentKey")]
    assert [(point.location, point.parameter) for point in path] == [("path_segment", "42")]
    assert not inspect_download_url("https://three.test/export?width=42")


def test_inspection_tool_only_accepts_observed_urls_and_never_sends_requests():
    observed = "https://example.test/download?file=sample.pdf"
    tool = surface_tools((observed,))[0]
    context = ToolContext("run-1", "inspect-1")
    result = tool.handler({"observation_id": "download-1"}, context)
    assert not result.is_error
    data = json.loads(result.content)
    assert data["confirmed_selector"] is False
    assert data["possible_inputs"][0]["parameter"] == "file"
    assert tool.handler({"url": "https://example.test/other"}, context).is_error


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
        surface_tools((url,))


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
        surface_tools((url,))
    assert url not in str(exc.value) and "private" not in str(exc.value)


def test_observation_snapshot_and_model_output_hide_values():
    urls = ["https://host.test/files/private-filename.pdf?documentKey=private-value&lang=private"]
    tool = surface_tools(urls)[0]
    urls.append("https://other.test/files/x")
    ctx = ToolContext("run", "inspect")
    output = tool.handler({"observation_id": "download-1"}, ctx)
    assert not output.is_error
    points = json.loads(output.content)["possible_inputs"]
    assert [(p["parameter"], p["path_segment_index"]) for p in points] == [
        ("documentKey", None),
        (None, 2),
    ]
    assert "private" not in json.dumps(tool.function_schema()) + output.content
    assert tool.handler({"observation_id": "download-2"}, ctx).is_error


def test_duplicate_decoded_names_and_segments_are_not_unique():
    assert not inspect_download_url("https://host.test/files/a/%61?file=one&%66ile=two")
