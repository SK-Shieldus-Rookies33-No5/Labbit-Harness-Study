"""운영자 케이스에서 요청 순서가 보존된다."""

import json

import pytest

from base_harness.tools.builtin.file_download.case import TraversalCase
from base_harness.tools.builtin.file_download.plan import file_download_plan_tool
from base_harness.types import ToolContext


def test_returns_operator_plan_without_network_request():
    case = TraversalCase(
        case_id="download-1",
        baseline_url="https://example.test/download?file=normal.txt",
        parameter="file",
        probe_values=("outside.txt",),
        normal_marker="normal-file-marker-12345",
        outside_marker="outside-file-marker-12345",
    )
    tool = file_download_plan_tool(case)
    output = tool.handler({}, ToolContext("run", "plan"))
    data = json.loads(output.content)
    assert [item["role"] for item in data["requests"]] == [
        "baseline",
        "probe",
        "restoration",
    ]
    assert data["requests"][1]["url"] == "https://example.test/download?file=outside.txt"
    assert output.findings == ()


def _case(**overrides):
    return TraversalCase(
        **(
            {
                "case_id": "public-case",
                "baseline_url": "https://example.test/files?file=one.txt",
                "parameter": "file",
                "probe_values": ("two.txt",),
                "normal_marker": "normal-marker-123456",
                "outside_marker": "outside-marker-123456",
            }
            | overrides
        )
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"baseline_url": "https://:private@example.test/files?file=a"},
        {"baseline_url": "https://example.test:bad/files?file=a"},
        {"baseline_url": "https://example.test/files?file=a&%74oken=private"},
        {"baseline_url": "https://example.test/files?file=a&note=private"},
        {"baseline_url": "https://example.test/files?file=a&%66ile=b"},
        {"baseline_url": "https://example.test/files;sid=private?file=a"},
        {"request_headers": (("Authorization", "private"),)},
        {"request_headers": (("X-Context", "private"),)},
        {"request_headers": (("Cache-Control", "no-cache\r\nprivate"),)},
        {"probe_values": ("../private?token=x",)},
        {"probe_values": ("../private%2",)},
        {"probe_values": ("private%250Aname",)},
        {"probe_values": ("private%3Fname%3Dvalue",)},
        {
            "mutation_location": "path_segment",
            "baseline_url": "https://example.test/files/name",
            "parameter": "name",
            "probe_values": ("..",),
        },
        {"outside_confirmed": 1},
        {"denial_marker": "marker"},
        {
            "mutation_location": "path_segment",
            "baseline_url": "https://example.test/files/foo/%66oo",
            "parameter": "foo",
        },
    ],
)
def test_invalid_or_private_case_is_rejected_before_registration(changes):
    with pytest.raises(ValueError) as exc:
        _case(**changes)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("headers", [(), (("Cache-Control", "no-cache"),)])
def test_public_plan_fields_match_http_contract(headers):
    from jsonschema import Draft202012Validator

    from base_harness.config import ToolLimits
    from base_harness.tools.builtin import default_tools
    from base_harness.tools.transactions import TransactionStore

    specs = {t.name: t for t in default_tools(TransactionStore(), ToolLimits())}
    assert "file_download_plan" in specs
    assert "file_download_verify" in specs
    validator = Draft202012Validator(specs["http_request"].parameters)
    case = _case(request_headers=headers)
    tool = file_download_plan_tool(case)
    ctx = ToolContext("run", "plan")
    assert tool.handler({"url": "unregistered"}, ctx).is_error
    with pytest.raises(ValueError):
        case.probe_url("unregistered")
    output = tool.handler({}, ctx)
    assert not output.findings
    for marker in (case.normal_marker, case.outside_marker, case.denial_marker):
        assert marker not in output.content
    for entry in json.loads(output.content)["requests"]:
        args = {k: v for k, v in entry.items() if k != "role"}
        validator.validate(args)
        assert args.get("headers", {}) == dict(headers)


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"probe_values": ("../canary.txt",)}, "file=..%2Fcanary.txt"),
        ({"probe_values": ("..%2Fcanary.txt",)}, "file=..%252Fcanary.txt"),
        (
            {
                "baseline_url": "https://example.test/files/normal.txt",
                "parameter": "normal.txt",
                "mutation_location": "path_segment",
                "probe_values": ("../canary.txt",),
            },
            "/files/..%2Fcanary.txt",
        ),
    ],
)
def test_operator_traversal_probe_is_planned(changes, expected):
    case = _case(**changes)
    assert expected in case.plan()[1]["url"]
