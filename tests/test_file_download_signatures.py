"""BUG-11: built-in content signatures of well-known target files confirm a traversal.

The contract: a configured traversal target that the host recognises (`/etc/passwd`,
`/etc/hosts`, `/proc/version`, `win.ini`, `WEB-INF/web.xml`, ...) reaches FAIL when one
probe response is that file in full and no normal or restoration response is, even when the
operator markers are a single string or name a line the target does not have. Everything else
stays REVIEW, and a proof quotes only fixed anchors, never file content.
"""

import json
from dataclasses import asdict

import pytest

from base_harness.config import ToolLimits
from base_harness.redaction import mask_record
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.file_download.observed import (
    ObservedDownloadCase,
    TraversalProfile,
    evaluate_observed,
)
from base_harness.tools.builtin.file_download.signatures import known_targets, signature_for
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

SEED_URL = "https://bank.test/consult/attachment/download?fileId=20241201_report.pdf"

# A distroless/busybox-style root file system: no `daemon` entry (BUG-11 stall).
DISTROLESS_PASSWD = (
    "root:x:0:0:root:/root:/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n"
    "nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n"
)
DEBIAN_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "kim.chulsoo:x:1000:1000:Kim Chulsoo,,,:/home/kim.chulsoo:/bin/bash\n"
)
SAMPLES = {
    "/etc/passwd": (DISTROLESS_PASSWD, ("root:x:0:0:",)),
    "/etc/group": ("root:x:0:\nwheel:x:10:root\nnogroup:x:65534:\n", ("root:x:0:",)),
    "/etc/hosts": (
        "# managed\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"
        "fe00::0\tip6-localnet\n10.20.30.40\tdb-primary.internal\n",
        ("localhost",),
    ),
    "/proc/version": (
        "Linux version 6.8.0-1015-aws (buildd@lcy02-amd64-061) (gcc-13 (Ubuntu 13.2.0) "
        "13.2.0, GNU ld 2.42) #16-Ubuntu SMP Mon Aug 19 19:38:17 UTC 2024\n",
        ("Linux version",),
    ),
    "/windows/win.ini": (
        "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
        "[files]\r\n[Mail]\r\nMAPI=1\r\n",
        ("[fonts]", "[extensions]", "[mci extensions]", "[files]", "[Mail]"),
    ),
    "/WEB-INF/web.xml": (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!-- descriptor -->\n'
        '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">\n'
        "  <context-param><param-name>db.password</param-name>"
        "<param-value>hunter2-secret</param-value></context-param>\n</web-app>\n",
        ("<web-app", "https://jakarta.ee/xml/ns/jakartaee", "</web-app>"),
    ),
    "/package.json": (
        '{\n  "name": "consult-api",\n  "version": "1.4.2",\n'
        '  "scripts": {"start": "node server.js"},\n  "dependencies": {"express": "^4.19.2"}\n}\n',
        ('"name"', '"version"', '"dependencies"', '"scripts"'),
    ),
}


def _record(cid, url, *, text="\ufffdPDF-1.7", status=200, media="application/pdf"):
    return {
        "run_id": "worker-1",
        "transaction_id": cid,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
            "auth_context_id": "auth-1",
        },
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {
                "state": "captured", "text": text, "bytes": len(text.encode()),
                "truncated": False,
            },
        },
        "execution": {"error": None, "timeout": False},
    }


def _run(profile, probe_bodies, *, seed_text="\ufffdPDF-1.7", failed=0, mutate=None):
    """Evaluate a full observed plan; `probe_bodies` maps probe number (1-based) to
    (text, status)."""
    seed = _record("seed", SEED_URL, text=seed_text)
    case = ObservedDownloadCase.from_record(
        seed, location="query", parameter="fileId", probe_values=None, profile=profile
    )
    records = [seed]
    for index, request in enumerate(case.plan()):
        record = _record(f"http-{index + 1}", request["url"], text=seed_text)
        if request["role"] == "probe" and index in probe_bodies:
            text, status = probe_bodies[index]
            record = _record(
                f"http-{index + 1}", request["url"], text=text, status=status,
                media="text/plain",
            )
        records.append(record)
    if mutate is not None:
        mutate(records)
    return evaluate_observed(case, records, failed)


def _quotes(finding):
    return [ref.quote for ref in finding.evidence if ref.field == "/response/body/text"]


# --- signature recognisers -------------------------------------------------------------


@pytest.mark.parametrize("target", sorted(SAMPLES))
def test_each_signature_recognises_its_file_and_quotes_only_fixed_anchors(target):
    text, anchors = SAMPLES[target]
    assert signature_for(target).match(text) == anchors
    # The published copy is redacted; every quoted anchor must still be readable there.
    record = _record("probe", SEED_URL, text=text, media="text/plain")
    masked = mask_record(record)["response"]["body"]["text"]
    assert all(anchor in masked for anchor in anchors)


def test_catalog_holds_no_secret_bearing_file():
    targets = {path.lower() for path in known_targets()}
    assert "/etc/passwd" in targets
    for secret_file in ("/etc/shadow", "/proc/self/environ", "/.env",
                        "/application.properties", "/application.yml"):
        assert signature_for(secret_file) is None
        assert secret_file not in targets


def test_signature_lookup_is_exact_except_windows_case():
    assert signature_for("/Windows/WIN.INI") is signature_for("/windows/win.ini")
    assert signature_for("/WINNT/win.ini") is not None
    assert signature_for("/ETC/PASSWD") is None
    assert signature_for("/etc/passwd/") is None
    assert signature_for("/opt/app/report.txt") is None


@pytest.mark.parametrize(
    "target,text",
    [
        # Only the superuser entry: one line is not a whole account table.
        ("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
        # A wrapper around real content (HTML error/preview page) is not the file.
        ("/etc/passwd", "<html><pre>" + DISTROLESS_PASSWD + "</pre></html>"),
        ("/etc/passwd", "File not found: ../../etc/passwd\nroot:x:0:0:\n"),
        ("/etc/passwd", json.dumps({"error": "denied", "content": DISTROLESS_PASSWD})),
        # A hashed superuser password is never quoted: no fixed anchor, no match.
        ("/etc/passwd", "root:$6$salt$hash:0:0:root:/root:/bin/sh\nbin:x:1:1::/:/sbin/nologin\n"),
        ("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534\n"),
        ("/etc/passwd", DISTROLESS_PASSWD.replace("\n", "\n\x00", 1)),
        ("/etc/passwd", "\ufffdPDF" + DISTROLESS_PASSWD),
        ("/etc/passwd", ""),
        ("/etc/hosts", "127.0.0.1 localhost\n"),
        ("/etc/hosts", "10.0.0.1 web\n10.0.0.2 db\n"),
        ("/etc/hosts", "127.0.0.1 localhost\ncafe: not-an-address\n"),
        ("/etc/hosts", "<h1>404</h1>\n127.0.0.1 localhost\n::1 localhost\n"),
        ("/proc/version", "Linux version\n"),
        ("/proc/version", "Linux version 6.8.0 (b@h) (gcc) #1 SMP\nextra line\n"),
        ("/windows/win.ini", "[fonts]\r\nkey=value\r\n"),
        ("/windows/win.ini", "<html>[fonts]</html>\n[extensions]\n"),
        ("/WEB-INF/web.xml", "<web-app><servlet/></web-app>"),
        ("/WEB-INF/web.xml",
         '<html><web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"></web-app>'),
        ("/WEB-INF/web.xml",
         '<web-application xmlns="https://jakarta.ee/xml/ns/jakartaee"></web-app>'),
        ("/package.json", '{"name": "x", "version": "1.0.0"}'),
        ("/package.json", '{"name": "x", "version": "latest", "dependencies": {}}'),
        ("/package.json", '{"error": "not found", "dependencies": {}}'),
        ("/package.json", "[1, 2, 3]"),
    ],
)
def test_signature_rejects_partial_wrapped_or_unrelated_bodies(target, text):
    assert signature_for(target).match(text) is None


# --- verifier: positive cases ----------------------------------------------------------


def test_distroless_passwd_fails_with_shipped_two_marker_config():
    """The shipped experiment markers require `daemon:x:`; the signature does not."""
    profile = TraversalProfile(
        "/etc/passwd", max_depth=2, expected_markers=("root:x:0:0:", "daemon:x:")
    )
    finding = _run(profile, {3: (DISTROLESS_PASSWD, 200)})
    assert (finding.verdict, finding.reason_code) == (
        Verdict.FAIL, "TRAVERSAL_TARGET_CONTENT_OBSERVED"
    )
    assert _quotes(finding) == ["root:x:0:0:"]
    assert {ref.call_id for ref in finding.evidence if ref.quote == "root:x:0:0:"} == {"http-4"}
    assert finding.missing_evidence == ()


@pytest.mark.parametrize("markers", [(), ("root:",), ("root:x:0:0:",)])
def test_passwd_fails_with_single_or_no_operator_marker(markers):
    profile = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=markers)
    finding = _run(profile, {2: (DEBIAN_PASSWD, 200)})
    assert finding.verdict is Verdict.FAIL
    assert _quotes(finding) == ["root:x:0:0:"]


@pytest.mark.parametrize("target", sorted(SAMPLES))
def test_every_known_target_fails_on_its_own_file(target):
    configured = "/Windows/win.ini" if target == "/windows/win.ini" else target
    text, anchors = SAMPLES[target]
    finding = _run(TraversalProfile(configured, max_depth=1), {1: (text, 200)})
    assert (finding.verdict, finding.reason_code) == (
        Verdict.FAIL, "TRAVERSAL_TARGET_CONTENT_OBSERVED"
    )
    assert tuple(_quotes(finding)) == anchors


def test_operator_markers_still_confirm_a_target_without_signature():
    profile = TraversalProfile(
        "/opt/app/canary.txt", max_depth=1, expected_markers=("canary-one", "canary-two")
    )
    finding = _run(profile, {1: ("canary-one canary-two\n", 200)})
    assert finding.verdict is Verdict.FAIL
    assert _quotes(finding) == ["canary-one", "canary-two"]


def test_proof_quotes_no_file_content_or_secret():
    profile = TraversalProfile("/etc/passwd", max_depth=1)
    finding = _run(profile, {1: (DEBIAN_PASSWD, 200)})
    assert finding.verdict is Verdict.FAIL
    published = json.dumps(asdict(finding), ensure_ascii=False)
    for content in ("kim.chulsoo", "Kim Chulsoo", "/home/", "/bin/bash", "daemon"):
        assert content not in published
    web = _run(TraversalProfile("/WEB-INF/web.xml", max_depth=1),
               {1: (SAMPLES["/WEB-INF/web.xml"][0], 200)})
    assert web.verdict is Verdict.FAIL
    published = json.dumps(asdict(web), ensure_ascii=False)
    assert "hunter2" not in published and "db.password" not in published
    hosts = _run(TraversalProfile("/etc/hosts", max_depth=1),
                 {1: (SAMPLES["/etc/hosts"][0], 200)})
    assert hosts.verdict is Verdict.FAIL
    published = json.dumps(asdict(hosts), ensure_ascii=False)
    assert "db-primary" not in published and "10.20.30.40" not in published


def test_tool_chain_records_signature_fail_and_marks_coverage():
    profile = TraversalProfile(
        "/etc/passwd", max_depth=2, expected_markers=("root:x:0:0:", "daemon:x:")
    )
    store = TransactionStore()
    specs = {
        tool.name: tool
        for tool in default_tools(store, ToolLimits(), file_download_profile=profile)
    }
    store.add("worker-1", _record("seed", SEED_URL))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    planned = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "seed", "mutation_location": "query", "parameter": "fileId"},
        context,
    )
    assert not planned.is_error
    requests = json.loads(planned.content)["requests"]
    ids = ["seed"]
    for index, request in enumerate(requests, 1):
        record = _record(f"http-{index}", request["url"])
        if index == 4:  # ../../etc/passwd
            record = _record(f"http-{index}", request["url"], text=DISTROLESS_PASSWD,
                             media="application/octet-stream")
        store.add("worker-1", record)
        ids.append(record["transaction_id"])
    verified = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert not verified.is_error
    finding = verified.findings[0]
    assert (finding.verdict, finding.reason_code) == (
        Verdict.FAIL, "TRAVERSAL_TARGET_CONTENT_OBSERVED"
    )
    # Settlement reads the cited IDs in collection order (no new ID, none skipped).
    assert list(dict.fromkeys(ref.call_id for ref in finding.evidence)) == ids
    # A conclusive verdict covers the surface for later equivalent attachments.
    store.add("worker-1", _record("again", SEED_URL))
    again = specs["file_download_plan"].handler(
        {"baseline_transaction_id": "again", "mutation_location": "query",
         "parameter": "fileId"},
        ToolContext("worker-1", "plan2", frozenset({"again"})),
    )
    assert again.content == "An equivalent download surface was already verified in this run"


# --- verifier: negative cases (never FAIL) --------------------------------------------


def _review(finding):
    assert finding.verdict is Verdict.REVIEW, finding
    assert finding.reason_code == "TRAVERSAL_CONTENT_INCONCLUSIVE"
    assert _quotes(finding) == []
    return finding


PASSWD = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=("root:",))


def test_benign_download_everywhere_is_review():
    _review(_run(PASSWD, {}))


def test_same_file_echo_is_review():
    _review(_run(PASSWD, {index: ("\ufffdPDF-1.7", 200) for index in range(1, 5)}))


def test_error_pages_are_review():
    _review(_run(PASSWD, {
        1: ("<html><body>File not found: /etc/passwd</body></html>", 200),
        2: ("<html><body>Invalid path</body></html>", 400),
        3: ("<html><pre>" + DISTROLESS_PASSWD + "</pre></html>", 200),
        4: (json.dumps({"error": "forbidden"}), 403),
    }))


def test_target_content_with_error_status_is_review():
    _review(_run(PASSWD, {3: (DISTROLESS_PASSWD, 404)}))


def test_baseline_that_is_already_the_target_file_is_review():
    """An attachment that is itself a passwd-format file cannot attribute a probe's copy."""
    _review(_run(PASSWD, {3: (DEBIAN_PASSWD, 200)}, seed_text=DISTROLESS_PASSWD))


@pytest.mark.parametrize("where", ["probe", "baseline"])
def test_truncated_capture_is_review(where):
    def truncate(records):
        index = 4 if where == "probe" else 1
        records[index]["response"]["body"]["truncated"] = True

    _review(_run(PASSWD, {3: (DISTROLESS_PASSWD, 200)}, mutate=truncate))


def test_unstable_restoration_or_auth_change_is_review():
    def restore_differs(records):
        records[-1]["response"]["body"]["text"] = "\ufffdPDF-1.6"

    def auth_changes(records):
        records[3]["request"]["auth_context_id"] = "auth-2"

    _review(_run(PASSWD, {3: (DISTROLESS_PASSWD, 200)}, mutate=restore_differs))
    _review(_run(PASSWD, {3: (DISTROLESS_PASSWD, 200)}, mutate=auth_changes))
    _review(_run(PASSWD, {3: (DISTROLESS_PASSWD, 200)}, failed=1))


def test_unknown_target_with_one_marker_is_review_and_says_why():
    profile = TraversalProfile("/opt/app/canary.txt", max_depth=1, expected_markers=("canary",))
    finding = _review(_run(profile, {1: ("canary\n", 200)}))
    assert any("2개 이상" in item for item in finding.missing_evidence)
    # Paired: a target with a built-in signature does not get that note.
    passwd = _review(_run(PASSWD, {}))
    assert not any("2개 이상" in item for item in passwd.missing_evidence)


def test_signature_of_another_known_file_does_not_confirm_the_configured_target():
    _review(_run(PASSWD, {3: (SAMPLES["/etc/hosts"][0], 200)}))
