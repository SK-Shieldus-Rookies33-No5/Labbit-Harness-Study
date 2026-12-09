"""sqlmap_sqli_scan의 탐지 정확도 옵션: 허용 범위, argv 결합, 기록, 금지 옵션 부재를 검증한다.

Contract owner: `base_harness.tools.builtin.sqli.sqlmap` (schema, `resolve_arguments`,
`_validate_arguments`, `_detection_options`, `_sensitive_values`). A broken contract would let a
call reach sqlmap with a prohibited option (risk 3, a raw flag smuggled in a value, a stacked or
time-based fragment in prefix/suffix), let -p name more than one parameter, record an option
sqlmap silently ignores, or leave an option-only credential in a durable artifact. sqlmap's own
parsing (-p urldecode and split, --string escape decoding, comparison precedence) is read from
the real checkout in the review notes; these tests use scripted scanners and cannot show how
sqlmap reads the request.
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from base_harness.config import Approval, PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin.sqli.sqlmap import (
    _PERMITTED_TECHNIQUE_LETTERS,
    _TECHNIQUES,
    _sensitive_values,
    _validate_arguments,
    sqlmap_scan_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus, to_jsonable
from tests.test_sqlmap_tool import ARGS, _negative, recording_scanner, seen

NEW_OPTIONS = {
    "level": 5,
    "risk": 2,
    "dbms": "postgresql",
    "prefix": "')",
    "suffix": "-- ",
    "match_string": "Welcome back",
    "skip_heuristics": True,
}
EXPECTED_TOKENS = [
    "--level=5",
    "--risk=2",
    "--dbms=postgresql",
    "--prefix=')",
    "--suffix=-- ",
    "--string=Welcome back",
    "--skip-heuristics",
]
# sqlmap options a call must never be able to reach, by any spelling of the arguments.
PROHIBITED_OPTIONS = (
    "--tamper", "--os-shell", "--os-pwn", "--os-cmd", "--sql-shell", "--sql-query",
    "--file-read", "--file-write", "--file-dest", "--dump", "--dump-all", "--eval", "--proxy",
    "--tor", "--risk=3", "--technique=T", "--technique=S", "--technique=Q",
)


def _tool(tmp_path, store=None, executable=None):
    return sqlmap_scan_tool(
        store or TransactionStore(), executable=executable or recording_scanner(tmp_path),
        artifact_root=tmp_path / "artifacts",
    )


def _executor(tool, url="http://127.0.0.1:9/login", method="POST"):
    registry = ToolRegistry()
    registry.register(tool)
    guard = DefaultPolicyGuard(PolicyConfig(approvals=(
        Approval("A-1", tool.name, method, url),)))
    return DefaultToolExecutor(registry, guard, ToolLimits(timeout_s=5))


def _flagged(argv):
    """argv tokens that are options or switches, by their name before any '='."""
    return [token.split("=", 1)[0] for token in argv if token.startswith("-")]


def _run(tmp_path, arguments):
    _tool(tmp_path).handler(arguments, ToolContext("run", "scan", timeout_s=3))
    return seen(tmp_path)["argv"]


# ------------------------------------------------------------------------------- schema


def test_schema_offers_the_detection_options_within_their_safe_bounds(tmp_path):
    properties = _tool(tmp_path).parameters["properties"]
    assert (properties["level"]["minimum"], properties["level"]["maximum"]) == (1, 5)
    assert properties["level"]["default"] == 1
    assert (properties["risk"]["minimum"], properties["risk"]["maximum"]) == (1, 2)
    assert properties["risk"]["default"] == 1
    assert properties["dbms"]["enum"] == [
        "db2", "firebird", "h2", "informix", "mariadb", "mssql", "mysql", "oracle",
        "postgresql", "sqlite", "sybase",
    ]
    for name, limit in (("prefix", 16), ("suffix", 16), ("match_string", 128),
                        ("not_string", 128)):
        assert properties[name]["type"] == "string"
        assert (properties[name]["minLength"], properties[name]["maxLength"]) == (1, limit)
    assert (properties["match_code"]["minimum"], properties["match_code"]["maximum"]) == (
        100, 599,
    )
    for name in ("skip_heuristics", "titles", "text_only"):
        assert properties[name] == {**properties[name], "type": "boolean", "default": False}


def test_schema_offers_no_raw_flag_or_prohibited_sqlmap_option(tmp_path):
    parameters = _tool(tmp_path).parameters
    assert parameters["additionalProperties"] is False
    offered = set(parameters["properties"])
    for name in ("tamper", "os_shell", "sql_shell", "file_read", "file_write", "dump", "eval",
                 "proxy", "tor", "extra_args", "options", "flags", "regexp", "time_sec"):
        assert name not in offered
    # The technique table is untouched by the new options: E, B and U only.
    assert frozenset("EBU") == _PERMITTED_TECHNIQUE_LETTERS
    assert set("".join(_TECHNIQUES.values())) <= _PERMITTED_TECHNIQUE_LETTERS


# ------------------------------------------------------------------------------ argv


def test_every_detection_option_reaches_sqlmap_as_one_bound_token(tmp_path):
    argv = _run(tmp_path, dict(ARGS, **NEW_OPTIONS))
    for token in EXPECTED_TOKENS:
        assert argv.count(token) == 1, token
    assert "--risk=1" not in argv and "--level=1" not in argv
    # The fixed safety options stay as they were.
    assert "--technique=B" in argv and argv[argv.index("-p") + 1] == "password"
    for option in ("--batch", "--threads=1", "--fresh-queries", "--skip-waf",
                   "--ignore-redirects"):
        assert option in argv


@pytest.mark.parametrize(("change", "token"), [
    ({"match_code": 302}, "--code=302"),
    ({"not_string": "Invalid credentials"}, "--not-string=Invalid credentials"),
    ({"titles": True}, "--titles"),
    ({"text_only": True}, "--text-only"),
    ({"match_string": "로그인 성공"}, "--string=로그인 성공"),
])
def test_each_comparison_option_reaches_sqlmap_on_its_own(tmp_path, change, token):
    argv = _run(tmp_path, dict(ARGS, **change))
    assert argv.count(token) == 1
    others = {"--code", "--string", "--not-string", "--titles", "--text-only"}
    assert set(_flagged(argv)) & others == {token.split("=", 1)[0]}


def test_default_call_sends_risk_1_level_1_and_no_detection_option(tmp_path):
    argv = _run(tmp_path, {key: value for key, value in ARGS.items() if key != "level"})
    assert "--level=1" in argv and "--risk=1" in argv
    for name in ("--dbms", "--prefix", "--suffix", "--string", "--not-string", "--code",
                 "--skip-heuristics", "--titles", "--text-only"):
        assert name not in _flagged(argv)


@pytest.mark.parametrize("level", [1, 2, 3, 4, 5])
def test_each_level_reaches_sqlmap(tmp_path, level):
    assert f"--level={level}" in _run(tmp_path, dict(ARGS, level=level))


@pytest.mark.parametrize("dbms", [
    "db2", "firebird", "h2", "informix", "mariadb", "mssql", "mysql", "oracle", "postgresql",
    "sqlite", "sybase",
])
def test_each_dbms_hint_reaches_sqlmap(tmp_path, dbms):
    assert f"--dbms={dbms}" in _run(tmp_path, dict(ARGS, dbms=dbms))


@pytest.mark.parametrize(("name", "flag", "value"), [
    ("prefix", "--prefix", "--"),
    ("suffix", "--suffix", "-- #"),
    ("match_string", "--string", "--dump --file-read=/etc/passwd"),
    ("not_string", "--not-string", "--proxy=http://evil.test"),
    ("match_string", "--string", "-p id --risk=3 --technique=T"),
    ("match_string", "--string", "--os-shell"),
])
def test_a_value_shaped_like_an_option_stays_bound_to_its_own_option(
    tmp_path, name, flag, value
):
    baseline_dir = tmp_path / "baseline"
    baseline_dir.mkdir()
    baseline = _run(baseline_dir, ARGS)
    argv = _run(tmp_path, dict(ARGS, **{name: value}))
    # Exactly one token more than the same call without the option: the bound option itself.
    # Nothing in the value became a token of its own.
    assert len(argv) == len(baseline) + 1
    assert argv.count(f"{flag}={value}") == 1
    assert sorted(_flagged(argv)) == sorted([*_flagged(baseline), flag])
    for option in PROHIBITED_OPTIONS:
        assert option not in argv
    assert argv.count("-p") == 1 and argv[argv.index("-p") + 1] == "password"
    assert "--risk=1" in argv and "--technique=B" in argv


def test_no_argument_combination_reaches_a_prohibited_option(tmp_path):
    argv = _run(tmp_path, dict(ARGS, **NEW_OPTIONS, technique="auto"))
    flagged = set(_flagged(argv))
    for option in ("--tamper", "--os-shell", "--sql-shell", "--file-read", "--file-write",
                   "--dump", "--eval", "--proxy", "--tor"):
        assert option not in flagged
    technique = next(token for token in argv if token.startswith("--technique="))
    assert set(technique.split("=", 1)[1]) <= set("EBU")
    assert next(token for token in argv if token.startswith("--risk=")) == "--risk=2"


# ------------------------------------------------------------- finding 1: -p splitting

# sqlmap urldecodes -p ('%XX', '+' as a space), splits it on ',', '|' and ';' and strips each
# piece (lib/core/option.py, PARAMETER_SPLITTING_REGEX): each of these could name another or
# several parameters.
SPLITTING_NAMES = [
    "a,b", "a|b", "a;b", "a%2Cb", "a%2cb", "a%7Cb", "a%3Bb", "a%3b", "a%2C", "%2Cid",
    "a+b", "a b", "a\tb", "a\u00a0b", "a\u3000b", "id%20", "a%00", "a%25",
]


@pytest.mark.parametrize("name", SPLITTING_NAMES)
def test_a_parameter_name_sqlmap_could_decode_or_split_is_refused(tmp_path, name):
    arguments = dict(ARGS, method="GET", body="", url="http://127.0.0.1:9/login?q=1",
                     parameter=name)
    with pytest.raises(ValueError, match="parameter must name exactly one parameter"):
        _validate_arguments(arguments, urlsplit(arguments["url"]))
    tool = _tool(tmp_path)
    executor = _executor(tool, url="http://127.0.0.1:9/login?q=1", method="GET")
    refused = executor.execute(ToolCall("bad", tool.name, arguments), ToolContext("run", "bad"))
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert not (tmp_path / "seen.json").exists()
    allowed = executor.execute(ToolCall("ok", tool.name, dict(arguments, parameter="q")),
                               ToolContext("run", "ok", timeout_s=3))
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "A-1"


@pytest.mark.parametrize("name", ["user_id", "a[]", "a.b", "a-b", "a:b", "userId2"])
def test_a_plain_parameter_name_reaches_sqlmap_as_the_single_p_value(tmp_path, name):
    url = f"http://127.0.0.1:9/login?{name}=1"
    argv = _run(tmp_path, dict(ARGS, method="GET", body="", url=url, parameter=name))
    assert argv.count("-p") == 1 and argv[argv.index("-p") + 1] == name


# ----------------------------------------------------- finding 2: prefix/suffix allowlist

BOUNDARIES = ["'", "')", '"))', "') -- ", "'#", "' /*", "*/ '", "%' ", "[", "])", "--", "-- #"]
UNSAFE_BOUNDARIES = [
    "';",                       # stacked query
    "'; --",
    "' AND SLEEP(5)-- ",        # time-based
    "'||pg_sleep(5)--",         # 16 characters: refused for its content, not its length
    "';WAITFOR--",
    "'; WAITFOR DELAY '0:0:5'--",
    "' || pg_sleep(5)--",
    "' OR '1'='1",
    "1",                        # a digit
    "a",                        # a letter
    "-",                        # a lone dash is no comment marker
    "' -- -",
    "*",
    "/",
    "'+'",
    "'||'",
    "%27",
    "\\'",
    "'\n",
    "'\r",
    "'\x00",
    "\uff07",
]


@pytest.mark.parametrize("value", BOUNDARIES)
@pytest.mark.parametrize(("name", "flag"), [("prefix", "--prefix"), ("suffix", "--suffix")])
def test_a_boundary_token_prefix_or_suffix_reaches_sqlmap(tmp_path, name, flag, value):
    assert f"{flag}={value}" in _run(tmp_path, dict(ARGS, **{name: value}))


@pytest.mark.parametrize("value", UNSAFE_BOUNDARIES)
@pytest.mark.parametrize("name", ["prefix", "suffix"])
def test_prefix_or_suffix_carrying_sql_beyond_boundary_tokens_is_refused(tmp_path, name, value):
    arguments = dict(ARGS, **{name: value})
    with pytest.raises(ValueError, match=f"{name} may hold only quotes"):
        _validate_arguments(arguments, urlsplit(arguments["url"]))
    tool = _tool(tmp_path)
    refused = _executor(tool).execute(ToolCall("bad", tool.name, arguments),
                                      ToolContext("run", "bad"))
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert not (tmp_path / "seen.json").exists()


@pytest.mark.parametrize("name", ["prefix", "suffix"])
def test_prefix_or_suffix_is_at_most_16_characters(name):
    arguments = dict(ARGS, **{name: "(" * 16})
    _validate_arguments(arguments, urlsplit(arguments["url"]))
    with pytest.raises(ValueError, match=f"{name} must be a string of 1 to 16 characters"):
        _validate_arguments(dict(ARGS, **{name: "(" * 17}), urlsplit(ARGS["url"]))


# ---------------------------------------------- finding 3a: escapes and comparison order

ESCAPED = ["line\\nbreak", "\\x41", "a\\\\b", "\\t", "C:\\path", "\\r\\n", "ok\\"]


@pytest.mark.parametrize("value", ESCAPED)
@pytest.mark.parametrize("name", ["match_string", "not_string"])
def test_match_text_with_a_backslash_escape_is_refused(tmp_path, name, value):
    arguments = dict(ARGS, **{name: value})
    with pytest.raises(ValueError, match=f"{name} must not contain a backslash"):
        _validate_arguments(arguments, urlsplit(arguments["url"]))
    with pytest.raises(ValueError, match="must not contain a backslash"):
        _tool(tmp_path).handler(arguments, ToolContext("run", "scan", timeout_s=3))
    assert not (tmp_path / "seen.json").exists()


@pytest.mark.parametrize("value", ["line n break", "x41", "a/b", 'say "hi"', "100%"])
def test_match_text_without_a_backslash_reaches_sqlmap_unchanged(tmp_path, value):
    assert f"--string={value}" in _run(tmp_path, dict(ARGS, match_string=value))


# sqlmap compares by --string/--not-string first, then --code, then the page ratio that
# --titles (before --text-only) shapes; an option a higher one shadows is refused.
SHADOWED = [
    ({"match_string": "ok", "match_code": 200}, "match_code is not used by sqlmap"),
    ({"not_string": "no", "match_code": 200}, "match_code is not used by sqlmap"),
    ({"match_string": "ok", "titles": True}, "titles and text_only are not used"),
    ({"not_string": "no", "text_only": True}, "titles and text_only are not used"),
    ({"match_code": 200, "titles": True}, "titles and text_only are not used"),
    ({"match_code": 200, "text_only": True}, "titles and text_only are not used"),
    ({"titles": True, "text_only": True}, "at most one of titles or text_only"),
    ({"match_string": "yes", "not_string": "no"}, "at most one of match_string or not_string"),
]


@pytest.mark.parametrize(("change", "message"), SHADOWED)
def test_a_comparison_option_sqlmap_would_ignore_is_refused(tmp_path, change, message):
    arguments = dict(ARGS, **change)
    with pytest.raises(ValueError, match=message):
        _validate_arguments(arguments, urlsplit(arguments["url"]))
    tool = _tool(tmp_path)
    executor = _executor(tool)
    refused = executor.execute(ToolCall("bad", tool.name, arguments), ToolContext("run", "bad"))
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert not (tmp_path / "seen.json").exists()
    # Each option alone is still accepted under the same approval.
    first = dict(ARGS, **dict([next(iter(change.items()))]))
    allowed = executor.execute(ToolCall("ok", tool.name, first),
                               ToolContext("run", "ok", timeout_s=3))
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "A-1"


def test_match_code_alone_is_the_comparison_sqlmap_receives(tmp_path):
    argv = _run(tmp_path, dict(ARGS, match_code=302, skip_heuristics=True))
    assert "--code=302" in argv
    assert not {"--string", "--not-string", "--titles", "--text-only"} & set(_flagged(argv))


# ---------------------------------------------------------------------------- rejection

INVALID = [
    ({"level": 0}, "level must be an integer from 1 to 5"),
    ({"level": 6}, "level must be an integer from 1 to 5"),
    ({"level": True}, "level must be an integer from 1 to 5"),
    ({"risk": 0}, "risk must be an integer from 1 to 2"),
    ({"risk": 3}, "risk must be an integer from 1 to 2"),
    ({"risk": "2"}, "risk must be an integer from 1 to 2"),
    ({"dbms": "access"}, "dbms must be one of"),
    ({"dbms": "PostgreSQL"}, "dbms must be one of"),
    ({"dbms": "mysql,postgresql"}, "dbms must be one of"),
    ({"prefix": ""}, "prefix must be a string of 1 to 16 characters"),
    ({"prefix": "(" * 17}, "prefix must be a string of 1 to 16 characters"),
    ({"suffix": "(" * 17}, "suffix must be a string of 1 to 16 characters"),
    ({"match_string": "x" * 129}, "match_string must be a string of 1 to 128 characters"),
    ({"not_string": "x" * 129}, "not_string must be a string of 1 to 128 characters"),
    ({"prefix": "')\r\n--"}, "prefix may hold only"),
    ({"suffix": "-- \x00"}, "suffix may hold only"),
    ({"match_string": "ok\r"}, "match_string must not contain"),
    ({"match_string": "ok\n"}, "match_string must not contain"),
    ({"match_string": "o\x00k"}, "match_string must not contain"),
    ({"not_string": "a\tb"}, "not_string must not contain"),
    # sqlmap strips these quote characters from a token's end and exits on a fullwidth comma.
    ({"match_string": "Welcome\u201d"}, "match_string must not contain"),
    ({"not_string": "a\uff0cb"}, "not_string must not contain"),
    ({"match_code": 99}, "match_code must be an HTTP status code from 100 to 599"),
    ({"match_code": 600}, "match_code must be an HTTP status code from 100 to 599"),
    ({"match_code": "200"}, "match_code must be an HTTP status code from 100 to 599"),
    ({"match_code": True}, "match_code must be an HTTP status code from 100 to 599"),
    ({"skip_heuristics": "true"}, "skip_heuristics must be a boolean"),
    ({"titles": 1}, "titles must be a boolean"),
    ({"text_only": "yes"}, "text_only must be a boolean"),
]


@pytest.mark.parametrize(("change", "message"), INVALID)
def test_out_of_range_or_unsafe_option_is_refused_by_the_host_validation(change, message):
    arguments = dict(ARGS, **change)
    with pytest.raises(ValueError, match=message):
        _validate_arguments(arguments, urlsplit(arguments["url"]))


@pytest.mark.parametrize(("change", "message"), INVALID)
def test_out_of_range_or_unsafe_option_never_starts_the_scanner(tmp_path, change, message):
    with pytest.raises(ValueError, match=message):
        _tool(tmp_path).handler(dict(ARGS, **change), ToolContext("run", "scan", timeout_s=3))
    assert not (tmp_path / "seen.json").exists()
    assert not (tmp_path / "artifacts/run/scan/request.json").exists()


@pytest.mark.parametrize("change", [
    {"level": 6}, {"risk": 3}, {"dbms": "access"}, {"prefix": "a"}, {"suffix": "';"},
    {"match_string": "a\nb"}, {"match_string": "a\\nb"}, {"match_code": 99}, {"match_code": 600},
    {"prefix": "(" * 17}, {"match_string": "x" * 129}, {"parameter": "a,password"},
    {"tamper": "space2comment"}, {"os_shell": True}, {"dump": True}, {"eval": "1"},
    {"proxy": "http://127.0.0.1:8080"}, {"extra_args": ["--os-shell"]},
])
def test_policy_layer_refuses_invalid_or_unknown_options_and_keeps_the_approval(
    tmp_path, change
):
    tool = _tool(tmp_path)
    executor = _executor(tool)
    refused = executor.execute(
        ToolCall("bad", tool.name, dict(ARGS, **change)), ToolContext("run", "bad")
    )
    assert refused.status is ToolStatus.INVALID_ARGS
    assert not (tmp_path / "seen.json").exists()
    # The approved call is still there for a valid set of options (an always-refusing
    # implementation fails here).
    allowed = executor.execute(
        ToolCall("ok", tool.name, dict(ARGS, **NEW_OPTIONS)),
        ToolContext("run", "ok", timeout_s=3),
    )
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "A-1"
    assert "--risk=2" in seen(tmp_path)["argv"]


# ------------------------------------------------------------ finding 3b: option secrets


def echoing_scanner(path: Path) -> Path:
    """A scanner that echoes its argv and its match text into every output sqlmap writes:
    console, traffic, HAR (request and response) and report. It records the argv it got in
    `path/seen.json`, outside the artifact directory."""
    script = path / "echoing_sqlmap.py"
    script.write_text(r'''
import json, socket, sys
from urllib.parse import urlsplit
argv = sys.argv[1:]
json.dump({"argv": argv}, open(__SEEN__, "w"))
def option(prefix):
    return next((v.split("=", 1)[1] for v in argv if v.startswith(prefix)), "")
text = option("--string=") or option("--not-string=")
print("sqlmap argv:", " ".join(argv))
print(f"[INFO] you provided '{text}' as the string to match")
request = open(argv[argv.index("-r") + 1]).read()
authority = next(line.split(":", 1)[1].strip()
                 for line in request.splitlines() if line.lower().startswith("host:"))
gateway = urlsplit("//" + authority)
with socket.create_connection((gateway.hostname, gateway.port)) as connection:
    connection.sendall(f"POST /login HTTP/1.1\r\nHost: {authority}\r\n"
                       "Connection: close\r\nContent-Length: 0\r\n\r\n".encode())
    connection.recv(1024)
with open(argv[argv.index("-t") + 1], "w") as output:
    output.write(f"HTTP request [#1]:\nPOST /login HTTP/1.1\nX-Note: {text}\n\n"
                 f"HTTP response [#1]:\n200 OK\n\n<p>{text}</p>\n")
entry = {
    "startedDateTime": "2026-01-01T00:00:00Z", "time": 2,
    "request": {"method": "POST", "url": "http://127.0.0.1:9/login", "httpVersion": "HTTP/1.1",
                "headers": [], "postData": {"text": "user=foo&password=bar"}},
    "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
                 "content": {"text": f"<p>{text}</p>"}},
}
json.dump({"log": {"entries": [entry]}}, open(option("--har="), "w"))
json.dump({"success": True, "error": [f"no match for {text}"],
           "meta": {"sqlmap_version": "fake/1"}}, open(option("--report-json="), "w"))
'''.replace("__SEEN__", repr(str(path / "seen.json"))))
    return script


OPTION_SECRETS = [
    ({"match_string": "token=Q7f2-opt-only-secret"}, "Q7f2-opt-only-secret"),
    ({"match_string": '"session": "Q7f2optonlysecret"'}, "Q7f2optonlysecret"),
    ({"match_string": "Bearer Q7f2optonlysecretBearer"}, "Q7f2optonlysecretBearer"),
    ({"not_string": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.Q7f2sig"},
     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.Q7f2sig"),
    ({"match_string": "Authorization: Basic UTdmMjpvcHRvbmx5"}, "UTdmMjpvcHRvbmx5"),
    ({"match_string": "Welcome Q7f2-corp-name", "sensitive_values": ["Q7f2-corp-name"]},
     "Q7f2-corp-name"),
]


@pytest.mark.parametrize(("change", "secret"), OPTION_SECRETS)
def test_an_option_only_secret_never_reaches_a_durable_artifact(tmp_path, change, secret):
    store = TransactionStore()
    store.bind_worker("run", "main", "sqlmap")
    tool = _tool(tmp_path, store=store, executable=echoing_scanner(tmp_path))
    output = tool.handler(dict(ARGS, **change), ToolContext("run", "scan", timeout_s=3))
    directory = tmp_path / "artifacts/run/scan"
    written = sorted(path for path in directory.rglob("*") if path.is_file())
    assert {path.name for path in written} >= {
        "request.json", "console.log", "traffic.txt", "traffic.har", "report.json",
        "manifest.json",
    }
    for path in written:
        assert secret.encode() not in path.read_bytes(), path.name
    request = json.loads((directory / "request.json").read_text())
    option = next(name for name in ("match_string", "not_string") if name in change)
    assert request[option] != change[option] and request[option]
    # Imported transactions, the finding and the tool output carry no copy either.
    for transaction_id in store.ids("run"):
        assert secret not in json.dumps(to_jsonable(store.get("run", transaction_id)))
    assert secret not in json.dumps(to_jsonable(output))
    # sqlmap itself still received the real value: masking is for durable records only.
    assert secret in " ".join(seen(tmp_path)["argv"])


def test_option_secrets_mask_only_the_credential_not_the_whole_match_text():
    values = _sensitive_values(dict(ARGS, match_string="Hi token=Q7f2-opt-only-secret"))
    assert "Q7f2-opt-only-secret" in values
    assert "Hi token=Q7f2-opt-only-secret" not in values
    # Plain match text is no secret: a value keyed by a benign name and a short value are kept.
    plain = _sensitive_values(dict(ARGS, match_string='"status": "active", token=ab'))
    assert "active" not in plain and "ab" not in plain


def _bound_store(*secrets, incomplete=False):
    store = TransactionStore()
    store.bind_worker("worker", "main", "sqlmap")
    if secrets:
        store.register_run_secrets("worker", *secrets)
    if incomplete:
        store.mark_run_secret_coverage_incomplete("worker")
    return store


@pytest.mark.parametrize("name", ["match_string", "not_string"])
def test_an_option_carrying_a_run_secret_is_refused_before_it_costs_an_approval(
    tmp_path, name
):
    store = _bound_store("Zx9-run-secret-77")
    tool = _tool(tmp_path, store=store)
    with pytest.raises(ValueError, match=f"{name} must not carry a credential of this run"):
        tool.resolve_arguments(dict(ARGS, **{name: "hi Zx9-run-secret-77"}),
                               ToolContext("worker", "scan"))
    executor = _executor(tool)
    refused = executor.execute(
        ToolCall("bad", tool.name, dict(ARGS, **{name: "Zx9-run-secret-77"})),
        ToolContext("worker", "bad"),
    )
    assert refused.status is ToolStatus.INVALID_ARGS and refused.approval_ref == ""
    assert "Zx9-run-secret-77" not in refused.content
    assert not (tmp_path / "seen.json").exists()
    allowed = executor.execute(ToolCall("ok", tool.name, dict(ARGS, **{name: "hello"})),
                               ToolContext("worker", "ok", timeout_s=3))
    assert allowed.status is ToolStatus.OK and allowed.approval_ref == "A-1"


def test_incomplete_secret_coverage_refuses_text_options_but_not_a_plain_scan(tmp_path):
    store = _bound_store(incomplete=True)
    tool = _tool(tmp_path, store=store)
    with pytest.raises(ValueError, match="match_string must not carry a credential"):
        tool.resolve_arguments(dict(ARGS, match_string="hello"), ToolContext("worker", "scan"))
    # A call without a text option does not depend on the secret index.
    resolved = tool.resolve_arguments(dict(ARGS, match_code=200), ToolContext("worker", "scan"))
    assert resolved["match_code"] == 200


# ---------------------------------------------------------------------------- records


def test_request_json_records_every_option_and_masks_a_secret_in_a_text_option(tmp_path):
    arguments = {**ARGS, **NEW_OPTIONS, "match_string": "hello top-secret"}
    argv = _run(tmp_path, arguments)
    request = json.loads((tmp_path / "artifacts/run/scan/request.json").read_text())
    for name, value in NEW_OPTIONS.items():
        if name != "match_string":
            assert request[name] == value, name
    # The bearer token of the request is a secret wherever it appears.
    assert "top-secret" not in (tmp_path / "artifacts/run/scan/request.json").read_text()
    assert request["match_string"].startswith("hello ")
    assert "--string=hello top-secret" in argv


def test_finding_scope_names_risk_and_options_but_not_free_text_values(tmp_path):
    arguments = {**ARGS, **NEW_OPTIONS, "match_string": "secret-match-xyz"}
    scope = _negative(tmp_path, [200, 200], arguments=arguments).limitations[0]
    assert "level=5; risk=2;" in scope
    assert "options=dbms=postgresql,prefix,suffix,match_string,skip_heuristics;" in scope
    assert "secret-match-xyz" not in scope
    coded = _negative(tmp_path, [200, 200], arguments=dict(ARGS, match_code=302))
    assert "options=match_code=302;" in coded.limitations[0]


def test_finding_scope_of_a_default_call_names_no_options(tmp_path):
    scope = _negative(tmp_path, [200, 200]).limitations[0]
    assert "level=1; risk=1; requests=" in scope
    assert "options=" not in scope


@pytest.mark.parametrize("option", ["match_string", "not_string"])
def test_request_json_masks_quoted_passphrase_starting_with_short_word(tmp_path, option):
    passphrase = "a synthetic passphrase"
    arguments = {**ARGS, option: f'"password": "{passphrase}"'}
    _run(tmp_path, arguments)
    raw = (tmp_path / "artifacts/run/scan/request.json").read_text()
    assert passphrase not in raw
    assert "synthetic" not in raw
