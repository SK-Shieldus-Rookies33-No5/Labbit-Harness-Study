"""Fake oracle runner: speaks the job/result protocol and sends real requests to the gateway.

Only ptai's judgement is faked. The oracles below send what ptai 1.6.2 sends for each recipe
(same payload constants, same order) and judge the responses the same way; SCENARIO, which a
test writes into a copy of this file, makes the runner misbehave in one named way. It runs
under `python -I -B` with the fixed child environment, so it uses the standard library only.
"""

import hashlib
import http.client
import json
import os
import subprocess
import sys
import time
from urllib.parse import parse_qsl, quote, urlsplit

SCENARIO = {}

SQLI = [
    ("ptaiZ%' OR '1'='1' -- ", "ptaiZ%' OR '1'='2' -- "),
    ("ptaiZ' OR '1'='1' -- ", "ptaiZ' OR '1'='2' -- "),
    ("ptaiZ') OR ('1'='1' -- ", "ptaiZ') OR ('1'='2' -- "),
]
REFLECT = "<ptaiRX9173>"
CONTROL = "ptaictlZ9173"
MARK = "r.pentestai.xyz/static/7a3f9c21-4b08-4e11-9c02-000000000000.js"
N = {"safe": 2, "normal": 3}
SEEN = []  # every response this process read


def fetch(url, method="GET", body=None):
    parts = urlsplit(url)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=8)
    try:
        path = parts.path + ("?" + parts.query if parts.query else "")
        connection.request(method, path, body=body, headers={
            "User-Agent": "fake-ptai/1.6.2", "X-Request-ID": "child-request-id",
            "Cookie": "child=child-cookie", "Authorization": "Bearer child-token",
        })
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
        SEEN.append({"status": response.status, "headers": response.getheaders(), "body": text})
        return response.status, {k.lower(): v for k, v in response.getheaders()}, text
    except OSError as exc:
        SEEN.append({"error": type(exc).__name__})
        return 0, {}, ""
    finally:
        connection.close()


def with_param(target, param, value):
    parts = urlsplit(target)
    query = f"{quote(param, safe='')}={quote(value, safe='')}"
    return f"{parts.scheme}://{parts.netloc}{parts.path}?{query}"


def run_oracle(finding, n):
    recipe = finding["verification_recipe"]
    name, successes = recipe["oracle"], 0
    if name == "sqli_boolean_blind":
        for true_value, false_value in SQLI:
            successes = 0
            for _ in range(n):
                template = recipe["url_template"]
                ts, _, tb = fetch(template.replace("{payload}", quote(true_value, safe="")))
                fs, _, fb = fetch(template.replace("{payload}", quote(false_value, safe="")))
                successes += ts == fs == 200 and len(tb) > len(fb)
            if successes == n:
                break
        return successes, "idempotent_replay"
    if name == "http_reflect":
        for _ in range(n):
            status, headers, body = fetch(with_param(finding["target"], recipe["param"], REFLECT))
            successes += (
                status == 200 and REFLECT in body and "html" in headers.get("content-type", "html")
            )
        return successes, "unescaped_reflection"
    if name == "open_redirect":
        for _ in range(n):
            status, headers, _ = fetch(
                with_param(finding["target"], recipe["param"], f"http://{MARK}/")
            )
            successes += status in (301, 302, 303, 307, 308) and MARK in headers.get("location", "")
        return successes, "idempotent_replay"
    if name == "ssti":
        for _ in range(n):
            _, _, attack = fetch(with_param(recipe["url"], recipe["param"], recipe["polyglot"]))
            _, _, control = fetch(with_param(recipe["url"], recipe["param"], CONTROL))
            successes += recipe["marker"] in attack and recipe["marker"] not in control
        return successes, "idempotent_replay"
    raise ValueError(name)


def integrity(capsule):
    body = {k: v for k, v in capsule.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def main():
    raw = sys.stdin.read()
    job, s = json.loads(raw), SCENARIO
    finding, n = job["finding"], N[job["intensity"]]
    target = finding["target"]
    gateway = "{0.scheme}://{0.netloc}".format(urlsplit(target))
    first = urlsplit(target).path.split("/")[1]
    if len(first) == 32 and set(first) <= set("0123456789abcdef"):
        gateway += "/" + first  # the call prefix of the gateway address
    param = parse_qsl(urlsplit(target).query, keep_blank_values=True)[0][0]
    if s.get("spawn"):
        grandchild = subprocess.Popen(["/bin/sleep", "60"])
        with open(s["spawn"], "w", encoding="utf-8") as handle:
            handle.write(str(grandchild.pid))
    if s.get("sleep"):
        time.sleep(s["sleep"])
    if s.get("exit") is not None:
        sys.stderr.write("fake runner crashed\n")
        return s["exit"]
    if s.get("garbage"):
        print("this is not a result line")
        return 0
    if s.get("flood_stdout"):
        sys.stdout.write("x" * s["flood_stdout"])
        sys.stdout.flush()
    for extra in s.get("before", ()):
        fetch(gateway + extra["path"], method=extra.get("method", "GET"), body=extra.get("body"))
    kind = s.get("oracle_kind", "idempotent_replay")
    if s.get("direct"):
        for _ in range(n):
            fetch(s["direct"])
        successes = n
    elif s.get("no_requests"):
        successes = 0
    else:
        successes, kind = run_oracle(finding, n)
        kind = s.get("oracle_kind", kind)
    for _ in range(s.get("repeat_extra", 0)):
        fetch(with_param(target, param, CONTROL))
    verdict = s.get("claim") or ("verified" if successes == n else "candidate")
    if "claim" in s and verdict == "verified":
        successes = n
    receipt = {
        "schema_version": 1,
        "finding_id": s.get("finding_id", finding["id"]),
        "verdict": verdict,
        "oracle_kind": kind if verdict == "verified" else None,
        "evidence": {"request": None, "response": None, "canary": None,
                     "diff": f"{successes}/{n} replays", "artifacts": []},
        "replay": {"curl": None, "har": None, "successes": s.get("successes", successes),
                   "attempts": s.get("attempts", n)},
        "created_at": None,
    }
    version = s.get("version", job["expected_ptai_version"])
    capsule = {"capsule_schema_version": 1, "ptai_version": version, "created_at": None,
               "finding": finding, "receipt": receipt}
    capsule["integrity_sha256"] = integrity(capsule)
    if s.get("tamper"):
        capsule["finding"] = {**finding, "title": "edited after sealing"}
    if s.get("dump"):
        view = {"argv": sys.argv, "env": dict(os.environ), "stdin": raw, "cwd": os.getcwd(),
                "cwd_files": os.listdir("."), "seen": SEEN}
        with open(s["dump"], "w", encoding="utf-8") as handle:
            json.dump(view, handle)
        print(json.dumps(view))
        sys.stderr.write(json.dumps({"env": view["env"], "argv": sys.argv}) + "\n")
    if s.get("error"):
        result = {"schema": "base-harness-oracle-result-1", "ok": False, "error": s["error"],
                  "detail": "the fake runner was told to fail"}
    else:
        result = {"schema": "base-harness-oracle-result-1", "ok": True, "ptai_version": version,
                  "receipt": receipt, "capsule": capsule}
    result.update(s.get("result_extra", {}))
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
