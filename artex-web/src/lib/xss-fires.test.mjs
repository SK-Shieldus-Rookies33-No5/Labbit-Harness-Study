import assert from "node:assert/strict";
import test from "node:test";

import {
  buildXssFireReport,
  isXssFire,
  isXssProbe,
  renderXssFireReportMarkdown,
  xssFireArtifactPath,
} from "./xss-fires.ts";

const fireId = "a".repeat(32);
const probeId = `__xss_fire_${"b".repeat(32)}`;
const artifact = (status) => ({ status, byte_length: 0, sha256: null, content_type: "text/plain", error: "" });

function fire() {
  return {
    fire_id: fireId,
    probe_id: probeId,
    run_id: "run-one",
    received_at: "2026-12-03T01:00:00Z",
    browser_time: "2026-12-03T01:00:00Z",
    page_uri: "https://bank.example/reset/path-token-secret/<script>alert(1)</script>?token=hidden-query#hidden-fragment",
    origin: "https://bank.example",
    referrer: "",
    user_agent: "test browser",
    remote_ip: "127.0.0.1",
    in_iframe: false,
    source_kind: "self_reported_callback",
    source: {
      request_call_id: "http-1", method: "POST", url: "https://bank.example/reset/another-path-token?secret=hidden-source",
      location: "json_body", parameter: "content", delivery_state: "sent",
      request_snapshot: { request_preview: "hidden-raw-request" },
    },
    artifacts: {
      dom: artifact("complete"), cookies: artifact("complete"), screenshot: artifact("partial"),
    },
    dom: "<script>raw-dom-should-not-export</script>",
    cookies: "session=raw-cookie-should-not-export",
  };
}

test("fire and probe validation binds rows to the requested run", () => {
  assert.equal(isXssFire(fire(), "run-one"), true);
  assert.equal(isXssFire(fire(), "run-two"), false);
  assert.equal(isXssFire({ ...fire(), fire_id: "../wrong" }, "run-one"), false);
  const probe = {
    probe_id: probeId, run_id: "run-one", worker_run_id: "worker-one",
    candidate_id: "candidate-one", template_id: "html", issued_at: "2026-12-03T00:00:00Z",
    expires_at: "2027-01-03T00:00:00Z", status: "issued", fire_count: 0, source: null,
    script_url: "https://collector.example/probe/id.js",
  };
  assert.equal(isXssProbe(probe, "run-one"), true);
  assert.equal(isXssProbe(probe, "run-two"), false);
  assert.equal(xssFireArtifactPath("run-one", fireId, "dom"),
    `/api/harness/runs/run-one/xss/fires/${fireId}/artifact/dom`);
  assert.throws(() => xssFireArtifactPath("run-one", "../wrong", "dom"));
});

test("dynamic reports include attribution and evidence states without raw artifacts", () => {
  const report = buildXssFireReport("run-one", [fire()], "2026-12-03T02:00:00Z");
  assert.equal(report.fires[0].source.parameter, "content");
  assert.equal(report.fires[0].artifacts.screenshot, "partial");
  assert.equal(report.fires[0].page_uri, "https://bank.example");
  assert.equal(report.fires[0].source.url, "https://bank.example");
  const json = JSON.stringify(report);
  assert.doesNotMatch(json, /raw-dom-should-not-export|raw-cookie-should-not-export|hidden-raw-request|hidden-query|hidden-fragment|hidden-source|path-token-secret|another-path-token/);
  const markdown = renderXssFireReportMarkdown(report);
  assert.match(markdown, /json&#95;body \/ content/);
  assert.match(markdown, /발화 a{32}/);
  assert.doesNotMatch(markdown, /<script>|raw-cookie-should-not-export/);
  assert.doesNotMatch(markdown, /hidden-query|hidden-fragment|hidden-source|path-token-secret|another-path-token/);
  const bracketed = fire();
  bracketed.source.parameter = "[click](javascript:alert(1))*_!#";
  const safeMarkdown = renderXssFireReportMarkdown(buildXssFireReport("run-one", [bracketed]));
  assert.doesNotMatch(safeMarkdown, /\[click\]\(javascript:/);
  assert.match(safeMarkdown, /&#91;click&#93;&#40;javascript:/);
});
