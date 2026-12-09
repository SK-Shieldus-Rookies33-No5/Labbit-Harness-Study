import {
  assuranceTally,
  checklistMatrixView,
  classifyVerdict,
  contractView,
  findingViews,
  formatTokenCount,
  showsTierColumn,
  summaryCell,
  targetSummaryRows,
  tokenUsageView,
  verdictCounts,
} from "./harness-report.ts";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

// Rendered by the Python reporter; tests/test_artex_report_fixture.py keeps both files current.
const fixtures = new URL("./fixtures/", import.meta.url);
const report = JSON.parse(await readFile(new URL("harness-report-mixed.json", fixtures), "utf8"));
const markdown = await readFile(new URL("harness-report-mixed.md", fixtures), "utf8");

function markdownSummaryRows(text) {
  const section = text.split("## 점검 대상별 결과 요약\n\n")[1].split("\n\n")[0];
  return section
    .split("\n")
    .slice(2)
    .map((line) => line.slice(2, -2).split(" | "));
}

test("target summary follows the published Markdown order, labels and tiers", () => {
  const rows = targetSummaryRows(report);
  assert.deepEqual(
    rows.map((row) => [row.target, row.check, row.label, row.tier, row.reason]),
    markdownSummaryRows(markdown),
  );
  assert.deepEqual(
    rows.map((row) => row.cls),
    ["FAIL", "FAIL", "FAIL", "AI_CANDIDATE", "REVIEW", "REVIEW", "OTHER", "PASS", "PASS"],
  );
  assert.equal(showsTierColumn(report, rows), true);
  assert.deepEqual(verdictCounts(rows), { FAIL: 3, AI_CANDIDATE: 1, REVIEW: 2, PASS: 2, OTHER: 1 });
});

test("the order does not depend on the order of the published records", () => {
  const reversed = { ...report, vulnerabilities: [...report.vulnerabilities].reverse() };
  assert.deepEqual(
    targetSummaryRows(reversed).map((row) => row.key.split(":").slice(2)),
    targetSummaryRows(report).map((row) => row.key.split(":").slice(2)),
  );
});

test("host-attested FAIL codes are called out only on a verified FAIL", () => {
  const rows = targetSummaryRows(report);
  assert.deepEqual(
    rows.filter((row) => row.hostAttested).map((row) => [row.rowId, row.reasonCode]),
    [["bola-read", "BOLA_CASE_READ_CONFIRMED"]],
  );
  const llm = structuredClone(report);
  const record = llm.vulnerabilities.find((item) => item.vulnerability_id === "bola-read");
  record.assessment.assurance_tier = "llm_assessed";
  const row = targetSummaryRows(llm).find((item) => item.rowId === "bola-read");
  assert.deepEqual([row.cls, row.label, row.hostAttested], ["OTHER", "FAIL", null]);
});

test("verdict classes keep the issued verdict when no host tier verified it", () => {
  assert.deepEqual(classifyVerdict("FAIL", "specialist_verifier"), { rank: 0, cls: "FAIL" });
  assert.deepEqual(classifyVerdict("REVIEW", "unassessed", true), { rank: 1, cls: "AI_CANDIDATE" });
  assert.deepEqual(classifyVerdict("REVIEW", "host_contract"), { rank: 2, cls: "REVIEW" });
  assert.deepEqual(classifyVerdict("FAIL", "not_recorded"), { rank: 2, cls: "OTHER" });
  assert.deepEqual(classifyVerdict("PASS", "llm_assessed"), { rank: 2, cls: "OTHER" });
  assert.deepEqual(classifyVerdict("PASS", "host_contract"), { rank: 3, cls: "PASS" });
});

test("pre-tier records read as not_recorded and hide the tier column", () => {
  const legacy = {
    vulnerabilities: [
      { vulnerability_id: "v1", finding: { verdict: "FAIL", target: "t", check: "c", rationale: "r" } },
    ],
  };
  const rows = targetSummaryRows(legacy);
  assert.deepEqual([rows[0].tier, rows[0].cls, rows[0].label], ["not_recorded", "OTHER", "FAIL"]);
  assert.equal(showsTierColumn(legacy, rows), false);
  assert.deepEqual(targetSummaryRows(null), []);
  assert.deepEqual(targetSummaryRows({ vulnerabilities: "bad", contract: { items: [{ verdict: "NOPE" }] } }), []);
});

test("summary cells collapse whitespace and stay bounded like the Markdown", () => {
  assert.equal(summaryCell("a\r\n  b"), "a b");
  assert.equal(summaryCell(""), "—");
  const long = summaryCell("x".repeat(300));
  assert.equal(long.length, 96);
  assert.ok(long.endsWith("…"));
});

test("checklist matrix keeps host rows and relabels REVIEW evidence of an AI candidate", () => {
  const matrix = checklistMatrixView(report);
  assert.equal(matrix.targetKind, "web");
  assert.deepEqual(matrix.summary, report.checklist_matrix.summary);
  assert.equal(matrix.rows.length, report.checklist_matrix.rows.length);
  const sqli = matrix.rows.find((row) => row.title === "SQL Injection");
  const candidate = sqli.evidence.find((item) => item.findingId === "candidate");
  const blocked = sqli.evidence.find((item) => item.findingId === "blocked");
  assert.deepEqual([candidate.cls, candidate.verdict], ["AI_CANDIDATE", "REVIEW"]);
  assert.deepEqual([blocked.cls, blocked.verdict], ["REVIEW", "REVIEW"]);
  assert.equal(checklistMatrixView({}), null);
});

test("contract checks are host_contract rows sorted FAIL, REVIEW, PASS", () => {
  const contract = contractView(report);
  assert.equal(contract.catalogId, "example-catalog");
  assert.deepEqual(
    contract.items.map((item) => [item.id, item.cls]),
    [
      ["f", "FAIL"],
      ["r", "REVIEW"],
      ["p", "PASS"],
    ],
  );
  assert.equal(contractView({}), null);
});

test("findings are ordered like the summary and cite only published snapshots", () => {
  const findings = findingViews(report);
  assert.deepEqual(findings.map((item) => item.cls).slice(0, 2), ["FAIL", "FAIL"]);
  assert.equal(findings.at(-1).cls, "PASS");
  for (const finding of findings) {
    assert.equal(
      finding.snapshots.length + finding.missingSnapshots,
      report.vulnerabilities.find((v) => v.vulnerability_id === finding.id).snapshot_ids.length,
    );
  }
  const withSnapshot = structuredClone(report);
  withSnapshot.evidence_snapshots = [
    {
      snapshot_id: "snap-1",
      note: "n",
      masked_transaction: {
        request: { method: "GET", url: "https://example.test/api/items" },
        response: { status: 200 },
      },
    },
  ];
  const first = findingViews(withSnapshot)[0];
  assert.deepEqual(first.snapshots[0], {
    snapshotId: "snap-1",
    method: "GET",
    url: "https://example.test/api/items",
    status: 200,
    note: "n",
    field: "",
    quote: "",
  });
  assert.equal(first.missingSnapshots, 0);
});

test("assurance tally keeps the published tier counts in tier order", () => {
  assert.deepEqual(
    assuranceTally(report).map((row) => row.tier),
    ["specialist_verifier", "host_contract", "llm_assessed", "unassessed"],
  );
  assert.deepEqual(assuranceTally({}), []);
});

test("token usage shows the published planner, worker and total counts of the Markdown row", () => {
  const usage = tokenUsageView(report);
  assert.deepEqual(usage, {
    total: {
      promptTokens: 262000,
      completionTokens: 9800,
      totalTokens: 271800,
      cachedTokens: 103000,
      cacheCreationTokens: 2048,
    },
    planner: {
      promptTokens: 12000,
      completionTokens: 800,
      totalTokens: 12800,
      cachedTokens: 3000,
      cacheCreationTokens: 0,
    },
    workers: {
      promptTokens: 250000,
      completionTokens: 9000,
      totalTokens: 259000,
      cachedTokens: 100000,
      cacheCreationTokens: 2048,
    },
    hasCache: true,
  });
  // The same numbers, grouped the same way, as the row the Python reporter wrote.
  const part = (label, counts) =>
    `${label} ${formatTokenCount(counts.totalTokens)} (입력 ${formatTokenCount(counts.promptTokens)} · 출력 ${formatTokenCount(counts.completionTokens)})`;
  const row = [
    part("합계", usage.total),
    part("계획기", usage.planner),
    part("워커", usage.workers),
    `캐시 읽기 ${formatTokenCount(usage.total.cachedTokens)}`,
    `캐시 쓰기 ${formatTokenCount(usage.total.cacheCreationTokens)}`,
  ].join(" · ");
  assert.ok(markdown.includes(`- **LLM 토큰 사용량 (계획기 + 워커):** ${row}\n`));
  assert.equal(formatTokenCount(1234567), "1,234,567");
  assert.equal(formatTokenCount(0), "0");
});

test("token usage is absent for reports that publish none", () => {
  const { token_usage: _omitted, ...older } = report;
  for (const doc of [
    older,
    {},
    null,
    "report",
    { token_usage: null },
    { token_usage: "[masked]" },
    { token_usage: [] },
  ]) {
    assert.equal(tokenUsageView(doc), null);
  }
  const zero = { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
  assert.equal(tokenUsageView({ token_usage: { planner: zero, workers: zero, total: zero } }), null);
});

test("token usage keeps published counts as they are and reads anything else as zero", () => {
  const usage = tokenUsageView({
    token_usage: {
      planner: { prompt_tokens: "12", completion_tokens: -4, total_tokens: 1.5, cached_tokens: null },
      workers: { prompt_tokens: 40, completion_tokens: 2, total_tokens: 42 },
      // Not recomputed from the parts: the host's published total is what is shown.
      total: { prompt_tokens: 40, completion_tokens: 2, total_tokens: 50 },
    },
  });
  const none = { promptTokens: 0, completionTokens: 0, totalTokens: 0, cachedTokens: 0, cacheCreationTokens: 0 };
  assert.deepEqual(usage, {
    total: { ...none, promptTokens: 40, completionTokens: 2, totalTokens: 50 },
    planner: none,
    workers: { ...none, promptTokens: 40, completionTokens: 2, totalTokens: 42 },
    hasCache: false,
  });
  // Not a count a reader can show exactly: NaN, infinities, unsafe integers, booleans, bigint.
  for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 1e21, true, 10n, {}, "<b>7</b>"]) {
    const read = tokenUsageView({
      token_usage: { planner: { prompt_tokens: bad, total_tokens: 3 }, workers: {}, total: { cached_tokens: bad } },
    });
    assert.deepEqual(read, { total: none, planner: { ...none, totalTokens: 3 }, workers: none, hasCache: false });
  }
  assert.equal(
    tokenUsageView({ token_usage: { total: { total_tokens: Number.MAX_SAFE_INTEGER } } }).total.totalTokens,
    2 ** 53 - 1,
  );
  // A missing bucket reads as zeros rather than hiding the others.
  assert.deepEqual(tokenUsageView({ token_usage: { workers: { total_tokens: 7 } } }), {
    total: none,
    planner: none,
    workers: { ...none, totalTokens: 7 },
    hasCache: false,
  });
});
