import {
  aiAssessmentTally,
  assuranceTally,
  checklistMatrixView,
  classifyVerdict,
  contractView,
  findingViews,
  formatTokenCount,
  layer3JudgeFromMarkdown,
  layer3JudgeFromSummary,
  readReportResults,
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

test("published results distinguish empty, unavailable, corrupt and partially readable rows", () => {
  const valid = report.vulnerabilities[0];
  assert.equal(readReportResults({ vulnerabilities: [] }).findingFailures, 0);
  assert.equal(readReportResults(report).findingFailures, 0);
  assert.equal(readReportResults({ schema_version: "base-harness-approval-workflow-rev-1" }).findingFailures, 0);
  assert.equal(readReportResults({ schema_version: "base-harness-export-1" }).findingFailures, 1);
  assert.equal(
    readReportResults({ vulnerabilities: [], finding_detail: { available: false } }).detailUnavailable,
    true,
  );
  for (const vulnerabilities of [null, {}, "bad", [null], [{ finding: { verdict: ["PASS"] } }]]) {
    const result = readReportResults({ vulnerabilities });
    assert.equal(result.findingFailures, 1);
    assert.deepEqual(result.findings, []);
  }
  const result = readReportResults({
    vulnerabilities: [null, valid, {}],
    contract: { items: [null, report.contract.items[0]] },
    checklist_matrix: { rows: [null, report.checklist_matrix.rows[0]] },
    evidence_snapshots: "broken",
  });
  assert.equal(result.findingFailures, 2);
  assert.equal(result.contractFailures, 1);
  assert.equal(result.matrixFailures, 1);
  assert.equal(result.snapshotFailures, 1);
  assert.equal(result.findings.length, 1);
  assert.equal(targetSummaryRows(result.report).length, 2);
  assert.equal(contractView(result.report).items.length, 1);
  assert.equal(checklistMatrixView(result.report).rows.length, 1);
});

test("snapshot references separate missing, malformed and conflicting IDs independent of order", () => {
  const valid = { snapshot_id: "good", note: "ok" };
  const a = { snapshot_id: "same", masked_transaction: { response: { status: 200, body: "A" } } };
  const b = { snapshot_id: "same", masked_transaction: { response: { status: 200, body: "B" } } };
  const finding = { ...report.vulnerabilities[0], snapshot_ids: ["good", "absent", 12, "", "same"] };
  for (const pair of [
    [a, b, a],
    [b, a, b],
  ]) {
    const result = readReportResults({
      vulnerabilities: [finding],
      evidence_snapshots: [valid, { note: "ok", snapshot_id: "good" }, ...pair, null],
    });
    assert.equal(result.snapshotFailures, 1);
    assert.equal(result.snapshotConflicts, 1);
    const [view] = result.findings;
    assert.deepEqual(
      view.snapshots.map((s) => s.snapshotId),
      ["good"],
    );
    assert.equal(view.invalidSnapshotRefs, 2);
    assert.equal(view.missingSnapshots, 1);
    assert.equal(view.conflictingSnapshots, 1);
  }
  const [bad] = findingViews({ vulnerabilities: [{ ...finding, snapshot_ids: "good" }] });
  assert.equal(bad.invalidSnapshotRefs, 1);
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

test("AI assessments are tallied apart from the host-verified cards, once per record", () => {
  // Fixture: "llm-fail" (FAIL, llm_assessed → OTHER) and "candidate" (REVIEW, LLM_VERDICT_NOT_ADMITTED).
  assert.deepEqual(aiAssessmentTally(report), {
    total: 2,
    FAIL: 1,
    PASS: 0,
    REVIEW: 1,
    llmAssessed: 1,
    notAdmitted: 1,
    unverifiedCandidates: 0,
  });
  // The deterministic cards are unchanged: a model FAIL never becomes a verified FAIL.
  assert.deepEqual(verdictCounts(targetSummaryRows(report)), {
    FAIL: 3,
    AI_CANDIDATE: 1,
    REVIEW: 2,
    PASS: 2,
    OTHER: 1,
  });

  const oracle = structuredClone(report);
  const blocked = oracle.vulnerabilities.find((item) => item.vulnerability_id === "blocked");
  blocked.finding.reason_code = "UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL";
  const llmPass = structuredClone(oracle.vulnerabilities.find((item) => item.vulnerability_id === "llm-fail"));
  llmPass.vulnerability_id = "llm-pass";
  llmPass.finding.verdict = "PASS";
  oracle.vulnerabilities.push(llmPass);
  assert.deepEqual(aiAssessmentTally(oracle), {
    total: 4,
    FAIL: 1,
    PASS: 1,
    REVIEW: 2,
    llmAssessed: 2,
    notAdmitted: 1,
    unverifiedCandidates: 1,
  });
  // A code that only starts with the same letters is not an oracle candidate.
  blocked.finding.reason_code = "UNVERIFIED_CANDIDATES";
  assert.equal(aiAssessmentTally(oracle).unverifiedCandidates, 0);
  assert.equal(aiAssessmentTally({}).total, 0);
});

// Rendered by base_harness.judge_post_run._section / _failure_section (run-plan appends it to report.md).
const LAYER3_SECTION = `---

## Layer 3 · LLM 근거 기반 사후 판정 (참고용)

> 이 절은 \`run.sqlite3\` 게시가 끝난 뒤 별도로 실행한 Layer 3 LLM Judge의 사후 의견이며, 위 결정론적 보고서의 일부가 아니다.
> Judge 결과의 보증 등급은 \`llm_assessed\` 또는 \`unassessed\`이고, 결정론적 정산(settlement)·종료 코드·\`confirmed_findings\`를 변경하지 않는다.

- 원본: run run, revision \`0\`, snapshot_sha256 \`abababababababababababababababababababababababababababababababab\`
- 산출물: \`judge/judge_assessment.json\`, \`judge/judge_assessment.md\`
- 대상 항목 5건, 판정 3건, 상한 초과로 생략 2건, 시간 예산 초과로 미판정(\`JUDGE_BUDGET_EXCEEDED\`) 1건
- Judge 판정: PASS 1, FAIL 1, REVIEW 1
- 보증 등급: \`llm_assessed\` 2, \`unassessed\` 1

| # | item | check | verdict | assurance_tier | reason_code | rationale |
|---|---|---|---|---|---|---|
| 1 | f1 | sql\\_injection | \`FAIL\` | \`llm_assessed\` | \`JUDGE_FAIL\` | x &lt;b&gt; |
| 2 | f2 | xss | \`REVIEW\` | \`unassessed\` | \`JUDGE_BUDGET_EXCEEDED\` |  |
| 3 | f3 | hdr | \`PASS\` | \`llm_assessed\` | \`JUDGE_PASS\` |  |
`;

const LAYER3_FAILURE = `---

## Layer 3 · LLM 근거 기반 사후 판정 (참고용)

- 원본: run run, revision \`0\`, snapshot_sha256 \`abababababababababababababababababababababababababababababababab\`
- Judge 미실행: \`JUDGE_UNAVAILABLE\` (TimeoutError). Layer 3 판정은 없으며 위 결정론적 결과는 그대로 유효하다.
`;

test("the Layer 3 judge section of report.md is read back into summary counts", () => {
  const view = layer3JudgeFromMarkdown(markdown + LAYER3_SECTION);
  assert.equal(view.status, "available");
  assert.equal(view.source, "markdown");
  assert.deepEqual([view.eligible, view.judged, view.capped, view.budgetExceeded], [5, 3, 2, 1]);
  assert.deepEqual(view.verdicts, { FAIL: 1, PASS: 1, REVIEW: 1 });
  assert.deepEqual(view.tiers, { llm_assessed: 2, unassessed: 1 });
  assert.deepEqual(
    view.items.map((item) => [item.itemId, item.check, item.verdict, item.tier, item.reasonCode, item.rationale]),
    [
      ["f1", "sql_injection", "FAIL", "llm_assessed", "JUDGE_FAIL", "x <b>"],
      ["f2", "xss", "REVIEW", "unassessed", "JUDGE_BUDGET_EXCEEDED", ""],
      ["f3", "hdr", "PASS", "llm_assessed", "JUDGE_PASS", ""],
    ],
  );
  const failed = layer3JudgeFromMarkdown(LAYER3_FAILURE);
  assert.equal(failed.status, "unavailable");
  assert.equal(failed.error, "TimeoutError");
  // The published Markdown revision itself never carries the section.
  assert.equal(layer3JudgeFromMarkdown(markdown), null);
  assert.equal(layer3JudgeFromMarkdown(`${LAYER3_FAILURE.split("\n- ")[0]}\n`).status, "unreadable");
});

test("the judge-summary endpoint maps to the same view and ignores other runs", () => {
  const body = {
    schema: "judge-summary-1",
    run_id: "run",
    status: "available",
    eligible_items: 5,
    capped_items: 2,
    judged_items: 3,
    budget_exceeded: 1,
    verdicts: { FAIL: 1, PASS: 1, REVIEW: 1 },
    tiers: { llm_assessed: 2, unassessed: 1 },
    items: [
      {
        item_id: "f1",
        check: "sqli",
        verdict: "FAIL",
        assurance_tier: "llm_assessed",
        reason_code: "J",
        rationale: "r",
      },
      { item_id: "f2", check: "xss", verdict: "BOGUS", assurance_tier: "unassessed", reason_code: "", rationale: "" },
    ],
  };
  const view = layer3JudgeFromSummary(body, "run");
  assert.equal(view.source, "judge_summary");
  assert.deepEqual([view.eligible, view.judged, view.capped, view.budgetExceeded], [5, 3, 2, 1]);
  assert.deepEqual(view.verdicts, { FAIL: 1, PASS: 1, REVIEW: 1 });
  assert.deepEqual(
    view.items.map((item) => item.verdict),
    ["FAIL", "REVIEW"],
  );
  assert.equal(layer3JudgeFromSummary(body, "another-run"), null);
  assert.equal(layer3JudgeFromSummary({ ...body, status: "absent" }, "run"), null);
  assert.equal(layer3JudgeFromSummary({ ...body, schema: "other" }, "run"), null);
  assert.equal(layer3JudgeFromSummary({ ...body, status: "mismatch" }, "run").status, "unreadable");
  const failed = layer3JudgeFromSummary({
    schema: "judge-summary-1",
    run_id: "run",
    status: "unavailable",
    error: "OSError",
  });
  assert.deepEqual([failed.status, failed.error], ["unavailable", "OSError"]);
});
