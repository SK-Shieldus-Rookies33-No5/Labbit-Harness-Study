import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import React, { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import * as graph from "./harness-intent-graph.ts";
import * as reportView from "./harness-read/report-view.mjs";
import * as routes from "./harness-read/run-routes.mjs";
import * as model from "./harness-report.ts";

// Exercise the TSX with React's actual keys, effect cleanup and state. Replace only presentation
// components and I/O. Node's built-in type stripping does not handle JSX.
function component(path, mocks) {
  const require = createRequire(import.meta.url);
  const { outputText } = ts.transpileModule(readFileSync(new URL(path, import.meta.url), "utf8"), {
    fileName: path,
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  });
  const exports = {};
  const Shell = ({ children }) => React.createElement("div", null, children);
  const ui = new Proxy({}, { get: (_, name) => (name === "NativeSelect" ? mocks.select : Shell) });
  new Function("require", "exports", outputText)(
    (id) => mocks[id] ?? (id.startsWith("@/components/ui/") ? ui : require(id)),
    exports,
  );
  return exports;
}

// No browser is required for the archive's text and request observations.
function mountRoot(t) {
  const noop = () => undefined;
  const listeners = { addEventListener: noop, removeEventListener: noop };
  const doc = { nodeType: 9, ...listeners };
  const node = (tagName, value = "") => ({
    tagName,
    nodeType: tagName ? 1 : 3,
    ownerDocument: doc,
    children: [],
    ...listeners,
    setAttribute: noop,
    removeAttribute: noop,
    value,
    appendChild(child) {
      this.children.push(child);
    },
    removeChild(child) {
      this.children.splice(this.children.indexOf(child), 1);
    },
    insertBefore(child, ref) {
      this.children.splice(this.children.indexOf(ref), 0, child);
    },
    set textContent(text) {
      this.children = [];
      this.value = text;
    },
    get textContent() {
      return this.value + this.children.map((child) => child.textContent).join("");
    },
  });
  doc.createElement = node;
  doc.createTextNode = (text) => node(null, text);
  globalThis.window = { document: doc, HTMLIFrameElement: class {} };
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  const container = node("DIV");
  const root = createRoot(container);
  t.after(async () => {
    await act(() => root.unmount());
    delete globalThis.window;
    delete globalThis.IS_REACT_ACT_ENVIRONMENT;
  });
  return { root, container };
}

function mount(t) {
  const { root, container } = mountRoot(t);
  const calls = [];
  const views = [];
  let change;
  const { ArchiveReportTab } = component("../components/harness-archive/report-tab.tsx", {
    "@/lib/harness-read/run-routes.mjs": routes,
    "@/lib/harness-read/report-view.mjs": {
      ...reportView,
      readReportResource(path, _kind, signal) {
        const { promise, resolve } = Promise.withResolvers();
        calls.push({ path, signal, resolve });
        return promise;
      },
    },
    "@/components/harness-report/published-report": {
      PublishedReportView({ runId, markdown }) {
        views.push([runId, markdown]);
        return markdown;
      },
    },
    select({ onChange, children }) {
      change = onChange;
      return children;
    },
  });
  return {
    calls,
    views,
    text: () => container.textContent,
    render: (runId) => act(async () => root.render(React.createElement(ArchiveReportTab, { runId }))),
    select: (value) => act(async () => change({ currentTarget: { value } })),
  };
}

function history(run_id, numbers) {
  return {
    status: 200,
    data: { run_id, revisions: numbers.map((revision) => ({ run_id, revision, registered: true })) },
  };
}

test("a stalled graph page stops immediately and refresh retries from the last confirmed cursor", async (t) => {
  const { root, container } = mountRoot(t);
  const { HarnessIntentGraphCard } = component("../app/(main)/function/tasks/_components/harness-intent-graph.tsx", {
    "@/lib/harness-intent-graph": graph,
    "@/lib/harness-node-trace": {},
    "@/components/harness-graph-view-controls": {},
    "@/components/harness-node-trace-dialog": {},
    "lucide-react": { RefreshCwIcon: () => null },
  });
  const cursors = [];
  t.mock.method(globalThis, "fetch", async (path) => {
    if (path.endsWith("/state")) return new Response(null, { status: 409 });
    cursors.push(new URL(path, "https://example.test").searchParams.get("after_seq"));
    return Response.json({ run_id: "A", events: [], next_cursor: 5, has_more: cursors.length <= 2 });
  });
  const render = (refreshToken) =>
    act(async () =>
      root.render(React.createElement(HarnessIntentGraphCard, { runId: "A", isLive: false, refreshToken })),
    );
  await render(0);
  assert.deepEqual(cursors, ["0", "5"]);
  assert.match(container.textContent, /이벤트 조회 주의/);
  await render(1);
  assert.deepEqual(cursors, ["0", "5", "5"]);
  assert.doesNotMatch(container.textContent, /이벤트 조회 주의/);
});

async function detail(calls, index, run_id, revision) {
  const status = "completed",
    stop_reason = "planner_completed",
    objective_outcome = "achieved";
  const settlement = {
    id: `decision-${run_id}`,
    run: run_id,
    assessment: "complete",
    status,
    stop_reason,
    objective_outcome,
  };
  const data = {
    schema_version: "base-harness-report-rev-1",
    run_id,
    revision,
    status,
    stop_reason,
    objective_outcome,
    settlement,
  };
  await act(async () => {
    calls[index].resolve({ status: 200, data });
    calls[index + 1].resolve({ status: 200, data: `body-${run_id}${revision}` });
  });
}

for (const numbers of [[2], [1], [], null]) {
  test(`switching runs isolates the report and Judge while B history is pending, then ${JSON.stringify(numbers)}`, async (t) => {
    const { calls, views, render, text } = mount(t);
    await render("A");
    await act(async () => calls[0].resolve(history("A", [2, 1])));
    await detail(calls, 1, "A", 2);
    assert.match(text(), /decision-A.*body-A2/);
    await render("B");
    assert.doesNotMatch(text(), /decision-A|body-A|목표 달성/);
    assert.equal(calls.length, 4);
    assert.match(calls[3].path, /B\/report\/revisions$/);
    await act(async () => calls[3].resolve(numbers ? history("B", numbers) : { status: 503 }));
    if (numbers?.length) {
      assert.equal(calls.length, 6);
      assert.ok(calls[4].path.endsWith(`/B/report/revisions/${numbers[0]}/published/json`));
      await detail(calls, 4, "B", numbers[0]);
      assert.deepEqual(views.at(-1), ["B", `body-B${numbers[0]}`]);
    } else {
      assert.equal(calls.length, 4);
      assert.match(text(), numbers ? /아직 보고서가 게시되지/ : /저장소를 지금 읽을 수 없습니다/);
    }
    assert.ok(views.every(([id, body]) => body.startsWith(`body-${id}`)));
  });
}

test("late history and detail responses cannot replace the selected revision", async (t) => {
  const { calls, render, text, select } = mount(t);
  await render("A");
  await render("B");
  await act(async () => calls[0].resolve(history("A", [2])));
  assert.equal(calls.length, 2);
  await act(async () => calls[1].resolve(history("B", [2, 1])));
  await select("1");
  assert.equal(calls[2].signal.aborted, true);
  await detail(calls, 4, "B", 1);
  await detail(calls, 2, "B", 2);
  assert.match(text(), /body-B1/);
  await select("2");
  await render("C");
  await detail(calls, 6, "B", 2);
  assert.doesNotMatch(text(), /body-B/);
});

test("switching runs clears the previous list error immediately", async (t) => {
  const { calls, render, text } = mount(t);
  await render("A");
  await act(async () => calls[0].resolve({ status: 503 }));
  assert.match(text(), /저장소를 지금 읽을 수 없습니다/);
  await render("B");
  assert.doesNotMatch(text(), /저장소를 지금 읽을 수 없습니다/);
  assert.match(text(), /목록 불러오는 중/);
});

const { PublishedReportView } = component("../components/harness-report/published-report.tsx", {
  "@/lib/harness-report": model,
  "@/lib/utils": {},
  "./report-markdown": { ReportMarkdown: () => null },
  "./verdict-badge": { TierBadge: () => null, VerdictBadge: () => null },
});
const markup = (report) =>
  renderToStaticMarkup(React.createElement(PublishedReportView, { report, markdown: "# test" }));

test("only a readable empty result displays empty totals and no records", () => {
  const empty = markup({ vulnerabilities: [] });
  assert.match(empty, /판정별 개수/);
  assert.match(empty, /기록된 취약점이 없습니다/);
  for (const vulnerabilities of ["bad", [null], [{}]]) {
    const html = markup({ vulnerabilities });
    assert.match(html, /조회 오류/);
    assert.doesNotMatch(html, /판정별 개수|기록된 취약점|기록된 점검 결과|data-ai-assessed/);
  }
  const omitted = markup({ vulnerabilities: [], finding_detail: { available: false } });
  assert.doesNotMatch(omitted, /판정별 개수|기록된 취약점|기록된 점검 결과/);
  assert.match(omitted, /상세가 생략/);
});

test("partial totals identify the counted rows and conflicts are visible without linking arbitrary snapshots", () => {
  const html = markup({
    vulnerabilities: [
      null,
      {
        vulnerability_id: "valid",
        finding: { verdict: "REVIEW", title: "Visible" },
        snapshot_ids: ["s", "missing", 12],
      },
    ],
    evidence_snapshots: [
      { snapshot_id: "s", note: "first" },
      { snapshot_id: "s", note: "second" },
    ],
    contract: { items: "bad" },
    checklist_matrix: { rows: [null] },
  });
  assert.match(html, /부분 조회/);
  assert.match(html, /읽은 결과 1건/);
  assert.match(html, /Visible/);
  assert.match(html, /스냅샷 ID 충돌 1건/);
  assert.match(html, /잘못된 참조 1건/);
  assert.match(html, /게시본에 없는 스냅샷 참조 1건/);
  assert.match(html, /계약 점검 조회 오류/);
  assert.match(html, /점검 기준표 조회 오류/);
  assert.doesNotMatch(html, /first|second|게시된 계약 항목이 없습니다/);
});
