import {
  buildGraphSvg,
  clampZoom,
  escapeXml,
  exportFileName,
  fitText,
  fitZoom,
  pngRenderScale,
  stepZoom,
  wheelZoom,
  wrapText,
} from "./graph-export.mjs";
import { buildIntentGraph, computeIntentLayout } from "./intent-graph.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const runId = "run-x";
const graphFixture = () => {
  const graph = buildIntentGraph(
    runId,
    {
      run_id: runId,
      nodes: [
        { node_id: `objective:${runId}`, kind: "objective" },
        { node_id: "intent:root", kind: "intent" },
        { node_id: "intent:child", kind: "intent" },
      ],
      edges: [
        { source_id: `objective:${runId}`, target_id: "intent:root", relation: "scheduled" },
        { source_id: "intent:root", target_id: "intent:child", relation: "followed_by" },
      ],
      summaries: [{ intent_id: "child", worker_run_id: "w-1", round_index: 2, stop_reason: "completed" }],
    },
    [],
  );
  return { graph, layout: computeIntentLayout(graph.nodes, graph.edges) };
};
const count = (text, pattern) => text.split(pattern).length - 1;

test("the standalone SVG carries every node, edge and lane with explicit size and no external styling", () => {
  const { graph, layout } = graphFixture();
  const { svg, width, height } = buildGraphSvg(runId, graph.nodes, graph.edges, layout);
  assert.match(svg, /^<\?xml version="1.0" encoding="UTF-8"\?>\n<svg xmlns="http:\/\/www.w3.org\/2000\/svg" /);
  assert.ok(svg.includes(`width="${width}" height="${height}" viewBox="0 0 ${width} ${height}"`));
  assert.ok(width >= layout.width && height > layout.height);
  assert.ok(svg.trimEnd().endsWith("</svg>"));
  for (const node of graph.nodes) assert.ok(svg.includes(`>${node.label}</text>`), node.id);
  assert.equal(count(svg, "marker-end="), graph.edges.length);
  assert.equal(count(svg, 'marker-end="url(#arrow-followed_by)"'), 1);
  assert.equal(count(svg, 'marker-end="url(#arrow-worker)"'), 1);
  assert.deepEqual(
    layout.columns.map(({ label }) => label),
    ["목표", "의도 1차", "의도 2차", "워커 2차"],
  );
  for (const { label } of layout.columns) assert.ok(svg.includes(`>${label}</text>`), label);
  assert.equal(count(svg, 'fill="#8b5cf6" fill-opacity="0.06"'), 1);
  assert.equal(/foreignObject|var\(--|class="/.test(svg), false);
  assert.equal(svg.includes("NaN") || svg.includes("undefined"), false);

  const intentOnly = buildIntentGraph(runId, null, [
    { seq: 1, run_id: runId, event: "intent_scheduled", intent_id: "a" },
  ]);
  const plain = buildGraphSvg(
    runId,
    intentOnly.nodes,
    intentOnly.edges,
    computeIntentLayout(intentOnly.nodes, intentOnly.edges),
  ).svg;
  assert.equal(/워커 \d+차/.test(plain), false);
  assert.ok(plain.includes(">의도 1차</text>"));
});

test("record text is XML-escaped and wrapped inside the card, never injected as markup", () => {
  const hostile = `<script>alert("x")</script>&'`;
  const nodes = [
    { id: "intent:a", kind: "intent", label: hostile, connected: true },
    { id: "worker:b", kind: "worker", label: "w".repeat(200), connected: false },
  ];
  const edges = [{ key: "a>b", source: "intent:a", target: "worker:b", relation: "worker" }];
  const layout = computeIntentLayout(nodes, edges);
  const { svg } = buildGraphSvg(`<run>&"'`, nodes, edges, layout);
  assert.equal(svg.includes("<script"), false);
  assert.ok(svg.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;&apos;"));
  assert.ok(svg.includes("인텐트 그래프 · &lt;run&gt;&amp;&quot;&apos;"));
  assert.equal(/<text[^>]*>[^<]*[<>"][^<]*<\/text>/.test(svg.replace(/<text[^>]*>/g, "<text>")), false);
  const workerLines = svg.match(/>w+…?<\/text>/g);
  assert.equal(workerLines.length, 2);
  assert.ok(workerLines[1].includes("…"));
  assert.equal(escapeXml(`&<>"'`), "&amp;&lt;&gt;&quot;&apos;");
});

test("text fitting counts wide characters double and always ends a cut with an ellipsis", () => {
  assert.equal(fitText("abcdef", 6), "abcdef");
  assert.equal(fitText("abcdefg", 6), "abcde…");
  assert.equal(fitText("가나다라", 6), "가나…");
  assert.deepEqual(wrapText("abcdefgh", 4, 2), ["abcd", "efgh"]);
  assert.deepEqual(wrapText("abcdefghij", 4, 2), ["abcd", "efg…"]);
  assert.deepEqual(wrapText("", 4, 2), [""]);
});

test("export file names keep only safe run ID characters and fall back to run", () => {
  assert.equal(exportFileName("run-007_a", "svg"), "intent-graph-run-007_a.svg");
  assert.equal(exportFileName("../../etc/passwd", "png"), "intent-graph-etcpasswd.png");
  assert.equal(exportFileName("", "svg"), "intent-graph-run.svg");
  assert.equal(exportFileName("<>/:*?", "png"), "intent-graph-run.png");
  assert.equal(exportFileName(null, "exe"), "intent-graph-run.svg");
  assert.equal(exportFileName("a".repeat(100), "svg"), `intent-graph-${"a".repeat(64)}.svg`);
});

test("zoom math stays within bounds for zero, NaN and infinite inputs", () => {
  assert.equal(clampZoom(1), 1);
  assert.equal(clampZoom(0), 0.25);
  assert.equal(clampZoom(9), 2);
  assert.equal(clampZoom(Number.NaN), 1);
  assert.equal(clampZoom(Number.POSITIVE_INFINITY), 1);
  assert.equal(clampZoom("2"), 1);
  assert.equal(stepZoom(1, 1), 1.25);
  assert.equal(stepZoom(1, -1), 0.8);
  assert.equal(stepZoom(2, 1), 2);
  assert.equal(stepZoom(0.25, -1), 0.25);
  assert.ok(wheelZoom(1, -100) > 1 && wheelZoom(1, 100) < 1);
  assert.equal(wheelZoom(1, Number.NaN), 1);
  assert.equal(wheelZoom(2, -1e9), 2);
  assert.equal(fitZoom(500, 400, 1000, 400), 0.5);
  assert.equal(fitZoom(5000, 5000, 1000, 400), 1);
  assert.equal(fitZoom(10, 10, 1000, 1000), 0.25);
  for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.equal(fitZoom(bad, 400, 1000, 400), 1);
    assert.equal(fitZoom(500, 400, bad, 400), 1);
  }
});

test("PNG scale is 2x for small graphs and shrinks to stay under the pixel budget and 8192px", () => {
  assert.equal(pngRenderScale(800, 600), 2);
  const mid = pngRenderScale(2000, 1500);
  assert.equal(mid, 1);
  const big = pngRenderScale(10000, 3000);
  assert.ok(big < 1 && 10000 * big * 3000 * big * 4 <= 16_000_000 + 1);
  const tall = pngRenderScale(300, 60000);
  assert.ok(60000 * tall <= 8192 && 300 * tall * 60000 * tall * 4 <= 16_000_000 + 1);
  assert.equal(pngRenderScale(0, 100), 0);
  assert.equal(pngRenderScale(Number.NaN, 100), 0);
});

test("fit zoom floors to two decimals so the scaled graph never exceeds the viewport", () => {
  // 806 / 1000 = 0.806 used to round up to 0.81, an 810px graph in an 806px viewport.
  assert.equal(fitZoom(806, 10_000, 1000, 100), 0.8);
  for (let viewport = 260; viewport <= 1000; viewport += 7) {
    const zoom = fitZoom(viewport, 10_000, 1000, 100);
    assert.ok(1000 * zoom <= viewport, `${viewport}px -> ${zoom}`);
  }
  assert.equal(fitZoom(100, 100, 1000, 1000), 0.25);
});
