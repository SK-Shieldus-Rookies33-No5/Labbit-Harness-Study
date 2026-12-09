/*
 * Pure helpers shared by both intent graph components: zoom math, a standalone SVG serializer
 * (no foreignObject, Tailwind classes or CSS variables, so the file renders the same in any
 * viewer), safe export file names and the PNG pixel budget. The two browser-only functions at
 * the end (download and PNG rasterising) are thin wrappers over these.
 */
import { EDGE_ANCHOR_Y, GRAPH_NODE_WIDTH, INTENT_EVENT_LABELS, intentEdgePath } from "./intent-graph.mjs";

export const MIN_ZOOM = 0.25;
export const MAX_ZOOM = 2;
export const ZOOM_STEP = 1.25;
const MAX_FIT_ZOOM = 1;

const round2 = (value) => Math.round(value * 100) / 100;

/** Zoom clamped to [0.25, 2]; anything non-finite falls back to 1. */
export function clampZoom(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) return 1;
  return round2(Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, value)));
}

/** One toolbar step in or out (direction 1 or -1). */
export function stepZoom(zoom, direction) {
  return clampZoom(clampZoom(zoom) * (direction < 0 ? 1 / ZOOM_STEP : ZOOM_STEP));
}

/** Ctrl/Meta + wheel: exponential in deltaY so trackpads and mouse wheels both feel smooth. */
export function wheelZoom(zoom, deltaY) {
  if (typeof deltaY !== "number" || !Number.isFinite(deltaY)) return clampZoom(zoom);
  const bounded = Math.max(-240, Math.min(240, deltaY));
  return clampZoom(clampZoom(zoom) * Math.exp(-bounded * 0.0025));
}

/** Largest zoom that shows the whole layout in the container, clamped to [0.25, 1]. */
export function fitZoom(containerWidth, containerHeight, layoutWidth, layoutHeight) {
  const values = [containerWidth, containerHeight, layoutWidth, layoutHeight];
  if (!values.every((value) => typeof value === "number" && Number.isFinite(value) && value > 0)) return 1;
  const ratio = Math.min(containerWidth / layoutWidth, containerHeight / layoutHeight);
  // Floor, not round: a rounded-up zoom can scale the graph past the viewport (806px -> 810px).
  const floored = Math.floor(ratio * 100) / 100;
  return Math.min(MAX_FIT_ZOOM, Math.max(MIN_ZOOM, floored));
}

/** intent-graph-<run>.<ext>; only [A-Za-z0-9_-] survive, at most 64 of them, else "run". */
export function exportFileName(runId, extension) {
  const safe = (typeof runId === "string" ? runId : "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
  return `intent-graph-${safe || "run"}.${extension === "png" ? "png" : "svg"}`;
}

export function escapeXml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/*
 * Width budget in "units": ASCII counts 1, wide (CJK, Hangul) characters count 2. The SVG has
 * no layout engine, so truncation is by estimate and always ends with an ellipsis.
 */
const unitsOf = (char) => (char.codePointAt(0) > 0x2e7f ? 2 : 1);

export function fitText(text, maxUnits) {
  const chars = Array.from(String(text ?? ""));
  let used = 0;
  for (let i = 0; i < chars.length; i++) {
    used += unitsOf(chars[i]);
    if (used > maxUnits) {
      let kept = chars.slice(0, i);
      while (kept.length > 0 && kept.reduce((sum, c) => sum + unitsOf(c), 0) > maxUnits - 1) kept = kept.slice(0, -1);
      return `${kept.join("")}…`;
    }
  }
  return chars.join("");
}

/** Hard-wraps by units into at most `maxLines` lines; the last one is truncated if needed. */
export function wrapText(text, maxUnits, maxLines) {
  const chars = Array.from(String(text ?? ""));
  const lines = [];
  let line = "";
  let used = 0;
  for (let i = 0; i < chars.length; i++) {
    const width = unitsOf(chars[i]);
    if (used + width > maxUnits) {
      if (lines.length === maxLines - 1) {
        lines.push(fitText(line + chars.slice(i).join(""), maxUnits));
        return lines;
      }
      lines.push(line);
      line = "";
      used = 0;
    }
    line += chars[i];
    used += width;
  }
  if (line || lines.length === 0) lines.push(line);
  return lines;
}

const KIND_STYLE = {
  objective: { label: "목표", accent: "#10b981", fill: "#ecfdf5" },
  intent: { label: "인텐트", accent: "#3b82f6", fill: "#eff6ff" },
  worker: { label: "워커", accent: "#8b5cf6", fill: "#f5f3ff" },
};
const EDGE_STYLE = {
  scheduled: { stroke: "#64748b", width: 1.75, dash: null, label: "예약 (목표 → 루트 인텐트)" },
  followed_by: { stroke: "#d97706", width: 2.5, dash: null, label: "후속 의도 (followed_by · 리니지)" },
  worker: { stroke: "#64748b", width: 1.75, dash: "5 3", label: "워커 연결" },
};
const FONT = "system-ui, -apple-system, 'Segoe UI', 'Noto Sans KR', 'Apple SD Gothic Neo', sans-serif";
const MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const HEADER_H = 56;
const CARD_H = 104;
const LINE_UNITS = 34;
const eventLabels = INTENT_EVENT_LABELS;

function detailLines(node) {
  const lines = [];
  if (node.lastEvent && Object.hasOwn(eventLabels, node.lastEvent.kind)) {
    lines.push(`${eventLabels[node.lastEvent.kind]} · 이벤트 #${node.lastEvent.seq}`);
  }
  if (node.summary) {
    const round =
      node.summary.roundIndex !== null && node.summary.roundIndex !== undefined
        ? ` · 라운드 ${node.summary.roundIndex}`
        : "";
    lines.push(`요약${round}${node.summary.stopReason ? ` · ${node.summary.stopReason}` : ""}`);
  } else if (node.summary === null) {
    lines.push("요약 기록 값 불일치");
  }
  if (node.connected === false) lines.push("미연결");
  return lines.slice(0, 2);
}

/*
 * Self-contained SVG of the laid-out graph. Every string that came from a record goes through
 * escapeXml; nothing is emitted as raw markup.
 */
export function buildGraphSvg(runId, nodes, edges, layout, options = {}) {
  const title = `인텐트 그래프 · ${runId ?? ""}`;
  // Header legend first: its measured end decides the minimum file width.
  const legend = [];
  let legendX = 16;
  for (const style of Object.values(KIND_STYLE)) {
    legend.push(`<rect x="${legendX}" y="34" width="10" height="10" rx="2" fill="${style.accent}"/>`);
    legend.push(`<text x="${legendX + 14}" y="43" font-size="11" fill="#334155">${style.label}</text>`);
    legendX += 60;
  }
  for (const style of Object.values(EDGE_STYLE)) {
    const dash = style.dash ? ` stroke-dasharray="${style.dash}"` : "";
    legend.push(
      `<line x1="${legendX}" y1="39" x2="${legendX + 24}" y2="39" stroke="${style.stroke}" stroke-width="${style.width}"${dash}/>`,
    );
    legend.push(`<text x="${legendX + 30}" y="43" font-size="11" fill="#334155">${escapeXml(style.label)}</text>`);
    legendX += 30 + Array.from(style.label).reduce((sum, c) => sum + unitsOf(c), 0) * 6.5 + 18;
  }
  const width = Math.ceil(Math.max(legendX, Number.isFinite(layout?.width) ? layout.width : 0));
  const height = Math.ceil((Number.isFinite(layout?.height) ? layout.height : 0) + HEADER_H);
  const background = options.background ?? "#ffffff";
  const out = [];
  out.push('<?xml version="1.0" encoding="UTF-8"?>');
  out.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" font-family="${escapeXml(FONT)}">`,
  );
  out.push(`<title>${escapeXml(title)}</title>`);
  out.push("<defs>");
  for (const [relation, style] of Object.entries(EDGE_STYLE)) {
    out.push(
      `<marker id="arrow-${relation}" markerUnits="userSpaceOnUse" markerWidth="10" markerHeight="10" refX="9" refY="5" orient="auto"><path d="M 0,0 L 10,5 L 0,10 Z" fill="${style.stroke}"/></marker>`,
    );
  }
  out.push("</defs>");
  out.push(`<rect width="${width}" height="${height}" fill="${escapeXml(background)}"/>`);
  out.push(
    `<text x="16" y="22" font-size="14" font-weight="700" fill="#0f172a">${escapeXml(fitText(title, 60))}</text>`,
  );
  out.push(...legend);

  out.push(`<g transform="translate(0,${HEADER_H})">`);
  // Column guides: a faint strip behind each worker column and a title over every column.
  const graphHeight = Number.isFinite(layout?.height) ? layout.height : 0;
  for (const column of Array.isArray(layout?.columns) ? layout.columns : []) {
    if (!Number.isFinite(column?.x)) continue;
    if (column.kind === "worker") {
      out.push(
        `<rect x="${column.x - 12}" y="8" width="${GRAPH_NODE_WIDTH + 24}" height="${Math.max(0, graphHeight - 16)}" rx="10" fill="#8b5cf6" fill-opacity="0.06"/>`,
      );
    }
    out.push(
      `<text x="${column.x}" y="44" font-size="11" font-weight="600" fill="#64748b">${escapeXml(fitText(column.label, LINE_UNITS))}</text>`,
    );
    out.push(
      `<line x1="${column.x}" y1="51" x2="${column.x + GRAPH_NODE_WIDTH}" y2="51" stroke="#e2e8f0" stroke-width="1"/>`,
    );
  }
  const positions = layout?.positions ?? new Map();
  const cards = Array.from(positions.values());
  for (const edge of edges) {
    const from = positions.get(edge.source);
    const to = positions.get(edge.target);
    if (!from || !to) continue;
    const relation = Object.hasOwn(EDGE_STYLE, edge.relation) ? edge.relation : "scheduled";
    const style = EDGE_STYLE[relation];
    const dash = style.dash ? ` stroke-dasharray="${style.dash}"` : "";
    out.push(
      `<path d="${intentEdgePath(from, to, relation, cards)}" fill="none" stroke="${style.stroke}" stroke-width="${style.width}"${dash} marker-end="url(#arrow-${relation})"/>`,
    );
  }
  for (const node of nodes) {
    const position = positions.get(node.id);
    if (!position) continue;
    const style = KIND_STYLE[node.kind] ?? KIND_STYLE.intent;
    const { x, y } = position;
    out.push(`<g transform="translate(${x},${y})">`);
    out.push(
      `<rect width="${GRAPH_NODE_WIDTH}" height="${CARD_H}" rx="10" fill="${style.fill}" stroke="${style.accent}" stroke-width="1.25"/>`,
    );
    out.push(`<rect x="0" y="0" width="5" height="${CARD_H}" rx="2.5" fill="${style.accent}"/>`);
    out.push(
      `<text x="14" y="${EDGE_ANCHOR_Y - 8}" font-size="12" font-weight="700" fill="#0f172a">${style.label}</text>`,
    );
    wrapText(node.label ?? node.id, LINE_UNITS, 2).forEach((line, i) => {
      out.push(
        `<text x="14" y="${EDGE_ANCHOR_Y + 14 + i * 15}" font-size="11" font-family="${escapeXml(MONO)}" fill="#1e293b">${escapeXml(line)}</text>`,
      );
    });
    detailLines(node).forEach((line, i) => {
      out.push(
        `<text x="14" y="${EDGE_ANCHOR_Y + 50 + i * 14}" font-size="10.5" fill="#475569">${escapeXml(fitText(line, LINE_UNITS + 2))}</text>`,
      );
    });
    out.push("</g>");
  }
  out.push("</g>");
  out.push("</svg>");
  return { svg: out.join("\n"), width, height };
}

const PIXEL_BUDGET = 16_000_000;
const MAX_CANVAS_SIDE = 8192;

/** Device scale for PNG export: 2x when it fits the RGBA byte budget, never over 8192px a side. */
export function pngRenderScale(width, height) {
  if (!(width > 0 && height > 0 && Number.isFinite(width) && Number.isFinite(height))) return 0;
  let scale = width * 2 * height * 2 * 4 <= PIXEL_BUDGET ? 2 : 1;
  if (width * height * scale * scale * 4 > PIXEL_BUDGET) scale = Math.sqrt(PIXEL_BUDGET / (width * height * 4));
  return Math.min(scale, MAX_CANVAS_SIDE / Math.max(width, height));
}

export function downloadBlob(blob, fileName) {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = fileName;
    anchor.rel = "noopener";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

export function downloadSvg(fileName, svg) {
  downloadBlob(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }), fileName);
}

/** Rasterises the standalone SVG on an offscreen canvas; rejects instead of throwing late. */
export async function downloadPng(fileName, svg, width, height) {
  const scale = pngRenderScale(width, height);
  if (!scale) throw new Error("empty_graph");
  const url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }));
  try {
    const image = new Image();
    image.decoding = "async";
    await new Promise((resolve, reject) => {
      image.onload = resolve;
      image.onerror = () => reject(new Error("svg_decode_failed"));
      image.src = url;
    });
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.floor(width * scale));
    canvas.height = Math.max(1, Math.floor(height * scale));
    const context = canvas.getContext("2d");
    if (!context) throw new Error("canvas_unavailable");
    context.setTransform(scale, 0, 0, scale, 0, 0);
    context.drawImage(image, 0, 0, width, height);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!blob) throw new Error("png_encode_failed");
    downloadBlob(blob, fileName);
  } finally {
    URL.revokeObjectURL(url);
  }
}
