export type XssArtifactKind = "dom" | "cookies" | "screenshot";
export type XssArtifactStatus = "complete" | "partial" | "failed" | "missing";

export interface XssArtifactSummary {
  status: XssArtifactStatus;
  byte_length: number | null;
  sha256: string | null;
  content_type: string | null;
  error: string;
}

export interface XssFireSource {
  request_call_id: string | null;
  method: string | null;
  url: string | null;
  location: string | null;
  parameter: string | null;
  delivery_state: string | null;
  request_snapshot?: Record<string, unknown> | null;
}

export interface XssFire {
  fire_id: string;
  probe_id: string;
  run_id: string;
  received_at: string;
  browser_time: string | null;
  page_uri: string;
  origin: string;
  referrer: string;
  user_agent: string;
  remote_ip: string;
  in_iframe: boolean;
  source_kind: "self_reported_callback";
  artifacts: Record<XssArtifactKind, XssArtifactSummary>;
  source: XssFireSource | null;
}

export interface XssProbe {
  probe_id: string;
  run_id: string;
  worker_run_id: string;
  candidate_id: string;
  template_id: string;
  issued_at: string;
  expires_at: string;
  status: string;
  fire_count: number;
  source: XssFireSource | null;
  script_url: string | null;
}

const FIRE_ID = /^[a-f0-9]{32}$/;
const ARTIFACT_STATUSES = new Set<XssArtifactStatus>(["complete", "partial", "failed", "missing"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSource(value: unknown): value is XssFireSource | null {
  if (value === null) return true;
  if (!isRecord(value)) return false;
  return ["request_call_id", "method", "url", "location", "parameter", "delivery_state"]
    .every((key) => value[key] === null || typeof value[key] === "string") &&
    (value.request_snapshot === undefined || value.request_snapshot === null || isRecord(value.request_snapshot));
}

export function sanitizedRequestPreview(source: XssFireSource | null): string | null {
  const value = source?.request_snapshot?.request_preview;
  return typeof value === "string" && value.length <= 4096 ? value : null;
}

function isArtifact(value: unknown): value is XssArtifactSummary {
  if (!isRecord(value) || !ARTIFACT_STATUSES.has(value.status as XssArtifactStatus)) return false;
  return (value.byte_length === null || (Number.isInteger(value.byte_length) && Number(value.byte_length) >= 0)) &&
    (value.sha256 === null || typeof value.sha256 === "string") &&
    (value.content_type === null || typeof value.content_type === "string") &&
    typeof value.error === "string";
}

export function isXssFire(value: unknown, runId?: string): value is XssFire {
  if (!isRecord(value) || !FIRE_ID.test(String(value.fire_id ?? "")) ||
      typeof value.probe_id !== "string" || typeof value.run_id !== "string" ||
      (runId !== undefined && value.run_id !== runId) ||
      typeof value.received_at !== "string" || typeof value.page_uri !== "string" ||
      typeof value.origin !== "string" || typeof value.referrer !== "string" ||
      typeof value.user_agent !== "string" || typeof value.remote_ip !== "string" ||
      typeof value.in_iframe !== "boolean" || value.source_kind !== "self_reported_callback" ||
      (value.browser_time !== null && typeof value.browser_time !== "string") ||
      !isSource(value.source) || !isRecord(value.artifacts)) return false;
  return (["dom", "cookies", "screenshot"] as XssArtifactKind[])
    .every((kind) => isArtifact((value.artifacts as Record<string, unknown>)[kind]));
}

export function isXssProbe(value: unknown, runId?: string): value is XssProbe {
  return isRecord(value) && typeof value.probe_id === "string" &&
    typeof value.run_id === "string" && (runId === undefined || value.run_id === runId) &&
    typeof value.worker_run_id === "string" && typeof value.candidate_id === "string" &&
    typeof value.template_id === "string" && typeof value.issued_at === "string" &&
    typeof value.expires_at === "string" && typeof value.status === "string" &&
    Number.isInteger(value.fire_count) && Number(value.fire_count) >= 0 && isSource(value.source) &&
    (value.script_url === null || typeof value.script_url === "string");
}

export function xssFireArtifactPath(runId: string, fireId: string, kind: XssArtifactKind): string {
  if (!FIRE_ID.test(fireId)) throw new RangeError("Invalid XSS fire ID");
  return `/api/harness/runs/${encodeURIComponent(runId)}/xss/fires/${fireId}/artifact/${kind}`;
}

export interface XssFireReport {
  schema_version: "xss-fire-report-1";
  run_id: string;
  generated_at: string;
  scope: "latest_100_fires";
  fires: Array<{
    fire_id: string;
    probe_id: string;
    received_at: string;
    page_uri: string;
    in_iframe: boolean;
    source: XssFireSource | null;
    artifacts: Record<XssArtifactKind, XssArtifactStatus>;
  }>;
}

function publicReportOrigin(raw: string): string {
  try {
    const url = new URL(raw);
    if (url.protocol === "http:" || url.protocol === "https:") return url.origin;
  } catch {
    // Unparseable paths can contain tokens and must not enter a shareable report.
  }
  return "[unavailable]";
}

export function buildXssFireReport(runId: string, fires: XssFire[], generatedAt = new Date().toISOString()): XssFireReport {
  return {
    schema_version: "xss-fire-report-1",
    run_id: runId,
    generated_at: generatedAt,
    scope: "latest_100_fires",
    fires: fires.map((fire) => ({
      fire_id: fire.fire_id,
      probe_id: fire.probe_id,
      received_at: fire.received_at,
      page_uri: publicReportOrigin(fire.page_uri),
      in_iframe: fire.in_iframe,
      source: fire.source ? {
        request_call_id: fire.source.request_call_id,
        method: fire.source.method,
        url: fire.source.url ? publicReportOrigin(fire.source.url) : null,
        location: fire.source.location,
        parameter: fire.source.parameter,
        delivery_state: fire.source.delivery_state,
      } : null,
      artifacts: {
        dom: fire.artifacts.dom.status,
        cookies: fire.artifacts.cookies.status,
        screenshot: fire.artifacts.screenshot.status,
      },
    })),
  };
}

function markdownText(value: string | null | undefined): string {
  return (value || "미확정").replace(/[&<>`\\\r\n\[\]()*_!#|~]/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "`": "&#96;", "\\": "&#92;",
    "\r": " ", "\n": " ", "[": "&#91;", "]": "&#93;", "(": "&#40;", ")": "&#41;",
    "*": "&#42;", "_": "&#95;", "!": "&#33;", "#": "&#35;", "|": "&#124;", "~": "&#126;",
  })[char] ?? char);
}

export function renderXssFireReportMarkdown(report: XssFireReport): string {
  const lines = [
    "# XSS 발화 조사 보고서",
    "",
    `- 실행 ID: ${markdownText(report.run_id)}`,
    `- 생성 시각: ${markdownText(report.generated_at)}`,
    "- 범위: 조회 시점의 최근 발화 최대 100건",
    "- 발화 출처: 브라우저가 자체 보고한 콜백. 기존 Playwright 판정과 구별함.",
    "- 공유용 URL은 경로·쿼리·프래그먼트를 제거한 origin만 표시함.",
    "",
  ];
  for (const [index, fire] of report.fires.entries()) {
    lines.push(
      `## ${index + 1}. 발화 ${markdownText(fire.fire_id)}`,
      "",
      `- 프로브 ID: ${markdownText(fire.probe_id)}`,
      `- 수신 시각: ${markdownText(fire.received_at)}`,
      `- 실행 URL: ${markdownText(fire.page_uri)}`,
      `- iframe: ${fire.in_iframe ? "예" : "아니요"}`,
      `- 입력 엔드포인트: ${fire.source ? `${markdownText(fire.source.method)} ${markdownText(fire.source.url)}` : "미확정"}`,
      `- 입력 파라미터: ${fire.source ? `${markdownText(fire.source.location)} / ${markdownText(fire.source.parameter)}` : "미확정"}`,
      `- 요청 증거 ID: ${markdownText(fire.source?.request_call_id)}`,
      `- 증거 수집 상태: DOM ${fire.artifacts.dom}, 쿠키 ${fire.artifacts.cookies}, 화면 ${fire.artifacts.screenshot}`,
      "",
    );
  }
  if (report.fires.length === 0) lines.push("수집된 발화가 없습니다.", "");
  return lines.join("\n");
}
