import { readApiPath } from "./run-routes.mjs";

export const TRAFFIC_LIMIT = 50;
export const TRAFFIC_QUERY_LIMIT = 200;

const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

export function trafficQuery(value) {
  if (value === "") return "";
  // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are exactly what the query refuses.
  if (/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value)) return null;
  const query = value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
  return query && Array.from(query).length <= TRAFFIC_QUERY_LIMIT ? query : null;
}

export function trafficPath(runId, { offset, asOf, query }) {
  const search = new URLSearchParams({ limit: TRAFFIC_LIMIT, offset });
  if (asOf !== null) search.set("as_of_seq", asOf);
  if (query) search.set("text_query", query);
  return readApiPath(`/runs/${runId}/traffic?${search}`);
}

function messageDetails(message) {
  if (!isRecord(message)) return null;
  const headers = Array.isArray(message.headers)
    ? message.headers
        .filter((header) => typeof header?.name === "string" && typeof header.value === "string")
        .map(({ name, value }) => ({ name, value }))
    : [];
  return {
    headers,
    body: typeof message.body?.text === "string" ? message.body.text : "",
    bytes: isCount(message.body?.bytes) ? message.body.bytes : null,
    truncated: message.body?.truncated === true,
  };
}

function trafficEntry(entry, runId) {
  if (
    entry?.run_id !== runId ||
    !isCount(entry.seq) ||
    entry.seq === 0 ||
    typeof entry.created_at !== "string" ||
    typeof entry.method !== "string" ||
    typeof entry.url !== "string" ||
    !isRecord(entry.record) ||
    !(entry.status_code === null || isCount(entry.status_code))
  )
    return null;

  const { seq, created_at: time, method, url, status_code: status } = entry;
  const request = messageDetails(entry.record.request);
  const response = messageDetails(entry.record.response);
  const contentType = response?.headers.find((header) => header.name.toLowerCase() === "content-type")?.value;
  let host = "";
  try {
    host = new URL(url).host;
  } catch {
    // Some older records only have a relative request target.
  }
  return { seq, time, method, url, host, status, request, response, contentType };
}

export function parseTrafficPage(body, runId, { offset, asOf, query }) {
  const search = body?.search;
  if (
    body?.run_id !== runId ||
    !Array.isArray(body.entries) ||
    body.entries.length > TRAFFIC_LIMIT ||
    body.returned_count !== body.entries.length ||
    body.total !== body.entries.length ||
    !isCount(search?.scanned) ||
    (query
      ? !isCount(search.scan_limit) || search.scan_limit === 0 || search.scanned > search.scan_limit
      : search.scan_limit !== null || search.scanned !== body.entries.length)
  )
    return null;

  const { storage, coverage, scanned, as_of_seq: snapshot, scan_limit: scanLimit } = search;
  const { entries, matched_total: matched, has_more: hasMore } = body;
  if (storage === "not_configured") {
    if (
      asOf !== null ||
      offset !== 0 ||
      snapshot !== null ||
      coverage !== "complete" ||
      scanned !== 0 ||
      entries.length !== 0 ||
      matched !== null ||
      hasMore !== false
    )
      return null;
    return { storage, coverage, scanned, scanLimit, snapshot, entries: [], matched, hasMore };
  }

  if (
    storage !== "available" ||
    !isCount(snapshot) ||
    (asOf !== null && snapshot !== asOf) ||
    scanned < entries.length ||
    (query && coverage === "complete" && matched > scanned)
  )
    return null;

  if (coverage === "scan_limited") {
    if (
      !query ||
      scanned !== scanLimit ||
      matched !== null ||
      (hasMore !== null && hasMore !== true) ||
      (hasMore && entries.length !== TRAFFIC_LIMIT)
    )
      return null;
  } else if (
    coverage !== "complete" ||
    !isCount(matched) ||
    entries.length !== Math.min(TRAFFIC_LIMIT, Math.max(0, matched - offset)) ||
    hasMore !== offset + entries.length < matched
  ) {
    return null;
  }

  let previous = 0;
  const normalized = [];
  for (const row of entries) {
    const entry = trafficEntry(row, runId);
    if (!entry || entry.seq <= previous || entry.seq > snapshot) return null;
    previous = entry.seq;
    normalized.push(entry);
  }
  return { storage, coverage, scanned, scanLimit, snapshot, entries: normalized, matched, hasMore };
}

function trafficError(status, code) {
  if (code === "traffic_store_unreadable") return "마스킹 트래픽 저장소를 읽을 수 없습니다.";
  switch (status) {
    case 0:
    case 502:
      return "트래픽 조회 서버의 응답을 받을 수 없습니다.";
    case 404:
      return "실행을 찾을 수 없습니다.";
    case 409:
      return "현재 보관본에서 트래픽을 조회할 수 없습니다.";
    case 429:
      return "트래픽 조회 요청 한도에 도달했습니다 (429).";
    case 503:
      return "트래픽 저장소를 지금 읽을 수 없습니다 (503).";
    default:
      return "트래픽을 조회하는 중 오류가 발생했습니다.";
  }
}

export async function readTrafficPage(runId, request, signal, fetcher = fetch) {
  const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
  const invalid = "공개 트래픽 응답을 검증할 수 없습니다.";
  try {
    const response = await fetcher(trafficPath(runId, request), {
      signal: requestSignal,
      credentials: "omit",
      redirect: "error",
    });
    requestSignal.throwIfAborted();
    const type = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (type !== "application/json") {
      void response.body?.cancel().catch(() => undefined);
      return { error: response.status === 200 ? invalid : trafficError(response.status) };
    }
    const body = await response.json().catch(() => null);
    requestSignal.throwIfAborted();
    if (response.status !== 200) return { error: trafficError(response.status, body?.error?.code) };
    const page = parseTrafficPage(body, runId, request);
    return page ? { page } : { error: invalid };
  } catch {
    return { error: trafficError(0) };
  }
}
