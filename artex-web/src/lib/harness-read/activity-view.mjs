import { readApiPath } from "./run-routes.mjs";

const PAGE_LIMIT = 100;
const STREAM_BYTES = 16 * 1024 * 1024;
const INVALID = "invalid_response";
const TERMINAL_STATUSES = new Set(["completed", "cancelled", "failed"]);

const isCursor = (value) => Number.isSafeInteger(value) && value >= 0;
const matches = (pattern, value) => typeof value === "string" && pattern.exec(value)?.[0] === value;
const isEventName = (value) => matches(/^[a-z][a-z0-9_]{0,63}$/, value);
const isPublicId = (value) => matches(/^[A-Za-z0-9_-]{0,64}$/, value);
const isRecordId = (value) => matches(/^[A-Za-z0-9_-]{1,64}$/, value);
const MAX_PRIOR_INTENT_REFS = 64;
const isTimestamp = (value) =>
  value === "" ||
  (matches(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/, value) &&
    Number.isFinite(Date.parse(value)));

class ActivityError extends Error {
  constructor(code, status = 0) {
    super(code);
    this.status = status;
  }
}

function publicEvent(row, runId) {
  if (
    row?.run_id !== runId ||
    !isCursor(row.seq) ||
    row.seq === 0 ||
    !isEventName(row.event) ||
    row.event === "stream_end" ||
    row.event === "stream_timeout" ||
    !isTimestamp(row.ts) ||
    !isCursor(row.round_index) ||
    !isPublicId(row.intent_id) ||
    !isPublicId(row.worker_run_id)
  ) {
    throw new ActivityError(INVALID);
  }
  const { seq, ts, event, round_index, intent_id, worker_run_id } = row;
  const publicRow = { seq, ts, run_id: runId, event, round_index, intent_id, worker_run_id };
  const refs = event === "intent_scheduled" ? priorIntentRefs(row.data) : [];
  return refs.length ? { ...publicRow, data: { prior_intent_refs: refs } } : publicRow;
}

/*
 * The only `data` field let through: the lineage parents of an `intent_scheduled` row, as
 * distinct record IDs, at most 64. Anything else in `data` (and `data` on any other event)
 * is dropped. Malformed entries are skipped rather than failing the page, so an older or
 * noisier server still yields the public row.
 */
function priorIntentRefs(data) {
  const raw = data !== null && typeof data === "object" ? data.prior_intent_refs : undefined;
  if (!Array.isArray(raw)) return [];
  const refs = [];
  for (const item of raw) {
    if (refs.length >= MAX_PRIOR_INTENT_REFS) break;
    if (isRecordId(item) && !refs.includes(item)) refs.push(item);
  }
  return refs;
}

export function parseActivityPage(body, runId, afterSeq) {
  if (
    body?.run_id !== runId ||
    !Array.isArray(body.events) ||
    body.events.length > PAGE_LIMIT ||
    typeof body.has_more !== "boolean" ||
    (body.has_more && body.events.length === 0)
  ) {
    throw new ActivityError(INVALID);
  }
  let cursor = afterSeq;
  let gap = false;
  // Check the entire page before publishing any of its rows or its cursor.
  const events = body.events.map((item) => {
    const event = publicEvent(item, runId);
    if (event.seq <= cursor) throw new ActivityError(INVALID);
    gap ||= event.seq !== cursor + 1;
    cursor = event.seq;
    return event;
  });
  if (body.next_cursor !== cursor) throw new ActivityError(INVALID);
  return { events, cursor, gap, hasMore: body.has_more };
}

function parseFrame(frame, runId, cursor) {
  const { id, event: name, data } = frame;
  if (!isEventName(name) || !matches(/^(?:0|[1-9][0-9]*)$/, id) || !isCursor(Number(id))) {
    throw new ActivityError(INVALID);
  }
  let body;
  try {
    body = JSON.parse(data.join("\n"));
  } catch {
    throw new ActivityError(INVALID);
  }
  if (name === "stream_end" || name === "stream_timeout") {
    const ended = name === "stream_end";
    if (
      body?.run_id !== runId ||
      Number(id) !== cursor ||
      (ended
        ? body.last_seq !== cursor || body.reason !== "terminal" || !TERMINAL_STATUSES.has(body.status)
        : body.next_cursor !== cursor || body.reason !== "max_stream_duration_reached")
    ) {
      throw new ActivityError(INVALID);
    }
    return { end: ended ? "ended" : "timeout" };
  }
  const event = publicEvent(body, runId);
  if (event.event !== name || event.seq !== Number(id)) throw new ActivityError(INVALID);
  if (event.seq <= cursor) return {};
  if (event.seq !== cursor + 1) throw new ActivityError("stream_gap");
  return { event };
}

export async function readActivityStream(body, runId, afterSeq, onEvent, signal) {
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let cursor = afterSeq;
  let received = 0;
  let pending = "";
  let frame = { data: [] };

  const cancel = () => {
    void reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener("abort", cancel, { once: true });
  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (signal?.aborted || done) break;
      received += value.byteLength;
      if (received > STREAM_BYTES) throw new ActivityError(INVALID);
      try {
        pending += decoder.decode(value, { stream: true });
      } catch {
        throw new ActivityError(INVALID);
      }
      let start = 0;
      for (let newline = pending.indexOf("\n", start); newline !== -1; newline = pending.indexOf("\n", start)) {
        const line = pending.slice(start, newline).replace(/\r$/, "");
        start = newline + 1;
        if (line.startsWith(":")) continue;
        if (line === "") {
          if (frame.data.length || frame.id !== undefined || frame.event !== undefined) {
            const { end, event } = parseFrame(frame, runId, cursor);
            if (end) return end;
            if (event) {
              onEvent(event);
              cursor = event.seq;
              signal?.throwIfAborted();
            }
          }
          frame = { data: [] };
          continue;
        }
        const split = line.indexOf(":");
        const field = split === -1 ? line : line.slice(0, split);
        const content = split === -1 ? "" : line.slice(split + 1).replace(/^ /, "");
        if (field === "data") frame.data.push(content);
        if (field === "event" || field === "id") {
          if (frame[field] !== undefined) throw new ActivityError(INVALID);
          frame[field] = content;
        }
      }
      pending = pending.slice(start);
    }
    signal?.throwIfAborted();
    throw new ActivityError("stream_closed");
  } finally {
    signal?.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

async function requireResponse(response, type) {
  if (response.status !== 200) {
    const data = await response.json().catch(() => null);
    throw new ActivityError(
      data?.error?.code === "run_not_finished" ? "run_not_finished" : "http_error",
      response.status,
    );
  }
  if (response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== type) {
    void response.body?.cancel().catch(() => undefined);
    throw new ActivityError(INVALID);
  }
  return response;
}

function activityError(error, stream) {
  switch (error?.status) {
    case 404:
      return "실행을 찾을 수 없습니다.";
    case 409:
      return "보관 기록의 현재 상태에서 이 조회를 열 수 없습니다.";
    case 429:
      return "활동 스트림의 동시 연결 한도에 도달했습니다 (429).";
    case 502:
      return "활동 조회 서버의 응답을 받을 수 없습니다 (502).";
    case 503:
      return "활동 저장소를 지금 읽을 수 없습니다 (503).";
  }
  switch (error?.message) {
    case INVALID:
      return "공개 활동 응답을 검증할 수 없습니다.";
    case "stream_gap":
      return "활동 스트림의 순서에 기록 누락이 있습니다.";
    case "stream_timeout":
      return "활동 스트림의 조회 시간이 끝났습니다.";
    default:
      return stream ? "활동 스트림 연결이 끊겼습니다." : "활동 기록을 읽을 수 없습니다.";
  }
}

export const initialActivity = {
  events: [],
  coverage: "loading",
  stream: "idle",
  error: null,
  hasMore: false,
  loadingMore: false,
};

export function createActivityReader(runId, { stream, onChange, signal, fetcher = fetch }) {
  const path = readApiPath(`/runs/${runId}/events`);
  let view = initialActivity;
  let cursor = 0;
  let hasGap = false;
  let readPage = false;
  let busy = false;

  function publish(update) {
    if (signal.aborted) return;
    view = { ...view, ...update };
    onChange(view);
  }

  async function page() {
    const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(15000)]);
    const response = await requireResponse(
      await fetcher(`${path}?after_seq=${cursor}&limit=${PAGE_LIMIT}`, {
        signal: requestSignal,
        credentials: "omit",
        redirect: "error",
      }),
      "application/json",
    );
    const body = await response.json().catch(() => {
      throw new ActivityError(INVALID);
    });
    requestSignal.throwIfAborted();
    const result = parseActivityPage(body, runId, cursor);
    cursor = result.cursor;
    hasGap ||= result.gap;
    readPage = true;
    publish({
      events: view.events.concat(result.events),
      hasMore: result.hasMore,
      coverage: result.hasMore || hasGap ? "partial" : "complete",
    });
  }

  async function follow() {
    publish({ stream: "connecting" });
    const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(40000)]);
    const response = await requireResponse(
      await fetcher(`${path}/stream?after_seq=${cursor}`, {
        signal: requestSignal,
        credentials: "omit",
        redirect: "error",
      }),
      "text/event-stream",
    );
    requestSignal.throwIfAborted();
    if (!response.body) throw new ActivityError(INVALID);
    publish({ stream: "reading" });
    const end = await readActivityStream(
      response.body,
      runId,
      cursor,
      (event) => {
        cursor = event.seq;
        publish({ events: view.events.concat(event) });
      },
      requestSignal,
    );
    if (end === "timeout") throw new ActivityError("stream_timeout");
    publish({ stream: "ended" });
  }

  async function advance() {
    if (busy || signal.aborted) return;
    busy = true;
    publish({ error: null, loadingMore: readPage, stream: "idle" });
    let inStream = false;
    try {
      await page();
      publish({ loadingMore: false });
      if (!stream || view.hasMore || signal.aborted) return;
      inStream = true;
      try {
        await follow();
      } catch (error) {
        if (signal.aborted) return;
        if (error.status === 409 && error.message === "run_not_finished") throw error;
        if (error.status && ![429, 502, 503].includes(error.status)) throw error;
        publish({ stream: "recovering", coverage: "partial", error: activityError(error, true) });
        inStream = false;
        await page();
        if (!view.hasMore && !signal.aborted) {
          inStream = true;
          await follow();
        } else {
          publish({ stream: "idle" });
        }
      }
      publish({ error: null });
    } catch (error) {
      if (inStream && error.status === 409 && error.message === "run_not_finished") {
        publish({ stream: "unpublished", error: null });
      } else {
        publish({
          error: activityError(error, inStream),
          coverage: readPage ? "partial" : "unavailable",
          stream: inStream ? "error" : "idle",
        });
      }
    } finally {
      busy = false;
      publish({ loadingMore: false });
    }
  }

  return { advance };
}
