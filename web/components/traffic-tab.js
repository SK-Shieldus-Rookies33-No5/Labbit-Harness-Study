"use client";

/*
 * Adapted on 2026-11-26 from Artex KO Plus TrafficPage,
 * web/src/app/(main)/function/traffic/page.tsx at 556495c.
 * Git blob 164f3e3b9e29dbca3f16669045d50ccb3c95e904. AGPL-3.0, see web/LICENSE.
 */

import * as React from "react";

import { readTrafficPage, TRAFFIC_LIMIT, trafficQuery } from "../lib/traffic-view.mjs";
import "./activity-traffic.css";

function fmtTime(ts) {
  const time = new Date(ts);
  if (Number.isNaN(time.getTime())) return ts || "—";
  return time.toLocaleString("ko-KR", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtBytes(n) {
  if (n === null || n === undefined) return "—";
  if (n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function statusTone(status) {
  if (status >= 500) return "error";
  if (status >= 400) return "warning";
  if (status >= 300) return "redirect";
  if (status >= 200) return "success";
  return "muted";
}

function MethodBadge({ method }) {
  return <span className="traffic-method">{method || "—"}</span>;
}

function TrafficDetails({ selected, close }) {
  const [side, setSide] = React.useState("request");
  const heading = React.useRef(null);
  React.useEffect(() => { heading.current?.focus(); }, []);
  const message = selected[side];
  return (
    <section className="inspection-panel" aria-label="마스킹 교환 상세">
      <header className="inspection-header traffic-detail-header">
        <div className="traffic-detail-meta">
          <MethodBadge method={selected.method} />
          <span className="traffic-status" data-tone={statusTone(selected.status)}>{selected.status ?? "—"}</span>
          <time dateTime={selected.time || undefined}>{fmtTime(selected.time)}</time>
          <button type="button" onClick={close}>닫기</button>
        </div>
        <h3 tabIndex={-1} ref={heading}>{selected.host || "마스킹 교환 상세"}</h3>
        <code className="traffic-detail-url">{selected.url}</code>
      </header>
      <div className="traffic-detail-switch" role="group" aria-label="마스킹 HTTP 메시지">
        <button type="button" aria-pressed={side === "request"} onClick={() => setSide("request")}>요청</button>
        <button type="button" aria-pressed={side === "response"} onClick={() => setSide("response")}>응답</button>
      </div>
      <div className="traffic-detail-content">
        {message ? (
          <>
            {message.headers.length > 0 && (
              <pre>{message.headers.map(({ name, value }) => `${name}: ${value}`).join("\n")}</pre>
            )}
            {message.body && <pre>{message.body}</pre>}
            {!message.headers.length && !message.body && <p>표시할 헤더나 본문이 없습니다.</p>}
            {message.truncated && <p>저장된 본문은 일부만 포함합니다.</p>}
          </>
        ) : <p>저장된 메시지가 없습니다.</p>}
      </div>
    </section>
  );
}

function TrafficTable({ entries, selected, onSelect }) {
  return (
    <div className="inspection-scroll traffic-table-scroll">
      <table className="traffic-table">
        <thead>
          <tr>
            <th scope="col">시각</th>
            <th scope="col">호스트</th>
            <th scope="col">메서드</th>
            <th scope="col">URL</th>
            <th scope="col">상태</th>
            <th scope="col">Content-Type</th>
            <th scope="col">응답 크기</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.seq} data-selected={selected?.seq === entry.seq}>
              <td><time dateTime={entry.time || undefined}>{fmtTime(entry.time)}</time></td>
              <td><code>{entry.host || "—"}</code></td>
              <td><MethodBadge method={entry.method} /></td>
              <td className="traffic-url-cell">
                <button type="button" title={entry.url} aria-pressed={selected?.seq === entry.seq}
                  onClick={(event) => onSelect(entry, event.currentTarget)}>{entry.url || `교환 #${entry.seq}`}</button>
              </td>
              <td><span className="traffic-status" data-tone={statusTone(entry.status)}>{entry.status ?? "—"}</span></td>
              <td className="inspection-muted">{entry.contentType || "—"}</td>
              <td>{fmtBytes(entry.response?.bytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RunTraffic({ runId }) {
  const [draft, setDraft] = React.useState("");
  const [queryError, setQueryError] = React.useState(null);
  const [request, setRequest] = React.useState({ offset: 0, asOf: null, query: "" });
  const [result, setResult] = React.useState(null);
  const [selected, setSelected] = React.useState(null);
  const opener = React.useRef(null);

  React.useEffect(() => {
    const controller = new AbortController();
    void readTrafficPage(runId, request, controller.signal).then((value) => {
      if (!controller.signal.aborted) setResult({ request, ...value });
    });
    return () => controller.abort();
  }, [runId, request]);

  const current = result?.request === request ? result : null;
  const page = current?.page;

  function submit(event) {
    event.preventDefault();
    const query = trafficQuery(draft);
    if (query === null) {
      setQueryError("제어 문자 없이 공백이 아닌 검색어를 200자 이내로 입력하세요.");
      return;
    }
    setQueryError(null);
    setSelected(null);
    setRequest({ offset: 0, asOf: page?.snapshot ?? request.asOf, query });
  }

  function openPage(offset) {
    setSelected(null);
    setRequest({ ...request, offset, asOf: page.snapshot });
  }

  const limited = page?.coverage === "scan_limited";
  return (
    <div className="traffic-layout">
      <section className="inspection-panel" aria-label="마스킹 트래픽">
        <header className="inspection-header">
          <h2>마스킹 트래픽</h2>
          <form className="traffic-search" onSubmit={submit}>
            <label htmlFor="traffic-text-query">마스킹 기록 검색</label>
            <div>
              <input id="traffic-text-query" type="text" value={draft}
                aria-invalid={Boolean(queryError)} aria-describedby={queryError ? "traffic-query-error" : undefined}
                onChange={(event) => { setDraft(event.target.value); setQueryError(null); }} />
              <button type="submit">검색</button>
            </div>
            {queryError && <p id="traffic-query-error" role="status">{queryError}</p>}
          </form>
        </header>
        {!current && <p className="inspection-feedback" role="status">트래픽을 불러오는 중…</p>}
        {current?.error && (
          <div className="inspection-feedback">
            <p role="status">{current.error}</p>
            <button type="button" onClick={() => setRequest({ ...request })}>다시 시도</button>
          </div>
        )}
        {page?.storage === "not_configured" && (
          <p className="inspection-feedback" role="status">이 실행은 트래픽 저장소가 설정되지 않았습니다.</p>
        )}
        {page?.storage === "available" && (
          <>
            {limited && (
              <p className="inspection-feedback" role="status">
                검색 한도 {page.scanLimit.toLocaleString("ko-KR")}건에 도달했습니다. 전체 일치 건수는 확인할 수 없습니다.
                {page.hasMore === null && " 다음 페이지가 있는지 확인할 수 없습니다."}
              </p>
            )}
            {page.entries.length > 0 ? <TrafficTable entries={page.entries} selected={selected} onSelect={(entry, button) => {
              opener.current = button;
              setSelected(entry);
            }} /> : (
              <p className="inspection-feedback" role="status">
                {limited ? "검색한 범위에서 일치하는 트래픽이 없습니다." :
                  request.query ? "일치하는 트래픽이 없습니다." : "저장된 트래픽이 없습니다."}
              </p>
            )}
            <footer className="inspection-feedback traffic-pagination">
              <span>스냅샷 #{page.snapshot} · {limited ? `현재 페이지 ${page.entries.length}건` : `전체 ${page.matched}건`}</span>
              {(request.offset > 0 || page.hasMore === true) && (
                <div>
                  <button type="button" disabled={request.offset === 0}
                    onClick={() => openPage(Math.max(0, request.offset - TRAFFIC_LIMIT))}>이전 페이지</button>
                  <button type="button" disabled={page.hasMore !== true}
                    onClick={() => openPage(request.offset + TRAFFIC_LIMIT)}>다음 페이지</button>
                </div>
              )}
            </footer>
          </>
        )}
      </section>
      {selected && <TrafficDetails key={selected.seq} selected={selected} close={() => {
        setSelected(null);
        opener.current?.focus();
      }} />}
    </div>
  );
}

export function TrafficTab({ runId }) {
  return <RunTraffic key={runId} runId={runId} />;
}
