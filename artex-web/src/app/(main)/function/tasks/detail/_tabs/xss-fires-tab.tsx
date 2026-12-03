"use client";

import * as React from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  buildXssFireReport,
  isXssFire,
  isXssProbe,
  renderXssFireReportMarkdown,
  sanitizedRequestPreview,
  type XssArtifactKind,
  type XssArtifactStatus,
  type XssFire,
  type XssProbe,
  xssFireArtifactPath,
} from "@/lib/xss-fires";

const artifactNames: Record<XssArtifactKind, string> = {
  screenshot: "전체 화면 캡처",
  dom: "HTML DOM",
  cookies: "브라우저 쿠키",
};

const artifactStatuses: Record<XssArtifactStatus, string> = {
  complete: "수집 완료",
  partial: "부분 수집",
  failed: "수집 실패",
  missing: "미수집",
};
const MAX_TEXT_PREVIEW = 128 * 1024;

function timeLabel(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("ko-KR");
}

function valueOrEmpty(value: string | null | undefined): string {
  return value?.trim() || "미제공";
}

function artifactAvailable(status: XssArtifactStatus): boolean {
  return status === "complete" || status === "partial";
}

function probeStatusLabel(status: string): string {
  switch (status) {
    case "issued": return "발급됨";
    case "sent": return "전송 확인";
    case "delivery_unknown": return "전송 불명";
    case "callback_received": return "발화 수신";
    case "expired": return "만료";
    default: return status;
  }
}

export function XssFiresTab({ runId, refreshToken }: { runId: string; refreshToken: number }) {
  const [probes, setProbes] = React.useState<XssProbe[]>([]);
  const [fires, setFires] = React.useState<XssFire[]>([]);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [selected, setSelected] = React.useState<XssFire | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [detailError, setDetailError] = React.useState<string | null>(null);
  const [artifactError, setArtifactError] = React.useState<string | null>(null);
  const [copyStatus, setCopyStatus] = React.useState<string | null>(null);
  const [artifactBusy, setArtifactBusy] = React.useState<XssArtifactKind | null>(null);
  const [screenshotUrl, setScreenshotUrl] = React.useState<string | null>(null);
  const [textArtifact, setTextArtifact] = React.useState<{ kind: "dom" | "cookies"; text: string } | null>(null);
  const artifactController = React.useRef<AbortController | null>(null);
  const [reload, setReload] = React.useState(0);

  React.useEffect(() => () => {
    if (screenshotUrl) URL.revokeObjectURL(screenshotUrl);
  }, [screenshotUrl]);

  React.useEffect(() => {
    artifactController.current?.abort();
    setArtifactBusy(null);
    setArtifactError(null);
    setScreenshotUrl(null);
    setTextArtifact(null);
  }, [selectedId]);

  React.useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const root = `/api/harness/runs/${encodeURIComponent(runId)}/xss`;
        const options = { credentials: "omit" as const, cache: "no-store" as const, signal: controller.signal };
        const [probeResponse, fireResponse] = await Promise.all([
          fetch(`${root}/probes`, options), fetch(`${root}/fires`, options),
        ]);
        if (controller.signal.aborted) return;
        if (!probeResponse.ok || !fireResponse.ok) throw new Error("발화 목록을 조회할 수 없습니다.");
        const [probeBody, fireBody] = await Promise.all([probeResponse.json(), fireResponse.json()]);
        if (controller.signal.aborted) return;
        if (probeBody?.run_id !== runId || fireBody?.run_id !== runId ||
          !Array.isArray(probeBody.probes) || !probeBody.probes.every((row: unknown) => isXssProbe(row, runId)) ||
          !Array.isArray(fireBody.fires) || !fireBody.fires.every((row: unknown) => isXssFire(row, runId))) {
          throw new Error("발화 목록 응답을 검증할 수 없습니다.");
        }
        setProbes(probeBody.probes);
        setFires(fireBody.fires);
        setSelectedId((current) => current && fireBody.fires.some((fire: XssFire) => fire.fire_id === current)
          ? current : (fireBody.fires[0]?.fire_id ?? null));
      } catch (cause) {
        if (!controller.signal.aborted) {
          setProbes([]);
          setFires([]);
          setSelectedId(null);
          setError(cause instanceof Error ? cause.message : "발화 목록을 조회할 수 없습니다.");
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [runId, refreshToken, reload]);

  React.useEffect(() => {
    if (!selectedId) {
      setSelected(null);
      return;
    }
    const controller = new AbortController();
    setSelected(null);
    setDetailError(null);
    async function loadDetail() {
      try {
        const response = await fetch(
          `/api/harness/runs/${encodeURIComponent(runId)}/xss/fires/${selectedId}`,
          { credentials: "omit", cache: "no-store", signal: controller.signal },
        );
        if (!response.ok) throw new Error("선택한 발화의 상세 정보를 조회할 수 없습니다.");
        const body = await response.json();
        if (!isXssFire(body, runId) || body.fire_id !== selectedId) throw new Error("발화 상세 응답을 검증할 수 없습니다.");
        if (!controller.signal.aborted) setSelected(body);
      } catch (cause) {
        if (!controller.signal.aborted) setDetailError(cause instanceof Error ? cause.message : "발화 상세 조회 오류");
      }
    }
    void loadDetail();
    return () => controller.abort();
  }, [runId, selectedId, reload, refreshToken]);

  async function copyProbeUrl(probe: XssProbe) {
    if (!probe.script_url) return;
    try {
      await navigator.clipboard.writeText(probe.script_url);
      setCopyStatus(`${probe.probe_id} 스크립트 주소를 복사했습니다.`);
    } catch {
      setCopyStatus("클립보드에 복사하지 못했습니다. 화면에 표시된 주소를 직접 복사해 주세요.");
    }
  }

  function downloadReport() {
    const report = buildXssFireReport(runId, fires);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `xss-fires-${runId.replace(/[^A-Za-z0-9._-]/g, "_")}.json`;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyMarkdownReport() {
    try {
      await navigator.clipboard.writeText(renderXssFireReportMarkdown(buildXssFireReport(runId, fires)));
      setCopyStatus("현재 조회된 발화의 Markdown 보고서를 복사했습니다.");
    } catch {
      setCopyStatus("Markdown 보고서를 클립보드에 복사하지 못했습니다.");
    }
  }

  function downloadTextArtifact() {
    if (!selected || !textArtifact) return;
    const blob = new Blob([textArtifact.text], { type: "text/plain; charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `xss-fire-${selected.fire_id}-${textArtifact.kind}.txt`;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function openArtifact(kind: XssArtifactKind) {
    if (!selected || !artifactAvailable(selected.artifacts[kind].status)) return;
    artifactController.current?.abort();
    const controller = new AbortController();
    artifactController.current = controller;
    setArtifactBusy(kind);
    setArtifactError(null);
    try {
      const response = await fetch(xssFireArtifactPath(runId, selected.fire_id, kind), {
        credentials: "omit", cache: "no-store", signal: controller.signal,
      });
      if (!response.ok) throw new Error(`${artifactNames[kind]}을(를) 조회할 수 없습니다.`);
      if (kind === "screenshot") {
        if (response.headers.get("content-type")?.split(";", 1)[0] !== "image/png") {
          throw new Error("화면 증거 형식이 올바르지 않습니다.");
        }
        const blob = await response.blob();
        if (controller.signal.aborted) return;
        setScreenshotUrl(URL.createObjectURL(blob));
      } else {
        const text = await response.text();
        if (controller.signal.aborted) return;
        setTextArtifact({ kind, text });
      }
    } catch (cause) {
      if (!controller.signal.aborted) setArtifactError(cause instanceof Error ? cause.message : "증거 조회 오류");
    } finally {
      if (!controller.signal.aborted) setArtifactBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="grid gap-1">
          <CardTitle>XSS 발화 조사</CardTitle>
          <CardDescription>브라우저가 보고한 실행 기록입니다. 기존 Playwright 실행 판정과 출처를 구별합니다.</CardDescription>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={() => setReload((value) => value + 1)}>
          발화 새로 고침
        </Button>
      </CardHeader>
      <CardContent className="grid gap-4">
        {error && <Alert variant="destructive"><AlertTitle>조회 오류</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>}
        {loading && <p role="status" className="text-muted-foreground">발화 기록을 불러오는 중…</p>}
        {!loading && !error && (
          <>
            <div className="flex flex-wrap gap-2 text-sm">
              <Badge variant="outline">발급된 프로브 {probes.length}개</Badge>
              <Badge variant="outline">발화 기록 {fires.length}건</Badge>
              {(probes.length === 100 || fires.length === 100) && <span className="text-muted-foreground">최근 100건만 표시합니다. 더 오래된 기록은 이 화면에 표시되지 않습니다.</span>}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={downloadReport}>발화 보고서 JSON 다운로드</Button>
              <Button type="button" size="sm" variant="outline" onClick={() => void copyMarkdownReport()}>Markdown 보고서 복사</Button>
            </div>
            {probes.length === 0 && fires.length === 0 && (
              <Alert>
                <AlertTitle>발화 수집 설정</AlertTitle>
                <AlertDescription>
                  프로브가 아직 없습니다. 수집기 공개 주소 <code>LABBIT_XSS_FIRE_PUBLIC_BASE_URL</code>을 설정한 뒤
                  XSS 워커를 실행하세요. 설정 방법: <code>docs/xss/managed-fire-collector.md</code>
                </AlertDescription>
              </Alert>
            )}
            {copyStatus && <p role="status" className="text-xs text-muted-foreground">{copyStatus}</p>}
            <div className="grid gap-4 xl:grid-cols-2">
              <section className="grid content-start gap-2 rounded-md border p-3" aria-label="발급된 XSS 프로브">
                <h3 className="font-medium">발급된 프로브</h3>
                {probes.length === 0 ? <p className="text-muted-foreground">이 실행에서 발급된 프로브가 없습니다.</p> : (
                  <ul className="grid max-h-72 gap-2 overflow-auto text-xs">
                    {probes.map((probe) => (
                      <li key={probe.probe_id} className="grid gap-1 rounded border p-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="break-all">{probe.probe_id}</code>
                          <Badge variant="outline">{probeStatusLabel(probe.status)}</Badge>
                          <span>발화 {probe.fire_count}건</span>
                        </div>
                        <span className="text-muted-foreground">발급 {timeLabel(probe.issued_at)} · 만료 {timeLabel(probe.expires_at)}</span>
                        <span className="break-all">입력 후보 {valueOrEmpty(probe.candidate_id)} · 템플릿 {valueOrEmpty(probe.template_id)}</span>
                        {probe.source && <span className="break-all">입력 {probe.source.method} {probe.source.url} · {probe.source.location}/{probe.source.parameter}</span>}
                        {probe.script_url ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <code className="min-w-0 break-all">{probe.script_url}</code>
                            <Button type="button" size="sm" variant="outline" onClick={() => void copyProbeUrl(probe)}>
                              주소 복사
                            </Button>
                          </div>
                        ) : <span className="text-muted-foreground">수집기 공개 주소가 설정되면 스크립트 주소를 표시합니다.</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
              <section className="grid content-start gap-2 rounded-md border p-3" aria-label="XSS 발화 목록">
                <h3 className="font-medium">발화 목록</h3>
                {fires.length === 0 ? <p className="text-muted-foreground">수집된 발화가 없습니다. 시간이 지난 뒤 다시 조회할 수 있습니다.</p> : (
                  <ul className="grid max-h-72 gap-2 overflow-auto text-xs">
                    {fires.map((fire) => (
                      <li key={fire.fire_id}>
                        <Button
                          type="button"
                          variant={selectedId === fire.fire_id ? "secondary" : "outline"}
                          className="h-auto w-full justify-start whitespace-normal p-2 text-left"
                          onClick={() => setSelectedId(fire.fire_id)}
                          aria-pressed={selectedId === fire.fire_id}
                        >
                          <span className="grid min-w-0 gap-1">
                            <span className="break-all font-medium">{valueOrEmpty(fire.page_uri)}</span>
                            <span className="text-muted-foreground">{timeLabel(fire.received_at)} · {fire.fire_id.slice(0, 8)}</span>
                          </span>
                        </Button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
            {detailError && <Alert variant="destructive"><AlertTitle>상세 조회 오류</AlertTitle><AlertDescription>{detailError}</AlertDescription></Alert>}
            {selectedId && !selected && !detailError && <p role="status">발화 상세를 불러오는 중…</p>}
            {selected && (
              <section className="grid gap-4 rounded-md border p-4" aria-label="선택한 XSS 발화 상세">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="font-semibold">발화 상세</h3>
                  <Badge variant="outline">브라우저 자체 보고</Badge>
                  <code className="text-xs">{selected.fire_id}</code>
                </div>
                <dl className="grid gap-x-4 gap-y-2 break-all text-sm sm:grid-cols-[10rem_1fr]">
                  <dt className="text-muted-foreground">실행 페이지</dt><dd>{valueOrEmpty(selected.page_uri)}</dd>
                  <dt className="text-muted-foreground">실행 origin</dt><dd>{valueOrEmpty(selected.origin)}</dd>
                  <dt className="text-muted-foreground">서버 수신 시각</dt><dd>{timeLabel(selected.received_at)}</dd>
                  <dt className="text-muted-foreground">브라우저 시각</dt><dd>{valueOrEmpty(selected.browser_time)}</dd>
                  <dt className="text-muted-foreground">iframe</dt><dd>{selected.in_iframe ? "예" : "아니요"}</dd>
                  <dt className="text-muted-foreground">Referer</dt><dd>{valueOrEmpty(selected.referrer)}</dd>
                  <dt className="text-muted-foreground">User-Agent</dt><dd>{valueOrEmpty(selected.user_agent)}</dd>
                  <dt className="text-muted-foreground">수집기 관측 IP</dt><dd>{valueOrEmpty(selected.remote_ip)} <span className="text-xs text-muted-foreground">(신뢰 프록시 설정이 없으면 프록시 IP일 수 있음)</span></dd>
                  <dt className="text-muted-foreground">프로브 ID</dt><dd><code>{selected.probe_id}</code></dd>
                </dl>
                <div className="grid gap-2 border-t pt-3 text-sm">
                  <h4 className="font-medium">원인 요청</h4>
                  {selected.source ? (
                    <dl className="grid gap-x-4 gap-y-1 break-all sm:grid-cols-[10rem_1fr]">
                      <dt className="text-muted-foreground">입력 엔드포인트</dt><dd>{selected.source.method} {selected.source.url}</dd>
                      <dt className="text-muted-foreground">파라미터</dt><dd>{selected.source.location} / {selected.source.parameter}</dd>
                      <dt className="text-muted-foreground">실제 전송 상태</dt><dd>{probeStatusLabel(valueOrEmpty(selected.source.delivery_state))}</dd>
                      <dt className="text-muted-foreground">요청 증거 ID</dt><dd>{valueOrEmpty(selected.source.request_call_id)}</dd>
                    </dl>
                  ) : <p className="text-muted-foreground">원인 요청 미확정: 연결된 실제 전송 증거가 없습니다.</p>}
                  {selected.source && sanitizedRequestPreview(selected.source) && (
                    <div className="grid gap-1">
                      <p className="text-xs text-muted-foreground">마스킹된 원인 HTTP 요청 요약</p>
                      <pre className="max-h-64 overflow-auto rounded border bg-muted/30 p-3 text-xs whitespace-pre-wrap break-all">
                        {sanitizedRequestPreview(selected.source)}
                      </pre>
                    </div>
                  )}
                </div>
                <div className="grid gap-2 border-t pt-3">
                  <h4 className="font-medium">수집 증거</h4>
                  <div className="flex flex-wrap gap-2">
                    {(["screenshot", "dom", "cookies"] as XssArtifactKind[]).map((kind) => (
                      <Button
                        key={kind}
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={!artifactAvailable(selected.artifacts[kind].status) || artifactBusy !== null}
                        onClick={() => void openArtifact(kind)}
                      >
                        {artifactNames[kind]} · {artifactStatuses[selected.artifacts[kind].status]}
                      </Button>
                    ))}
                  </div>
                  {(["screenshot", "dom", "cookies"] as XssArtifactKind[])
                    .filter((kind) => selected.artifacts[kind].error)
                    .map((kind) => (
                      <p key={kind} className="break-all text-xs text-muted-foreground">
                        {artifactNames[kind]}: {selected.artifacts[kind].error}
                      </p>
                    ))}
                  {artifactBusy && <p role="status">{artifactNames[artifactBusy]} 불러오는 중…</p>}
                  {artifactError && <Alert variant="destructive"><AlertTitle>증거 조회 오류</AlertTitle><AlertDescription>{artifactError}</AlertDescription></Alert>}
                  {screenshotUrl && (
                    <div className="grid gap-1">
                      <p className="text-xs text-muted-foreground">수집된 화면 이미지</p>
                      {/* The authenticated endpoint is fetched as a Blob; no remote image URL is embedded. */}
                      <img src={screenshotUrl} alt="XSS 발화 당시 수집된 화면" className="max-h-[32rem] max-w-full rounded border object-contain" />
                    </div>
                  )}
                  {textArtifact && (
                    <div className="grid gap-1">
                      <p className="text-xs text-muted-foreground">{artifactNames[textArtifact.kind]} 원문 (실행되지 않는 텍스트)</p>
                      {textArtifact.text.length > MAX_TEXT_PREVIEW && (
                        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <span>화면에는 앞부분 128 KiB만 표시합니다.</span>
                          <Button type="button" size="sm" variant="outline" onClick={downloadTextArtifact}>전체 텍스트 다운로드</Button>
                        </div>
                      )}
                      <pre className="max-h-96 overflow-auto rounded border bg-muted/30 p-3 text-xs whitespace-pre-wrap break-all">
                        {textArtifact.text.slice(0, MAX_TEXT_PREVIEW)}
                      </pre>
                    </div>
                  )}
                </div>
              </section>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
