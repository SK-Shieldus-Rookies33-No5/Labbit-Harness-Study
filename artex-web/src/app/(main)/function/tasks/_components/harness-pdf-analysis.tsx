"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";

export interface PdfSelection {
  id: string;
  pages: number[];
}

interface AnalysisOutput {
  summary: string;
  pages: { page: number; truncated: boolean }[];
}

export function usePdfAnalysis() {
  const active = React.useRef<AbortController | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [output, setOutput] = React.useState<AnalysisOutput | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  const clear = React.useCallback(() => {
    active.current?.abort();
    active.current = null;
    setBusy(false);
    setOutput(null);
    setError(null);
  }, []);

  React.useLayoutEffect(() => {
    window.addEventListener("pagehide", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
      active.current?.abort();
      active.current = null;
    };
  }, [clear]);

  async function analyze(
    runId: string, selection: PdfSelection,
    verify?: (signal: AbortSignal) => Promise<boolean>,
  ) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setOutput(null);
    setError(null);
    const { signal } = controller;
    try {
      if (verify && !await verify(signal)) throw new Error("attachment unavailable");
      if (signal.aborted) return;
      const response = await fetch(
        `/api/harness/runs/${encodeURIComponent(runId)}/documents/${selection.id}/analyze`,
        {
          method: "POST", credentials: "omit", cache: "no-store", signal,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pages: selection.pages }),
        },
      );
      const data = await response.json();
      if (signal.aborted) return;
      if (!response.ok) {
        const issue = data?.error;
        if (issue?.code === "pdf_page_no_text" && selection.pages.includes(issue.page)) {
          setError(`${issue.page}쪽에 읽을 수 있는 텍스트가 없습니다.`);
        } else if (response.status === 401 || response.status === 403) {
          setError("문서를 분석할 권한이 없습니다.");
        } else if (issue?.code === "analysis_unavailable") {
          setError("문서 분석 모델이 구성되어 있지 않습니다.");
        } else if (issue?.code === "invalid_pages") {
          setError("문서에 있는 페이지 번호를 선택해 주세요.");
        } else {
          setError("PDF 분석을 완료할 수 없습니다.");
        }
        return;
      }
      if (
        typeof data?.summary !== "string" ||
        !Array.isArray(data.pages) ||
        data.pages.length !== selection.pages.length ||
        !data.pages.every((item: AnalysisOutput["pages"][number], index: number) =>
          item?.page === selection.pages[index] && typeof item.truncated === "boolean")
      ) throw new Error("invalid analysis response");
      setOutput({ summary: data.summary, pages: data.pages });
    } catch {
      if (!signal.aborted) setError("PDF 분석을 완료할 수 없습니다.");
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return { analyze, clear, busy, output, error };
}

export function PdfAnalysisControls({
  documents, disabled, onAnalyze, onChange, start = false,
}: {
  documents: { id: string; name: string; position: number }[];
  disabled: boolean;
  onAnalyze: (selection: PdfSelection) => void;
  onChange?: () => void;
  start?: boolean;
}) {
  const [picked, setPicked] = React.useState("");
  const [pageInput, setPageInput] = React.useState("1");
  const selected = documents.find(({ id }) => id === picked) ?? documents[0];
  const values = pageInput.split(",").map((item) => item.trim());
  const pages = values.map(Number);
  const valid = values.length <= 3 && values.every((item) => /^\d{1,4}$/.test(item)) &&
    pages.every((page) => page >= 1 && page <= 2000) && new Set(pages).size === pages.length;
  if (!selected) return null;
  return (
    <div className="grid gap-2 rounded-md border p-3 text-sm">
      <label className="flex flex-wrap items-center gap-2">
        분석할 PDF
        <select
          className="max-w-full rounded border bg-background px-2 py-1"
          value={selected.id}
          disabled={disabled}
          onChange={(event) => { onChange?.(); setPicked(event.target.value); }}
        >
          {documents.map(({ id, name, position }) => (
            <option key={id} value={id}>{position}번 첨부 · {name}</option>
          ))}
        </select>
      </label>
      <label className="flex flex-wrap items-center gap-2">
        페이지 번호 (최대 3개, 쉼표로 구분)
        <input
          type="text"
          className="w-28 rounded border bg-background px-2 py-1"
          maxLength={24}
          value={pageInput}
          disabled={disabled}
          onChange={(event) => { onChange?.(); setPageInput(event.target.value); }}
        />
      </label>
      <p className="break-all">
        문서 모델에 보낼 내용은 {selected.position}번 첨부 {selected.name}의
        {valid ? ` ${pages.join(", ")}쪽 텍스트입니다.` : " 선택한 페이지 텍스트입니다."}
      </p>
      <Button
        className="w-fit"
        type="button"
        variant="outline"
        disabled={disabled || !valid}
        onClick={() => onAnalyze({ id: selected.id, pages })}
      >
        {start ? "시작 후 선택한 페이지 분석" : "선택한 페이지 분석"}
      </Button>
    </div>
  );
}

export function PdfAnalysisResult({ analysis }: { analysis: ReturnType<typeof usePdfAnalysis> }) {
  if (analysis.busy) return <p role="status">선택한 페이지를 분석하는 중입니다.</p>;
  if (analysis.error) return <p role="alert" className="text-destructive">{analysis.error}</p>;
  if (!analysis.output) return null;
  const truncated = analysis.output.pages.filter((item) => item.truncated).map((item) => item.page);
  return (
    <div role="status" aria-label="비공개 문서 분석 결과" className="grid gap-2 break-words">
      <p className="whitespace-pre-wrap">{analysis.output.summary}</p>
      {truncated.length > 0 && <p>{truncated.join(", ")}쪽은 일부 텍스트만 분석했습니다.</p>}
    </div>
  );
}
