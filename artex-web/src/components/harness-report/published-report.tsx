"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, ScaleIcon, SparklesIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  aiAssessmentTally,
  assuranceTally,
  checklistMatrixView,
  contractView,
  formatTokenCount,
  type Layer3JudgeView,
  layer3JudgeFromMarkdown,
  readReportResults,
  reportOverview,
  showsTierColumn,
  type TargetSummaryRow,
  TIER_LABELS,
  targetSummaryRows,
  tokenUsageView,
  VERDICT_LABELS,
  type VerdictClass,
  verdictCounts,
  watchLayer3Judge,
} from "@/lib/harness-report";
import { copyText } from "@/lib/utils";

import { ReportMarkdown } from "./report-markdown";
import { TierBadge, VerdictBadge } from "./verdict-badge";

const SUMMARY_ORDER: Exclude<VerdictClass, "OTHER">[] = ["FAIL", "AI_CANDIDATE", "REVIEW", "PASS"];

const MATRIX_VERDICT_CLASS: Record<string, VerdictClass> = { FAIL: "FAIL", REVIEW: "REVIEW", PASS: "PASS" };

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <p className="rounded-md border border-dashed px-3 py-6 text-center text-muted-foreground text-sm">{children}</p>
  );
}

function VerdictTotals({
  rows,
  aiTotal,
  aiFailCount,
  judgeFailCount,
}: {
  rows: TargetSummaryRow[];
  aiTotal: number;
  aiFailCount: number;
  judgeFailCount: number;
}) {
  const counts = verdictCounts(rows);
  const candidateCombined = counts.AI_CANDIDATE + aiFailCount + judgeFailCount;
  return (
    <ul className="grid grid-cols-2 gap-2 sm:grid-cols-5" aria-label="판정별 개수">
      {SUMMARY_ORDER.map((cls) => {
        const isCandidate = cls === "AI_CANDIDATE";
        const value = isCandidate ? candidateCombined : counts[cls];
        return (
          <li key={cls} className="rounded-md border p-2.5">
            <VerdictBadge
              cls={cls}
              verdict={isCandidate ? "LLM/Judge" : cls}
              className="h-auto max-w-full flex-wrap whitespace-normal"
            />
            <p className="mt-1 font-semibold text-2xl tabular-nums">{value}</p>
            <p className="text-muted-foreground text-xs">
              {isCandidate ? "LLM · Judge FAIL / AI 추정" : VERDICT_LABELS[cls]}
            </p>
            {isCandidate && (aiFailCount > 0 || judgeFailCount > 0 || aiTotal > 0) && (
              <p className="text-amber-700 text-xs dark:text-amber-300">
                LLM FAIL {aiFailCount} · Judge FAIL {judgeFailCount}
                {counts.AI_CANDIDATE > 0 ? ` · 미승인 ${counts.AI_CANDIDATE}` : ""}
              </p>
            )}
          </li>
        );
      })}
      {counts.OTHER > 0 && (
        <li className="rounded-md border p-2.5">
          <VerdictBadge cls="OTHER" verdict="PASS/FAIL" />
          <p className="mt-1 font-semibold text-2xl tabular-nums">{counts.OTHER}</p>
          <p className="text-muted-foreground text-xs">호스트 검증 없는 PASS/FAIL</p>
        </li>
      )}
    </ul>
  );
}

const AI_VERDICT_STYLES = {
  FAIL: "text-red-700 dark:text-red-300",
  REVIEW: "text-slate-700 dark:text-slate-200",
  PASS: "text-emerald-700 dark:text-emerald-300",
} as const;

/**
 * Model-made verdicts in one bar: llm_assessed records, AI candidates and oracle
 * UNVERIFIED_CANDIDATE reviews. Shown beside the host-verified cards, never added to them.
 */
function AiAssessmentSummary({ report }: { report: unknown }) {
  const tally = React.useMemo(() => aiAssessmentTally(report), [report]);
  return (
    <section
      aria-labelledby="ai-assessment-heading"
      className="grid gap-1.5 rounded-md border border-amber-500/40 border-dashed bg-amber-500/5 p-2.5"
      data-ai-assessed={tally.total}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 id="ai-assessment-heading" className="flex items-center gap-1.5 font-medium text-sm">
          <SparklesIcon className="size-4 text-amber-600" aria-hidden="true" />
          AI 판정 · AI 추정 (호스트 미검증)
          <span className="font-semibold text-xl tabular-nums">{tally.total}</span>
        </h3>
        <ul className="flex flex-wrap gap-x-3 gap-y-1 text-xs" aria-label="AI 판정의 게시 판정별 개수">
          {(["FAIL", "REVIEW", "PASS"] as const).map((verdict) => (
            <li key={verdict} className={AI_VERDICT_STYLES[verdict]}>
              <span className="font-mono">{verdict}</span>{" "}
              <span className="font-semibold tabular-nums">{tally[verdict]}</span>
            </li>
          ))}
        </ul>
      </div>
      <p className="text-muted-foreground text-xs">
        LLM 평가(llm_assessed) {tally.llmAssessed}건 · AI_CANDIDATE(미승인 LLM 판정) {tally.notAdmitted}건 ·
        UNVERIFIED_CANDIDATE {tally.unverifiedCandidates}건. 한 건이 여러 조건에 해당해도 한 번만 셉니다. 위 취약·양호
        카드는 호스트 검증 등급(specialist_verifier·host_contract) 판정만 셉니다.
      </p>
    </section>
  );
}

function Layer3JudgeSummary({ view }: { view: Layer3JudgeView | null }) {
  if (view === null) return null;
  return (
    <section
      aria-labelledby="layer3-judge-heading"
      className="grid gap-2 rounded-md border border-violet-500/40 bg-violet-500/5 p-2.5"
      data-layer3-judge={view.status}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="layer3-judge-heading" className="flex items-center gap-1.5 font-medium text-sm">
          <ScaleIcon className="size-4 text-violet-600" aria-hidden="true" />
          Layer 3 사후 AI 판정
          <Badge variant="outline" className="font-normal">
            참고용 · 정산과 별개
          </Badge>
        </h3>
        {view.status === "available" && (
          <span className="text-muted-foreground text-xs tabular-nums">
            대상 {view.eligible} · 판정 {view.judged} · 상한 제외 {view.capped}
            {view.budgetExceeded > 0 && ` · 시간 초과 미판정 ${view.budgetExceeded}`}
          </span>
        )}
      </div>
      {view.status === "available" ? (
        <>
          <ul className="grid grid-cols-3 gap-2" aria-label="Layer 3 판정별 개수">
            {(["FAIL", "REVIEW", "PASS"] as const).map((verdict) => (
              <li
                key={verdict}
                className="rounded-md border bg-background/60 px-2.5 py-1.5"
                data-judge-verdict={verdict}
              >
                <span className={`font-mono text-xs ${AI_VERDICT_STYLES[verdict]}`}>{verdict}</span>
                <p className="font-semibold text-xl tabular-nums">{view.verdicts[verdict]}</p>
              </li>
            ))}
          </ul>
          {Object.keys(view.tiers).length > 0 && (
            <p className="text-muted-foreground text-xs">
              보증 등급:{" "}
              {Object.entries(view.tiers)
                .map(([tier, count]) => `${TIER_LABELS[tier] ?? tier} ${count}`)
                .join(" · ")}
            </p>
          )}
          {view.items.length > 0 && (
            <details className="text-xs">
              <summary className="cursor-pointer text-muted-foreground">
                항목별 Judge 판정 {view.items.length}건 보기
              </summary>
              <ul className="mt-1.5 grid max-h-64 gap-1 overflow-y-auto pr-1">
                {view.items.map((item, index) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: item ids may repeat across checks.
                  <li key={index} className="grid gap-0.5 rounded border bg-background/60 px-2 py-1">
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className={`font-mono font-semibold ${AI_VERDICT_STYLES[item.verdict]}`}>
                        {item.verdict}
                      </span>
                      <code>{item.itemId}</code>
                      <span>{item.check}</span>
                      {item.tier && <TierBadge tier={item.tier} />}
                      {item.reasonCode && <span className="font-mono text-muted-foreground">{item.reasonCode}</span>}
                    </span>
                    {item.rationale && <span className="break-words text-muted-foreground">{item.rationale}</span>}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      ) : (
        <p className="text-muted-foreground text-xs">
          {view.status === "unavailable"
            ? `Judge가 실행되지 않았습니다 (${view.error || "JUDGE_UNAVAILABLE"}). 결정론적 결과는 그대로 유효합니다.`
            : "Judge 산출물을 이 실행의 것으로 확인하지 못해 표시하지 않습니다."}
        </p>
      )}
      <p className="text-muted-foreground text-xs">
        실행 게시 후 별도로 돌린 LLM Judge의 의견입니다(judge/judge_assessment.json). 정산·종료 코드·위 판정 개수에
        반영되지 않습니다.
      </p>
    </section>
  );
}

/** LLM token counts of the run; renders nothing for a report that publishes none. */
function TokenUsage({ report }: { report: unknown }) {
  const usage = React.useMemo(() => tokenUsageView(report), [report]);
  if (!usage) return null;
  const rows = [
    { key: "total", label: "합계", counts: usage.total },
    { key: "planner", label: "계획기", counts: usage.planner },
    { key: "workers", label: "워커", counts: usage.workers },
  ];
  return (
    <section aria-labelledby="token-usage-heading" className="grid gap-2">
      <h3 id="token-usage-heading" className="font-medium text-sm">
        LLM 토큰 사용량
      </h3>
      <div className="overflow-x-auto rounded-md border">
        <Table aria-label="LLM 토큰 사용량">
          <TableHeader>
            <TableRow>
              <TableHead>구분</TableHead>
              <TableHead className="text-right">입력</TableHead>
              <TableHead className="text-right">출력</TableHead>
              <TableHead className="text-right">합계</TableHead>
              {usage.hasCache && <TableHead className="text-right">캐시 읽기</TableHead>}
              {usage.hasCache && <TableHead className="text-right">캐시 쓰기</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.key} data-token-usage={row.key}>
                <TableCell className={row.key === "total" ? "font-medium" : undefined}>{row.label}</TableCell>
                <TableCell className="text-right tabular-nums">{formatTokenCount(row.counts.promptTokens)}</TableCell>
                <TableCell className="text-right tabular-nums">
                  {formatTokenCount(row.counts.completionTokens)}
                </TableCell>
                <TableCell className="text-right font-medium tabular-nums">
                  {formatTokenCount(row.counts.totalTokens)}
                </TableCell>
                {usage.hasCache && (
                  <TableCell className="text-right tabular-nums">{formatTokenCount(row.counts.cachedTokens)}</TableCell>
                )}
                {usage.hasCache && (
                  <TableCell className="text-right tabular-nums">
                    {formatTokenCount(row.counts.cacheCreationTokens)}
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <p className="text-muted-foreground text-xs">
        모델 제공자가 응답마다 보고한 토큰 수를 호스트가 합산한 값입니다.
        {usage.hasCache && " 캐시 읽기·쓰기는 입력 토큰에 포함된 수입니다."} 판정에는 쓰이지 않습니다.
      </p>
    </section>
  );
}

type Results = ReturnType<typeof readReportResults>;

function ReadWarning({
  title,
  failures,
  count,
  omitted = false,
  contractError = false,
}: {
  title: string;
  failures: number;
  count: number;
  omitted?: boolean;
  contractError?: boolean;
}) {
  if (!failures && !omitted && !contractError) return null;
  const status = count ? "부분 조회" : failures || contractError ? "조회 오류" : "상세 생략";
  return (
    <p role="alert" className="text-amber-700 text-sm dark:text-amber-300">
      {title} {status}
      {failures > 0 && ` · 파싱 실패 ${failures}건`}
      {omitted && " · 게시본에서 취약점 상세가 생략되었습니다."}
      {contractError && " · 게시본에 계약 점검 오류가 있습니다."}
      {count > 0 && ` · 읽은 결과 ${count}건만 표시합니다.`}
    </p>
  );
}

type SummaryFilter = "ALL" | "FAIL" | "LLM_FAIL" | "REVIEW" | "PASS";

function isLlmFailRow(row: TargetSummaryRow): boolean {
  return row.cls === "OTHER" && row.verdict === "FAIL";
}

function summarySortRank(row: TargetSummaryRow): number {
  if (row.cls === "FAIL") return 0;
  if (isLlmFailRow(row) || row.cls === "AI_CANDIDATE") return 1;
  if (row.cls === "REVIEW") return 2;
  if (row.cls === "OTHER" && row.verdict === "PASS") return 3;
  if (row.cls === "PASS") return 4;
  return 2;
}

function TargetSummary({ results, markdown, runId }: { results: Results; markdown: string; runId?: string }) {
  const { report, findingFailures, contractFailures, detailUnavailable, contractUnavailable } = results;
  const rows = React.useMemo(() => targetSummaryRows(report), [report]);
  const sortedRows = React.useMemo(
    () =>
      rows
        .map((row, index) => ({ row, index }))
        .sort((a, b) => summarySortRank(a.row) - summarySortRank(b.row) || a.index - b.index)
        .map((item) => item.row),
    [rows],
  );
  const [filter, setFilter] = React.useState<SummaryFilter>("ALL");
  const failures = findingFailures + contractFailures;
  const unavailable = rows.length === 0 && (failures > 0 || detailUnavailable || contractUnavailable);
  const tiers = assuranceTally(report);
  const showTier = showsTierColumn(report, rows);
  const overview = reportOverview(report);
  const aiTally = React.useMemo(() => aiAssessmentTally(report), [report]);
  const fromMarkdownJudge = React.useMemo(() => layer3JudgeFromMarkdown(markdown), [markdown]);
  const [liveJudge, setLiveJudge] = React.useState<Layer3JudgeView | null>(null);
  React.useEffect(() => {
    setLiveJudge(null);
    if (runId) return watchLayer3Judge(runId, setLiveJudge);
  }, [runId]);
  const judgeView = liveJudge ?? fromMarkdownJudge;
  const judgeFailCount = judgeView?.status === "available" ? judgeView.verdicts.FAIL : 0;

  const filterCounts = React.useMemo(() => {
    let verifiedFail = 0;
    let llmFail = 0;
    let review = 0;
    let pass = 0;
    for (const row of sortedRows) {
      if (row.cls === "FAIL") verifiedFail += 1;
      else if (isLlmFailRow(row)) llmFail += 1;
      else if (row.cls === "PASS" || (row.cls === "OTHER" && row.verdict === "PASS")) pass += 1;
      else review += 1;
    }
    return { ALL: sortedRows.length, FAIL: verifiedFail, LLM_FAIL: llmFail, REVIEW: review, PASS: pass };
  }, [sortedRows]);

  const visibleRows = React.useMemo(() => {
    if (filter === "ALL") return sortedRows;
    return sortedRows.filter((row) => {
      if (filter === "FAIL") return row.cls === "FAIL";
      if (filter === "LLM_FAIL") return isLlmFailRow(row) || row.cls === "AI_CANDIDATE";
      if (filter === "PASS") return row.cls === "PASS" || (row.cls === "OTHER" && row.verdict === "PASS");
      return row.cls === "REVIEW";
    });
  }, [filter, sortedRows]);

  return (
    <div className="grid gap-4">
      <ReadWarning
        title="결과 요약"
        failures={failures}
        count={rows.length}
        omitted={detailUnavailable}
        contractError={contractUnavailable}
      />
      {!unavailable && (
        <VerdictTotals rows={rows} aiTotal={aiTally.total} aiFailCount={aiTally.FAIL} judgeFailCount={judgeFailCount} />
      )}
      {!unavailable && !detailUnavailable && (findingFailures === 0 || results.findings.length > 0) && (
        <AiAssessmentSummary report={report} />
      )}
      <Layer3JudgeSummary view={judgeView} />
      <section aria-labelledby="target-summary-heading" className="grid gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="target-summary-heading" className="font-medium text-sm">
            점검 대상별 결과 요약
          </h3>
          {!unavailable && sortedRows.length > 0 && (
            <fieldset className="flex flex-wrap gap-1 border-0 p-0" aria-label="결과 요약 필터">
              {(
                [
                  ["ALL", `전체 ${filterCounts.ALL}`],
                  ["FAIL", `확정 FAIL ${filterCounts.FAIL}`],
                  ["LLM_FAIL", `LLM FAIL ${filterCounts.LLM_FAIL}`],
                  ["REVIEW", `REVIEW ${filterCounts.REVIEW}`],
                  ["PASS", `PASS ${filterCounts.PASS}`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter(key)}
                  aria-pressed={filter === key}
                  className={
                    filter === key
                      ? "rounded-md border border-foreground/40 bg-foreground/10 px-2 py-0.5 font-medium text-xs"
                      : "rounded-md border px-2 py-0.5 text-muted-foreground text-xs hover:bg-muted/60"
                  }
                >
                  {label}
                </button>
              ))}
            </fieldset>
          )}
        </div>
        <p className="text-muted-foreground text-xs">
          확정 취약(FAIL) → LLM 평가 FAIL / AI 추정 → 미확인(REVIEW) → 양호(PASS) 순서입니다.
        </p>
        {unavailable ? null : visibleRows.length === 0 ? (
          <Empty>해당 조건의 점검 결과 없음.</Empty>
        ) : (
          <div className="overflow-x-auto rounded-md border">
            <Table aria-label="점검 대상별 결과 요약">
              <TableHeader>
                <TableRow>
                  <TableHead>점검 대상</TableHead>
                  <TableHead>점검 항목</TableHead>
                  <TableHead>결과</TableHead>
                  {showTier && <TableHead>검증 등급</TableHead>}
                  <TableHead>사유/근거</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visibleRows.map((row) => (
                  <TableRow key={row.key} data-verdict={row.cls}>
                    <TableCell className="max-w-64 whitespace-normal break-all font-mono text-xs">
                      {row.target}
                    </TableCell>
                    <TableCell className="max-w-48 whitespace-normal break-words">
                      {row.check}
                      {row.source === "contract" && (
                        <Badge variant="outline" className="ml-1 font-normal">
                          계약
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <VerdictBadge cls={row.cls} verdict={row.verdict} />
                    </TableCell>
                    {showTier && (
                      <TableCell>
                        <TierBadge tier={row.tier} />
                      </TableCell>
                    )}
                    <TableCell className="max-w-96 whitespace-normal break-words text-xs">
                      {row.hostAttested && <span className="mr-1 font-medium">{row.hostAttested} ·</span>}
                      <span className={row.reasonCode ? "font-mono" : undefined}>{row.reason}</span>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </section>
      {tiers.length > 0 && (
        <section aria-labelledby="tier-tally-heading" className="grid gap-2">
          <h3 id="tier-tally-heading" className="font-medium text-sm">
            검증 등급별 판정 수
          </h3>
          <div className="overflow-x-auto rounded-md border">
            <Table aria-label="검증 등급별 판정 수">
              <TableHeader>
                <TableRow>
                  <TableHead>검증 등급</TableHead>
                  <TableHead className="text-right">FAIL</TableHead>
                  <TableHead className="text-right">REVIEW</TableHead>
                  <TableHead className="text-right">PASS</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tiers.map((row) => (
                  <TableRow key={row.tier}>
                    <TableCell>
                      <TierBadge tier={row.tier} />
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{row.FAIL}</TableCell>
                    <TableCell className="text-right tabular-nums">{row.REVIEW}</TableCell>
                    <TableCell className="text-right tabular-nums">{row.PASS}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </section>
      )}
      <TokenUsage report={report} />
      {overview.incompleteWork.length > 0 && (
        <section aria-labelledby="incomplete-heading" className="grid gap-1.5 text-sm">
          <h3 id="incomplete-heading" className="font-medium">
            미완료 작업
          </h3>
          <ul className="grid gap-1 text-xs">
            {overview.incompleteWork.map((work, index) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: the published list has no unique key.
              <li key={index} className="rounded border px-2 py-1">
                <code>{work.intentId}</code> · {work.reason}
                {work.detail && <span className="text-muted-foreground"> · {work.detail}</span>}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function ChecklistMatrix({ results }: { results: Results }) {
  const { report, matrixFailures } = results;
  const matrix = React.useMemo(() => checklistMatrixView(report), [report]);
  const warning = <ReadWarning title="점검 기준표" failures={matrixFailures} count={matrix?.rows.length ?? 0} />;
  if (matrixFailures && !matrix?.rows.length) return warning;
  if (!matrix) return <Empty>이 실행에는 점검 기준표가 바인딩되지 않았습니다.</Empty>;
  return (
    <div className="grid gap-3 text-sm">
      {warning}
      <div className="grid gap-1">
        <h3 className="font-medium">{matrix.title || "점검 기준표 항목별 결과"}</h3>
        <p className="break-all text-muted-foreground text-xs">
          기준표 <code>{matrix.sourceName}</code> · target_kind <code>{matrix.targetKind}</code> · pdf sha256{" "}
          <code>{matrix.pdfSha256.slice(0, 16)}…</code> · catalog <code>{matrix.catalogDigest.slice(0, 16)}…</code> ·{" "}
          {matrix.bindingVersion}
        </p>
        {matrixFailures > 0 && <p>아래 합계는 게시본의 기준표 전체 집계입니다.</p>}
        <div className="flex flex-wrap gap-1.5">
          {(["FAIL", "REVIEW", "PASS", "NOT_APPLICABLE"] as const).map((verdict) => (
            <Badge key={verdict} variant="outline" className="tabular-nums">
              {verdict} {matrix.summary[verdict]}
            </Badge>
          ))}
          <Badge variant="outline">어느 항목에도 표시되지 않은 finding {matrix.unattributed}</Badge>
        </div>
        <p className="text-muted-foreground text-xs">
          REVIEW·unassessed는 호스트가 항목 전체 범위를 검증하지 못했다는 뜻이며 적합 판정이 아닙니다. 항목 판정에는
          호스트가 명시적으로 귀속한 finding(host_item)만 쓰이고, 점검 계열이 같은 참고 증거(check_family)는 판정하지
          않습니다. 이 표는 실행의 정산 판정에 영향을 주지 않습니다.
        </p>
        {!matrix.detailAvailable && (
          <p className="text-amber-700 text-xs dark:text-amber-300">
            이 게시본에는 finding 상세가 없어 증거 칸이 비어 있습니다.
          </p>
        )}
      </div>
      <div className="overflow-x-auto rounded-md border">
        <Table aria-label="점검 기준표 항목별 결과">
          <TableHeader>
            <TableRow>
              <TableHead>항목</TableHead>
              <TableHead>제목</TableHead>
              <TableHead>판정</TableHead>
              <TableHead>검증 등급</TableHead>
              <TableHead>근거 finding</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {matrix.rows.map((row) => (
              <TableRow key={row.itemId} data-verdict={row.verdict}>
                <TableCell className="font-mono text-xs">
                  {row.itemId}
                  <span className="block text-muted-foreground">{row.section}</span>
                </TableCell>
                <TableCell className="max-w-56 whitespace-normal break-words">
                  {row.title}
                  {row.pages.length > 0 && (
                    <span className="block text-muted-foreground text-xs">p. {row.pages.join(", ")}</span>
                  )}
                </TableCell>
                <TableCell>
                  {MATRIX_VERDICT_CLASS[row.verdict] ? (
                    <VerdictBadge cls={MATRIX_VERDICT_CLASS[row.verdict]} verdict={row.verdict} />
                  ) : (
                    <Badge variant="outline">{row.verdict}</Badge>
                  )}
                  {row.reasonCode && (
                    <span className="block font-mono text-[11px] text-muted-foreground">{row.reasonCode}</span>
                  )}
                </TableCell>
                <TableCell>
                  <TierBadge tier={row.tier} />
                </TableCell>
                <TableCell className="min-w-64 whitespace-normal">
                  {row.evidence.length === 0 ? (
                    <span className="text-muted-foreground">-</span>
                  ) : (
                    <ul className="grid gap-1 text-xs">
                      {row.evidence.map((item) => (
                        <li key={`${item.findingId}:${item.attribution}`} className="flex flex-wrap items-center gap-1">
                          <code>{item.findingId}</code>
                          <span>{item.check}</span>
                          <VerdictBadge cls={item.cls} verdict={item.verdict} />
                          <span className="text-muted-foreground">{TIER_LABELS[item.tier] ?? item.tier}</span>
                          <Badge
                            variant={item.attribution === "host_item" ? "secondary" : "outline"}
                            className="font-normal"
                          >
                            {item.attribution === "host_item" ? "호스트 귀속" : "참고 증거"}
                          </Badge>
                          {item.scope && <span className="break-all text-muted-foreground">{item.scope}</span>}
                        </li>
                      ))}
                      {row.omitted > 0 && <li className="text-muted-foreground">외 {row.omitted}건</li>}
                    </ul>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}

function ContractChecks({ results }: { results: Results }) {
  const { report, contractFailures, contractUnavailable } = results;
  const contract = React.useMemo(() => contractView(report), [report]);
  const warning = (
    <ReadWarning
      title="계약 점검"
      failures={contractFailures}
      count={contract?.items.length ?? 0}
      contractError={contractUnavailable}
    />
  );
  if ((contractFailures || contractUnavailable) && !contract?.items.length) return warning;
  if (!contract) return <Empty>이 실행에는 호스트 계약 점검(contract_checks)이 없습니다.</Empty>;
  return (
    <div className="grid gap-2 text-sm">
      {warning}
      <p className="text-muted-foreground text-xs">
        카탈로그 <code>{contract.catalogId || "—"}</code> · 수동 관측 규칙(sensitive_value, debug_disclosure,
        cors_credentials, directory_listing 등)의 판정은 host_contract 등급입니다.
      </p>
      {contract.items.length === 0 ? (
        <Empty>게시된 계약 항목이 없습니다.</Empty>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <Table aria-label="호스트 계약 점검">
            <TableHeader>
              <TableRow>
                <TableHead>항목</TableHead>
                <TableHead>규칙</TableHead>
                <TableHead>판정</TableHead>
                <TableHead>사유</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {contract.items.map((item) => (
                <TableRow key={item.key}>
                  <TableCell className="whitespace-normal">
                    <code className="text-xs">{item.id}</code>
                    {item.title && <span className="block">{item.title}</span>}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{item.kind || "—"}</TableCell>
                  <TableCell>
                    <VerdictBadge cls={item.cls} verdict={item.verdict} />
                  </TableCell>
                  <TableCell className="max-w-96 whitespace-normal break-words text-xs">{item.reason || "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

function Findings({ results }: { results: Results }) {
  const { findings, findingFailures, detailUnavailable, snapshotFailures, snapshotConflicts } = results;
  return (
    <>
      <ReadWarning title="취약점" failures={findingFailures} count={findings.length} omitted={detailUnavailable} />
      {(snapshotFailures > 0 || snapshotConflicts > 0) && (
        <p role="alert" className="text-amber-700 text-sm dark:text-amber-300">
          증거 조회 오류
          {snapshotFailures > 0 && ` · 스냅샷 파싱 실패 ${snapshotFailures}건`}
          {snapshotConflicts > 0 && ` · 스냅샷 ID 충돌 ${snapshotConflicts}건`}
        </p>
      )}
      {!findings.length && !findingFailures && !detailUnavailable && <Empty>기록된 취약점이 없습니다.</Empty>}
      {findings.length > 0 && <FindingList findings={findings} />}
    </>
  );
}

function FindingList({ findings }: Pick<Results, "findings">) {
  return (
    <ul className="grid gap-2">
      {findings.map((finding) => (
        <li key={finding.id} className="grid gap-1.5 rounded-md border p-3 text-sm" data-verdict={finding.cls}>
          <div className="flex flex-wrap items-center gap-1.5">
            <VerdictBadge cls={finding.cls} verdict={finding.verdict} />
            <TierBadge tier={finding.tier} />
            <span className="font-medium">{finding.title || finding.check}</span>
            <code className="text-muted-foreground text-xs">{finding.id}</code>
          </div>
          <p className="break-all font-mono text-xs">
            {finding.check} · {finding.target}
          </p>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs">
            {finding.reasonCode && (
              <>
                <dt className="text-muted-foreground">사유 코드</dt>
                <dd className="font-mono">{finding.reasonCode}</dd>
              </>
            )}
            {finding.producerTool && (
              <>
                <dt className="text-muted-foreground">판정 도구</dt>
                <dd className="font-mono">{finding.producerTool}</dd>
              </>
            )}
            <dt className="text-muted-foreground">상태</dt>
            <dd>
              {finding.status || "—"} · 재검증 {finding.revalidation || "—"}
            </dd>
            {finding.rationale && (
              <>
                <dt className="text-muted-foreground">근거</dt>
                <dd className="whitespace-pre-wrap break-words">{finding.rationale}</dd>
              </>
            )}
            {finding.limitations.length > 0 && (
              <>
                <dt className="text-muted-foreground">한계</dt>
                <dd>
                  <ul className="list-disc pl-4">
                    {finding.limitations.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </dd>
              </>
            )}
            {finding.remediation && (
              <>
                <dt className="text-muted-foreground">조치</dt>
                <dd className="whitespace-pre-wrap break-words">{finding.remediation}</dd>
              </>
            )}
          </dl>
          <div className="grid gap-1 border-t pt-1.5 text-xs">
            <span className="text-muted-foreground">
              저장된 HTTP 증거 스냅샷 {finding.snapshots.length}건
              {finding.missingSnapshots > 0 && ` · 게시본에 없는 스냅샷 참조 ${finding.missingSnapshots}건`}
              {finding.invalidSnapshotRefs > 0 && ` · 잘못된 참조 ${finding.invalidSnapshotRefs}건`}
              {finding.conflictingSnapshots > 0 && ` · 충돌로 연결할 수 없는 참조 ${finding.conflictingSnapshots}건`}
            </span>
            {finding.snapshots.map((snap) => (
              <div key={snap.snapshotId} className="grid gap-0.5 rounded bg-muted/40 px-2 py-1">
                <span className="flex flex-wrap gap-2 font-mono">
                  <span>{snap.snapshotId}</span>
                  {snap.method && <span>{snap.method}</span>}
                  {snap.status !== null && <span>{snap.status}</span>}
                  <span className="break-all">{snap.url}</span>
                </span>
                {(snap.note || snap.field || snap.quote) && (
                  <span className="break-words text-muted-foreground">
                    {[snap.field, snap.note].filter(Boolean).join(" · ")}
                    {snap.quote && <q className="ml-1">{snap.quote}</q>}
                  </span>
                )}
              </div>
            ))}
          </div>
        </li>
      ))}
    </ul>
  );
}

function MarkdownView({ markdown }: { markdown: string }) {
  const [copied, setCopied] = React.useState(false);
  async function copy() {
    if (await copyText(markdown)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  }
  return (
    <div className="grid gap-2">
      <div className="flex justify-end">
        <Button type="button" size="sm" variant="outline" onClick={() => void copy()}>
          {copied ? <CheckIcon /> : <CopyIcon />} Markdown 복사
        </Button>
      </div>
      <div className="report-markdown max-h-[70vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <ReportMarkdown text={markdown} />
      </div>
    </div>
  );
}

/**
 * One published report revision: the structured JSON and its Markdown, read from the same
 * revision. The report's own verdicts are shown as published; nothing here re-decides them.
 */
export function PublishedReportView({
  report,
  markdown,
  runId,
}: {
  report: unknown;
  markdown: string;
  /** When given, the post-run Layer 3 judge counts are read from the job server for this run. */
  runId?: string;
}) {
  const results = React.useMemo(() => readReportResults(report), [report]);
  return (
    <Tabs defaultValue="summary" className="grid gap-3">
      <TabsList aria-label="게시 보고서 보기" className="flex-wrap">
        <TabsTrigger value="summary">결과 요약</TabsTrigger>
        <TabsTrigger value="checklist">점검 기준표</TabsTrigger>
        <TabsTrigger value="contract">계약 점검</TabsTrigger>
        <TabsTrigger value="findings">취약점·증거</TabsTrigger>
        <TabsTrigger value="markdown">Markdown 보고서</TabsTrigger>
      </TabsList>
      <TabsContent value="summary">
        <TargetSummary results={results} markdown={markdown} runId={runId} />
      </TabsContent>
      <TabsContent value="checklist">
        <ChecklistMatrix results={results} />
      </TabsContent>
      <TabsContent value="contract">
        <ContractChecks results={results} />
      </TabsContent>
      <TabsContent value="findings">
        <Findings results={results} />
      </TabsContent>
      {/* Kept mounted so the published Markdown stays in the document while another view is open. */}
      <TabsContent value="markdown" forceMount className="data-[state=inactive]:hidden">
        <MarkdownView markdown={markdown} />
      </TabsContent>
    </Tabs>
  );
}
