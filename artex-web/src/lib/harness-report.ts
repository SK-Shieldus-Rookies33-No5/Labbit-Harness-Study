/**
 * Read model of a published harness report (`.../published/json`) for the Artex UI.
 *
 * It mirrors the presentation contract of the Python report (`report/target_summary.py`,
 * `report/checklist_matrix.py`) without deciding anything: every verdict, tier and reason is
 * the one the host published. Display labels are UI-only; the JSON keeps PASS/FAIL/REVIEW.
 */

export type VerdictClass = "FAIL" | "AI_CANDIDATE" | "REVIEW" | "PASS" | "OTHER";

export const VERDICT_LABELS: Record<Exclude<VerdictClass, "OTHER">, string> = {
  FAIL: "취약 (FAIL)",
  AI_CANDIDATE: "AI_CANDIDATE (AI 추정·미검증)",
  REVIEW: "미확인 (REVIEW)",
  PASS: "양호 (PASS)",
};

export const VERDICT_SHORT_LABELS: Record<VerdictClass, string> = {
  FAIL: "취약",
  AI_CANDIDATE: "AI 추정·미검증",
  REVIEW: "미확인",
  PASS: "양호",
  OTHER: "검증 등급 없음",
};

export const ASSURANCE_TIERS = ["specialist_verifier", "host_contract", "llm_assessed", "unassessed"] as const;

export const TIER_LABELS: Record<string, string> = {
  specialist_verifier: "전문 검증기",
  host_contract: "호스트 계약",
  llm_assessed: "LLM 평가",
  unassessed: "미평가",
  not_recorded: "등급 기록 없음",
};

export const TIER_DESCRIPTIONS: Record<string, string> = {
  specialist_verifier: "호스트의 전문 검증 도구가 확정한 판정",
  host_contract: "호스트 계약 규칙(수동 관측)이 확정한 판정",
  llm_assessed: "모델이 평가했고 호스트 검증기가 확인하지 않은 판정",
  unassessed: "검증 등급이 부여되지 않은 판정",
  not_recorded: "검증 등급 도입 전 기록이라 등급이 없음",
};

/** Host-attested FAIL reason codes the UI calls out; the list is display-only. */
export const HOST_ATTESTED_FAIL_CODES: Record<string, string> = {
  BOLA_CASE_READ_CONFIRMED: "BOLA 교차 사용자 읽기 확인",
  BOLA_CASE_FILE_READ_CONFIRMED: "BOLA 교차 사용자 파일 읽기 확인",
  SQLMAP_CONFIRMED_SQLI: "sqlmap SQL 인젝션 확인",
};

export const LLM_VERDICT_NOT_ADMITTED = "LLM_VERDICT_NOT_ADMITTED";
const VERIFIED_TIERS = new Set(["specialist_verifier", "host_contract"]);
const MATRIX_VERDICTS = ["PASS", "FAIL", "REVIEW", "NOT_APPLICABLE"] as const;
const CELL_LIMIT = 96;

type Json = Record<string, unknown>;

function obj(value: unknown): Json | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Json) : null;
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** Whitespace-collapsed, bounded text as in the Markdown summary cells. */
export function summaryCell(value: unknown): string {
  const text = str(value).split(/\s+/u).filter(Boolean).join(" ");
  if (!text) return "—";
  return text.length > CELL_LIMIT ? `${text.slice(0, CELL_LIMIT - 1)}…` : text;
}

/** Tier of a published vulnerability record; pre-tier records read as `not_recorded`. */
export function assuranceTier(record: unknown): string {
  const assessment = obj(obj(record)?.assessment);
  const tier = assessment?.assurance_tier;
  return typeof tier === "string" && tier ? tier : "not_recorded";
}

export function isAiCandidate(record: unknown): boolean {
  const finding = obj(obj(record)?.finding);
  return (
    finding?.verdict === "REVIEW" &&
    (finding.reason_code === LLM_VERDICT_NOT_ADMITTED || assuranceTier(record) === "llm_assessed")
  );
}

/** Rank and class of one issued decision, exactly as `target_summary_lines` orders them. */
export function classifyVerdict(verdict: string, tier: string, candidate = false): { rank: number; cls: VerdictClass } {
  const verified = VERIFIED_TIERS.has(tier);
  if (candidate) return { rank: 1, cls: "AI_CANDIDATE" };
  if (verdict === "REVIEW") return { rank: 2, cls: "REVIEW" };
  if (verified && verdict === "FAIL") return { rank: 0, cls: "FAIL" };
  if (verified && verdict === "PASS") return { rank: 3, cls: "PASS" };
  // An LLM or pre-tier PASS/FAIL keeps its issued verdict visible, ranked with REVIEW.
  return { rank: 2, cls: "OTHER" };
}

export function verdictLabel(cls: VerdictClass, verdict: string): string {
  return cls === "OTHER" ? verdict || "—" : VERDICT_LABELS[cls];
}

export interface TargetSummaryRow {
  key: string;
  rowId: string;
  source: "finding" | "contract";
  rank: number;
  cls: VerdictClass;
  verdict: string;
  label: string;
  target: string;
  check: string;
  tier: string;
  reason: string;
  reasonCode: string;
  hostAttested: string | null;
}

function compareRows(a: TargetSummaryRow, b: TargetSummaryRow): number {
  if (a.rank !== b.rank) return a.rank - b.rank;
  for (const key of ["target", "check", "rowId"] as const) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  }
  return 0;
}

/** `## 점검 대상별 결과 요약`: FAIL → AI_CANDIDATE → REVIEW → PASS, then target, check, id. */
export function targetSummaryRows(report: unknown): TargetSummaryRow[] {
  const doc = obj(report);
  if (!doc) return [];
  const rows: TargetSummaryRow[] = [];
  list(doc.vulnerabilities).forEach((record, index) => {
    const finding = obj(obj(record)?.finding);
    if (!finding) return;
    const verdict = str(finding.verdict);
    const tier = assuranceTier(record);
    const { rank, cls } = classifyVerdict(verdict, tier, isAiCandidate(record));
    const rowId = str(obj(record)?.vulnerability_id);
    const reasonCode = str(finding.reason_code);
    rows.push({
      key: `finding:${index}:${rowId}`,
      rowId,
      source: "finding",
      rank,
      cls,
      verdict,
      label: verdictLabel(cls, verdict),
      target: summaryCell(finding.target),
      check: summaryCell(finding.check),
      tier,
      reason: summaryCell(reasonCode || finding.rationale),
      reasonCode,
      hostAttested: cls === "FAIL" ? (HOST_ATTESTED_FAIL_CODES[reasonCode] ?? null) : null,
    });
  });
  const contract = obj(doc.contract);
  list(contract?.items).forEach((value, index) => {
    const item = obj(value);
    const verdict = str(item?.verdict);
    if (!item || !["PASS", "FAIL", "REVIEW"].includes(verdict)) return;
    const rowId = str(item.id) || str(item.item_id);
    const { rank, cls } = classifyVerdict(verdict, "host_contract");
    rows.push({
      key: `contract:${index}:${rowId}`,
      rowId,
      source: "contract",
      rank,
      cls,
      verdict,
      label: verdictLabel(cls, verdict),
      target: summaryCell(str(item.target) || str(contract?.catalog_id) || "계약 범위"),
      check: summaryCell(str(item.title) || str(item.kind) || rowId),
      tier: "host_contract",
      reason: summaryCell(str(item.reason) || str(item.claim)),
      reasonCode: "",
      hostAttested: null,
    });
  });
  return rows.sort(compareRows);
}

/** Whether the Markdown table shows the tier column (an assurance policy or any recorded tier). */
export function showsTierColumn(report: unknown, rows: TargetSummaryRow[]): boolean {
  return obj(report)?.assurance_policy != null || rows.some((row) => row.tier !== "not_recorded");
}

export function verdictCounts(rows: TargetSummaryRow[]): Record<VerdictClass, number> {
  const counts: Record<VerdictClass, number> = { FAIL: 0, AI_CANDIDATE: 0, REVIEW: 0, PASS: 0, OTHER: 0 };
  for (const row of rows) counts[row.cls] += 1;
  return counts;
}

export interface TierTally {
  tier: string;
  PASS: number;
  FAIL: number;
  REVIEW: number;
}

/** `summary.by_assurance` as published; empty for a report written before tiers. */
export function assuranceTally(report: unknown): TierTally[] {
  const byTier = obj(obj(obj(report)?.summary)?.by_assurance);
  if (!byTier) return [];
  return Object.keys(byTier)
    .sort((a, b) => {
      const order = (tier: string) => {
        const index = (ASSURANCE_TIERS as readonly string[]).indexOf(tier);
        return index < 0 ? ASSURANCE_TIERS.length : index;
      };
      return order(a) - order(b) || (a < b ? -1 : 1);
    })
    .map((tier) => {
      const counts = obj(byTier[tier]);
      const n = (key: string) => (typeof counts?.[key] === "number" ? (counts[key] as number) : 0);
      return { tier, PASS: n("PASS"), FAIL: n("FAIL"), REVIEW: n("REVIEW") };
    });
}

export interface MatrixEvidence {
  findingId: string;
  check: string;
  verdict: string;
  cls: VerdictClass;
  label: string;
  tier: string;
  scope: string;
  attribution: string;
  evidenceRefs: string[];
}

export interface MatrixRow {
  itemId: string;
  section: string;
  title: string;
  pages: number[];
  verdict: string;
  tier: string;
  reasonCode: string;
  evidence: MatrixEvidence[];
  omitted: number;
}

export interface ChecklistMatrixView {
  title: string;
  sourceName: string;
  pdfSha256: string;
  catalogDigest: string;
  targetKind: string;
  bindingVersion: string;
  summary: Record<(typeof MATRIX_VERDICTS)[number], number>;
  detailAvailable: boolean;
  unattributed: number;
  rows: MatrixRow[];
}

/** The published checklist matrix, or null for a run without a bound checklist. */
export function checklistMatrixView(report: unknown): ChecklistMatrixView | null {
  const doc = obj(report);
  const matrix = obj(doc?.checklist_matrix);
  if (!matrix) return null;
  const candidates = new Set(
    list(doc?.vulnerabilities)
      .filter(isAiCandidate)
      .map((record) => str(obj(record)?.vulnerability_id)),
  );
  const tally = obj(matrix.summary);
  const summary = Object.fromEntries(
    MATRIX_VERDICTS.map((verdict) => [verdict, typeof tally?.[verdict] === "number" ? tally[verdict] : 0]),
  ) as ChecklistMatrixView["summary"];
  return {
    title: str(matrix.title),
    sourceName: str(matrix.source_name),
    pdfSha256: str(matrix.pdf_sha256),
    catalogDigest: str(matrix.catalog_digest),
    targetKind: str(matrix.target_kind),
    bindingVersion: str(matrix.binding_version),
    summary,
    detailAvailable: matrix.finding_detail_available !== false,
    unattributed: typeof matrix.unattributed_finding_count === "number" ? matrix.unattributed_finding_count : 0,
    rows: list(matrix.rows).flatMap((value) => {
      const row = obj(value);
      if (!row) return [];
      return [
        {
          itemId: str(row.item_id),
          section: str(row.section),
          title: str(row.title),
          pages: list(row.pages).filter((page): page is number => typeof page === "number"),
          verdict: str(row.verdict),
          tier: str(row.assurance_tier),
          reasonCode: str(row.reason_code),
          omitted:
            typeof row.supporting_evidence_omitted_count === "number" ? row.supporting_evidence_omitted_count : 0,
          evidence: list(row.supporting_evidence).flatMap((entry) => {
            const item = obj(entry);
            if (!item) return [];
            const verdict = str(item.verdict);
            const findingId = str(item.finding_id);
            const cls: VerdictClass =
              verdict === "REVIEW" && candidates.has(findingId)
                ? "AI_CANDIDATE"
                : verdict === "FAIL" || verdict === "PASS" || verdict === "REVIEW"
                  ? verdict
                  : "OTHER";
            return [
              {
                findingId,
                check: str(item.check),
                verdict,
                cls,
                label: verdictLabel(cls, verdict),
                tier: str(item.assurance_tier),
                scope: str(item.scope_summary),
                attribution: str(item.attribution),
                evidenceRefs: list(item.evidence_refs).filter((ref): ref is string => typeof ref === "string"),
              },
            ];
          }),
        },
      ];
    }),
  };
}

export interface ContractItemView {
  key: string;
  id: string;
  title: string;
  kind: string;
  verdict: string;
  cls: VerdictClass;
  reason: string;
}

export interface ContractView {
  catalogId: string;
  items: ContractItemView[];
}

/** Host contract checks (`contract`), sorted like the summary: FAIL, REVIEW, PASS. */
export function contractView(report: unknown): ContractView | null {
  const contract = obj(obj(report)?.contract);
  if (!contract) return null;
  const items = list(contract.items).flatMap((value, index) => {
    const item = obj(value);
    if (!item) return [];
    const verdict = str(item.verdict);
    const { rank, cls } = ["PASS", "FAIL", "REVIEW"].includes(verdict)
      ? classifyVerdict(verdict, "host_contract")
      : { rank: 4, cls: "OTHER" as const };
    const id = str(item.id) || str(item.item_id);
    return [
      {
        rank,
        view: {
          key: `${index}:${id}`,
          id,
          title: str(item.title),
          kind: str(item.kind),
          verdict,
          cls,
          reason: str(item.reason) || str(item.claim),
        },
      },
    ];
  });
  items.sort((a, b) => a.rank - b.rank || (a.view.id < b.view.id ? -1 : a.view.id > b.view.id ? 1 : 0));
  return { catalogId: str(contract.catalog_id), items: items.map((item) => item.view) };
}

export interface SnapshotView {
  snapshotId: string;
  method: string;
  url: string;
  status: number | null;
  note: string;
  field: string;
  quote: string;
}

export interface FindingView {
  id: string;
  title: string;
  check: string;
  target: string;
  verdict: string;
  cls: VerdictClass;
  label: string;
  tier: string;
  reasonCode: string;
  rationale: string;
  producerTool: string;
  status: string;
  revalidation: string;
  remediation: string;
  limitations: string[];
  snapshots: SnapshotView[];
  missingSnapshots: number;
  invalidSnapshotRefs: number;
  conflictingSnapshots: number;
}

function snapshotView(value: unknown): SnapshotView | null {
  const snap = obj(value);
  if (!snap) return null;
  const tx = obj(snap.masked_transaction);
  const request = obj(tx?.request);
  const response = obj(tx?.response);
  const status = response?.status ?? response?.status_code;
  return {
    snapshotId: str(snap.snapshot_id),
    method: str(request?.method),
    url: str(request?.url),
    status: typeof status === "number" ? status : null,
    note: str(snap.note),
    field: str(snap.field),
    quote: str(snap.quote),
  };
}

/** A malformed container is one parse failure. Only an actual empty array means zero rows. */
function readRows(value: unknown, valid: (row: Json) => boolean, optional = false) {
  if (optional && value === undefined) return { rows: [], failures: 0 };
  if (!Array.isArray(value)) return { rows: [], failures: 1 };
  const rows = value.filter((row): row is Json => !!obj(row) && valid(row));
  return { rows, failures: value.length - rows.length };
}

function issuedVerdict(value: unknown): boolean {
  return value === "PASS" || value === "FAIL" || value === "REVIEW";
}

// Compare the whole published snapshot, including fields not displayed by SnapshotView.
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v, i) => sameJson(v, b[i]));
  const left = obj(a);
  const right = obj(b);
  return (
    !!left &&
    !!right &&
    Object.keys(left).length === Object.keys(right).length &&
    Object.keys(left).every((key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]))
  );
}

/** Share the readable subset between the cards, the summary table and the detail tabs. */
export function readReportResults(value: unknown) {
  const doc = obj(value);
  const full = doc?.schema_version === "base-harness-export-1" || doc?.schema_version === "base-harness-report-rev-1";
  const detailUnavailable = obj(doc?.finding_detail)?.available === false;
  const optional = !!doc && (!full || detailUnavailable);
  const vulnerabilities = readRows(doc?.vulnerabilities, (row) => issuedVerdict(obj(row.finding)?.verdict), optional);
  const contract = obj(doc?.contract);
  const items = readRows(contract?.items, (row) => issuedVerdict(row.verdict), doc?.contract == null);
  const matrix = obj(doc?.checklist_matrix);
  const checklist = readRows(
    matrix?.rows,
    (row) => !!str(row.item_id).trim() && (issuedVerdict(row.verdict) || row.verdict === "NOT_APPLICABLE"),
    doc?.checklist_matrix == null,
  );
  let matrixFailures = checklist.failures;
  const rows = checklist.rows.map((row) => {
    const evidence = readRows(
      row.supporting_evidence,
      (entry) => !!str(entry.finding_id).trim() && issuedVerdict(entry.verdict),
      true,
    );
    matrixFailures += evidence.failures;
    return { ...row, supporting_evidence: evidence.rows };
  });
  const report = {
    ...doc,
    vulnerabilities: vulnerabilities.rows,
    contract: contract && { ...contract, items: items.rows },
    checklist_matrix: matrix && { ...matrix, rows },
  };
  const evidence = readRows(doc?.evidence_snapshots, (row) => !!str(row.snapshot_id).trim(), optional);
  const snapshots = new Map<string, Json>();
  const conflicts = new Set<string>();
  for (const row of evidence.rows) {
    const id = str(row.snapshot_id);
    const previous = snapshots.get(id);
    if (!previous) snapshots.set(id, row);
    else if (!sameJson(previous, row)) conflicts.add(id);
  }
  return {
    report,
    detailUnavailable,
    findingFailures: vulnerabilities.failures,
    contractFailures: items.failures,
    contractUnavailable: !!contract?.error,
    matrixFailures,
    snapshotFailures: evidence.failures,
    snapshotConflicts: conflicts.size,
    findings: buildFindings(vulnerabilities.rows, snapshots, conflicts),
  };
}

/** Findings ordered like the summary, each with the unambiguous published snapshots it cites. */
export function findingViews(report: unknown): FindingView[] {
  return readReportResults(report).findings;
}

function buildFindings(records: Json[], snapshots: Map<string, Json>, conflicts: Set<string>): FindingView[] {
  const views = records.flatMap((vuln, index) => {
    const finding = obj(vuln.finding);
    if (!finding) return [];
    const verdict = str(finding.verdict);
    const tier = assuranceTier(vuln);
    const { rank, cls } = classifyVerdict(verdict, tier, isAiCandidate(vuln));
    let invalidSnapshotRefs = vuln.snapshot_ids !== undefined && !Array.isArray(vuln.snapshot_ids) ? 1 : 0;
    let conflictingSnapshots = 0;
    let missingSnapshots = 0;
    const cited: SnapshotView[] = [];
    for (const id of list(vuln.snapshot_ids)) {
      if (typeof id !== "string" || !id.trim()) invalidSnapshotRefs++;
      else if (conflicts.has(id)) conflictingSnapshots++;
      else {
        const snapshot = snapshotView(snapshots.get(id));
        if (snapshot) cited.push(snapshot);
        else missingSnapshots++;
      }
    }
    return [
      {
        rank,
        index,
        view: {
          id: str(vuln.vulnerability_id),
          title: str(finding.title),
          check: str(finding.check),
          target: str(finding.target),
          verdict,
          cls,
          label: verdictLabel(cls, verdict),
          tier,
          reasonCode: str(finding.reason_code),
          rationale: str(finding.rationale),
          producerTool: str(obj(vuln.assessment)?.producer_tool),
          status: str(vuln.status),
          revalidation: str(vuln.revalidation_status),
          remediation: str(finding.remediation),
          limitations: list(finding.limitations).filter((item): item is string => typeof item === "string"),
          snapshots: cited,
          missingSnapshots,
          invalidSnapshotRefs,
          conflictingSnapshots,
        },
      },
    ];
  });
  views.sort((a, b) => a.rank - b.rank || a.index - b.index);
  return views.map((item) => item.view);
}

export interface TokenUsageCounts {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  /** Cache reads; part of promptTokens. 0 when the report states none. */
  cachedTokens: number;
  /** Cache writes; part of promptTokens. 0 when the report states none. */
  cacheCreationTokens: number;
}

export interface TokenUsageView {
  total: TokenUsageCounts;
  planner: TokenUsageCounts;
  workers: TokenUsageCounts;
  /** Whether any bucket states a cache count (the cache columns are shown only then). */
  hasCache: boolean;
}

function tokenCount(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function tokenUsageCounts(value: unknown): TokenUsageCounts {
  const counts = obj(value);
  return {
    promptTokens: tokenCount(counts?.prompt_tokens),
    completionTokens: tokenCount(counts?.completion_tokens),
    totalTokens: tokenCount(counts?.total_tokens),
    cachedTokens: tokenCount(counts?.cached_tokens),
    cacheCreationTokens: tokenCount(counts?.cache_creation_tokens),
  };
}

/**
 * The published LLM token counts (`token_usage`), exactly as the host summed them; null for a
 * report without the object (older runs, runs whose model reported no usage) or one that
 * states no token at all. Nothing is recomputed: `total` is the published total.
 */
export function tokenUsageView(report: unknown): TokenUsageView | null {
  const usage = obj(obj(report)?.token_usage);
  if (!usage) return null;
  const buckets = [usage.total, usage.planner, usage.workers].map(tokenUsageCounts);
  if (!buckets.some((counts) => Object.values(counts).some((count) => count > 0))) return null;
  const [total, planner, workers] = buckets;
  return {
    total,
    planner,
    workers,
    hasCache: buckets.some((counts) => counts.cachedTokens > 0 || counts.cacheCreationTokens > 0),
  };
}

/** Comma-grouped count, as the Markdown report writes it (`271,800`). */
export function formatTokenCount(count: number): string {
  return count.toLocaleString("en-US");
}

export interface ReportOverview {
  status: string;
  stopReason: string;
  objectiveOutcome: string;
  objective: string;
  verdicts: { PASS: number; FAIL: number; REVIEW: number } | null;
  incompleteWork: { intentId: string; reason: string; detail: string }[];
  finalSynthesis: string;
  synthesisStatus: string;
  confirmedImpact: string[];
  potentialImpact: string[];
}

export function reportOverview(report: unknown): ReportOverview {
  const doc = obj(report);
  const summary = obj(doc?.summary);
  const verdicts = obj(summary?.verdicts);
  const impact = obj(doc?.impact_scope);
  const count = (key: string) => (typeof verdicts?.[key] === "number" ? (verdicts[key] as number) : 0);
  const impactText = (value: unknown) =>
    list(value).map((entry) =>
      typeof entry === "string" ? entry : str(obj(entry)?.description) || JSON.stringify(entry),
    );
  return {
    status: str(doc?.status),
    stopReason: str(doc?.stop_reason),
    objectiveOutcome: str(doc?.objective_outcome),
    objective: str(obj(doc?.objective)?.objective),
    verdicts: verdicts ? { PASS: count("PASS"), FAIL: count("FAIL"), REVIEW: count("REVIEW") } : null,
    incompleteWork: list(doc?.incomplete_work).flatMap((value) => {
      const work = obj(value);
      return work ? [{ intentId: str(work.intent_id), reason: str(work.reason), detail: str(work.detail) }] : [];
    }),
    finalSynthesis: str(doc?.final_synthesis),
    synthesisStatus: str(doc?.synthesis_status),
    confirmedImpact: impactText(impact?.confirmed),
    potentialImpact: impactText(impact?.potential),
  };
}

/** Prefix of an oracle REVIEW that a model proposed and the host could not confirm. */
export const UNVERIFIED_CANDIDATE_PREFIX = "UNVERIFIED_CANDIDATE";

export function isUnverifiedCandidate(record: unknown): boolean {
  const code = str(obj(obj(record)?.finding)?.reason_code);
  return code === UNVERIFIED_CANDIDATE_PREFIX || code.startsWith(`${UNVERIFIED_CANDIDATE_PREFIX}:`);
}

/**
 * Published records whose verdict a model produced and no host verifier confirmed: the
 * `llm_assessed` tier, AI candidates (`LLM_VERDICT_NOT_ADMITTED`) and oracle
 * `UNVERIFIED_CANDIDATE:*` REVIEWs. Display-only grouping across the summary classes: the
 * deterministic FAIL/PASS cards keep counting only host-verified rows, and each record is
 * counted here once, under the verdict it was published with.
 */
export interface AiAssessmentTally {
  total: number;
  FAIL: number;
  PASS: number;
  REVIEW: number;
  llmAssessed: number;
  notAdmitted: number;
  unverifiedCandidates: number;
}

export function aiAssessmentTally(report: unknown): AiAssessmentTally {
  const tally: AiAssessmentTally = {
    total: 0,
    FAIL: 0,
    PASS: 0,
    REVIEW: 0,
    llmAssessed: 0,
    notAdmitted: 0,
    unverifiedCandidates: 0,
  };
  for (const record of list(obj(report)?.vulnerabilities)) {
    const finding = obj(obj(record)?.finding);
    if (!finding) continue;
    const llm = assuranceTier(record) === "llm_assessed";
    const candidate = isAiCandidate(record);
    const unverified = isUnverifiedCandidate(record);
    if (!llm && !candidate && !unverified) continue;
    tally.total += 1;
    if (llm) tally.llmAssessed += 1;
    if (candidate) tally.notAdmitted += 1;
    if (unverified) tally.unverifiedCandidates += 1;
    const verdict = str(finding.verdict);
    if (verdict === "FAIL" || verdict === "PASS" || verdict === "REVIEW") tally[verdict] += 1;
  }
  return tally;
}

export const LAYER3_HEADING = "## Layer 3 · LLM 근거 기반 사후 판정";

export interface Layer3JudgeItem {
  itemId: string;
  check: string;
  verdict: "FAIL" | "PASS" | "REVIEW";
  tier: string;
  reasonCode: string;
  rationale: string;
}

/**
 * The detached post-run Layer 3 judge: an LLM opinion published beside the closed archive
 * (`judge/judge_assessment.json`), never part of the settlement. `unreadable` covers a judge
 * document bound to another run or one that could not be parsed.
 */
export interface Layer3JudgeView {
  status: "available" | "unavailable" | "unreadable";
  source: "judge_summary" | "markdown";
  eligible: number;
  judged: number;
  capped: number;
  budgetExceeded: number;
  verdicts: { FAIL: number; PASS: number; REVIEW: number };
  tiers: Record<string, number>;
  error: string;
  items: Layer3JudgeItem[];
}

function emptyJudge(status: Layer3JudgeView["status"], source: Layer3JudgeView["source"]): Layer3JudgeView {
  return {
    status,
    source,
    eligible: 0,
    judged: 0,
    capped: 0,
    budgetExceeded: 0,
    verdicts: { FAIL: 0, PASS: 0, REVIEW: 0 },
    tiers: {},
    error: "",
    items: [],
  };
}

function readJudgeSummary(value: unknown, runId?: string): Layer3JudgeView | "pending" | null {
  const doc = obj(value);
  if (doc?.schema !== "judge-summary-1") return null;
  if (runId !== undefined && doc.run_id !== runId) return null;
  if (doc.status === "absent" || doc.status === "pending" || doc.status === "running") return "pending";
  if (doc.status === "unavailable") return { ...emptyJudge("unavailable", "judge_summary"), error: str(doc.error) };
  if (doc.status !== "available") return emptyJudge("unreadable", "judge_summary");
  const verdicts = obj(doc.verdicts);
  const tiers: Record<string, number> = {};
  for (const [tier, count] of Object.entries(obj(doc.tiers) ?? {})) tiers[tier] = tokenCount(count);
  return {
    ...emptyJudge("available", "judge_summary"),
    eligible: tokenCount(doc.eligible_items),
    judged: tokenCount(doc.judged_items),
    capped: tokenCount(doc.capped_items),
    budgetExceeded: tokenCount(doc.budget_exceeded),
    verdicts: {
      FAIL: tokenCount(verdicts?.FAIL),
      PASS: tokenCount(verdicts?.PASS),
      REVIEW: tokenCount(verdicts?.REVIEW),
    },
    tiers,
    items: list(doc.items).flatMap((value) => {
      const item = obj(value);
      if (!item) return [];
      const verdict = item.verdict === "FAIL" || item.verdict === "PASS" ? item.verdict : "REVIEW";
      return [
        {
          itemId: str(item.item_id),
          check: str(item.check),
          verdict,
          tier: str(item.assurance_tier),
          reasonCode: str(item.reason_code),
          rationale: str(item.rationale),
        },
      ];
    }),
  };
}

/** One snapshot of the run's Judge, or null when there is no result to display yet. */
export function layer3JudgeFromSummary(value: unknown, runId?: string): Layer3JudgeView | null {
  const result = readJudgeSummary(value, runId);
  return result === "pending" ? null : result;
}

/** The server reports `absent` both during publication and for runs without a Judge.
 * Bound retries to the post-run Judge's 15-minute budget plus a minute for publication. */
export function watchLayer3Judge(runId: string, onView: (view: Layer3JudgeView) => void) {
  const controller = new AbortController();
  const deadline = Date.now() + 16 * 60_000;
  let delay = 3000;
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function refresh() {
    const { signal } = controller;
    let result: Layer3JudgeView | "pending" | null;
    try {
      const response = await fetch(`/api/harness/runs/${encodeURIComponent(runId)}/judge-summary`, {
        cache: "no-store",
        credentials: "omit",
        signal,
      });
      if (!response.ok && response.status < 500) return;
      result = response.ok ? readJudgeSummary(await response.json(), runId) : "pending";
    } catch {
      result = "pending";
    }
    if (signal.aborted || result === null) return;
    if (result !== "pending") {
      onView(result);
      return;
    }
    if (Date.now() < deadline) {
      timer = setTimeout(refresh, delay);
      delay = Math.min(delay * 2, 15_000);
    }
  }

  void refresh();
  return () => {
    clearTimeout(timer);
    controller.abort();
  };
}

function unescapeCell(text: string): string {
  return text.replace(/\\(.)/gu, "$1").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
}

/**
 * The same counts read back from the `## Layer 3` section run-plan appends to `report.md`
 * (judge_post_run._section). Used when only that Markdown is at hand; null without the section.
 */
export function layer3JudgeFromMarkdown(markdown: string): Layer3JudgeView | null {
  const start = markdown.indexOf(LAYER3_HEADING);
  if (start < 0) return null;
  const section = markdown.slice(start);
  const failed = /- Judge 미실행: `?JUDGE_UNAVAILABLE`? \(([^)]*)\)/u.exec(section);
  if (failed) return { ...emptyJudge("unavailable", "markdown"), error: failed[1] };
  const scope =
    /- 대상 항목 (\d+)건, 판정 (\d+)건, 상한 초과로 생략 (\d+)건(?:, 시간 예산 초과로 미판정\(`JUDGE_BUDGET_EXCEEDED`\) (\d+)건)?/u.exec(
      section,
    );
  const verdicts = /- Judge 판정: PASS (\d+), FAIL (\d+), REVIEW (\d+)/u.exec(section);
  if (!scope || !verdicts) return emptyJudge("unreadable", "markdown");
  const tiers: Record<string, number> = {};
  const tierLine = /- 보증 등급: ([^\n]*)/u.exec(section)?.[1] ?? "";
  for (const match of tierLine.matchAll(/`?([A-Za-z0-9_]+)`? (\d+)/gu)) tiers[match[1]] = Number(match[2]);
  // Table rows: | # | item | check | `verdict` | `tier` | `reason_code` | rationale |
  const items: Layer3JudgeItem[] = [];
  const rowPattern = /^\| \d+ \| (.*) \| (.*) \| `(FAIL|PASS|REVIEW)` \| `?([^|`]*)`? \| `?([^|`]*)`? \| (.*?) ?\|$/u;
  for (const line of section.split("\n")) {
    const row = rowPattern.exec(line);
    if (row) {
      const verdict = row[3] as Layer3JudgeItem["verdict"];
      // judge_post_run._text escapes Markdown punctuation and HTML; undo both for display.
      const [itemId, check, rationale] = [row[1], row[2], row[6]].map(unescapeCell);
      items.push({ itemId, check, verdict, tier: row[4], reasonCode: row[5], rationale });
    }
  }
  return {
    ...emptyJudge("available", "markdown"),
    items,
    eligible: Number(scope[1]),
    judged: Number(scope[2]),
    capped: Number(scope[3]),
    budgetExceeded: Number(scope[4] ?? 0),
    verdicts: { PASS: Number(verdicts[1]), FAIL: Number(verdicts[2]), REVIEW: Number(verdicts[3]) },
    tiers,
  };
}
