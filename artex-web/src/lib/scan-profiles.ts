export const SCAN_PROFILES = [
  { id: "xss_proof", label: "XSS", description: "반사형·저장형·DOM XSS" },
  { id: "sqli_proof", label: "SQLi", description: "SQL 인젝션" },
  { id: "bola_idor", label: "BOLA / IDOR", description: "객체 접근 권한" },
  { id: "file_download_proof", label: "파일 다운로드", description: "경로·접근 제어" },
] as const;

export type ScanProfileId = (typeof SCAN_PROFILES)[number]["id"];

/**
 * The declared worker scope of a job, as the editor can show it.
 * - `unrestricted`: `worker_profiles` omitted — the ONLY unrestricted state.
 * - `scan`: a scan-only list the four checkboxes represent losslessly.
 * - `explicit`: any other explicit list (general, specialists, document profiles). It still
 *   limits the run to exactly these IDs, and the editor keeps it read-only.
 */
export type WorkerScope =
  | { kind: "unrestricted" }
  | { kind: "scan"; ids: ScanProfileId[] }
  | { kind: "explicit"; ids: string[] };

const SCAN_PROFILE_IDS: readonly string[] = SCAN_PROFILES.map(({ id }) => id);

/** A `worker_profiles` entry that stands for every leaf profile of a task-nature group. */
export const WORKER_GROUP_SELECTOR_PREFIX = "group:";

export function isWorkerGroupSelector(id: string): boolean {
  return id.startsWith(WORKER_GROUP_SELECTOR_PREFIX);
}

/**
 * The leaf profile IDs a declared list runs. A list with `group:<id>` selectors is expanded by
 * the server (`worker_profiles_resolved`); without that companion the declaration is the answer.
 */
export function resolvedWorkerProfiles(
  declared: readonly string[] | undefined | null,
  resolved: readonly string[] | undefined | null,
): readonly string[] | undefined {
  if (declared === undefined || declared === null) return undefined;
  if (declared.some(isWorkerGroupSelector)) return resolved ?? [];
  return declared;
}

export function workerScopeOf(workerProfiles: readonly string[] | undefined | null): WorkerScope {
  if (workerProfiles === undefined || workerProfiles === null) return { kind: "unrestricted" };
  const representable = workerProfiles.length > 0 &&
    new Set(workerProfiles).size === workerProfiles.length &&
    workerProfiles.every((id) => SCAN_PROFILE_IDS.includes(id));
  return representable
    ? { kind: "scan", ids: selectedScanProfiles(workerProfiles) }
    : { kind: "explicit", ids: [...workerProfiles] };
}

/** Show XSS credentials only when the declared worker scope can run xss_proof. */
export function xssCredentialsAvailable(
  workerProfiles: readonly string[] | undefined | null,
  resolved?: readonly string[] | null,
): boolean {
  const scope = workerScopeOf(workerProfiles);
  if (scope.kind === "unrestricted") return true;
  return (resolvedWorkerProfiles(workerProfiles, resolved) ?? []).includes("xss_proof");
}

export interface WorkerScopeDisplay {
  kind: WorkerScope["kind"];
  /** Summary badge; null for a scan-only selection shown as its labels alone. */
  badge: string | null;
  note: string;
  items: { id: string; label: string }[];
  /** Leaf IDs a list with `group:<id>` selectors expands to; absent when it has none. */
  expandedTo?: string[];
}

/** What Tasks detail and the sheet show for a declared scope (one source for both views). */
export function workerScopeDisplay(
  workerProfiles: readonly string[] | undefined | null,
  resolved?: readonly string[] | null,
): WorkerScopeDisplay {
  const scope = workerScopeOf(workerProfiles);
  if (scope.kind === "unrestricted") {
    return {
      kind: scope.kind,
      badge: "유형 제한 없음",
      note: "worker_profiles를 생략한 설정 — 비교군 전용 프로필(sandbox_only)을 제외한 모든 워커 프로필이 실행될 수 있습니다.",
      items: [],
    };
  }
  if (scope.kind === "scan") {
    return { kind: scope.kind, badge: null, note: "", items: scope.ids.map((id) => ({ id, label: workerProfileLabel(id) })) };
  }
  const hasGroups = scope.ids.some(isWorkerGroupSelector);
  return {
    kind: scope.kind,
    badge: "명시 프로필 목록",
    note: hasGroups
      ? "이 목록의 프로필만 실행합니다. group:<id> 항목은 그 그룹의 모든 프로필로 확장됩니다."
      : "이 목록의 프로필만 실행합니다.",
    items: scope.ids.map((id) => ({ id, label: id })),
    ...(hasGroups ? { expandedTo: [...(resolvedWorkerProfiles(workerProfiles, resolved) ?? [])] } : {}),
  };
}

/** Display label of a declared profile ID: the scan label when it has one, else the raw ID. */
export function workerProfileLabel(id: string): string {
  return SCAN_PROFILES.find((profile) => profile.id === id)?.label ?? id;
}

/** Checkbox state the editor opens with: all four only for an omitted (unrestricted) scope. */
export function initialScanCheckboxes(scope: WorkerScope): ScanProfileId[] {
  if (scope.kind === "scan") return scope.ids;
  if (scope.kind === "unrestricted") return SCAN_PROFILES.map(({ id }) => id);
  return selectedScanProfiles(scope.ids);
}

/**
 * The scope field of a save payload. Create sends the checkbox selection. An edit omits the
 * field (the server keeps the stored value) for an explicit list the checkboxes cannot
 * represent, and for an untouched omitted scope; otherwise it sends the checkbox selection.
 */
export function buildWorkerScopeFields(args: {
  isEdit: boolean;
  stored: readonly string[] | undefined | null;
  selected: readonly ScanProfileId[];
  touched: boolean;
}): { worker_profiles?: string[] } {
  if (!args.isEdit) return { worker_profiles: [...args.selected] };
  const scope = workerScopeOf(args.stored);
  if (scope.kind === "explicit") return {};
  if (scope.kind === "unrestricted" && !args.touched) return {};
  return { worker_profiles: [...args.selected] };
}

/** The profile list a saved definition will carry (undefined = unrestricted). */
export function effectiveWorkerProfiles(
  fields: { worker_profiles?: string[] },
  isEdit: boolean,
  stored: readonly string[] | undefined | null,
  storedResolved?: readonly string[] | null,
): readonly string[] | undefined {
  if (fields.worker_profiles) return fields.worker_profiles;
  // A kept list with `group:<id>` selectors runs the leaves the server resolved it to.
  return isEdit && stored ? resolvedWorkerProfiles(stored, storedResolved) : undefined;
}

const GUIDANCE_PROFILE: Record<string, string> = {
  bola: "bola_idor",
  xss: "xss_proof",
  sqli: "sqli_proof",
  file_download: "file_download_proof",
};

/**
 * Existing planner guidance kept on save. An explicit profile list keeps a family only when it
 * declares that family's profile; general alone no longer satisfies specialist guidance.
 */
export function keptPlannerGuidance(
  guidance: readonly string[] | undefined | null,
  effective: readonly string[] | undefined,
): string[] | undefined {
  if (!guidance?.length) return undefined;
  const kept = effective
    ? guidance.filter((family) => effective.includes(GUIDANCE_PROFILE[family] ?? ""))
    : [...guidance];
  return kept.length > 0 ? kept : undefined;
}

export function selectedScanProfiles(value: unknown): ScanProfileId[] {
  if (value === undefined || value === null) return SCAN_PROFILES.map(({ id }) => id);
  if (!Array.isArray(value)) return [];
  return SCAN_PROFILES.filter(({ id }) => value.includes(id)).map(({ id }) => id);
}

export function normalizeTargetUrl(value: string): string | null {
  try {
    const url = new URL(value);
    if (!(["http:", "https:"].includes(url.protocol)) || url.username || url.password || url.search) return null;
    url.hash = "";
    return url.href;
  } catch {
    return null;
  }
}

export function allowedHostFromUrl(value: string): string | null {
  const targetUrl = normalizeTargetUrl(value);
  return targetUrl ? new URL(targetUrl).host : null;
}

export function defaultScanObjective(selected: readonly ScanProfileId[]): string {
  const labels = SCAN_PROFILES.filter(({ id }) => selected.includes(id)).map(({ label }) => label);
  return `Assess {base_url} for ${labels.join(", ")} vulnerabilities within the allowed host.`;
}
