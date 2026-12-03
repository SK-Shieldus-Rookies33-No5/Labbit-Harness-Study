export const SCAN_PROFILES = [
  { id: "xss_proof", label: "XSS", description: "반사형·저장형·DOM XSS" },
  { id: "sqli_proof", label: "SQLi", description: "SQL 인젝션" },
  { id: "bola_idor", label: "BOLA / IDOR", description: "객체 접근 권한" },
  { id: "file_download_proof", label: "파일 다운로드", description: "경로·접근 제어" },
] as const;

export type ScanProfileId = (typeof SCAN_PROFILES)[number]["id"];

// worker_profiles without "general" is a scan-only selection; with "general" (or absent) the
// run is not limited to the scan families, so the scan picker treats it as unrestricted.
export function scanSelectionOf(workerProfiles: string[] | undefined | null): string[] | undefined {
  if (!workerProfiles || workerProfiles.includes("general")) return undefined;
  return workerProfiles;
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
