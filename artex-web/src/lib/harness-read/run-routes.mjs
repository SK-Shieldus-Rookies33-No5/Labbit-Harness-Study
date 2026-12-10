// Routes of the archive viewer inside artex-web: pages under /function/archive/ and the
// read-only gateway to the Python archive reader under /api/harness-read/ (see read-gateway.mjs).
export const ARCHIVE_PAGE = "/function/archive/";
export const RUN_DETAIL_PAGE = "/function/archive/detail/";
export const READ_API_BASE = "/api/harness-read";

export function readApiPath(path) {
  return `${READ_API_BASE}${path}`;
}

export function isRunId(value) {
  return (
    typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.exec(value)?.[0] === value && !value.includes("..")
  );
}

export function runIdFromQuery(query) {
  if (query?.startsWith("id=") && isRunId(query.slice(3))) return query.slice(3);
  return null;
}

export function runDetailHref(runId) {
  return `${RUN_DETAIL_PAGE}?id=${runId}`;
}
