export const RUN_DETAIL_PAGE = "/runs/detail";
export const VIEWER_BASE_PATH = process.env.NEXT_PUBLIC_HARNESS_VIEWER_BASE ?? "";

export function viewerPath(path) {
  return `${VIEWER_BASE_PATH}${path}`;
}

export function isRunId(value) {
  return typeof value === "string" &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.exec(value)?.[0] === value &&
    !value.includes("..");
}

export function runIdFromQuery(query) {
  if (query?.startsWith("id=") && isRunId(query.slice(3))) return query.slice(3);
  return null;
}

export function runDetailHref(runId) {
  return viewerPath(`${RUN_DETAIL_PAGE}?id=${runId}`);
}
