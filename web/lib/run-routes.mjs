export const RUN_DETAIL_PAGE = "/runs/detail";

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
  return `${RUN_DETAIL_PAGE}?id=${runId}`;
}
