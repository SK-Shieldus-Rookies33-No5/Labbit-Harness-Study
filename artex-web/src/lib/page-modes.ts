// Which (main) pages are interactive, and which draw their own header (full bleed).
// A page missing from the interactive set renders inert under the local-mode notice.

const interactivePages = new Set([
  "/dashboard",
  "/offensive",
  "/function/tasks",
  "/function/tasks/detail",
  "/function/assets",
  "/function/findings",
  "/function/findings/detail",
  "/function/traffic",
  "/system/llm",
  "/system/agents",
  "/system/agents/detail",
  "/system/skills",
  "/system/worker-profiles",
  "/function/archive",
  "/function/archive/detail",
]);

function normalize(pathname: string): string {
  let decoded = pathname;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // keep the raw pathname
  }
  // trailingSlash 가 켜져 있어 목록 페이지 pathname 은 "/function/tasks/" 이다. 꼬리 슬래시를 먼저 뗀다.
  return decoded.replace(/\/+$/, "");
}

export function isInteractivePage(pathname: string): boolean {
  return interactivePages.has(normalize(pathname));
}

/** 작업 상세와 실행 보관본 화면은 자체 헤더·탭·여백을 가지므로 전역 헤더와 padding 을 겹치지 않는다. */
export function isFullBleed(pathname: string): boolean {
  const p = normalize(pathname);
  return p.startsWith("/function/tasks/") || p === "/function/archive" || p.startsWith("/function/archive/");
}
