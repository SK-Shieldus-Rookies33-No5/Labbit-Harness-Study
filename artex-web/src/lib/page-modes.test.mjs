import assert from "node:assert/strict";
import test from "node:test";

import { isFullBleed, isInteractivePage } from "./page-modes.ts";

test("the archive and task pages are interactive, with or without a trailing slash", () => {
  for (const path of [
    "/function/archive/",
    "/function/archive",
    "/function/archive/detail/",
    "/function/tasks/",
    "/function/tasks/detail/",
    "/dashboard/",
  ]) {
    assert.equal(isInteractivePage(path), true, path);
  }
  // Paired: a page outside the set stays display-only (inert).
  for (const path of ["/function/purple/", "/function/archive/other/", "/system/logs/"]) {
    assert.equal(isInteractivePage(path), false, path);
  }
});

test("pages with their own header are full bleed; list pages without one keep the global header", () => {
  for (const path of ["/function/archive/", "/function/archive/detail/", "/function/tasks/detail/"]) {
    assert.equal(isFullBleed(path), true, path);
  }
  for (const path of ["/function/tasks/", "/function/tasks", "/dashboard/", "/function/archived/"]) {
    assert.equal(isFullBleed(path), false, path);
  }
});
