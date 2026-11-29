import { harnessJobIdFromFile } from "./file-task-import.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("only a safe experiment filename can resolve to a harness job ID", () => {
  assert.equal(harnessJobIdFromFile("sample-job.json"), "sample-job");
  assert.equal(harnessJobIdFromFile("sample-job.txt"), null);
  assert.equal(harnessJobIdFromFile("../sample-job.json"), null);
  assert.equal(harnessJobIdFromFile("a..b.json"), null);
  assert.equal(harnessJobIdFromFile(".json"), null);
  assert.equal(harnessJobIdFromFile(`${"a".repeat(65)}.json`), null);
});
