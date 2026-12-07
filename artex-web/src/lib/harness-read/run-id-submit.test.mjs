import { submitRunId } from "./run-id-submit.mjs";
import assert from "node:assert/strict";
import test from "node:test";

function fakeSubmit() {
  const calls = { prevented: 0, opened: [], navigated: [] };
  return {
    calls,
    event: { preventDefault: () => calls.prevented++ },
    handlers: { navigate: (href) => calls.navigated.push(href) },
    onOpen: (id) => calls.opened.push(id),
  };
}

test("a valid ID navigates to the detail page without a native form submission", () => {
  const { calls, event, handlers } = fakeSubmit();
  assert.equal(submitRunId(event, "report-case", handlers), "opened");
  assert.equal(calls.prevented, 1);
  assert.deepEqual(calls.navigated, ["/function/archive/detail/?id=report-case"]);
});

test("on the detail page the ID goes to onOpen instead of navigation", () => {
  const { calls, event, handlers, onOpen } = fakeSubmit();
  assert.equal(submitRunId(event, "007", { ...handlers, onOpen }), "opened");
  assert.equal(calls.prevented, 1);
  assert.deepEqual(calls.opened, ["007"]);
  assert.deepEqual(calls.navigated, []);
});

test("a malformed ID is cancelled and opens nothing", () => {
  for (const value of ["", "x..y", "../etc", "a".repeat(65), "-lead"]) {
    const { calls, event, handlers, onOpen } = fakeSubmit();
    assert.equal(submitRunId(event, value, { ...handlers, onOpen }), "invalid", value);
    assert.equal(calls.prevented, 1, value);
    assert.deepEqual([calls.opened, calls.navigated], [[], []], value);
  }
});
