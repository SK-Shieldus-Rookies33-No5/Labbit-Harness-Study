import { watchLayer3Judge } from "./harness-report.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { setImmediate } from "node:timers/promises";

function response(status, fields = {}) {
  return Response.json({ schema: "judge-summary-1", run_id: "run", status, ...fields });
}

function mount(t, fetchSummary) {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const request = t.mock.method(globalThis, "fetch", fetchSummary);
  const views = [];
  const stop = watchLayer3Judge("run", (view) => views.push(view));
  t.after(stop);
  async function advance(ms = 0) {
    t.mock.timers.tick(ms);
    await setImmediate();
  }
  return { request, views, stop, advance };
}

for (const status of ["absent", "pending", "running"]) {
  test(`published report refreshes Judge status '${status}' and stops on completion`, async (t) => {
    let calls = 0;
    const { request, views, advance } = mount(t, async () =>
      ++calls === 1 ? response(status) : response("available", { judged_items: 7 }),
    );
    await advance();
    assert.deepEqual(views, []);
    await advance(5000);
    assert.deepEqual(
      views.map((view) => [view.status, view.judged]),
      [["available", 7]],
    );
    await advance(60_000);
    assert.equal(request.mock.callCount(), 2);
  });
}

test("unmount cancels the scheduled Judge refresh", async (t) => {
  const { request, views, stop, advance } = mount(t, async () => response("absent"));
  await advance();
  stop();
  await advance(60_000);
  assert.equal(request.mock.callCount(), 1);
  assert.deepEqual(views, []);
});

test("a slow refresh cannot overlap or publish after switching runs", async (t) => {
  const pending = Promise.withResolvers();
  let calls = 0;
  const { request, views, stop, advance } = mount(t, async () =>
    ++calls === 1 ? response("absent") : pending.promise,
  );
  await advance();
  await advance(5000);
  await advance(60_000);
  assert.equal(request.mock.callCount(), 2);
  stop();
  assert.equal(request.mock.calls[1].arguments[1].signal.aborted, true);
  pending.resolve(response("available"));
  await advance();
  assert.deepEqual(views, []);
});

for (const [name, body, expected] of [
  ["unavailable", response("unavailable"), ["unavailable"]],
  ["unreadable", response("unreadable"), ["unreadable"]],
  ["mismatch", response("mismatch"), ["unreadable"]],
  ["another run", response("absent", { run_id: "other" }), []],
  ["unexpected schema", response("pending", { schema: "other" }), []],
  ["access denied", new Response(null, { status: 403 }), []],
]) {
  test(`Judge refresh stops on ${name}`, async (t) => {
    const { request, views, advance } = mount(t, async () => body);
    await advance();
    await advance(60_000);
    assert.equal(request.mock.callCount(), 1);
    assert.deepEqual(
      views.map((view) => view.status),
      expected,
    );
  });
}

test("a temporary server error leaves the fallback intact until the next refresh", async (t) => {
  const responses = [response("absent"), new Response(null, { status: 503 }), response("available")];
  const { views, advance } = mount(t, async () => responses.shift());
  await advance();
  await advance(5000);
  assert.deepEqual(views, []);
  await advance(15_000);
  assert.equal(views[0].status, "available");
});

test("an archive without a Judge eventually stops polling", async (t) => {
  const { request, advance } = mount(t, async () => response("absent"));
  await advance();
  await advance(14 * 60_000);
  await advance(60_000);
  assert.equal(request.mock.callCount(), 3);
  await advance(2 * 60_000);
  const count = request.mock.callCount();
  await advance(60_000);
  assert.equal(request.mock.callCount(), count);
});
