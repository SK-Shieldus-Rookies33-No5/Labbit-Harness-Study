import { allowHmrUpgrade } from "./hmr-upgrade.mjs";
import { loadTaskCatalog } from "./task-catalog.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { get } from "node:http";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

const appDir = import.meta.dirname;
const loopback = "127.0.0.1";

test("production rejects even a valid HMR upgrade with a listener ready", () => {
  const host = "127.0.0.1:3123";
  const req = { url: "/_next/hmr?id=test", headersDistinct: { host: [host], origin: [`http://${host}`] } };
  assert.equal(allowHmrUpgrade(req, true, host, true), true);
  assert.equal(allowHmrUpgrade(req, false, host, true), false);
  assert.equal(allowHmrUpgrade({ ...req, headersDistinct: {} }, true, host, true), false);
});

test("the installed Next HMR client and router agree on the gated pathname", async () => {
  const dist = join(appDir, "node_modules/next/dist");
  const client = await readFile(join(dist, "client/dev/hot-reloader/app/web-socket.js"), "utf8");
  const router = await readFile(join(dist, "server/lib/router-server.js"), "utf8");
  assert.match(client, /\/_next\/hmr\?id=/);
  assert.match(router, /\/_next\/hmr[`'"]/);
});

async function startServer(t) {
  // Keep Next's dev lock, generated types and cache separate from the developer's server.
  // The original config supplies the Turbopack root containing the shared dependencies.
  const dir = await mkdtemp(join(appDir, ".hmr-test-"));
  let child;
  let closed;
  t.after(async () => {
    if (child) {
      child.kill();
      await closed;
    }
    await rm(dir, { recursive: true, force: true });
  });
  for (const file of [
    "server.mjs",
    "read-gateway.mjs",
    "hmr-upgrade.mjs",
    "task-catalog.mjs",
    "package.json",
    "tsconfig.json",
    "src",
    "public",
    "messages",
    "postcss.config.mjs",
  ]) {
    await cp(join(appDir, file), join(dir, file), { recursive: true });
  }
  await symlink(join(appDir, "next.config.mjs"), join(dir, "next.config.mjs"), "file");
  await symlink(join(appDir, "node_modules"), join(dir, "node_modules"), "dir");
  const reservation = createServer();
  reservation.listen(0, loopback);
  await once(reservation, "listening");
  const { port } = reservation.address();
  await new Promise((resolve) => reservation.close(resolve));
  child = spawn(process.execPath, ["server.mjs", "--dev"], {
    cwd: dir,
    env: { ...process.env, ARTEX_UI_PORT: String(port), NEXT_TELEMETRY_DISABLED: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  for (const stream of [child.stdout, child.stderr])
    stream.on("data", (chunk) => {
      log += chunk;
    });
  closed = once(child, "close");
  const host = `${loopback}:${port}`;
  for (let attempt = 0; attempt < 300; attempt++) {
    if (log.includes(`Artex local UI: http://${host}/`)) return { port, host, output: () => log };
    if (child.exitCode !== null || child.signalCode !== null) break;
    await delay(100);
  }
  assert.fail(`dev server failed to start: ${log}`);
}

async function dashboard(port, host) {
  const response = await new Promise((resolve, reject) => {
    get(
      { host: loopback, port, path: "/dashboard/", headers: { Host: host }, signal: AbortSignal.timeout(90_000) },
      resolve,
    ).on("error", reject);
  });
  let html = "";
  for await (const chunk of response) html += chunk;
  return { status: response.statusCode, html };
}

// Use a TCP socket so repeated fields reach Node as distinct header lines.
async function checkUpgrade(port, path, headers, allowed) {
  const socket = connect(port, loopback);
  const timer = setTimeout(() => socket.destroy(new Error(`upgrade timed out: ${path}`)), 5000);
  let data = "";
  try {
    await once(socket, "connect");
    socket.write(
      [
        `GET ${path} HTTP/1.1`,
        ...headers,
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        `Sec-WebSocket-Key: ${randomBytes(16).toString("base64")}`,
        "",
        "",
      ].join("\r\n"),
    );
    await new Promise((resolve, reject) => {
      socket.on("error", (error) => {
        if (allowed || error.code !== "ECONNRESET") reject(error);
      });
      socket.once("close", resolve);
      socket.on("data", (chunk) => {
        data += chunk.toString("latin1");
        if (allowed && data.includes("\r\n\r\n")) resolve();
      });
    });
    if (allowed) {
      assert.match(data, /^HTTP\/1\.1 101 /);
      await delay(200);
      assert.equal(socket.destroyed || socket.readableEnded, false, "HMR socket closed immediately");
    } else {
      assert.doesNotMatch(data, /^HTTP\/1\.1 101 /);
    }
  } finally {
    clearTimeout(timer);
    socket.destroy();
  }
}

test("node server.mjs --dev enforces the upgrade gate and hands accepted sockets to Next once", async (t) => {
  const { port, host, output } = await startServer(t);
  const hostHeader = `Host: ${host}`;
  const origin = `Origin: http://${host}`;
  const path = "/_next/hmr?id=test";
  await checkUpgrade(port, path, [hostHeader, origin], false);
  const page = await dashboard(port, host);
  assert.equal(page.status, 200, output());
  const requestId = /self\.__next_r="([^"]+)"/.exec(page.html)?.[1];
  assert.ok(requestId, "dashboard HTML contains the Next document request ID");
  await checkUpgrade(port, `/_next/hmr?id=${requestId}`, [hostHeader, origin], true);
  await checkUpgrade(port, path, [hostHeader], true);

  for (const [name, url, headers] of [
    ["localhost Host", path, [`Host: localhost:${port}`, origin]],
    ["duplicate Host", path, [hostHeader, hostHeader, origin]],
    ["cross-site Origin", path, [hostHeader, "Origin: https://evil.example"]],
    ["duplicate Origin", path, [hostHeader, origin, origin]],
    ["legacy HMR path", "/_next/webpack-hmr", [hostHeader, origin]],
    ["arbitrary path", "/foo", [hostHeader, origin]],
  ]) {
    await t.test(name, () => checkUpgrade(port, url, headers, false));
  }
  assert.equal((await dashboard(port, `localhost:${port}`)).status, 403);
  assert.equal((await dashboard(port, host)).status, 200);
  assert.doesNotMatch(output(), /handleUpgrade\(\) was called more than once/);
});

test("an invalid HARNESS_READ_PORT stops server.mjs at startup, before any request", async () => {
  for (const value of ["0", "65536", "abc", "80 "]) {
    const child = spawn(process.execPath, ["server.mjs"], {
      cwd: appDir,
      env: { ...process.env, ARTEX_UI_PORT: "1", HARNESS_READ_PORT: value },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let log = "";
    for (const stream of [child.stdout, child.stderr])
      stream.on("data", (chunk) => {
        log += chunk;
      });
    const [code] = await once(child, "close");
    assert.notEqual(code, 0, value);
    assert.match(log, /HARNESS_READ_PORT must be a port between 1 and 65535/, value);
    assert.doesNotMatch(log, /Artex local UI:/, value);
  }
});

test("loadTaskCatalog resolves planner and worker providers per role against indexed providers only", async (t) => {
  const base = await mkdtemp(join(tmpdir(), "task-catalog-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  await mkdir(join(base, "experiments"));
  await mkdir(join(base, "providers"));
  for (const name of ["shared", "planner", "worker"]) {
    await writeFile(
      join(base, "providers", `${name}.json`),
      JSON.stringify({ schema_version: "provider-1", model: `${name}-model` }),
    );
  }
  const experiment = (extra) =>
    JSON.stringify({
      schema_version: "experiment-1",
      name: "n",
      objective: "o",
      target: { base_url: "http://127.0.0.1:1/x" },
      ...extra,
    });
  await writeFile(
    join(base, "experiments", "a-roles.json"),
    experiment({
      planner_provider_file: "../providers/planner.json",
      worker_provider_file: "../providers/worker.json",
    }),
  );
  await writeFile(
    join(base, "experiments", "b-shared.json"),
    experiment({ provider_file: "../providers/shared.json" }),
  );
  await writeFile(
    join(base, "experiments", "c-override.json"),
    experiment({
      provider_file: "../providers/shared.json",
      planner_provider_file: "../providers/planner.json",
    }),
  );
  await writeFile(
    join(base, "experiments", "d-unindexed.json"),
    experiment({
      worker_provider_file: "../../outside.json",
    }),
  );
  const byFile = Object.fromEntries((await loadTaskCatalog(base)).map((task) => [task.file, task]));
  const model = (name) => ({ file: `${name}.json`, model: `${name}-model` });

  assert.deepEqual(byFile["a-roles.json"].provider, model("worker"));
  assert.deepEqual(byFile["a-roles.json"].planner_provider, model("planner"));
  assert.deepEqual(byFile["a-roles.json"].worker_provider, model("worker"));
  assert.deepEqual(byFile["b-shared.json"].provider, model("shared"));
  assert.deepEqual(byFile["b-shared.json"].planner_provider, model("shared"));
  assert.deepEqual(byFile["b-shared.json"].worker_provider, model("shared"));
  assert.deepEqual(byFile["c-override.json"].planner_provider, model("planner"));
  assert.deepEqual(byFile["c-override.json"].worker_provider, model("shared"));
  assert.deepEqual(byFile["c-override.json"].provider, model("shared"));
  assert.equal(byFile["d-unindexed.json"].provider, null);
});

async function profileCatalog(t, experiments) {
  const base = await mkdtemp(join(tmpdir(), "task-catalog-"));
  t.after(() => rm(base, { recursive: true, force: true }));
  await mkdir(join(base, "experiments"));
  await mkdir(join(base, "providers"));
  await writeFile(
    join(base, "providers", "luna.json"),
    JSON.stringify({ schema_version: "provider-1", model: "luna-model" }),
  );
  for (const [name, extra] of Object.entries(experiments)) {
    await writeFile(
      join(base, "experiments", `${name}.json`),
      `{"schema_version":"experiment-1","name":"n","objective":"o","target":{"base_url":"http://127.0.0.1:1/x"},${extra}}`,
    );
  }
  return Object.fromEntries((await loadTaskCatalog(base)).map((task) => [task.file, task]));
}

test("loadTaskCatalog resolves worker profile providers against indexed providers only", async (t) => {
  const byFile = await profileCatalog(t, {
    ok: '"worker_profile_provider_files":{"sqli_proof":"../providers/luna.json","other":"../../outside.json"}',
    plain: '"provider_file":"../providers/luna.json"',
    empty: '"worker_profile_provider_files":{}',
  });
  assert.deepEqual(byFile["ok.json"].worker_profile_providers, {
    sqli_proof: { file: "luna.json", model: "luna-model" },
    other: null,
  });
  assert.equal(Object.hasOwn(byFile["plain.json"], "worker_profile_providers"), false);
  assert.equal(Object.hasOwn(byFile["empty.json"], "worker_profile_providers"), false);
});

test("loadTaskCatalog rejects malformed worker_profile_provider_files as a whole-task error", async (t) => {
  const many = Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`p${i}`, "../providers/luna.json"]));
  const byFile = await profileCatalog(t, {
    array: '"worker_profile_provider_files":["../providers/luna.json"]',
    string: '"worker_profile_provider_files":"../providers/luna.json"',
    nul: '"worker_profile_provider_files":null',
    badkey: '"worker_profile_provider_files":{"bad key":"../providers/luna.json"}',
    audit: '"worker_profile_provider_files":{"reporting_audit":"../providers/luna.json"}',
    badvalue: '"worker_profile_provider_files":{"a":3}',
    many: `"worker_profile_provider_files":${JSON.stringify(many)}`,
  });
  for (const name of ["array", "string", "nul", "badkey", "audit", "badvalue", "many"]) {
    assert.deepEqual(byFile[`${name}.json`], { file: `${name}.json`, error: true }, name);
  }
});

test("loadTaskCatalog marks a task declaring required_work as an error, like the harness job list", async (t) => {
  const byFile = await profileCatalog(t, {
    empty: '"required_work":{}',
    filled: '"required_work":{"report":["report"]}',
    plain: '"provider_file":"../providers/luna.json"',
  });
  for (const name of ["empty", "filled"]) {
    assert.deepEqual(byFile[`${name}.json`], { file: `${name}.json`, error: true }, name);
  }
  assert.equal(byFile["plain.json"].error, undefined);
  assert.equal(byFile["plain.json"].name, "n");
});

test("loadTaskCatalog does not let a __proto__ profile key pollute prototypes", async (t) => {
  const byFile = await profileCatalog(t, {
    proto: '"worker_profile_provider_files":{"__proto__":"../providers/luna.json"}',
  });
  assert.equal({}.model, undefined);
  assert.equal(Object.getPrototypeOf({}), Object.prototype);
  const entry = byFile["proto.json"].worker_profile_providers;
  assert.equal(Object.getPrototypeOf(entry), Object.prototype);
  assert.deepEqual(Object.keys(entry), ["__proto__"]);
});
