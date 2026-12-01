import { allowHmrUpgrade } from "./hmr-upgrade.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, symlink } from "node:fs/promises";
import { get } from "node:http";
import { connect, createServer } from "node:net";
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
