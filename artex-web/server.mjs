import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import next from "next";
import { loadTaskCatalog } from "./task-catalog.mjs";

const host = "127.0.0.1";
const portValue = process.env.ARTEX_UI_PORT ?? "3000";
const port = Number(portValue);
if (!/^\d+$/.test(portValue) || port < 1 || port > 65535) {
  throw new Error("ARTEX_UI_PORT must be a port between 1 and 65535");
}

const dev = process.argv.includes("--dev");
const app = next({
  dev,
  dir: fileURLToPath(new URL(".", import.meta.url)),
  hostname: host,
  port,
  turbopack: dev,
});
const handle = app.getRequestHandler();
const isViewerPath = (path) => path === "/harness-viewer" || path.startsWith("/harness-viewer/");
const allowedHost = port === 80 ? host : `${host}:${port}`;
let viewer;

function reply(res, status, body, headers) {
  res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(body);
}

async function dispatch(req, res) {
  try {
    const hostHeaders = req.headersDistinct.host;
    if (hostHeaders?.length !== 1 || hostHeaders[0] !== allowedHost) {
      return reply(res, 403, "Loopback Host required");
    }
    const path = req.url.split("?", 1)[0];
    if (path === "/api/task-catalog") {
      if (req.method !== "GET") return reply(res, 405, "GET required", { Allow: "GET" });
      return reply(res, 200, JSON.stringify(await loadTaskCatalog()), {
        "Content-Type": "application/json; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      });
    }
    if (isViewerPath(path)) {
      if (req.method !== "GET") {
        console.error(JSON.stringify({ event: "read_request_denied", status: 405, code: "method_not_allowed" }));
        return reply(res, 405, "GET required", { Allow: "GET" });
      }
      viewer ??= import("../web/server.mjs").then(({ createReadViewer }) => createReadViewer({ mounted: true }));
      let serve;
      try {
        serve = await viewer;
      } catch (error) {
        viewer = undefined;
        if (error.code !== "ENOENT" && error.code !== "ERR_MODULE_NOT_FOUND") throw error;
        return reply(res, 503, "Build the archive viewer with npm --prefix web run build:mounted.");
      }
      return await serve(req, res);
    }
    if (path === "/api" || path.startsWith("/api/")) return reply(res, 404, "Endpoint not found");
    if (req.method !== "GET" && req.method !== "HEAD") {
      return reply(res, 405, "GET or HEAD required", { Allow: "GET, HEAD" });
    }
    if ("expect" in req.headers) return reply(res, 400, "Unexpected request body");
    res.setHeader("Content-Security-Policy", "connect-src 'self'; form-action 'none'");
    return await handle(req, res);
  } catch (error) {
    console.error(error);
    if (res.headersSent) res.destroy();
    else reply(res, 500, "Local UI unavailable");
  }
}

const server = createServer({ headersTimeout: 10_000, requestTimeout: 10_000 }, dispatch);
server.on("checkContinue", dispatch);
server.on("checkExpectation", dispatch);
server.on("upgrade", (req, socket, head) => {
  const path = req.url.split("?", 1)[0];
  if (dev && req.headers.host === allowedHost && path === "/_next/webpack-hmr") {
    return app.getUpgradeHandler()(req, socket, head);
  }
  socket.destroy();
});

await app.prepare();
server.listen(port, host, () => console.log(`Artex local UI: http://${host}:${port}/`));
