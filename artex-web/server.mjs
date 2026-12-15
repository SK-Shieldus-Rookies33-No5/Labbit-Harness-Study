import next from "next";

import { createServer, request as httpRequest } from "node:http";
import { fileURLToPath } from "node:url";

import { allowHmrUpgrade } from "./hmr-upgrade.mjs";
import { createReadGateway, isReadGatewayPath, portFromEnv } from "./read-gateway.mjs";
import { ARCHIVE_PAGE, RUN_DETAIL_PAGE, runIdFromQuery } from "./src/lib/harness-read/run-routes.mjs";
import { loadTaskCatalog } from "./task-catalog.mjs";

const host = "127.0.0.1";
const portValue = process.env.ARTEX_UI_PORT ?? "3000";
const port = Number(portValue);
if (!/^\d+$/.test(portValue) || port < 1 || port > 65535) {
  throw new Error("ARTEX_UI_PORT must be a port between 1 and 65535");
}
// Checked at startup, like the other ports: a bad value must not wait for the first archive request.
const readPort = portFromEnv("HARNESS_READ_PORT", 8765, 1);
const jobsPortValue = process.env.HARNESS_JOBS_PORT ?? "8766";
const jobsPort = Number(jobsPortValue);
if (!/^\d+$/.test(jobsPortValue) || jobsPort < 1 || jobsPort > 65535) {
  throw new Error("HARNESS_JOBS_PORT must be a port between 1 and 65535");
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
// The archive viewer is part of this UI (/function/archive/). Its read API is the gateway to
// the separately started run-read-server; the former standalone viewer paths redirect here.
const READ_API_PREFIX = "/api/harness-read";
const LEGACY_VIEWER = "/harness-viewer";
const isLegacyViewerPath = (path) => path === LEGACY_VIEWER || path.startsWith(`${LEGACY_VIEWER}/`);
const allowedHost = port === 80 ? host : `${host}:${port}`;
const readGateway = createReadGateway({ prefix: READ_API_PREFIX, upstreamPort: readPort });

function legacyViewerLocation(path, query) {
  if (path === LEGACY_VIEWER || path === `${LEGACY_VIEWER}/`) return query ? null : ARCHIVE_PAGE;
  if (path === `${LEGACY_VIEWER}/runs/detail`) {
    const runId = runIdFromQuery(query);
    return runId === null ? null : `${RUN_DETAIL_PAGE}?id=${runId}`;
  }
  return null;
}

function reply(res, status, body, headers) {
  res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(body);
}

function replyJsonError(res, status, code, message, headers) {
  const body = JSON.stringify({ error: { code, message } });
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(body);
}

const HARNESS_SAFE_ID = "[A-Za-z0-9][A-Za-z0-9._-]{0,127}";
const XSS_FIRE_ID = "[a-f0-9]{32}";
const WORKER_PROFILE_ID = "[A-Za-z0-9_-]{1,64}";
const ASSET_OBSERVATIONS_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/asset-observations$`);
const XSS_PROBES_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/xss/probes$`);
const XSS_FIRES_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/xss/fires$`);
const XSS_FIRE_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/xss/fires/${XSS_FIRE_ID}$`);
const XSS_ARTIFACT_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/xss/fires/${XSS_FIRE_ID}/artifact/(?:dom|cookies|screenshot)$`);
const XSS_READ_ROUTES = [XSS_PROBES_ROUTE, XSS_FIRES_ROUTE, XSS_FIRE_ROUTE, XSS_ARTIFACT_ROUTE];
// Read-only node trace (reasoning + tool calls) and post-run Layer 3 judge counts (ui_node_trace.py).
const NODE_TRACE_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/node-trace$`);
const JUDGE_SUMMARY_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/judge-summary$`);
const NODE_TRACE_PARAMS = {
  intent_id: /^[A-Za-z0-9_-]{1,64}$/,
  worker_run_id: /^[A-Za-z0-9_-]{1,64}$/,
  scope: /^(?:worker|planner)$/,
};

/** Each known parameter at most once, with a public-id or scope value; nothing else. */
function isValidNodeTraceQuery(query) {
  if (!query) return false;
  const seen = new Set();
  for (const part of query.split("&")) {
    const eq = part.indexOf("=");
    const key = eq < 0 ? part : part.slice(0, eq);
    const value = eq < 0 ? "" : part.slice(eq + 1);
    if (!Object.hasOwn(NODE_TRACE_PARAMS, key) || seen.has(key) || !NODE_TRACE_PARAMS[key].test(value)) return false;
    seen.add(key);
  }
  return true;
}
const XSS_CREDENTIAL_ID = "[a-z][a-z0-9_-]{0,31}";
const XSS_CREDENTIAL_LIST_ROUTE = new RegExp(`^/jobs/${HARNESS_SAFE_ID}/xss-credentials$`);
const XSS_CREDENTIAL_ROUTE = new RegExp(`^/jobs/${HARNESS_SAFE_ID}/xss-credentials/${XSS_CREDENTIAL_ID}$`);
const HARNESS_JOB_DETAIL_ROUTE = new RegExp(`^/jobs/${HARNESS_SAFE_ID}$`);
const HARNESS_GET_ROUTES = [
  ASSET_OBSERVATIONS_ROUTE,
  ...XSS_READ_ROUTES,
  /^\/providers$/,
  new RegExp(`^/providers/${HARNESS_SAFE_ID}$`),
  /^\/jobs$/,
  /^\/skills$/,
  /^\/checklist-pdfs$/,
  /^\/worker-profiles$/,
  HARNESS_JOB_DETAIL_ROUTE,
  XSS_CREDENTIAL_LIST_ROUTE,
  new RegExp(`^/starts/${HARNESS_SAFE_ID}$`),
  /^\/runs$/,
  new RegExp(`^/runs/${HARNESS_SAFE_ID}$`),
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/recovery$`),
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/state$`),
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/events$`),
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/permissions$`),
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/report/revisions$`),
  NODE_TRACE_ROUTE,
  JUDGE_SUMMARY_ROUTE,
  new RegExp(`^/runs/${HARNESS_SAFE_ID}/report/revisions/(?:0|[1-9][0-9]{0,3})/published/(?:json|markdown|html|docx)$`),
];
const HARNESS_START_ROUTE = new RegExp(`^/jobs/${HARNESS_SAFE_ID}/start$`);
const HARNESS_PROVIDER_KEY_ROUTE = new RegExp(`^/providers/${HARNESS_SAFE_ID}/key$`);
const HARNESS_CANCEL_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/cancel$`);
const HARNESS_PAUSE_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/pause$`);
const HARNESS_RESUME_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/resume$`);
const HARNESS_RECOVER_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/recover$`);
const HARNESS_ANALYSIS_ROUTE = new RegExp(`^/runs/${HARNESS_SAFE_ID}/documents/d(?:0[1-9]|1[0-9]|20)/analyze$`);
const HARNESS_POST_ROUTES = [
  /^\/provider-models$/,
  /^\/provider-models\/approve$/,
  /^\/providers$/,
  /^\/worker-profiles$/,
  /^\/jobs$/,
  HARNESS_START_ROUTE,
  HARNESS_CANCEL_ROUTE,
  HARNESS_PAUSE_ROUTE,
  HARNESS_RESUME_ROUTE,
  HARNESS_RECOVER_ROUTE,
  HARNESS_ANALYSIS_ROUTE,
];
const HARNESS_PUT_ROUTES = [new RegExp(`^/providers/${HARNESS_SAFE_ID}$`), HARNESS_PROVIDER_KEY_ROUTE, XSS_CREDENTIAL_ROUTE, HARNESS_JOB_DETAIL_ROUTE, new RegExp(`^/worker-profiles/${WORKER_PROFILE_ID}$`)];
const HARNESS_DELETE_ROUTES = [new RegExp(`^/providers/${HARNESS_SAFE_ID}$`), HARNESS_PROVIDER_KEY_ROUTE, XSS_CREDENTIAL_ROUTE, new RegExp(`^/worker-profiles/${WORKER_PROFILE_ID}$`)];
const MAX_HARNESS_BODY_BYTES = 65_536;
const MAX_HARNESS_JOB_BODY_BYTES = 512 * 1024;
const MAX_HARNESS_START_BYTES = 2 * 1024 * 1024;
const MAX_HARNESS_ANALYSIS_BYTES = 1024;
// The largest body the job server sends is a published report: run_db.py MAX_REPORT, which
// ui_jobs.py uses as _MAX_EXPORT_BYTES. A lower limit here aborts a legitimate report mid-body.
const MAX_HARNESS_RESP_BYTES = 128 * 1024 * 1024;

async function proxyHarnessApi(req, res, rawPath, query) {
  const endpoint = rawPath.slice("/api/harness".length);
  if (endpoint.includes("..")) {
    return replyJsonError(res, 403, "unsafe_path", "path traversal is not allowed");
  }
  if (ASSET_OBSERVATIONS_ROUTE.test(endpoint) || XSS_CREDENTIAL_LIST_ROUTE.test(endpoint) || XSS_READ_ROUTES.some((pattern) => pattern.test(endpoint))) {
    if (req.method !== "GET") return replyJsonError(res, 405, "method_not_allowed", "GET required", { Allow: "GET" });
    if (req.url.includes("?") || req.headers["transfer-encoding"] !== undefined ||
        (req.headers["content-length"] !== undefined && req.headers["content-length"] !== "0")) {
      return replyJsonError(res, 400, "invalid_request", "query and body are not allowed");
    }
  }
  const isPost = req.method === "POST";
  const isPut = req.method === "PUT";
  const isDelete = req.method === "DELETE";
  const isGet = req.method === "GET";
  if (!isGet && !isPost && !isPut && !isDelete) {
    return replyJsonError(res, 405, "method_not_allowed", "GET, POST, PUT, or DELETE required", {
      Allow: "GET, POST, PUT, DELETE",
    });
  }
  if (isPost || isPut) {
    const allowed = isPost ? HARNESS_POST_ROUTES : HARNESS_PUT_ROUTES;
    if (!allowed.some((pattern) => pattern.test(endpoint)) || query) {
      return replyJsonError(
        res,
        query ? 400 : 404,
        query ? "invalid_query_param" : "not_found",
        "harness endpoint not found",
      );
    }
    const ctype = String(req.headers["content-type"] ?? "")
      .split(";", 1)[0]
      .trim()
      .toLowerCase();
    if (ctype !== "application/json") {
      return replyJsonError(res, 415, "unsupported_media_type", "application/json required");
    }
  } else if (isDelete) {
    if (!HARNESS_DELETE_ROUTES.some((pattern) => pattern.test(endpoint)) || query) {
      return replyJsonError(
        res,
        query ? 400 : 404,
        query ? "invalid_query_param" : "not_found",
        "harness endpoint not found",
      );
    }
  } else {
    if (!HARNESS_GET_ROUTES.some((pattern) => pattern.test(endpoint))) {
      return replyJsonError(res, 404, "not_found", "harness endpoint not found");
    }
    if (query) {
      const isEvents = new RegExp(`^/runs/${HARNESS_SAFE_ID}/events$`).test(endpoint);
      const validEventsQuery =
        /^(?:after_seq=(?:0|[1-9][0-9]*)|limit=(?:[1-9][0-9]{0,2}))(?:&(?:after_seq=(?:0|[1-9][0-9]*)|limit=(?:[1-9][0-9]{0,2})))?$/.test(
          query,
        );
      const validTraceQuery = NODE_TRACE_ROUTE.test(endpoint) && isValidNodeTraceQuery(query);
      if (!(isEvents && validEventsQuery) && !validTraceQuery) {
        return replyJsonError(res, 400, "invalid_query_param", "query parameter is not allowed");
      }
    }
  }

  const hasBody = isPost || isPut;
  const bodyChunks = [];
  if (hasBody) {
    let maxBytes = MAX_HARNESS_BODY_BYTES;
    if ((isPost && endpoint === "/jobs") || (isPut && HARNESS_JOB_DETAIL_ROUTE.test(endpoint))) {
      maxBytes = MAX_HARNESS_JOB_BODY_BYTES;
    }
    if (isPost && HARNESS_START_ROUTE.test(endpoint)) maxBytes = MAX_HARNESS_START_BYTES;
    if (isPost && HARNESS_ANALYSIS_ROUTE.test(endpoint)) maxBytes = MAX_HARNESS_ANALYSIS_BYTES;
    const tooLarge = () => replyJsonError(
      res, 413, "payload_too_large", "request body exceeds limit", { Connection: "close" },
    );
    if (Number(req.headers["content-length"]) > maxBytes) return tooLarge();
    let total = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      total += chunk.length;
      if (total > maxBytes) return tooLarge();
      bodyChunks.push(chunk);
    }
  }
  const body = hasBody ? Buffer.concat(bodyChunks) : undefined;
  const upstreamPath = query ? `${endpoint}?${query}` : endpoint;
  const headers = {
    Host: jobsPort === 80 ? host : `${host}:${jobsPort}`,
    Connection: "close",
  };
  if (hasBody) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = String(body.length);
  }
  if (typeof req.headers.authorization === "string") {
    headers.Authorization = req.headers.authorization;
  }

  return await new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return false;
      settled = true;
      return true;
    };
    const upstream = httpRequest(
      {
        hostname: host,
        port: jobsPort,
        path: upstreamPath,
        method: req.method,
        headers,
        timeout: isPost ? 60_000 : 15_000,
      },
      (upRes) => {
        const chunks = [];
        let size = 0;
        const failUpstream = () => {
          if (!finish()) return;
          upRes.destroy();
          if (!res.headersSent) {
            replyJsonError(res, 502, "upstream_unavailable", "harness job server response interrupted");
          } else {
            res.destroy();
          }
          resolve();
        };
        upRes.on("error", failUpstream);
        upRes.on("aborted", failUpstream);
        upRes.on("close", () => {
          if (!upRes.complete) failUpstream();
        });
        upRes.on("data", (chunk) => {
          size += chunk.length;
          if (size > MAX_HARNESS_RESP_BYTES) {
            // Settle before destroying: destroy() emits "aborted" synchronously, and
            // failUpstream would otherwise report the oversized body as an interruption.
            if (finish()) {
              if (!res.headersSent) replyJsonError(res, 502, "upstream_unavailable", "upstream response too large");
              else res.destroy();
              resolve();
            }
            upRes.destroy();
            return;
          }
          chunks.push(chunk);
        });
        upRes.on("end", () => {
          if (!finish()) return;
          if (res.headersSent) return resolve();
          const outHeaders = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
          if (XSS_ARTIFACT_ROUTE.test(endpoint)) outHeaders["Content-Security-Policy"] = "sandbox";
          if (upRes.headers["content-type"]) outHeaders["Content-Type"] = upRes.headers["content-type"];
          if (upRes.headers["content-disposition"]) {
            outHeaders["Content-Disposition"] = upRes.headers["content-disposition"];
          }
          res.writeHead(upRes.statusCode ?? 502, outHeaders);
          res.end(Buffer.concat(chunks));
          resolve();
        });
      },
    );
    upstream.on("timeout", () => {
      upstream.destroy(new Error("timeout"));
    });
    upstream.on("error", () => {
      if (!finish()) return;
      if (!res.headersSent) {
        replyJsonError(res, 502, "upstream_unavailable", "harness job server unavailable");
      } else {
        res.destroy();
      }
      resolve();
    });
    if (body) upstream.write(body);
    upstream.end();
  });
}

async function dispatch(req, res) {
  try {
    const hostHeaders = req.headersDistinct.host;
    if (hostHeaders?.length !== 1 || hostHeaders[0] !== allowedHost) {
      return reply(res, 403, "Loopback Host required");
    }
    const [path, query = ""] = req.url.split("?", 2);
    if (path === "/api/task-catalog") {
      if (req.method !== "GET") return reply(res, 405, "GET required", { Allow: "GET" });
      return reply(res, 200, JSON.stringify(await loadTaskCatalog()), {
        "Content-Type": "application/json; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      });
    }
    if (isReadGatewayPath(path, READ_API_PREFIX)) {
      return await readGateway(req, res);
    }
    if (isLegacyViewerPath(path)) {
      if (req.method !== "GET" && req.method !== "HEAD") return reply(res, 405, "GET required", { Allow: "GET, HEAD" });
      const location = legacyViewerLocation(path, query);
      if (location === null) return reply(res, 404, "Archive viewer moved to /function/archive/");
      res.writeHead(308, { Location: location, "Cache-Control": "no-store" });
      return res.end();
    }
    if (path.startsWith("/api/harness/")) {
      return await proxyHarnessApi(req, res, path, query);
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
server.on("upgrade", (req, socket) => {
  // Next installs its own upgrade listener on its first HTTP request and owns the handshake.
  if (!allowHmrUpgrade(req, dev, allowedHost, server.listenerCount("upgrade") > 1)) socket.destroy();
});

await app.prepare();
server.listen(port, host, () => {
  console.log(`Artex local UI: http://${host}:${port}/`);
  console.log(`Archive viewer: http://${host}:${port}${ARCHIVE_PAGE} (reader origin http://127.0.0.1:${readPort}, started separately)`);
});
