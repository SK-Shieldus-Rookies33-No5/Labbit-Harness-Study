import { readFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import { pathToFileURL } from "node:url";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

import { isRunId, RUN_DETAIL_PAGE, runIdFromQuery } from "./lib/run-routes.mjs";

const HOST = "127.0.0.1";
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 12_000;
const STREAM_TIMEOUT_MS = 35_000;
const MAX_STREAMS = 8;
const STATUSES = new Set(["queued", "running", "cancel_requested", "completed", "cancelled", "failed"]);
const RUN_PATH = /^\/runs\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})(?:\/(state|events(?:\/stream)?|traffic|report\/revisions(?:\/(?:0|[1-9][0-9]{0,3})(?:\/published\/(?:json|markdown))?)?))?$/;
const ACTIVITY_QUERIES = new Map([
  ["events", new Set(["after_seq", "limit"])],
  ["events/stream", new Set(["after_seq"])],
  ["traffic", new Set(["limit", "offset", "as_of_seq", "text_query"])],
]);
const MOUNT_PATH = "/harness-viewer";
let activeStreams = 0;

function portFromEnv(name, fallback, minimum) {
  const value = process.env[name] ?? String(fallback);
  const port = Number(value);
  if (!/^\d+$/.test(value) || port < minimum || port > 65535) {
    throw new Error(`${name} must be a port between ${minimum} and 65535`);
  }
  return port;
}

function hostHeader(port) {
  return port === 80 ? HOST : `${HOST}:${port}`;
}

function send(res, status, body, headers) {
  res.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Length": body.length,
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
  res.end(body);
}

function jsonError(res, status, code, message, headers) {
  send(res, status, Buffer.from(JSON.stringify({ error: { code, message } })), {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
}

function auditDenial(status, code) {
  console.error(JSON.stringify({ event: "read_request_denied", status, code }));
}

function deny(res, status, code, message, headers) {
  auditDenial(status, code);
  jsonError(res, status, code, message, headers);
}

class UpstreamError extends Error {}

function trackResponseFraming(socket, signal) {
  let received = 0;
  let headerEnd = 0;
  let tail = Buffer.alloc(0);
  const abort = () => socket.destroy();
  signal.addEventListener("abort", abort, { once: true });
  const closed = new Promise((resolve) => {
    socket.once("close", () => {
      signal.removeEventListener("abort", abort);
      resolve();
    });
  });
  // The dedicated, uncompressed upstream sends one response and closes.
  // IncomingMessage stops at Content-Length even if the socket sent more.
  socket.prependListener("data", (chunk) => {
    received += chunk.length;
    if (headerEnd) return;
    const prefix = Buffer.concat([tail, chunk]);
    const delimiter = prefix.indexOf("\r\n\r\n");
    if (delimiter < 0) {
      tail = prefix.subarray(-3);
    } else {
      headerEnd = received - prefix.length + delimiter + 4;
      tail = null;
    }
  });
  return { closed, matches: (size) => headerEnd > 0 && received - headerEnd === size };
}

async function readUpstream(port, target, downstreamSignal, streamResponse) {
  const timeout = AbortSignal.timeout(streamResponse ? STREAM_TIMEOUT_MS : UPSTREAM_TIMEOUT_MS);
  const signal = AbortSignal.any([timeout, downstreamSignal]);
  let incoming;
  let framing;
  try {
    incoming = await new Promise((resolve, reject) => {
      const req = request({
        host: HOST, port, path: target, method: "GET", agent: false, signal,
        headers: { Host: hostHeader(port), Connection: "close" },
      }, resolve);
      req.once("socket", (socket) => { framing = trackResponseFraming(socket, signal); });
      req.once("upgrade", (_response, socket) => {
        socket.destroy();
        reject(new UpstreamError("upstream_incomplete"));
      });
      req.on("error", reject);
      req.end();
    });
    const status = incoming.statusCode;
    if (status >= 300 && status < 400) throw new UpstreamError("upstream_redirect");
    if (incoming.headers["content-encoding"] && incoming.headers["content-encoding"] !== "identity") {
      throw new UpstreamError("upstream_encoding");
    }
    const contentType = incoming.headers["content-type"];
    if (streamResponse && status === 200) {
      if (!/^text\/event-stream(?:\s*;|$)/i.test(contentType ?? "")) {
        throw new UpstreamError("upstream_content_type");
      }
      // The reader owns the close-delimited upstream stream. The gateway uses
      // Node's ordinary chunked framing for the browser connection.
      if ("content-length" in incoming.headers || "transfer-encoding" in incoming.headers) {
        throw new UpstreamError("upstream_incomplete");
      }
      await streamResponse(incoming);
      return null;
    }
    if (!/^(application\/json|text\/markdown)(?:\s*;|$)/i.test(contentType ?? "")) {
      throw new UpstreamError("upstream_content_type");
    }
    const expected = Number(incoming.headers["content-length"] ?? NaN);
    if (!Number.isSafeInteger(expected) || "transfer-encoding" in incoming.headers) {
      throw new UpstreamError("upstream_incomplete");
    }
    if (expected > MAX_RESPONSE_BYTES) throw new UpstreamError("upstream_too_large");
    const chunks = [];
    let size = 0;
    for await (const chunk of incoming) {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) throw new UpstreamError("upstream_too_large");
      chunks.push(chunk);
    }
    await framing.closed;
    if (timeout.aborted) throw new UpstreamError("upstream_timeout");
    if (!incoming.complete || expected !== size || !framing.matches(size)) {
      throw new UpstreamError("upstream_incomplete");
    }
    const headers = { "Content-Type": contentType };
    if (incoming.headers["content-disposition"]) {
      headers["Content-Disposition"] = incoming.headers["content-disposition"];
    }
    if (status === 429 && incoming.headers["retry-after"] === "1") {
      headers["Retry-After"] = "1";
    }
    return { status, body: Buffer.concat(chunks, size), headers };
  } catch (error) {
    incoming?.destroy();
    if (error instanceof UpstreamError) throw error;
    if (timeout.aborted) throw new UpstreamError("upstream_timeout");
    throw new UpstreamError(incoming ? "upstream_incomplete" : "upstream_unavailable");
  }
}

async function sendEventStream(res, incoming) {
  let size = 0;
  const bounded = new Transform({
    transform(chunk, _encoding, callback) {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) callback(new UpstreamError("upstream_too_large"));
      else callback(null, chunk);
    },
  });
  res.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store, no-transform",
    "X-Content-Type-Options": "nosniff",
    "X-Accel-Buffering": "no",
  });
  res.flushHeaders();
  await pipeline(incoming, bounded, res);
}

async function proxy(res, target, port, streaming) {
  if (streaming && activeStreams >= MAX_STREAMS) {
    return jsonError(res, 429, "too_many_streams", "concurrent SSE stream limit reached", {
      "Retry-After": "1",
    });
  }
  const downstream = new AbortController();
  res.once("close", () => downstream.abort());
  if (streaming) activeStreams += 1;
  try {
    const reply = await readUpstream(
      port, target, downstream.signal, streaming ? (incoming) => sendEventStream(res, incoming) : null,
    );
    if (reply && !res.destroyed) send(res, reply.status, reply.body, reply.headers);
  } catch (error) {
    if (res.headersSent) {
      res.destroy();
    } else if (!res.destroyed) {
      jsonError(res, 502, error.message, "public result service unavailable");
    }
  } finally {
    if (streaming) activeStreams -= 1;
  }
}

function requestHosts(req) {
  const values = [];
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    if (req.rawHeaders[i].toLowerCase() === "host") values.push(req.rawHeaders[i + 1]);
  }
  return values;
}

function validActivityQuery(query, resource) {
  const allowed = ACTIVITY_QUERIES.get(resource);
  if (!allowed) return false;
  const seen = new Set();
  for (const option of query.split("&")) {
    const equals = option.indexOf("=");
    if (equals < 0) return false;
    const key = option.slice(0, equals);
    const value = option.slice(equals + 1);
    if (!allowed.has(key) || seen.has(key)) return false;
    seen.add(key);
    if (key === "text_query") {
      if (value.length > 2400 || !/^(?:[A-Za-z0-9*_.~+\-]|%[0-9A-Fa-f]{2})+$/.test(value)) {
        return false;
      }
      let decoded;
      try {
        decoded = decodeURIComponent(value.replaceAll("+", " "));
      } catch {
        return false;
      }
      if ([...decoded].length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(decoded) ||
          /^\p{White_Space}+$/u.test(decoded)) return false;
    } else {
      if (!/^(0|[1-9][0-9]{0,15})$/.test(value)) return false;
      const number = Number(value);
      if (!Number.isSafeInteger(number) || (key === "limit" && (number < 1 || number > 500))) {
        return false;
      }
    }
  }
  return true;
}

function apiRequest(path, query, req, res, port) {
  const endpoint = path.slice("/api".length);
  const match = RUN_PATH.exec(endpoint);
  if (endpoint !== "/runs" && !isRunId(match?.[1])) {
    return deny(res, 404, "not_found", "endpoint not found");
  }
  const resource = match?.[2];
  if ((["events", "events/stream"].includes(resource) && "last-event-id" in req.headers) ||
      (resource === "events" && req.headers.accept?.toLowerCase().includes("text/event-stream"))) {
    return deny(res, 400, "invalid_query_param", "event header is not allowed");
  }
  if (query !== undefined && !(endpoint === "/runs"
    ? query.startsWith("status=") && STATUSES.has(query.slice(7))
    : validActivityQuery(query, resource))) {
    return deny(res, 400, "invalid_query_param", "query is not allowed");
  }
  return proxy(res, query === undefined ? endpoint : `${endpoint}?${query}`, port, resource === "events/stream");
}

function serve(index, detail, upstreamPort, root, mountPath) {
  return async (req, res) => {
    const hosts = requestHosts(req);
    if (hosts.length !== 1 || hosts[0] !== hostHeader(req.socket.localPort)) {
      return deny(res, 403, "invalid_host", "loopback Host required");
    }
    if (req.method !== "GET") {
      return deny(res, 405, "method_not_allowed", "GET required", { Allow: "GET" });
    }
    if (![undefined, "0"].includes(req.headers["content-length"]) ||
        "transfer-encoding" in req.headers || "expect" in req.headers || "upgrade" in req.headers) {
      return deny(res, 400, "invalid_request", "body or protocol change is not allowed");
    }
    const indexOfQuery = req.url.indexOf("?");
    const requestPath = indexOfQuery < 0 ? req.url : req.url.slice(0, indexOfQuery);
    const query = indexOfQuery < 0 ? undefined : req.url.slice(indexOfQuery + 1);
    if (mountPath && requestPath === mountPath && query === undefined) {
      return send(res, 308, Buffer.alloc(0), { Location: `${mountPath}/` });
    }
    if (!requestPath.startsWith(`${mountPath}/`)) {
      return deny(res, 404, "not_found", "endpoint not found");
    }
    const path = requestPath.slice(mountPath.length);
    if (path.startsWith("/api/")) return apiRequest(path, query, req, res, upstreamPort);
    if (path === RUN_DETAIL_PAGE) {
      if (runIdFromQuery(query) === null) {
        return deny(res, 400, "invalid_query_param", "one canonical run ID is required");
      }
      return send(res, 200, detail, { "Content-Type": "text/html; charset=utf-8" });
    }
    if (path.startsWith(`${RUN_DETAIL_PAGE}/`) || path.startsWith(`${RUN_DETAIL_PAGE}.`)) {
      return deny(res, 404, "not_found", "endpoint not found");
    }
    if (query !== undefined) return deny(res, 400, "invalid_query_param", "query is not allowed");
    if (path === "/") return send(res, 200, index, { "Content-Type": "text/html; charset=utf-8" });

    const asset = /^\/_next\/static\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+\.(js|css)$/.exec(path);
    if (asset && !path.split("/").some((part) => part === "." || part === "..")) {
      try {
        const body = await readFile(new URL(path.slice(1), root));
        const type = asset[1] === "js" ? "text/javascript" : "text/css";
        return send(res, 200, body, { "Content-Type": `${type}; charset=utf-8` });
      } catch (error) {
        if (error.code !== "ENOENT" && error.code !== "ENOTDIR") {
          return jsonError(res, 500, "asset_unavailable", "cannot read application asset");
        }
      }
    }
    return deny(res, 404, "not_found", "endpoint not found");
  };
}

export async function createReadViewer({ mounted = false } = {}) {
  const upstream = portFromEnv("HARNESS_READ_PORT", 8765, 1);
  const root = new URL(mounted ? "./out-mounted/" : "./out/", import.meta.url);
  const [index, detail] = await Promise.all([
    readFile(new URL("index.html", root)),
    readFile(new URL("runs/detail.html", root)),
  ]);
  return serve(index, detail, upstream, root, mounted ? MOUNT_PATH : "");
}

async function start() {
  const port = portFromEnv("HARNESS_UI_PORT", 4173, 0);
  const dispatch = await createReadViewer();
  const server = createServer({ headersTimeout: 10_000, requestTimeout: 10_000 }, dispatch);
  server.on("checkContinue", dispatch);
  server.on("checkExpectation", dispatch);
  server.on("upgrade", (_req, socket) => {
    auditDenial(400, "upgrade_not_allowed");
    socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  });
  server.on("connect", (_req, socket) => {
    auditDenial(405, "method_not_allowed");
    socket.end("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  });
  server.on("error", (error) => {
    console.error(`Read gateway: ${error.message}`);
    process.exitCode = 1;
  });
  function stop() {
    server.close();
    server.closeAllConnections();
  }
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  server.listen(port, HOST, () => console.log(`http://${hostHeader(server.address().port)}`));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    await start();
  } catch (error) {
    console.error(`Read gateway: ${error.message}`);
    process.exitCode = 1;
  }
}
