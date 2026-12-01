export function allowHmrUpgrade(req, dev, allowedHost, nextListenerReady) {
  const { host, origin } = req.headersDistinct;
  return (
    dev === true &&
    nextListenerReady &&
    host?.length === 1 &&
    host[0] === allowedHost &&
    (origin === undefined || (origin.length === 1 && origin[0] === `http://${allowedHost}`)) &&
    req.url?.split("?", 1)[0] === "/_next/hmr"
  );
}
