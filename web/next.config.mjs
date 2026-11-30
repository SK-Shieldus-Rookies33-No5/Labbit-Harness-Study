const mounted = process.env.npm_lifecycle_event === "build:mounted"
  || process.env.HARNESS_VIEWER_MOUNTED === "1";

export default {
  output: "export",
  env: { NEXT_PUBLIC_HARNESS_VIEWER_BASE: mounted ? "/harness-viewer" : "" },
  ...(mounted && {
    basePath: "/harness-viewer",
    distDir: "out-mounted",
  }),
};
