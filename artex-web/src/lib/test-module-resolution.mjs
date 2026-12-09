import * as moduleApi from "node:module";

// Node 22.14 supports asynchronous hooks but not registerHooks (added in 22.15).
const loader = `
let replacements;
export function initialize(data) { replacements = data; }
export async function resolve(specifier, context, nextResolve) {
  return nextResolve(replacements[specifier] ?? specifier, context);
}
`;

export function registerTestResolution(replacements) {
  if (typeof moduleApi.registerHooks === "function") {
    return moduleApi.registerHooks({
      resolve(specifier, context, nextResolve) {
        return nextResolve(replacements[specifier] ?? specifier, context);
      },
    });
  }
  moduleApi.register(`data:text/javascript,${encodeURIComponent(loader)}`, import.meta.url, {
    data: replacements,
  });
  // Async hooks have no deregister API; each test file runs in its own Node process.
  return { deregister: () => undefined };
}
