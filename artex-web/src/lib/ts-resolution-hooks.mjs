import * as moduleApi from "node:module";

// Node 22.14 supports asynchronous hooks but not registerHooks (added in 22.15).
const loader = `
let replacements;
export function initialize(data) { replacements = data; }
export async function resolve(specifier, context, nextResolve) {
  return nextResolve(Object.hasOwn(replacements, specifier) ? replacements[specifier] : specifier, context);
}
`;

export function registerTestResolution(replacements) {
  if (typeof moduleApi.registerHooks === "function") {
    return moduleApi.registerHooks({
      resolve(specifier, context, nextResolve) {
        return nextResolve(
          Object.hasOwn(replacements, specifier) ? replacements[specifier] : specifier,
          context,
        );
      },
    });
  }
  moduleApi.register(`data:text/javascript,${encodeURIComponent(loader)}`, import.meta.url, {
    data: replacements,
  });
  // Async hooks have no deregister API: a later call replaces the map in the loader thread, and
  // the hook stays installed for the life of the process (node --test runs each file in its
  // own). This fallback can be removed once the minimum supported Node is >= 22.15.
  return { deregister: () => undefined };
}
