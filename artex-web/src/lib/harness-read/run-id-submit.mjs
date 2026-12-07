import { isRunId, runDetailHref } from "./run-routes.mjs";

/**
 * Submit handler of the run ID form. The UI serves `form-action 'none'` (server.mjs CSP), so a
 * native form submission is always cancelled and the detail page is opened by client navigation.
 * Returns "invalid" for a malformed ID (nothing opened), otherwise "opened".
 */
export function submitRunId(event, value, { onOpen, navigate }) {
  event.preventDefault();
  if (!isRunId(value)) return "invalid";
  if (onOpen) onOpen(value);
  else navigate(runDetailHref(value));
  return "opened";
}
