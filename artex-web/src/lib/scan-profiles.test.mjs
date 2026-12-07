import assert from "node:assert/strict";
import test from "node:test";

import {
  allowedHostFromUrl,
  buildWorkerScopeFields,
  defaultScanObjective,
  effectiveWorkerProfiles,
  initialScanCheckboxes,
  keptPlannerGuidance,
  normalizeTargetUrl,
  selectedScanProfiles,
  workerProfileLabel,
  resolvedWorkerProfiles,
  workerScopeOf,
  xssCredentialsAvailable,
} from "./scan-profiles.ts";

test("legacy jobs default to all scan profiles", () => {
  assert.deepEqual(selectedScanProfiles(undefined), [
    "xss_proof", "sqli_proof", "bola_idor", "file_download_proof",
  ]);
});

test("explicit selection retains only known profiles in display order", () => {
  assert.deepEqual(selectedScanProfiles(["file_download_proof", "xss_proof", "unknown"]), [
    "xss_proof", "file_download_proof",
  ]);
  assert.deepEqual(selectedScanProfiles([]), []);
});

test("target host is inferred from an HTTP URL", () => {
  assert.equal(allowedHostFromUrl("https://bank.ctype.cloud:61480/rhksflwk/login"), "bank.ctype.cloud:61480");
  assert.equal(allowedHostFromUrl("javascript:alert(1)"), null);
  assert.equal(normalizeTargetUrl("https://bank.ctype.cloud/#/"), "https://bank.ctype.cloud/");
  assert.equal(normalizeTargetUrl("https://bank.ctype.cloud/?keyword=test"), null);
});

test("default objective follows the selected profile set", () => {
  assert.match(defaultScanObjective(["xss_proof"]), /XSS/);
  assert.doesNotMatch(defaultScanObjective(["xss_proof"]), /SQLi/);
});

// Fixtures of reports/ui-config-compatibility-audit.md P1 (explicit profile scope).
const ALL_FOUR = ["xss_proof", "sqli_proof", "bola_idor", "file_download_proof"];
const SCOPES = {
  omitted: undefined,
  generalOnly: ["general"],
  generalSpecialist: ["general", "bola_idor"],
  generalDocument: ["general", "document_summary"],
};

test("only an omitted worker_profiles is unrestricted; explicit lists keep their actual IDs", () => {
  assert.deepEqual(workerScopeOf(SCOPES.omitted), { kind: "unrestricted" });
  assert.deepEqual(workerScopeOf(null), { kind: "unrestricted" });
  assert.deepEqual(workerScopeOf(SCOPES.generalOnly), { kind: "explicit", ids: ["general"] });
  assert.deepEqual(workerScopeOf(SCOPES.generalSpecialist), { kind: "explicit", ids: ["general", "bola_idor"] });
  assert.deepEqual(workerScopeOf(SCOPES.generalDocument), {
    kind: "explicit", ids: ["general", "document_summary"],
  });
  // A non-checkbox specialist without general is explicit too, never folded into the scan picker.
  assert.deepEqual(workerScopeOf(["sqli_proof", "sqli_exposure"]), {
    kind: "explicit", ids: ["sqli_proof", "sqli_exposure"],
  });
  assert.deepEqual(workerScopeOf([]), { kind: "explicit", ids: [] });
  assert.deepEqual(workerScopeOf(["file_download_proof", "xss_proof"]), {
    kind: "scan", ids: ["xss_proof", "file_download_proof"],
  });
});

test("XSS account input follows the declared worker profile scope", () => {
  assert.equal(xssCredentialsAvailable(undefined), true);
  assert.equal(xssCredentialsAvailable(["xss_proof"]), true);
  assert.equal(xssCredentialsAvailable(["general", "xss_proof"]), true);
  assert.equal(xssCredentialsAvailable([]), false);
  assert.equal(xssCredentialsAvailable(["general"]), false);
  assert.equal(xssCredentialsAvailable(["sqli_proof"]), false);
});

test("detail and sheet labels show the declared ID for non-checkbox profiles", () => {
  assert.equal(workerProfileLabel("xss_proof"), "XSS");
  assert.equal(workerProfileLabel("general"), "general");
  assert.equal(workerProfileLabel("document_summary"), "document_summary");
});

test("the sheet opens with all four boxes only for an omitted scope", () => {
  assert.deepEqual(initialScanCheckboxes(workerScopeOf(undefined)), ALL_FOUR);
  assert.deepEqual(initialScanCheckboxes(workerScopeOf(["xss_proof"])), ["xss_proof"]);
  assert.deepEqual(initialScanCheckboxes(workerScopeOf(["general"])), []);
  assert.deepEqual(initialScanCheckboxes(workerScopeOf(["general", "bola_idor"])), ["bola_idor"]);
});

test("an edit never sends a scope it cannot represent, so an unrelated save cannot broaden it", () => {
  for (const stored of [SCOPES.generalOnly, SCOPES.generalSpecialist, SCOPES.generalDocument]) {
    // Even a touched checkbox state is not sent for an explicit list (the control is hidden).
    for (const touched of [false, true]) {
      const fields = buildWorkerScopeFields({ isEdit: true, stored, selected: ALL_FOUR, touched });
      assert.deepEqual(fields, {});
      assert.deepEqual(effectiveWorkerProfiles(fields, true, stored), stored);
    }
  }
  const untouched = buildWorkerScopeFields({ isEdit: true, stored: undefined, selected: ALL_FOUR, touched: false });
  assert.deepEqual(untouched, {});
  assert.equal(effectiveWorkerProfiles(untouched, true, undefined), undefined);
  assert.deepEqual(
    buildWorkerScopeFields({ isEdit: true, stored: undefined, selected: ["xss_proof"], touched: true }),
    { worker_profiles: ["xss_proof"] },
  );
  assert.deepEqual(
    buildWorkerScopeFields({ isEdit: true, stored: ["sqli_proof"], selected: ["sqli_proof", "xss_proof"], touched: true }),
    { worker_profiles: ["sqli_proof", "xss_proof"] },
  );
  assert.deepEqual(
    buildWorkerScopeFields({ isEdit: false, stored: undefined, selected: ALL_FOUR, touched: false }),
    { worker_profiles: ALL_FOUR },
  );
});

test("general alone no longer keeps specialist planner guidance", () => {
  assert.equal(keptPlannerGuidance(["file_download"], ["general"]), undefined);
  assert.deepEqual(keptPlannerGuidance(["file_download"], ["general", "file_download_proof"]), ["file_download"]);
  assert.deepEqual(keptPlannerGuidance(["sqli", "xss"], ["general", "sqli_proof"]), ["sqli"]);
  assert.deepEqual(keptPlannerGuidance(["bola"], undefined), ["bola"]);
  assert.equal(keptPlannerGuidance(undefined, ["general"]), undefined);
});

test("group:<id> selectors are an explicit scope resolved through the server's leaf list", () => {
  const declared = ["group:machine_oracle", "sqli_proof", "general"];
  const resolved = ["file_download_proof", "pentest_oracle", "sqli_proof", "general"];
  assert.equal(workerScopeOf(declared).kind, "explicit");
  assert.deepEqual(resolvedWorkerProfiles(declared, resolved), resolved);
  // Without the companion a group list resolves to nothing rather than to its raw selectors.
  assert.deepEqual(resolvedWorkerProfiles(declared, undefined), []);
  assert.deepEqual(resolvedWorkerProfiles(["general"], undefined), ["general"]);
  assert.equal(resolvedWorkerProfiles(undefined, resolved), undefined);
  // An edit keeps the stored list (no field sent) and judges guidance on the resolved leaves.
  const fields = buildWorkerScopeFields({ isEdit: true, stored: declared, selected: [], touched: false });
  assert.deepEqual(fields, {});
  assert.deepEqual(effectiveWorkerProfiles(fields, true, declared, resolved), resolved);
  assert.deepEqual(keptPlannerGuidance(["sqli", "bola"], effectiveWorkerProfiles(fields, true, declared, resolved)), ["sqli"]);
});
