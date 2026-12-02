import assert from "node:assert/strict";
import test from "node:test";

import {
  allowedHostFromUrl,
  defaultScanObjective,
  normalizeTargetUrl,
  selectedScanProfiles,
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
