import assert from "node:assert/strict";
import fs from "node:fs";
import { validateAssignmentEvidence } from "./g3-assignment-evidence.mjs";

const data = JSON.parse(
  fs.readFileSync(new URL("../docs/g3-assignment-evidence.json", import.meta.url), "utf8"),
);
validateAssignmentEvidence(data);
for (const mutate of [
  (d) => (d.fullAcceptance = true),
  (d) => (d.independentInfrastructure = true),
  (d) => (d.throughput.results.balanced.profile150ms.webdav.speedup = 4),
  (d) => d.throughput.results.legacy.profile150ms.s3.three.bytes[0]++,
  (d) => delete d.throughput.results.balanced.control40ms.s3,
  (d) => {
    const times = d.throughput.results.legacy.profile150ms.webdav.three.activeNS;
    times[2] += times[3];
    times[3] = 0;
  },
  (d) => (d.throughput.results.legacy.profile150ms = d.throughput.results.legacy.control40ms),
  (d) => (d.sigkill.results.weighted.s3.completionMarkerPublishedNS = 1),
  (d) => d.sigkill.results.balanced.webdav.exitSuccessNS.pop(),
  (d) => (d.sigkill.results.legacy.s3.exitSuccessNS[0] = 10_000_000_001),
]) {
  const damaged = structuredClone(data);
  mutate(damaged);
  assert.throws(() => validateAssignmentEvidence(damaged));
}
