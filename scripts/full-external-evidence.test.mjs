import assert from "node:assert/strict";
import fs from "node:fs";
import { validateFullExternalEvidence } from "./full-external-evidence.mjs";

const data = JSON.parse(
  fs.readFileSync(new URL("../docs/full-external-100gib-evidence.json", import.meta.url), "utf8"),
);
validateFullExternalEvidence(data);
for (const mutate of [
  (d) => (d.status = "PASS"),
  (d) => (d.fullProductAcceptance = true),
  (d) => (d.implementationCommit = d.sourceTree),
  (d) => (d.sourceTree = d.readerCommit),
  (d) => (d.readerCommit = d.implementationCommit),
  (d) => (d.readerSHA256 = d.producerCompileSHA256),
  (d) => (d.combinedProofSHA256 = d.readerSummarySHA256),
  (d) => (d.observedAt = d.producerCompletedAt),
  (d) => d.sourceBytes--,
  (d) => d.replacementBytes--,
  (d) => d.retainedGenerationsPerTarget--,
  (d) => d.physicalLocalHolders--,
  (d) => d.producerResources.oomKilled++,
  (d) => delete d.measured.webdav,
  (d) => (d.measured.webdav = d.measured.s3),
  (d) => delete d.measured.s3.phases.patched,
  (d) => (d.measured.webdav.phases.base.seconds = 0),
  (d) => d.measured.s3.phases.base.peak--,
  (d) => d.measured.s3.phases.patched.parts++,
  (d) => d.measured.webdav.phases.base.partBytes--,
  (d) => (d.measured.webdav.phases.patched.putBytes = 128 * 1024 * 1024 + 1),
  (d) => (d.measured.s3.phases.base.putBytes = 1),
  (d) => d.measured.webdav.unchangedCatalogBytes--,
  (d) => d.measured.s3.unchangedDependencyBytes++,
  (d) => (d.measured.s3.adapterDownload.incomplete = true),
  (d) => d.measured.webdav.adapterDownload.getRequests--,
  (d) => d.measured.s3.adapterDownload.responseBytes--,
  (d) => d.measured.webdav.adapterDownload.putRequests++,
  (d) => d.measured.webdav.adapterDownload.moveRequests++,
  (d) => d.measured.s3.adapterDownload.objectRequestBytes++,
  (d) => {
    for (const target of Object.values(d.measured)) target.adapterDownload.putRequests++;
  },
  (d) => d.freshRestores.pop(),
  (d) => (d.freshRestores[0].group = "holder-1"),
  (d) => (d.freshRestores[3].phase = "unchanged"),
  (d) => (d.freshRestores[0].allocated = d.sourceBytes - 1),
  (d) => (d.freshRestores[1].attributesVerified = false),
  (d) => delete d.freshRestores[2].stages.oracle,
  (d) => (d.freshRestores[3].stages.restore.seconds = 0),
  (d) => {
    for (const row of d.freshRestores) {
      if (row.phase === "base") row.sha256 = d.freshRestores[0].sha256;
    }
  },
  (d) => {
    d.freshRestores[4].durableOutputProofSHA256 = d.freshRestores[5].durableOutputProofSHA256;
  },
  (d) => {
    d.freshRestores[6].stages.oracle.logSHA256 = d.freshRestores[2].stages.restore.logSHA256;
  },
  (d) => d.readerObserverRecovery.completedRemoteCasesReplayed++,
]) {
  const damaged = structuredClone(data);
  mutate(damaged);
  assert.throws(() => validateFullExternalEvidence(damaged), assert.AssertionError, String(mutate));
}
