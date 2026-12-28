import assert from "node:assert/strict";

const MiB = 1024 * 1024;
const protocols = ["s3", "webdav"];
const phases = ["base", "patched", "unchanged"];
const positive = (n) => Number.isSafeInteger(n) && n > 0;
const duration = (n) => Number.isFinite(n) && n > 0;

// Pin this historical run and the two source-ingress oracle outputs. A
// syntactically valid revision or agreement between two wrong copies is not enough.
const revision = {
  implementationCommit: "d94229181d1b5c982e81cd4aaf195555665b2dd7",
  sourceTree: "d9d4a2c5fdeeba9533ec56e267e8285eaae6077a",
  producerCompileSHA256: "2bda26bb6bceaa8f5a86a60a6f43fde0abca6087be4283af31fade1b7b9c7fa3",
  producerProofSHA256: "df45c8be2ad135178ceb582b6d158437a2d5d7fd48b6b064d223f40afc3e1118",
  readerCommit: "0ad4d17f51f7dfd334eae02eb9cfc3bc06bc72c6",
  readerSHA256: "dd15b70c98f59a020194b870f814a4d524720705d39fd89855576a78215fa540",
  readerSummarySHA256: "51d1fb76a718478d77c6c76876f3f64f4edb7b84f1f85dcfc03820600ab4a531",
  combinedProofSHA256: "54c933adc6cff919327605efd8702fea4a02baa6dbebc0da08d78bd18c3b2a2d",
};
const expectedBytes = {
  base: "0bca52c883beb0e89c0351fa91213bdd8d4c041e9430cea335e9e29767f779a1",
  patched: "70c6689c6d7703495930d5965678998b41cb30dba788efa1e6c4144ac5e00dfe",
};

function checkTarget(target, data) {
  assert.deepEqual(Object.keys(target.phases).sort(), phases);
  for (const phase of phases) {
    const row = target.phases[phase];
    assert(positive(row.parts) && positive(row.partBytes) && positive(row.putBytes));
    assert(row.parts <= row.partBytes && row.partBytes <= row.putBytes);
    assert(row.partBytes <= row.parts * data.producerProfile.maximumObjectBytes);
    assert(duration(row.seconds));
    // These counters were cumulative. Even the one-part unchanged phase
    // retained the earlier peak, without proving three concurrent authors.
    assert.equal(row.actors, data.uploadProcesses);
    assert.equal(row.peak, data.uploadProcesses);
  }
  const { base, patched, unchanged } = target.phases;
  assert(base.partBytes >= data.sourceBytes);
  assert(patched.partBytes >= data.replacementBytes);
  assert(patched.putBytes <= 128 * MiB);
  assert.equal(unchanged.parts, 1);
  assert.equal(target.unchangedDependencyBytes, 0);
  assert.equal(target.unchangedCatalogBytes, unchanged.partBytes);

  const read = target.adapterDownload;
  assert.equal(read.incomplete, false);
  assert.equal(read.getRequests, 29_121);
  assert.equal(read.requests, read.getRequests);
  assert.equal(read.responseBytes, 107_433_933_291);
  assert(positive(read.objectResponseBytes) && read.objectResponseBytes >= data.sourceBytes);
  assert(read.objectResponseBytes <= read.responseBytes);
  for (const key of [
    "putRequests",
    "moveRequests",
    "requestBytes",
    "objectRequestBytes",
    "repeatedRequestBytes",
    "stagingResponseBytes",
  ]) {
    assert.equal(read[key], 0);
  }
}

function checkRestores(data) {
  const required = new Set([
    "holder-0/patched",
    "holder-1/patched",
    "holder-2/patched",
    "s3/base",
    "s3/patched",
    "webdav/base",
    "webdav/patched",
  ]);
  const proofs = new Set();
  function record(hash) {
    assert.match(hash, /^(?!0{64}$)[a-f0-9]{64}$/);
    assert(!proofs.has(hash), "Reused restore or oracle proof");
    proofs.add(hash);
  }
  assert.equal(data.freshRestores.length, required.size);
  for (const row of data.freshRestores) {
    assert(typeof row.group === "string" && typeof row.phase === "string");
    assert(required.delete(`${row.group}/${row.phase}`), "Unexpected or duplicate restore");
    assert.equal(row.bytes, data.sourceBytes);
    assert(positive(row.allocated) && row.allocated >= row.bytes);
    assert.equal(row.sha256, expectedBytes[row.phase]);
    assert.equal(row.attributesVerified, true);
    record(row.durableOutputProofSHA256);
    assert.deepEqual(Object.keys(row.stages).sort(), ["oracle", "restore"]);
    for (const stage of Object.values(row.stages)) {
      assert(duration(stage.seconds) && positive(stage.peakBytes));
      assert(Number.isSafeInteger(stage.limitEvents) && stage.limitEvents >= 0);
      record(stage.logSHA256);
    }
  }
  assert.equal(required.size, 0);
}

export function validateFullExternalEvidence(data) {
  assert.equal(data.schemaVersion, 1);
  assert.equal(data.status, "PASS_PHYSICAL_100GIB_SYNTHETIC_EXTERNAL");
  assert.equal(data.fullProductAcceptance, false);
  for (const [key, value] of Object.entries(revision)) assert.equal(data[key], value, key);
  assert(Date.parse(data.producerCompletedAt) < Date.parse(data.observedAt));
  assert.equal(data.sourceBytes, 100 * 1024 * MiB);
  assert.equal(data.replacementBytes, 8 * MiB);
  assert.equal(data.retainedGenerationsPerTarget, phases.length);
  assert.equal(data.physicalLocalHolders, 3);
  assert.equal(data.uploadProcesses, 3);
  assert.equal(data.producerProfile.maximumObjectBytes, 8 * MiB);
  assert.equal(data.producerProfile.readbackMaxAgeSeconds, 86_400);
  assert.equal(data.producerResources.oom, 0);
  assert.equal(data.producerResources.oomKilled, 0);
  assert.equal(data.producerResources.swapBytes, 0);
  assert.equal(data.readerObserverRecovery.completedRemoteCasesReplayed, 0);
  assert.equal(data.readerObserverRecovery.failureAndPartialLogEvidenceRetained, true);

  assert.deepEqual(Object.keys(data.measured).sort(), protocols);
  const { s3, webdav } = data.measured;
  for (const protocol of protocols) checkTarget(data.measured[protocol], data);
  // The part bodies match, but the distinct base PUT totals bind this
  // receipt to both protocols and catch a copied or swapped target.
  assert.equal(s3.phases.base.putBytes, 107_432_123_681);
  assert.equal(webdav.phases.base.putBytes, 107_428_408_554);
  for (const phase of phases) {
    assert.equal(s3.phases[phase].parts, webdav.phases[phase].parts);
    assert.equal(s3.phases[phase].partBytes, webdav.phases[phase].partBytes);
  }
  assert.deepEqual(s3.adapterDownload, webdav.adapterDownload);
  checkRestores(data);
}
