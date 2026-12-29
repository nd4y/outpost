import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { validateExternalDownload, validateExternalHTTP } from "./external-scale-http.mjs";

const error = { name: "Error", message: "Invalid external scale HTTP evidence" };
const MiB = 2 ** 20;
const target = "a".repeat(64);
const executors = ["1", "2", "3"].map((char) => char.repeat(64));
const full = "full-target-readback";
const cached = "cached-target-readback";

function meter(worker) {
  return {
    requests: worker ? 100 : 3,
    getRequests: worker ? 80 : 3,
    putRequests: worker ? 20 : 0,
    moveRequests: 0,
    requestBytes: worker ? 1024 : 0,
    objectRequestBytes: worker ? 750 : 0,
    repeatedRequestBytes: worker ? 100 : 0,
    responseBytes: 8192,
    objectResponseBytes: 4096,
    stagingResponseBytes: 0,
    incomplete: false,
  };
}

function fixture(phase = "patched", readbackAge = 3600, protocol = "s3") {
  const generation = { base: "b", patched: "c", unchanged: "d" }[phase].repeat(64);
  const operationId = createHash("sha256")
    .update([protocol, phase, generation].join("/"))
    .digest("hex");
  const verification = readbackAge && phase !== "base" ? cached : full;
  const workers = executors.map((executor, i) => {
    const Receipt = {
      targetProfile: target,
      generation,
      operationId,
      executor,
      verification,
      observedUnix: 1_700_000_000 + i,
    };
    return JSON.stringify({ result: { Receipt, CleanupPending: false }, http: meter(true) });
  });
  const preserved = { base: 0, patched: 18, unchanged: 20 }[phase];
  const caches = readbackAge
    ? executors.map((_, i) => ({ records: 20, preserved, oldest: 1_700_000_000 + i }))
    : [];
  return {
    protocol,
    phase,
    generation,
    readbackAge,
    putBytes: 3000,
    workers,
    parent: JSON.stringify(meter(false)),
    caches,
  };
}

function edit(input, change, i = 0) {
  const row = JSON.parse(input.workers[i]);
  change(row);
  input.workers[i] = JSON.stringify(row);
}

// The received total can include retries and can fall short of all sent bytes.
for (const protocol of ["s3", "webdav"]) {
  for (const phase of ["base", "patched", "unchanged"]) {
    for (const age of [0, 3600, 86400]) {
      const input = fixture(phase, age, protocol);
      assert.deepEqual(validateExternalHTTP(input), {
        target,
        executors,
        workers: input.workers.map((s) => JSON.parse(s)),
        parent: meter(false),
        caches: input.caches,
      });
    }
  }
}

const resumed = fixture("base");
resumed.putBytes = 3072;
edit(resumed, (row) => (row.result.Receipt.verification = cached));
assert.equal(validateExternalHTTP(resumed).workers[0].result.Receipt.verification, cached);
const reused = fixture("unchanged");
// A cached non-writer can finish with just its probe PUTs. Keep the
// three catalog reads separate from the probe and plan binding.
reused.putBytes = 2 * 1024 + 64;
edit(reused, (row) =>
  Object.assign(row.http, {
    requests: 8,
    getRequests: 6,
    putRequests: 2,
    requestBytes: 64,
    objectRequestBytes: 0,
    repeatedRequestBytes: 0,
  }),
);
assert.equal(validateExternalHTTP(reused).workers[0].http.objectRequestBytes, 0);
edit(reused, (row) => Object.assign(row.http, { requests: 7, getRequests: 5 }));
assert.throws(() => validateExternalHTTP(reused), error);

function reject(change, phase, age) {
  const input = fixture(phase, age);
  change(input);
  assert.throws(() => validateExternalHTTP(input), error);
}

for (const field of [
  { protocol: "webdav" },
  { phase: "unknown" },
  { generation: "e".repeat(64) },
  { readbackAge: 1 },
  { putBytes: 0 },
  { putBytes: 3073 },
  { putBytes: 1.5 },
  { caches: [] },
  { parent: JSON.stringify(meter(true)) },
]) {
  reject((input) => Object.assign(input, field));
}
reject((input) => input.workers.pop());
reject((input) => delete input.workers[1]);
reject((input) => input.caches.push(input.caches[0]));
reject((input) => (input.caches = fixture().caches), "base", 0);
reject((input) => (input.workers[1] = "private invalid JSON"));
reject((input) => (input.workers[0] += "\n"));
reject(
  (input) => (input.parent = input.parent.replace('"requests":3', '"requests":0,"requests":3')),
);
reject(
  (input) => (input.workers[1] = input.workers[1].replace('"requests":100', '"requests":1e2')),
);
reject((input) => (input.workers[2] = input.workers[2].replace('"http":', '"extra":null,"http":')));
reject(
  (input) =>
    (input.parent = input.parent.replace(
      '"requests":3,"getRequests":3',
      '"getRequests":3,"requests":3',
    )),
);
reject((input) => edit(input, (row) => (row.result.CleanupPending = true)));
reject((input) => edit(input, (row) => (row.result.Receipt.verification = cached)), "unchanged", 0);
reject((input) => edit(input, (row) => (row.http.objectRequestBytes = 0)), "base");
reject(
  (input) =>
    executors.forEach((_, i) => edit(input, (row) => (row.http.objectRequestBytes = 0), i)),
  "unchanged",
);

for (const field of [
  { targetProfile: "0".repeat(64) },
  { targetProfile: "b".repeat(64) },
  { generation: "d".repeat(64) },
  { operationId: "e".repeat(64) },
  { executor: executors[1] },
  { executor: "A".repeat(64) },
  { verification: full },
  { observedUnix: 0 },
  { observedUnix: 1_700_000_001 },
  { extra: false },
]) {
  reject((input) => edit(input, (row) => Object.assign(row.result.Receipt, field)));
}
for (const field of [
  { incomplete: true },
  { getRequests: 79 },
  { moveRequests: 1 },
  { requests: 81, putRequests: 1 },
  { requestBytes: Number.MAX_SAFE_INTEGER },
  { objectRequestBytes: 961 },
  { repeatedRequestBytes: 1025 },
  { stagingResponseBytes: 1 },
  { objectResponseBytes: 8193 },
  { responseBytes: 4096 },
  { putRequests: "20" },
  { requestBytes: 1024.5 },
  { repeatedRequestBytes: -1 },
]) {
  reject((input) => edit(input, (row) => Object.assign(row.http, field)));
}
for (const [phase, field] of [
  ["base", { preserved: 1 }],
  ["patched", { preserved: 0 }],
  ["patched", { preserved: 17 }],
  ["patched", { preserved: 20 }],
  ["patched", { preserved: true }],
  ["patched", { records: 21 }],
  ["patched", { oldest: 1_700_000_001 }],
  ["patched", { extra: false }],
  ["unchanged", { preserved: 19 }],
]) {
  reject((input) => Object.assign(input.caches[0], field), phase);
}

for (const bytes of [128 * MiB, 100 * 1024 * MiB]) {
  const n = bytes === 128 * MiB ? 64 : 29121;
  const valid = {
    ...meter(false),
    requests: n,
    getRequests: n,
    objectResponseBytes: bytes + 4096,
    responseBytes: bytes + 8192,
  };
  assert.deepEqual(validateExternalDownload(JSON.stringify(valid), bytes), valid);
  for (const field of [
    { requests: 9, getRequests: 9 },
    { requests: n + 1, putRequests: 1 },
    { requestBytes: 1 },
    { objectResponseBytes: bytes - 1 },
    { responseBytes: bytes + 4096 },
    { incomplete: true },
    { extra: "private" },
  ]) {
    assert.throws(
      () => validateExternalDownload(JSON.stringify({ ...valid, ...field }), bytes),
      error,
    );
  }
  assert.throws(() => validateExternalDownload(JSON.stringify(valid), bytes - 1), error);
  assert.throws(() => validateExternalDownload("private invalid JSON", bytes), error);
}
