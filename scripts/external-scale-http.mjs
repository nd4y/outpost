import { createHash } from "node:crypto";

const MiB = 2 ** 20;
const positive = (n) => Number.isSafeInteger(n) && n > 0;
const digest = (s) => typeof s === "string" && /^(?!0{64}$)[a-f0-9]{64}$/.test(s);
const counts = [
  "requests",
  "getRequests",
  "putRequests",
  "moveRequests",
  "requestBytes",
  "objectRequestBytes",
  "repeatedRequestBytes",
  "responseBytes",
  "objectResponseBytes",
  "stagingResponseBytes",
];

function check(ok) {
  if (!ok) throw new Error("Invalid external scale HTTP evidence");
}

// Go marshals these structs in declaration order. All admitted strings are
// ASCII tokens, so the round trip also rejects duplicate keys and escapes.
function decode(raw) {
  check(typeof raw === "string" && raw.length <= 64 * 1024);
  try {
    const value = JSON.parse(raw);
    check(JSON.stringify(value) === raw);
    return value;
  } catch {
    // Syntax errors can include the original input.
    throw new Error("Invalid external scale HTTP evidence");
  }
}

function fields(value, names) {
  check(value && typeof value === "object" && !Array.isArray(value));
  const keys = Object.keys(value);
  check(keys.length === names.length && names.every((name, i) => keys[i] === name));
}

function checkCounts(c, worker) {
  fields(c, [...counts, "incomplete"]);
  check(c.incomplete === false && counts.every((k) => Number.isSafeInteger(c[k]) && c[k] >= 0));
  // Both scale profiles use create-only PUT. Each participant reads at
  // least the completion marker, descriptor and one part of the catalog.
  check(
    c.getRequests >= 3 &&
      c.getRequests <= c.requests &&
      c.putRequests === c.requests - c.getRequests,
  );
  check(c.moveRequests === 0 && c.stagingResponseBytes === 0);
  check(c.objectRequestBytes <= c.requestBytes && c.repeatedRequestBytes <= c.requestBytes);
  check(c.objectResponseBytes > 0 && c.objectResponseBytes < c.responseBytes);
  if (worker) {
    // Both producer versions read the probe twice and the signed plan
    // binding at least once, in addition to the three catalog reads.
    check(c.getRequests >= 6);
    // Probe sends two 32-byte non-part bodies even on a reused target.
    check(c.putRequests >= 2 && c.requestBytes - c.objectRequestBytes >= 64);
  } else {
    check(c.putRequests === 0 && c.requestBytes === 0);
  }
}

function cacheRecord(value, phase, observedUnix) {
  check(value && typeof value === "object" && !Array.isArray(value));
  const names = ["records", "preserved", "oldest"];
  check(
    Object.keys(value).length === names.length && names.every((key) => Object.hasOwn(value, key)),
  );
  const { records, preserved, oldest } = value;
  check(positive(records) && records <= 32768 && oldest === observedUnix);
  check(Number.isSafeInteger(preserved) && preserved >= 0 && preserved <= records);
  if (phase === "base") check(preserved === 0);
  if (phase === "patched") check(preserved > 0 && preserved < records);
  if (phase === "unchanged") check(preserved === records);
  return { records, preserved, oldest };
}

export function validateExternalHTTP(input) {
  check(input && typeof input === "object");
  const { protocol, phase, generation, readbackAge, putBytes, workers, parent, caches } = input;
  check(["s3", "webdav"].includes(protocol) && ["base", "patched", "unchanged"].includes(phase));
  check(digest(generation) && positive(putBytes) && [0, 3600, 86400].includes(readbackAge));
  check(Array.isArray(workers) && workers.length === 3);
  check(Array.isArray(caches) && caches.length === (readbackAge ? 3 : 0));
  const operation = createHash("sha256")
    .update(protocol + "/" + phase + "/" + generation)
    .digest("hex");
  const parsed = [];
  const executors = [];
  const evidence = [];
  let target;
  let sent = 0;
  for (let i = 0; i < 3; i++) {
    const row = decode(workers[i]);
    fields(row, ["result", "http"]);
    fields(row.result, ["Receipt", "CleanupPending"]);
    const r = row.result.Receipt;
    fields(r, [
      "targetProfile",
      "generation",
      "operationId",
      "executor",
      "verification",
      "observedUnix",
    ]);
    check(
      row.result.CleanupPending === false &&
        r.generation === generation &&
        r.operationId === operation,
    );
    check(digest(r.targetProfile) && digest(r.executor) && positive(r.observedUnix));
    if (i === 0) target = r.targetProfile;
    check(r.targetProfile === target && !executors.includes(r.executor));
    executors.push(r.executor);

    // A resumed hash window can reuse a prefix even within the base phase.
    // The enclosing run, not the clock of the log reader, bounds timestamps.
    if (readbackAge) {
      check(
        r.verification === "cached-target-readback" ||
          (phase === "base" && r.verification === "full-target-readback"),
      );
      const item = cacheRecord(caches[i], phase, r.observedUnix);
      // The three workers verify the same immutable dependency set. Their
      // observation times can differ, but the overlap with its parent cannot.
      check(
        i === 0 ||
          (item.records === evidence[0].records && item.preserved === evidence[0].preserved),
      );
      evidence.push(item);
    } else {
      check(r.verification === "full-target-readback");
    }
    checkCounts(row.http, true);
    if (phase === "base") check(row.http.objectRequestBytes > 0);
    sent += row.http.requestBytes;
    parsed.push(row);
  }
  // HTTP meters include attempts that the target never finished reading.
  // Repeated bytes can reach it again. Even unchanged publishes a new catalog.
  check(
    Number.isSafeInteger(sent) &&
      putBytes <= sent &&
      parsed.some((row) => row.http.objectRequestBytes > 0),
  );
  const parentCounts = decode(parent);
  checkCounts(parentCounts, false);
  return { target, executors, workers: parsed, parent: parentCounts, caches: evidence };
}

export function validateExternalDownload(raw, sourceBytes) {
  check(sourceBytes === 128 * MiB || sourceBytes === 100 * 1024 * MiB);
  const c = decode(raw);
  checkCounts(c, false);
  // One fresh holder receives all three catalogs. Retained objects need
  // only one fetch, so three complete source-sized transfers are not required.
  check(c.getRequests >= 3 * 3 + Math.ceil(sourceBytes / (8 * MiB)));
  check(c.objectResponseBytes >= sourceBytes);
  return c;
}
