import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { validateExternalScaleReaders } from "./external-scale-readers.mjs";

const hash = (value) => createHash("sha256").update(value).digest("hex");
const targets = [
  "holder-0/unchanged",
  "s3/base",
  "webdav/patched",
  "holder-2/unchanged",
  "webdav/base",
  "holder-1/unchanged",
  "s3/patched",
];

function stage(name, peakBytes) {
  return {
    logSHA256: hash(name),
    peakBytes,
    limitBytes: 788529152,
    oom: 0,
    oomKill: 0,
    swapBytes: 0,
    durationMS: 1,
  };
}

// A holder reads generation 3, but its byte oracle must use the patched file.
for (const sourceBytes of [134217728, 107374182400]) {
  const identity = {
    sourceBytes,
    transcriptSHA256: hash("transcript"),
    readerCommit: "ab".repeat(20),
    readerSHA256: hash("reader"),
    oracleSHA256: hash("oracle"),
  };
  const expected = {
    ...identity,
    generations: { base: hash("g1"), patched: hash("g2"), unchanged: hash("g3") },
    hashes: { base: hash("original"), patched: hash("edited") },
  };
  const runs = targets.map((target, i) => {
    const phase = target.split("/")[1];
    const oraclePhase = phase === "base" ? "base" : "patched";
    return {
      target,
      generation: expected.generations[phase],
      oraclePhase,
      sha256: expected.hashes[oraclePhase],
      bytes: sourceBytes,
      allocated: sourceBytes + i * 4096,
      attributesVerified: true,
      hardlinksVerified: true,
      readbackSHA256: hash(target),
      restore: stage(target + "/restore", i === 4 ? 788529152 : 1000),
      oracle: stage(target + "/oracle", i === 2 && sourceBytes > 134217728 ? 805306368 : 2000),
    };
  });
  const report = { ...identity, network: "none", runs };
  assert.deepEqual(validateExternalScaleReaders(expected, report), {
    transcriptSHA256: identity.transcriptSHA256,
    sourceBytes,
    consumers: 7,
    peakBytes: sourceBytes === 134217728 ? 788529152 : 805306368,
    wholeAcceptance: false,
  });

  function reject(change) {
    const e = structuredClone(expected);
    const r = structuredClone(report);
    change(e, r, r.runs[0], r.runs[1]);
    assert.throws(() => validateExternalScaleReaders(e, r), {
      name: "Error",
      message: "invalid external scale reader evidence",
    });
  }

  for (const field of Object.keys(identity)) {
    reject((e, r) => {
      r[field] =
        field === "sourceBytes" ? sourceBytes + 1 : hash("other").slice(0, r[field].length);
    });
  }
  for (const change of [
    (e) => (e.extra = true),
    (e) => (e.generations.other = hash("fourth")),
    (e) => (e.hashes.unchanged = e.hashes.patched),
    (e, r) => (r.wholeAcceptance = true),
    (e, r) => (r.network = "bridge"),
    (e, r) => (e.readerCommit = r.readerCommit = "0".repeat(40)),
    (e, r) => (e.readerCommit = r.readerCommit = "AB".repeat(20)),
    (e, r) => (e.transcriptSHA256 = r.transcriptSHA256 = "0".repeat(64)),
    (e, r) => (e.readerSHA256 = r.readerSHA256 = e.oracleSHA256),
    (e, r) => {
      e.sourceBytes = r.sourceBytes = 16777216;
      for (const row of r.runs) row.allocated = row.bytes = e.sourceBytes;
    },
    (e, r) => {
      e.generations.unchanged = e.generations.patched;
      for (const row of r.runs) {
        if (row.target.startsWith("holder-")) row.generation = e.generations.unchanged;
      }
    },
    (e, r) => {
      e.hashes.base = e.hashes.patched;
      for (const row of r.runs) row.sha256 = e.hashes.base;
    },
    (e, r) => r.runs.pop(),
    (e, r, h) => r.runs.push(h),
    (e, r, h) => (h.extra = false),
    (e, r, h) => (h.target = "holder-2/unchanged"),
    (e, r, h) => (h.target = "holder-0/patched"),
    (e, r, h) => (h.generation = e.generations.patched),
    (e, r, h) => (h.oraclePhase = "unchanged"),
    (e, r, h) => (h.sha256 = e.hashes.base),
    (e, r, h, s) => (s.generation = e.generations.unchanged),
    (e, r, h, s) => (s.oraclePhase = "patched"),
    (e, r, h, s) => (s.sha256 = e.hashes.patched),
    (e, r, h) => h.bytes--,
    (e, r, h) => h.allocated--,
    (e, r, h) => (h.allocated = Number.MAX_SAFE_INTEGER + 1),
    (e, r, h) => (h.attributesVerified = false),
    (e, r, h) => (h.hardlinksVerified = 1),
    (e, r, h) => delete h.readbackSHA256,
    (e, r, h) => (h.readbackSHA256 = "F".repeat(64)),
    (e, r, h) => (h.readbackSHA256 = "0".repeat(64)),
    (e, r, h) => (h.oracle.logSHA256 = h.restore.logSHA256),
    (e, r, h, s) => (s.readbackSHA256 = h.oracle.logSHA256),
    (e, r, h, s) => (s.restore.logSHA256 = h.readbackSHA256),
    (e, r, h, s) => (s.readbackSHA256 = h.readbackSHA256),
  ]) {
    reject(change);
  }
  for (const digest of [
    identity.transcriptSHA256,
    identity.readerSHA256,
    identity.oracleSHA256,
    ...Object.values(expected.generations),
    ...Object.values(expected.hashes),
  ]) {
    reject((e, r, h) => (h.readbackSHA256 = digest));
    reject((e, r, h) => (h.oracle.logSHA256 = digest));
  }
  for (const key of ["restore", "oracle"]) {
    reject((e, r, h) => delete h[key]);
    for (const invalid of [
      { extra: true },
      { logSHA256: "a".repeat(63) },
      { peakBytes: 0 },
      { peakBytes: 805306369 },
      { peakBytes: 1.5 },
      { limitBytes: 805306368 },
      { oom: 1 },
      { oomKill: 1 },
      { swapBytes: 1 },
      { durationMS: 0 },
      { durationMS: 1.5 },
    ]) {
      reject((e, r, h) => Object.assign(h[key], invalid));
    }
  }
}
