import assert from "node:assert/strict";
import { validateExternalWriters } from "./external-scale-writers.mjs";

const base = {
  protocol: "s3",
  phase: "base",
  sourceBytes: 134217728,
  capture:
    "EXTERNAL_SCALE_CAPTURE protocol=s3 phase=base source-bytes=134217728 received-put-body-bytes=151778000 part-body-bytes=151777216 parts=18 actors=3 peak=3 seconds=1.000000",
  writers:
    "successful part writes phase=s3-base per-worker-parts=[6 6 6] per-worker-bytes=[45000000 45000000 45000000] active-0-ns=200000000 active-1-ns=100000000 active-2-ns=200000000 active-3-ns=500000500",
  unchanged: null,
};
// Repeated bodies can exceed 18 times the part cap. The three workers wrote
// only 135,000,000 bytes. Rounding the overall phase can lose 500 ns.
assert.deepEqual(validateExternalWriters(base), {
  putBytes: 151778000,
  partBytes: 151777216,
  parts: 18,
  actors: 3,
  peak: 3,
  seconds: 1,
  workerParts: [6, 6, 6],
  workerBytes: [45000000, 45000000, 45000000],
  activeNS: [200000000, 100000000, 200000000, 500000500],
  catalogBytes: null,
  dependencyBytes: null,
});

const patch = {
  protocol: "webdav",
  phase: "patched",
  sourceBytes: 107374182400,
  capture:
    "EXTERNAL_SCALE_CAPTURE protocol=webdav phase=patched source-bytes=107374182400 received-put-body-bytes=134217728 part-body-bytes=8388708 parts=3 actors=2 peak=1 seconds=2.500001",
  writers:
    "successful part writes phase=webdav-patched per-worker-parts=[1 0 1] per-worker-bytes=[4194304 0 4194304] active-0-ns=123456789 active-1-ns=1000000000 active-2-ns=0 active-3-ns=0",
  unchanged: null,
};
// Two successful writers need not overlap. A third attempted key adds bytes
// to the endpoint counters without adding a successful interval.
assert.equal(validateExternalWriters(patch).peak, 1);

const same = {
  protocol: "webdav",
  phase: "unchanged",
  sourceBytes: 107374182400,
  capture:
    "EXTERNAL_SCALE_CAPTURE protocol=webdav phase=unchanged source-bytes=107374182400 received-put-body-bytes=12583000 part-body-bytes=12582912 parts=1 actors=1 peak=1 seconds=100.123456",
  writers:
    "successful part writes phase=webdav-unchanged per-worker-parts=[0 1 0] per-worker-bytes=[0 4194304 0] active-0-ns=90000000000 active-1-ns=10000000 active-2-ns=0 active-3-ns=0",
  unchanged:
    "EXTERNAL_SCALE_UNCHANGED_PARTS protocol=webdav catalog-body-bytes=12582912 dependency-body-bytes=0 total-part-body-bytes=12582912",
};
assert.deepEqual(validateExternalWriters(same), {
  putBytes: 12583000,
  partBytes: 12582912,
  parts: 1,
  actors: 1,
  peak: 1,
  seconds: 100.123456,
  workerParts: [0, 1, 0],
  workerBytes: [0, 4194304, 0],
  activeNS: [90000000000, 10000000, 0, 0],
  catalogBytes: 12582912,
  dependencyBytes: 0,
});

const metadata = {
  ...same,
  capture: same.capture.replace("12582912 parts=1 actors=1", "4259840 parts=2 actors=2"),
  writers: same.writers
    .replace("[0 1 0]", "[1 1 0]")
    .replace("[0 4194304 0]", "[65536 4194304 0]")
    .replace("active-1-ns=10000000", "active-1-ns=20000000"),
  unchanged:
    "EXTERNAL_SCALE_UNCHANGED_PARTS protocol=webdav catalog-body-bytes=4194304 dependency-body-bytes=65536 total-part-body-bytes=4259840",
};
assert.equal(validateExternalWriters(metadata).dependencyBytes, 65536);

function reject(row, changes) {
  assert.throws(() => validateExternalWriters({ ...row, ...changes }), {
    message: "Invalid external scale writer evidence",
  });
}

reject(base, { protocol: "webdav" });
reject(base, { phase: "patched" });
reject(base, { sourceBytes: 107374182400 });
reject(base, { sourceBytes: 42, capture: base.capture.replace("134217728", "42") });
reject(base, { capture: "untrusted " + base.capture });
reject(base, { capture: base.capture + "\n" + base.capture });
reject(base, { capture: base.capture.replace("151778000", "9007199254740992") });
reject(base, { capture: base.capture.replace("151778000", "151777215") });
reject(base, { capture: base.capture.replace("151777216", "134999999") });
reject(base, { capture: base.capture.replace("parts=18", "parts=17") });
reject(base, { capture: base.capture.replace("1.000000", "1.0") });
reject(base, { writers: base.writers.replace("500000500", "500000501") });
reject(base, { writers: base.writers.replace("500000500", "-1") });
reject(base, { writers: base.writers.replace("s3-base", "s3-patched") });
reject(base, { writers: base.writers.replace("[6 6 6]", "[6 6]") });
reject(base, { writers: base.writers.replace("[6 6 6]", "[5 6 6]") });
reject(base, { writers: base.writers.replace("45000000", "44000000") });
reject(base, {
  capture: base.capture.replace("peak=3", "peak=2"),
  writers: base.writers.replace("500000500", "0"),
});
reject(base, { unchanged: same.unchanged });

reject(patch, { capture: patch.capture.replace("134217728", "134217729") });
reject(patch, { capture: patch.capture.replace("8388708", "8388608") });
reject(patch, { capture: patch.capture.replace("peak=1", "peak=2") });
reject(patch, { writers: patch.writers.replace("4194304", "4194303") });
reject(patch, { writers: patch.writers.replace("4194304 0", "4194304 1") });
reject(patch, { writers: patch.writers.replace("4194304 0", "0 4194304") });
reject(patch, { writers: patch.writers.replace("active-2-ns=0", "active-2-ns=1") });
reject(patch, { writers: patch.writers.replace("active-1-ns=1000000000", "active-1-ns=1") });
reject(patch, { writers: patch.writers.replace("webdav-patched", "s3-patched") });

reject(same, { unchanged: null });
reject(same, { unchanged: same.unchanged.replace("webdav", "s3") });
reject(same, {
  unchanged: same.unchanged.replace("total-part-body-bytes=12582912", "total-part-body-bytes=1"),
});
reject(same, { unchanged: same.unchanged.replace("12582912", "12582911") });
reject(same, { writers: same.writers.replace("4194304", "4194303") });
reject(same, { capture: same.capture.replace("actors=1 peak=1", "actors=3 peak=3") });
reject(same, { capture: same.capture.replace("actors=1", "actors=2") });
reject(same, {
  capture: same.capture.replace("peak=1", "peak=2"),
  writers: same.writers.replace("active-2-ns=0", "active-2-ns=10"),
});
reject(same, {
  capture: same.capture.replace("actors=1 peak=1", "actors=0 peak=0"),
  writers: same.writers
    .replace("[0 1 0]", "[0 0 0]")
    .replace("4194304", "0")
    .replace("10000000", "0"),
});
reject(metadata, {
  unchanged: metadata.unchanged.replace("4194304", "4194303").replace("65536", "65537"),
});
