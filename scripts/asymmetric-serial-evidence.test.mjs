import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  validateAsymmetricSerialCaseEvidence,
  validateAsymmetricSerialEvidence,
  verifyAsymmetricInitialConcurrency,
} from "./asymmetric-serial-evidence.mjs";

const MiB = 2 ** 20;
const size = 128 * MiB;
const allowance = 5167382528; // 6.5 copies of 128 MiB plus 4 GiB.
const reserve = 2048 * MiB;
const hash = (s) => createHash("sha256").update(s).digest("hex");
const commit = "1".repeat(40);
const readerCommit = "2".repeat(40);
const epoch = hash("fixture");
const contentSHA256 = { base: hash("base"), patched: hash("patched") };
const captureStartMS = (i) => Date.UTC(2026, 0, 1, 0, 2 * i);
function captureUTC(index, ns) {
  const second = new Date(captureStartMS(index) + Math.floor(ns / 1e9) * 1000).toISOString();
  return second.replace(".000Z", "." + String(ns % 1e9).padStart(9, "0") + "Z");
}
const [a, b, c, source] = ["1", "2", "3", "4"].map((n) => n.repeat(64));

function readerLog(value) {
  return (
    JSON.stringify(value) +
    "\n" +
    "memory.max=788529152\nmemory.peak=716664832\nmemory.swap.max=0\nmemory.swap.current=0\n" +
    "memory.events=low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\noom_group_kill 0\n" +
    "cpu.max=100000 100000\npids.max=128\nCLEAN_TERMINAL=0\n"
  );
}

// Build synthetic records, not data files. Alterations before packing receive
// fresh hashes, so semantic controls cannot pass merely by spotting a bad hash.
function fixture(change = () => {}, fingerprint = epoch, inputs = contentSHA256) {
  const blobs = new Map();
  function save(value) {
    const bytes = Buffer.from(typeof value === "string" ? value : JSON.stringify(value));
    const key = hash(bytes);
    blobs.set(key, bytes);
    return key;
  }
  const cases = [];
  for (const name of ["complete-single", "complete-paired", "split-single", "split-paired"]) {
    const paired = name.endsWith("-paired");
    const split = name.startsWith("split-");
    const log = [
      "=== RUN   TestAsymmetricSourceScale",
      "=== RUN   TestAsymmetricSourceScale/" + name,
      "ASYMMETRIC_SCALE_ADMISSION free-bytes=" +
        (reserve + allowance) +
        " reserve-bytes=" +
        reserve +
        " overlap-bytes=" +
        allowance,
      "ASYMMETRIC_OBSERVATION_WINDOW max-age-seconds=3600 poll-seconds=1 max-bytes-per-pass=67108864",
    ];
    const result = {
      Bytes: size,
      Replicas: ["a", "b", "c"],
      InProcessRecoveryDeferred: true,
      FixtureEpochFingerprint: fingerprint,
      Results: {},
    };
    const readers = [];
    const timings = [];
    for (const [i, phase] of ["base", "patched"].entries()) {
      for (const operation of i ? ["mutate", "verify"] : ["generate"]) {
        log.push(
          "ASYMMETRIC_ORACLE operation=" +
            operation +
            " phase=" +
            phase +
            " result=" +
            JSON.stringify({
              operation,
              phase,
              bytesProcessed: operation === "mutate" ? 8 * MiB : size,
              fileBytes: size,
              allocatedBytes: size,
              elapsedSeconds: 1,
              maxRSSKiB: 1024,
              attributesVerified: operation === "verify",
              compressionRatio: operation === "generate" ? 1 : 0,
              sha256: operation === "mutate" ? hash("") : inputs[phase],
            }),
        );
      }
      const generation = hash(name + phase);
      const operation = hash("operation/" + name + "/" + phase);
      const start = captureStartMS(i);
      const utc = (s) => new Date(start + s * 1000).toISOString();
      const unix = (s) => start / 1000 + s;
      const initial = [0, 0];
      let forwarded = 0;
      let handoffs = 0;
      const puts = Array.from({ length: i ? 1 : 17 }, (_, n) => {
        const node = paired ? n % 2 : 0;
        const bytes = n === 16 ? MiB / 4 : 8 * MiB;
        initial[node] += bytes;
        const owner = n % 4 === 0 ? 1 : 0;
        if (!split || node !== owner) {
          handoffs++;
          forwarded += bytes;
        }
        const ms = (paired ? Math.floor(n / 2) : n) * 1000 + 1;
        return {
          Operation: operation,
          Node: [a, b][node],
          Object: String(owner) + hash(phase + n).slice(1),
          Bytes: bytes,
          Status: 200,
          Start: new Date(start + ms).toISOString(),
          End: new Date(start + ms + 900).toISOString(),
          StartNS: ms * 1e6,
          EndNS: (ms + 900) * 1e6,
        };
      });
      const total = initial[0] + initial[1];
      const r = {
        Strategy: paired ? "paired-adaptive" : "single-initial-recipient-reference",
        ReleasePolicy: split ? "paired-split-coverage" : "",
        Generation: generation,
        Operation: operation,
        InputSHA256: inputs[phase],
        SourceBytes: size,
        InitialBytes: total,
        RetryBytes: 0,
        CiphertextReadbackBytes: 1234,
        RequiredProofRefused: true,
        LargeWriteOverlap: paired && !i,
        SourceReadBytesPerSecond: size / 20,
        InitialBodyBytesPerSecond: total / 20,
        SealedSeconds: 20,
        SealedNS: 20e9,
        SealedUTC: utc(20),
        ReleasedSeconds: split ? 22 : 29,
        CompleteSeconds: 30,
        FollowerStartedNS: 30e9 + i,
        FollowerRequestNS: 31e9 + 3 * i,
        FollowerSeconds: 46,
        PublishedNS: paired ? [24e9, 23e9 + 1, 45e9 - 1] : [23e9, 24e9, 45e9 - 1],
        Milestones: {
          snapshotUnix: unix(0),
          providerReleaseUnix: unix(split ? 22 : 29),
          firstReplicaVerifiedUnix: unix(25),
          replicas: [
            { target: a, verifiedUnix: unix(25) },
            { target: b, verifiedUnix: unix(27) },
          ],
        },
        Traffic: {
          Puts: puts,
          PeerBytes: total,
          PreSeal: forwarded,
          Requests: {
            [source + ">" + a]: initial[0] + 1024,
            [source + ">" + b]: initial[1] + 1024,
          },
          Responses: {
            [a + ">" + b]: initial[0],
            [b + ">" + a]: initial[1],
            [a + ">" + c]: total + 2048,
          },
        },
      };
      result.Results[phase] = r;
      const binding = "case=" + name + " phase=" + phase + " generation=" + generation;
      log.push(
        "ASYMMETRIC_PRESEAL split=" + split + " verified-handoffs=" + handoffs,
        "ASYMMETRIC_CAPTURE " + JSON.stringify(r),
        "ASYMMETRIC_RECOVERY_PENDING generation=" +
          generation +
          " bytes=" +
          size +
          " retained=" +
          (i + 1) +
          " holders=3 mode=fresh-executable-required",
        "ASYMMETRIC_TARGET_BODIES " +
          binding +
          " aBytes=" +
          (total + 1024) +
          " bBytes=" +
          (total + 1024) +
          " cBytes=" +
          (total + 1024) +
          " aInitialBytes=" +
          initial[0] +
          " bInitialBytes=" +
          initial[1] +
          " aID=" +
          a +
          " bID=" +
          b +
          " cID=" +
          c +
          " sourceID=" +
          source,
        "ASYMMETRIC_SCALE_BUDGET phase=" + phase + " allocated=131072 limit=2147483648",
      );
      timings.push(
        "ASYMMETRIC_DEFERRED_TIMING " +
          binding +
          " captureStartedUTC=" +
          utc(0) +
          " aReadbackUnix=" +
          unix(25) +
          " bReadbackUnix=" +
          unix(27) +
          " cPullUpdatedUnix=" +
          unix(44) +
          " cCompleteObservedUTC=" +
          utc(45) +
          " cCompleteObservedNS=45000000000 caseArtifactsReadyUTC=" +
          utc(i ? 120 : 240) +
          " caseArtifactsReadyNS=" +
          (i ? 120e9 : 240e9) +
          " independent-process-consumers=pending",
      );
      for (let holder = 0; holder < 3; holder++) {
        const restore = {
          format: "outpost-cli-1",
          revision: readerCommit,
          result: {
            generation,
            epoch: 1,
            sequence: i + 1,
            checkpointMatch: true,
            restored: {
              files: 1,
              directories: 0,
              symlinks: 0,
              aliases: 0,
              bytes: size,
              implicitDirectories: 0,
            },
          },
        };
        const oracle = {
          allocatedBytes: size,
          attributesVerified: true,
          bytesProcessed: size,
          compressionRatio: 0,
          elapsedSeconds: 3,
          fileBytes: size,
          maxRSSKiB: 1024,
          operation: "verify",
          phase,
          sha256: inputs[phase],
        };
        const receipt = {
          generation,
          inputSHA256: inputs[phase],
          immutableFiles: 50,
          immutableBytes: size + 8 * MiB,
          retainedOutput: {
            bytes: size,
            device: 1,
            inode: i * 3 + holder + 1,
            heldMountID: 2,
            modifiedNs: start * 1e6,
            changedNs: start * 1e6,
          },
          restore: { seconds: 4, memoryPeakBytes: 716664832 },
          verification: { seconds: 3, memoryPeakBytes: 716664832, oracle },
        };
        const item = { receipt, restore, verify: structuredClone(oracle), name, phase, holder };
        change(item);
        receipt.restore.logSHA256 = save(readerLog(item.restore));
        receipt.verification.logSHA256 = save(readerLog(item.verify));
        readers.push({ phase, holder, receiptSHA256: save(receipt) });
      }
    }
    log.push(
      "ASYMMETRIC_SCALE_INPUT_REMOVED name=" + name + " bytes=" + size,
      ...timings,
      "ASYMMETRIC_SCALE_CASE_PASS name=" +
        name +
        " bytes=" +
        size +
        " retained-generations=2 physical-holders=3 independent-process-consumers=pending",
      "ASYMMETRIC_SCALE_SERIAL_CASE_PASS name=" +
        name +
        " bytes=" +
        size +
        " fixture-epoch=" +
        fingerprint +
        " independent-process-consumers=pending",
      "--- PASS: TestAsymmetricSourceScale (250524.75s)",
      "    --- PASS: TestAsymmetricSourceScale/" + name + " (250524.64s)",
      "PASS",
      "ASYMMETRIC_SCALE_TERMINAL=0",
    );
    cases.push({
      name,
      producerLogSHA256: save(log.join("\n") + "\n"),
      resultSHA256: save(result),
      readers,
    });
  }
  const data = {
    schemaVersion: 1,
    sourceCommit: commit,
    readerCommit,
    sourceBytes: size,
    changedBytes: 8 * MiB,
    fixtureEpochFingerprint: fingerprint,
    contentSHA256: { ...inputs },
    cases,
  };
  const options = { commit, readBytes: (key) => blobs.get(key) };
  return { data, options, blobs, save };
}

const { data, options, blobs, save } = fixture();
const checked = validateAsymmetricSerialEvidence(data, options);
assert.deepEqual(checked.initialPutConcurrency, {
  overlapNS: { "complete-paired": 7_200_000_000, "split-paired": 7_200_000_000 },
  bothBaselinesObserved: true,
});
assert.deepEqual(verifyAsymmetricInitialConcurrency(data, options), checked);
assert.equal(checked.captures.length, 8);
assert.equal(checked.checkedRestores, 24);
assert.equal(checked.fullProductAcceptance, false);
const comparisons = ["complete", "split"].flatMap((policy) =>
  ["base", "patched"].map((phase) => ({
    policy,
    phase,
    sourceReadSpeedup: 1,
    initialBodySpeedup: 1,
    releaseSpeedup: 1,
    bothFastCompleteSpeedup: 1,
    followerObservedSpeedup: 1,
  })),
);
assert.deepEqual(checked.comparisons, comparisons);
const reversed = { ...data, cases: data.cases.toReversed() };
assert.deepEqual(validateAsymmetricSerialEvidence(reversed, options).comparisons, comparisons);
for (const item of checked.captures) {
  assert.equal(item.sourceReadBytes, data.sourceBytes);
  assert.equal(item.initialBytes, item.initial[0] + item.initial[1]);
  assert.equal(item.retryBytes, 0);
  assert.equal(item.ciphertextReadbackBytes, 1234);
  assert.equal(item.sealedSeconds, 20);
  assert.deepEqual(
    item.publishedNS,
    item.name.endsWith("-paired")
      ? { first: 23e9 + 1, a: 24e9, b: 23e9 + 1, c: 45e9 - 1 }
      : { first: 23e9, a: 23e9, b: 24e9, c: 45e9 - 1 },
  );
  assert.deepEqual(item.verifiedSecondsFromSnapshot, {
    first: 25,
    a: 25,
    b: 27,
  });
  const offset = item.phase === "base" ? 0 : 1;
  assert.equal(item.cStartedNS, 30e9 + offset);
  assert.equal(item.cFirstCatalogRequestNS, 31e9 + 3 * offset);
  assert.equal(item.cFirstCatalogDelayNS, 1e9 + 2 * offset);
  assert.equal(item.cPullUpdateSecondsFromSnapshot, 44);
  assert.equal(item.cCompleteObservedNS, 45e9);
  assert.equal(item.followerSeconds, 46);
  assert.equal(
    item.largePutOverlapNS,
    item.name.endsWith("-paired") && item.phase === "base" ? 7_200_000_000 : 0,
  );
}
assert.throws(() =>
  validateAsymmetricSerialEvidence(data, {
    ...options,
    commit: "a".repeat(40),
  }),
);

const first = data.cases[0].name;
const single = (manifest) => ({ ...manifest, cases: [manifest.cases[0]] });
const caseOptions = { ...options, expectedCase: first };
for (const row of data.cases) {
  const local = { ...data, cases: [row] };
  const subset = validateAsymmetricSerialCaseEvidence(local, {
    ...options,
    expectedCase: row.name,
  });
  assert.equal(subset.checkedCase, row.name);
  assert.deepEqual(subset.initialPutConcurrency, {
    overlapNS: row.name.endsWith("-paired") ? { [row.name]: 7_200_000_000 } : {},
    bothBaselinesObserved: null,
  });
  assert.throws(() => verifyAsymmetricInitialConcurrency(local, options));
  assert.equal(Object.hasOwn(subset, "comparisons"), false);
  assert.equal(subset.checkedRestores, 6);
  assert.equal(subset.fullProductAcceptance, false);
  assert.deepEqual(
    subset.captures,
    checked.captures.filter((item) => item.name === row.name),
  );
  assert.throws(() => validateAsymmetricSerialEvidence(local, options));
}
assert.throws(() => validateAsymmetricSerialCaseEvidence(data, caseOptions));
assert.throws(() => validateAsymmetricSerialCaseEvidence(single(data), options));
for (const expectedCase of ["", "unknown", data.cases[1].name]) {
  assert.throws(() =>
    validateAsymmetricSerialCaseEvidence(single(data), { ...options, expectedCase }),
  );
}

function rejectBoth(manifest, overrides = {}) {
  assert.throws(() => validateAsymmetricSerialEvidence(manifest, { ...options, ...overrides }));
  assert.throws(() =>
    validateAsymmetricSerialCaseEvidence(single(manifest), { ...caseOptions, ...overrides }),
  );
}
rejectBoth(data, { commit: "a".repeat(40) });
for (const change of [
  (rows) => rows[0].readers.pop(),
  (rows) => (rows[0].readers[0].receiptSHA256 = rows[0].readers[2].receiptSHA256),
  (rows) => (rows[0] = rows[1]),
  (rows) => (rows[0] = { ...rows[1], name: first }),
]) {
  const changed = structuredClone(data);
  change(changed.cases);
  rejectBoth(changed);
}

// Each alternate run validates alone. Both artifact stores remain readable,
// so cross-run substitutions must fail on the epoch or the input hashes.
for (const alternate of [
  fixture(undefined, hash("independent seed")),
  fixture(undefined, epoch, { base: hash("other base"), patched: hash("other patch") }),
]) {
  validateAsymmetricSerialEvidence(alternate.data, alternate.options);
  const mixed = structuredClone(data);
  mixed.cases[0] = alternate.data.cases[0];
  rejectBoth(mixed, { readBytes: (key) => blobs.get(key) ?? alternate.blobs.get(key) });
}

function alterProducer(row, change, phase = "patched") {
  const result = JSON.parse(blobs.get(row.resultSHA256));
  const log = blobs.get(row.producerLogSHA256).toString();
  const old = JSON.stringify(result.Results[phase]);
  const updated = change(log, result);
  row.resultSHA256 = save(result);
  row.producerLogSHA256 = save(updated.replace(old, JSON.stringify(result.Results[phase])));
}

// Rewrite both artifacts so a stale digest or a mismatched log cannot be
// the reason a forged interval or a transplanted PUT is rejected.
function withTraffic(edit, phase = "patched", index = 0) {
  const changed = structuredClone(data);
  alterProducer(
    changed.cases[index],
    (log, { Results }) => {
      const capture = Results[phase];
      edit(capture, capture.Traffic.Puts[0], Results.base);
      return log;
    },
    phase,
  );
  return changed;
}

for (const phase of ["base", "patched"]) {
  const index = phase === "base" ? 0 : 1;
  for (const bad of [
    undefined,
    null,
    "",
    "invalid",
    captureUTC(index, 0),
    captureUTC(index, 45e9 + 1),
  ]) {
    rejectBoth(withTraffic((r) => (r.SealedUTC = bad), phase));
  }
  for (const bad of [undefined, null, 0, -1, 1.5, "1", Number.MAX_SAFE_INTEGER + 1]) {
    rejectBoth(withTraffic((r) => (r.SealedNS = bad), phase));
    for (const key of ["StartNS", "EndNS"]) {
      rejectBoth(withTraffic((r, put) => (put[key] = bad), phase));
    }
  }
  for (const bad of [undefined, null, "0".repeat(64), "A".repeat(64), "a".repeat(63)]) {
    rejectBoth(
      withTraffic((r) => {
        r.Operation = bad;
        for (const put of r.Traffic.Puts) put.Operation = bad;
      }, phase),
    );
  }
  for (const edit of [
    (r) => r.SealedNS++,
    (r, put) => delete put.Operation,
    (r, put) => (put.Operation = hash("other operation")),
    (r, put) => (put.StartNS = put.EndNS),
    (r, put) => (put.StartNS = put.EndNS + 1),
    (r) => (r.Traffic.Puts.at(-1).EndNS = r.SealedNS + 1),
    (r, put) => (put.Start = new Date(captureStartMS(index) - 1).toISOString()),
    (r) => (r.Traffic.Puts.at(-1).End = captureUTC(index, r.SealedNS + 1)),
    (r) => (r.SealedUTC = captureUTC(index, r.Traffic.Puts.at(-1).EndNS - 1)),
  ]) {
    rejectBoth(withTraffic(edit, phase));
  }
  for (const offset of [-1, 0, 1]) {
    const boundary = withTraffic((r, firstPut) => {
      firstPut.Start = captureUTC(index, 0);
      const last = r.Traffic.Puts.at(-1);
      last.EndNS = r.SealedNS;
      // The same instant can have different elapsed offsets on the two clocks.
      last.End = r.SealedUTC = captureUTC(index, r.SealedNS + offset);
    }, phase);
    validateAsymmetricSerialCaseEvidence(single(boundary), caseOptions);
    validateAsymmetricSerialEvidence(boundary, options);
  }
}

// A PUT after the seal but before follower completion must be rejected
// even if its operation, monotonic offsets and all hashes still agree.
const afterSeal = withTraffic((r, put) => {
  put.Start = captureUTC(1, 32e9);
  put.End = captureUTC(1, 33e9);
});
assert.throws(() => validateAsymmetricSerialEvidence(afterSeal, options), /UTC capture window/);
assert.throws(
  () => validateAsymmetricSerialCaseEvidence(single(afterSeal), caseOptions),
  /UTC capture window/,
);

// The first base PUT and the sole patched PUT have identical route, size
// and monotonic offsets. Repeated content alone is not a repeated operation.
const recurring = withTraffic((r, put, base) => (put.Object = base.Traffic.Puts[0].Object));
validateAsymmetricSerialEvidence(recurring, options);
for (const edit of [
  (r, put, base) => Object.assign(put, base.Traffic.Puts[0]),
  (r, put, base) => Object.assign(put, base.Traffic.Puts[0], { Operation: r.Operation }),
  (r, put, base) => (put.Operation = base.Operation),
  (r, put, base) => (r.Operation = put.Operation = base.Operation),
]) {
  rejectBoth(withTraffic(edit));
}
{
  const reused = withTraffic(
    (r, put) => (r.Operation = put.Operation = hash("operation/" + first + "/base")),
    "patched",
    1,
  );
  assert.throws(() => validateAsymmetricSerialEvidence(reused, options), /repeated operation/);
}

// Rehash the capture and its log together. Both validators must enforce
// publication windows even when all other evidence agrees.
for (const [index, published, valid] of [
  [0, [20e9, 29e9, 45e9], true],
  [3, [30e9, 22e9, 45e9], true],
  [0, undefined],
  [0, null],
  [0, [23e9, 24e9]],
  [0, [23e9, 24e9, 45e9, 45e9]],
  [0, [23e9, "24000000000", 45e9]],
  [0, [23e9 + 0.5, 24e9, 45e9]],
  [0, [23e9, 24e9, 0]],
  [0, [23e9, 24e9, Number.MAX_SAFE_INTEGER + 1]],
  [0, [20e9 - 1, 24e9, 45e9]],
  [0, [23e9, 29e9 + 1, 45e9]],
  [3, [22e9 - 1, 24e9, 45e9]],
  [3, [23e9, 30e9 + 1, 45e9]],
  [0, [23e9, 24e9, 30e9 - 1]],
  [3, [23e9, 24e9, 45e9 + 1]],
]) {
  const changed = structuredClone(data);
  const row = changed.cases[index];
  alterProducer(row, (log, result) => {
    result.Results.patched.PublishedNS = published;
    return log;
  });
  const local = { ...changed, cases: [row] };
  for (const validate of [
    () =>
      validateAsymmetricSerialCaseEvidence(local, {
        ...options,
        expectedCase: row.name,
      }),
    () => validateAsymmetricSerialEvidence(changed, options),
  ]) {
    if (valid) validate();
    else assert.throws(validate, /publication/);
  }
}

// Vary one release policy and one phase. The foreground transfer can speed
// up even if the remaining full copies arrive later. Use C's observation
// time, not the timestamp after its worker has stopped.
{
  const different = structuredClone(data);
  alterProducer(different.cases[1], (log, result) => {
    const x = result.Results.patched;
    x.SealedSeconds = 10;
    x.SealedNS = 10e9;
    x.SealedUTC = captureUTC(1, x.SealedNS);
    x.SourceReadBytesPerSecond = x.SourceBytes / x.SealedSeconds;
    x.InitialBodyBytesPerSecond = x.InitialBytes / x.SealedSeconds;
    x.ReleasedSeconds = 29.5;
    x.CompleteSeconds = 35;
    x.FollowerStartedNS = 35e9;
    x.FollowerRequestNS = 36e9;
    x.FollowerSeconds = 48;
    return log;
  });
  const report = validateAsymmetricSerialEvidence(different, options);
  const wanted = structuredClone(comparisons);
  Object.assign(wanted[1], {
    sourceReadSpeedup: 2,
    initialBodySpeedup: 2,
    releaseSpeedup: 29 / 29.5,
    bothFastCompleteSpeedup: 30 / 35,
  });
  assert.deepEqual(report.comparisons, wanted);
}

// Give all large PUTs adjacent, non-overlapping intervals. Only the first
// boundary can witness concurrency, even on a baseline with many objects.
for (const index of [1, 3]) {
  const expectedCase = data.cases[index].name;
  const one = (manifest) =>
    validateAsymmetricSerialCaseEvidence(
      { ...manifest, cases: [manifest.cases[index]] },
      { ...options, expectedCase },
    );
  function timeline(claim, edit = () => {}) {
    const changed = structuredClone(data);
    alterProducer(
      changed.cases[index],
      (log, result) => {
        const base = result.Results.base;
        const puts = base.Traffic.Puts;
        const start = captureStartMS(0) + 1000;
        for (const [i, put] of puts.entries()) {
          put.Start = new Date(start + i * 1000).toISOString();
          put.End = new Date(start + (i + 1) * 1000).toISOString();
          put.StartNS = (i + 1) * 1e9;
          put.EndNS = (i + 2) * 1e9;
        }
        edit(puts);
        base.LargeWriteOverlap = claim;
        return log;
      },
      "base",
    );
    return changed;
  }
  const overlapByOne = (puts) => {
    puts[0].End = puts[0].End.replace(".000Z", ".000000001Z");
    puts[0].EndNS++;
  };
  for (const [manifest, overlap] of [
    [timeline(false), false],
    [timeline(true, overlapByOne), true],
  ]) {
    for (const report of [one(manifest), validateAsymmetricSerialEvidence(manifest, options)]) {
      const base = report.captures.find((r) => r.name === expectedCase && r.phase === "base");
      assert.equal(base.overlap, overlap);
      assert.equal(base.largePutOverlapNS, overlap ? 1 : 0);
      assert.equal(report.initialPutConcurrency.overlapNS[expectedCase], overlap ? 1 : 0);
      assert.equal(
        report.initialPutConcurrency.bothBaselinesObserved,
        report.checkedCase ? null : overlap,
      );
    }
    if (overlap) {
      assert.equal(
        verifyAsymmetricInitialConcurrency(manifest, options).fullProductAcceptance,
        false,
      );
    } else {
      assert.throws(
        () => verifyAsymmetricInitialConcurrency(manifest, options),
        /Missing initial PUT overlap/,
      );
    }
  }
  // Two overlapping requests to A share the same interval on B. Their
  // overlap with B counts once even when all three finish at the same instant.
  const nested = timeline(true, (puts) => {
    const start = puts[0].Start;
    const end = puts[2].End;
    puts[1].Start = start;
    puts[2].Start = start;
    puts[0].End = end;
    puts[1].End = end;
    puts[1].StartNS = puts[2].StartNS = puts[0].StartNS;
    puts[0].EndNS = puts[1].EndNS = puts[2].EndNS;
  });
  const result = one(nested).captures.find((r) => r.phase === "base");
  assert.equal(result.largePutOverlapNS, 3e9);
  // Both clocks agree on the overlapping pair, even if UTC accumulated
  // one extra nanosecond. Only the monotonic duration enters the report.
  const drift = timeline(true, (puts) => {
    overlapByOne(puts);
    puts[0].End = puts[0].End.replace("000000001Z", "000000002Z");
  });
  assert.equal(one(drift).captures.find((r) => r.phase === "base").largePutOverlapNS, 1);
  for (const manifest of [
    timeline(true),
    timeline(false, overlapByOne),
    // Ordering and positive durations alone do not prove the same pairs.
    timeline(true, (puts) => {
      overlapByOne(puts);
      puts[0].EndNS--;
      puts[1].EndNS++;
    }),
    timeline(false, (puts) => {
      puts[0].EndNS++;
    }),
    timeline(false, (puts) => {
      puts[0].EndNS = puts[1].EndNS + 1;
    }),
    // Reversing completion order used to make disjoint PUTs look concurrent.
    timeline(true, (puts) => {
      [puts[0], puts[1]] = [puts[1], puts[0]];
    }),
    timeline(false, (puts) => {
      puts[0].Start = puts[0].End;
    }),
  ]) {
    assert.throws(() => one(manifest));
    assert.throws(() => validateAsymmetricSerialEvidence(manifest, options));
  }
}

// In split-paired, A receives 64.25 MiB directly and 64 MiB from B.
// Reassign three equal-sized objects in each direction without changing
// total relayed bytes or handoffs. B now receives 64 + 56.25 MiB.
for (const [receiver, bytes] of [
  ["A", 128.25 * MiB],
  ["B", 120.25 * MiB],
]) {
  const expectedCase = "split-paired";
  function sealWindow(earlyNS) {
    const changed = structuredClone(data);
    alterProducer(
      changed.cases.find((row) => row.name === expectedCase),
      (log, result) => {
        const base = result.Results.base;
        const puts = base.Traffic.Puts;
        const start = Date.parse(puts[0].Start);
        for (const [i, put] of puts.entries()) {
          if (receiver === "B" && [1, 2, 5, 6, 9, 10].includes(i)) {
            put.Object = "1" + put.Object.slice(1);
          }
          // Keep the synthetic PUT intervals inside the shorter capture.
          const at = start + Math.floor(i / 2) * 200;
          put.Start = new Date(at).toISOString();
          put.End = new Date(at + 180).toISOString();
          put.StartNS = (at - start + 1) * 1e6;
          put.EndNS = put.StartNS + 180e6;
        }
        const ns = 16 * bytes - earlyNS;
        base.SealedSeconds = ns / 1e9;
        base.SealedNS = ns;
        base.SealedUTC = captureUTC(0, ns);
        assert.equal(Math.round(base.SealedSeconds * 1e9), ns);
        base.SourceReadBytesPerSecond = base.SourceBytes / base.SealedSeconds;
        base.InitialBodyBytesPerSecond = base.InitialBytes / base.SealedSeconds;
        return log;
      },
      "base",
    );
    return changed;
  }
  const one = (manifest) =>
    validateAsymmetricSerialCaseEvidence(
      { ...manifest, cases: manifest.cases.filter((row) => row.name === expectedCase) },
      { ...options, expectedCase },
    );
  const exact = sealWindow(0);
  assert.equal(one(exact).checkedRestores, 6);
  assert.equal(validateAsymmetricSerialEvidence(exact, options).checkedRestores, 24);
  const early = sealWindow(1);
  const reason = { message: receiver + " delivery exceeds 500 Mbit/s before seal" };
  assert.throws(() => one(early), reason);
  assert.throws(() => validateAsymmetricSerialEvidence(early, options), reason);
}

// Rehash both views of each capture so a malformed PULL timestamp cannot
// be rejected merely because the log differs from the result.
for (const phase of ["base", "patched"]) {
  function withFollower(edit) {
    const changed = structuredClone(data);
    alterProducer(
      changed.cases[0],
      (log, result) => {
        const capture = result.Results[phase];
        return edit(capture, log) ?? log;
      },
      phase,
    );
    return changed;
  }
  function checkFollower(manifest, expected) {
    for (const validate of [
      () => validateAsymmetricSerialCaseEvidence(single(manifest), caseOptions),
      () => validateAsymmetricSerialEvidence(manifest, options),
    ]) {
      if (expected instanceof RegExp) assert.throws(validate, expected);
      else
        assert.equal(
          validate().captures.find((r) => r.phase === phase).cFirstCatalogDelayNS,
          expected,
        );
    }
  }

  for (const key of ["FollowerStartedNS", "FollowerRequestNS"]) {
    for (const value of [
      undefined,
      null,
      "31000000000",
      0,
      -1,
      31e9 + 0.5,
      Number.MAX_SAFE_INTEGER + 1,
    ]) {
      checkFollower(
        withFollower((r) => {
          r[key] = value;
        }),
        /Invalid C PULL timestamps/,
      );
    }
  }
  for (const edit of [
    (r) => {
      r.FollowerStartedNS = 30e9 - 1;
    },
    (r) => {
      r.FollowerRequestNS = r.FollowerStartedNS;
    },
    (r) => {
      r.FollowerRequestNS = r.FollowerStartedNS - 1;
    },
    (r) => {
      r.PublishedNS[2] = r.FollowerRequestNS - 1;
    },
  ]) {
    checkFollower(withFollower(edit), /C PULL outside start window/);
  }

  // Shift only C's completion by a minute. Even the late request has
  // enough transfer time, so only the request deadline can reject it.
  function catalogWindow(lateNS) {
    return withFollower((r, log) => {
      r.CompleteSeconds = 30 + 0.25e-9;
      r.FollowerStartedNS = 30e9;
      r.FollowerRequestNS = 90e9 + lateNS;
      r.PublishedNS[2] += 60e9;
      r.FollowerSeconds += 60;
      const snapshot = r.Milestones.snapshotUnix;
      const observed = (seconds) => {
        const utc = new Date((snapshot + seconds) * 1000).toISOString();
        return `cPullUpdatedUnix=${snapshot + seconds - 1} cCompleteObservedUTC=${utc} cCompleteObservedNS=${seconds * 1e9}`;
      };
      return log.replace(observed(45), observed(105));
    });
  }
  checkFollower(
    withFollower((r) => {
      r.FollowerRequestNS = r.FollowerStartedNS + 1;
    }),
    1,
  );
  checkFollower(catalogWindow(0), 60e9);
  checkFollower(catalogWindow(1), /C PULL outside start window/);

  // Hold C's observations at 45 s and shift only the catalog GET by one
  // nanosecond. The longer interval since A/B completed would pass both.
  function followerWindow(lateNS) {
    return withFollower((capture) => {
      const cBytes = capture.InitialBytes + 1024;
      capture.FollowerRequestNS = 45e9 - 80 * cBytes + lateNS;
    });
  }
  const exact = followerWindow(0);
  assert.equal(validateAsymmetricSerialCaseEvidence(single(exact), caseOptions).checkedRestores, 6);
  assert.equal(validateAsymmetricSerialEvidence(exact, options).checkedRestores, 24);
  checkFollower(followerWindow(1), /C delivery exceeds 100 Mbit\/s/);
}

// The source identity must stay stable across both captures of one case.
// Change the routes as well, so each capture is internally consistent.
const changedSource = structuredClone(data);
alterProducer(changedSource.cases[0], (log, result) => {
  const other = hash("different source");
  const requests = result.Results.patched.Traffic.Requests;
  for (const id of [a, b]) {
    requests[other + ">" + id] = requests[source + ">" + id];
    delete requests[source + ">" + id];
  }
  const last = log.lastIndexOf("sourceID=" + source);
  assert(last > 0);
  return log.slice(0, last) + log.slice(last).replace(source, other);
});
rejectBoth(changedSource);

// Mutate only synthetic transcripts and rehash every replacement. The case
// and four-case checks must both reject errors even with matching digests.
const producerLines = blobs.get(data.cases[0].producerLogSHA256).toString().trimEnd().split("\n");
function withProducerLog(log) {
  const changed = structuredClone(data);
  const digest = save(log);
  assert.notEqual(digest, data.cases[0].producerLogSHA256);
  changed.cases[0].producerLogSHA256 = digest;
  return changed;
}

for (const [i, line] of producerLines.entries()) {
  const before = producerLines.slice(0, i);
  const after = producerLines.slice(i + 1);
  for (const replacement of [[], [line, line]]) {
    rejectBoth(withProducerLog([...before, ...replacement, ...after, ""].join("\n")));
  }
  if (i > 0) {
    const swapped = producerLines.slice();
    [swapped[i - 1], swapped[i]] = [swapped[i], swapped[i - 1]];
    rejectBoth(withProducerLog(swapped.join("\n") + "\n"));
  }
}

const transcript = producerLines.join("\n") + "\n";
for (const [from, to] of [
  ["free-bytes=" + (reserve + allowance), "free-bytes=" + (reserve + allowance - 1)],
  ["reserve-bytes=" + reserve, "reserve-bytes=0"],
  ["reserve-bytes=" + reserve, "reserve-bytes=1"],
  ["overlap-bytes=" + allowance, "overlap-bytes=" + (allowance - 1)],
  ["overlap-bytes=" + allowance, "overlap-bytes=702227152896"],
  ["free-bytes=" + (reserve + allowance), "free-bytes=18446744073709551616"],
  ["max-age-seconds=3600", "max-age-seconds=345600"],
  ["poll-seconds=1", "poll-seconds=0"],
  ["max-bytes-per-pass=67108864", "max-bytes-per-pass=0"],
  ["=== RUN   TestAsymmetricSourceScale\n", "=== RUN   Other\n"],
  ["(250524.64s)", "(250524.64s) quoted"],
  ["\nPASS\n", "\nfixture.go:17: PASS\n"],
  ["\nPASS\n", "\n--- SKIP: TestUnexpected (0.00s)\nPASS\n"],
  ["\nPASS\n", "\n=== RUN   TestUnexpected\nPASS\n"],
  ["\nPASS\n", "\nASYMMETRIC_RESTORE unexpected\nPASS\n"],
]) {
  rejectBoth(withProducerLog(transcript.replace(from, to)));
}

// Accommodate Go's optional parent name and file/line prefixes, CRLF and
// resource observations from the outer controller. Check exact uint64 math.
const hugeReserve = 2n ** 54n;
const hugeFree = hugeReserve + BigInt(allowance);
const verbose = transcript
  .replace("reserve-bytes=" + reserve, "reserve-bytes=" + hugeReserve)
  .replace("free-bytes=" + (reserve + allowance), "free-bytes=" + hugeFree)
  .replace(
    "ASYMMETRIC_SCALE_SERIAL_CASE_PASS",
    "=== NAME  TestAsymmetricSourceScale\nASYMMETRIC_SCALE_SERIAL_CASE_PASS",
  )
  .replace(/^(ASYMMETRIC_[A-Z_]+ )/gm, "    asymmetric_linux_test.go:159: $1")
  .replace("\nPASS\n", "\nPASS\nmemory.swap.current=0\n")
  .replaceAll("\n", "\r\n");
const alternateLog = withProducerLog(verbose);
assert.deepEqual(validateAsymmetricSerialEvidence(alternateLog, options), checked);
assert.equal(
  validateAsymmetricSerialCaseEvidence(single(alternateLog), caseOptions).checkedRestores,
  6,
);
rejectBoth(
  withProducerLog(verbose.replace("free-bytes=" + hugeFree, "free-bytes=" + (hugeFree - 1n))),
);

for (const mutate of [
  (d) =>
    alterProducer(d.cases[0], (log) =>
      log.replace("ASYMMETRIC_ORACLE operation=mutate", "MISSING"),
    ),
  (d) =>
    alterProducer(d.cases[0], (log) =>
      log.replace('"bytesProcessed":8388608', '"bytesProcessed":1'),
    ),
  (d) =>
    alterProducer(d.cases[2], (log) =>
      log.replace(contentSHA256.base, hash("wrong generation bytes")),
    ),
  (d) =>
    alterProducer(d.cases[3], (log) =>
      log.replace('"attributesVerified":true', '"attributesVerified":false'),
    ),
  (d) => alterProducer(d.cases[0], (log) => log.replace("bBytes=8389632", "bBytes=1024")),
  (d) => alterProducer(d.cases[2], (log) => log.replace("bBytes=8389632", "bBytes=1024")),
  (d) =>
    alterProducer(d.cases[1], (log) =>
      log.replace("caseArtifactsReadyNS=240000000000", "caseArtifactsReadyNS=120000000001"),
    ),
  (d) =>
    alterProducer(d.cases[1], (log) =>
      log.replace("caseArtifactsReadyNS=120000000000", "caseArtifactsReadyNS=45000000000"),
    ),
  (d) =>
    alterProducer(d.cases[0], (log, r) => {
      const m = r.Results.patched.Milestones;
      m.providerReleaseUnix = m.firstReplicaVerifiedUnix - 1;
      return log;
    }),
  (d) =>
    alterProducer(d.cases[3], (log, r) => {
      const m = r.Results.patched.Milestones;
      m.providerReleaseUnix = m.firstReplicaVerifiedUnix + 1;
      return log;
    }),
  (d) =>
    alterProducer(d.cases[1], (log) =>
      log.replace(/cPullUpdatedUnix=([0-9]+)/, (_, v) => "cPullUpdatedUnix=" + (Number(v) + 2)),
    ),
  (d) => (d.fullProductAcceptance = true),
  (d) => (d.sourceBytes = 100 * 1024 * MiB),
  (d) => (d.fixtureEpochFingerprint = hash("wrong epoch")),
  (d) => (d.contentSHA256.patched = hash("wrong content")),
  (d) => (d.readerCommit = "f".repeat(40)),
  (d) => (d.cases[0] = d.cases[1]),
  (d) => d.cases[1].readers.pop(),
  (d) => (d.cases[1].readers[0].phase = "patched"),
  (d) => (d.cases[2].readers[4].holder = 0),
  (d) => (d.cases[2].readers[0].receiptSHA256 = d.cases[1].readers[0].receiptSHA256),
  (d) => (d.cases[0].resultSHA256 = hash("missing")),
  (d) => alterProducer(d.cases[0], (log) => log.replace("TERMINAL=0", "TERMINAL=1")),
  (d) => alterProducer(d.cases[2], (log) => log.replace("INPUT_REMOVED", "INPUT_KEPT")),
  (d) =>
    alterProducer(d.cases[0], (log) => log.replace("physical-holders=3", "physical-holders=2")),
  (d) =>
    alterProducer(d.cases[1], (log) =>
      log.replace("retained-generations=2", "retained-generations=1"),
    ),
  (d) => alterProducer(d.cases[3], (log) => log.replace("limit=2147483648", "limit=2147483649")),
  (d) =>
    alterProducer(d.cases[1], (log) =>
      log.replace("caseArtifactsReadyNS=240", "caseArtifactsReadyNS=110"),
    ),
  (d) =>
    alterProducer(d.cases[1], (log, r) => {
      r.Results.patched.Traffic.Responses[a + ">" + c] = size + 1;
      return log.replace("cBytes=8389632", "cBytes=" + (size + 1));
    }),
  (d) =>
    alterProducer(d.cases[0], (log, r) => {
      r.Results.patched.Traffic.Requests[source + ">" + a] = size;
      return log.replace("aBytes=8389632", "aBytes=" + size);
    }),
  (d) =>
    alterProducer(d.cases[0], (log, r) => {
      r.Results.patched.Traffic.Puts.push(r.Results.patched.Traffic.Puts[0]);
      return log;
    }),
  (d) =>
    alterProducer(d.cases[3], (log, r) => {
      r.Results.patched.RequiredProofRefused = false;
      return log;
    }),
]) {
  const damaged = structuredClone(data);
  mutate(damaged);
  assert.throws(() => validateAsymmetricSerialEvidence(damaged, options));
}

for (const change of [
  (x) => (x.receipt.retainedOutput.inode = 1),
  (x) => (x.restore.result.checkpointMatch = false),
  (x) => (x.restore.result.sequence = 2),
  (x) => (x.restore.result.restored.bytes = 3),
  (x) => (x.receipt.verification.memoryPeakBytes = 123),
  (x) => (x.verify.attributesVerified = x.receipt.verification.oracle.attributesVerified = false),
  (x) => (x.verify.sha256 = hash("oracle disagrees")),
]) {
  const altered = fixture(change);
  assert.throws(() => validateAsymmetricSerialEvidence(altered.data, altered.options));
}

// A valid replacement digest cannot legitimize a failed or incomplete process.
const original = data.cases[0].readers[0].receiptSHA256;
const receipt = JSON.parse(blobs.get(original));
const raw = blobs.get(receipt.restore.logSHA256).toString();
for (const tail of ["oom 1", "oom_kill 2", "CLEAN_TERMINAL=1", "extra\nCLEAN_TERMINAL=0"]) {
  const damaged = structuredClone(data);
  receipt.restore.logSHA256 = save(
    raw.replace(tail.startsWith("oom") ? tail.split(" ")[0] + " 0" : "CLEAN_TERMINAL=0", tail),
  );
  damaged.cases[0].readers[0].receiptSHA256 = save(receipt);
  assert.throws(() => validateAsymmetricSerialEvidence(damaged, options));
}
for (const hash of [
  data.cases[0].producerLogSHA256,
  data.cases[0].resultSHA256,
  original,
  receipt.verification.logSHA256,
]) {
  const readBytes = (key) =>
    key === hash ? Buffer.concat([blobs.get(key), Buffer.from("\n")]) : blobs.get(key);
  rejectBoth(data, { readBytes });
}
