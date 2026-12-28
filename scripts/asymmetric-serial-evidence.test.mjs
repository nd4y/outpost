import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  validateAsymmetricSerialCaseEvidence,
  validateAsymmetricSerialEvidence,
} from "./asymmetric-serial-evidence.mjs";

const MiB = 2 ** 20;
const size = 128 * MiB;
const hash = (s) => createHash("sha256").update(s).digest("hex");
const commit = "1".repeat(40);
const readerCommit = "2".repeat(40);
const epoch = hash("fixture");
const contentSHA256 = { base: hash("base"), patched: hash("patched") };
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
    const log = [];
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
      const start = Date.UTC(2026, 0, 1, 0, 2 * i);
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
        const t = paired ? Math.floor(n / 2) : n;
        return {
          Node: [a, b][node],
          Object: String(owner) + hash(phase + n).slice(1),
          Bytes: bytes,
          Status: 200,
          Start: utc(t),
          End: utc(t + 0.9),
        };
      });
      const total = initial[0] + initial[1];
      const r = {
        Strategy: paired ? "paired-adaptive" : "single-initial-recipient-reference",
        ReleasePolicy: split ? "paired-split-coverage" : "",
        Generation: generation,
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
        ReleasedSeconds: split ? 22 : 29,
        CompleteSeconds: 30,
        FollowerSeconds: 46,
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
assert.equal(checked.captures.length, 8);
assert.equal(checked.checkedRestores, 24);
assert.equal(checked.fullProductAcceptance, false);
assert.throws(() => validateAsymmetricSerialEvidence(data, { ...options, commit: "a".repeat(40) }));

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

function alterProducer(row, change) {
  const result = JSON.parse(blobs.get(row.resultSHA256));
  const log = blobs.get(row.producerLogSHA256).toString();
  const old = JSON.stringify(result.Results.patched);
  const updated = change(log, result);
  row.resultSHA256 = save(result);
  row.producerLogSHA256 = save(updated.replace(old, JSON.stringify(result.Results.patched)));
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
