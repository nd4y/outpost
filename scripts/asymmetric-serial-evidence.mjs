import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { readAsymmetricSerialTranscript } from "./asymmetric-serial-transcript.mjs";

const MiB = 2 ** 20;
const physicalBytes = 100 * 1024 * MiB;
const names = ["complete-single", "complete-paired", "split-single", "split-paired"];
const phases = ["base", "patched"];
const digest = (s) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s) && !/^0+$/.test(s);
const positive = (n) => Number.isSafeInteger(n) && n > 0;
const duration = (n) => Number.isFinite(n) && n > 0;

function fields(value, keys) {
  assert(value && typeof value === "object" && !Array.isArray(value));
  assert(isDeepStrictEqual(Object.keys(value).sort(), [...keys].sort()), "Unexpected fields");
}

// The caller supplies already selected artifacts by digest. No path, URL or
// command in the input is ever followed. Do not echo raw logs or replica paths.
function artifact(readBytes, hash) {
  assert(digest(hash), "Invalid evidence hash");
  const raw = readBytes(hash);
  assert(raw instanceof Uint8Array && raw.length > 0, "Evidence missing");
  assert(createHash("sha256").update(raw).digest("hex") === hash, "Evidence hash mismatch");
  return new TextDecoder("utf-8", { fatal: true }).decode(raw);
}

function document(text) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Invalid evidence JSON");
  }
}

function timestamp(value) {
  // Millisecond rounding can hide a short overlap between two PUTs.
  assert(typeof value === "string", "Missing timestamp");
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/.exec(value);
  assert(match, "Missing timestamp");
  const ms = Date.parse(match[1] + match[3]);
  assert(positive(ms));
  return BigInt(ms) * 1_000_000n + BigInt((match[2] ?? "").padEnd(9, "0"));
}

function checkSourceOracle(data, events) {
  // The write-only mutation hashes no file content. The subsequent complete
  // verification, not the mutation receipt, binds the patched file hash.
  const steps = [
    ["generate", "base"],
    ["mutate", "patched"],
    ["verify", "patched"],
  ];
  assert.equal(events.length, steps.length);
  for (const [i, [operation, phase]] of steps.entries()) {
    const prefix = "operation=" + operation + " phase=" + phase + " result=";
    assert(events[i].startsWith(prefix));
    const r = document(events[i].slice(prefix.length));
    assert(r.operation === operation && r.phase === phase && r.fileBytes === data.sourceBytes);
    assert(r.bytesProcessed === (operation === "mutate" ? data.changedBytes : data.sourceBytes));
    assert(
      positive(r.allocatedBytes) && r.allocatedBytes >= Math.floor((data.sourceBytes * 99) / 100),
    );
    assert(duration(r.elapsedSeconds) && positive(r.maxRSSKiB) && digest(r.sha256));
    assert(r.attributesVerified === (operation === "verify"));
    if (operation === "generate")
      assert(Number.isFinite(r.compressionRatio) && r.compressionRatio >= 0.99);
    else assert(r.compressionRatio === 0);
    if (operation !== "mutate") assert.equal(r.sha256, data.contentSHA256[phase]);
  }
}

function tags(line, keys) {
  const items = line.split(" ").map((item) => item.split("="));
  assert(
    items.length === keys.length &&
      items.every(([k, v, ...rest], i) => k === keys[i] && v && !rest.length),
  );
  return Object.fromEntries(items);
}

function count(s) {
  assert(/^(0|[1-9]\d*)$/.test(s) && Number.isSafeInteger(Number(s)));
  return Number(s);
}

// Both clocks must identify the same overlapping pairs. Since the handler
// appends under its completion lock, earlier PUTs overlapping this one form
// a suffix. Compare its boundary without assuming identical clock rates.
function firstOverlapping(ends, start) {
  let low = 0;
  let high = ends.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (ends[mid] <= start) low = mid + 1;
    else high = mid;
  }
  return low;
}

// Count monotonic time with at least one large initial PUT on each path.
// Concurrent requests to the same receiver share their active interval.
function overlapNanoseconds(events) {
  events.sort(([t], [u]) => (t < u ? -1 : t > u ? 1 : 0));
  const active = [0, 0];
  let total = 0n;
  let previous = 0n;
  for (const [at, receiver, delta] of events) {
    if (active[0] && active[1]) total += at - previous;
    active[receiver] += delta;
    previous = at;
  }
  assert(total <= BigInt(Number.MAX_SAFE_INTEGER));
  return Number(total);
}

function traffic(r, log, i, name, phase, captureStart, sealedUTC) {
  const body = tags(log.bodies[i], [
    "case",
    "phase",
    "generation",
    "aBytes",
    "bBytes",
    "cBytes",
    "aInitialBytes",
    "bInitialBytes",
    "aID",
    "bID",
    "cID",
    "sourceID",
  ]);
  assert(body.case === name && body.phase === phase && body.generation === r.Generation);
  const ids = [body.aID, body.bID, body.cID, body.sourceID];
  assert(ids.every(digest) && new Set(ids).size === 4);
  const [a, b, c, source] = ids;
  const single = name.endsWith("-single");
  const split = name.startsWith("split-");
  const initial = [0, 0];
  const largest = [0, 0];
  const forwardedTo = [0, 0, 0];
  const largeWrites = [];
  const wallEnds = [];
  const monotonicEnds = [];
  const objects = new Set();
  let handoffs = 0;
  let forwarded = 0;
  const t = r.Traffic;
  const sealedNS = r.SealedNS;
  assert(
    positive(sealedNS) && Math.round(r.SealedSeconds * 1e9) === sealedNS,
    "Invalid capture seal time",
  );
  assert(Array.isArray(t.Puts) && t.Puts.length > 0);
  for (const put of t.Puts) {
    assert(put.Operation === r.Operation, "PUT belongs to another operation");
    const n = ids.indexOf(put.Node);
    assert(n === 0 || (!single && n === 1));
    assert(digest(put.Object) && !objects.has(put.Object), "Repeated source object");
    objects.add(put.Object);
    assert(put.Status === 200 && positive(put.Bytes) && put.Bytes <= 8 * MiB);
    initial[n] += put.Bytes;
    largest[n] = Math.max(largest[n], put.Bytes);
    const start = timestamp(put.Start);
    const stop = timestamp(put.End);
    assert(start < stop, "Expected a positive PUT duration");
    assert(start >= captureStart && stop <= sealedUTC, "PUT outside UTC capture window");
    assert(
      positive(put.StartNS) &&
        positive(put.EndNS) &&
        put.StartNS < put.EndNS &&
        put.EndNS <= sealedNS,
      "Invalid monotonic PUT interval",
    );
    // The producer appends PUTs in completion order, including small bodies.
    assert(
      stop >= (wallEnds.at(-1) ?? 0n) && put.EndNS >= (monotonicEnds.at(-1) ?? 0),
      "PUT completion times out of order",
    );
    assert(
      firstOverlapping(wallEnds, start) === firstOverlapping(monotonicEnds, put.StartNS),
      "Conflicting PUT overlaps",
    );
    wallEnds.push(stop);
    monotonicEnds.push(put.EndNS);
    if (put.Bytes > MiB) {
      largeWrites.push([BigInt(put.StartNS), n, 1], [BigInt(put.EndNS), n, -1]);
    }
    // Same deterministic partition as ingress.CoverageHolder.
    const assignedToA = "02468ace".includes(put.Object[0]) === a < b;
    if (!split || assignedToA !== (n === 0)) {
      handoffs++;
      forwarded += put.Bytes;
      forwardedTo[1 - n] += put.Bytes;
    }
  }
  const largePutOverlapNS = overlapNanoseconds(largeWrites);
  const overlap = largePutOverlapNS > 0;
  assert.equal(overlap, r.LargeWriteOverlap);
  assert.equal(initial[0] + initial[1], r.InitialBytes);
  assert.deepEqual(initial, [count(body.aInitialBytes), count(body.bInitialBytes)]);
  if (r.SourceBytes === physicalBytes && !single && phase === "base") {
    assert(
      largest.every((n) => n >= 256 * 1024),
      "No sampled initial PUT on one path",
    );
  }
  // A holder's initial PUTs and required staged reads use the same
  // 500 Mbit/s input gate. Both have completed by the durable seal.
  // A and B have independent gates, so their times may overlap.
  for (const [k, holder] of ["A", "B"].entries()) {
    const bytes = BigInt(initial[k]) + BigInt(forwardedTo[k]);
    assert(BigInt(sealedNS) >= 16n * bytes, `${holder} delivery exceeds 500 Mbit/s before seal`);
  }
  assert.equal(t.PreSeal, forwarded);
  assert(Number.isSafeInteger(t.PeerBytes) && t.PeerBytes >= forwarded);
  assert(log.handoffs[i] === `split=${split} verified-handoffs=${handoffs}`);

  const request = [0, 0, 0];
  const response = [0, 0, 0];
  const sent = [0, 0];
  for (const [routes, incoming] of [
    [t.Requests, true],
    [t.Responses, false],
  ]) {
    for (const [route, bytes] of Object.entries(routes)) {
      const [from, to, ...extra] = route.split(">");
      const [actor, server] = incoming ? [from, to] : [to, from];
      const n = ids.indexOf(server);
      assert((n === 0 || n === 1) && actor !== server && ids.includes(actor) && !extra.length);
      assert(actor !== c || server === a);
      assert(Number.isSafeInteger(bytes) && bytes >= 0);
      if (incoming) {
        request[n] += bytes;
        if (actor === source) sent[n] += bytes;
      } else if (actor !== source) response[ids.indexOf(actor)] += bytes;
    }
  }
  const targets = [body.aBytes, body.bBytes, body.cBytes].map(count);
  assert(sent.every((n, k) => n >= initial[k]));
  // Every pre-seal handoff required a successful staged GET at the other
  // holder. Request bodies alone cannot account for this delivery.
  assert(
    targets.every(
      (n, k) =>
        n > 0 &&
        n >= request[k] + forwardedTo[k] &&
        Number.isSafeInteger(request[k] + response[k]) &&
        n <= request[k] + response[k],
    ),
  );
  const sourceBytes = sent[0] + sent[1];
  if (phase === "patched") {
    assert(
      [sourceBytes, ...targets].every((n) => n <= 128 * MiB),
      "Increment exceeds 128 MiB",
    );
  } else {
    assert(r.InitialBytes <= Math.floor((r.SourceBytes * 108) / 100));
  }
  return { ids, initial, targets, sourceBytes, overlap, largePutOverlapNS, forwarded };
}

function capture(data, name, phase, r, log) {
  const i = phases.indexOf(phase);
  assert(isDeepStrictEqual(document(log.captures[i]), r), "Capture differs from its log");
  assert(
    r.Strategy ===
      (name.endsWith("-single") ? "single-initial-recipient-reference" : "paired-adaptive"),
  );
  assert(r.ReleasePolicy === (name.startsWith("split-") ? "paired-split-coverage" : ""));
  assert(digest(r.Generation) && r.InputSHA256 === data.contentSHA256[phase]);
  assert(r.SourceBytes === data.sourceBytes && positive(r.InitialBytes) && r.RetryBytes === 0);
  assert(
    r.RequiredProofRefused === true &&
      Number.isSafeInteger(r.CiphertextReadbackBytes) &&
      r.CiphertextReadbackBytes >= 0,
  );
  const times = [r.SealedSeconds, r.ReleasedSeconds, r.CompleteSeconds, r.FollowerSeconds];
  assert(times.every((n, k) => duration(n) && (!k || n >= times[k - 1])));
  assert.equal(r.SourceReadBytesPerSecond, r.SourceBytes / r.SealedSeconds);
  assert.equal(r.InitialBodyBytesPerSecond, r.InitialBytes / r.SealedSeconds);
  const budget = tags(log.budgets[i], ["phase", "allocated", "limit"]);
  assert(
    budget.phase === phase &&
      count(budget.limit) === 2048 * MiB &&
      count(budget.allocated) <= count(budget.limit),
  );
  assert(
    log.pending[i] ===
      `generation=${r.Generation} bytes=${data.sourceBytes} retained=${i + 1} holders=3 mode=fresh-executable-required`,
  );

  const timing = tags(log.timing[i], [
    "case",
    "phase",
    "generation",
    "captureStartedUTC",
    "aReadbackUnix",
    "bReadbackUnix",
    "cPullUpdatedUnix",
    "cCompleteObservedUTC",
    "cCompleteObservedNS",
    "caseArtifactsReadyUTC",
    "caseArtifactsReadyNS",
    "independent-process-consumers",
  ]);
  assert(timing.case === name && timing.phase === phase && timing.generation === r.Generation);
  assert(timing["independent-process-consumers"] === "pending");
  const ready = timestamp(timing.caseArtifactsReadyUTC);
  const observed = timestamp(timing.cCompleteObservedUTC);
  const captureStart = timestamp(timing.captureStartedUTC);
  // The host clock can step during capture. Use the actual UTC seal rather
  // than projecting a monotonic elapsed time onto the wall clock.
  const sealedUTC = timestamp(r.SealedUTC);
  assert(
    r.SealedUTC.endsWith("Z") &&
      captureStart < sealedUTC &&
      sealedUTC <= observed &&
      observed <= ready,
    "Invalid UTC capture boundaries",
  );
  const metrics = traffic(r, log, i, name, phase, captureStart, sealedUTC);
  const elapsed = count(timing.cCompleteObservedNS);
  const [sealedNS, releasedNS, completeNS, followerNS] = times.map((n) => Math.round(n * 1e9));
  assert(elapsed >= completeNS && elapsed <= followerNS);
  // These monotonic offsets measure publication, independently of readback
  // timestamps and the later observation of C's completed pull.
  const published = r.PublishedNS;
  assert(
    Array.isArray(published) && published.length === 3 && published.every(positive),
    "Invalid replica publication times",
  );
  const [a, b, c] = published;
  const earliest = r.ReleasePolicy ? releasedNS : sealedNS;
  const latest = r.ReleasePolicy ? completeNS : releasedNS;
  assert(
    [a, b].every((n) => n >= earliest && n <= latest) && c >= completeNS && c <= elapsed,
    "Replica publication outside capture window",
  );
  // CompleteSeconds is rounded back to nanoseconds above. The two PULL
  // timestamps already use integer offsets from the same monotonic origin.
  const started = r.FollowerStartedNS;
  const request = r.FollowerRequestNS;
  assert(positive(started) && positive(request), "Invalid C PULL timestamps");
  const delay = request - started;
  assert(
    started >= completeNS && delay > 0 && delay <= 60e9 && request <= c,
    "C PULL outside start window",
  );
  // The first successful catalog GET opens the delivery window. Startup
  // time cannot pay for body bytes at C's 100 Mbit/s input gate.
  assert(
    BigInt(elapsed) - BigInt(request) >= 80n * BigInt(metrics.targets[2]),
    "C delivery exceeds 100 Mbit/s",
  );
  assert(count(timing.caseArtifactsReadyNS) >= elapsed);
  const m = r.Milestones;
  const reads = [count(timing.aReadbackUnix), count(timing.bReadbackUnix)];
  assert(
    positive(m.snapshotUnix) &&
      m.providerReleaseUnix >= m.snapshotUnix &&
      positive(m.providerReleaseUnix),
  );
  assert(reads.every((n) => n >= m.snapshotUnix && n <= count(timing.cPullUpdatedUnix)));
  assert.equal(m.firstReplicaVerifiedUnix, Math.min(...reads));
  // These observations use the same host clock, at whole-second precision.
  // C cannot start until A and B have completed and the source is closed.
  assert(
    name.startsWith("split-")
      ? m.providerReleaseUnix <= Math.min(...reads)
      : m.providerReleaseUnix >= Math.max(...reads),
  );
  assert(m.providerReleaseUnix <= count(timing.cPullUpdatedUnix));
  assert(BigInt(count(timing.cPullUpdatedUnix)) * 1_000_000_000n <= observed);
  assert(Array.isArray(m.replicas) && m.replicas.length === 2);
  reads.forEach((n, k) =>
    assert(m.replicas.some((v) => v.target === metrics.ids[k] && v.verifiedUnix === n)),
  );
  return {
    metrics,
    timing,
    publishedNS: { first: Math.min(a, b, c), a, b, c },
    follower: { cStartedNS: started, cFirstCatalogRequestNS: request, cFirstCatalogDelayNS: delay },
  };
}

function readerLog(readBytes, stage) {
  assert(
    duration(stage.seconds) &&
      positive(stage.memoryPeakBytes) &&
      stage.memoryPeakBytes <= 768 * MiB,
  );
  const [output, ...tail] = artifact(readBytes, stage.logSHA256).split("\n");
  assert(/^max (0|[1-9]\d*)$/.test(tail[6]));
  const expected = [
    "memory.max=788529152",
    "memory.peak=" + stage.memoryPeakBytes,
    "memory.swap.max=0",
    "memory.swap.current=0",
    "memory.events=low 0",
    "high 0",
    tail[6],
    "oom 0",
    "oom_kill 0",
    "oom_group_kill 0",
    "cpu.max=100000 100000",
    "pids.max=128",
    "CLEAN_TERMINAL=0",
    "",
  ];
  assert(isDeepStrictEqual(tail, expected), "Reader exit or resource evidence differs");
  return document(output);
}

function readers(data, row, results, readBytes) {
  assert(Array.isArray(row.readers) && row.readers.length === 6);
  const slots = new Set();
  const files = new Set();
  for (const entry of row.readers) {
    fields(entry, ["holder", "phase", "receiptSHA256"]);
    const { holder, phase } = entry;
    assert([0, 1, 2].includes(holder) && phases.includes(phase));
    const key = holder + "/" + phase;
    assert(!slots.has(key), "Repeated holder and phase");
    slots.add(key);
    const r = document(artifact(readBytes, entry.receiptSHA256));
    fields(r, [
      "generation",
      "inputSHA256",
      "restore",
      "verification",
      "retainedOutput",
      "immutableFiles",
      "immutableBytes",
    ]);
    assert(
      r.generation === results[phase].Generation && r.inputSHA256 === data.contentSHA256[phase],
    );
    assert(positive(r.immutableFiles) && positive(r.immutableBytes));
    const out = r.retainedOutput;
    fields(out, ["bytes", "device", "inode", "heldMountID", "modifiedNs", "changedNs"]);
    assert(
      out.bytes === data.sourceBytes && [out.device, out.inode, out.heldMountID].every(positive),
    );
    // Nanosecond timestamps can exceed Number.MAX_SAFE_INTEGER.
    assert([out.modifiedNs, out.changedNs].every((n) => Number.isInteger(n) && n > 0));
    const file = out.device + "/" + out.inode;
    assert(!files.has(file), "Reused retained output");
    files.add(file);

    fields(r.restore, ["seconds", "logSHA256", "memoryPeakBytes"]);
    fields(r.verification, ["seconds", "logSHA256", "memoryPeakBytes", "oracle"]);
    const restored = readerLog(readBytes, r.restore);
    assert(restored.format === "outpost-cli-1" && restored.revision === data.readerCommit);
    assert(
      isDeepStrictEqual(restored.result, {
        generation: r.generation,
        epoch: 1,
        sequence: phases.indexOf(phase) + 1,
        checkpointMatch: true,
        restored: {
          files: 1,
          directories: 0,
          symlinks: 0,
          aliases: 0,
          bytes: data.sourceBytes,
          implicitDirectories: 0,
        },
      }),
      "Wrong generation, checkpoint or restored file",
    );
    const oracle = readerLog(readBytes, r.verification);
    assert(
      isDeepStrictEqual(oracle, r.verification.oracle),
      "Reader oracle differs from the receipt",
    );
    assert(
      oracle.operation === "verify" && oracle.phase === phase && oracle.sha256 === r.inputSHA256,
    );
    assert(oracle.fileBytes === data.sourceBytes && oracle.bytesProcessed === data.sourceBytes);
    assert(oracle.attributesVerified === true && oracle.compressionRatio === 0);
    assert(positive(oracle.allocatedBytes) && oracle.allocatedBytes >= data.sourceBytes);
    assert(positive(oracle.maxRSSKiB) && duration(oracle.elapsedSeconds));
  }
}

// Use a single direction for all ratios. Values above one favor the pair.
// Only the four-case validator can establish the common inputs and policy.
function comparisons(captures) {
  const ratio = (a, b) => {
    const value = a / b;
    assert(duration(value), "Non-finite comparison");
    return value;
  };
  return ["complete", "split"].flatMap((policy) =>
    phases.map((phase) => {
      const row = (mode) =>
        captures.find((c) => c.name === policy + "-" + mode && c.phase === phase);
      const single = row("single");
      const paired = row("paired");
      return {
        policy,
        phase,
        sourceReadSpeedup: ratio(paired.sourceReadBytesPerSecond, single.sourceReadBytesPerSecond),
        initialBodySpeedup: ratio(
          paired.initialBodyBytesPerSecond,
          single.initialBodyBytesPerSecond,
        ),
        releaseSpeedup: ratio(single.releasedSeconds, paired.releasedSeconds),
        bothFastCompleteSpeedup: ratio(single.completeSeconds, paired.completeSeconds),
        followerObservedSpeedup: ratio(single.cCompleteObservedNS, paired.cCompleteObservedNS),
      };
    }),
  );
}

// Verify a locally assembled manifest against an independently selected commit.
// The controller must attest to the actual build, holder-to-receipt mapping,
// isolated mount sets and source-free execution. A rehearsal is never a full run.
export function validateAsymmetricSerialEvidence(data, { commit, readBytes }) {
  const checked = validateCases(data, commit, readBytes, names);
  return { ...checked, comparisons: comparisons(checked.captures) };
}

// A serial trace remains a valid measurement. Only the two paired baselines
// must independently witness overlapping primary PUTs for this AT-01 check.
// Revalidate the original evidence rather than trusting a supplied verdict.
export function verifyAsymmetricInitialConcurrency(data, options) {
  const checked = validateAsymmetricSerialEvidence(data, options);
  assert(
    checked.initialPutConcurrency.bothBaselinesObserved,
    "Missing initial PUT overlap on a paired baseline",
  );
  return checked;
}

// The controller selects the case independently of the submitted manifest.
// This check does not stand in for the four-case comparison or authorize cleanup.
export function validateAsymmetricSerialCaseEvidence(data, { commit, readBytes, expectedCase }) {
  assert(names.includes(expectedCase), "Explicit case name required");
  return {
    ...validateCases(data, commit, readBytes, [expectedCase]),
    checkedCase: expectedCase,
  };
}

function validateCases(data, commit, readBytes, expectedNames) {
  fields(data, [
    "schemaVersion",
    "sourceCommit",
    "readerCommit",
    "sourceBytes",
    "changedBytes",
    "fixtureEpochFingerprint",
    "contentSHA256",
    "cases",
  ]);
  assert(data.schemaVersion === 1 && data.sourceCommit === commit);
  assert(
    [commit, data.readerCommit].every(
      (s) => typeof s === "string" && /^[a-f0-9]{40}$/.test(s) && !/^0+$/.test(s),
    ),
  );
  assert(commit !== data.readerCommit && digest(data.fixtureEpochFingerprint));
  assert([128 * MiB, physicalBytes].includes(data.sourceBytes) && data.changedBytes === 8 * MiB);
  fields(data.contentSHA256, phases);
  assert(
    phases.every((p) => digest(data.contentSHA256[p])) &&
      data.contentSHA256.base !== data.contentSHA256.patched,
  );
  assert(Array.isArray(data.cases) && data.cases.length === expectedNames.length);
  const remaining = new Set(expectedNames);
  const captures = [];
  const operations = new Set();
  for (const row of data.cases) {
    fields(row, ["name", "producerLogSHA256", "resultSHA256", "readers"]);
    const { name } = row;
    assert(remaining.delete(name), "Repeated or unknown case");
    const result = document(artifact(readBytes, row.resultSHA256));
    fields(result, [
      "Bytes",
      "Results",
      "Replicas",
      "InProcessRecoveryDeferred",
      "FixtureEpochFingerprint",
    ]);
    assert(result.Bytes === data.sourceBytes && result.InProcessRecoveryDeferred === true);
    assert(result.FixtureEpochFingerprint === data.fixtureEpochFingerprint);
    assert(
      Array.isArray(result.Replicas) &&
        result.Replicas.length === 3 &&
        new Set(result.Replicas).size === 3,
    );
    assert(result.Replicas.every((path) => typeof path === "string" && path.length > 0));
    const log = readAsymmetricSerialTranscript(
      artifact(readBytes, row.producerLogSHA256),
      name,
      data.sourceBytes,
      data.fixtureEpochFingerprint,
    );
    checkSourceOracle(data, log.oracle);
    fields(result.Results, phases);
    const [base, patched] = phases.map((phase) => {
      const r = result.Results[phase];
      assert(digest(r.Operation) && !operations.has(r.Operation), "Invalid or repeated operation");
      operations.add(r.Operation);
      const { metrics, timing, publishedNS, follower } = capture(data, name, phase, r, log);
      const { ids, ...totals } = metrics;
      captures.push({
        name,
        phase,
        generation: r.Generation,
        ...totals,
        sourceReadBytes: r.SourceBytes,
        initialBytes: r.InitialBytes,
        retryBytes: r.RetryBytes,
        ciphertextReadbackBytes: r.CiphertextReadbackBytes,
        sealedSeconds: r.SealedSeconds,
        publishedNS,
        sourceReadBytesPerSecond: r.SourceReadBytesPerSecond,
        initialBodyBytesPerSecond: r.InitialBodyBytesPerSecond,
        verifiedSecondsFromSnapshot: {
          first: r.Milestones.firstReplicaVerifiedUnix - r.Milestones.snapshotUnix,
          a: count(timing.aReadbackUnix) - r.Milestones.snapshotUnix,
          b: count(timing.bReadbackUnix) - r.Milestones.snapshotUnix,
        },
        ...follower,
        cPullUpdateSecondsFromSnapshot: count(timing.cPullUpdatedUnix) - r.Milestones.snapshotUnix,
        cCompleteObservedNS: count(timing.cCompleteObservedNS),
        releasedSeconds: r.ReleasedSeconds,
        completeSeconds: r.CompleteSeconds,
        followerSeconds: r.FollowerSeconds,
      });
      return { ids, timing };
    });
    assert(
      isDeepStrictEqual(base.ids, patched.ids) &&
        base.timing.generation !== patched.timing.generation,
    );
    assert(base.timing.caseArtifactsReadyUTC === patched.timing.caseArtifactsReadyUTC);
    // Both elapsed times end at the same monotonic reading. Their difference
    // must cover the whole first capture, including its follower.
    const before = count(base.timing.caseArtifactsReadyNS);
    const after = count(patched.timing.caseArtifactsReadyNS);
    assert(before - after >= Math.round(result.Results.base.FollowerSeconds * 1e9));
    assert(after >= Math.round(result.Results.patched.FollowerSeconds * 1e9));
    readers(data, row, result.Results, readBytes);
  }
  assert.equal(remaining.size, 0);
  const overlapNS = {};
  for (const row of captures) {
    if (row.phase === "base" && row.name.endsWith("-paired")) {
      overlapNS[row.name] = row.largePutOverlapNS;
    }
  }
  const bothBaselinesObserved =
    Object.keys(overlapNS).length === 2
      ? overlapNS["complete-paired"] > 0 && overlapNS["split-paired"] > 0
      : null;
  return {
    sourceCommit: commit,
    initialPutConcurrency: { overlapNS, bothBaselinesObserved },
    sourceBytes: data.sourceBytes,
    captures,
    checkedRestores: 6 * expectedNames.length,
    fullProductAcceptance: false,
  };
}
