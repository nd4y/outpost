import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { validateExternalScaleRun } from "./external-scale-run.mjs";

const MiB = 1024 ** 2,
  GiB = 1024 * MiB;
const hash = (value) => createHash("sha256").update(value).digest("hex");
const testName = "TestFullGenerationExternalScale";
function usage(i) {
  // The last child is exactly at the upper rounding boundary of its phase.
  return {
    elapsedNS: i === 17 ? 12_345_678_500 : 12_345_677_983 + i,
    userUS: 13_000_000 + i,
    systemUS: 100_000 + i,
    peakRSSKiB: 32768 + i,
  };
}

function counts(bytes, received) {
  const puts = bytes ? 12 : 0;
  const moves = 0;
  return {
    requests: 205 + puts + moves,
    getRequests: 205,
    putRequests: puts,
    moveRequests: moves,
    requestBytes: bytes,
    objectRequestBytes: bytes ? bytes - 3000 : 0,
    repeatedRequestBytes: 0,
    responseBytes: received + 1024,
    objectResponseBytes: received,
    stagingResponseBytes: 0,
    incomplete: false,
  };
}

// Synthetic transcript. Every phase is checked against separate owner
// observations. A passing model never substitutes for a physical run.
function example(readbackAge, slots) {
  const sourceBytes = 128 * MiB,
    closureBytes = 139 * MiB,
    entries = 23,
    volumeBytes = 40 * GiB;
  const generations = {
    base: hash("base"),
    patched: hash("patched"),
    unchanged: hash("unchanged"),
  };
  const startedUnix = 1700000000;
  const profile = {
    sourceBytes,
    closureBytes,
    entries,
    slots,
    volumeBytes,
    readbackAge,
    generations,
    startedUnix,
    finishedUnix: startedUnix + 245,
  };
  const rows = ["=== RUN   " + testName];
  const add = (row) => rows.push("    scale_linux_test.go:101: " + row);
  let remaining = 7;
  function admission(stage) {
    const needed = remaining * (closureBytes + 65536 * entries) + slots * sourceBytes + 4 * GiB;
    add(
      "EXTERNAL_SCALE_ADMISSION stage=" +
        stage +
        " histories=" +
        remaining +
        " recovery-slots=" +
        slots +
        " closure-bytes=" +
        closureBytes +
        " entries=" +
        entries +
        " available-bytes=" +
        (volumeBytes - 2 * GiB - (7 - remaining) * closureBytes) +
        " reserve-bytes=" +
        volumeBytes / 5 +
        " needed-bytes=" +
        needed +
        " available-inodes=400000 needed-inodes=" +
        (32768 + 4 * remaining * entries),
    );
    remaining--;
  }
  add(
    "EXTERNAL_SCALE_READBACK maximum-age-seconds=" + readbackAge + " fresh-recovery-required=true",
  );
  for (let n = 0; n < 3; n++) {
    admission("holder-" + n);
    add("EXTERNAL_SCALE_HOLDER_READY holder=" + n + " retained-generations=3");
  }
  let child = 0;
  for (const protocol of ["s3", "webdav"]) {
    rows.push("=== RUN   " + testName + "/" + protocol);
    admission(protocol + "-upload");
    for (const [phase, generation] of Object.entries(generations)) {
      const loc = "protocol=" + protocol + " phase=" + phase;
      const base = phase === "base",
        repeat = phase === "unchanged";
      const partBytes = base ? sourceBytes + 2000 : repeat ? 4000 : 10 * MiB + 2000;
      const split = base
        ? [48 * MiB, 40 * MiB, 40 * MiB + 2000]
        : repeat
          ? [0, 2000, 0]
          : [5 * MiB, 5 * MiB, 2000];
      const parts = base ? [6, 5, 6] : repeat ? [0, 1, 0] : [1, 1, 1];
      const active = repeat ? [12_344_778_500, 900000, 0, 0] : [12_350_000_000, 20, 50, 8500000];
      if (repeat)
        add(
          "EXTERNAL_SCALE_UNCHANGED_PARTS protocol=" +
            protocol +
            " catalog-body-bytes=4000 dependency-body-bytes=0 total-part-body-bytes=4000",
        );
      add(
        "successful part writes phase=" +
          protocol +
          "-" +
          phase +
          " per-worker-parts=[" +
          parts.join(" ") +
          "] per-worker-bytes=[" +
          split.join(" ") +
          "] " +
          active.map((v, n) => "active-" + n + "-ns=" + v).join(" "),
      );
      for (let n = 0; n < 3; n++) {
        const who = loc + " worker=" + n;
        const oldest = startedUnix + (protocol === "s3" ? 10 : 120) + n;
        if (readbackAge)
          add(
            "EXTERNAL_SCALE_CACHE " +
              who +
              " records=" +
              (base ? 16 : 17) +
              " preserved=" +
              (base ? 0 : repeat ? 17 : 14) +
              " oldest=" +
              oldest,
          );
        const receipt = {
          targetProfile: hash(protocol),
          generation,
          operationId: hash(protocol + "/" + phase + "/" + generation),
          executor: hash("worker" + n),
          verification: !base && readbackAge ? "cached-target-readback" : "full-target-readback",
          observedUnix: oldest,
        };
        const worker = {
          result: { Receipt: receipt, CleanupPending: false },
          http: counts(split[n] + 3000, base || !readbackAge ? sourceBytes + 10000 : 20000),
        };
        // The target saw two complete catalog PUT bodies for one durable
        // key. The retry remains in both body totals, not the writer count.
        if (repeat && n === 1) {
          worker.http.requestBytes += 2000;
          worker.http.objectRequestBytes += 2000;
          worker.http.repeatedRequestBytes = 2000;
        }
        const reading = JSON.stringify(usage(child++));
        add(`EXTERNAL_SCALE_HTTP ${who} usage=${reading} counts=${JSON.stringify(worker)}`);
      }
      add(
        "EXTERNAL_SCALE_HTTP " + loc + " worker=parent counts=" + JSON.stringify(counts(0, 2000)),
      );
      add(
        "EXTERNAL_SCALE_CAPTURE " +
          loc +
          " source-bytes=" +
          sourceBytes +
          " received-put-body-bytes=" +
          (partBytes + 9000) +
          " part-body-bytes=" +
          partBytes +
          " parts=" +
          parts.reduce((a, b) => a + b, 0) +
          " actors=" +
          (repeat ? 1 : 3) +
          " peak=" +
          (repeat ? 1 : 3) +
          (protocol === "webdav" && repeat ? " seconds=12.345678" : " seconds=25.123456"),
      );
    }
    admission(protocol + "-recover");
    add(
      "EXTERNAL_SCALE_HTTP protocol=" +
        protocol +
        " phase=recover counts=" +
        JSON.stringify(counts(0, closureBytes + 10000)),
    );
    add("EXTERNAL_SCALE_RECOVERED protocol=" + protocol + " retained-generations=3");
  }
  rows.push("=== NAME  " + testName);
  admission("consumers");
  add(
    "EXTERNAL_SCALE_PASS source-bytes=" +
      sourceBytes +
      " holders=3 upload-processes=3 protocols=2 retained-generations=3 standalone-consumers-pending=true",
  );
  rows.push(
    "--- PASS: " + testName + " (241.01s)",
    "    --- PASS: " + testName + "/s3 (100.20s)",
    "    --- PASS: " + testName + "/webdav (112.40s)",
    "PASS",
  );
  return [rows.join("\n") + "\n", profile];
}

for (const [age, slots] of [
  [0, 7],
  [3600, 1],
  [86400, 7],
]) {
  const [log, profile] = example(age, slots);
  const report = validateExternalScaleRun(log, profile);
  assert.equal(report.transcriptSHA256, hash(log));
  assert.equal(report.standaloneConsumersPending, true);
  assert.equal(report.checks.length, 8);
  assert.equal(report.targets.s3.phases.base.window.peak, 3);
  assert.equal(report.targets.webdav.phases.unchanged.window.actors, 1);
  assert.equal(report.targets.webdav.phases.patched.network.caches.length, age ? 3 : 0);
  let child = 0;
  for (const protocol of ["s3", "webdav"]) {
    for (const phase of ["base", "patched", "unchanged"]) {
      assert.deepEqual(report.targets[protocol].phases[phase].workerUsage, [
        usage(child++),
        usage(child++),
        usage(child++),
      ]);
    }
  }
  assert.equal(child, 18);
  const reject = (text, expected = profile) =>
    assert.throws(
      () => validateExternalScaleRun(text, expected),
      /^Error: invalid external scale producer evidence$/,
    );
  const lines = log.trimEnd().split("\n");
  for (let i = 0; i < lines.length; i++) {
    const copy = lines.slice();
    copy.splice(i, 1);
    reject(copy.join("\n") + "\n");
    copy.splice(i, 0, lines[i], lines[i]);
    reject(copy.join("\n") + "\n");
  }
  for (const change of [
    { sourceBytes: 100 * GiB },
    { closureBytes: profile.closureBytes - 1 },
    { entries: profile.entries + 1 },
    { slots: slots === 1 ? 7 : 1 },
    { volumeBytes: profile.volumeBytes * 2 },
    { startedUnix: profile.startedUnix + 50, finishedUnix: profile.finishedUnix + 50 },
    { finishedUnix: profile.startedUnix + 120 },
    { readbackAge: age === 0 ? 3600 : 0 },
    { generations: { ...profile.generations, base: hash("foreign") } },
    { generations: { ...profile.generations, patched: profile.generations.base } },
  ])
    reject(log, { ...profile, ...change });
  function replace(a, b) {
    const text = log.replace(a, b);
    assert.notEqual(log, text);
    reject(text);
  }
  replace("standalone-consumers-pending=true", "standalone-consumers-pending=false");
  replace("actors=1 peak=1", "actors=3 peak=3");
  replace("s3 (100.20s)", "s3 (20.01s)");
  replace("(241.01s)", "(202.12s)");
  replace(hash("worker0"), hash("swapped"));
  replace(hash("s3"), hash("foreign"));
  replace(new RegExp(hash("webdav"), "g"), hash("s3"));
  replace('"incomplete":false', '"incomplete":true');
  replace('"objectRequestBytes":50331648', '"objectRequestBytes":10');
  // Total bytes and the successful writer's 2000-byte contribution alone
  // cannot detect a one-byte shift between repeated part and metadata PUTs.
  const sent = '"requestBytes":7000,"objectRequestBytes":4000';
  for (const parts of [3999, 4001]) {
    replace(sent, `"requestBytes":7000,"objectRequestBytes":${parts}`);
  }
  // An interrupted request can leave either sent counter one byte higher.
  for (const parts of [4000, 4001]) {
    const extra = log.replace(sent, `"requestBytes":7001,"objectRequestBytes":${parts}`);
    assert.notEqual(extra, log);
    assert.equal(validateExternalScaleRun(extra, profile).transcriptSHA256, hash(extra));
  }
  // Six successful keys include at least five misses. Reading 128 MiB
  // plus 10000 bytes takes 17 part GETs. Five GETs use non-part keys.
  const calls = '"requests":217,"getRequests":205';
  const low = log.replace(calls, '"requests":39,"getRequests":27');
  assert.notEqual(low, log);
  assert.equal(validateExternalScaleRun(low, profile).transcriptSHA256, hash(low));
  replace(calls, '"requests":38,"getRequests":26');
  replace('"objectResponseBytes":145762064', '"objectResponseBytes":134217728');
  const first = JSON.stringify(usage(0));
  replace("worker=0 usage=", "worker=0  usage=");
  replace("worker=1 usage=", "worker=2 usage=");
  replace("phase=patched worker=0 usage=", "phase=base worker=0 usage=");
  replace("usage=" + first + " counts=", "counts=");
  replace("usage=" + first, "usage=" + first + " usage=" + first);
  replace(first + " counts=", first + "  counts=");
  replace(first, first.replace("{", "{ "));
  replace(first, first.replace("32768", "0"));
  replace("worker=parent counts=", "worker=parent usage=" + first + " counts=");
  replace("phase=recover counts=", "phase=recover usage=" + first + " counts=");
  // One ns too long for the children, well within the whole phase.
  replace('"elapsedNS":12345677983', '"elapsedNS":12358500071');
  replace("active-0-ns=12344778500", "active-0-ns=12344777990");
  // The final child exactly fits its window and the phase rounding allowance.
  replace('"elapsedNS":12345678500', '"elapsedNS":12345678501');
  replace("seconds=12.345678", "seconds=12.345677");
  replace("=== NAME  ", "=== RUN   ");
  if (age) {
    replace("records=17 preserved=14", "records=17 preserved=12");
    replace(/(phase=unchanged worker=0 records=17 preserved=17 oldest=)1700000010/, "$11700000011");
  }
  reject(log + "FAIL\n");
  reject(log.slice(0, -1));
}
