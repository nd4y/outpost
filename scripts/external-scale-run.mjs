// Check the Go producer transcript against separately collected owner inputs.
// This does not verify how the inputs were obtained, resource ceilings, or
// the seven offline consumers. Never convert a producer pass to full recovery.
import { createHash } from "node:crypto";
import { validateExternalAdmission } from "./external-scale-admission.mjs";
import { validateExternalHTTP, validateExternalDownload } from "./external-scale-http.mjs";
import { validateExternalWriters } from "./external-scale-writers.mjs";
import { readWorkerUsage } from "./worker-usage.mjs";

const testName = "TestFullGenerationExternalScale";
const phases = ["base", "patched", "unchanged"];
const protocols = ["s3", "webdav"];

function check(value) {
  if (!value) throw new Error("external scale transcript or owner profile mismatch");
}

function validateRun(log, profile) {
  const {
    sourceBytes,
    closureBytes,
    entries,
    slots,
    volumeBytes,
    generations,
    readbackAge,
    startedUnix,
    finishedUnix,
  } = profile;
  check([128 * 1024 ** 2, 100 * 1024 ** 3].includes(sourceBytes));
  check([0, 3600, 86400].includes(readbackAge));
  check(
    [startedUnix, finishedUnix].every((v) => Number.isSafeInteger(v) && v > 0) &&
      startedUnix <= finishedUnix,
  );
  const ids = phases.map((name) => generations[name]);
  check(
    new Set(ids).size === 3 &&
      ids.every((id) => typeof id === "string" && /^(?!0{64}$)[a-f0-9]{64}$/.test(id)),
  );
  check(typeof log === "string" && log.length > 0 && log.length <= 1024 ** 2 && log.endsWith("\n"));
  const lines = log.slice(0, -1).split("\n");
  check(lines.length <= 128 && lines.every((l) => l.length <= 8192 && /^[\x20-\x7e]+$/.test(l)));
  let i = 0;
  function exact(expected) {
    check(lines[i++] === expected);
  }
  function next() {
    const row = /^    (?:scale|part_intervals)_linux_test\.go:[1-9]\d*: (.+)$/.exec(lines[i++]);
    check(row);
    return row[1];
  }
  function tail(label) {
    const row = next();
    check(row.startsWith(label));
    return row.slice(label.length);
  }
  function elapsed(suffix) {
    const row = lines[i++];
    const label = (suffix ? "    " : "") + "--- PASS: " + testName + suffix + " (";
    check(row.startsWith(label));
    const time = /^((?:0|[1-9]\d{0,6})\.\d{2})s\)$/.exec(row.slice(label.length));
    check(time && Number(time[1]) > 0);
    return Number(time[1]);
  }
  const admission = [],
    targets = {};
  exact("=== RUN   " + testName);
  check(
    next() ===
      "EXTERNAL_SCALE_READBACK maximum-age-seconds=" +
        readbackAge +
        " fresh-recovery-required=true",
  );
  for (let holder = 0; holder < 3; holder++) {
    admission.push(next());
    check(next() === "EXTERNAL_SCALE_HOLDER_READY holder=" + holder + " retained-generations=3");
  }
  let executorOrder, previousTarget;
  for (const protocol of protocols) {
    exact("=== RUN   " + testName + "/" + protocol);
    admission.push(next());
    const measured = {};
    let target;
    for (const phase of phases) {
      const generation = generations[phase];
      const loc = "protocol=" + protocol + " phase=" + phase;
      const unchanged = phase === "unchanged" ? next() : null;
      const writers = next(),
        workers = [],
        usage = [],
        caches = [];
      for (let n = 0; n < 3; n++) {
        const prefix = loc + " worker=" + n;
        if (readbackAge !== 0) {
          const cache = /^records=(\d+) preserved=(\d+) oldest=(\d+)$/.exec(
            tail("EXTERNAL_SCALE_CACHE " + prefix + " "),
          );
          check(
            cache &&
              cache
                .slice(1)
                .every((x) => Number.isSafeInteger(Number(x)) && x === String(Number(x))),
          );
          const [, records, preserved, oldest] = cache.map(Number);
          caches.push({ records, preserved, oldest });
        }
        const row = /^(\S+) counts=(\S+)$/.exec(tail("EXTERNAL_SCALE_HTTP " + prefix + " usage="));
        check(row);
        usage.push(row[1]);
        workers.push(row[2]);
      }
      const parent = tail("EXTERNAL_SCALE_HTTP " + loc + " worker=parent counts=");
      const capture = next();
      const window = validateExternalWriters({
        protocol,
        phase,
        sourceBytes,
        capture,
        writers,
        unchanged,
      });
      // The parent times all three children from before launch until all
      // have exited. The buckets partition that interval, including time
      // with no successful part in flight. The phase also includes setup.
      const maxElapsedNS = window.activeNS.reduce((sum, ns) => sum + BigInt(ns), 0n);
      const workerUsage = usage.map((raw) => readWorkerUsage(raw, maxElapsedNS));
      // In this corpus the last signed kit is unchanged and the catalog
      // fits in a single target part. Repeated attempts stay in the totals.
      if (phase === "unchanged") check(window.parts === 1 && window.dependencyBytes === 0);
      const network = validateExternalHTTP({
        protocol,
        phase,
        generation,
        readbackAge,
        putBytes: window.putBytes,
        workers,
        parent,
        caches,
      });
      target ??= network.target;
      executorOrder ??= network.executors;
      check(network.target === target && target !== previousTarget);
      check(network.executors.every((id, n) => id === executorOrder[n]));
      let sentParts = 0n;
      let sentMetadata = 0n;
      for (const [n, { result, http }] of network.workers.entries()) {
        // A successful durable part must have been sent by this worker.
        // Probe, other metadata and retries cannot replace that body.
        check(
          http.objectRequestBytes >= window.workerBytes[n] &&
            http.putRequests >= window.workerParts[n] + 2,
        );
        // Each accepted dependency first returned 404 to ReadPart. Those
        // responses contribute no part bytes. At most one successful key
        // is the signed catalog, which fits in an 8 MiB part. A bounded
        // GET reads at most one extra overflow byte, even on an error.
        const missing = Math.max(0, window.workerParts[n] - 1);
        const partReads = Math.ceil(http.objectResponseBytes / (8 * 2 ** 20 + 1));
        // Two probe reads, the plan binding, marker and descriptor use
        // separate keys. Older PUT retries can skip a fresh read.
        check(http.getRequests >= 5 + missing + partReads);
        sentParts += BigInt(http.objectRequestBytes);
        sentMetadata += BigInt(http.requestBytes - http.objectRequestBytes);
        const observed = result.Receipt.observedUnix;
        check(observed >= startedUnix && observed <= finishedUnix);
      }
      // Both sides include repeated part bodies, including catalog parts.
      // Interrupted requests can raise the sent count in either category.
      check(
        sentParts >= BigInt(window.partBytes) &&
          sentMetadata >= BigInt(window.putBytes - window.partBytes),
      );
      if (readbackAge !== 0 && phase !== "base") {
        const prior = measured[phase === "patched" ? "base" : "patched"].network.caches;
        for (const [n, c] of caches.entries()) {
          check(c.preserved <= prior[n].records);
          if (phase === "unchanged")
            check(c.records === prior[n].records && c.oldest === prior[n].oldest);
        }
      }
      measured[phase] = { window, network, workerUsage };
    }
    previousTarget = target;
    admission.push(next());
    const download = validateExternalDownload(
      tail("EXTERNAL_SCALE_HTTP protocol=" + protocol + " phase=recover counts="),
      sourceBytes,
    );
    check(download.objectResponseBytes >= closureBytes);
    check(next() === "EXTERNAL_SCALE_RECOVERED protocol=" + protocol + " retained-generations=3");
    targets[protocol] = { phases: measured, download };
  }
  exact("=== NAME  " + testName);
  admission.push(next());
  const checks = validateExternalAdmission({
    sourceBytes,
    closureBytes,
    entries,
    slots,
    volumeBytes,
    lines: admission,
  });
  check(
    next() ===
      "EXTERNAL_SCALE_PASS source-bytes=" +
        sourceBytes +
        " holders=3 upload-processes=3 protocols=2 retained-generations=3 standalone-consumers-pending=true",
  );
  const seconds = elapsed("");
  let total = 0;
  for (const protocol of protocols) {
    const duration = elapsed("/" + protocol);
    const covered = Object.values(targets[protocol].phases).reduce(
      (sum, p) => sum + p.window.seconds,
      0,
    );
    // Go prints test seconds to centiseconds and phase seconds to microseconds.
    check(duration + 0.006 >= covered);
    targets[protocol].seconds = duration;
    total += duration;
  }
  check(seconds + 0.016 >= total && seconds <= finishedUnix - startedUnix + 1.006);
  exact("PASS");
  check(i === lines.length);
  return {
    transcriptSHA256: createHash("sha256").update(log).digest("hex"),
    sourceBytes,
    closureBytes,
    entries,
    slots,
    volumeBytes,
    generations: { ...generations },
    readbackAge,
    startedUnix,
    finishedUnix,
    checks,
    targets,
    seconds,
    standaloneConsumersPending: true,
  };
}

export function validateExternalScaleRun(log, profile) {
  try {
    return validateRun(log, profile);
  } catch {
    throw new Error("invalid external scale producer evidence");
  }
}
