// Bind component observations to the exact checkout, including opt-in tests
// skipped in an ordinary run. Never infer scenario acceptance from the counts.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname } from "node:path/posix";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { createGoTestObserver } from "./go-test-events.mjs";
import { createMixedLineage } from "./operational-evidence.mjs";
import { readAccountUsage } from "./worker-usage.mjs";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const modulePath = "github.com/nd4y/outpost/";
const workerPackage = modulePath + "internal/worker";
const linkTest = "TestBootstrapLinkBudgetPacesSharedS3AndWebDAVBodyTraffic";
const uploadPackage = modulePath + "internal/upload";
const handoffTest = "TestQueueSIGKILLHandoffAndReplay";
const accountTest = "TestThreeIndependentAccountsAndRestrictedHolder";
const historyPackage = modulePath + "internal/peer";
const historyTest = "TestOfflineHistoryAcrossMaintenanceAndPolicyChange";
const sqlitePackage = modulePath + "internal/sourceagent";
const operationalTest = "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance";
const sqliteTest = "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites";
const historyFields = [
  "updates",
  "authorityDays",
  "fileBytes",
  "finalSequence",
  "maintenanceRuns",
  "offlineUpdatesNS",
  "completeBefore",
  "completeAfter",
  "pullAttempts",
  "receivedObjectBytes",
  "pendingRestoreNS",
  "manualPullNS",
  "initialRestoreNS",
  "latestRestoreNS",
];
const historyLine = new RegExp(
  "^[ \\t]*(?:offline_history_linux_test\\.go:[1-9]\\d*: )?OUTPOST_OFFLINE_HISTORY " +
    historyFields.map((field) => field + "=([1-9]\\d{0,15})").join(" ") +
    "(?:\\r?\\n)?$",
);

function historyMeasurement(output, expectedUpdates) {
  const fields = historyLine.exec(output);
  assert(fields, "malformed offline history measurement");
  const values = Object.fromEntries(historyFields.map((key, i) => [key, Number(fields[i + 1])]));
  // The explicit retry measures a complete transfer, not the bridge discovery deadline.
  assert(
    Object.values(values).every(Number.isSafeInteger) &&
      values.updates === expectedUpdates &&
      values.authorityDays === 187 &&
      values.fileBytes === 65536 &&
      values.finalSequence === expectedUpdates + 1 &&
      values.maintenanceRuns === 2 * expectedUpdates &&
      values.completeBefore === 1 &&
      values.completeAfter === 2 &&
      values.pullAttempts === 2,
    "inconsistent offline history measurement",
  );
  return values;
}

function maintenanceMeasurement(output, expectedUpdates) {
  const match =
    /^[ \t]*(?:offline_history_linux_test\.go:[1-9]\d*: )?OUTPOST_HISTORY_MAINTENANCE updates=([1-9]\d{0,2}) maintenanceRuns=([1-9]\d{0,2}) removedObjects=([1-9]\d{0,7}) totalNS=([1-9]\d{0,15}) maxNS=([1-9]\d{0,15})(?:\r?\n)?$/.exec(
      output,
    );
  assert(match, "malformed offline history maintenance");
  const [updates, maintenanceRuns, removedObjects, totalNS, maxNS] = match.slice(1).map(Number);
  // One nonempty deletion pass on each of A and B. The fixture measures
  // serial Maintain calls. The longest call must fit alongside the others.
  assert(
    updates === expectedUpdates &&
      maintenanceRuns === 2 * updates &&
      removedObjects >= maintenanceRuns &&
      removedObjects <= 4 * 32768 * maintenanceRuns &&
      Number.isSafeInteger(totalNS) &&
      Number.isSafeInteger(maxNS) &&
      BigInt(maxNS) + BigInt(maintenanceRuns - 1) <= BigInt(totalNS) &&
      BigInt(totalNS) <= BigInt(maxNS) * BigInt(maintenanceRuns),
    "inconsistent offline history maintenance",
  );
  return { updates, maintenanceRuns, removedObjects, totalNS, maxNS };
}

function sqliteMeasurement(output, expectedVersion) {
  const match =
    /^[ \t]*(?:prepared_application_linux_test\.go:[1-9]\d*: )?OUTPOST_SQLITE_RECOVERY version=([12]) rows=512 bytes=([1-9]\d{0,15}) exportNS=([1-9]\d{0,15}) recoveryNS=([1-9]\d{0,15}) sha256Matched=true(?:\r?\n)?$/.exec(
      output,
    );
  assert(match, "malformed SQLite recovery");
  const [version, bytes, exportNS, recoveryNS] = match.slice(1).map(Number);
  assert(
    version === expectedVersion && [bytes, exportNS, recoveryNS].every(Number.isSafeInteger),
    "inconsistent SQLite recovery",
  );
  return { version, rows: 512, bytes, exportNS, recoveryNS, sha256Matched: true };
}

// Admit only timing and count fields from the joined application scenario.
function operationalFollower(output, expected) {
  const m =
    /^[ \t]*(?:operational_(?:follower|profile)_linux_test\.go:[1-9]\d*: )?OPERATIONAL_FOLLOWER_PASS expected=([12]) firstAttemptObservedNS=([1-9]\d{0,10}) completeObservedNS=([1-9]\d{0,15})(?:\r?\n)?$/.exec(
      output,
    );
  assert(m && Number(m[1]) === expected, "invalid operational follower order");
  const firstAttemptObservedNS = Number(m[2]),
    completeObservedNS = Number(m[3]);
  assert(
    firstAttemptObservedNS <= 60_000_000_000 &&
      firstAttemptObservedNS <= completeObservedNS &&
      Number.isSafeInteger(completeObservedNS),
    "invalid operational follower time",
  );
  return { firstAttemptObservedNS, completeObservedNS };
}

const applicationFields = [
  "refusedPuts",
  "sourceReopens",
  "removedObjectsB",
  "followerBytes",
  "restores",
  "rowsPerRestore",
  "baseBytes",
  "nextBytes",
  "exportNS",
  "baseNS",
  "nextNS",
  "firstPullNS",
  "maintenanceNS",
  "isolatedRestoreNS",
  "catchUpNS",
  "finalRestoresNS",
];
const applicationLine = new RegExp(
  "^[ \\t]*(?:operational_profile_linux_test\\.go:[1-9]\\d*: )?OUTPOST_OPERATIONAL_SQLITE captures=2 holders=3 " +
    applicationFields.map((name) => name + "=([1-9]\\d{0,15})").join(" ") +
    "(?:\\r?\\n)?$",
);
function operationalMeasurement(output, followers) {
  const match = applicationLine.exec(output);
  assert(match && followers.length === 2, "malformed operational SQLite measurement");
  const values = Object.fromEntries(applicationFields.map((key, i) => [key, Number(match[i + 1])]));
  assert(
    Object.values(values).every(Number.isSafeInteger) &&
      values.sourceReopens === 1 &&
      values.restores === 6 &&
      values.rowsPerRestore === 512 &&
      values.baseBytes <= 8 * 1024 * 1024 &&
      values.nextBytes <= 8 * 1024 * 1024 &&
      values.firstPullNS === followers[0].completeObservedNS &&
      values.catchUpNS === followers[1].completeObservedNS,
    "inconsistent operational SQLite measurement",
  );
  return { captures: 2, holders: 3, ...values, followers };
}

const costFields = [
  "elapsedNS",
  "selfCPUUS",
  "childrenCPUUS",
  "processMaxRSSKiB",
  "childMaxRSSKiB",
  "baseCalls",
  "baseIn",
  "baseOut",
  "basePuts",
  "nextCalls",
  "nextIn",
  "nextOut",
  "nextPuts",
  "sharedObjects",
  "addedObjects",
  "oldOnlyObjects",
  "sharedBytes",
  "addedBytes",
  "oldOnlyBytes",
  "catalogBytes",
  "allocatedA",
  "allocatedB",
  "allocatedC",
];
const costLine = new RegExp(
  "^[ \\t]*(?:operational_profile_linux_test\\.go:[1-9]\\d*: )?OUTPOST_SQLITE_COST " +
    costFields.map((name) => name + "=(0|[1-9]\\d{0,15})").join(" ") +
    "(?:\\r?\\n)?$",
);
function sequentialOperationNS(application) {
  return [
    "exportNS",
    "baseNS",
    "nextNS",
    "firstPullNS",
    "maintenanceNS",
    "isolatedRestoreNS",
    "catchUpNS",
    "finalRestoresNS",
  ].reduce((total, key) => total + application[key], 0);
}
function operationalCostMeasurement(output, application) {
  const match = costLine.exec(output);
  assert(match, "malformed operational cost measurement");
  const values = Object.fromEntries(costFields.map((key, i) => [key, Number(match[i + 1])]));
  const sequential = sequentialOperationNS(application);
  assert(
    Object.values(values).every(Number.isSafeInteger) &&
      Number.isSafeInteger(sequential) &&
      values.elapsedNS >= sequential &&
      values.selfCPUUS > 0 &&
      values.childrenCPUUS > 0 &&
      values.processMaxRSSKiB > 0 &&
      values.childMaxRSSKiB > 0 &&
      values.baseIn > 0 &&
      values.baseOut > 0 &&
      values.nextIn > 0 &&
      values.nextOut >= application.followerBytes &&
      values.basePuts > 0 &&
      values.nextPuts > 0 &&
      values.baseCalls >= values.basePuts &&
      values.nextCalls >= values.nextPuts + application.refusedPuts &&
      (values.sharedBytes === 0) === (values.sharedObjects === 0) &&
      values.sharedBytes >= values.sharedObjects &&
      values.oldOnlyObjects > 0 &&
      values.addedObjects > 0 &&
      values.addedBytes >= values.addedObjects &&
      values.oldOnlyObjects <= application.removedObjectsB &&
      values.oldOnlyBytes >= values.oldOnlyObjects &&
      values.sharedObjects + values.oldOnlyObjects <= 32768 &&
      values.sharedObjects + values.addedObjects <= 32768 &&
      values.catalogBytes > 0 &&
      values.catalogBytes <= 2 * 8 * 1024 * 1024 &&
      [values.allocatedA, values.allocatedB, values.allocatedC].every((n) => n % 512 === 0),
    "inconsistent operational cost measurement",
  );
  return values;
}

const kitFields = [
  "exportNS",
  "restoreNS",
  "objects",
  "logicalBytes",
  "allocatedBytes",
  "rows",
  "restores",
];
const kitLine = new RegExp(
  "^[ \\t]*(?:operational_profile_linux_test\\.go:[1-9]\\d*: )?OUTPOST_SQLITE_KIT " +
    kitFields.map((name) => name + "=(0|[1-9]\\d{0,15})").join(" ") +
    "(?:\\r?\\n)?$",
);
function operationalKitMeasurement(output, application, cost, mixed) {
  const match = kitLine.exec(output);
  assert(match, "malformed operational kit measurement");
  const kit = Object.fromEntries(kitFields.map((key, i) => [key, Number(match[i + 1])]));
  const elapsed = sequentialOperationNS(application) + kit.exportNS + kit.restoreNS;
  assert(
    Object.values(kit).every(Number.isSafeInteger) &&
      Number.isSafeInteger(elapsed) &&
      elapsed <= cost.elapsedNS &&
      kit.exportNS > 0 &&
      kit.restoreNS > 0 &&
      (mixed
        ? kit.objects > 0 &&
          kit.logicalBytes > 0 &&
          kit.objects < cost.oldOnlyObjects + cost.sharedObjects &&
          kit.logicalBytes < cost.oldOnlyBytes + cost.sharedBytes
        : kit.objects === cost.oldOnlyObjects + cost.sharedObjects &&
          kit.logicalBytes === cost.oldOnlyBytes + cost.sharedBytes) &&
      kit.allocatedBytes % 512 === 0 &&
      kit.rows === application.rowsPerRestore &&
      kit.restores === 1,
    "inconsistent operational kit measurement",
  );
  return kit;
}

const volumeFields = [
  "registered",
  "filesystems",
  "reopened",
  "finalChecks",
  "sourceCapacity",
  "sourceReserve",
  "holderCapacity",
  "holderReserve",
];
const volumeLine = new RegExp(
  "^[ \\t]*(?:operational_profile_linux_test\\.go:[1-9]\\d*: )?OUTPOST_SQLITE_VOLUMES " +
    volumeFields.map((name) => name + "=([1-9]\\d{0,11})").join(" ") +
    "(?:\\r?\\n)?$",
);
function operationalVolumeMeasurement(output, mixed) {
  const match = volumeLine.exec(output);
  assert(match, "malformed operational volumes measurement");
  const volumes = Object.fromEntries(volumeFields.map((key, i) => [key, Number(match[i + 1])]));
  assert(
    volumes.registered === 4 &&
      volumes.filesystems === 1 &&
      volumes.reopened === volumes.registered &&
      volumes.finalChecks === volumes.registered &&
      ((volumes.sourceCapacity === 150 * 1024 * 1024 &&
        volumes.holderCapacity === 300 * 1024 * 1024) ||
        (mixed &&
          volumes.sourceCapacity === 2000 * 1024 * 1024 &&
          volumes.holderCapacity === 500 * 1024 ** 3)) &&
      volumes.sourceReserve * 5 === volumes.sourceCapacity &&
      volumes.holderReserve * 5 === volumes.holderCapacity,
    "inconsistent operational volumes measurement",
  );
  return volumes;
}

const mixedTest = "TestOperationalMixedPreparedHistory";
const shortBytes = 16 * 1024 * 1024;
function mixedFileMeasurement(output, run) {
  const match =
    /^[ \t]*(?:operational_profile_linux_test\.go:[1-9]\d*: )?OUTPOST_MIXED_FILE bytes=(16777216|134217728|107374182400) patchBytes=8388608 versions=2 restores=6 prepareNS=([1-9]\d{0,15}) baseSHA256=([0-9a-f]{64}) nextSHA256=([0-9a-f]{64})(?:\r?\n)?$/.exec(
      output,
    );
  assert(match, "malformed operational mixed file");
  const bytes = Number(match[1]),
    prepareNS = Number(match[2]);
  const { application, cost, kit, volumes } = run;
  const elapsed = sequentialOperationNS(application) + kit.exportNS + kit.restoreNS + prepareNS;
  const oldBytes = cost.oldOnlyBytes + cost.sharedBytes;
  const nextBytes = cost.addedBytes + cost.sharedBytes;
  assert(
    Number.isSafeInteger(elapsed) &&
      elapsed <= cost.elapsedNS &&
      match[3] !== match[4] &&
      Number.isSafeInteger(oldBytes) &&
      Number.isSafeInteger(nextBytes) &&
      oldBytes >= bytes &&
      nextBytes >= bytes &&
      kit.logicalBytes < bytes &&
      (bytes === shortBytes) === (volumes.sourceCapacity === 150 * 1024 * 1024),
    "inconsistent operational mixed file",
  );
  return {
    bytes,
    patchBytes: 8388608,
    versions: 2,
    restores: 6,
    prepareNS,
    baseSHA256: match[3],
    nextSHA256: match[4],
  };
}

// Allocation totals describe the tracked files only. This interval instead
// covers the entire filesystem, including unrelated activity and delayed
// cleanup. Zero and negative differences remain valid observations.
const spaceFields = [
  "blockBytes",
  "blocks",
  "beforeUnixMS",
  "beforeFreeBlocks",
  "beforeAvailableBlocks",
  "beforeFreeInodes",
  "afterUnixMS",
  "afterFreeBlocks",
  "afterAvailableBlocks",
  "afterFreeInodes",
  "freeDeltaBytes",
  "availableDeltaBytes",
  "freeDeltaInodes",
];
const spaceLine = new RegExp(
  "^[ \\t]*(?:operational_profile_linux_test\\.go:[1-9]\\d*: )?OUTPOST_OPERATIONAL_SPACE_B " +
    spaceFields
      .map((name) => name + "=(0|" + (name.includes("Delta") ? "-?" : "") + "[1-9]\\d{0,15})")
      .join(" ") +
    "(?:\\r?\\n)?$",
);
function operationalSpaceMeasurement(line) {
  const match = spaceLine.exec(line);
  assert(match, "malformed operational space measurement");
  const v = Object.fromEntries(spaceFields.map((key, i) => [key, Number(match[i + 1])]));
  assert(
    Object.values(v).every(Number.isSafeInteger) &&
      v.blockBytes > 0 &&
      v.blocks > 0 &&
      Number.isSafeInteger(v.blocks * v.blockBytes) &&
      v.beforeUnixMS > 0 &&
      v.afterUnixMS >= v.beforeUnixMS &&
      v.beforeAvailableBlocks <= v.beforeFreeBlocks &&
      v.beforeFreeBlocks <= v.blocks &&
      v.afterAvailableBlocks <= v.afterFreeBlocks &&
      v.afterFreeBlocks <= v.blocks &&
      v.freeDeltaBytes === (v.afterFreeBlocks - v.beforeFreeBlocks) * v.blockBytes &&
      v.availableDeltaBytes === (v.afterAvailableBlocks - v.beforeAvailableBlocks) * v.blockBytes &&
      v.freeDeltaInodes === v.afterFreeInodes - v.beforeFreeInodes,
    "inconsistent operational space measurement",
  );
  return v;
}

// Only the emitting top-level test may advance its own sequence. Both lineages
// use the same markers, even when Go interleaves their package events.
function operationalRuns() {
  const lineage = createMixedLineage();
  const runs = new Map(
    [operationalTest, mixedTest].map((name) => [name, { active: false, followers: [] }]),
  );
  function accept(event) {
    const run = event.Package === sqlitePackage ? runs.get(event.Test) : undefined;
    const mixed = event.Test === mixedTest;
    if (run && ["run", "cont", "pause", "pass", "skip", "fail"].includes(event.Action))
      run.active = event.Action === "run" || event.Action === "cont";
    if (event.Action !== "output") return;
    const line = event.Output;
    if (mixed && run?.active && lineage.afterPull(line, run.followers.length)) return;
    assert(!line.includes("OUTPOST_MIXED_RECOVERY_POINT"), "unexpected mixed recovery point");
    if (/AT30_ADMISSION|OPERATIONAL_CAPTURE_RETRY|OUTPOST_MIXED_(?:CAPTURE|RESTORE)/.test(line)) {
      assert(
        mixed && run?.active && !run.application && !run.spaceB,
        "unexpected operational mixed evidence",
      );
      lineage.observe(line, run.followers.length);
    } else if (line.includes("OPERATIONAL_FOLLOWER_PASS")) {
      assert(
        run?.active && !run.application && run.followers.length < 2,
        "unexpected operational follower",
      );
      if (mixed) lineage.beforePull(run.followers.length);
      run.followers.push(operationalFollower(line, run.followers.length + 1));
    } else if (line.includes("OUTPOST_OPERATIONAL_SPACE_B")) {
      assert(
        run?.active && run.followers.length === 2 && !run.application && !run.spaceB,
        "unexpected operational space measurement",
      );
      run.spaceB = operationalSpaceMeasurement(line);
    } else if (line.includes("OUTPOST_OPERATIONAL_SQLITE")) {
      assert(run?.active && !run.application, "unexpected operational SQLite measurement");
      run.application = operationalMeasurement(line, run.followers);
    } else if (line.includes("OUTPOST_SQLITE_COST")) {
      assert(
        run?.active && run.application && !run.cost,
        "unexpected operational cost measurement",
      );
      run.cost = operationalCostMeasurement(line, run.application);
    } else if (line.includes("OUTPOST_SQLITE_KIT")) {
      assert(run?.active && run.cost && !run.kit, "unexpected operational kit measurement");
      run.kit = operationalKitMeasurement(line, run.application, run.cost, mixed);
    } else if (line.includes("OUTPOST_SQLITE_VOLUMES")) {
      assert(run?.active && run.kit && !run.volumes, "unexpected operational volumes measurement");
      run.volumes = operationalVolumeMeasurement(line, mixed);
    } else if (line.includes("OUTPOST_MIXED_FILE")) {
      assert(mixed && run?.active && run.volumes && !run.file, "unexpected operational mixed file");
      run.file = mixedFileMeasurement(line, run);
    }
  }
  function collect(results, report) {
    for (const [name, run] of runs) {
      const key = sqlitePackage + "#" + name;
      if (!results.has(key)) continue;
      const { application, cost, kit, volumes, file } = run;
      assert(
        results.get(key) === "pass" && application && cost && kit,
        "missing successful operational SQLite run",
      );
      assert(volumes, "missing operational volumes measurement");
      if (name === mixedTest) {
        assert(file, "missing operational mixed file");
        report.operationalMixed = {
          spaceB: run.spaceB,
          application,
          cost,
          kit,
          volumes,
          file,
          ...lineage.collect(run),
        };
      } else {
        report.operationalSpaceB = run.spaceB;
        report.operationalSQLite = application;
        report.operationalCost = cost;
        report.operationalKit = kit;
        report.operationalVolumes = volumes;
      }
      assert(run.spaceB, "missing operational space measurement");
    }
  }
  return { accept, collect };
}

function independentLinkMeasurement(output) {
  const fields =
    /^[ \t]*(?:link_budget_linux_test\.go:[1-9]\d*: )?REQ-27 independent-link held-puts=([1-9]\d*) independent-put-bytes=([1-9]\d*) independent-get-bytes=([1-9]\d*) shared-readbacks=([1-9]\d*)(?:\r?\n)?$/.exec(
      output,
    );
  assert(fields, "malformed independent link measurement");
  const [heldPuts, independentPutBytes, independentGetBytes, sharedReadbacks] = fields
    .slice(1)
    .map(Number);
  assert(
    heldPuts === 2 &&
      independentPutBytes === 4096 &&
      independentGetBytes === independentPutBytes &&
      sharedReadbacks === heldPuts,
    "inconsistent independent link measurement",
  );
  return { heldPuts, independentPutBytes, independentGetBytes, sharedReadbacks };
}

function handoffTiming(output) {
  const fields =
    /^[ \t]*(?:queue_handoff_linux_test\.go:[1-9]\d*: )?AT-15 queue handoff first-put-ns=([1-9]\d{0,11}) durable-part-ns=([1-9]\d{0,15})(?:\r?\n)?$/.exec(
      output,
    );
  assert(fields, "malformed queue handoff timing");
  const firstPutNS = Number(fields[1]);
  const durablePartNS = Number(fields[2]);
  // The deadline applies to starting the replacement PUT, not its completion.
  assert(
    firstPutNS <= 120_000_000_000 &&
      Number.isSafeInteger(durablePartNS) &&
      durablePartNS >= firstPutNS,
    "invalid queue handoff timing",
  );
  return { firstPutNS, durablePartNS };
}

const accountFields = [
  "rate",
  "parts",
  "bytes",
  "singleNS",
  "threeNS",
  "threeActiveNS",
  "denied",
  "restores",
];
const accountLine = new RegExp(
  "^[ \\t]*(?:upload_linux_test\\.go:[1-9]\\d*: )?AT-14 accounts " +
    accountFields.map((field) => field + "=([1-9]\\d{0,15})").join(" ") +
    " usage=(\\[[^\\r\\n]+\\])(?:\\r?\\n)?$",
);
function accountUploadTiming(output) {
  const fields = accountLine.exec(output);
  assert(fields, "malformed account upload timing");
  const values = fields.slice(1, -1).map(BigInt);
  const [rate, parts, bytes, singleNS, threeNS, threeActiveNS, denied, restores] = values;
  const scaledBytes = bytes * 1_000_000_000n;
  // Compare exact byte counts and elapsed nanoseconds without rounding rates.
  assert(
    values.every((v) => v <= BigInt(Number.MAX_SAFE_INTEGER)) &&
      rate === 196608n &&
      parts >= 48n &&
      parts <= 128n &&
      bytes >= 3n * 1024n * 1024n &&
      bytes <= 4n * 1024n * 1024n &&
      threeActiveNS <= threeNS &&
      scaledBytes <= rate * singleNS &&
      scaledBytes <= 3n * rate * threeNS &&
      2n * scaledBytes >= 3n * rate * threeNS &&
      2n * singleNS >= 3n * threeNS &&
      denied === 3n &&
      restores === 2n,
    "invalid account upload timing",
  );
  const usage = readAccountUsage(fields.at(-1), Number(singleNS), Number(threeNS));
  const [single, ...parallel] = usage.map(({ elapsedNS }) => BigInt(elapsedNS));
  // Each account can pay for only whole bytes in its own process interval.
  // The target rounds each part's delay up to the next nanosecond. Bound
  // that rounding separately from uncharged scheduling and disk time.
  const capacity = (ns) => (rate * ns) / 1_000_000_000n;
  const maxCharge = scaledBytes + parts * (rate - 1n);
  assert(
    bytes <= parts * 65536n &&
      bytes <= capacity(single) &&
      bytes <= parallel.reduce((total, ns) => total + capacity(ns), 0n) &&
      parallel.every((ns) => threeActiveNS <= ns) &&
      3n * rate * threeActiveNS <= maxCharge,
    "inconsistent account upload timing",
  );
  return {
    ...Object.fromEntries(accountFields.map((field, i) => [field, Number(values[i])])),
    usage,
  };
}

// Each measurement belongs to a running, sequential protocol subtest. The Go
// observer reports a partial parent if even one child skips.
function uploadPair(test, marker, label, parse) {
  const cases = new Map([
    [test + "/s3", "s3"],
    [test + "/webdav", "webdav"],
  ]);
  const samples = {};
  let active;
  return {
    accept(event) {
      const protocol = event.Package === uploadPackage && cases.get(event.Test);
      if (
        event.Action === "run" &&
        event.Package === uploadPackage &&
        event.Test.startsWith(test + "/")
      )
        assert(protocol, "unexpected " + label + " timing source");
      if (protocol) {
        if (event.Action === "run" || event.Action === "cont") {
          assert(!active, "overlapping " + label + " cases");
          active = protocol;
        } else if (["pause", "pass", "skip"].includes(event.Action)) {
          assert(active === protocol, "unexpected " + label + " case");
          active = undefined;
        }
      }
      if (event.Action === "output" && event.Output.includes(marker)) {
        assert(
          protocol && protocol === active && !samples[protocol],
          "unexpected " + label + " timing",
        );
        samples[protocol] = parse(event.Output);
      }
    },
    collect(results, report, key) {
      const id = uploadPackage + "#" + test;
      if (!results.has(id)) return;
      assert(
        results.get(id) === "pass" && samples.s3 && samples.webdav,
        "missing successful " + label + " timing",
      );
      report[key] = samples;
    },
  };
}

function references(matrix) {
  const tests = new Map();
  const linked = new Map();
  for (const requirement of matrix.requirements) {
    assert.match(requirement.id, /^REQ-\d{2}$/);
    assert(!linked.has(requirement.id), "duplicate requirement");
    const keys = new Set();
    linked.set(requirement.id, keys);
    for (const { path, name } of requirement.checks) {
      if (!path.endsWith("_test.go")) continue;
      assert.match(path, /^(?:cmd|internal)\/(?:[A-Za-z0-9_-]+\/)+[A-Za-z0-9_]+_test\.go$/);
      assert.match(name, /^Test\w+$/);
      const key = dirname(path) + "#" + name;
      assert(!keys.has(key), "duplicate Go check for " + requirement.id);
      if (tests.has(key)) assert.equal(tests.get(key), path, "ambiguous Go check");
      tests.set(key, path);
      keys.add(key);
    }
  }
  assert(tests.size > 0, "no linked Go checks");
  return { tests, linked };
}

// Exercise the real bindings during the documentation check, before any Go
// jobs run. This returns only a count and does not create test verdicts.
export function countLinkedGoTests(matrix) {
  return references(matrix).tests.size;
}

export function linkGoTests(matrixBytes, results, commit, tree) {
  for (const id of [commit, tree]) assert.match(id, /^[0-9a-f]{40}$/);
  const { tests, linked } = references(JSON.parse(matrixBytes));
  const keys = [...tests.keys()].sort();
  const report = {
    schema: 1,
    commit,
    tree,
    matrixSHA256: hash(matrixBytes),
    observed: results.size,
    mapped: keys.length,
    pass: 0,
    skip: [],
    partial: [],
    byRequirement: {},
    fullAcceptance: false,
  };
  const states = new Map();
  for (const key of keys) {
    const verdict = results.get(modulePath + key);
    assert(["pass", "skip", "partial"].includes(verdict), "missing Go result for " + key);
    states.set(key, verdict);
    if (verdict === "pass") report.pass++;
    else report[verdict].push(key);
  }
  for (const [id, names] of linked) {
    const counts = { pass: 0, skip: 0, partial: 0 };
    for (const name of names) counts[states.get(name)]++;
    report.byRequirement[id] = counts;
  }
  return report;
}

export async function goTestReport(lines, matrix, commit, tree, expectedUpdates = 3) {
  assert([3, 180].includes(expectedUpdates), "invalid offline history profile");
  const suite = createGoTestObserver();
  const bridge =
    workerPackage + "#TestAutonomousDiscoveryReplicatesRetainedHistoryThroughOutboundOnlyNode";
  const queueHandoff = uploadPair(
    handoffTest,
    "AT-15 queue handoff",
    "queue handoff",
    handoffTiming,
  );
  const accountUpload = uploadPair(
    accountTest,
    "AT-14 accounts",
    "account upload",
    accountUploadTiming,
  );
  let linkActive = false;
  let independentLink;
  let historyActive = false;
  let offlineHistory;
  let historyMaintenance;
  let sqliteActive = false;
  const sqliteRecovery = [];
  const operations = operationalRuns();
  let active = false;
  let timing;
  for await (const line of lines) {
    assert(line.length > 0 && line.length <= 1 << 20, "invalid Go event length");
    const event = JSON.parse(line);
    suite.accept(event);
    const fromLink = event.Package === workerPackage && event.Test === linkTest;
    if (fromLink && ["run", "cont", "pause", "pass", "skip"].includes(event.Action))
      linkActive = event.Action === "run" || event.Action === "cont";
    if (event.Action === "output" && event.Output.includes("REQ-27 independent-link")) {
      assert(fromLink && linkActive && !independentLink, "unexpected independent link measurement");
      independentLink = independentLinkMeasurement(event.Output);
    }
    const fromHistory = event.Package === historyPackage && event.Test === historyTest;
    if (fromHistory && ["run", "cont", "pause", "pass", "skip"].includes(event.Action))
      historyActive = event.Action === "run" || event.Action === "cont";
    operations.accept(event);
    const fromSQLite = event.Package === sqlitePackage && event.Test === sqliteTest;
    if (fromSQLite && ["run", "cont", "pause", "pass", "skip"].includes(event.Action))
      sqliteActive = event.Action === "run" || event.Action === "cont";
    if (event.Action === "output" && event.Output.includes("OUTPOST_SQLITE_RECOVERY")) {
      assert(fromSQLite && sqliteActive && sqliteRecovery.length < 2, "unexpected SQLite recovery");
      sqliteRecovery.push(sqliteMeasurement(event.Output, sqliteRecovery.length + 1));
    }
    if (event.Action === "output" && event.Output.includes("OUTPOST_HISTORY_MAINTENANCE")) {
      assert(
        fromHistory && historyActive && !historyMaintenance && !offlineHistory,
        "unexpected offline history maintenance",
      );
      historyMaintenance = maintenanceMeasurement(event.Output, expectedUpdates);
    }
    if (event.Action === "output" && event.Output.includes("OUTPOST_OFFLINE_HISTORY")) {
      assert(
        fromHistory && historyActive && !offlineHistory,
        "unexpected offline history measurement",
      );
      offlineHistory = historyMeasurement(event.Output, expectedUpdates);
    }
    queueHandoff.accept(event);
    accountUpload.accept(event);
    if (event.Package + "#" + event.Test !== bridge) continue;
    if (event.Action === "output" && event.Output.includes("OUTPOST_BRIDGE_RESUME")) {
      assert(active && !timing, "unexpected bridge timing");
      // Accept just the two measured offsets, never unrelated log contents.
      const fields =
        /^(?:discovery(?:_reconnect)?_linux_test\.go:[1-9]\d*: )?OUTPOST_BRIDGE_RESUME inventoryRequestNS=([1-9]\d{0,10}) catalogRequestNS=([1-9]\d{0,10})$/.exec(
          event.Output.trim(),
        );
      assert(fields, "malformed bridge timing");
      const inventoryRequestNS = Number(fields[1]);
      const catalogRequestNS = Number(fields[2]);
      assert(
        inventoryRequestNS <= catalogRequestNS && catalogRequestNS <= 60_000_000_000,
        "invalid bridge timing",
      );
      timing = { inventoryRequestNS, catalogRequestNS };
    }
    if (["run", "cont", "pause", "pass", "skip"].includes(event.Action))
      active = event.Action === "run" || event.Action === "cont";
  }
  const results = suite.finish();
  const report = linkGoTests(matrix, results, commit, tree);
  const link = workerPackage + "#" + linkTest;
  if (results.has(link)) {
    assert(results.get(link) === "pass" && independentLink, "missing successful independent link");
    report.independentLink = independentLink;
  }
  const history = historyPackage + "#" + historyTest;
  if (results.has(history)) {
    assert(results.get(history) === "pass" && offlineHistory, "missing successful offline history");
    assert(
      historyMaintenance && historyMaintenance.totalNS < offlineHistory.offlineUpdatesNS,
      "missing or excessive offline history maintenance",
    );
    report.offlineHistory = offlineHistory;
    report.historyMaintenance = historyMaintenance;
  }
  operations.collect(results, report);
  const sqlite = sqlitePackage + "#" + sqliteTest;
  if (results.has(sqlite)) {
    assert(
      results.get(sqlite) === "pass" && sqliteRecovery.length === 2,
      "missing successful SQLite recovery",
    );
    report.sqliteRecovery = sqliteRecovery;
  }
  if (results.has(bridge)) {
    assert(results.get(bridge) === "pass" && timing, "missing successful bridge timing");
    report.bridgeResume = timing;
  }
  queueHandoff.collect(results, report, "queueHandoff");
  accountUpload.collect(results, report, "accountUpload");
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [commit, tree] = process.argv.slice(2);
  const matrix = readFileSync(new URL("../docs/product-status.json", import.meta.url));
  const stream = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const updates = process.env.OUTPOST_OFFLINE_180 === "1" ? 180 : 3;
  const result = await goTestReport(stream, matrix, commit, tree, updates);
  assert(result.independentLink, "missing independent link test in full suite");
  assert(
    result.offlineHistory && result.historyMaintenance,
    "missing offline history test in full suite",
  );
  assert(result.sqliteRecovery, "missing SQLite recovery test in full suite");
  assert(result.operationalSQLite, "missing operational SQLite test in full suite");
  assert(
    result.operationalMixed?.file.bytes === shortBytes,
    "missing short operational mixed test in full suite",
  );
  assert(result.bridgeResume, "missing bridge test in full suite");
  assert(result.queueHandoff, "missing queue handoff test in full suite");
  assert(result.accountUpload, "missing account upload test in full suite");
  console.log("GO_CHECK_REPORT", JSON.stringify(result));
}
