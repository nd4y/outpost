import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { goTestReport, linkGoTests, countLinkedGoTests } from "./go-test-matrix.mjs";

const current = JSON.parse(readFileSync(new URL("../docs/product-status.json", import.meta.url)));
const linked = current.requirements.flatMap((row) =>
  row.checks
    .filter(({ path }) => path.endsWith("_test.go"))
    .map(({ path, name }) => path + "#" + name),
);
assert.equal(countLinkedGoTests(current), new Set(linked).size);

const test = (pkg, name = "TestShared") => ({
  path: "internal/" + pkg + "/report_linux_test.go",
  name,
});
const rows = [
  { id: "REQ-01", checks: [test("peer"), test("local", "TestParent")] },
  { id: "REQ-02", checks: [test("peer"), test("local")] },
  { id: "REQ-03", checks: [{ path: "scripts/sample.py", name: "test_other" }] },
];
const encode = (requirements) => Buffer.from(JSON.stringify({ requirements }));
const matrix = encode(rows);
assert.equal(countLinkedGoTests({ requirements: rows }), 3);
assert.throws(
  () =>
    countLinkedGoTests({ requirements: [{ id: "REQ-33", checks: [test("peer"), test("peer")] }] }),
  /duplicate Go check for REQ-33/,
);
const p = "github.com/nd4y/outpost/internal/";
const commit = "a".repeat(40);
const tree = "b".repeat(40);
const observed = new Map([
  [p + "peer#TestShared", "pass"],
  [p + "local#TestShared", "skip"],
  [p + "local#TestParent", "partial"],
  [p + "peer#TestMore", "pass"],
]);
const report = linkGoTests(matrix, observed, commit, tree);
assert.equal(report.commit, commit);
assert.equal(report.tree, tree);
assert.equal(report.matrixSHA256, createHash("sha256").update(matrix).digest("hex"));
assert.equal(report.observed, 4);
assert.equal(report.mapped, 3);
assert.equal(report.pass, 1);
assert.deepEqual(report.skip, ["internal/local#TestShared"]);
assert.deepEqual(report.partial, ["internal/local#TestParent"]);
assert.deepEqual(report.byRequirement, {
  "REQ-01": { pass: 1, skip: 0, partial: 1 },
  "REQ-02": { pass: 1, skip: 1, partial: 0 },
  "REQ-03": { pass: 0, skip: 0, partial: 0 },
});
assert.equal(report.fullAcceptance, false);
const incomplete = new Map(observed);
incomplete.delete(p + "peer#TestShared");
assert.throws(() => linkGoTests(matrix, incomplete, commit, tree), /missing Go result/);
assert.throws(() => linkGoTests(matrix, observed, "short", tree));
assert.throws(() => linkGoTests(matrix, observed, commit, ""));
assert.throws(
  () => linkGoTests(encode([...rows, rows[0]]), observed, commit, tree),
  /duplicate requirement/,
);
assert.throws(
  () =>
    linkGoTests(
      encode([{ id: "REQ-03", checks: [test("peer"), test("peer")] }]),
      observed,
      commit,
      tree,
    ),
  /duplicate Go/,
);
const other = { ...test("peer"), path: "internal/peer/other_test.go" };
assert.throws(
  () => linkGoTests(encode([...rows, { id: "REQ-04", checks: [other] }]), observed, commit, tree),
  /ambiguous/,
);
const events = [
  { Action: "start", Package: p + "peer" },
  { Action: "run", Package: p + "peer", Test: "TestShared" },
  { Action: "output", Package: p + "peer", Test: "TestShared", Output: "private diagnostic" },
  { Action: "pass", Package: p + "peer", Test: "TestShared" },
  { Action: "pass", Package: p + "peer" },
].map((e) => JSON.stringify(e));
const one = encode([{ id: "REQ-01", checks: [test("peer")] }]);
const sample = await goTestReport(events, one, commit, tree);
assert.equal(sample.pass, 1);
assert(!JSON.stringify(sample).includes("private diagnostic"));
await assert.rejects(goTestReport(events.slice(0, -1), one, commit, tree));
await assert.rejects(goTestReport([...events, "{broken"], one, commit, tree));
await assert.rejects(goTestReport(events, matrix, commit, tree), /missing Go result/);

const bridgeTest = "TestAutonomousDiscoveryReplicatesRetainedHistoryThroughOutboundOnlyNode";
const bound = encode([{ id: "REQ-25", checks: [test("worker", bridgeTest)] }]);
function timingEvents(lines, end = "pass") {
  const pkg = { Package: p + "worker" };
  const top = { ...pkg, Test: bridgeTest };
  return [
    { ...pkg, Action: "start" },
    { ...top, Action: "run" },
    ...lines.map((Output) => ({ ...top, Action: "output", Output })),
    { ...top, Action: end },
    { ...pkg, Action: "pass" },
  ].map((e) => JSON.stringify(e));
}
function bridgeLine(first, last) {
  return `    discovery_linux_test.go:202: OUTPOST_BRIDGE_RESUME inventoryRequestNS=${first} catalogRequestNS=${last}\n`;
}
const bridgeRow = bridgeLine(1, 60_000_000_000);
const success = await goTestReport(timingEvents(["unrelated", bridgeRow]), bound, commit, tree);
assert.deepEqual(success.bridgeResume, { inventoryRequestNS: 1, catalogRequestNS: 60_000_000_000 });
assert.equal(success.fullAcceptance, false);
assert(!JSON.stringify(success).includes("unrelated"));
for (const lines of [
  [],
  [bridgeRow, bridgeRow],
  [bridgeLine(0, 1)],
  [bridgeLine(8, 7)],
  [bridgeLine(1, 60_000_000_001)],
  [bridgeLine(2, "3 extra")],
  [bridgeLine("1.2", 99)],
])
  await assert.rejects(goTestReport(timingEvents(lines), bound, commit, tree), /bridge timing/);
await assert.rejects(
  goTestReport(timingEvents([bridgeRow], "skip"), bound, commit, tree),
  /bridge timing/,
);
const outside = timingEvents([bridgeRow]);
[outside[1], outside[2]] = [outside[2], outside[1]];
await assert.rejects(goTestReport(outside, bound, commit, tree), /bridge timing/);

const handoffTest = "TestQueueSIGKILLHandoffAndReplay";
const handoffMatrix = encode([
  {
    id: "REQ-19",
    checks: [{ path: "internal/upload/queue_handoff_linux_test.go", name: handoffTest }],
  },
]);
function handoffLine(first, durable) {
  return `        queue_handoff_linux_test.go:145: AT-15 queue handoff first-put-ns=${first} durable-part-ns=${durable}\n`;
}
const bucket = handoffLine(120_000_000_000, 120_000_000_001);
const dav = handoffLine(1, 2);
const upload = { Package: p + "upload" };
const handoff = { ...upload, Test: handoffTest };
const s3 = { ...upload, Test: handoffTest + "/s3" };
const webdav = { ...upload, Test: handoffTest + "/webdav" };
const output = (test, Output) => ({ ...test, Action: "output", Output });
function uploadCase(test, lines, end = "pass") {
  return [
    { ...test, Action: "run" },
    ...lines.map((line) => output(test, line)),
    { ...test, Action: end },
  ];
}
function uploadEvents(parent, children, end = "pass") {
  return [
    { ...upload, Action: "start" },
    { ...parent, Action: "run" },
    ...children,
    { ...parent, Action: end },
    { ...upload, Action: "pass" },
  ].map((e) => JSON.stringify(e));
}
const handoffEvents = (children, end) => uploadEvents(handoff, children, end);
const bucketCase = uploadCase(s3, ["private queue diagnostic", bucket]);
const davCase = uploadCase(webdav, [dav]);
const complete = [...bucketCase, ...davCase];
const both = await goTestReport(
  [...handoffEvents(complete), ...timingEvents([bridgeRow])],
  handoffMatrix,
  commit,
  tree,
);
assert.deepEqual(both.queueHandoff, {
  s3: { firstPutNS: 120_000_000_000, durablePartNS: 120_000_000_001 },
  webdav: { firstPutNS: 1, durablePartNS: 2 },
});
assert.deepEqual(both.bridgeResume, success.bridgeResume);
assert.equal(both.fullAcceptance, false);
assert(!JSON.stringify(both).includes("private queue diagnostic"));
assert(!Object.hasOwn(success, "queueHandoff"));

for (const lines of [
  [],
  [bucket, bucket],
  [handoffLine(0, 1)],
  [handoffLine(2, 1)],
  [handoffLine(120_000_000_001, 120_000_000_002)],
  [handoffLine(1, Number.MAX_SAFE_INTEGER + 1)],
  [handoffLine("01", 2)],
  [handoffLine("1.2", 3)],
  [handoffLine(1, "2 extra")],
  [bucket.replace("queue_handoff_linux_test.go", "other_linux_test.go")],
  [bucket + dav],
])
  await assert.rejects(
    goTestReport(
      handoffEvents([...uploadCase(s3, lines), ...davCase]),
      handoffMatrix,
      commit,
      tree,
    ),
    /queue handoff timing/,
  );
for (const children of [
  bucketCase,
  davCase,
  [...bucketCase, ...uploadCase(webdav, [dav], "skip")],
  [...bucketCase, ...uploadCase(webdav, [dav, dav])],
  [output(handoff, bucket), ...complete],
  [output(s3, bucket), ...complete],
  [...complete, output(webdav, dav)],
  [...bucketCase, ...uploadCase({ ...upload, Test: handoffTest + "/other" }, [dav])],
  [bucketCase[0], output(webdav, dav), ...bucketCase.slice(1), ...davCase],
  [
    bucketCase[0],
    { ...s3, Action: "pause" },
    output(s3, bucket),
    { ...s3, Action: "cont" },
    ...bucketCase.slice(1),
    ...davCase,
  ],
])
  await assert.rejects(
    goTestReport(handoffEvents(children), handoffMatrix, commit, tree),
    /queue handoff timing/,
  );
await assert.rejects(
  goTestReport(handoffEvents(complete, "skip"), handoffMatrix, commit, tree),
  /queue handoff timing/,
);
await assert.rejects(
  goTestReport(timingEvents([bridgeRow, bucket]), bound, commit, tree),
  /queue handoff timing/,
);
await assert.rejects(
  goTestReport(
    handoffEvents([bucketCase[0], ...davCase, ...bucketCase.slice(1)]),
    handoffMatrix,
    commit,
    tree,
  ),
  /overlapping queue handoff cases/,
);
const substituted = handoffEvents(complete).map((line) => line.replace(p + "upload", p + "worker"));
await assert.rejects(
  goTestReport([...substituted, ...handoffEvents(complete)], handoffMatrix, commit, tree),
  /queue handoff timing/,
);

const accounts = { ...upload, Test: "TestThreeIndependentAccountsAndRestrictedHolder" };
const accountS3 = { ...upload, Test: accounts.Test + "/s3" };
const accountDAV = { ...upload, Test: accounts.Test + "/webdav" };
const accountMatrix = encode([
  {
    id: "REQ-27",
    checks: [{ path: "internal/upload/upload_linux_test.go", name: accounts.Test }],
  },
]);
const accountReport = (stream) => goTestReport(stream, accountMatrix, commit, tree);
const accountUsage = (singleNS, firstNS, secondNS = firstNS, thirdNS = firstNS) =>
  [singleNS, firstNS, secondNS, thirdNS].map((elapsedNS, i) => ({
    elapsedNS,
    userUS: 100_000 + i,
    systemUS: 25_000 + i,
    peakRSSKiB: 16_384 + i,
  }));
// Eighteen seconds at one account's limit gives exact 1.5x and 3x boundaries.
const slower = {
  rate: 196608,
  parts: 55,
  bytes: 18 * 196608,
  singleNS: 18_000_000_000,
  threeNS: 12_000_000_000,
  threeActiveNS: 1,
  denied: 3,
  restores: 2,
  usage: accountUsage(18_000_000_000, 10_000_000_000),
};
const faster = {
  ...slower,
  parts: 128,
  threeNS: 6_000_000_000,
  threeActiveNS: 6_000_000_000,
  usage: accountUsage(18_000_000_000, 6_000_000_000),
};
const accountLine = ({ usage, ...fields }) =>
  "    upload_linux_test.go:373: AT-14 accounts " +
  Object.entries(fields)
    .map(([k, v]) => k + "=" + v)
    .join(" ") +
  " usage=" +
  JSON.stringify(usage) +
  "\n";
const firstAccount = accountLine(slower);
const secondAccount = accountLine(faster);
const s3Case = uploadCase(accountS3, ["private account diagnostic", firstAccount]);
const webdavCase = uploadCase(accountDAV, [secondAccount]);
const allAccounts = [...s3Case, ...webdavCase];
const accountResult = await accountReport([
  ...handoffEvents(complete).slice(0, -1),
  ...uploadEvents(accounts, allAccounts).slice(1),
]);
assert.deepEqual(accountResult.accountUpload, { s3: slower, webdav: faster });
assert.deepEqual(accountResult.queueHandoff, both.queueHandoff);
assert.equal(accountResult.fullAcceptance, false);
assert(!JSON.stringify(accountResult).includes("private account diagnostic"));
assert(!Object.hasOwn(both, "accountUpload"));
const accountLines = (lines) =>
  accountReport(uploadEvents(accounts, [...uploadCase(accountS3, lines), ...webdavCase]));
for (const sample of [
  // Each 64 KiB part costs 333333334 ns. With 16 consecutive parts per
  // account the shared interval can exceed the unrounded byte budget.
  {
    ...slower,
    parts: 48,
    bytes: 3 * 1024 * 1024,
    singleNS: 16_000_000_032,
    threeNS: 10_666_666_666,
    threeActiveNS: 5_333_333_344,
    usage: accountUsage(16_000_000_032, 8_000_000_000),
  },
  {
    ...slower,
    parts: 64,
    bytes: 4 * 1024 * 1024,
    singleNS: 21_333_333_376,
    threeNS: 14_222_222_222,
    usage: accountUsage(21_333_333_376, 10_000_000_000),
  },
  {
    ...slower,
    parts: 57,
    usage: accountUsage(slower.singleNS, 5_000_000_000, 6_000_000_000, 7_000_000_000),
  },
]) {
  assert.deepEqual((await accountLines([accountLine(sample)])).accountUpload.s3, sample);
}
// These satisfy the whole-run speed and time bounds but cannot be
// reconciled with the number of parts or the individual process windows.
for (const change of [
  {
    parts: 54,
    bytes: slower.bytes + 1,
    singleNS: 18_000_010_000,
    usage: accountUsage(18_000_010_000, 10_000_000_000),
  },
  { usage: accountUsage(slower.singleNS - 1, 10_000_000_000) },
  { usage: accountUsage(slower.singleNS, 5_999_999_999) },
  // Pooling fractions buys a spurious byte. Each worker pays independently.
  { usage: accountUsage(slower.singleNS, 6_000_000_001, 6_000_000_001, 5_999_999_999) },
  {
    threeActiveNS: 5_000_000_001,
    usage: accountUsage(slower.singleNS, 10_000_000_000, 10_000_000_000, 5_000_000_000),
  },
  // The maximum rounding allowance for 55 parts extends the overlap by 18 ns.
  { threeActiveNS: 6_000_000_019 },
])
  await assert.rejects(
    accountLines([accountLine({ ...slower, ...change })]),
    /inconsistent account upload timing/,
  );
for (const change of [
  { rate: 196609 },
  { parts: 47 },
  { parts: 129 },
  { bytes: 3 * 1024 * 1024 - 1, threeNS: 9_000_000_000 },
  { bytes: 4 * 1024 * 1024 + 1, singleNS: 22_000_000_000 },
  { singleNS: slower.singleNS - 1, threeNS: 10_000_000_000 },
  { threeNS: faster.threeNS - 1 },
  { threeNS: slower.threeNS + 1, singleNS: 19_000_000_000 },
  { threeActiveNS: 0 },
  { threeActiveNS: slower.threeNS + 1 },
  { denied: 2 },
  { restores: 1 },
  { singleNS: Number.MAX_SAFE_INTEGER + 1 },
  { parts: "048" },
  { threeActiveNS: "1.5" },
  { restores: "2 extra" },
])
  await assert.rejects(
    accountLines([accountLine({ ...slower, ...change })]),
    /account upload timing/,
  );
for (const lines of [
  [],
  [firstAccount, firstAccount],
  [firstAccount + secondAccount],
  [firstAccount.replace("upload_linux_test.go", "other_linux_test.go")],
  [firstAccount.replace(" threeActiveNS=1", "")],
  [firstAccount.replace(/ usage=.*/, "")],
])
  await assert.rejects(accountLines(lines), /account upload timing/);
for (const usage of [
  slower.usage.slice(1),
  [...slower.usage, slower.usage[0]],
  accountUsage(slower.singleNS + 1, slower.threeNS),
  slower.usage.map((row, i) => (i === 3 ? { ...row, elapsedNS: slower.threeNS + 1 } : row)),
  slower.usage.map((row, i) => (i === 3 ? { ...row, peakRSSKiB: 0 } : row)),
])
  await assert.rejects(accountLines([accountLine({ ...slower, usage })]));
for (const line of [
  firstAccount.replace('{"elapsedNS"', '{ "elapsedNS"'),
  firstAccount.replace('"userUS":', '"userUS":1,"userUS":'),
  firstAccount.replace(" usage=", " usage=[] usage="),
])
  await assert.rejects(accountLines([line]));
// The S3 workers fit their own window but exceed the WebDAV interval.
await assert.rejects(
  accountReport(
    uploadEvents(accounts, [
      ...s3Case,
      ...uploadCase(accountDAV, [accountLine({ ...faster, usage: slower.usage })]),
    ]),
  ),
);
for (const children of [
  s3Case,
  webdavCase,
  [...s3Case, ...uploadCase(accountDAV, [secondAccount], "skip")],
  [output(accounts, firstAccount), ...allAccounts],
  [output(accountS3, firstAccount), ...allAccounts],
  [...allAccounts, output(accountDAV, secondAccount)],
  [s3Case[0], output(accountDAV, secondAccount), ...s3Case.slice(1), ...webdavCase],
  [
    s3Case[0],
    { ...accountS3, Action: "pause" },
    output(accountS3, firstAccount),
    { ...accountS3, Action: "cont" },
    ...s3Case.slice(1),
    ...webdavCase,
  ],
  [...allAccounts, ...uploadCase({ ...upload, Test: accounts.Test + "/other" }, [])],
])
  await assert.rejects(accountReport(uploadEvents(accounts, children)), /account upload timing/);
await assert.rejects(
  accountReport(uploadEvents(accounts, allAccounts, "skip")),
  /account upload timing/,
);
await assert.rejects(
  accountReport(uploadEvents(accounts, [s3Case[0], ...webdavCase, ...s3Case.slice(1)])),
  /overlapping account upload cases/,
);
const foreignAccounts = uploadEvents(accounts, allAccounts).map((line) =>
  line.replace(p + "upload", p + "worker"),
);
await assert.rejects(
  accountReport([...foreignAccounts, ...uploadEvents(accounts, allAccounts)]),
  /account upload timing/,
);

const history = { Package: p + "peer", Test: "TestOfflineHistoryAcrossMaintenanceAndPolicyChange" };
const historyMatrix = encode([
  {
    id: "REQ-26",
    checks: [{ path: "internal/peer/offline_history_linux_test.go", name: history.Test }],
  },
]);
const shortHistory = {
  updates: 3,
  authorityDays: 187,
  fileBytes: 65536,
  finalSequence: 4,
  maintenanceRuns: 6,
  offlineUpdatesNS: 123456789,
  completeBefore: 1,
  completeAfter: 2,
  pullAttempts: 2,
  receivedObjectBytes: 67123,
  pendingRestoreNS: 1234,
  manualPullNS: 60_000_000_001,
  initialRestoreNS: 3210,
  latestRestoreNS: 4321,
};
const longHistory = { ...shortHistory, updates: 180, finalSequence: 181, maintenanceRuns: 360 };
function historyLine(values) {
  const fields = Object.entries(values).map(([field, value]) => field + "=" + value);
  return (
    "    offline_history_linux_test.go:178: OUTPOST_OFFLINE_HISTORY " + fields.join(" ") + "\n"
  );
}
function historyEvents(lines, end = "pass") {
  return [
    { Package: history.Package, Action: "start" },
    { ...history, Action: "run" },
    ...lines.map((line) => output(history, line)),
    { ...history, Action: end },
    { Package: history.Package, Action: "pass" },
  ].map((event) => JSON.stringify(event));
}
const oldSummary =
  "simulated daily updates=3, remote complete before/after=1/2, authority days=187";
const shortLine = historyLine(shortHistory);
const maintenance = {
  updates: 3,
  maintenanceRuns: 6,
  removedObjects: 12,
  totalNS: 34567,
  maxNS: 9000,
};
const longMaintenance = { ...maintenance, updates: 180, maintenanceRuns: 360, removedObjects: 720 };
const maintenanceLine = (row) =>
  "    offline_history_linux_test.go:194: OUTPOST_HISTORY_MAINTENANCE " +
  Object.entries(row)
    .map(([field, value]) => field + "=" + value)
    .join(" ") +
  "\n";
const costLine = maintenanceLine(maintenance);
const fullEvents = historyEvents([maintenanceLine(longMaintenance), historyLine(longHistory)]);
const historyReport = (stream, updates) =>
  goTestReport(stream, historyMatrix, commit, tree, updates);
const measured = await historyReport([
  ...historyEvents([oldSummary, costLine, shortLine]),
  ...timingEvents([bridgeRow]),
  ...handoffEvents(complete),
]);
assert.deepEqual(measured.offlineHistory, shortHistory);
assert.deepEqual(measured.queueHandoff, both.queueHandoff);
assert.deepEqual(measured.bridgeResume, both.bridgeResume);
assert(!JSON.stringify(measured).includes(oldSummary));
assert(!Object.hasOwn(both, "offlineHistory"));
const extended = await historyReport(fullEvents, 180);
assert.deepEqual(extended.offlineHistory, longHistory);
assert.deepEqual(extended.historyMaintenance, longMaintenance);
assert.deepEqual(measured.historyMaintenance, maintenance);
assert(!Object.hasOwn(both, "historyMaintenance"));
for (const lines of [
  [shortLine],
  [costLine],
  [shortLine, costLine],
  [costLine, costLine, shortLine],
  [costLine.replace("offline_history_linux_test.go", "wrong.go"), shortLine],
  [maintenanceLine(longMaintenance), shortLine],
  [costLine + "extra", shortLine],
])
  await assert.rejects(historyReport(historyEvents(lines)), /offline history/);
for (const patch of [
  { updates: 180 },
  { maintenanceRuns: 7 },
  { removedObjects: 0 },
  { removedObjects: 5 },
  { removedObjects: 6 * 131072 + 1 },
  { totalNS: 0 },
  { maxNS: 0 },
  { totalNS: 9004 },
  { totalNS: 54001 },
  { totalNS: shortHistory.offlineUpdatesNS, maxNS: 30000000 },
  { totalNS: Number.MAX_SAFE_INTEGER + 1 },
  { maxNS: "1.2" },
  { maxNS: "01" },
  { extra: 1 },
]) {
  await assert.rejects(
    historyReport(historyEvents([maintenanceLine({ ...maintenance, ...patch }), shortLine])),
    /offline history maintenance/,
  );
}
const costEvents = historyEvents([costLine, shortLine]);
for (const stream of [
  [costEvents[0], costEvents[2], costEvents[1], ...costEvents.slice(3)],
  costEvents.map((e, i) => (i === 2 ? e.replace(history.Test, history.Test + "/other") : e)),
  [
    ...costEvents.slice(0, 2),
    JSON.stringify({ ...history, Action: "pause" }),
    costEvents[2],
    JSON.stringify({ ...history, Action: "cont" }),
    ...costEvents.slice(3),
  ],
  costEvents.map((e) => e.replace(history.Package, p + "other")),
  historyEvents([costLine, shortLine], "skip"),
])
  await assert.rejects(historyReport(stream), /offline history/);
assert.equal(extended.fullAcceptance, false);
await assert.rejects(historyReport(fullEvents), /offline history/);
await assert.rejects(historyReport(historyEvents([shortLine]), 180), /offline history/);
for (const mode of [true, "180", null, 0, 4])
  await assert.rejects(historyReport(fullEvents, mode), /offline history profile/);
for (const field of Object.keys(shortHistory)) {
  const omitted = { ...shortHistory };
  delete omitted[field];
  await assert.rejects(historyReport(historyEvents([historyLine(omitted)])), /offline history/);
  const zero = historyLine({ ...shortHistory, [field]: 0 });
  await assert.rejects(historyReport(historyEvents([zero])), /offline history/);
}
for (const patch of [
  { authorityDays: 186 },
  { fileBytes: 131072 },
  { finalSequence: 181 },
  { maintenanceRuns: 5 },
  { completeBefore: 2 },
  { completeAfter: 1 },
  { pullAttempts: 1 },
  { receivedObjectBytes: Number.MAX_SAFE_INTEGER + 1 },
  { pendingRestoreNS: "1.5" },
  { manualPullNS: "01" },
  { initialRestoreNS: -1 },
  { latestRestoreNS: true },
  { extra: "untrusted" },
]) {
  const row = historyLine({ ...shortHistory, ...patch });
  await assert.rejects(historyReport(historyEvents([row])), /offline history/);
}
for (const lines of [
  [oldSummary],
  [shortLine, shortLine],
  [shortLine.replace("latestRestoreNS", "initialRestoreNS")],
  [shortLine.replace("offline_history_linux_test.go", "other_linux_test.go")],
  [shortLine + "extra"],
])
  await assert.rejects(historyReport(historyEvents(lines)), /offline history/);
await assert.rejects(historyReport(historyEvents([shortLine], "skip")), /offline history/);
const misplaced = historyEvents([shortLine]);
const [begin, run, sampleLine, pass, finish] = misplaced;
for (const stream of [
  [begin, sampleLine, run, pass, finish],
  [begin, run, pass, sampleLine, finish],
  [begin, run, sampleLine.replace(history.Test, history.Test + "/child"), pass, finish],
  misplaced.map((line) => line.replace(history.Package, p + "other")),
])
  await assert.rejects(historyReport(stream), /offline history/);

const sqlite = {
  Package: p + "sourceagent",
  Test: "TestPreparedSourceRestoresNativeSQLiteOnlineBackupsWithUncommittedWrites",
};
const sqliteMatrix = encode([
  {
    id: "REQ-08",
    checks: [
      { path: "internal/sourceagent/prepared_application_linux_test.go", name: sqlite.Test },
    ],
  },
]);
const sqliteReport = (stream) => goTestReport(stream, sqliteMatrix, commit, tree);
const sqliteEvents = (lines, end = "pass") =>
  [
    { Package: sqlite.Package, Action: "start" },
    { ...sqlite, Action: "run" },
    ...lines.map((line) => output(sqlite, line)),
    { ...sqlite, Action: end },
    { Package: sqlite.Package, Action: "pass" },
  ].map((e) => JSON.stringify(e));
const dbVersions = [1, 2].map((version) => ({
  version,
  rows: 512,
  bytes: 712704,
  exportNS: 1000 + version,
  recoveryNS: 2000 + version,
  sha256Matched: true,
}));
const dbLine = (row) =>
  "    prepared_application_linux_test.go:201: OUTPOST_SQLITE_RECOVERY " +
  Object.entries(row)
    .map(([key, v]) => key + "=" + v)
    .join(" ") +
  "\n";
const [v1, v2] = dbVersions.map(dbLine);
const dbEvents = sqliteEvents([v1, v2]);
const dbProof = await sqliteReport([...dbEvents, ...costEvents]);
assert.deepEqual(dbProof.sqliteRecovery, dbVersions);
assert.deepEqual(dbProof.historyMaintenance, maintenance);
assert.equal(dbProof.fullAcceptance, false);
assert(!Object.hasOwn(measured, "sqliteRecovery"));
for (const lines of [
  [],
  [v1],
  [v2],
  [v2, v1],
  [v1, v1],
  [v1, v2, v2],
  [v1.replace("prepared_application_linux_test.go", "wrong.go"), v2],
  [v1 + "extra", v2],
  [v1, v2.replace("recoveryNS", "exportNS")],
])
  await assert.rejects(sqliteReport(sqliteEvents(lines)), /SQLite recovery/);
for (const patch of [
  { version: 3 },
  { rows: 511 },
  { bytes: 0 },
  { bytes: Number.MAX_SAFE_INTEGER + 1 },
  { exportNS: "1.0" },
  { exportNS: 0 },
  { recoveryNS: -1 },
  { recoveryNS: "01" },
  { recoveryNS: Number.MAX_SAFE_INTEGER + 1 },
  { sha256Matched: false },
  { extra: "ignored" },
])
  await assert.rejects(
    sqliteReport(sqliteEvents([v1, dbLine({ ...dbVersions[1], ...patch })])),
    /SQLite recovery/,
  );
for (const stream of [
  sqliteEvents([v1, v2], "skip"),
  [dbEvents[0], dbEvents[2], dbEvents[1], ...dbEvents.slice(3)],
  [...dbEvents.slice(0, 3), dbEvents[4], dbEvents[3], dbEvents[5]],
  dbEvents.map((e, i) => (i === 2 ? e.replace(sqlite.Test, sqlite.Test + "/other") : e)),
  [
    ...dbEvents.slice(0, 2),
    JSON.stringify({ ...sqlite, Action: "pause" }),
    dbEvents[2],
    JSON.stringify({ ...sqlite, Action: "cont" }),
    ...dbEvents.slice(3),
  ],
  dbEvents.map((e) => e.replace(sqlite.Package, p + "other")),
])
  await assert.rejects(sqliteReport(stream), /SQLite recovery/);

const operating = {
  Package: sqlite.Package,
  Test: "TestOperationalPreparedSQLiteHistoryAcrossOutageAndMaintenance",
};
const operatingMatrix = encode([
  {
    id: "REQ-53",
    checks: [
      { path: "internal/sourceagent/operational_profile_linux_test.go", name: operating.Test },
    ],
  },
]);
const operatingReport = (stream) => goTestReport(stream, operatingMatrix, commit, tree);
const operatingEvents = (lines, end = "pass", owner = operating) =>
  [
    { Package: owner.Package, Action: "start" },
    { ...owner, Action: "run" },
    ...lines.map((line) => output(owner, line)),
    { ...owner, Action: end },
    { Package: owner.Package, Action: "pass" },
  ].map((event) => JSON.stringify(event));
const firstPull =
  "    operational_profile_linux_test.go:104: OPERATIONAL_FOLLOWER_PASS expected=1 firstAttemptObservedNS=100 completeObservedNS=210\n";
const nextPull =
  "OPERATIONAL_FOLLOWER_PASS expected=2 firstAttemptObservedNS=300 completeObservedNS=300\n";
const mixedFields = (fields) =>
  Object.entries(fields)
    .map(([field, value]) => field + "=" + value)
    .join(" ") + "\n";
const spaceB = {
  blockBytes: 4096,
  blocks: 1342177280,
  beforeUnixMS: 1800000018100,
  beforeFreeBlocks: 70000000,
  beforeAvailableBlocks: 50000000,
  beforeFreeInodes: 500000,
  afterUnixMS: 1800000018900,
  afterFreeBlocks: 70000002,
  afterAvailableBlocks: 49999997,
  afterFreeInodes: 499999,
  freeDeltaBytes: 8192,
  availableDeltaBytes: -12288,
  freeDeltaInodes: -1,
};
const spaceLine = (fields, prefix = true) =>
  (prefix ? "    operational_profile_linux_test.go:123: " : "") +
  "OUTPOST_OPERATIONAL_SPACE_B " +
  mixedFields(fields);
const spaceRow = spaceLine(spaceB);
const operationalRow =
  "    operational_profile_linux_test.go:124: OUTPOST_OPERATIONAL_SQLITE captures=2 holders=3 refusedPuts=1 sourceReopens=1 removedObjectsB=2 followerBytes=32768 restores=6 rowsPerRestore=512 baseBytes=712704 nextBytes=712704 exportNS=250 baseNS=338 nextNS=1530 firstPullNS=210 maintenanceNS=47 isolatedRestoreNS=60 catchUpNS=300 finalRestoresNS=787\n";
const costRow =
  "    operational_profile_linux_test.go:160: OUTPOST_SQLITE_COST elapsedNS=5000 selfCPUUS=254 childrenCPUUS=13 processMaxRSSKiB=1214 childMaxRSSKiB=652 baseCalls=16 baseIn=56 baseOut=89 basePuts=5 nextCalls=21 nextIn=169 nextOut=34005 nextPuts=3 sharedObjects=1 addedObjects=2 oldOnlyObjects=2 sharedBytes=29 addedBytes=170 oldOnlyBytes=165 catalogBytes=1413 allocatedA=2048 allocatedB=3072 allocatedC=4096\n";
const kitRow =
  "    operational_profile_linux_test.go:166: OUTPOST_SQLITE_KIT exportNS=211 restoreNS=113 objects=3 logicalBytes=194 allocatedBytes=12288 rows=512 restores=1\n";
const volumeRow =
  "    operational_profile_linux_test.go:182: OUTPOST_SQLITE_VOLUMES registered=4 filesystems=1 reopened=4 finalChecks=4 sourceCapacity=157286400 sourceReserve=31457280 holderCapacity=314572800 holderReserve=62914560\n";
const operationalLines = [
  firstPull,
  nextPull,
  spaceRow,
  operationalRow,
  costRow,
  kitRow,
  volumeRow,
];
const emitted = operatingEvents(operationalLines);
const joined = await operatingReport(emitted);
assert.deepEqual(joined.operationalSpaceB, spaceB);
assert(!Object.hasOwn(dbProof, "operationalSpaceB"));
const spaceReport = (line) => operatingReport(operatingEvents(operationalLines.with(2, line)));
const unchangedSpace = {
  ...spaceB,
  beforeFreeBlocks: 0,
  beforeAvailableBlocks: 0,
  beforeFreeInodes: 0,
  afterUnixMS: spaceB.beforeUnixMS,
  afterFreeBlocks: 0,
  afterAvailableBlocks: 0,
  afterFreeInodes: 0,
  freeDeltaBytes: 0,
  availableDeltaBytes: 0,
  freeDeltaInodes: 0,
};
const safeSpace = {
  ...unchangedSpace,
  blockBytes: 1,
  blocks: Number.MAX_SAFE_INTEGER,
  beforeFreeBlocks: Number.MAX_SAFE_INTEGER,
  beforeAvailableBlocks: Number.MAX_SAFE_INTEGER,
  afterFreeInodes: Number.MAX_SAFE_INTEGER,
  freeDeltaBytes: -Number.MAX_SAFE_INTEGER,
  availableDeltaBytes: -Number.MAX_SAFE_INTEGER,
  freeDeltaInodes: Number.MAX_SAFE_INTEGER,
};
for (const sample of [unchangedSpace, safeSpace])
  assert.deepEqual((await spaceReport(spaceLine(sample, false))).operationalSpaceB, sample);

const rejectSpace = (report) =>
  assert.rejects(report, (error) => {
    assert.match(error.message, /operational space/);
    assert.doesNotMatch(error.message, /missing operational space measurement/);
    return true;
  });
for (const field of Object.keys(spaceB)) {
  const missing = { ...spaceB };
  delete missing[field];
  await rejectSpace(spaceReport(spaceLine(missing)));
  for (const bad of ["00", "+0", "-0", "0.0", "0e0", Number.MAX_SAFE_INTEGER + 1])
    await rejectSpace(spaceReport(spaceLine({ ...unchangedSpace, [field]: bad })));
}
for (const patch of [
  { blockBytes: 0 },
  { blocks: 0 },
  { blocks: 2 ** 41 },
  { beforeUnixMS: 0 },
  { afterUnixMS: spaceB.beforeUnixMS - 1 },
  { beforeFreeInodes: -1 },
  { afterFreeInodes: -1 },
  { freeDeltaBytes: -8192 },
  { availableDeltaBytes: 12288 },
  { freeDeltaInodes: 1 },
  { freeDeltaBytes: 2 },
  { availableDeltaBytes: -3 },
  { freeDeltaInodes: "-01" },
  { freeDeltaBytes: "08192" },
  { availableDeltaBytes: "-9007199254740992" },
])
  await rejectSpace(spaceReport(spaceLine({ ...spaceB, ...patch })));
// Keep all differences exact so inconsistent counters cannot be rejected only
// because changing a single sample would also invalidate the arithmetic.
for (const [prefix, sign] of [
  ["before", -1],
  ["after", 1],
]) {
  const excessAvailable = {
    ...unchangedSpace,
    [prefix + "AvailableBlocks"]: 1,
    availableDeltaBytes: sign * spaceB.blockBytes,
  };
  const excessFree = {
    ...unchangedSpace,
    blocks: 1,
    [prefix + "FreeBlocks"]: 2,
    freeDeltaBytes: sign * 2 * spaceB.blockBytes,
  };
  await rejectSpace(spaceReport(spaceLine(excessAvailable)));
  await rejectSpace(spaceReport(spaceLine(excessFree)));
}
for (const wrong of [
  spaceRow.replace("operational_profile", "operational_scale"),
  spaceRow.replace("blockBytes=4096 blocks=1342177280", "blocks=1342177280 blockBytes=4096"),
  spaceRow.replace("blocks=", "blocks=1342177280 blocks="),
  spaceRow.replace(" blockBytes=", "  blockBytes="),
  spaceRow.trimEnd() + " extra=1\n",
]) {
  assert.notEqual(wrong, spaceRow);
  await rejectSpace(spaceReport(wrong));
}
const withoutSpace = operationalLines.toSpliced(2, 1);
await assert.rejects(
  operatingReport(operatingEvents(withoutSpace)),
  /missing operational space measurement/,
);
await assert.rejects(
  operatingReport(operatingEvents(withoutSpace.slice(0, -1))),
  /missing operational volumes measurement/,
);
for (const lines of [
  withoutSpace.toSpliced(0, 0, spaceRow),
  withoutSpace.toSpliced(1, 0, spaceRow),
  withoutSpace.toSpliced(3, 0, spaceRow),
  operationalLines.toSpliced(2, 0, spaceRow),
])
  await rejectSpace(operatingReport(operatingEvents(lines)));
for (const stream of [
  emitted.with(4, emitted[4].replace(operating.Test, operating.Test + "/child")),
  emitted.toSpliced(
    4,
    1,
    JSON.stringify({ ...operating, Action: "pause" }),
    emitted[4],
    JSON.stringify({ ...operating, Action: "cont" }),
  ),
  [...emitted.slice(0, -1), emitted[4], emitted.at(-1)],
])
  await rejectSpace(operatingReport(stream));
assert.equal(joined.operationalSQLite.removedObjectsB, 2);
assert.equal(joined.operationalSQLite.restores, 6);
assert.equal(joined.operationalCost.processMaxRSSKiB, 1214);
assert.equal(joined.operationalCost.allocatedB, 3072);
assert.equal(joined.operationalCost.nextOut, 34005);
assert.deepEqual(joined.operationalKit, {
  exportNS: 211,
  restoreNS: 113,
  objects: 3,
  logicalBytes: 194,
  allocatedBytes: 12288,
  rows: 512,
  restores: 1,
});
assert.deepEqual(joined.operationalVolumes, {
  registered: 4,
  filesystems: 1,
  reopened: 4,
  finalChecks: 4,
  sourceCapacity: 150 * 1024 * 1024,
  sourceReserve: 30 * 1024 * 1024,
  holderCapacity: 300 * 1024 * 1024,
  holderReserve: 60 * 1024 * 1024,
});
assert(!Object.hasOwn(dbProof, "operationalVolumes"));
const beforeVolumes = operationalLines.slice(0, -1);
const volumeIndex = emitted.findIndex((line) => line.includes("OUTPOST_SQLITE_VOLUMES"));
assert.equal(volumeIndex, emitted.length - 3);
const [volumeEvent, testPass, packagePass] = emitted.slice(volumeIndex);
for (const wrong of [
  volumeRow.replace("registered=4", "registered=3"),
  volumeRow.replace("filesystems=1", "filesystems=4"),
  volumeRow.replace("reopened=4", "reopened=3"),
  volumeRow.replace("finalChecks=4", "finalChecks=0"),
  volumeRow.replace("sourceReserve=31457280", "sourceReserve=31457279"),
  volumeRow.replace("holderReserve=62914560", "holderReserve=62914561"),
  volumeRow.replace(
    "sourceCapacity=157286400 sourceReserve=31457280",
    "sourceCapacity=78643200 sourceReserve=15728640",
  ),
  volumeRow.replace(
    "holderCapacity=314572800 holderReserve=62914560",
    "holderCapacity=157286400 holderReserve=31457280",
  ),
  volumeRow.replace("registered=4", "registered=04"),
  volumeRow.replace("filesystems=1 ", ""),
  volumeRow.replace("operational_profile", "operational_follower"),
  volumeRow.trimEnd() + " extra=1\n",
]) {
  assert.notEqual(wrong, volumeRow);
  await assert.rejects(
    operatingReport(operatingEvents([...beforeVolumes, wrong])),
    /operational volumes/,
  );
}
for (const stream of [
  operatingEvents(beforeVolumes),
  operatingEvents([...operationalLines, volumeRow]),
  operatingEvents([...beforeVolumes.slice(0, -1), volumeRow, kitRow]),
  emitted.map((item) =>
    item === volumeEvent ? item.replace(operating.Test, operating.Test + "/child") : item,
  ),
  [...emitted.slice(0, volumeIndex), testPass, volumeEvent, packagePass],
  [
    ...emitted.slice(0, volumeIndex),
    JSON.stringify({ ...operating, Action: "pause" }),
    volumeEvent,
    JSON.stringify({ ...operating, Action: "cont" }),
    testPass,
    packagePass,
  ],
])
  await assert.rejects(operatingReport(stream), /operational volumes/);
await assert.rejects(
  operatingReport(
    emitted.map((item) =>
      item === volumeEvent ? item.replace(operating.Package, p + "peer") : item,
    ),
  ),
  /outside the active Go package/,
);
for (const wrong of [
  kitRow.replace("exportNS=211", "exportNS=0"),
  kitRow.replace("restoreNS=113", "restoreNS=0"),
  kitRow.replace("restoreNS=113", "restoreNS=1268"),
  kitRow.replace("restoreNS=113", "restoreNS=012"),
  kitRow.replace("objects=3", "objects=2"),
  kitRow.replace("logicalBytes=194", "logicalBytes=195"),
  kitRow.replace("allocatedBytes=12288", "allocatedBytes=1"),
  kitRow.replace("allocatedBytes=12288", "allocatedBytes=9007199254740992"),
  kitRow.replace("rows=512", "rows=511"),
  kitRow.replace("restores=1", "restores=6"),
  kitRow.replace("operational_profile", "unknown"),
  kitRow.trimEnd() + " extra=1\n",
]) {
  assert.notEqual(wrong, kitRow);
  await assert.rejects(
    operatingReport(operatingEvents([...operationalLines.slice(0, -2), wrong, volumeRow])),
    /operational kit/,
  );
}
for (const wrong of [
  operationalLines.slice(0, -2),
  [...operationalLines, kitRow],
  [firstPull, nextPull, spaceRow, operationalRow, kitRow, costRow],
])
  await assert.rejects(operatingReport(operatingEvents(wrong)), /operational/);
await assert.rejects(
  operatingReport(
    emitted.map((item) =>
      item.includes("OUTPOST_SQLITE_KIT")
        ? item.replace(operating.Test, operating.Test + "/child")
        : item,
    ),
  ),
  /operational kit/,
);

const noShared = await operatingReport(
  operatingEvents([
    ...operationalLines.slice(0, -3),
    costRow
      .replace("sharedObjects=1", "sharedObjects=0")
      .replace("sharedBytes=29", "sharedBytes=0"),
    kitRow
      .replace("objects=3", "objects=2")
      .replace("logicalBytes=194", "logicalBytes=165")
      .replace("allocatedBytes=12288", "allocatedBytes=0"),
    volumeRow,
  ]),
);
assert.equal(noShared.operationalCost.sharedBytes, 0);
for (const wrong of [
  costRow.replace("elapsedNS=5000", "elapsedNS=51"),
  costRow.replace("selfCPUUS=254", "selfCPUUS=0"),
  costRow.replace("childrenCPUUS=13", "childrenCPUUS=01"),
  costRow.replace("childMaxRSSKiB=652", "childMaxRSSKiB=9007199254740992"),
  costRow.replace("baseCalls=16", "baseCalls=2"),
  costRow.replace("nextCalls=21", "nextCalls=3"),
  costRow.replace("nextOut=34005", "nextOut=32767"),
  costRow.replace("sharedBytes=29", "sharedBytes=0"),
  costRow.replace("addedObjects=2", "addedObjects=32768"),
  costRow.replace("oldOnlyObjects=2", "oldOnlyObjects=3"),
  costRow.replace("catalogBytes=1413", "catalogBytes=16777217"),
  costRow.replace("allocatedC=4096", "allocatedC=4097"),
  costRow.replace("operational_profile", "unknown"),
  costRow.trimEnd() + " extra=1\n",
])
  await assert.rejects(
    operatingReport(operatingEvents([...operationalLines.slice(0, -3), wrong, kitRow, volumeRow])),
    /operational/,
  );
for (const wrong of [
  operationalLines.slice(0, -3),
  [...operationalLines, costRow],
  [firstPull, nextPull, spaceRow, costRow, operationalRow],
])
  await assert.rejects(operatingReport(operatingEvents(wrong)), /operational/);
assert.equal(joined.fullAcceptance, false);
assert.deepEqual(joined.operationalSQLite.followers, [
  { firstAttemptObservedNS: 100, completeObservedNS: 210 },
  { firstAttemptObservedNS: 300, completeObservedNS: 300 },
]);
assert(!Object.hasOwn(dbProof, "operationalSQLite"));
for (const lines of [
  [],
  [firstPull, nextPull],
  [operationalRow],
  [firstPull, operationalRow, nextPull],
  [nextPull, firstPull, operationalRow],
  [firstPull, firstPull, operationalRow],
  [...operationalLines, operationalRow],
  [...operationalLines, nextPull],
  [firstPull.replace("=100 ", "=211 "), nextPull, spaceRow, operationalRow],
  [
    firstPull.replace("=100 ", "=60000000001 ").replace("=210", "=60000000002"),
    nextPull,
    spaceRow,
    operationalRow.replace("NS=210", "NS=60000000002"),
  ],
  [firstPull.replace("profile_linux_test", "wrong_linux_test"), nextPull, spaceRow, operationalRow],
])
  await assert.rejects(operatingReport(operatingEvents(lines)), /operational/);
for (const [field, bad] of [
  ["captures", 1],
  ["holders", 2],
  ["refusedPuts", 0],
  ["sourceReopens", 2],
  ["removedObjectsB", "01"],
  ["followerBytes", 0],
  ["restores", 5],
  ["rowsPerRestore", 513],
  ["baseBytes", 8 * 1024 * 1024 + 1],
  ["nextBytes", "03"],
  ["exportNS", 0],
  ["baseNS", 1.3],
  ["nextNS", Number.MAX_SAFE_INTEGER + 1],
  ["firstPullNS", 300],
  ["maintenanceNS", 0],
  ["isolatedRestoreNS", 0],
  ["catchUpNS", 210],
  ["finalRestoresNS", "5 trailing"],
]) {
  const badRow = operationalRow.replace(new RegExp(" " + field + "=\\d+"), " " + field + "=" + bad);
  assert.notEqual(badRow, operationalRow);
  await assert.rejects(
    operatingReport(operatingEvents(operationalLines.with(3, badRow))),
    /operational/,
  );
}
for (const stream of [
  operatingEvents(operationalLines, "skip"),
  emitted.map((e) => e.replace(operating.Package, p + "peer")),
  emitted.map((e, i) => (i === 5 ? e.replace(operating.Test, operating.Test + "/child") : e)),
  [emitted[0], emitted[2], emitted[1], ...emitted.slice(3)],
  [
    ...emitted.slice(0, 5),
    JSON.stringify({ ...operating, Action: "pause" }),
    emitted[5],
    JSON.stringify({ ...operating, Action: "cont" }),
    ...emitted.slice(6),
  ],
])
  await assert.rejects(operatingReport(stream), /operational/);

const mixed = { Package: operating.Package, Test: "TestOperationalMixedPreparedHistory" };
const mixedMatrix = (...owners) =>
  encode([
    {
      id: "REQ-53",
      checks: owners.map(({ Test }) => ({
        path:
          Test === mixed.Test
            ? "internal/sourceagent/operational_scale_linux_test.go"
            : "internal/sourceagent/operational_profile_linux_test.go",
        name: Test,
      })),
    },
  ]);
const mixedOnly = mixedMatrix(mixed);
const mixedReport = (stream) => goTestReport(stream, mixedOnly, commit, tree);
const mixedEvents = (lines, end) => operatingEvents(lines, end, mixed);
const mixedFile = {
  bytes: 16 << 20,
  patchBytes: 8 << 20,
  versions: 2,
  restores: 6,
  prepareNS: 17,
  baseSHA256: "ab19".repeat(16),
  nextSHA256: "ab19".repeat(15) + "ab18",
};
const fileLine = (fields) =>
  "    operational_profile_linux_test.go:210: OUTPOST_MIXED_FILE " + mixedFields(fields);
const mixedFileRow = fileLine(mixedFile);
function mixedLineage(file, sqliteVersion = "3.40.1", retries = [0, 0]) {
  const captures = [file.baseSHA256, file.nextSHA256].map((fileSHA256, i) => ({
    sequence: i + 1,
    generation: (i ? "bd" : "ac").repeat(32),
    sqliteSHA256: (i ? "f2" : "e1").repeat(32),
    fileSHA256,
    bytes: file.bytes,
    sqliteVersion,
    retries: retries[i],
  }));
  // C reads the original before reconnecting. The five later reads total 787 ns.
  const restores = [
    [1, 2, 60],
    [1, 0, 101],
    [2, 0, 112],
    [2, 1, 125],
    [1, 2, 201],
    [2, 2, 248],
  ].map(([sequence, holder, elapsedNS]) => {
    const { generation, sqliteSHA256, fileSHA256, bytes } = captures[sequence - 1];
    return { sequence, holder, generation, sqliteSHA256, fileSHA256, bytes, elapsedNS };
  });
  return { captures, restores };
}
// Either initial holder can verify first. C's verification alone does not
// establish when the PULL was observed complete.
const recoveryTimes = [
  {
    snapshotUnix: 1800000000,
    aVerifiedUnix: 1800000002,
    bVerifiedUnix: 1800000005,
    releaseUnix: 1800000006,
    beforePullUnix: 1800000007,
    cVerifiedUnix: 1800000009,
    cCompleteUnix: 1800000011,
  },
  {
    snapshotUnix: 1800000013,
    aVerifiedUnix: 1800000017,
    bVerifiedUnix: 1800000014,
    releaseUnix: 1800000018,
    beforePullUnix: 1800000020,
    cVerifiedUnix: 1800000023,
    cCompleteUnix: 1800000028,
  },
];
const mixedPoints = (captures) =>
  captures.map(({ sequence, generation }, i) => ({ sequence, generation, ...recoveryTimes[i] }));
function mixedTranscript(rows, { captures, restores }, points = mixedPoints(captures)) {
  const prefix = "    operational_profile_linux_test.go:124: ";
  const [base, next] = captures.map((row) => "OUTPOST_MIXED_CAPTURE " + mixedFields(row));
  const [offline, ...later] = restores.map((row) => "OUTPOST_MIXED_RESTORE " + mixedFields(row));
  const [firstPoint, nextPoint] = points.map(
    (row) => "OUTPOST_MIXED_RECOVERY_POINT " + mixedFields(row),
  );
  const attempts = ({ sequence, retries }) =>
    Array.from(
      { length: retries },
      (_, i) =>
        (i === 0 ? prefix : "") +
        "OPERATIONAL_CAPTURE_RETRY " +
        mixedFields({ sequence, attempt: i + 1 }),
    );
  return [
    ...attempts(captures[0]),
    prefix + base,
    rows[0],
    prefix + firstPoint,
    ...attempts(captures[1]),
    next,
    prefix + offline,
    rows[1],
    nextPoint,
    ...later,
    ...rows.slice(2),
  ];
}
// Both generations exactly cover the large file. The SQLite kit covers only
// three of four objects. Sequential phases plus the kit and preparation use
// 3522 + 5 (longer first PULL) + 211 + 113 + 17 = 3868 ns.
const mixedCostRow = costRow
  .replace("elapsedNS=5000", "elapsedNS=3868")
  .replace("sharedObjects=1", "sharedObjects=2")
  .replace(
    "sharedBytes=29 addedBytes=170 oldOnlyBytes=165",
    "sharedBytes=8388608 addedBytes=8388608 oldOnlyBytes=8388608",
  );
const mixedKitRow = kitRow.replace("logicalBytes=194", "logicalBytes=4096");
const mixedSpaceB = {
  ...spaceB,
  afterFreeBlocks: spaceB.beforeFreeBlocks - 2,
  afterAvailableBlocks: spaceB.beforeAvailableBlocks + 1,
  afterFreeInodes: spaceB.beforeFreeInodes + 3,
  freeDeltaBytes: -8192,
  availableDeltaBytes: 4096,
  freeDeltaInodes: 3,
};
const mixedRows = [
  firstPull.replace("completeObservedNS=210", "completeObservedNS=215"),
  nextPull,
  spaceLine(mixedSpaceB, false),
  operationalRow.replace("firstPullNS=210", "firstPullNS=215"),
  mixedCostRow,
  mixedKitRow,
  volumeRow,
  mixedFileRow,
];
const shortLineage = mixedLineage(mixedFile);
const shortPoints = mixedPoints(shortLineage.captures);
const recoveryPoints = {
  readings: [
    { ...shortPoints[0], aAgeSeconds: 2, bAgeSeconds: 5, cAgeSeconds: 11 },
    { ...shortPoints[1], aAgeSeconds: 4, bAgeSeconds: 1, cAgeSeconds: 15 },
  ],
  cBeforeSecondPullAgeSeconds: 20,
};
const mixedLines = mixedTranscript(mixedRows, shortLineage);
const mixedStream = mixedEvents(mixedLines);
const mixedProof = await mixedReport(mixedStream);
const mixedSpaceIndex = mixedLines.indexOf(mixedRows[2]);
assert(mixedSpaceIndex > mixedLines.indexOf(nextPull));
await assert.rejects(
  mixedReport(mixedEvents(mixedLines.toSpliced(mixedSpaceIndex, 1))),
  /missing operational space measurement/,
);
const wrongMixedSpace = spaceLine({ ...mixedSpaceB, freeDeltaBytes: 0 });
await rejectSpace(mixedReport(mixedEvents(mixedLines.with(mixedSpaceIndex, wrongMixedSpace))));
const sqliteFields = [
  "operationalSpaceB",
  "operationalSQLite",
  "operationalCost",
  "operationalKit",
  "operationalVolumes",
];
for (const field of sqliteFields) assert(!Object.hasOwn(mixedProof, field));
assert(!Object.hasOwn(joined, "operationalMixed"));
assert.deepEqual(mixedProof.operationalMixed, {
  spaceB: mixedSpaceB,
  application: {
    ...joined.operationalSQLite,
    firstPullNS: 215,
    followers: [
      { firstAttemptObservedNS: 100, completeObservedNS: 215 },
      joined.operationalSQLite.followers[1],
    ],
  },
  cost: {
    ...joined.operationalCost,
    elapsedNS: 3868,
    sharedObjects: 2,
    sharedBytes: 8388608,
    addedBytes: 8388608,
    oldOnlyBytes: 8388608,
  },
  kit: { ...joined.operationalKit, logicalBytes: 4096 },
  volumes: joined.operationalVolumes,
  file: mixedFile,
  lineage: shortLineage,
  recoveryPoints,
});
assert.equal(mixedProof.fullAcceptance, false);
const mixedAction = (Action, Test = mixed.Test) => JSON.stringify({ ...mixed, Test, Action });
for (const stream of [
  [...emitted.slice(0, -1), ...mixedStream.slice(1)],
  [...mixedStream.slice(0, -1), ...emitted.slice(1)],
  [
    // Another test can run between PULL and the next output from this one.
    ...mixedStream.slice(0, 4),
    mixedAction("pause"),
    ...emitted.slice(1, -1),
    mixedAction("cont"),
    ...mixedStream.slice(4),
  ],
]) {
  const pair = await goTestReport(stream, mixedMatrix(operating, mixed), commit, tree);
  assert.equal(pair.pass, 2);
  for (const field of sqliteFields) assert.deepEqual(pair[field], joined[field]);
  assert.deepEqual(pair.operationalMixed, mixedProof.operationalMixed);
}
const invalidMixed = (lines) =>
  assert.rejects(mixedReport(mixedEvents(lines)), /operational|mixed/i);

// Unix-second observations can coincide, including the two snapshots.
const simultaneous = shortPoints.map(({ sequence, generation }) => ({
  sequence,
  generation,
  ...Object.fromEntries(Object.keys(recoveryTimes[0]).map((key) => [key, 1800000000])),
}));
const instantProof = await mixedReport(
  mixedEvents(mixedTranscript(mixedRows, shortLineage, simultaneous)),
);
assert.deepEqual(instantProof.operationalMixed.lineage, shortLineage);
assert.deepEqual(instantProof.operationalMixed.recoveryPoints, {
  readings: simultaneous.map((row) => ({ ...row, aAgeSeconds: 0, bAgeSeconds: 0, cAgeSeconds: 0 })),
  cBeforeSecondPullAgeSeconds: 0,
});
for (const [i, point] of shortPoints.entries()) {
  for (const patch of [
    { sequence: 2 - i },
    { generation: shortPoints[1 - i].generation },
    { generation: point.generation.toUpperCase() },
    { snapshotUnix: 0 },
    { snapshotUnix: "0" + point.snapshotUnix },
    { aVerifiedUnix: point.snapshotUnix - 1 },
    { bVerifiedUnix: point.snapshotUnix - 1 },
    { aVerifiedUnix: point.releaseUnix + 1 },
    { bVerifiedUnix: point.releaseUnix + 1 },
    { releaseUnix: Math.max(point.aVerifiedUnix, point.bVerifiedUnix) - 1 },
    { releaseUnix: point.beforePullUnix + 1 },
    { beforePullUnix: point.cVerifiedUnix + 1 },
    { cVerifiedUnix: point.beforePullUnix - 1 },
    { cCompleteUnix: point.cVerifiedUnix - 1 },
    { cCompleteUnix: Number.MAX_SAFE_INTEGER + 1 },
    { cCompleteUnix: point.cCompleteUnix + 0.5 },
  ]) {
    const points = shortPoints.with(i, { ...point, ...patch });
    await invalidMixed(mixedTranscript(mixedRows, shortLineage, points));
  }
}
// The second snapshot follows C's first verification but precedes COMPLETE.
const premature = { ...shortPoints[1], snapshotUnix: shortPoints[0].cCompleteUnix - 1 };
await invalidMixed(mixedTranscript(mixedRows, shortLineage, [shortPoints[0], premature]));
for (const [i, row] of mixedLines.entries()) {
  if (!row.includes("OUTPOST_MIXED_RECOVERY_POINT")) continue;
  await invalidMixed(mixedLines.toSpliced(i, 0, "delayed observation\n"));
  await invalidMixed(mixedLines.with(i, row.replace(/ cCompleteUnix=\d+/, "")));
  await invalidMixed(mixedLines.with(i, row.replace(/ cVerifiedUnix=\d+/, "")));
  await invalidMixed(mixedLines.with(i, row.replace(" sequence=", " sequence=1 sequence=")));
  // An otherwise valid SQLite-only run must never accept a mixed reading.
  await assert.rejects(
    operatingReport(operatingEvents(operationalLines.toSpliced(i === 2 ? 1 : 2, 0, row))),
    /operational|mixed/i,
  );
}
// A late first reading is invalid even with both generation IDs intact.
await invalidMixed(mixedLines.toSpliced(2, 1).toSpliced(4, 0, mixedLines[2]));

// Only the counters change here. A parser fixture is not a physical scale run.
const scaledVolumes = volumeRow
  .replace(
    "sourceCapacity=157286400 sourceReserve=31457280",
    "sourceCapacity=2097152000 sourceReserve=419430400",
  )
  .replace(
    "holderCapacity=314572800 holderReserve=62914560",
    "holderCapacity=536870912000 holderReserve=107374182400",
  );
const gib = 1024 ** 3;
function mixedAdmission(bytes, total = 5 * 1024 ** 4) {
  const reserve = Math.max(Math.floor(total / 5), 100 * gib);
  const required = 9 * bytes + 12 * gib;
  return {
    bytes,
    free: reserve + required,
    reserve,
    required,
    total,
    freeInodes: 327680,
    holderSpool: 8 * gib,
  };
}
const admissionLine = (fields, prefix = true) =>
  (prefix ? "    operational_scale_linux_test.go:121: " : "") +
  "AT30_ADMISSION " +
  mixedFields(fields);
for (const bytes of [128 * 1024 ** 2, 100 * gib]) {
  const file = { ...mixedFile, bytes };
  const cost = mixedCostRow.replace(
    "sharedBytes=8388608",
    "sharedBytes=" + (bytes - mixedFile.patchBytes),
  );
  const admission = mixedAdmission(bytes);
  const pilot = bytes === 128 * 1024 ** 2;
  const lineage = mixedLineage(file, pilot ? "3.40.1.1" : "3.40.1", pilot ? [0, 2] : [2, 1]);
  const rows = mixedRows.with(-4, cost).with(-2, scaledVolumes).with(-1, fileLine(file));
  const lines = [admissionLine(admission, pilot), ...mixedTranscript(rows, lineage)];
  const { operationalMixed } = await mixedReport(mixedEvents(lines));
  assert.deepEqual(operationalMixed.spaceB, mixedSpaceB);
  assert.deepEqual(operationalMixed.file, file);
  assert.deepEqual(operationalMixed.lineage, lineage);
  assert.deepEqual(operationalMixed.recoveryPoints, recoveryPoints);
  assert.deepEqual(operationalMixed.admission, admission);
  assert.equal(operationalMixed.volumes.holderReserve, 100 * 1024 ** 3);
  await invalidMixed(lines.with(-2, volumeRow));
  await invalidMixed(lines.with(-2, scaledVolumes.replace("419430400", "419430401")));
  await invalidMixed(lines.with(-1, fileLine({ ...file, bytes: bytes - 1 })));
  await invalidMixed(lines.slice(1));
  await invalidMixed([lines[0], ...lines]);
  await invalidMixed([lines[1], lines[0], ...lines.slice(2)]);
  await invalidMixed([lines[0], ...mixedLines]);
  // The next capture's first retry cannot precede the previous recovery point.
  const pointIndex = lines.findIndex((line) => line.includes("OUTPOST_MIXED_RECOVERY_POINT"));
  assert.match(lines[pointIndex + 1], /OPERATIONAL_CAPTURE_RETRY sequence=2 attempt=1/);
  await invalidMixed(lines.toSpliced(pointIndex, 2, lines[pointIndex + 1], lines[pointIndex]));
  await invalidMixed(
    lines.with(0, admissionLine(mixedAdmission(pilot ? 100 * gib : 128 * 1024 ** 2))),
  );
  for (const [index, line] of lines.entries()) {
    if (line.includes("OUTPOST_MIXED_CAPTURE")) {
      await invalidMixed(lines.with(index, line.replace(/retries=\d/, "retries=3")));
      await invalidMixed(
        lines.with(
          index,
          line.replace(/retries=(\d)/, (_, n) => "retries=" + (n === "0" ? 1 : 0)),
        ),
      );
    }
    if (line.includes("OPERATIONAL_CAPTURE_RETRY")) {
      await invalidMixed(lines.toSpliced(index, 1));
      await invalidMixed(lines.toSpliced(index, 0, line));
      await invalidMixed(lines.toSpliced(index, 2, lines[index + 1], line));
      await invalidMixed(
        lines.with(
          index,
          line.replace(/sequence=(\d)/, (_, n) => "sequence=" + (n === "1" ? 2 : 1)),
        ),
      );
      await invalidMixed(lines.with(index, line.replace(/attempt=\d/, "attempt=0")));
    }
  }
  await invalidMixed([lines[0], ...mixedTranscript(rows, mixedLineage(file, "3.40.1", [0, 3]))]);
  for (const patch of [
    { free: admission.free - 1 },
    { free: admission.total + 1 },
    { required: admission.required - 1 },
    { required: admission.required + 1, free: admission.free + 1 },
    { reserve: admission.reserve - 1 },
    { reserve: admission.reserve + 1, free: admission.free + 1 },
    { freeInodes: admission.freeInodes - 1 },
    { holderSpool: 8 * gib - 1 },
    { total: Number.MAX_SAFE_INTEGER + 1 },
    { freeInodes: "0327680" },
    { extra: 1 },
  ])
    await invalidMixed(lines.with(0, admissionLine({ ...admission, ...patch })));
  await invalidMixed(
    lines.with(0, admissionLine(admission).replace("operational_scale", "operational_profile")),
  );
  await invalidMixed(lines.with(0, admissionLine(admission).replace(" freeInodes=327680", "")));
  if (pilot) {
    const floor = mixedAdmission(bytes, 200 * gib);
    const accepted = await mixedReport(mixedEvents(lines.with(0, admissionLine(floor))));
    assert.deepEqual(accepted.operationalMixed.admission, floor);
    await invalidMixed(lines.with(0, admissionLine({ ...floor, reserve: floor.reserve - 1 })));
  }
}
await invalidMixed(mixedLines.with(-2, scaledVolumes));
for (const [i, line] of mixedLines.entries()) {
  await invalidMixed(mixedLines.toSpliced(i, 1));
  await invalidMixed(mixedLines.toSpliced(i, 0, line));
  if (i > 0) await invalidMixed(mixedLines.toSpliced(i - 1, 2, line, mixedLines[i - 1]));
  if (!/OUTPOST_MIXED_(?:CAPTURE|RESTORE|RECOVERY_POINT)/.test(line)) continue;
  await invalidMixed(mixedLines.with(i, line.replace(" generation=", "  generation=")));
  await invalidMixed(mixedLines.with(i, line.trimEnd() + " extra=1\n"));
  const event = i + 2;
  await assert.rejects(
    mixedReport(mixedStream.with(event, mixedStream[event].replace(mixed.Test, operating.Test))),
    /operational|mixed/i,
  );
  await assert.rejects(
    mixedReport(
      mixedStream.toSpliced(
        event,
        1,
        mixedAction("pause"),
        mixedStream[event],
        mixedAction("cont"),
      ),
    ),
    /operational|mixed/i,
  );
}
// The first capture, first recovery point and offline restore carry Go prefixes.
for (const index of [0, 2, 4]) {
  await invalidMixed(
    mixedLines.with(index, mixedLines[index].replace("operational_profile", "operational_scale")),
  );
  await assert.rejects(
    operatingReport(operatingEvents([...operationalLines, mixedLines[index]])),
    /operational|mixed/i,
  );
}
const invalidLineage = (mutate) => {
  const copy = structuredClone(shortLineage);
  mutate(copy);
  return invalidMixed(mixedTranscript(mixedRows, copy));
};
for (const capture of shortLineage.captures) {
  const i = capture.sequence - 1;
  for (const patch of [
    { sequence: 2 - i },
    { bytes: capture.bytes - 1 },
    { generation: "df".repeat(32) },
    { sqliteSHA256: "de".repeat(32) },
    { fileSHA256: "dc".repeat(32) },
    { sqliteVersion: "3.41.0" },
    { retries: 1 },
    { retries: "00" },
    { retries: -1 },
  ])
    await invalidLineage(({ captures }) => Object.assign(captures[i], patch));
}
for (const [i, restore] of shortLineage.restores.entries()) {
  const other = shortLineage.captures[2 - restore.sequence];
  for (const patch of [
    { holder: (restore.holder + 1) % 3 },
    { sequence: other.sequence },
    { generation: other.generation },
    { sqliteSHA256: other.sqliteSHA256 },
    { fileSHA256: other.fileSHA256 },
    { bytes: restore.bytes + 1 },
    { elapsedNS: restore.elapsedNS + 1 },
    { elapsedNS: 0 },
  ])
    await invalidLineage(({ restores }) => Object.assign(restores[i], patch));
}
// Preserve the overall total but move a nanosecond from offline to final recovery.
await invalidLineage(({ restores }) => {
  restores[0].elapsedNS--;
  restores[1].elapsedNS++;
});
// Even if every consumer reports the substituted value, versions must be
// distinct, hashes canonical and the file summary bound to the captures.
const [oldCapture, newCapture] = shortLineage.captures;
for (const [from, to] of [
  [newCapture.generation, oldCapture.generation],
  [newCapture.sqliteSHA256, oldCapture.sqliteSHA256],
  [oldCapture.generation, oldCapture.generation.toUpperCase()],
  [oldCapture.sqliteSHA256, oldCapture.sqliteSHA256.slice(1)],
  ["sqliteVersion=3.40.1", "sqliteVersion=3.40"],
  ["sqliteVersion=3.40.1", "sqliteVersion=3.40.1.1.1"],
])
  await invalidMixed(mixedLines.map((line) => line.replaceAll(from, to)));
for (const field of ["baseSHA256", "nextSHA256"]) {
  await invalidMixed(mixedLines.with(-1, fileLine({ ...mixedFile, [field]: "ad".repeat(32) })));
}
for (const patch of [
  { bytes: mixedFile.bytes - 1 },
  { bytes: 100 * 1024 ** 3 },
  { patchBytes: 8388607 },
  { versions: 1 },
  { restores: 5 },
  { prepareNS: 0 },
  { prepareNS: "017" },
  { prepareNS: 18 },
  { prepareNS: Number.MAX_SAFE_INTEGER + 1 },
  { baseSHA256: mixedFile.nextSHA256 },
  { nextSHA256: mixedFile.nextSHA256.toUpperCase() },
  { baseSHA256: mixedFile.baseSHA256.slice(1) },
  { nextSHA256: "g".repeat(64) },
  { extra: 1 },
])
  await invalidMixed(mixedLines.with(-1, fileLine({ ...mixedFile, ...patch })));
for (const wrong of [
  mixedFileRow.replace("operational_profile", "wrong"),
  mixedFileRow.replace(" prepareNS=17", ""),
  mixedFileRow.replace(" versions=2", " versions=2 versions=2"),
  mixedFileRow.trimEnd() + " extra\n",
])
  await invalidMixed(mixedLines.with(-1, wrong));
for (const [index, from, to] of [
  [-5, "exportNS=250", "exportNS=251"],
  [-4, "elapsedNS=3868", "elapsedNS=3867"],
  [-4, "oldOnlyBytes=8388608", "oldOnlyBytes=8388607"],
  [-4, "addedBytes=8388608", "addedBytes=8388607"],
  [-3, "objects=3", "objects=0"],
  [-3, "objects=3", "objects=4"],
  [-3, "objects=3", "objects=5"],
  [-3, "logicalBytes=4096", "logicalBytes=0"],
  [-3, "logicalBytes=4096", "logicalBytes=16777216"],
  [-3, "exportNS=211", "exportNS=212"],
  [-3, "restoreNS=113", "restoreNS=114"],
]) {
  const original = mixedLines.at(index);
  const wrong = original.replace(from, to);
  assert.notEqual(wrong, original);
  await invalidMixed(mixedLines.with(index, wrong));
}
// Even when the first generation is larger, the kit cannot include the file.
await invalidMixed(
  mixedLines
    .with(-4, mixedCostRow.replace("oldOnlyBytes=8388608", "oldOnlyBytes=8388609"))
    .with(-3, mixedKitRow.replace("logicalBytes=4096", "logicalBytes=16777216")),
);
await invalidMixed([...operationalLines, mixedFileRow]);
await invalidMixed(mixedRows);
await assert.rejects(operatingReport(operatingEvents(mixedRows.slice(0, -1))), /operational kit/);
await assert.rejects(
  operatingReport(operatingEvents([...operationalLines, mixedFileRow])),
  /operational|mixed/i,
);
const preFile = mixedStream.slice(0, -3);
const [fileEvent, mixedPass, mixedPackagePass] = mixedStream.slice(-3);
for (const stream of [
  mixedEvents(mixedLines, "skip"),
  [preFile[0], fileEvent, ...preFile.slice(1), mixedPass, mixedPackagePass],
  [...preFile, mixedPass, fileEvent, mixedPackagePass],
  [...preFile, mixedAction("pause"), fileEvent, mixedAction("cont"), mixedPass, mixedPackagePass],
  [
    ...preFile,
    fileEvent,
    mixedAction("run", mixed.Test + "/child"),
    mixedAction("skip", mixed.Test + "/child"),
    mixedPass,
    mixedPackagePass,
  ],
  ...[operating.Test, mixed.Test + "/child"].map((name) => [
    ...preFile,
    fileEvent.replace(mixed.Test, name),
    mixedPass,
    mixedPackagePass,
  ]),
  mixedStream.map((e) => e.replace(mixed.Package, p + "peer")),
])
  await assert.rejects(mixedReport(stream), /operational|mixed/i);

const worker = { Package: p + "worker" };
const link = { ...worker, Test: "TestBootstrapLinkBudgetPacesSharedS3AndWebDAVBodyTraffic" };
const linkMatrix = encode([
  {
    id: "REQ-27",
    checks: [{ path: "internal/worker/link_budget_linux_test.go", name: link.Test }],
  },
]);
const linkLine =
  "    link_budget_linux_test.go:165: REQ-27 independent-link held-puts=2 " +
  "independent-put-bytes=4096 independent-get-bytes=4096 shared-readbacks=2\n";
const linkEvents = (lines, end = "pass") =>
  [
    { ...worker, Action: "start" },
    { ...link, Action: "run" },
    ...lines.map((line) => output(link, line)),
    { ...link, Action: end },
    { ...worker, Action: "pass" },
  ].map((event) => JSON.stringify(event));
const linkReport = (stream) => goTestReport(stream, linkMatrix, commit, tree);
const combined = await linkReport([
  ...historyEvents([costLine, shortLine]),
  ...handoffEvents(complete),
  ...timingEvents([bridgeRow]).slice(0, -1),
  ...linkEvents(["private link diagnostic", linkLine]).slice(1),
]);
assert.deepEqual(combined.independentLink, {
  heldPuts: 2,
  independentPutBytes: 4096,
  independentGetBytes: 4096,
  sharedReadbacks: 2,
});
assert.deepEqual(combined.offlineHistory, measured.offlineHistory);
assert.deepEqual(combined.queueHandoff, measured.queueHandoff);
assert.deepEqual(combined.bridgeResume, measured.bridgeResume);
assert.equal(combined.fullAcceptance, false);
assert(!JSON.stringify(combined).includes("private link diagnostic"));
assert(!Object.hasOwn(measured, "independentLink"));
for (const lines of [
  [],
  [linkLine, linkLine],
  [linkLine + linkLine],
  [linkLine.replace("held-puts=2", "held-puts=1")],
  [linkLine.replace("put-bytes=4096", "put-bytes=4095")],
  [linkLine.replace("get-bytes=4096", "get-bytes=4097")],
  [linkLine.replaceAll("4096", "8192")],
  [linkLine.replace("shared-readbacks=2", "shared-readbacks=1")],
  [linkLine.replace(" shared-readbacks=2", "")],
  [linkLine.replace("4096", "04096")],
  [linkLine.replace("4096", "4096.0")],
  [linkLine.replace("link_budget_linux_test.go", "other_linux_test.go")],
  [linkLine.trimEnd() + " extra"],
])
  await assert.rejects(linkReport(linkEvents(lines)), /independent link/);
const [startLink, runLink, outputLink, passLink, endWorker] = linkEvents([linkLine]);
const linkAction = (Action) => JSON.stringify({ ...link, Action });
const child = { ...link, Test: link.Test + "/child" };
for (const stream of [
  linkEvents([linkLine], "skip"),
  [startLink, outputLink, runLink, passLink, endWorker],
  [startLink, runLink, passLink, outputLink, endWorker],
  [startLink, runLink, linkAction("pause"), outputLink, linkAction("cont"), passLink, endWorker],
  [startLink, runLink, JSON.stringify(output(child, linkLine)), passLink, endWorker],
  [
    startLink,
    runLink,
    outputLink,
    JSON.stringify({ ...child, Action: "run" }),
    JSON.stringify({ ...child, Action: "skip" }),
    passLink,
    endWorker,
  ],
  linkEvents([linkLine]).map((line) => line.replace(worker.Package, p + "peer")),
  timingEvents([bridgeRow, linkLine]),
])
  await assert.rejects(linkReport(stream), /independent link/);
