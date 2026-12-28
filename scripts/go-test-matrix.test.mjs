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
function handoffCase(test, lines, end = "pass") {
  return [
    { ...test, Action: "run" },
    ...lines.map((line) => output(test, line)),
    { ...test, Action: end },
  ];
}
function handoffEvents(children, end = "pass") {
  return [
    { ...upload, Action: "start" },
    { ...handoff, Action: "run" },
    ...children,
    { ...handoff, Action: end },
    { ...upload, Action: "pass" },
  ].map((e) => JSON.stringify(e));
}
const bucketCase = handoffCase(s3, ["private queue diagnostic", bucket]);
const davCase = handoffCase(webdav, [dav]);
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
      handoffEvents([...handoffCase(s3, lines), ...davCase]),
      handoffMatrix,
      commit,
      tree,
    ),
    /queue handoff timing/,
  );
for (const children of [
  bucketCase,
  davCase,
  [...bucketCase, ...handoffCase(webdav, [dav], "skip")],
  [...bucketCase, ...handoffCase(webdav, [dav, dav])],
  [output(handoff, bucket), ...complete],
  [output(s3, bucket), ...complete],
  [...complete, output(webdav, dav)],
  [...bucketCase, ...handoffCase({ ...upload, Test: handoffTest + "/other" }, [dav])],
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
