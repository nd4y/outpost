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
