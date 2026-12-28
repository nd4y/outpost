// Bind component observations to the exact checkout, including opt-in tests
// skipped in an ordinary run. Never infer scenario acceptance from the counts.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname } from "node:path/posix";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { createGoTestObserver } from "./go-test-events.mjs";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const modulePath = "github.com/nd4y/outpost/";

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

export async function goTestReport(lines, matrix, commit, tree) {
  const suite = createGoTestObserver();
  for await (const line of lines) {
    assert(line.length > 0 && line.length <= 1 << 20, "invalid Go event length");
    suite.accept(JSON.parse(line));
  }
  return linkGoTests(matrix, suite.finish(), commit, tree);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [commit, tree] = process.argv.slice(2);
  const matrix = readFileSync(new URL("../docs/product-status.json", import.meta.url));
  const stream = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const result = await goTestReport(stream, matrix, commit, tree);
  console.log("GO_CHECK_REPORT", JSON.stringify(result));
}
