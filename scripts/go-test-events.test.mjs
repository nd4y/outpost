import assert from "node:assert/strict";
import { createGoTestObserver } from "./go-test-events.mjs";

const first = "github.com/nd4y/outpost/internal/capture";
const second = "github.com/nd4y/outpost/internal/worker";
const empty = "github.com/nd4y/outpost/cmd/helper";
function event(Action, Test, Package = first) {
  return Test === undefined ? { Action, Package } : { Action, Package, Test };
}

function observe(events) {
  const observer = createGoTestObserver();
  for (const item of events) observer.accept(item);
  return observer.finish();
}

const start = event("start");
const pass = event("pass");
const run = event("run", "TestCopy");
const done = event("pass", "TestCopy");
const child = event("run", "TestCopy/a");
const childPass = event("pass", "TestCopy/a");
const childSkip = event("skip", "TestCopy/a");
const build = { Action: "build-output", ImportPath: first, Output: "--- PASS: TestOther (0.01s)" };
const output = { ...event("output"), Output: '{"Action":"pass","Test":"TestOther"}\nPASS\n' };

// Build diagnostics and output text never synthesize test results.
assert.deepEqual(observe([build, start, output, pass]), new Map());
assert.deepEqual(observe([start, output, event("skip")]), new Map());
assert.deepEqual(
  observe([
    build,
    start,
    run,
    { ...output, Test: "TestCopy", OutputType: "frame" },
    { ...event("attr", "TestCopy"), Key: "fixture", Value: "synthetic" },
    child,
    childPass,
    done,
    event("run", "TestFixture"),
    event("skip", "TestFixture"),
    pass,
    event("start", undefined, empty),
    event("skip", undefined, empty),
    event("start", undefined, second),
    event("run", "TestCopy", second),
    event("skip", "TestCopy", second),
    event("pass", undefined, second),
  ]),
  new Map([
    [first + "#TestCopy", "pass"],
    [first + "#TestFixture", "skip"],
    [second + "#TestCopy", "skip"],
  ]),
);

const only = (status) => new Map([[first + "#TestCopy", status]]);
assert.deepEqual(observe([start, run, child, childSkip, done, pass]), only("partial"));
assert.deepEqual(
  observe([start, run, child, childSkip, event("skip", "TestCopy"), pass]),
  only("skip"),
);
assert.deepEqual(
  observe([
    start,
    run,
    child,
    event("run", "TestCopy/a/deep"),
    event("skip", "TestCopy/a/deep"),
    childPass,
    // A single slash-bearing t.Run name, with no intermediate run.
    event("run", "TestCopy/write/crash#01"),
    event("pass", "TestCopy/write/crash#01"),
    done,
    pass,
  ]),
  only("partial"),
);
assert.deepEqual(
  observe([
    start,
    run,
    event("pause", "TestCopy"),
    event("run", "TestOther"),
    event("pass", "TestOther"),
    event("cont", "TestCopy"),
    done,
    pass,
  ]),
  new Map([
    [first + "#TestOther", "pass"],
    [first + "#TestCopy", "pass"],
  ]),
);

// TestSelectPrefixSegmentBoundary in internal/policy has siblings "data"
// and "data/file". A completed or paused prefix is not their common parent.
const prefix = "TestSelectPrefixSegmentBoundary";
const group = event("run", prefix);
const endGroup = event("pass", prefix);
const segment = prefix + "/data";
const file = segment + "/file";
for (const status of ["pass", "skip"]) {
  const result = new Map([[first + "#" + prefix, status === "pass" ? "pass" : "partial"]]);
  for (const parallel of [false, true]) {
    assert.deepEqual(
      observe([
        start,
        group,
        event("run", segment),
        event(parallel ? "pause" : "pass", segment),
        event("run", file),
        event(status, file),
        event("run", prefix + "/database/file"),
        event("pass", prefix + "/database/file"),
        ...(parallel ? [event("cont", segment), event("pass", segment)] : []),
        endGroup,
        pass,
      ]),
      result,
    );
  }
}
assert.throws(
  () =>
    observe([
      start,
      group,
      event("run", segment),
      event("pass", segment),
      endGroup,
      event("run", file),
    ]),
  /Subtest outside a running parent/,
);
assert.throws(
  () => observe([start, group, event("pause", prefix), event("run", file)]),
  /Subtest outside a running parent/,
);
// Match the nearest running ancestor even if a more specific one has finished.
const nested = segment + "/early";
assert.throws(
  () =>
    observe([
      start,
      group,
      event("run", segment),
      event("run", nested),
      event("pass", nested),
      event("run", nested + "/late"),
      event("pass", segment),
    ]),
  /Parent finished before its subtests/,
);

const complete = [start, run, child, childPass, done, pass];
for (let length = 0; length < complete.length; length++) {
  assert.throws(() => observe(complete.slice(0, length)), "accepted a truncated stream");
}
for (const events of [
  [build],
  [start, output, done, pass],
  [start, run, output, pass],
  [start, run, done, event("skip")],
  [start, child, childPass, pass],
  [start, run, child, done, childPass, pass],
  [start, run, child, childPass, child, childPass, done, pass],
  [start, run, done, child, childSkip, pass],
  [start, run, run, done, pass],
  [start, run, done, done, pass],
  [start, run, done, run, done, pass],
  [start, run, event("run", "TestOther"), done, event("pass", "TestOther"), pass],
  [start, run, event("pause", "TestCopy"), done, pass],
  [start, run, event("cont", "TestCopy"), done, pass],
  [start, run, event("fail", "TestCopy"), pass],
  [start, run, done, event("fail")],
  [start, { Action: "build-fail", ImportPath: first }, pass],
  [start, { ...output, OutputType: "error" }, pass],
  [start, null, pass],
  [start, event("unknown"), pass],
  [start, event("run", "/"), pass],
  [start, event("start", undefined, second), pass, event("pass", undefined, second)],
  [start, run, event("pass", "TestCopy", second), pass],
  [event("start", undefined, first + "/../worker"), pass],
  [event("start", undefined, "github.com/nd4y/outpost-other"), pass],
  [run, done, pass],
  [...complete, pass],
  [...complete, start, pass],
  [...complete, event("start", undefined, second)],
]) {
  assert.throws(() => observe(events), "accepted an invalid Go event sequence");
}

// A discarded failure cannot be followed by a successful finish.
const failed = createGoTestObserver();
failed.accept(start);
assert.throws(() => failed.accept(event("fail")));
assert.throws(() => failed.accept(pass));
assert.throws(() => failed.finish());
const closed = createGoTestObserver();
for (const item of complete) closed.accept(item);
assert.deepEqual(closed.finish(), only("pass"));
assert.throws(() => closed.finish());
assert.throws(() => closed.accept(start));
