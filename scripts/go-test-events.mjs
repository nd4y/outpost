import assert from "node:assert/strict";

const packageName = /^github\.com\/nd4y\/outpost(?:\/[\w-][\w.-]*)*$/;
const topName = /^(?:Test|Example|Fuzz)(?!\p{Ll})[\p{L}\p{Nd}_]*$/u;

// Consume go test -json -p=1 -count=1 ./... one parsed event at a time.
// Retain names and lifecycle state only. The caller checks the command's
// exit status, revision and required bindings against the completed map.
export function createGoTestObserver() {
  const packages = new Set();
  const results = new Map();
  const tests = new Map();
  let current;
  let runningRoots = 0;
  let accepting = true;

  function record(event) {
    assert(event && typeof event === "object" && !Array.isArray(event), "Invalid Go test event");
    const { Action: action, Package: pkg, Test: name } = event;
    assert(action !== "fail" && action !== "build-fail" && !event.FailedBuild, "Go test failed");
    if (action === "build-output") return;
    assert(typeof pkg === "string" && packageName.test(pkg), "Unexpected Go package");

    if (action === "start") {
      assert(!current && name === undefined && !packages.has(pkg), "Unexpected package start");
      current = pkg;
      packages.add(pkg);
      return;
    }
    assert(pkg === current, "Event outside the active Go package");
    if (action === "output") {
      assert(typeof event.Output === "string", "Malformed Go output");
      assert(!["error", "error-continue"].includes(event.OutputType), "Go test reported an error");
      return;
    }
    if (name === undefined) {
      assert(action === "pass" || (action === "skip" && !tests.size), "Invalid package finish");
      for (const test of tests.values()) assert(test.done, "Unfinished Go test");
      tests.clear();
      current = undefined;
      return;
    }

    assert(typeof name === "string" && !/[\s\x00-\x1f\x7f]/u.test(name), "Invalid Go test name");
    if (action === "run") {
      assert(!tests.has(name), "Repeated Go test");
      let parent;
      let slash = name.lastIndexOf("/");
      if (slash < 0) {
        assert(topName.test(name) && !runningRoots, "Invalid top-level Go test start");
        runningRoots++;
      } else {
        // A slash can be part of a sibling's name. Only an active prefix can
        // own the new test, even when a longer match already ran or paused.
        while (slash > 0) {
          const candidate = tests.get(name.slice(0, slash));
          if (candidate && !candidate.done && !candidate.paused) {
            parent = candidate;
            break;
          }
          slash = name.lastIndexOf("/", slash - 1);
        }
        assert(parent, "Subtest outside a running parent");
        parent.children++;
      }
      tests.set(name, {
        parent,
        children: 0,
        partial: false,
        paused: false,
        resumed: false,
        done: false,
      });
      return;
    }

    const test = tests.get(name);
    assert(test && !test.done, "Go test event without an active run");
    if (action === "cont") {
      assert(test.paused, "Go test continued without a pause");
      test.paused = false;
      test.resumed = true;
      if (!test.parent) runningRoots++;
      return;
    }
    assert(!test.paused, "Go test event during pause");
    if (action === "attr" || action === "artifacts") return;
    if (action === "pause") {
      assert(!test.resumed, "Repeated Go test pause");
      test.paused = true;
      if (!test.parent) runningRoots--;
      return;
    }
    assert(action === "pass" || action === "skip", "Unexpected Go test action");
    assert(!test.children, "Parent finished before its subtests");
    test.done = true;
    if (test.parent) {
      test.parent.children--;
      if (action === "skip" || test.partial) test.parent.partial = true;
    } else {
      runningRoots--;
      const status = action === "skip" ? "skip" : test.partial ? "partial" : "pass";
      results.set(pkg + "#" + name, status);
    }
  }

  return {
    accept(event) {
      // A caller catching a rejected event must not be able to finish a
      // seemingly successful stream by dropping just that event.
      assert(accepting, "Closed Go test observer");
      accepting = false;
      record(event);
      accepting = true;
    },
    finish() {
      assert(accepting, "Closed Go test observer");
      accepting = false;
      assert(packages.size && !current, "Empty or incomplete Go test stream");
      return results;
    },
  };
}
