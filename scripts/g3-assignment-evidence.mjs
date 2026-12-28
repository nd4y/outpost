import assert from "node:assert/strict";

const sum = (values) => values.reduce((a, b) => a + b, 0);
const valid = (value) => Number.isSafeInteger(value) && value >= 0;
const routes = ["s3", "webdav"];

function checkWindow(window, elapsed, workers) {
  assert(valid(elapsed) && elapsed > 0);
  for (const [key, count] of [
    ["parts", 3],
    ["bytes", 3],
    ["activeNS", 4],
  ]) {
    assert.equal(window[key].length, count);
    assert(window[key].every(valid));
  }
  assert.equal(sum(window.parts), 52);
  assert.equal(sum(window.activeNS), elapsed);
  assert(window.activeNS[workers] > 0, "No overlap at the claimed worker count");
  assert(window.activeNS.slice(workers + 1).every((n) => n === 0));
  for (let i = 0; i < 3; i++) {
    assert.equal(window.parts[i] > 0, i < workers);
    assert.equal(window.bytes[i] > 0, i < workers);
  }
}

// Recompute ratios from the measured wall time. The 40 ms run is a
// diagnostic control. Both protocols must clear the 150 ms threshold.
export function validateAssignmentEvidence(data) {
  assert.equal(data.schemaVersion, 1);
  assert.equal(data.status, "PASS_SCOPED_PROCESS_TESTS");
  assert.equal(data.fullAcceptance, false);
  assert.equal(data.independentInfrastructure, false);
  assert.equal(data.environment.sharedStorage, true);
  assert.equal(data.environment.localHTTPS, true);
  assert.match(data.sourceCommit, /^[a-f0-9]{40}$/);
  assert.match(data.sourceTree, /^[a-f0-9]{40}$/);
  assert.match(data.testBinarySHA256, /^[a-f0-9]{64}$/);
  const { throughput, sigkill } = data;
  assert.equal(throughput.inputBytes, 3 * 1024 * 1024);
  assert.equal(throughput.physicalParts, 52);
  assert.equal(throughput.minimumSpeedup150ms, 1.5);
  for (const assignment of ["legacy", "balanced"]) {
    const results = throughput.results[assignment];
    assert.equal(
      results.test,
      assignment === "balanced"
        ? "TestBalancedThreeProcessesAndIndependentCloudRecovery"
        : "TestThreeProcessesAndIndependentCloudRecovery",
    );
    for (const profile of ["control40ms", "profile150ms"]) {
      for (const protocol of routes) {
        const sample = results[profile][protocol];
        checkWindow(sample.one, sample.singleNS, 1);
        checkWindow(sample.three, sample.threeNS, 3);
        assert.equal(sum(sample.one.bytes), sum(sample.three.bytes));
        const ratio = sample.singleNS / sample.threeNS;
        assert.equal(sample.speedup, Number(ratio.toFixed(6)));
        if (profile === "profile150ms") assert(ratio >= throughput.minimumSpeedup150ms);
      }
    }
  }

  assert.equal(sigkill.slotMillis, 1000);
  for (const mode of ["legacy", "weighted", "balanced"]) {
    for (const protocol of routes) {
      const row = sigkill.results[mode][protocol];
      assert.equal(row.plannedDependencies, 51);
      assert.equal(row.durableDependencies, row.plannedDependencies);
      const times = [
        row.firstRecoveryPutNS,
        row.lostWriteDurableNS,
        row.completionMarkerPublishedNS,
      ];
      assert(times.every((n, i) => valid(n) && n > 0 && (!i || n >= times[i - 1])));
      assert.equal(row.exitSuccessNS.length, 2);
      assert(row.exitSuccessNS.every((n) => valid(n) && n >= times[2] && n <= 10_000_000_000));
    }
  }
}
