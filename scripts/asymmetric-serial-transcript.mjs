import assert from "node:assert/strict";

const top = "TestAsymmetricSourceScale";
const GiB = 2 ** 30;

function checkAdmission(line, size) {
  // Statfs counters are uint64. Never round a one-byte shortage away.
  const match =
    /^free-bytes=([1-9]\d{0,19}) reserve-bytes=([1-9]\d{0,19}) overlap-bytes=([1-9]\d{0,19})$/.exec(
      line,
    );
  assert(match, "Missing or malformed serial admission");
  const [free, reserve, overlap] = match.slice(1).map(BigInt);
  assert(free < 1n << 64n && reserve <= ((1n << 64n) - 1n) / 5n, "Invalid filesystem counters");
  assert(overlap === (13n * BigInt(size)) / 2n + 4n * BigInt(GiB), "Wrong case space allowance");
  assert(free >= reserve + overlap, "Insufficient free space at serial admission");
  // The producer uses floor(total / 5). This checks consistency, not the
  // actual filesystem capacity, which the controller must attest separately.
  assert(free / 5n <= reserve, "Free space exceeds implied filesystem size");
}

function events(text) {
  const result = [];
  let last;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    last = line;
    const message = line.replace(/^\S+\.go:\d+: /, "");
    assert(
      !/^(?:--- (?:FAIL|SKIP):|FAIL\b|panic:|fatal error:|testing: warning: no tests to run)/.test(
        message,
      ),
      "Serial producer did not complete successfully",
    );
    // Only logged application markers can have a Go file/line prefix. A
    // diagnostic quoting a PASS line cannot stand in for the test runner.
    if (message.startsWith("ASYMMETRIC_")) result.push(message);
    else if (/^(?:=== |--- |PASS\b)/.test(line)) result.push(line);
    else assert(!/ASYMMETRIC_|=== RUN |--- PASS:/.test(line), "Embedded serial event");
  }
  assert(last === "ASYMMETRIC_SCALE_TERMINAL=0", "Missing final producer exit");
  return result;
}

// Consume one verbose Go run in producer order. The caller verifies the
// returned payloads against the result JSON and independent reader receipts.
export function readAsymmetricSerialTranscript(text, name, size, epoch) {
  const lines = events(text);
  let index = 0;
  function expect(expected) {
    assert(lines[index++] === expected, "Missing or out-of-order serial event");
  }
  function payload(key) {
    const line = lines[index++];
    assert(line?.startsWith(key + " "), "Expected " + key);
    return line.slice(key.length + 1);
  }
  function pass(test) {
    const line = lines[index++];
    const prefix = "--- PASS: " + test + " (";
    assert(
      line?.startsWith(prefix) && /^(?:0|[1-9]\d*)\.\d{2}s\)$/.test(line.slice(prefix.length)),
      "Expected exact serial test completion",
    );
  }

  const child = top + "/" + name;
  expect("=== RUN   " + top);
  expect("=== RUN   " + child);
  checkAdmission(payload("ASYMMETRIC_SCALE_ADMISSION"), size);
  const maxAge = size === 100 * GiB ? 96 * 3600 : 3600;
  expect(
    "ASYMMETRIC_OBSERVATION_WINDOW max-age-seconds=" +
      maxAge +
      " poll-seconds=1 max-bytes-per-pass=67108864",
  );

  const oracle = [payload("ASYMMETRIC_ORACLE")];
  const captures = [],
    bodies = [],
    pending = [],
    budgets = [],
    handoffs = [];
  for (const phase of ["base", "patched"]) {
    if (phase === "patched") {
      oracle.push(payload("ASYMMETRIC_ORACLE"), payload("ASYMMETRIC_ORACLE"));
    }
    handoffs.push(payload("ASYMMETRIC_PRESEAL"));
    captures.push(payload("ASYMMETRIC_CAPTURE"));
    pending.push(payload("ASYMMETRIC_RECOVERY_PENDING"));
    bodies.push(payload("ASYMMETRIC_TARGET_BODIES"));
    budgets.push(payload("ASYMMETRIC_SCALE_BUDGET"));
  }

  const identity = "name=" + name + " bytes=" + size;
  expect("ASYMMETRIC_SCALE_INPUT_REMOVED " + identity);
  const timing = [payload("ASYMMETRIC_DEFERRED_TIMING"), payload("ASYMMETRIC_DEFERRED_TIMING")];
  expect(
    "ASYMMETRIC_SCALE_CASE_PASS " +
      identity +
      " retained-generations=2 physical-holders=3 independent-process-consumers=pending",
  );
  // Some verbose runners announce the parent again after the subtest.
  if (lines[index] === "=== NAME  " + top) index++;
  expect(
    "ASYMMETRIC_SCALE_SERIAL_CASE_PASS " +
      identity +
      " fixture-epoch=" +
      epoch +
      " independent-process-consumers=pending",
  );
  pass(top);
  pass(child);
  expect("PASS");
  expect("ASYMMETRIC_SCALE_TERMINAL=0");
  assert(index === lines.length, "Unexpected serial producer output");
  return { oracle, captures, timing, bodies, pending, budgets, handoffs };
}
