import assert from "node:assert/strict";

function sample(value, maxElapsedNS) {
  assert(value && typeof value === "object" && !Array.isArray(value), "missing worker usage");
  const { elapsedNS, userUS, systemUS, peakRSSKiB } = value;
  assert(
    [elapsedNS, userUS, systemUS, peakRSSKiB].every(Number.isSafeInteger) &&
      elapsedNS > 0 &&
      BigInt(elapsedNS) <= maxElapsedNS &&
      userUS >= 0 &&
      systemUS >= 0 &&
      Number.isSafeInteger(userUS + systemUS) &&
      userUS + systemUS > 0 &&
      peakRSSKiB > 0,
    "invalid worker usage",
  );
  // This is the exact Go wire order. Re-encoding below also rejects duplicate
  // keys, extra properties and integer literals rounded during JSON.parse.
  return { elapsedNS, userUS, systemUS, peakRSSKiB };
}

function read(raw, validate) {
  assert(typeof raw === "string" && raw.length > 0 && raw.length <= 768, "invalid usage record");
  const result = validate(JSON.parse(raw));
  assert.equal(JSON.stringify(result), raw, "noncanonical worker usage");
  return result;
}

export function readWorkerUsage(raw, maxElapsedNS) {
  assert(typeof maxElapsedNS === "bigint" && maxElapsedNS > 0n, "invalid phase duration");
  return read(raw, (value) => sample(value, maxElapsedNS));
}

export function readAccountUsage(raw, singleNS, threeNS) {
  assert(
    [singleNS, threeNS].every((n) => Number.isSafeInteger(n) && n > 0),
    "invalid run duration",
  );
  return read(raw, (values) => {
    assert(Array.isArray(values) && values.length === 4, "expected one and three upload workers");
    return values.map((value, i) => sample(value, BigInt(i === 0 ? singleNS : threeNS)));
  });
}
