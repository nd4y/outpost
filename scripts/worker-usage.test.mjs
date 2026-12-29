import assert from "node:assert/strict";
import { readAccountUsage, readWorkerUsage } from "./worker-usage.mjs";

const one = { elapsedNS: 2000000, userUS: 2500, systemUS: 100, peakRSSKiB: 6532 };
const small = { elapsedNS: 1000000, userUS: 0, systemUS: 1, peakRSSKiB: 6600 };
const last = { ...small, userUS: 33, systemUS: 0 };
const group = [one, small, small, last];
const json = JSON.stringify;
const limit = BigInt(one.elapsedNS);
// CPU can exceed wall time. Peak RSS belongs to this process, even if two
// workers report the same value.
assert.deepEqual(readWorkerUsage(json(one), limit), one);
assert.deepEqual(readWorkerUsage(json(small), limit), small);
assert.deepEqual(readAccountUsage(json(group), one.elapsedNS, small.elapsedNS), group);
assert.throws(() => readWorkerUsage(json(one), limit - 1n));
assert.throws(() => readAccountUsage(json(group), one.elapsedNS - 1, small.elapsedNS));
assert.throws(() => readAccountUsage(json(group), one.elapsedNS, small.elapsedNS - 1));
for (const raw of [
  null,
  "",
  [],
  "null",
  "[]",
  "{}",
  json(group),
  json({ ...one, other: 1 }),
  json({ ...one, userUS: 0, systemUS: 0 }),
  json({ ...one, systemUS: -1 }),
  json({ ...one, elapsedNS: 0 }),
  json({ ...one, userUS: -1 }),
  json({ ...one, peakRSSKiB: 0 }),
  json({ ...one, userUS: Number.MAX_SAFE_INTEGER }),
  json({ ...one, peakRSSKiB: 1.5 }),
  json({ ...one, systemUS: "1" }),
  json({ ...one, peakRSSKiB: true }),
  json({ ...one, userUS: undefined }),
  json({ ...one, peakRSSKiB: Number.MAX_SAFE_INTEGER + 1 }),
  json(one).replace("2500", "2500.0000000000000000001"),
  json(one).replace("{", '{"userUS":23,'),
  json(one).replace("2000000", "2e6"),
  json(one).replace('"elapsedNS":2000000,"userUS":2500', '"userUS":2500,"elapsedNS":2000000'),
  " " + json(one),
]) {
  assert.throws(() => readWorkerUsage(raw, limit));
  if (typeof raw === "string") {
    assert.throws(() =>
      readAccountUsage(
        "[" + [raw, ...group.slice(1).map((w) => json(w))].join(",") + "]",
        one.elapsedNS,
        small.elapsedNS,
      ),
    );
  }
}
for (const value of [group.slice(1), [...group, last], [one, one, small, last], { ...group }]) {
  assert.throws(() => readAccountUsage(json(value), one.elapsedNS, small.elapsedNS));
}
for (const n of [0, -1, null, 1.1, "1234", Number.MAX_SAFE_INTEGER + 1]) {
  assert.throws(() => readAccountUsage(json(group), n, small.elapsedNS));
  assert.throws(() => readAccountUsage(json(group), one.elapsedNS, n));
  assert.throws(() => readWorkerUsage(json(one), n));
}
