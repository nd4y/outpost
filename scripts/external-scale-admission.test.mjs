import assert from "node:assert/strict";
import { validateExternalAdmission } from "./external-scale-admission.mjs";

const MiB = 2 ** 20;
const GiB = 2 ** 30;
const stages = [
  "holder-0",
  "holder-1",
  "holder-2",
  "s3-upload",
  "s3-recover",
  "webdav-upload",
  "webdav-recover",
  "consumers",
];

function fixture(profile, reserveBytes, history, outputs) {
  const { entries, slots, closureBytes } = profile;
  const rows = stages.map((stage, i) => {
    const histories = 7 - i;
    const neededBytes = histories * history + outputs;
    const neededInodes = 32768 + histories * entries * 4;
    return {
      stage,
      histories,
      availableBytes: reserveBytes + neededBytes,
      reserveBytes,
      neededBytes,
      availableInodes: neededInodes,
      neededInodes,
    };
  });
  const lines = rows.map(
    (r) =>
      `EXTERNAL_SCALE_ADMISSION stage=${r.stage} histories=${r.histories} recovery-slots=${slots} closure-bytes=${closureBytes} entries=${entries} ` +
      `available-bytes=${r.availableBytes} reserve-bytes=${r.reserveBytes} needed-bytes=${r.neededBytes} available-inodes=${r.availableInodes} needed-inodes=${r.neededInodes}`,
  );
  return { input: { ...profile, lines }, rows };
}

function reject(input) {
  assert.throws(() => validateExternalAdmission(input), {
    name: "Error",
    message: "Invalid external scale admission",
  });
}

const serial = {
  sourceBytes: 100 * GiB,
  closureBytes: 101 * GiB,
  entries: 16384,
  slots: 1,
  volumeBytes: 1024 * GiB,
};
const rehearsal = {
  sourceBytes: 128 * MiB,
  closureBytes: 127 * MiB,
  entries: 64,
  slots: 7,
  volumeBytes: 10 * GiB,
};
// Exact admission at every stage, including the final consumer handoff.
// The two cases use opposite sides of max(sourceBytes, closureBytes).
const { input, rows } = fixture(serial, 219902325556, 102 * GiB, 104 * GiB);
assert.deepEqual(validateExternalAdmission(input), rows);
const pilot = fixture(rehearsal, 2 * GiB, 132 * MiB, 4992 * MiB);
assert.deepEqual(validateExternalAdmission(pilot.input), pilot.rows);
const largest = fixture(
  { ...serial, volumeBytes: Number.MAX_SAFE_INTEGER },
  1801439850948199,
  102 * GiB,
  104 * GiB,
);
assert.deepEqual(validateExternalAdmission(largest.input), largest.rows);

function change(i, transform) {
  const lines = input.lines.slice();
  lines[i] = transform(lines[i]);
  return { ...input, lines };
}

// New free-space observations need not follow a fixed allocation delta.
const increased = change(2, (s) =>
  s
    .replace(/available-bytes=\d+/, `available-bytes=${serial.volumeBytes}`)
    .replace(/available-inodes=\d+/, "available-inodes=9007199254740991"),
);
const expected = structuredClone(rows);
expected[2].availableBytes = serial.volumeBytes;
expected[2].availableInodes = Number.MAX_SAFE_INTEGER;
assert.deepEqual(validateExternalAdmission(increased), expected);

for (const i of rows.keys()) {
  for (const key of [
    "available-bytes",
    "available-inodes",
    "reserve-bytes",
    "needed-bytes",
    "needed-inodes",
  ]) {
    const field = new RegExp(key + "=(\\d+)");
    reject(change(i, (s) => s.replace(field, (_, n) => key + "=" + (Number(n) - 1))));
  }
}
for (const transform of [
  (s) => "prefix " + s,
  (s) => s + " extra=0",
  (s) => s + "\n",
  (s) => s.replace("holder-0", "holder-1"),
  (s) => s.replace("histories=7", "histories=6"),
  (s) => s.replace("histories=7", "histories=07"),
  (s) => s.replace("recovery-slots=1", "recovery-slots=7"),
  (s) => s.replace("entries=16384", "entries=16385"),
  (s) => s.replace(/closure-bytes=\d+/, `closure-bytes=${serial.closureBytes + 1}`),
  (s) => s.replace(/available-bytes=\d+/, `available-bytes=${serial.volumeBytes + 1}`),
  (s) => s.replace(/available-inodes=\d+/, "available-inodes=9007199254740992"),
  (s) => s.replace(/available-inodes=\d+/, "available-inodes=1e7"),
  (s) => s.replace(/available-inodes=\d+/, "available-inodes=999999.0"),
  (s) => s.replace(/available-inodes=\d+/, "available-inodes=-1"),
  (s) => s.replace(/ needed-inodes=\d+/, ""),
  (s) => s.replace("entries=", "entries=16384 entries="),
  () => null,
]) {
  reject(change(0, transform));
}
reject(null);
reject({ ...input, lines: input.lines.slice(1) });
reject({ ...input, lines: [...input.lines, input.lines[7]] });
reject({ ...input, lines: input.lines.toReversed() });
reject({ ...input, lines: Array(8) });
for (const key of Object.keys(serial)) {
  for (const invalid of [true, String(serial[key]), 0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    reject({ ...input, [key]: invalid });
  }
}
for (const invalid of [
  { slots: 2 },
  { sourceBytes: 129 * MiB },
  { entries: 3, closureBytes: 3 },
  { entries: 3 * 32769 + 1 },
  { closureBytes: serial.entries - 1 },
  { closureBytes: serial.entries * 8 * MiB + 1 },
]) {
  const profile = { ...serial, ...invalid, volumeBytes: 5 * 1024 * GiB };
  const history = Math.max(profile.sourceBytes, profile.closureBytes) + profile.entries * 65536;
  const outputs = profile.slots * profile.sourceBytes + 4 * GiB;
  reject(fixture(profile, 1024 * GiB, history, outputs).input);
}
