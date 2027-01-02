// Input lines are the complete marker text, with the Go prefix and line
// ending removed. The caller verifies the signed history and filesystem.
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
const keys = [
  "histories",
  "recovery-slots",
  "closure-bytes",
  "entries",
  "available-bytes",
  "reserve-bytes",
  "needed-bytes",
  "available-inodes",
  "needed-inodes",
];
const marker = new RegExp(
  "^EXTERNAL_SCALE_ADMISSION stage=(" +
    stages.join("|") +
    ") " +
    keys.map((key) => key + "=(0|[1-9]\\d{0,15})").join(" ") +
    "$",
);

function check(condition) {
  if (!condition) throw new Error("Invalid external scale admission");
}

export function validateExternalAdmission(profile) {
  check(profile && typeof profile === "object" && !Array.isArray(profile));
  const { sourceBytes, closureBytes, entries, slots, volumeBytes, lines } = profile;
  check(
    [sourceBytes, closureBytes, entries, slots, volumeBytes].every(Number.isSafeInteger) &&
      [128 * 2 ** 20, 100 * 2 ** 30].includes(sourceBytes) &&
      [1, 7].includes(slots) &&
      entries >= 4 &&
      entries <= 3 * (32768 + 1) &&
      closureBytes >= entries &&
      closureBytes <= entries * (8 * 2 ** 20) &&
      volumeBytes > 0 &&
      Array.isArray(lines) &&
      lines.length === stages.length,
  );

  // Match externalScaleBudget. The input bounds keep all products below
  // 2^53. Round the reserve up without adding to a near-limit JS Number.
  const reserve = Number((BigInt(volumeBytes) + 4n) / 5n);
  const historyBytes = Math.max(sourceBytes, closureBytes) + entries * 65536;
  const outputs = slots * sourceBytes + 4 * 2 ** 30;
  return stages.map((stage, i) => {
    const line = lines[i];
    check(typeof line === "string");
    const match = marker.exec(line);
    check(match && match[1] === stage);
    const numbers = match.slice(2).map(Number);
    check(numbers.every(Number.isSafeInteger));
    const [
      histories,
      observedSlots,
      observedBytes,
      observedEntries,
      availableBytes,
      reserveBytes,
      neededBytes,
      availableInodes,
      neededInodes,
    ] = numbers;
    check(
      histories === 7 - i &&
        observedSlots === slots &&
        observedBytes === closureBytes &&
        observedEntries === entries &&
        reserveBytes === reserve &&
        neededBytes === histories * historyBytes + outputs &&
        neededInodes === histories * entries * 4 + 32768 &&
        availableBytes <= volumeBytes &&
        availableBytes - reserveBytes >= neededBytes &&
        availableInodes >= neededInodes,
    );
    return {
      stage,
      histories,
      availableBytes,
      reserveBytes,
      neededBytes,
      availableInodes,
      neededInodes,
    };
  });
}
