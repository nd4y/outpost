// The controller supplies the checked producer transcript digest, source
// oracles and binary identities independently of the seven reader receipts.
const common = ["sourceBytes", "transcriptSHA256", "readerCommit", "readerSHA256", "oracleSHA256"];
const targets = [
  "holder-0/unchanged",
  "holder-1/unchanged",
  "holder-2/unchanged",
  "s3/base",
  "s3/patched",
  "webdav/base",
  "webdav/patched",
];

function check(condition) {
  if (!condition) throw new Error("invalid external scale reader evidence");
}

function field(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  check(descriptor?.enumerable && Object.hasOwn(descriptor, "value"));
  return descriptor.value;
}

function fields(object, names) {
  check(
    object !== null &&
      typeof object === "object" &&
      !Array.isArray(object) &&
      Object.getPrototypeOf(object) === Object.prototype &&
      Reflect.ownKeys(object).length === names.length,
  );
  for (const name of names) field(object, name);
}

function digest(value) {
  return typeof value === "string" && /^(?!0{64}$)[0-9a-f]{64}$/.test(value);
}

function positive(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function validate(expected, report) {
  fields(expected, [...common, "generations", "hashes"]);
  fields(expected.generations, ["base", "patched", "unchanged"]);
  fields(expected.hashes, ["base", "patched"]);
  fields(report, [...common, "network", "runs"]);
  const { sourceBytes, transcriptSHA256, generations, hashes, readerCommit } = expected;
  check(
    [134217728, 107374182400].includes(sourceBytes) &&
      typeof readerCommit === "string" &&
      /^(?!0{40}$)[0-9a-f]{40}$/.test(readerCommit) &&
      digest(transcriptSHA256) &&
      common.every((name) => report[name] === expected[name]) &&
      report.network === "none",
  );

  const used = new Set([transcriptSHA256]);
  for (const group of [
    Object.values(generations),
    Object.values(hashes),
    [expected.readerSHA256, expected.oracleSHA256],
  ]) {
    check(group.every(digest) && new Set(group).size === group.length);
    for (const hash of group) used.add(hash);
  }
  function evidence(hash) {
    check(digest(hash) && !used.has(hash));
    used.add(hash);
  }

  const remaining = new Set(targets);
  const { runs } = report;
  check(
    Array.isArray(runs) &&
      Object.getPrototypeOf(runs) === Array.prototype &&
      runs.length === targets.length &&
      Reflect.ownKeys(runs).length === runs.length + 1,
  );
  let peakBytes = 0;
  for (let i = 0; i < runs.length; i++) {
    const run = field(runs, i);
    fields(run, [
      "target",
      "generation",
      "oraclePhase",
      "sha256",
      "bytes",
      "allocated",
      "attributesVerified",
      "hardlinksVerified",
      "readbackSHA256",
      "restore",
      "oracle",
    ]);
    check(remaining.delete(run.target));
    // The third signed catalog retains the second version's plaintext.
    const phase = run.target.split("/")[1];
    const oraclePhase = phase === "unchanged" ? "patched" : phase;
    check(
      run.generation === generations[phase] &&
        run.oraclePhase === oraclePhase &&
        run.sha256 === hashes[oraclePhase] &&
        run.bytes === sourceBytes &&
        positive(run.allocated) &&
        run.allocated >= sourceBytes &&
        run.attributesVerified === true &&
        run.hardlinksVerified === true,
    );
    evidence(run.readbackSHA256);
    for (const step of [run.restore, run.oracle]) {
      fields(step, [
        "logSHA256",
        "peakBytes",
        "limitBytes",
        "oom",
        "oomKill",
        "swapBytes",
        "durationMS",
      ]);
      evidence(step.logSHA256);
      check(
        positive(step.durationMS) &&
          positive(step.peakBytes) &&
          step.limitBytes === 788529152 &&
          step.peakBytes <= 805306368 &&
          step.oom === 0 &&
          step.oomKill === 0 &&
          step.swapBytes === 0,
      );
      peakBytes = Math.max(peakBytes, step.peakBytes);
    }
  }
  check(remaining.size === 0);
  return {
    transcriptSHA256,
    sourceBytes,
    consumers: runs.length,
    peakBytes,
    wholeAcceptance: false,
  };
}

export function validateExternalScaleReaders(expected, report) {
  try {
    return validate(expected, report);
  } catch {
    throw new Error("invalid external scale reader evidence");
  }
}
