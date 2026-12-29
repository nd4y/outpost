// Check the selected file and database against their capture receipts before
// the aggregate measurements are credited. Each mixed test has its own state.
import assert from "node:assert/strict";

const GiB = 1024 ** 3;
const pilot = 128 * 1024 ** 2;
const full = 100 * GiB;
const digest = "([0-9a-f]{64})";
const identity =
  " generation=" +
  digest +
  " sqliteSHA256=" +
  digest +
  " fileSHA256=" +
  digest +
  " bytes=([1-9]\\d{0,11})";
const number = "([1-9]\\d{0,15})";
function line(kind, fields, source = "profile") {
  return new RegExp(
    "^[ \\t]*(?:operational_" +
      source +
      "_linux_test\\.go:[1-9]\\d*: )?" +
      kind +
      " " +
      fields +
      "(?:\\r?\\n)?$",
  );
}
const admissionKeys = [
  "bytes",
  "free",
  "reserve",
  "required",
  "total",
  "freeInodes",
  "holderSpool",
];
const admissionPattern = line(
  "AT30_ADMISSION",
  admissionKeys.map((k) => k + "=" + number).join(" "),
  "scale",
);
const retryPattern = line("OPERATIONAL_CAPTURE_RETRY", "sequence=([12]) attempt=([12])");
const capturePattern = line(
  "OUTPOST_MIXED_CAPTURE",
  "sequence=([12])" + identity + " sqliteVersion=(3(?:\\.\\d{1,5}){2,3}) retries=([0-2])",
);
const restorePattern = line(
  "OUTPOST_MIXED_RESTORE",
  "sequence=([12]) holder=([0-2])" + identity + " elapsedNS=" + number,
);
const reads = [
  [1, 2],
  [1, 0],
  [2, 0],
  [2, 1],
  [1, 2],
  [2, 2],
];

function admissionRecord(output) {
  const match = admissionPattern.exec(output);
  assert(match, "malformed mixed admission");
  const a = Object.fromEntries(admissionKeys.map((key, i) => [key, Number(match[i + 1])]));
  assert(
    Object.values(a).every(Number.isSafeInteger) &&
      [pilot, full].includes(a.bytes) &&
      a.free <= a.total &&
      a.reserve === Math.max(Math.floor(a.total / 5), 100 * GiB) &&
      a.required === 9 * a.bytes + 12 * GiB &&
      a.free - a.reserve >= a.required &&
      a.freeInodes >= 327680 &&
      a.holderSpool === 8 * GiB,
    "invalid mixed admission",
  );
  return a;
}

export function createMixedLineage() {
  const captures = [],
    restores = [];
  let admission;
  let retries = 0;
  function observe(output, pulls) {
    if (output.includes("AT30_ADMISSION")) {
      assert(!admission && !captures.length && !pulls, "unexpected mixed admission");
      admission = admissionRecord(output);
    } else if (output.includes("OPERATIONAL_CAPTURE_RETRY")) {
      const m = retryPattern.exec(output);
      assert(
        m &&
          admission &&
          pulls === captures.length &&
          +m[1] === captures.length + 1 &&
          +m[2] === retries + 1,
        "unexpected operational capture retry",
      );
      retries++;
    } else if (output.includes("OUTPOST_MIXED_CAPTURE")) {
      const m = capturePattern.exec(output);
      assert(
        m && +m[1] === captures.length + 1 && pulls === captures.length && +m[7] === retries,
        "unexpected mixed capture",
      );
      const item = {
        sequence: +m[1],
        generation: m[2],
        sqliteSHA256: m[3],
        fileSHA256: m[4],
        bytes: +m[5],
        sqliteVersion: m[6],
        retries,
      };
      assert(
        item.bytes === (admission?.bytes ?? 16 * 1024 ** 2) &&
          (!captures.length ||
            (captures[0].sqliteVersion === item.sqliteVersion &&
              captures[0].generation !== item.generation &&
              captures[0].sqliteSHA256 !== item.sqliteSHA256 &&
              captures[0].fileSHA256 !== item.fileSHA256)),
        "mixed capture identities disagree",
      );
      captures.push(item);
      retries = 0;
    } else {
      const m = restorePattern.exec(output);
      const expected = reads[restores.length];
      assert(
        m &&
          expected &&
          captures.length === 2 &&
          pulls === (restores.length === 0 ? 1 : 2) &&
          +m[1] === expected[0] &&
          +m[2] === expected[1],
        "unexpected mixed restore",
      );
      const receipt = captures[+m[1] - 1];
      const item = {
        sequence: +m[1],
        holder: +m[2],
        generation: m[3],
        sqliteSHA256: m[4],
        fileSHA256: m[5],
        bytes: +m[6],
        elapsedNS: +m[7],
      };
      assert(
        Number.isSafeInteger(item.elapsedNS) &&
          ["generation", "sqliteSHA256", "fileSHA256", "bytes"].every(
            (k) => item[k] === receipt[k],
          ),
        "mixed restore differs from capture",
      );
      restores.push(item);
    }
  }
  function beforePull(done) {
    assert(
      captures.length === done + 1 && restores.length === done && retries === 0,
      "mixed pull out of order",
    );
  }
  function collect(run) {
    const { application: a, file } = run;
    assert(
      captures.length === 2 &&
        restores.length === reads.length &&
        restores[0].elapsedNS === a.isolatedRestoreNS &&
        restores.slice(1).reduce((sum, r) => sum + r.elapsedNS, 0) === a.finalRestoresNS &&
        file.bytes === captures[0].bytes &&
        file.baseSHA256 === captures[0].fileSHA256 &&
        file.nextSHA256 === captures[1].fileSHA256,
      "incomplete or inconsistent mixed lineage",
    );
    const result = { lineage: { captures, restores } };
    if (admission) result.admission = admission;
    return result;
  }
  return { observe, beforePull, collect };
}
