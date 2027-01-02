const MiB = 1 << 20;
const maxPart = 8 * MiB;
const maxParts = 32768 + 1; // upload.MaxTasks plus the bounded signed catalog.

function check(ok) {
  if (!ok) throw new Error("Invalid external scale writer evidence");
}

function fields(text, prefix, pattern) {
  check(typeof text === "string" && text.length <= 512 && text.startsWith(prefix));
  const match = pattern.exec(text.slice(prefix.length));
  check(match);
  return match.slice(1);
}

function integer(text) {
  const value = Number(text);
  check(Number.isSafeInteger(value) && String(value) === text);
  return value;
}

function sum(values) {
  const total = values.reduce((a, b) => a + b, 0);
  check(Number.isSafeInteger(total));
  return total;
}

export function validateExternalWriters(input) {
  check(input && typeof input === "object");
  const { protocol, phase, sourceBytes, capture, writers, unchanged } = input;
  check(["s3", "webdav"].includes(protocol) && ["base", "patched", "unchanged"].includes(phase));
  check(sourceBytes === 128 * MiB || sourceBytes === 100 * 1024 * MiB);
  const counters = fields(
    capture,
    "EXTERNAL_SCALE_CAPTURE protocol=" +
      protocol +
      " phase=" +
      phase +
      " source-bytes=" +
      sourceBytes,
    /^ received-put-body-bytes=(\d+) part-body-bytes=(\d+) parts=(\d+) actors=(\d+) peak=(\d+) seconds=((?:0|[1-9]\d{0,6})\.\d{6})$/,
  );
  const elapsed = counters.pop();
  const seconds = Number(elapsed);
  const [putBytes, partBytes, parts, actors, peak] = counters.map(integer);
  check(
    seconds > 0 && parts > 0 && parts <= maxParts && parts <= partBytes && partBytes <= putBytes,
  );

  const window = fields(
    writers,
    "successful part writes phase=" + protocol + "-" + phase,
    /^ per-worker-parts=\[(\d+) (\d+) (\d+)\] per-worker-bytes=\[(\d+) (\d+) (\d+)\] active-0-ns=(\d+) active-1-ns=(\d+) active-2-ns=(\d+) active-3-ns=(\d+)$/,
  ).map(integer);
  const workerParts = window.slice(0, 3);
  const workerBytes = window.slice(3, 6);
  const activeNS = window.slice(6);

  // The endpoint counts distinct attempted keys and every received body.
  // Only successful, unique writes enter the worker intervals.
  const written = sum(workerParts);
  const bytes = sum(workerBytes);
  check(written > 0 && written <= parts && partBytes - bytes >= parts - written);
  for (const [index, count] of workerParts.entries()) {
    check(workerBytes[index] >= count && workerBytes[index] <= count * maxPart);
  }
  check(actors === workerParts.filter((count) => count > 0).length);
  check(peak > 0 && peak <= actors && peak === activeNS.findLastIndex((ns) => ns > 0));
  // Every distinct writer contributes at least one positive interval.
  check(activeNS[1] + 2 * activeNS[2] + 3 * activeNS[3] >= actors);
  // Go prints the longer phase to six decimals. Only its upper rounding
  // boundary constrains the enclosed worker window, which excludes setup.
  check(BigInt(sum(activeNS)) <= BigInt(elapsed.replace(".", "")) * 1000n + 500n);
  if (phase === "base") check(bytes >= sourceBytes && actors === 3 && peak === 3);
  if (phase === "patched") check(bytes >= 8 * MiB && putBytes <= 128 * MiB);

  let catalogBytes = null;
  let dependencyBytes = null;
  if (phase === "unchanged") {
    const totals = fields(
      unchanged,
      "EXTERNAL_SCALE_UNCHANGED_PARTS protocol=" + protocol,
      /^ catalog-body-bytes=(\d+) dependency-body-bytes=(\d+) total-part-body-bytes=(\d+)$/,
    ).map(integer);
    [catalogBytes, dependencyBytes] = totals;
    check(catalogBytes > 0 && dependencyBytes <= 64 * 1024);
    check(totals[2] === partBytes && partBytes - catalogBytes === dependencyBytes);
    // The catalog fits one key. Its repeated PUTs can exceed the object cap.
    check(dependencyBytes === 0 ? parts === 1 : parts > 1 && parts - 1 <= dependencyBytes);
    if (parts === 1) check(catalogBytes % bytes === 0);
  } else {
    check(unchanged === null);
  }

  return {
    putBytes,
    partBytes,
    parts,
    actors,
    peak,
    seconds,
    workerParts,
    workerBytes,
    activeNS,
    catalogBytes,
    dependencyBytes,
  };
}
