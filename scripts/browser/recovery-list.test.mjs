import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

// Load the exact browser module even if the repository root defaults to CJS.
const source = await readFile(
  new URL("../../internal/management/ui/recovery-list.js", import.meta.url),
);
const { MAX_LIST_BYTES, readRecoveryList } = await import(
  "data:text/javascript;base64," + source.toString("base64")
);

const generation = "a".repeat(64);
const checkpoint = "b".repeat(64);
const id = (n) => n.toString(16).padStart(64, "0");
const encode = (text) => new TextEncoder().encode(text);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const entry = (n = 1, names = ["data"]) => ({
  file: id(n),
  version: id(n + 10000),
  names,
  kind: "file",
  size: 12,
});
const list = (entries = [entry()]) => ({
  format: "outpost-recovery-list-1",
  generation,
  epoch: 1,
  sequence: 1,
  snapshotUnix: 1700000000,
  entries,
});
const wire = (value) => encode(JSON.stringify(value) + "\n");
const read = (bytes) => readRecoveryList(bytes, generation, sha256(bytes));

async function invalid(bytes, target = generation, digest = sha256(bytes)) {
  await assert.rejects(readRecoveryList(bytes, target, digest), (error) => {
    assert.equal(error.constructor, Error);
    assert.equal(error.message, "INVALID");
    assert.equal("cause" in error, false);
    assert.deepEqual(Object.keys(error), []);
    return true;
  });
}

test("recovery list preserves Go escapes, literal Unicode and aliases", async () => {
  const { entries, ...header } = list();
  const doc = {
    ...header,
    sequence: 2,
    parentCheckpoint: checkpoint,
    entries: [
      {
        ...entry(1, [
          'каталог/архив "a" <&> 🦊\n\t\b\f\r\u0001\u2028\u2029',
          "__proto__/constructor",
          "é",
          "e\u0301",
        ]),
        size: 128 * 2 ** 30,
      },
      { ...entry(2, ["каталог"]), kind: "directory", size: 0 },
      { ...entry(3, ["каталог/link"]), kind: "symlink", size: 4095 },
      { ...entry(4, ["empty"]), size: 0 },
    ],
  };
  const raw = JSON.stringify(doc)
    .replace("<&>", "\\u003c\\u0026\\u003e")
    .replace("\u2028\u2029", "\\u2028\\u2029");
  assert.deepEqual(await read(encode(raw + "\n")), doc);
  await invalid(wire(doc));
  await invalid(encode(raw.replace("\\u003c", "\\u003C") + "\n"));
});

test("recovery list binds both pins to one immutable byte view", async () => {
  const bytes = wire(list());
  const digest = sha256(bytes);
  const padded = Buffer.concat([Buffer.of(1), bytes, Buffer.of(2)]);
  const view = padded.subarray(1, -1);
  const pending = readRecoveryList(view, generation, digest);
  view.fill(0);
  assert.deepEqual(await pending, list());
  await invalid(bytes, checkpoint);
  await invalid(bytes, generation, id(42));
  await invalid(bytes, generation, sha256(bytes.subarray(0, -1)));
  await invalid(bytes, generation.toUpperCase());
  await invalid(bytes, generation, digest + "\n");
  await invalid(bytes.buffer, generation, digest);
  await invalid(new Uint8Array());
});

test("recovery list rejects duplicate keys, extra nesting and noncanonical Go bytes", async () => {
  const text = JSON.stringify(list()) + "\n";
  for (const raw of [
    text.trimEnd(),
    text + "\n",
    text.replace("\n", "\r\n"),
    "\ufeff" + text,
    text.replace(',"epoch"', ', "epoch"'),
    text.replace('"epoch":1', '"epoch":1,"epoch":1'),
    text.replace('"size":12', '"size":12,"size":12'),
    text.replace('"size":12', '"size":12,"extra":"private"'),
    text.replace('"epoch":1,"sequence":1', '"sequence":1,"epoch":1'),
    text.replace('"kind":"file","size":12', '"size":12,"kind":"file"'),
    text.replace("data", "\\u0064ata"),
    text.replace("data", "\\ud800"),
    text.replace("data", "\\udc00"),
    text.replace("data", "\\ud83e\\udd8a"),
    text.replace('"data"', "[".repeat(100000) + '"private"' + "]".repeat(100000)),
    text.replace("data", "x".repeat(1 << 20)),
    text.replace("outpost-recovery-list-1", "outpost-recovery-list-2"),
  ]) {
    await invalid(encode(raw));
  }
  const broken = encode(text);
  broken[text.indexOf("data")] = 0xff;
  await invalid(broken);
});

test("recovery list requires exact positive counters and parent linkage", async () => {
  const text = JSON.stringify(list()) + "\n";
  for (const token of ["01", "1.0", "1e0", "-1", "-0", "0", "null", '"1"', "9007199254740993"]) {
    await invalid(encode(text.replace('"epoch":1', '"epoch":' + token)));
  }
  for (const token of ["-1", "-0", "12.0", "12e0", "true", "137438953473"]) {
    await invalid(encode(text.replace('"size":12', '"size":' + token)));
  }
  const doc = { ...list(), epoch: Number.MAX_SAFE_INTEGER };
  assert.deepEqual(await read(wire(doc)), doc);
  await invalid(wire({ ...doc, sequence: 0 }));
  await invalid(wire({ ...doc, sequence: 2 }));
  await invalid(wire({ ...doc, snapshotUnix: 0 }));
  await invalid(wire({ ...doc, snapshotUnix: Number.MAX_SAFE_INTEGER + 1 }));
  for (const parent of ["", "B".repeat(64), generation]) {
    const raw = text
      .replace('"sequence":1', '"sequence":2')
      .replace('"entries"', '"parentCheckpoint":"' + parent + '","entries"');
    await invalid(encode(raw));
  }
  await invalid(
    encode(text.replace('"entries"', '"parentCheckpoint":"' + checkpoint + '","entries"')),
  );
});

test("recovery list checks catalog order, unique versions and entry semantics", async () => {
  for (const entries of [
    [],
    [entry(2), entry(1, ["second"])],
    [entry(), { ...entry(2, ["second"]), file: entry().file }],
    [entry(), { ...entry(2, ["second"]), version: entry().version }],
    [{ ...entry(), file: "Z".repeat(64) }],
    [{ ...entry(), version: "a".repeat(63) }],
    [entry(1, [])],
    [{ ...entry(), kind: "other" }],
    [{ ...entry(), kind: "directory" }],
    [{ ...entry(1, ["a", "b"]), kind: "directory", size: 0 }],
    [{ ...entry(1, ["a", "b"]), kind: "symlink" }],
    [{ ...entry(), kind: "symlink", size: 0 }],
    [{ ...entry(), kind: "symlink", size: 4096 }],
  ]) {
    await invalid(wire(list(entries)));
  }
});

test("recovery list enforces UTF-8 component lengths and ancestor types in either order", async () => {
  const component = "я".repeat(127) + "x";
  const path = Array(16).fill(component).join("/");
  const doc = list([entry(1, [path])]);
  assert.deepEqual(await read(wire(doc)), doc);
  for (const name of [
    "",
    ".",
    "..",
    "/a",
    "a/",
    "a//b",
    "../a",
    "a/../b",
    "a/.",
    "a\\b",
    "a\0b",
    component + "x",
    "x/" + path,
  ]) {
    await invalid(wire(list([entry(1, [name])])));
  }
  for (const names of [
    ["a", "a"],
    ["a", "a/b"],
    ["a/b", "a"],
  ]) {
    await invalid(wire(list([entry(1, names)])));
  }
  for (const kind of ["file", "symlink"]) {
    await invalid(wire(list([{ ...entry(1, ["a"]), kind }, entry(2, ["a/b"])])));
    await invalid(wire(list([entry(1, ["a/b"]), { ...entry(2, ["a"]), kind }])));
  }
  await invalid(wire(list([entry(), entry(2)])));
});

test("recovery list bounds entries, names and expanded directories independently", async () => {
  const entries = Array.from({ length: 4096 }, (_, i) => entry(i, ["file-" + i]));
  assert.equal((await read(wire(list(entries)))).entries.length, 4096);
  await invalid(wire(list([...entries, entry(4096, ["extra"])])));
  const aliases = Array.from({ length: 128 }, (_, i) =>
    entry(
      i,
      Array.from({ length: 256 }, (_, j) => i + "-" + j),
    ),
  );
  assert.equal((await read(wire(list(aliases)))).entries.length, 128);
  await invalid(wire(list([...aliases, entry(128, ["extra"])])));
  await invalid(wire(list([entry(1, [...aliases[0].names, "extra"])])));

  // Sixteen paths with 2047 distinct ancestors each, plus another 16.
  const deep = Array.from({ length: 16 }, (_, i) => i.toString(16) + "/x".repeat(2046) + "/y");
  deep.push("q/".repeat(16) + "z");
  assert.equal((await read(wire(list([entry(1, deep)])))).entries[0].names.length, 17);
  deep.push("q/".repeat(17) + "z");
  await invalid(wire(list([entry(1, deep)])));
});

test("recovery list accepts the exact byte ceiling and rejects one byte more", async () => {
  assert.equal(MAX_LIST_BYTES, 4 << 20);
  const prefix = ("a".repeat(255) + "/").repeat(15);
  const entries = Array.from({ length: 4 }, (_, i) =>
    entry(
      i,
      Array.from({ length: 256 }, (_, j) => prefix + String(i * 256 + j).padStart(244, "0")),
    ),
  );
  const doc = list(entries);
  let remaining = MAX_LIST_BYTES - wire(doc).length;
  for (const item of entries) {
    for (let i = 0; i < item.names.length; i++) {
      const count = Math.min(11, remaining);
      item.names[i] += "x".repeat(count);
      remaining -= count;
    }
  }
  const bytes = wire(doc);
  assert.equal(bytes.length, MAX_LIST_BYTES);
  assert.equal((await read(bytes)).entries.length, 4);
  entries[3].names[255] += "x";
  const oversized = wire(doc);
  assert.equal(oversized.length, MAX_LIST_BYTES + 1);
  await invalid(oversized);
});
