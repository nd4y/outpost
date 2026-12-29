import assert from "node:assert/strict";
import { test } from "node:test";
import { checkCellPaint, selectCellTargets } from "./cell-paint.mjs";

const job = (row, column, child = 0) => [3, row, column, child];
const ends = [job(2, 2), job(51, 2), job(2, 4), job(51, 4)];
const invalid = (cells) =>
  assert.throws(() => selectCellTargets(cells), { message: "invalid cell paint targets" });

test("the first jobs page has a heading and 50 rows of seven columns", () => {
  const page = Array.from({ length: 51 * 7 }, (_, i) => job(1 + Math.floor(i / 7), 1 + (i % 7)));
  assert.deepEqual(selectCellTargets([[1, 2, 12, 1], [2, 3, 4, 0], ...page, [4, 2, 2, 0]]), ends);
});

test("operation and state take independent numeric bounds from actual plain cells", () => {
  const cells = [
    job(50, 4),
    job(10, 2),
    job(7, 4),
    job(9, 2),
    job(23, 4),
    job(3, 2),
    job(1, 2),
    job(2, 4, 1),
    job(51, 2, 1),
    job(51, 7),
    [2, 2, 4, 0],
  ];
  const expected = [job(3, 2), job(10, 2), job(7, 4), job(50, 4)];
  assert.deepEqual(selectCellTargets(Object.freeze(cells)), expected);
  assert.deepEqual(selectCellTargets(cells.toReversed()), expected);
});

test("neither headings, descendants nor another table can replace a missing endpoint", () => {
  for (const column of [2, 4]) {
    const other = ends.filter((cell) => cell[2] !== column);
    const ignored = [job(1, column), job(51, column, 1), [1, 2, column, 0]];
    invalid([...other, ...ignored]);
    invalid([...other, ...ignored, job(2, column)]);
  }
});

test("malformed and duplicate coordinates fail even outside the selected columns", () => {
  invalid(null);
  for (const cell of [
    null,
    [3, 2, 4],
    [...job(3, 4), 0],
    [0, 2, 4, 0],
    job(0, 4),
    job(2, 0),
    job(52, 1),
    job(2, 8),
    job(2, 1, -1),
    job(2, 1, 65536),
    [65536, 1, 1, 0],
    job("3", 4),
    job(3.5, 2),
    job(2, true),
    job(3, 2, NaN),
    [...ends[0]],
  ])
    invalid([...ends, cell]);
  invalid([...ends, [2, 2, 4, 0], [2, 2, 4, 0]]);
  const full = [...ends, ...Array.from({ length: 4092 }, (_, i) => [1, i + 1, 1, 0])];
  assert.deepEqual(selectCellTargets(full), ends);
  invalid([...full, [1, 4093, 1, 0]]);
});

test("invalid inputs and missing or malformed selected colors fail before opening a page", async () => {
  const colors = ends.map(() => [24, 43, 58, 255, 255, 255]);
  const input = { cells: ends, colors, unlocated: 0 };
  const page = { evaluateHandle: () => assert.fail("unexpected browser access") };
  for (const [locale, data] of [
    ["fr", input],
    ["en", null],
    ["ru", { ...input, unlocated: 1 }],
    ["en", { ...input, colors: colors.slice(1) }],
    ["ru", { ...input, cells: null }],
  ])
    await assert.rejects(checkCellPaint(page, locale, data), {
      message: "invalid cell paint inputs",
    });
  for (const bad of [
    null,
    [],
    Array(6),
    ...[-1, 256, 1.5, true, "0"].map((n) => [0, 0, 0, 255, 255, n]),
  ]) {
    const data = { ...input, colors: [...colors.slice(0, 3), bad] };
    await assert.rejects(checkCellPaint(page, "ru", data), {
      message: "missing cell paint colors",
    });
  }
});

test("reordered findings keep their own color pairs, skipping unresolved unrelated cells", async () => {
  const targets = ends.map((cell, i) => ({ cell, colors: [i, 0, 0, 255, 255, 255] }));
  const cells = [job(3, 5), ...ends.toReversed()];
  const colors = [null, ...targets.map((entry) => entry.colors).reverse()];
  const stop = new Error("stop before rendering");
  const page = {
    evaluateHandle(_, data) {
      assert.deepEqual(data, { locale: "en", targets });
      throw stop;
    },
  };
  await assert.rejects(
    checkCellPaint(page, "en", { cells, colors, unlocated: 0 }),
    (err) => err === stop,
  );
});
