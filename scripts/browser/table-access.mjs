import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { checkPaintedContrast } from "./painted-contrast.mjs";

const headings = {
  en: [
    "Operation identifier",
    "Operation",
    "Exact generation",
    "State",
    "Measured progress",
    "Original observation",
    "Error",
  ],
  ru: [
    "Идентификатор операции",
    "Операция",
    "Точное поколение",
    "Состояние",
    "Измеренный прогресс",
    "Исходное наблюдение",
    "Ошибка",
  ],
};

// Match the actual Chromium accessibility nodes to this page's DOM, including
// repeated cell names. Neither tree nor operation identifiers go into the receipt.
async function checkTree(client, locale, number, ids) {
  const columns = headings[locale];
  const { root } = await client.send("DOM.getDocument", { depth: 0 });
  const { nodeId } = await client.send("DOM.querySelector", {
    nodeId: root.nodeId,
    selector: "#jobs .table-wrap",
  });
  const { node: region } = await client.send("DOM.describeNode", { nodeId, depth: -1 });
  const { nodes } = await client.send("Accessibility.getFullAXTree");
  const exposed = new Map(
    nodes.filter((n) => !n.ignored && n.backendDOMNodeId).map((n) => [n.backendDOMNodeId, n]),
  );
  const accessible = (element, role) => {
    const node = exposed.get(element.backendNodeId);
    assert(node && node.role.value === role, "missing accessible " + role);
    return node;
  };
  const pageName = (locale === "ru" ? "Страница " : "Page ") + number + " / 2";
  assert(accessible(region, "region").name.value === [pageName, ...columns].join(", "));
  const [table] = region.children;
  accessible(table, "table");
  const [head, body] = table.children;
  assert(head.nodeName === "THEAD" && head.childNodeCount === 1 && body.nodeName === "TBODY");
  assert.equal(body.childNodeCount, number === 1 ? 50 : 11);
  const normalize = (s) => s.replace(/\s+/gu, " ").trim();
  for (const [i, row] of [...head.children, ...body.children].entries()) {
    const axRow = accessible(row, "row");
    assert.equal(row.childNodeCount, columns.length);
    for (const [j, cell] of row.children.entries()) {
      const ax = accessible(cell, i === 0 ? "columnheader" : "cell");
      assert(axRow.childIds[j] === ax.nodeId, "unexpected accessible column order");
      assert(cell.childNodeCount === 1 && cell.children[0].nodeType === 3);
      const text = normalize(cell.children[0].nodeValue);
      assert(text && normalize(ax.name.value) === text, "missing or mismatched cell name");
      if (i === 0) {
        const scope = cell.attributes.indexOf("scope");
        assert(cell.nodeName === "TH" && scope >= 0 && cell.attributes[scope + 1] === "col");
        assert(text === columns[j], "incorrect localized heading");
      } else {
        assert(cell.nodeName === "TD");
        if (j === 0) {
          assert(/^[a-f0-9]{64}$/.test(text) && !ids.has(text), "missing or repeated job");
          ids.add(text);
        }
      }
    }
  }
  return body.childNodeCount;
}

// This closure lives in the page for one table only. It never writes scroll
// positions, changes the DOM or moves focus. Count a cell only when all its
// lines and the corresponding sticky header are simultaneously in view.
function observeTable(wrap) {
  const table = wrap.querySelector("table");
  const headers = [...table.tHead.rows[0].cells];
  const rows = [...table.tBodies[0].rows];
  const seen = headers.map(() => new Set());
  const range = document.createRange();
  const read = () => {
    if (
      innerWidth !== 320 ||
      document.documentElement.scrollWidth > innerWidth ||
      !wrap.matches(":focus-visible")
    )
      throw new Error("job table lost narrow keyboard focus");
    const box = wrap.getBoundingClientRect();
    const left = Math.max(box.left, 0);
    const right = Math.min(box.left + wrap.clientWidth, innerWidth);
    const top = Math.max(box.top, 0);
    const bottom = Math.min(box.top + wrap.clientHeight, innerHeight);
    const visible = (el, y) => {
      const rect = el.getBoundingClientRect();
      if (rect.left < left - 1 || rect.right > right + 1 || rect.bottom <= y || rect.top >= bottom)
        return false;
      range.selectNodeContents(el);
      const lines = [...range.getClientRects()].filter((line) => line.width > 0);
      return (
        lines.length > 0 &&
        lines.every(
          (line) =>
            line.left >= left &&
            line.right <= right &&
            line.top >= y &&
            line.bottom <= bottom &&
            document.elementFromPoint(line.left + line.width / 2, line.top + line.height / 2) ===
              el,
        )
      );
    };
    const bounds = headers.map((th) => th.getBoundingClientRect());
    for (const [j, th] of headers.entries()) {
      if (seen[j].size === rows.length || !visible(th, top)) continue;
      for (const row of rows) {
        if (!seen[j].has(row) && visible(row.cells[j], bounds[j].bottom)) seen[j].add(row);
      }
    }
    return {
      x: wrap.scrollLeft,
      y: wrap.scrollTop,
      maxX: wrap.scrollWidth - wrap.clientWidth,
      maxY: wrap.scrollHeight - wrap.clientHeight,
      edges: bounds.map((r) => [r.left - left, r.right - right]),
      counts: seen.map((set) => set.size),
      clip: [top - box.top, box.bottom - bottom],
      margins: [box.left, box.top, innerWidth - box.right, innerHeight - box.bottom],
      heading: bounds.map((r) => r.bottom - r.top),
      firstMissing: seen.map((s) => rows.findIndex((r) => !s.has(r))),
      rowHeight: Math.ceil(rows[0].getBoundingClientRect().height),
    };
  };
  // Chromium can paint intermediate rows while Playwright is delivering
  // a burst of real key presses. Apply the same hit tests on those scroll
  // events and surface any failure to the driver on its next observation.
  let failure;
  const onScroll = () => {
    try {
      read();
    } catch (error) {
      failure ??= error;
    }
  };
  wrap.addEventListener("scroll", onScroll, { passive: true });
  const sample = () => {
    if (failure) throw failure;
    return read();
  };
  sample.cleanup = () => wrap.removeEventListener("scroll", onScroll);
  return sample;
}

async function sweep(page, region, rows, counts, deadline, locale) {
  const probe = await region.evaluateHandle(observeTable);
  try {
    let point = await probe.evaluate((read) => read());
    assert(point.x === 0 && point.y === 0 && point.maxX > 0 && point.maxY > 0);
    const geometry = () => {
      // Only counters and rounded CSS pixel dimensions, no text or IDs.
      console.log(
        "TABLE_GEOMETRY",
        JSON.stringify({
          rows,
          page: counts.pages,
          counts: point.counts,
          firstMissing: point.firstMissing,
          clip: point.clip.map(Math.ceil),
          margins: point.margins,
          heading: point.heading.map(Math.ceil),
          rowHeight: point.rowHeight,
          x: Math.round(point.x),
          y: Math.round(point.y),
          maxX: point.maxX,
          maxY: point.maxY,
          moves: [counts.horizontalMoves, counts.verticalMoves],
        }),
      );
    };
    const move = async (key, steps, settle) => {
      if (Date.now() >= deadline) {
        geometry();
        assert.fail("keyboard sweep deadline");
      }
      const horizontal = key === "ArrowRight";
      const before = horizontal ? point.x : point.y;
      for (let i = 0; i < steps; i++) await page.keyboard.press(key);
      point = await probe.evaluate(
        async (read, { horizontal, before, settle }) => {
          let last = before;
          for (let frame = 0; frame < 90; frame++) {
            await new Promise(requestAnimationFrame);
            const current = read();
            const offset = horizontal ? current.x : current.y;
            if (offset !== before && (!settle || last === offset)) return current;
            last = offset;
          }
          throw new Error("keyboard did not scroll job table");
        },
        { horizontal, before, settle },
      );
      if (horizontal) counts.horizontalMoves++;
      else counts.verticalMoves++;
    };
    // Sweep adjacent columns together when there is room for a Chromium
    // arrow step. Alternate directions to avoid rewinding the table.
    let down = true;
    for (let start = 0; start < counts.columns;) {
      let end = start;
      while (end + 1 < counts.columns && point.edges[end + 1][1] - point.edges[start][0] <= -40)
        end++;
      while (point.edges[end][1] > 1) {
        assert(point.x < point.maxX, "column inaccessible on right");
        // Batch only complete Chromium arrow steps. Leave the final
        // approach to a separate keystroke and check both column edges.
        const steps = Math.max(1, Math.min(4, Math.floor(point.edges[end][1] / 40) - 1));
        await move("ArrowRight", steps, true);
      }
      assert(point.edges[start][0] >= -1, "column inaccessible on left");
      const pass = async (forward, fine) => {
        let nearingEdge = false;
        for (;;) {
          const distance = forward ? point.maxY - point.y : point.y;
          // The scroll extent is rounded to a whole pixel. Text must still fit exactly.
          if (distance <= 1) break;
          // Observe every burst. Slow down before an edge to keep the outer
          // viewport from receiving an extra keystroke.
          const near = distance <= 240;
          if (near && !nearingEdge) {
            // A burst can still have pending motion. Recompute the distance
            // after it settles, before sending the first single key.
            point = await probe.evaluate(async (read) => {
              let last = read(),
                stable = 0;
              for (let frame = 0; frame < 60; frame++) {
                await new Promise(requestAnimationFrame);
                const next = read();
                stable = next.y === last.y && next.margins[1] === last.margins[1] ? stable + 1 : 0;
                if (stable === 3) return next;
                last = next;
              }
              throw new Error("job table did not settle at keyboard boundary");
            });
            nearingEdge = true;
            continue;
          }
          const steps = near || fine ? 1 : distance > 480 ? 3 : 2;
          await move(forward ? "ArrowDown" : "ArrowUp", steps, near);
        }
      };
      await pass(down, false);
      if (start === 0) {
        try {
          await checkPaintedContrast(page, locale, "jobs", counts.rows);
        } catch (error) {
          point = await probe.evaluate((read) => read());
          geometry();
          throw error;
        }
        // The last keyboard step may have settled during the capture. Resume
        // from the actual position and count only fully visible cells.
        point = await probe.evaluate((read) => read());
      }
      down = !down;
      const complete = () => point.counts.slice(start, end + 1).every((n) => n === rows);
      if (!complete()) {
        // A compositor can coalesce a burst of arrows between paints.
        // Revisit only incomplete columns in the opposite direction,
        // observing individual keystrokes with the same visibility rule.
        await pass(down, true);
        down = !down;
      }
      if (!complete()) {
        geometry();
        assert.fail("not all job cells visible with their heading");
      }
      start = end + 1;
    }
    counts.visibleCells += point.counts.reduce((sum, n) => sum + n, 0);
  } finally {
    await probe.evaluate((read) => read.cleanup());
    await probe.dispose();
  }
}

export async function checkJobTableAccess(page, locale, previous, forward) {
  const viewport = page.viewportSize();
  const client = await page.context().newCDPSession(page);
  const ids = new Set();
  const counts = {
    pages: 0,
    columns: headings[locale].length,
    rows: 0,
    axHeaders: 0,
    axCells: 0,
    visibleCells: 0,
    horizontalMoves: 0,
    verticalMoves: 0,
    tabExits: 0,
  };
  const deadline = Date.now() + 40000;
  try {
    await page.setViewportSize({ width: 320, height: 800 });
    await client.send("Accessibility.enable");
    await previous.press("Enter");
    for (const number of [1, 2]) {
      const region = page.locator("#jobs .table-wrap:focus-visible");
      await region.waitFor({ timeout: 3000 });
      const rows = await checkTree(client, locale, number, ids);
      counts.pages++;
      counts.rows += rows;
      counts.axHeaders += counts.columns;
      counts.axCells += rows * counts.columns;
      await sweep(page, region, rows, counts, deadline, locale);
      await page.keyboard.press("Tab");
      const exit = number === 1 ? forward : previous;
      assert(await exit.evaluate((button) => button.matches(":focus-visible")));
      counts.tabExits++;
      if (number === 1) await page.keyboard.press("Enter");
    }
    assert.equal(ids.size, 61);
    assert.equal(counts.visibleCells, 427);
    return counts;
  } finally {
    await client.detach();
    await page.setViewportSize(viewport);
    await page.locator("#language").focus();
  }
}

// In the expanded result a single value can span many rendered lines. Track
// each line across keyboard scrolls, excluding indentation and trailing spaces.
function observeResult({ locale, expected }) {
  const wrap = document.querySelector("#command-results .table-wrap");
  const pre = wrap.querySelector("tbody details[open] pre");
  const summary = pre.previousElementSibling;
  const heading = wrap.querySelector("thead th:last-child");
  const fontPx = parseFloat(getComputedStyle(document.documentElement).fontSize);
  if (
    document.documentElement.lang !== locale ||
    innerWidth !== 320 ||
    innerHeight !== 800 ||
    fontPx !== 32 ||
    wrap.dataset.page !== "2 / 2" ||
    pre.childNodes.length !== 1 ||
    pre.firstChild.nodeType !== Node.TEXT_NODE ||
    pre.textContent !== expected
  )
    throw new Error("unexpected worker result or text size");

  const initial = pre.getBoundingClientRect();
  const lines = new Map();
  const range = document.createRange();
  for (const token of expected.matchAll(/\S+/gu)) {
    range.setStart(pre.firstChild, token.index);
    range.setEnd(pre.firstChild, token.index + token[0].length);
    const rects = [...range.getClientRects()];
    if (!rects.length) throw new Error("worker result token has no rendered text");
    for (const rect of rects) {
      if (!rect.width || !rect.height) throw new Error("empty worker result fragment");
      const top = rect.top - initial.top;
      const line = lines.get(top) ?? { left: Infinity, right: -Infinity };
      line.left = Math.min(line.left, rect.left - initial.left);
      line.right = Math.max(line.right, rect.right - initial.left);
      line.bottom = rect.bottom - initial.top;
      lines.set(top, line);
    }
  }

  const seen = new Set();
  return () => {
    const box = pre.getBoundingClientRect();
    if (
      !summary.matches(":focus-visible") ||
      !pre.parentElement.open ||
      box.width !== initial.width ||
      box.height !== initial.height
    )
      throw new Error("worker result lost focus or changed during reading");
    const clip = wrap.getBoundingClientRect();
    const left = Math.max(0, clip.left);
    const right = Math.min(innerWidth, clip.left + wrap.clientWidth);
    const top = Math.max(0, clip.top, heading.getBoundingClientRect().bottom);
    const bottom = Math.min(innerHeight, clip.top + wrap.clientHeight);
    let key;
    for (const [offset, line] of lines) {
      if (seen.has(offset)) continue;
      const x1 = box.left + line.left;
      const x2 = box.left + line.right;
      const y1 = box.top + offset;
      const y2 = box.top + line.bottom;
      if (x1 < left) key ??= "ArrowLeft";
      else if (x2 > right) key ??= "ArrowRight";
      else if (y1 < top) key ??= "ArrowUp";
      else if (y2 > bottom) key ??= "ArrowDown";
      else {
        for (const x of [x1 + 1, (x1 + x2) / 2, x2 - 1])
          if (document.elementFromPoint(x, (y1 + y2) / 2) !== pre)
            throw new Error("worker result text is covered");
        seen.add(offset);
      }
    }
    return {
      x: box.left,
      y: box.top,
      key,
      counts: {
        width: innerWidth,
        height: innerHeight,
        fontPx,
        lines: lines.size,
        visibleLines: seen.size,
      },
    };
  };
}

export async function checkWorkerResultRead(page, locale, command) {
  const viewport = page.viewportSize();
  const deadline = Date.now() + 10000;
  const panel = page.locator("#command-results");
  const summary = panel.locator("tbody summary");
  let probe;
  let observed;
  try {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.keyboard.press("Shift+Tab");
    assert.equal(await panel.locator(".table-wrap:focus-visible").count(), 1);
    await page.keyboard.press("Tab");
    assert(await summary.evaluate((el) => el.matches(":focus-visible")));
    await page.keyboard.press("Enter");
    probe = await page.evaluateHandle(observeResult, {
      locale,
      expected: JSON.stringify(command, null, 2),
    });
    let point = await probe.evaluate((read) => read());
    let downKeys = 0;
    let moves = 0;
    while (point.key) {
      const { x, y, key } = point;
      observed = { locale, key, moves, ...point.counts };
      const progress = `${key} after ${point.counts.visibleLines}/${point.counts.lines} lines`;
      assert(Date.now() < deadline && moves < 240, "worker result reading deadline: " + progress);
      await page.keyboard.press(key);
      moves++;
      if (key === "ArrowDown") downKeys++;
      point = await probe.evaluate(
        async (read, previous) => {
          for (let frame = 0; frame < 60; frame++) {
            await new Promise(requestAnimationFrame);
            const current = read();
            if (current.x !== previous.x || current.y !== previous.y) return current;
          }
          throw new Error("keyboard did not scroll worker result: " + previous.progress);
        },
        { x, y, progress },
      );
    }
    assert(downKeys > 0 && point.counts.lines === point.counts.visibleLines);
    await page.keyboard.press("Space");
    assert.equal(await panel.locator("details[open]").count(), 0);
    await page.keyboard.press("Tab");
    assert.equal(await panel.locator(".pager button:first-child:focus-visible").count(), 1);
    const result = { row: 51, ...point.counts, moves, downKeys };
    console.log("BROWSER_RESULT_READ", JSON.stringify({ locale, ...result }));
    return result;
  } catch (error) {
    // Limit failure diagnostics to the fixed key names and geometry counters.
    if (observed) console.log("BROWSER_RESULT_INCOMPLETE", JSON.stringify(observed));
    throw error;
  } finally {
    await probe?.dispose();
    await page.setViewportSize(viewport);
  }
}

// Match only the table order, translated headers and positions that require
// review. Data values and identifiers are intentionally absent from the digest.
export async function reviewTableDigest(page, locale, cells) {
  assert(["en", "ru"].includes(locale) && Array.isArray(cells));
  const signature = await page.evaluate(
    ({ locale, cells }) => {
      if (document.documentElement.lang !== locale) throw new Error("review locale");
      const tables = Array.from(document.querySelectorAll("table"));
      const shape = ["generations", "external-copies", "jobs", "policy-details"].map((id, i) => {
        const table = tables[i];
        if (
          !table ||
          !document.getElementById(id)?.contains(table) ||
          table.rows.length !== [2, 4, 51, 2][i] ||
          table.tHead?.rows.length !== 1
        )
          throw new Error("review table layout");
        const headers = Array.from(table.tHead.rows[0].cells, (cell) => {
          if (cell.scope !== "col" || !cell.textContent.trim()) throw new Error("review column");
          return cell.textContent;
        });
        return [id, table.rows.length, headers];
      });
      const seen = new Set();
      for (const position of cells) {
        if (seen.has(String(position))) throw new Error("duplicate review coordinate");
        seen.add(String(position));
        if (
          !Array.isArray(position) ||
          position.length !== 4 ||
          !position.every(Number.isSafeInteger)
        )
          throw new Error("review coordinate");
        const [table, row, col, child] = position;
        const element = tables[table - 1]?.rows[row - 1]?.cells[col - 1];
        if (
          !element ||
          !shape[table - 1] ||
          row < 2 ||
          col < 1 ||
          col > shape[table - 1][2].length ||
          child !== 0 ||
          element.tagName !== "TD" ||
          element.children.length ||
          !element.textContent.trim()
        )
          throw new Error("review target");
      }
      return JSON.stringify([locale, innerWidth, innerHeight, shape, cells]);
    },
    { locale, cells },
  );
  return createHash("sha256").update(signature).digest("hex");
}
