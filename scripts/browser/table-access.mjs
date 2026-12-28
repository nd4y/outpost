import assert from "node:assert/strict";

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
  return () => {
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
      heading: bounds.map((r) => r.bottom - r.top),
      firstMissing: seen.map((s) => rows.findIndex((r) => !s.has(r))),
      rowHeight: Math.ceil(rows[0].getBoundingClientRect().height),
    };
  };
}

async function sweep(page, region, rows, counts, deadline) {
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
        await move("ArrowRight", 1, true);
      }
      assert(point.edges[start][0] >= -1, "column inaccessible on left");
      const pass = async (forward, fine) => {
        for (;;) {
          const distance = forward ? point.maxY - point.y : point.y;
          // The scroll extent is rounded to a whole pixel. Text must still fit exactly.
          if (distance <= 1) break;
          // Observe every burst. Slow down before an edge to keep the outer
          // viewport from receiving an extra keystroke.
          const near = distance <= 240;
          await move(forward ? "ArrowDown" : "ArrowUp", near || fine ? 1 : 2, near);
        }
      };
      await pass(down, false);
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
      await sweep(page, region, rows, counts, deadline);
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
