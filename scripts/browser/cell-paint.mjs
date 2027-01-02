// Choose actual axe findings, in a fixed order independent of the order axe
// returns them. Row one is the heading, included in DOM row numbering.
export function selectCellTargets(cells) {
  const invalid = () => {
    throw new Error("invalid cell paint targets");
  };
  if (!Array.isArray(cells) || cells.length > 4096) invalid();
  const seen = new Set();
  const columns = new Map([
    [2, []],
    [4, []],
  ]);
  for (const cell of cells) {
    if (!Array.isArray(cell) || cell.length !== 4) invalid();
    for (const [index, n] of cell.entries()) {
      if (!Number.isSafeInteger(n) || n < (index === 3 ? 0 : 1) || n > 65535) invalid();
    }
    const key = cell.join(",");
    if (seen.has(key)) invalid();
    seen.add(key);
    const [table, row, column, child] = cell;
    if (table !== 3) continue;
    if (row > 51 || column > 7) invalid();
    if (row > 1 && child === 0) columns.get(column)?.push(row);
  }
  const targets = [];
  for (const [column, rows] of columns) {
    if (rows.length < 2) invalid();
    targets.push([3, Math.min(...rows), column, 0], [3, Math.max(...rows), column, 0]);
  }
  return targets;
}

// Keep the original DOM nodes, text and pixels in Chromium. Programmatic
// positioning for measurement is separate from the keyboard journeys.
function prepare({ locale, targets }) {
  const require = (condition, reason) => {
    if (!condition) throw new Error("cell paint: " + reason);
  };
  const wrap = document.querySelector("#jobs .table-wrap");
  const table = document.querySelectorAll("table")[2];
  const focus = document.activeElement;
  const scroll = () => [scrollX, scrollY, wrap.scrollLeft, wrap.scrollTop];
  const checkPage = () => {
    require(innerWidth === (locale === "en" ? 1280 : 375) &&
      innerHeight === 900 &&
      document.documentElement.lang === locale &&
      document.activeElement === focus, "viewport, language or focus changed");
    require(wrap?.isConnected &&
      table?.parentElement === wrap &&
      wrap.dataset.page === "1 / 2" &&
      document.querySelectorAll("table")[2] === table &&
      table.rows.length === 51 &&
      table.tHead?.rows.length === 1 &&
      table.tBodies[0]?.rows.length === 50, "unexpected jobs page");
  };
  checkPage();
  const original = scroll();
  const labels = locale === "en" ? ["Operation", "State"] : ["Операция", "Состояние"];
  const samples = targets.map(({ cell, colors }) => {
    const [, row, col] = cell;
    const td = table.rows[row - 1].cells[col - 1];
    const th = table.tHead.rows[0].cells[col - 1];
    require(td?.tagName === "TD" &&
      th?.scope === "col" &&
      td.textContent.trim() &&
      th.textContent === labels[col === 2 ? 0 : 1], "missing job sample");
    return { cell, colors, td, th, text: td.textContent, heading: th.textContent };
  });
  const lines = (el) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const rects = [...range.getClientRects()].filter((r) => r.width > 0 && r.height > 0);
    require(!el.childElementCount && rects.length, "missing plain text");
    return rects;
  };
  const bounds = (r) => [r.x, r.y, r.width, r.height];
  const layout = ({ td, th, text, heading, cell }) => {
    checkPage();
    require(table.rows[cell[1] - 1].cells[cell[2] - 1] === td &&
      table.rows[0].cells[cell[2] - 1] === th &&
      td.textContent === text &&
      th.textContent === heading, "sample changed");
    return [
      ...scroll(),
      wrap.clientWidth,
      wrap.clientHeight,
      ...[wrap, td, th].flatMap((el) => bounds(el.getBoundingClientRect())),
      ...lines(td).flatMap(bounds),
      ...lines(th).flatMap(bounds),
    ];
  };
  const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  let sample,
    before,
    finished = false;
  const position = async (index) => {
    await document.fonts.ready;
    require(!finished, "measurement ended");
    sample = samples[index];
    layout(sample);
    const { td, th } = sample;
    const frame = wrap.getBoundingClientRect();
    const box = td.getBoundingClientRect();
    const header = th.getBoundingClientRect().height;
    // A row can be taller than its label. Center the text and its top padding.
    const height = lines(td).at(-1).bottom - box.top;
    window.scrollBy({ top: frame.top + (frame.height - innerHeight) / 2, behavior: "instant" });
    wrap.scrollBy({
      left: box.left - frame.left + (box.width - wrap.clientWidth) / 2,
      top: box.top - frame.top + (height - wrap.clientHeight - header) / 2,
      behavior: "instant",
    });
    before = layout(sample);
    let quiet = 0;
    for (let frame = 0; frame < 30; frame++) {
      await new Promise(requestAnimationFrame);
      const next = layout(sample);
      quiet = equal(before, next) ? quiet + 1 : 0;
      before = next;
      if (quiet === 3) return;
    }
    throw new Error("cell paint: layout did not settle");
  };
  const read = async (encoded) => {
    const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    const image = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
    const { width, height } = image;
    const ctx = new OffscreenCanvas(width, height).getContext("2d", { willReadFrequently: true });
    ctx.drawImage(image, 0, 0);
    image.close();
    require(width === innerWidth && height === innerHeight, "wrong screenshot size");
    if (!equal(before, layout(sample))) return null;
    const { cell, colors, td, th } = sample;
    const frame = wrap.getBoundingClientRect();
    const left = Math.max(0, frame.left + wrap.clientLeft);
    const right = Math.min(width, frame.left + wrap.clientLeft + wrap.clientWidth);
    const top = Math.max(0, frame.top + wrap.clientTop);
    const bottom = Math.min(height, frame.top + wrap.clientTop + wrap.clientHeight);
    const visible = (el, y) => {
      const rects = lines(el);
      for (const r of rects) {
        require(r.left >= left &&
          r.right <= right &&
          r.top >= y &&
          r.bottom <= bottom &&
          document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) ===
            el, "text clipped or covered");
      }
      return rects;
    };
    visible(th, top);
    const start = th.getBoundingClientRect().bottom;
    const rects = visible(td, start);
    const box = td.getBoundingClientRect();
    const x0 = Math.floor(box.left + 7);
    const y0 = Math.floor(box.top + 5);
    require(x0 >= left &&
      x0 < right &&
      y0 >= start &&
      y0 < bottom &&
      document.elementFromPoint(x0, y0) === td, "background clipped or covered");
    const data = ctx.getImageData(0, 0, width, height).data;
    const pixel = (x, y) => {
      const i = 4 * (y * width + x);
      require(data[i + 3] === 255, "non-opaque pixel");
      return [data[i], data[i + 1], data[i + 2]];
    };
    // Only count opaque, solid ink. Neither the CSS pair nor antialiased
    // edge pixels substitute for foreground and background seen in the PNG.
    const background = pixel(x0, y0);
    const ink = colors.slice(0, 3);
    require(equal(background, colors.slice(3)), "unexpected background");
    let foreground,
      inkPixels = 0,
      paperPixels = 0;
    for (const r of rects) {
      for (let y = Math.ceil(r.top); y < Math.floor(r.bottom); y++) {
        for (let x = Math.ceil(r.left); x < Math.floor(r.right); x++) {
          const rgb = pixel(x, y);
          if (equal(rgb, ink)) {
            foreground = rgb;
            inkPixels++;
          } else if (equal(rgb, background)) paperPixels++;
        }
      }
    }
    require(inkPixels >= 2 && paperPixels >= 2, "insufficient solid pixels");
    const light = (rgb) => {
      const [r, g, b] = rgb
        .map((v) => v / 255)
        .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05;
    };
    const a = light(foreground),
      b = light(background);
    const ratio = Math.max(a, b) / Math.min(a, b);
    require(ratio >= 4.5, "insufficient contrast");
    return { cell, foreground, background, ratio, scroll: scroll() };
  };
  const restore = () => {
    finished = true;
    wrap.scrollTo({ left: original[2], top: original[3], behavior: "instant" });
    window.scrollTo({ left: original[0], top: original[1], behavior: "instant" });
    for (const target of samples) layout(target);
    require(equal(original, scroll()), "scroll not restored");
  };
  return { position, read, restore };
}

export async function checkCellPaint(page, locale, tableTargets) {
  const deadline = performance.now() + 12000;
  const { cells, colors, unlocated } = tableTargets ?? {};
  if (
    !["en", "ru"].includes(locale) ||
    unlocated !== 0 ||
    !Array.isArray(cells) ||
    !Array.isArray(colors) ||
    colors.length !== cells.length
  ) {
    throw new Error("invalid cell paint inputs");
  }
  const targets = selectCellTargets(cells).map((cell) => {
    const pair = colors[cells.findIndex((other) => other.every((n, i) => n === cell[i]))];
    if (
      !Array.isArray(pair) ||
      pair.length !== 6 ||
      ![...pair].every((v) => Number.isInteger(v) && v >= 0 && v <= 255)
    ) {
      throw new Error("missing cell paint colors");
    }
    return { cell, colors: pair };
  });
  let probe,
    timer,
    ended = false;
  const remaining = () => {
    const ms = Math.floor(deadline - performance.now());
    if (ended || ms <= 0) throw new Error("cell paint deadline");
    return ms;
  };
  const collect = async () => {
    const handle = await page.evaluateHandle(prepare, { locale, targets });
    if (ended || performance.now() >= deadline) {
      await handle.dispose();
      throw new Error("cell paint deadline");
    }
    probe = handle;
    const results = [];
    for (let index = 0; index < targets.length; index++) {
      const capture = async () => {
        remaining();
        await probe.evaluate((p, i) => p.position(i), index);
        const png = await page.screenshot({ scale: "css", timeout: Math.min(3000, remaining()) });
        return probe.evaluate((p, data) => p.read(data), png.toString("base64"));
      };
      // Only a changed frame is retriable. Never retry a failed measurement.
      const measurement = (await capture()) ?? (await capture());
      if (!measurement) throw new Error("cell paint: unstable frame");
      results.push(measurement);
    }
    remaining();
    return results;
  };
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("cell paint deadline")), remaining());
    });
    return await Promise.race([collect(), timeout]);
  } finally {
    ended = true;
    clearTimeout(timer);
    if (probe) {
      try {
        await probe.evaluate((p) => p.restore());
      } finally {
        await probe.dispose();
      }
    }
  }
}
