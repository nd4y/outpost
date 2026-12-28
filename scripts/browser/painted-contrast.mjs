// Take a viewport screenshot without moving the keyboard target. Keep the PNG
// and text in memory only. CSS identifies solid ink, never supplies an RGB pair.
async function prepare({ locale, state, row }) {
  await document.fonts.ready;
  const jobs = state === "jobs";
  const check = (ok, reason) => {
    if (!ok) throw new Error("painted contrast: " + reason);
  };
  check(document.documentElement.lang === locale, "wrong language");
  const focus = document.querySelector(jobs ? "#jobs .table-wrap" : "#refresh");
  const label = document.querySelector(jobs ? "#jobs thead th" : "#notice");
  const cell = jobs && focus?.querySelector("tbody tr:last-child td");
  check(focus && label && (!jobs || cell), "missing sample");
  const layout = () => {
    check(focus.matches(":focus-visible"), "keyboard focus lost");
    if (jobs) {
      check(innerWidth === 320 && innerHeight === 800, "wrong table viewport");
      check(
        focus.scrollTop > 0 &&
          Math.abs(focus.scrollTop + focus.clientHeight - focus.scrollHeight) <= 1,
        "table did not reach the bottom",
      );
      check(
        [50, 61].includes(row) &&
          focus.dataset.page === (row === 50 ? "1 / 2" : "2 / 2") &&
          focus.querySelectorAll("tbody tr").length === (row === 50 ? 50 : 11),
        "wrong table page",
      );
    } else {
      check(label.dataset.level === (state === "error" ? "error" : "info"), "wrong notice level");
    }
    return JSON.stringify([
      focus.scrollLeft,
      focus.scrollTop,
      focus.getBoundingClientRect(),
      label.getBoundingClientRect(),
      cell && cell.getBoundingClientRect(),
      label.textContent,
    ]);
  };
  const before = layout();
  return async (encoded) => {
    const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    const image = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
    const canvas = new OffscreenCanvas(image.width, image.height);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(image, 0, 0);
    image.close();
    const { width, height } = canvas;
    check(
      width === innerWidth && height === innerHeight && before === layout(),
      "viewport or sample moved",
    );
    const data = ctx.getImageData(0, 0, width, height).data;
    const pixel = (x, y) => {
      check(x >= 0 && x < width && y >= 0 && y < height, "sample clipped by viewport");
      const i = 4 * (Math.floor(y) * width + Math.floor(x));
      check(data[i + 3] === 255, "non-opaque pixel");
      return [data[i], data[i + 1], data[i + 2]];
    };
    const matches = (rgb, css) => "rgb(" + rgb.join(", ") + ")" === css;
    const light = (rgb) => {
      const [r, g, b] = rgb
        .map((v) => v / 255)
        .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05;
    };
    const pair = (fg, bg) => {
      const a = light(fg),
        b = light(bg);
      return { rgb: [...fg, ...bg], ratio: Math.max(a, b) / Math.min(a, b) };
    };
    const frame = focus.getBoundingClientRect();
    check(
      frame.left >= 0 && frame.top >= 0 && frame.right <= width && frame.bottom <= height,
      "sample clipped by viewport",
    );
    const heading = label.getBoundingClientRect();
    const text = (el) => {
      const box = el.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(el);
      const lines = [...range.getClientRects()].filter((r) => r.width > 0);
      const color = getComputedStyle(el).color;
      check(!el.childElementCount && lines.length, "expected plain text");
      // Sample inside padding, then require this background among the glyphs.
      const bg = pixel(box.left + 7, box.top + 5);
      let ink,
        pixels = 0,
        background = 0;
      for (const r of lines) {
        check(
          r.left >= 0 &&
            r.right <= width &&
            r.top >= 0 &&
            r.bottom <= height &&
            (!jobs ||
              (r.left >= frame.left &&
                r.right <= frame.left + focus.clientWidth &&
                r.top >= (el === label ? frame.top : heading.bottom) &&
                r.bottom <= frame.top + focus.clientHeight)) &&
            document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === el,
          "text clipped or obscured",
        );
        for (let y = Math.ceil(r.top); y < Math.floor(r.bottom); y++) {
          for (let x = Math.ceil(r.left); x < Math.floor(r.right); x++) {
            const rgb = pixel(x, y);
            if (matches(rgb, color)) {
              ink = rgb;
              pixels++;
            } else if (rgb.every((v, i) => v === bg[i])) background++;
          }
        }
      }
      check(pixels >= 2 && background >= 2, "insufficient solid text or background pixels");
      return { ...pair(ink, bg), pixels };
    };
    // Report the worst pair across straight edges and both adjacent surfaces.
    const stroke = (el, box, border) => {
      const style = getComputedStyle(el);
      const ink = border ? style.borderLeftColor : style.outlineColor;
      const size = parseFloat(border ? style.borderLeftWidth : style.outlineWidth);
      const gap = border ? 0 : parseFloat(style.outlineOffset);
      check(size >= 2 && (border || gap >= 2), "missing stroke or gap");
      let worst;
      const edge = (x, y, dx, dy) => {
        const sample = (d) => pixel(x + d * dx, y + d * dy);
        const fg = sample(gap + size / 2);
        check(matches(fg, ink), "stroke clipped or obscured");
        for (const d of [border ? -2 : gap / 2, gap + size + 1.5]) {
          const measured = pair(fg, sample(d));
          if (!worst || measured.ratio < worst.ratio) worst = measured;
        }
      };
      for (const f of [1 / 3, 1 / 2, 2 / 3]) {
        const x = box.left + box.width * f,
          y = box.top + box.height * f;
        edge(box.left, y, border ? 1 : -1, 0);
        if (!border) {
          edge(box.right, y, 1, 0);
          edge(x, box.top, 0, -1);
          edge(x, box.bottom, 0, 1);
        }
      }
      return worst;
    };
    const result = { locale, state, width, height, focus: stroke(focus, frame, false) };
    if (jobs) return { ...result, row, column: 1, heading: text(label), cell: text(cell) };
    return { ...result, notice: text(label), border: stroke(label, heading, true) };
  };
}

export async function checkPaintedContrast(page, locale, state, row) {
  let probe;
  try {
    probe = await page.evaluateHandle(prepare, { locale, state, row });
    const png = await page.screenshot({ scale: "css", timeout: 3000 });
    const sample = await probe.evaluate((read, encoded) => read(encoded), png.toString("base64"));
    console.log("PAINTED_CONTRAST", JSON.stringify(sample));
    for (const key of state === "jobs"
      ? ["focus", "heading", "cell"]
      : ["focus", "notice", "border"]) {
      const minimum = key === "focus" || key === "border" ? 3 : 4.5;
      if (!(sample[key].ratio >= minimum)) throw new Error("painted contrast: below threshold");
    }
  } catch (error) {
    // The test runner deliberately suppresses browser messages. Emit only a
    // known diagnostic, never the original message or the screenshot.
    const reason = [
      "sample clipped by viewport",
      "text clipped or obscured",
      "stroke clipped or obscured",
      "insufficient solid text or background pixels",
      "keyboard focus lost",
      "viewport or sample moved",
      "table did not reach the bottom",
      "below threshold",
    ].find((code) => String(error?.message).includes("painted contrast: " + code));
    console.log(
      "PAINTED_FAILURE",
      JSON.stringify({
        locale,
        state,
        row,
        ...page.viewportSize(),
        reason: reason ?? "measurement unavailable",
      }),
    );
    throw error;
  } finally {
    await probe?.dispose();
  }
}
