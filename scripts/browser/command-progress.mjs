import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

const identifier = () => randomBytes(32).toString("hex");

function commandSamples(meta) {
  const commands = [];
  const expected = { en: [], ru: [] };
  const time = meta.observedUnix - 30;
  const add = (kind, fields, en = "Unknown", ru = "Неизвестно") => {
    const command = {
      operationId: identifier(),
      envelopeDigest: identifier(),
      kind,
      phase: "COMPLETE",
      startedUnix: time - 3,
      finishedUnix: time,
      attempts: 1,
      verifiedObjects: 0,
      totalObjects: 0,
      ...fields,
    };
    commands.push(command);
    expected.en.push([command.operationId, en]);
    expected.ru.push([command.operationId, ru]);
    return command;
  };
  const scrub = { generation: meta.generation, verification: "CIPHERTEXT", verifiedUnix: time };
  add("scrub", { ...scrub, verifiedObjects: 1, totalObjects: 1 }, "1 / 1", "1 / 1");
  add(
    "scrub",
    { generation: meta.generation, phase: "RUNNING", totalObjects: 5, finishedUnix: 0 },
    "0 / 5",
    "0 / 5",
  );
  add("scrub", { generation: meta.generation, phase: "QUEUED", finishedUnix: 0 });
  add("scrub", { ...scrub, verifiedObjects: 2, totalObjects: 1 });
  add(
    "scrub",
    { ...scrub, verifiedObjects: 1, totalObjects: 2147483649 },
    "1 / 2147483649",
    "1 / 2147483649",
  );

  const running = {
    generation: meta.generation,
    phase: "RUNNING",
    finishedUnix: 0,
    cleanupPending: true,
    nextAttemptMillis: 0,
    verifiedUnix: 0,
    verifiedObjects: 2,
    totalObjects: 3,
  };
  for (const [verifiedObjects, totalObjects, attempts] of [
    [0, 3, 1],
    [2, 3, 2],
    [3, 3, 2],
    [2147483648, 2147483648, 1],
  ]) {
    const count = `${verifiedObjects} / ${totalObjects}`;
    add(
      "restore",
      {
        ...running,
        verifiedObjects,
        totalObjects,
        attempts,
        startedUnix: verifiedObjects === 0 ? meta.observedUnix : time,
      },
      "Blocks verified this attempt " + count,
      "Проверено блоков за попытку " + count,
    );
  }
  for (const invalid of [
    { generation: "bad" },
    { operationId: "A".repeat(64) },
    { envelopeDigest: undefined },
    { envelopeDigest: [identifier()] },
    { phase: "QUEUED" },
    { phase: "FAILED" },
    { startedUnix: meta.observedUnix + 1 },
    { startedUnix: 0 },
    { startedUnix: time + 0.5 },
    { finishedUnix: time },
    { finishedUnix: undefined },
    { attempts: 0 },
    { attempts: Number.MAX_SAFE_INTEGER + 1 },
    { cleanupPending: false },
    { cleanupPending: undefined },
    { cleanupPending: 1 },
    { nextAttemptMillis: 1 },
    { nextAttemptMillis: undefined },
    { verifiedUnix: time },
    { verifiedUnix: undefined },
    { errorCode: "BUSY" },
    { resultDigest: identifier() },
    { verification: "DECRYPTED" },
    { restore: {} },
    { maintenance: {} },
    { retentionProof: {} },
    { verifiedObjects: 0, totalObjects: 0 },
    { verifiedObjects: -1 },
    { verifiedObjects: undefined },
    { verifiedObjects: 4 },
    { verifiedObjects: 1.5 },
    { totalObjects: "3" },
    { totalObjects: 3.5 },
    { totalObjects: 2147483649 },
    { totalObjects: Number.MAX_SAFE_INTEGER + 1 },
  ])
    add("restore", { ...running, ...invalid });

  const restore = (bytes, exact, generation = meta.generation, elapsed = 3) => {
    const command = add(
      "restore",
      {
        generation,
        verification: "DECRYPTED",
        verifiedUnix: time,
        nextAttemptMillis: 0,
        resultDigest: identifier(),
      },
      exact === undefined ? undefined : `${exact} B · Worker time ${elapsed} s`,
      exact === undefined ? undefined : `${exact} Б · Время выполнения ${elapsed} с`,
    );
    command.restore = {
      format: "outpost-recovery-result-1",
      operation: command.operationId,
      binding: command.envelopeDigest,
      verifiedUnix: time,
      restored: { generation, checkpointMatch: true, restored: { bytes } },
    };
    return command;
  };
  restore(0, "0", meta.generation, 0).startedUnix = time;
  // The worker accepted this command 3 s before verification and completed it 5 s later.
  const delayed = restore(1234567, "1234567", meta.generation, 8);
  delayed.finishedUnix = time + 5;
  delayed.attempts = 2;
  const legacy = restore(42, "42");
  delete legacy.verifiedObjects;
  delete legacy.totalObjects;
  restore(22).verifiedObjects = 1;
  restore(23).totalObjects = 1;
  add("restore", { generation: meta.generation, phase: "RUNNING", finishedUnix: 0 });
  restore(9).phase = "FAILED";
  restore(10).verification = "CIPHERTEXT";
  restore(11).restore.restored.generation = identifier();
  restore(12).restore.verifiedUnix--;
  restore(13).restore.operation = identifier();
  restore(14).restore.binding = identifier();
  restore(15).restore.restored.checkpointMatch = false;
  delete restore(16).startedUnix;
  delete restore(17).finishedUnix;
  delete restore(18).restore.operation;
  delete restore(19).restore.binding;
  delete restore(20).restore.restored.checkpointMatch;
  const noDigest = restore(21);
  delete noDigest.envelopeDigest;
  delete noDigest.restore.binding;
  for (const invalid of [
    { startedUnix: 0 },
    { startedUnix: time + 1 },
    { startedUnix: time - 0.5 },
    { finishedUnix: time - 1 },
    { finishedUnix: meta.observedUnix + 1 },
    { finishedUnix: String(time) },
    { finishedUnix: Number.MAX_SAFE_INTEGER + 1 },
    { phase: "RETRY_WAIT" },
    { restore: undefined },
    { resultDigest: undefined },
    { resultDigest: [identifier()] },
    { nextAttemptMillis: 1000 },
    { errorCode: "BUSY" },
    { maintenance: {} },
    { retentionProof: "invalid" },
  ])
    Object.assign(restore(24), invalid);
  restore(25).restore.format = "unknown";

  // The selection and whole restore have the same second and rounded
  // number. Only the operation named by the measurement owns its exact size.
  const precise = "9007199254740993";
  const rounded = Number(precise);
  const whole = restore(rounded, precise);
  const selection = restore(rounded);
  const wrongTime = restore(rounded, undefined, identifier());
  const wrongGeneration = restore(rounded, undefined, identifier());
  const mixed = restore(rounded, undefined, identifier());
  mixed.verifiedObjects = mixed.totalObjects = 1;
  const proof = (command, measured, scope, measuredUnix = time) => ({
    target: meta.node,
    generation: command.generation,
    operationId: command.operationId,
    verifiedUnix: time,
    scope,
    logicalMeasurement: { operationId: measured.operationId, measuredUnix, logicalBytes: precise },
  });
  const items = [
    proof(selection, whole, "SELECTED_VERSIONS"),
    proof(wrongTime, wrongTime, "WHOLE_GENERATION", time - 1),
    proof(wrongGeneration, whole, "WHOLE_GENERATION"),
    proof(mixed, mixed, "WHOLE_GENERATION"),
  ];

  for (const kind of ["retention", "maintenance"]) {
    add(kind, { startedUnix: time - 1234 }, "1234 s", "1234 с");
    add(kind, { startedUnix: time }, "0 s", "0 с");
    add(kind, { phase: "RUNNING", finishedUnix: 0 });
    add(kind, { phase: "FAILED" });
    add(kind, { startedUnix: time + 1 });
    add(kind, { finishedUnix: meta.observedUnix + 1 });
  }
  return { commands, items, expected, mixedGeneration: mixed.generation };
}

// Reuse the selected tenant, node and domain. Refresh only once per report,
// including the original report on cleanup. Translation uses the loaded data.
export async function checkCommandProgress(page, meta) {
  const base = `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/domains/${meta.domain}`;
  const reportRoute = base + "/report";
  const proofRoute = base + "/verified-restores";
  const { commands, items, expected, mixedGeneration } = commandSamples(meta);
  const language = page.locator("#language");
  const refresh = page.locator("#refresh");
  const viewport = page.viewportSize();
  const original = await page.evaluate(() => ({
    language: document.documentElement.lang,
    fontSize: document.documentElement.style.fontSize,
    focus: document.activeElement?.id,
    x: scrollX,
    y: scrollY,
    notice: document.querySelector("#notice").textContent,
  }));
  let documentDigest;
  let reports = 0;
  let proofs = 0;
  const report = async (route) => {
    if (route.request().method() !== "GET") return route.abort();
    reports++;
    const response = await route.fetch();
    const body = await response.json();
    documentDigest = body.documentDigest;
    const copy = body.generations.find(
      (g) => g.generation === meta.generation && g.target === meta.node,
    );
    body.generations.push(
      ...items.slice(1).map(({ generation }) => ({ ...copy, generation, restoreVerifiedUnix: 0 })),
    );
    body.commands = commands;
    await route.fulfill({ response, json: body });
  };
  const proof = (route) => {
    if (route.request().method() !== "GET") return route.abort();
    proofs++;
    return route.fulfill({
      json: { format: "outpost-management-verified-restores-1", documentDigest, items },
    });
  };
  try {
    await page.route(reportRoute, report);
    await page.route(proofRoute, proof);
    await refresh.click();
    await page.waitForFunction(
      (id) => document.querySelector("#command-results tbody td")?.textContent === id,
      commands[0].operationId,
      { timeout: 5000 },
    );
    await page.setViewportSize({ width: 320, height: 800 });
    for (const locale of ["en", "ru"]) {
      await language.selectOption(locale);
      assert(
        await page
          .locator("#restore-progress-help")
          .evaluate(
            (help) =>
              help.scrollWidth <= help.clientWidth &&
              document.documentElement.scrollWidth <= innerWidth,
          ),
      );
    }
    await page.setViewportSize(viewport);
    await page.evaluate(() => {
      document.documentElement.style.fontSize = "32px";
    });
    for (const locale of ["en", "ru"]) {
      await language.selectOption(locale);
      const ru = locale === "ru";
      const mixed = page.locator("#generations tbody tr").filter({ hasText: mixedGeneration });
      assert.equal(
        await mixed.locator("td").nth(6).innerText(),
        ru ? "Проверенное восстановление не заявлено" : "No verified restore reported",
      );
      const help = await page.locator("#restore-progress-help").innerText();
      assert(help.includes(ru ? "во временную область" : "temporary storage"));
      assert(
        help.includes(ru ? "нужна проверенная квитанция" : "a verified receipt is still needed"),
      );
      for (const part of ru
        ? [
            "от принятия команды исполнителем до её завершения",
            "Шаг меток времени - 1 с",
            "Значение 0 с",
            "Время восстановления всей системы измеряют отдельно",
          ]
        : [
            "worker’s acceptance of the command to its completion",
            "one-second resolution",
            "A value of 0 s",
            "Full system recovery time is measured separately",
          ])
        assert(help.includes(part));
      const panel = page.locator("#command-results");
      const rows = [];
      for (let start = 0; start < commands.length; start += 50) {
        if (start) await panel.locator(".pager button").last().press("Enter");
        const cells = await panel.evaluate((root) => ({
          language: document.documentElement.lang,
          font: getComputedStyle(document.documentElement).fontSize,
          fits: document.documentElement.scrollWidth <= innerWidth,
          help: root.querySelector("table").getAttribute("aria-describedby"),
          heading: root.querySelector("thead tr").cells[4].innerText,
          rows: Array.from(root.querySelectorAll("tbody tr"), (row) => [
            row.cells[0].textContent,
            row.cells[4].innerText,
          ]),
        }));
        assert.equal(cells.language, locale);
        assert.equal(cells.font, "32px");
        assert(cells.fits);
        assert.equal(cells.help, "restore-progress-help");
        assert.equal(cells.heading, ru ? "Измеренный прогресс" : "Measured progress");
        rows.push(...cells.rows);
      }
      assert.deepEqual(rows, expected[locale]);
    }
    assert.equal(reports, 1);
    assert.equal(proofs, 1);
  } finally {
    await Promise.all([page.unroute(reportRoute, report), page.unroute(proofRoute, proof)]);
    await page.setViewportSize(viewport);
    await page.evaluate((size) => {
      document.documentElement.style.fontSize = size;
    }, original.fontSize);
    await language.selectOption(original.language);
    await refresh.click();
    await page.waitForFunction(
      ({ id, notice }) =>
        document.querySelector("#notice").textContent === notice &&
        document.querySelector("#command-results tbody td")?.textContent !== id,
      { id: commands[0].operationId, notice: original.notice },
      { timeout: 5000 },
    );
    await page.evaluate(({ x, y, focus }) => {
      if (focus) document.getElementById(focus)?.focus({ preventScroll: true });
      else document.activeElement?.blur();
      window.scrollTo({ left: x, top: y, behavior: "instant" });
    }, original);
    assert.equal(await page.locator("#restore-progress-help").count(), 0);
    assert.doesNotMatch(
      await page.locator("#command-results").innerText(),
      /Worker time|Время выполнения/,
    );
  }
}
