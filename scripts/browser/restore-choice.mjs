import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const entries = [
  {
    file: "1" + sha256("choice-alpha").slice(1),
    version: "a".repeat(64),
    names: ["choice-alpha/пример <em>& Ω.txt", "choice-link/別名.txt"],
    kind: "file",
    size: 11,
  },
  {
    file: "2" + sha256("choice-beta").slice(1),
    version: "b".repeat(64),
    names: ["choice-beta/備份.txt"],
    kind: "file",
    size: 11,
  },
];

function recoveryList(generation, snapshotUnix) {
  const json = JSON.stringify({
    format: "outpost-recovery-list-1",
    generation,
    epoch: 1,
    sequence: 1,
    snapshotUnix,
    entries,
  });
  // Match encoding/json and the final LF emitted by the list exporter.
  return Buffer.from(json.replace(/[<>&]/g, (c) => "\\u00" + c.charCodeAt(0).toString(16)) + "\n");
}

export async function assertRestoreScope(page, locale, count) {
  const ru = locale === "ru";
  const scope = page.locator("#command-review #restore-review-scope");
  assert.equal(await page.locator("#command-scope").count(), 0);
  assert.equal(
    await page.locator("#send-command").getAttribute("aria-describedby"),
    "restore-review-scope",
  );
  assert(await scope.isVisible());
  const whole = ru
    ? "Восстановить всё поколение в этот профиль"
    : "Restore the whole generation to this preset";
  const selected = ru ? "Выбранные версии в этой команде" : "Selected versions in this command";
  assert.equal(await scope.innerText(), count === 0 ? whole : selected + " " + count);
}

// Each call owns a fresh owner context. Never admit a command to the shared fixture.
export async function checkRestoreChoice(page, meta, locale) {
  const ru = locale === "ru";
  const el = (id) => page.locator("#" + id);
  const review = page.locator("#command-form button[type=submit]");
  const generation = el("generation");
  const preset = el("preset");
  const versions = el("versions");
  const whole = el("restore-whole");
  const input = el("restore-list-input");
  const digest = el("restore-list-sha256");
  const open = el("restore-list-open");
  const status = el("restore-list-status");
  const choices = el("restore-list-choices");
  const search = el("restore-list-filter");
  const boxes = choices.getByRole("checkbox");
  const clear = el("restore-list-clear");
  const bytes = recoveryList(meta.generation, meta.observedUnix);
  const other = sha256("other generation");
  const wrongGeneration = recoveryList(other, meta.observedUnix);
  const privateValues = [
    "choice-alpha",
    "choice-link",
    "choice-beta",
    "choice-inventory",
    "outpost-recovery-list-1",
    sha256(bytes),
    sha256(wrongGeneration),
    ...entries.map((item) => item.file),
  ];
  const privateData = (text) => privateValues.some((value) => text.includes(value));
  const storage = () => page.evaluate(() => JSON.stringify(localStorage));
  // Revoking consent hides the review before the in-flight check finishes.
  const idle = () =>
    page.locator("#send-command:enabled").waitFor({ state: "attached", timeout: 5000 });
  const writes = [];
  let leaked = false;
  await page.route("**/*", (route) => {
    const req = route.request();
    const raw = JSON.stringify([req.url(), req.headers(), req.postData()]);
    leaked ||= privateData(raw);
    if (req.method() !== "GET") {
      writes.push(req);
      return route.abort("failed");
    }
    return leaked ? route.abort("blockedbyclient") : route.continue();
  });

  await el("language").selectOption(locale);
  const prepare = async () => {
    await el("kind").selectOption("restore");
    await generation.fill(meta.generation);
    await preset.fill(meta.preset);
    assert(await el("restore-picker").isVisible());
    assert.equal(await status.getAttribute("role"), "status");
    assert.equal(await input.getAttribute("type"), "file");
    assert.equal(await versions.inputValue(), "");
    assert(!(await whole.isChecked()));
  };
  const rejectEmpty = async (target) => {
    await review.press("Enter");
    assert(await target.evaluate((element) => element.matches(":focus-visible")));
    assert.equal(await el("notice").getAttribute("data-level"), "error");
    assert.equal(
      await el("notice").innerText(),
      ru
        ? "Выберите хотя бы одну версию или явно укажите всё поколение."
        : "Select at least one version or explicitly request the whole generation.",
    );
    assert(await el("command-review").isHidden());
    assert(!(await whole.isChecked()));
    assert.equal(writes.length, 0);
  };
  const filterList = async (query) => {
    await search.fill(query);
    await boxes.nth(1).waitFor({ state: "hidden", timeout: 5000 });
    assert.equal(await boxes.count(), 1);
  };
  const openList = async (buffer = bytes, hash = sha256(buffer), expected = "ready") => {
    await input.setInputFiles({
      name: "choice-inventory.json",
      mimeType: "application/json",
      buffer,
    });
    await digest.fill(hash);
    assert.notEqual(await status.getAttribute("data-state"), "invalid");
    await open.press("Enter");
    await page
      .locator('#restore-list-status[data-state="' + expected + '"]')
      .waitFor({ timeout: 5000 });
    const message = await status.innerText();
    if (expected === "invalid") {
      assert(message.includes(ru ? "Не удалось открыть список" : "Cannot use this list"));
      assert.equal(await boxes.count(), 0);
      assert.equal(await versions.inputValue(), "");
      assert(!privateData(await choices.textContent()));
      assert(await el("command-review").isHidden());
      return;
    }
    assert(message.includes(ru ? "Хеш списка и поколение" : "List matches the expected SHA-256"));
    assert.equal(await boxes.count(), entries.length);
    assert(await input.isDisabled());
    assert(await digest.isDisabled());
    assert(await whole.isDisabled());
    assert(await versions.evaluate((field) => field.readOnly));
    assert.equal(await versions.inputValue(), "");
    assert.equal(await choices.locator("em").count(), 0);
    for (const [i, entry] of entries.entries()) {
      const box = boxes.nth(i);
      assert.equal(await box.inputValue(), entry.version);
      assert(!(await box.isChecked()));
      const names = await box.evaluate((item) => item.labels[0].textContent);
      for (const name of entry.names) assert(names.includes(name));
    }
    assert(!privateData(await storage()));
  };
  const cleared = async () => {
    assert.equal(await choices.locator("input").count(), 0);
    assert(!privateData(await page.locator("body").textContent()));
    assert.equal(await input.inputValue(), "");
    assert.equal(await digest.inputValue(), "");
    assert.equal(await search.inputValue(), "");
    assert.equal(await versions.inputValue(), "");
    assert(!(await whole.isChecked()));
    assert(await el("command-review").isHidden());
  };
  await prepare();
  await rejectEmpty(whole);
  await page.keyboard.press("Space");
  assert(await whole.isChecked());
  await review.press("Enter");
  await page.locator("#send-command:focus-visible").waitFor();
  await assertRestoreScope(page, locale, 0);
  assert.equal(JSON.parse(await el("command-summary").textContent()).versions, undefined);
  const before = await storage();
  const sessionURL = meta.url + "/api/v1/session";
  const gate = Promise.withResolvers();
  await page.route(
    sessionURL,
    async (route) => {
      await gate.promise;
      return route.fallback();
    },
    { times: 1 },
  );
  let check;
  try {
    [check] = await Promise.all([
      page.waitForRequest(sessionURL, { timeout: 5000 }),
      page.keyboard.press("Enter"),
    ]);
    assert.equal(check.method(), "GET");
    assert(await el("send-command").isDisabled());
    await whole.press("Space");
    assert(!(await whole.isChecked()));
    assert(await el("command-review").isHidden());
    assert.equal(writes.length, 0);
  } finally {
    gate.resolve();
  }
  assert.equal((await check.response())?.status(), 200);
  await idle();
  assert.equal(writes.length, 0);
  assert.equal(await storage(), before);
  assert.equal(await page.locator("#operations tbody tr").count(), 0);

  await whole.press("Space");
  await review.press("Enter");
  await page.locator("#send-command:focus-visible").waitFor();
  await assertRestoreScope(page, locale, 0);
  await versions.fill(entries[0].version);
  assert(await el("command-review").isHidden());
  assert(!(await whole.isChecked()));
  assert(await whole.isDisabled());
  assert(await open.isDisabled());
  // Silently truncating this input would turn it into a valid 256-version restore.
  const tooMany = Array.from({ length: 257 }, (_, i) =>
    (i + 1).toString(16).padStart(64, "0"),
  ).join("\n");
  await versions.fill(tooMany);
  assert.equal(await versions.inputValue(), tooMany);
  await review.press("Enter");
  await page
    .locator('#notice[data-level="error"]')
    .filter({
      hasText: ru ? "Некорректный ввод" : "Invalid input",
    })
    .waitFor({ timeout: 5000 });
  assert(await el("command-review").isHidden());
  assert(!(await whole.isChecked()));
  assert.equal(writes.length, 0);
  assert.equal(await storage(), before);
  await versions.clear();
  await whole.press("Space");
  assert(await whole.isChecked());
  await preset.fill(sha256("other preset"));
  assert(!(await whole.isChecked()));
  await preset.fill(meta.preset);
  await whole.press("Space");
  assert(await whole.isChecked());
  await generation.fill(other);
  assert(!(await whole.isChecked()));
  await generation.fill(meta.generation);

  // A refresh can replace the policy without changing the domain selection.
  await whole.press("Space");
  assert(await whole.isChecked());
  const newDigest = sha256("new binding");
  let previousDigest;
  await page.route(
    "**/domains/**/policy",
    async (route) => {
      const response = await route.fetch();
      const policy = await response.json();
      previousDigest = policy.configurationDigest;
      policy.configurationRevision++;
      policy.configurationDigest = newDigest;
      await route.fulfill({ response, json: policy });
    },
    { times: 1 },
  );
  const refreshPolicy = async (value) => {
    await el("refresh").press("Enter");
    await el("policy-details").filter({ hasText: value }).waitFor({ timeout: 5000 });
    await page.locator("#command-fields:enabled").waitFor({ timeout: 5000 });
    await cleared();
  };
  await refreshPolicy(newDigest);
  assert.match(previousDigest, /^[a-f0-9]{64}$/);
  await versions.fill(entries[0].version);
  await refreshPolicy(previousDigest);
  assert.equal(writes.length, 0);
  assert.equal(await storage(), before);

  // Reject both an altered digest and a genuine digest for the wrong generation.
  await openList(bytes, sha256(bytes.subarray(0, -1)), "invalid");
  await openList(wrongGeneration, sha256(wrongGeneration), "invalid");
  await openList();
  await rejectEmpty(boxes.first());
  await page.keyboard.press("Space");
  assert.equal(await versions.inputValue(), entries[0].version);
  await page.keyboard.press("Tab");
  assert(await boxes.nth(1).evaluate((box) => box.matches(":focus-visible")));
  await page.keyboard.press("Space");
  assert.equal(await versions.inputValue(), entries.map((item) => item.version).join("\n"));
  await boxes.first().press("Space");
  await boxes.nth(1).press("Space");
  assert.equal(await versions.inputValue(), "");
  assert(await whole.isDisabled());
  await rejectEmpty(boxes.first());
  await boxes.first().press("Space");
  await review.press("Enter");
  await page.locator("#send-command:focus-visible").waitFor();
  await assertRestoreScope(page, locale, 1);
  await clear.press("Enter");
  await cleared();
  assert(await versions.isEditable());
  assert(await whole.isEnabled());

  await openList();
  await boxes.first().press("Space");
  await filterList("choice-link");
  assert(await boxes.first().isChecked());
  await generation.fill(other);
  await cleared();
  await generation.fill(meta.generation);
  await whole.press("Space");
  assert(await whole.isChecked());
  await el("domain").selectOption(meta.otherDomain);
  await cleared();
  await el("report-state")
    .filter({ hasText: ru ? "Подписанного отчёта" : "No signed report" })
    .waitFor();
  await el("domain").selectOption(meta.domain);
  await el("report-state")
    .filter({ hasText: ru ? "Устарел" : "STALE" })
    .waitFor();
  await prepare();

  await openList();
  await boxes.nth(1).press("Space");
  assert.equal(await versions.inputValue(), entries[1].version);
  await filterList("choice-alpha");
  assert(!(await boxes.first().isChecked()));
  assert.equal(await versions.inputValue(), entries[1].version);
  await review.press("Enter");
  await page.locator("#send-command:focus-visible").waitFor();
  await assertRestoreScope(page, locale, 1);
  const raw = await el("command-summary").textContent();
  assert(!privateData(raw));
  const summary = JSON.parse(raw);
  assert.equal(summary.node, meta.node);
  assert.deepEqual(summary.versions, [entries[1].version]);
  assert.equal(writes.length, 0);
  await page.keyboard.press("Enter");
  await el("notice")
    .filter({ hasText: ru ? "Ответ недоступен" : "Reply unavailable" })
    .waitFor();
  assert.equal(writes.length, 1);
  const [request] = writes;
  assert.equal(request.method(), "POST");
  assert.equal(
    request.url(),
    meta.url + "/api/v1/tenants/" + meta.tenant + "/nodes/" + meta.node + "/commands",
  );
  const body = request.postDataJSON();
  assert.deepEqual(Object.keys(body).sort(), [
    "authority",
    "domain",
    "expectedConfigurationRevision",
    "expiresUnix",
    "generation",
    "kind",
    "operationId",
    "preset",
    "reason",
    "tenant",
    "versions",
  ]);
  assert.equal(body.kind, "restore");
  assert.equal(body.operationId, summary.operationId);
  for (const key of ["tenant", "domain", "generation", "preset"])
    assert.equal(body[key], meta[key]);
  assert.deepEqual(body.versions, [entries[1].version]);
  const saved = await storage();
  assert(!privateData(saved));
  const journals = Object.entries(JSON.parse(saved)).filter(([key]) =>
    key.startsWith("outpost-operations-2-"),
  );
  assert.equal(journals.length, 1);
  const { records } = JSON.parse(journals[0][1]);
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].body, body);

  await idle();
  const row = page.locator("#operations tbody tr").filter({ hasText: body.operationId });
  const retry = row.locator("details.restore-retry");
  const action = retry.locator("button");
  const disclosure = retry.locator("summary");
  const scope = retry.locator("[data-restore-scope]");
  const retryName = ru ? "Повторить тот же запрос, строка 1" : "Retry same request, row 1";
  assert.equal(await retry.count(), 1);
  assert(!(await retry.evaluate((details) => details.open)));
  assert.equal(await row.getByRole("button", { name: retryName, exact: true }).count(), 0);
  assert.equal(
    await disclosure.innerText(),
    ru
      ? "Проверить исходный запрос на восстановление перед повтором"
      : "Check the original restore request before retrying",
  );
  await disclosure.press("Enter");
  assert(await retry.evaluate((details) => details.open));
  assert(!privateData(await retry.textContent()));
  assert(await scope.isVisible());
  const describedBy = await action.getAttribute("aria-describedby");
  assert(describedBy);
  assert.equal(await scope.getAttribute("id"), describedBy);
  assert.equal(
    await scope.innerText(),
    ru ? "Выбранные версии в этой команде 1" : "Selected versions in this command 1",
  );
  assert.deepEqual(JSON.parse(await retry.locator("pre").innerText()), {
    node: meta.node,
    domain: body.domain,
    generation: body.generation,
    preset: body.preset,
    expectedConfigurationRevision: body.expectedConfigurationRevision,
    versions: body.versions,
  });
  assert.equal(await row.getByRole("button", { name: retryName, exact: true }).count(), 1);
  await page.keyboard.press("Tab");
  // A scrollable summary is itself a keyboard stop in some browsers.
  if (await retry.locator("pre:focus-visible").count()) {
    assert(
      await retry
        .locator("pre")
        .evaluate((n) => n.scrollHeight > n.clientHeight || n.scrollWidth > n.clientWidth),
    );
    await page.keyboard.press("Tab");
  }
  assert(await action.evaluate((button) => button.matches(":focus-visible")));
  assert.equal(writes.length, 1);
  const [replay] = await Promise.all([
    page.waitForRequest(request.url(), { timeout: 5000 }),
    page.keyboard.press("Enter"),
  ]);
  await idle();
  assert.equal(writes.length, 2);
  assert.equal(writes[1], replay);
  assert.equal(replay.method(), "POST");
  assert.equal(replay.postData(), request.postData());
  assert.equal(await storage(), saved);

  await el("domain").selectOption(meta.otherDomain);
  await cleared();
  assert.equal(leaked, false);
  assert.equal(writes.length, 2);
}
