// Check the exact file:// workflow delivered for manual review. These steps
// never count as a human keyboard or assistive technology observation.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import fs from "node:fs/promises";
import { reviewTableDigest } from "./table-access.mjs";
import { assertRestoreScope } from "./restore-choice.mjs";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright";
import { makeReview } from "./review-sample.mjs";

const folder = process.env.OUTPOST_REVIEW_ROOT;
const binary = process.env.OUTPOST_BROWSER_BINARY;
assert(path.isAbsolute(folder) && path.isAbsolute(binary));
const { sample, manifest } = await makeReview(folder);
const verified = execFileSync(
  binary,
  ["-test.run=^TestManagementOfflineReviewPolicy$", "-test.v", "-test.timeout=15s"],
  { timeout: 20000, encoding: "utf8" },
);
assert(
  verified.includes("OUTPOST_REVIEW_POLICY_PASS " + manifest.documentSHA256) &&
    verified.includes("--- PASS: TestManagementOfflineReviewPolicy "),
);
const url = pathToFileURL(path.join(folder, "outpost-review.html")).href;
const browser = await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage"] });
let stage = "start";
try {
  const context = await browser.newContext({ locale: "en-US", serviceWorkers: "block" });
  let requests = 0;
  let errors = 0;
  await context.route(/^https?:/, (route) => {
    requests++;
    return route.abort();
  });
  const page = await context.newPage();
  page.on("pageerror", () => errors++);
  page.setDefaultTimeout(5000);
  const el = (id) => page.locator("#" + id);
  const contains = async (id, text) =>
    page.waitForFunction(
      ([id, text]) => document.getElementById(id)?.textContent.includes(text),
      [id, text],
    );
  const open = async (role) => {
    stage = role + " session";
    await page.goto(url + "?role=" + role);
    await contains("notice", "View loaded");
    await page.waitForSelector('#node option[value="' + sample.node + '"]', { state: "attached" });
    assert.equal(await el("sample-role").innerText(), role);
    await page.keyboard.press("Tab");
    assert.equal(await page.locator("a.skip:focus-visible").count(), 1);
    await page.keyboard.press("Enter");
    await page.locator("#main:focus").waitFor();
    stage = role + " scope";
    await el("nodes-more").press("Enter");
    await page.locator("#node:focus").waitFor();
    await el("node").selectOption(sample.node);
    await el("domain").selectOption(sample.domain);
    await contains("policy-state", "ACTIVE");
    await page.locator("#jobs tbody tr").first().waitFor();
  };
  await open("owner");
  stage = "restore";
  assert.equal(await el("sample-preset").inputValue(), sample.preset);
  assert.equal(await el("sample-version").inputValue(), sample.version);
  await el("kind").selectOption("restore");
  await page.locator("#generations tbody tr button").first().press("Enter");
  await el("preset").fill(sample.preset);
  await el("versions").fill(sample.version);
  await page.locator("#command-form button[type=submit]").press("Enter");
  await page.locator("#send-command:focus-visible").waitFor();
  await contains("command-summary", sample.version);
  await page.keyboard.press("Enter");
  await contains("sample-blocked", "Action disabled");
  await el("cancel-review").press("Enter");
  await page.locator("#kind:focus").waitFor();
  stage = "policy";
  await el("config-file").setInputFiles(path.join(folder, "review-policy.json"));
  await page.locator("#config-form button[type=submit]").press("Enter");
  await page.locator("#apply-config:focus-visible").waitFor();
  await contains("config-changes", manifest.documentSHA256);
  await el("sample-blocked").evaluate((e) => (e.textContent = ""));
  await page.keyboard.press("Enter");
  await contains("sample-blocked", "Action disabled");
  await page.locator("#apply-config:focus-visible").waitFor();
  stage = "policy pagination";
  const next = el("config-changes").getByRole("button", { name: "Next page", exact: true });
  await next.press("Enter");
  for (const locale of ["ru", "en"]) {
    await el("language").selectOption(locale);
    assert.equal(
      await page.locator('#config-changes .table-wrap[data-page="2 / 2"] tbody tr').count(),
      1,
    );
  }
  await el("sample-previews").click();
  assert.equal(await el("sample-count").innerText(), "1");
  stage = "audit";
  const entry = (seq) =>
    page.locator('#audit summary[aria-label="Details for audit entry ' + seq + '"]');
  await el("audit-refresh").press("Enter");
  await entry(17).waitFor();
  await el("audit-more").press("Enter");
  await entry(17).focus();
  await entry(18).waitFor();
  await page.locator("#audit-more").waitFor({ state: "hidden" });
  await el("sample-empty").check();
  await el("audit-refresh").press("Enter");
  await entry(17).waitFor();
  await el("audit-more").press("Enter");
  await entry(17).focus();
  await page.locator("#audit-refresh:focus").waitFor();
  assert.equal(await page.locator("#audit summary").count(), 0);
  for (const [mode, notice, state, blocked] of [
    ["stale", "View loaded", "STALE", false],
    ["offline", "Connection unavailable", "Last known view", true],
    ["delayed", "View loaded", "Current when retrieved", false],
    ["invalid", "Invalid input", "Last known view", true],
    ["forbidden", "Access denied", "No signed report", true],
    ["empty", "View loaded", "No signed report", false],
    ["ready", "View loaded", "Current when retrieved", false],
  ]) {
    stage = mode;
    await el("sample-mode").selectOption(mode);
    await el("refresh").press("Enter");
    if (mode === "delayed") {
      await contains("notice", "Loading");
      await page.evaluate(() =>
        window.scrollTo({ top: document.documentElement.scrollHeight, behavior: "instant" }),
      );
      assert(
        await el("refresh").evaluate(
          (btn) => btn.matches(":focus-visible") && btn.getBoundingClientRect().bottom <= 0,
        ),
      );
    }
    await contains("notice", notice);
    if (mode === "delayed")
      assert(
        await el("refresh").evaluate(
          (btn) => btn.matches(":focus-visible") && btn.getBoundingClientRect().bottom <= 0,
        ),
      );
    await contains("report-state", state);
    assert.equal(await el("kind").isDisabled(), blocked);
    if (mode === "forbidden" || mode === "empty")
      assert.equal(await page.locator("#generations tbody tr").count(), 0);
  }
  stage = "short viewport";
  await page.setViewportSize({ width: 320, height: 240 });
  await el("sample-mode").selectOption("offline");
  await el("refresh").focus();
  await el("refresh").evaluate((btn) =>
    btn.scrollIntoView({ block: "center", behavior: "instant" }),
  );
  await page.keyboard.press("Enter");
  await contains("notice", "Connection unavailable");
  assert(
    await el("refresh").evaluate((btn) => {
      const rect = btn.getBoundingClientRect();
      const label = document.getElementById("notice").getBoundingClientRect();
      return (
        btn.matches(":focus-visible") &&
        rect.bottom - label.top > innerHeight &&
        rect.top >= 7.5 &&
        rect.bottom <= innerHeight - 7.5
      );
    }),
  );
  await page.setViewportSize({ width: 1280, height: 900 });
  stage = "blocked writes";
  assert.deepEqual(
    await page.evaluate(
      async ({ tenant, node }) => {
        const base = "/api/v1/tenants/" + tenant + "/nodes/" + node;
        const wrong = JSON.stringify({
          operationId: "1".repeat(64),
          reason: "POLICY_CHANGE",
          document: btoa("{}"),
          expectedRevision: 1,
        });
        const rejected = await Promise.all([
          fetch(base + "/commands", { method: "POST", body: "{}" }),
          fetch(base + "/configuration", { method: "PUT", body: wrong }),
          fetch(base + "/configuration/preview?include=declared-upload-volume", {
            method: "POST",
            body: wrong,
          }),
        ]);
        return rejected.map((r) => r.status);
      },
      { tenant: sample.tenant, node: sample.node },
    ),
    [403, 403, 403],
  );
  await el("sample-previews").click();
  assert.equal(await el("sample-count").innerText(), "1");
  await open("viewer");
  assert(await el("kind").isDisabled());
  assert.equal(await page.locator('#kind option[value="resume"]').count(), 0);
  assert(!(await el("config-file").isVisible()) || (await el("config-file").isDisabled()));
  stage = "contrast tables";
  await Promise.all([
    page.waitForURL(url + "?role=owner&layout=tables"),
    el("sample-tables").press("Enter"),
  ]);
  await contains("notice", "View loaded");
  await page.locator("#jobs tbody tr").first().waitFor();
  assert.equal(await page.locator("#jobs tbody tr").count(), 50);
  assert(await el("sample-table-explanation").isVisible());
  assert(!(await el("sample-workflow").isVisible()));
  assert.equal(
    await page.evaluate(
      async ({ tenant, node, documentBase64 }) =>
        (
          await fetch(
            "/api/v1/tenants/" +
              tenant +
              "/nodes/" +
              node +
              "/configuration/preview?include=declared-upload-volume",
            {
              method: "POST",
              body: JSON.stringify({
                operationId: "1".repeat(64),
                reason: "POLICY_CHANGE",
                document: documentBase64,
                expectedRevision: 1,
              }),
            },
          )
        ).status,
      sample,
    ),
    403,
  );
  const directory = process.env.OUTPOST_REVIEW_COORDINATES;
  if (directory) assert(path.isAbsolute(directory));
  const results = {};
  for (const [locale, width] of [
    ["en", 1280],
    ["ru", 375],
  ]) {
    stage = "contrast table positions " + locale;
    await page.setViewportSize({ width, height: 900 });
    await el("language").selectOption(locale);
    const input = directory
      ? JSON.parse(await fs.readFile(path.join(directory, `review-${locale}.json`), "utf8"))
      : { cells: [] };
    const digest = await reviewTableDigest(page, locale, input.cells);
    if (directory) {
      assert.equal(digest, input.digest);
      results[locale] = { cells: input.cells.length, digest };
    }
  }
  stage = "return to owner";
  await Promise.all([page.waitForURL(url + "?role=owner"), el("sample-owner").press("Enter")]);
  await page.locator("#jobs tbody tr").first().waitFor();
  assert(await el("sample-workflow").isVisible());
  assert(!(await el("sample-table-explanation").isVisible()));
  // Use fresh workflow pages, separate from the fixed contrast-table layout.
  const workflows = {};
  const fixtureID = (number) => number.toString(16).padStart(64, "0");
  for (const locale of ["ru", "en"]) {
    stage = "workflow progress " + locale;
    const ru = locale === "ru";
    await page.setViewportSize({ width: ru ? 375 : 1280, height: 900 });
    if (!ru) await page.reload();
    const cells = page.locator("#jobs tbody tr").first().locator("td");
    await cells.first().waitFor();
    await el("language").selectOption(locale);
    const loaded = ru ? "Представление загружено" : "View loaded";
    const unavailable = ru ? "Связь недоступна" : "Connection unavailable";
    const lastKnown = ru ? "последнее известное состояние" : "Last known view";
    const sequenceLabel = ru ? "Номер отчёта" : "Report sequence";
    const progressLabel = ru
      ? "Байты · Части, подтверждённые этим воркером"
      : "Bytes · Parts confirmed by this worker";
    const progress = async (sequence, completed, offline) => {
      await contains("notice", offline ? unavailable : loaded);
      const state = await el("report-state").innerText();
      assert(state.includes(ru ? "Актуален на момент получения" : "Current when retrieved"));
      assert.equal(state.includes(lastKnown), offline);
      assert.equal(await el("kind").isDisabled(), offline);
      assert.equal(await cells.nth(0).textContent(), fixtureID(500));
      assert.equal(await cells.nth(2).textContent(), fixtureID(100));
      const measured = await cells.nth(4).textContent();
      assert.equal(measured, completed + " / 32 " + progressLabel);
      const age = await el("report-age").textContent();
      assert(age.includes(" · " + sequenceLabel + ": " + sequence + " · "));
      return {
        age,
        bytes: Number(measured.split(" ")[0]),
        observed: await cells.nth(5).textContent(),
      };
    };
    const initial = await progress(2, 8, false);
    await el("sample-mode").selectOption("offline");
    await el("refresh").press("Enter");
    const retained = await progress(2, 8, true);
    assert.deepEqual(retained, initial);
    assert.equal(await page.locator("#refresh:focus-visible").count(), 1);
    await el("sample-mode").selectOption("ready");
    await el("refresh").press("Enter");
    const resumed = await progress(3, 16, false);
    assert.notEqual(resumed.observed, initial.observed);
    assert.equal(await page.locator("#refresh:focus-visible").count(), 1);

    stage = "workflow generation focus " + locale;
    const selectGeneration = async (row, target) => {
      const name = (ru ? "Выбрать это поколение, строка " : "Use this generation, row ") + row;
      await el("generations").getByRole("button", { name, exact: true }).press("Enter");
      await page.locator("#" + target + ":focus-visible").waitFor();
      assert.equal(await el("generation").inputValue(), fixtureID(99 + row));
    };
    await el("kind").selectOption("restore");
    await selectGeneration(1, "generation");
    await el("kind").selectOption("pause");
    assert(await el("generation").isDisabled());
    await selectGeneration(2, "commands-title");
    assert.equal(await el("commands-title").innerText(), ru ? "Операции" : "Operations");
    await page.keyboard.press("Tab");
    await page.locator("#kind:focus-visible").waitFor();
    assert.equal(await el("kind").inputValue(), "pause");
    assert.equal(
      await page.locator('label[for="kind"] > span').innerText(),
      ru ? "Операция" : "Operation",
    );

    // Even the local emulation of the API must not receive a submission.
    const calls = await page.evaluateHandle(() => {
      const original = window.fetch;
      let count = 0;
      window.fetch = (...args) => {
        count++;
        return original(...args);
      };
      return () => {
        window.fetch = original;
        return count;
      };
    });
    const job = await cells.nth(0).textContent();
    for (const [kind, target, consequence] of [
      [
        "pause",
        "",
        ru ? "Приостановить работу домена на этой ноде." : "Pause this domain on this node.",
      ],
      ["pause", job, ru ? "Приостановить только это задание." : "Pause only this job."],
      [
        "resume",
        "",
        ru
          ? "Снять паузу с домена на этой ноде. Отдельно приостановленные задания останутся на паузе."
          : "Resume this domain on this node. Individually paused jobs stay paused.",
      ],
      [
        "resume",
        job,
        ru
          ? "Снять паузу только с этого задания. Если домен приостановлен, задание останется на паузе."
          : "Resume only this job. If the domain is paused, the job stays paused.",
      ],
    ]) {
      stage = "workflow " + kind + (target ? " job " : " domain ") + locale;
      await el("kind").selectOption(kind);
      await el("kind").press("Tab");
      await page.locator("#queue-job:focus-visible").waitFor();
      if (target) {
        assert.equal(await el("job").inputValue(), "");
        await page.keyboard.press("ArrowDown");
        assert.equal(await el("queue-job").inputValue(), target);
        assert.equal(await el("job").inputValue(), target);
        assert(await el("command-review").isHidden());
      }
      await page.keyboard.press("Tab");
      await page.locator("#job:focus-visible").waitFor();
      if (!target) await el("job").fill("");
      assert.equal(await el("job").inputValue(), target);
      await page.keyboard.press("Tab");
      await page.locator("#command-form button[type=submit]:focus-visible").waitFor();
      await page.keyboard.press("Enter");
      await page.locator('#send-command[aria-describedby="command-scope"]:focus-visible').waitFor();
      const scope = page.locator("#command-review #command-scope");
      assert.equal(await scope.locator("p").innerText(), consequence);
      const ids = [sample.node, sample.domain];
      const labels = ru ? ["Нода", "Домен"] : ["Node", "Domain"];
      if (target) {
        ids.push(target);
        labels.push(ru ? "Идентификатор задания" : "Job identifier");
      }
      assert.deepEqual(await scope.locator("dt").allTextContents(), labels);
      assert.deepEqual(await scope.locator("dd").allTextContents(), ids);
      const command = JSON.parse(await el("command-summary").textContent());
      for (const key of ["tenant", "node", "domain"]) assert.equal(command[key], sample[key]);
      assert.equal(command.kind, kind);
      assert.equal(command.job, target || undefined);
      assert(!("generation" in command));
      assert.equal(await el("sample-blocked").textContent(), "");
      await page.keyboard.press("Enter");
      await contains("sample-blocked", ru ? "Действие отключено" : "Action disabled");
      assert.equal(await page.locator("#operations tbody tr").count(), 0);
      await el("sample-blocked").evaluate((e) => (e.textContent = ""));
    }
    assert.equal(await calls.evaluate((stop) => stop()), 0);
    await calls.dispose();

    stage = "workflow restore review " + locale;
    await el("kind").selectOption("restore");
    assert(await el("queue-job").isHidden());
    assert(await el("command-review").isHidden());
    assert.equal(await el("command-scope").count(), 0);
    assert.equal(await el("restore-review-scope").count(), 0);
    assert.equal(await el("send-command").getAttribute("aria-describedby"), null);
    await selectGeneration(1, "generation");
    await el("preset").fill(sample.preset);
    await el("versions").fill(sample.version);
    await page.locator("#command-form button[type=submit]").press("Enter");
    await page.locator("#send-command:focus-visible").waitFor();
    const review = JSON.parse(await el("command-summary").textContent());
    for (const key of ["tenant", "node", "domain", "preset"])
      assert.equal(review[key], sample[key]);
    assert.equal(review.kind, "restore");
    assert(!("job" in review));
    await assertRestoreScope(page, locale, 1);
    assert.equal(review.generation, fixtureID(100));
    assert.deepEqual(review.versions, [sample.version]);
    await page.keyboard.press("Tab");
    await page.locator("#cancel-review:focus-visible").waitFor();
    await page.keyboard.press("Enter");
    await page.locator("#kind:focus-visible").waitFor();
    assert(await el("command-review").isHidden());
    assert.equal(await el("restore-review-scope").count(), 0);
    assert.equal(await el("send-command").getAttribute("aria-describedby"), null);
    assert.equal(await el("sample-blocked").textContent(), "");

    stage = "workflow audit details " + locale;
    await el("audit-refresh").press("Enter");
    const summary = page.locator("#audit summary");
    await summary.waitFor();
    assert.equal(
      await summary.getAttribute("aria-label"),
      ru ? "Подробности записи аудита 17" : "Details for audit entry 17",
    );
    await el("audit-more").press("Tab");
    await page.locator("#audit .table-wrap:focus-visible").waitFor();
    await page.keyboard.press("Tab");
    await page.locator("#audit summary:focus-visible").waitFor();
    await page.keyboard.press("Enter");
    const details = page.locator("#audit details[open] pre");
    await details.waitFor();
    const audit = JSON.parse(await details.textContent());
    assert.equal(audit.sequence, 17);
    for (const key of ["tenant", "domain", "actor"]) assert.equal(audit[key], sample[key]);
    assert.equal(audit.operationId, fixtureID(817));
    assert.equal(audit.action, "COMMAND_PAUSE");
    assert.equal(audit.state, "ADMITTED");
    await page.keyboard.press("Space");
    await details.waitFor({ state: "hidden" });
    workflows[locale] = {
      completedBytes: [initial.bytes, retained.bytes, resumed.bytes],
      auditEntry: audit.sequence,
    };
  }
  assert.equal(errors, 0);
  assert.equal(requests, 0);
  console.log(
    "OFFLINE_REVIEW_WORKFLOW_PASS",
    JSON.stringify({
      commit: manifest.commit,
      ...workflows,
      restoreReview: true,
      pauseTab: true,
      manualAcceptance: false,
      productAcceptance: false,
    }),
  );
  if (directory)
    console.log(
      "OFFLINE_REVIEW_TABLES_PASS",
      JSON.stringify({ commit: manifest.commit, ...results, manualAcceptance: false }),
    );
  console.log(
    "OFFLINE_REVIEW_PASS",
    JSON.stringify({
      commit: manifest.commit,
      source: manifest.source,
      policyVerified: true,
      previews: 1,
      requests,
      errors,
      reportModes: 7,
      blockedRequests: 3,
      roles: 2,
      auditEntries: 2,
      emptyAuditPage: true,
      manualAcceptance: false,
      productAcceptance: false,
    }),
  );
} catch (error) {
  console.error(
    "OFFLINE_REVIEW_FAILED",
    stage,
    error?.name === "TimeoutError" ? "timeout" : "assertion",
  );
  process.exitCode = 1;
} finally {
  await browser.close();
}
