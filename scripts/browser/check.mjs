import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chromium } from "playwright";
import AxeBuilder from "@axe-core/playwright";
import { observeSessionReply } from "./session-observation.mjs";
import { checkPeerDiscovery } from "./peer-observation.mjs";
import { checkCommandProgress } from "./command-progress.mjs";
import { assertRestoreScope, checkRestoreChoice } from "./restore-choice.mjs";
import { checkOwnerRetention } from "./retention-owner.mjs";
import { checkMaintenanceForm } from "./maintenance-form.mjs";
import { checkMaintenanceJournal } from "./maintenance-journal.mjs";
import { checkCellPaint } from "./cell-paint.mjs";
import { checkPaintedContrast } from "./painted-contrast.mjs";
import { checkJobTableAccess, checkWorkerResultRead, reviewTableDigest } from "./table-access.mjs";

const binary = process.env.OUTPOST_BROWSER_BINARY;
const root = process.env.OUTPOST_BROWSER_ROOT;
assert(binary && root && path.isAbsolute(binary) && path.isAbsolute(root));
await fs.mkdir(root, { recursive: false, mode: 0o700 });
const fixture = path.join(root, "fixture");
const log = await fs.open(path.join(root, "fixture.log"), "wx", 0o600);
const child = spawn(
  binary,
  ["-test.run=^TestManagementBrowserFixture$", "-test.v", "-test.timeout=370s"],
  { env: { ...process.env, OUTPOST_BROWSER_FIXTURE: fixture }, stdio: ["ignore", log.fd, log.fd] },
);
let spawnError;
const exited = new Promise((resolve) => {
  child.once("exit", (code, signal) => resolve({ code, signal }));
  child.once("error", (error) => {
    spawnError = error;
    resolve({ code: null, signal: null, error: error.code });
  });
});
const cases = [];
const focusContrast = [];
const tableAccess = {};
const resultRead = {};
let browser;
let browserVersion;
let persistentBrowser;
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function ready() {
  for (let i = 0; i < 150; i++) {
    if (spawnError) throw spawnError;
    if (child.exitCode !== null)
      throw new Error(`fixture exited ${child.exitCode}; inspect fixture.log`);
    try {
      return JSON.parse(await fs.readFile(path.join(fixture, "ready.json"), "utf8"));
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
    }
    await delay(100);
  }
  throw new Error("fixture startup deadline");
}
async function contains(page, selector, value) {
  await page.waitForFunction(
    ({ selector, value }) => document.querySelector(selector)?.textContent.includes(value),
    { selector, value },
    { timeout: 10000 },
  );
}
const unavailableError = { format: "outpost-management-error-1", code: "UNAVAILABLE" };
const unconfirmed404 = [
  {},
  { code: unavailableError.code },
  { ...unavailableError, format: "other" },
  { ...unavailableError, code: "" },
  { ...unavailableError, code: "UNKNOWN" },
].map((json) => ({ status: 404, json }));
async function checkUnavailableLookup(view, url, button, reply) {
  await view.route(url, (route) => route.fulfill(reply), { times: 1 });
  const actual = await readReply(view, url, "GET", reply.status, () => button.press("Enter"));
  assert.deepEqual(actual, reply.json);
  await contains(view, '#notice[data-level="error"]', "Requested data is unavailable");
}
async function checkConfigAccess(view, disabled) {
  // A fieldset disables its descendant controls even if they have no
  // disabled attribute of their own. Check both levels in the live DOM.
  const fields = view.locator("#config-fields");
  assert.equal(await fields.evaluate((group) => group.disabled), disabled);
  const items = fields.locator("input, select, button");
  assert.equal(await items.count(), 5);
  for (const selector of [
    "#retained-route",
    "#config-file",
    "#peer-catalog",
    "#peer-operation",
    "button[type=submit]",
  ]) {
    const control = fields.locator(selector);
    assert.equal(await control.evaluate((item) => item.matches(":disabled")), disabled);
    assert.equal(await control.isDisabled(), disabled);
  }
}

async function checkQueueUnavailable(view) {
  const selector = view.locator("#queue-job");
  assert(await selector.isHidden());
  assert(await selector.isDisabled());
}

// The service fixture intentionally starts stale. Project freshness separately
// from role and policy, keeping the server's original tasks and their order.
async function projectQueueReport(view, revisionOffset = 0) {
  await view.route(
    "**/domains/**/report",
    async (route) => {
      const response = await route.fetch();
      const report = await response.json();
      report.state = "CURRENT";
      report.configurationRevision += revisionOffset;
      await route.fulfill({ response, json: report });
    },
    { times: 1 },
  );
}

async function checkQueueSelection(view, role, meta) {
  const kind = view.locator("#kind");
  const job = view.locator("#job");
  const key = (name) => view.keyboard.press(name);
  const focus = (id) => view.locator("#" + id + ":focus-visible").waitFor();
  const refresh = async (offset) => {
    await projectQueueReport(view, offset);
    // Observe both replies before the page consumes the no-store streams.
    // Nest the observers so each restores the previous fetch in reverse order.
    // The only trigger is the keyboard refresh, including on the stale path.
    const domain = `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/domains/${meta.domain}`;
    let policy;
    const body = await readReply(view, domain + "/report", "GET", 200, async () => {
      policy = await readReply(view, domain + "/policy", "GET", 200, () =>
        view.locator("#refresh").press("Enter"),
      );
    });
    for (const data of [policy, body]) {
      assert.equal(data.node, meta.node);
      assert.equal(data.domain, meta.domain);
      assert.equal(data.tenant, meta.tenant);
    }
    assert.equal(body.state, "CURRENT");
    assert.equal(body.configurationRevision, policy.configurationRevision + offset);
    await contains(view, "#notice", "View loaded");
    await contains(view, "#report-state", "Current when retrieved");
    return body.jobs;
  };
  await view.locator("#language").selectOption("en");
  await checkQueueUnavailable(view);
  if (role === "operator") {
    await kind.selectOption("pause");
    await refresh(1);
    await checkQueueUnavailable(view);
  }
  const jobs = await refresh(0);
  assert.equal(jobs.length, 61);
  const ids = jobs.map((item) => item.operationId);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) assert.match(id, /^[0-9a-f]{64}$/);
  for (const locale of ["en", "ru"]) {
    const ru = locale === "ru";
    await view.locator("#language").selectOption(locale);
    if (role === "recovery") {
      assert.equal(await kind.inputValue(), "restore");
      await checkQueueUnavailable(view);
      continue;
    }
    const choice = view.getByRole("combobox", {
      name: ru ? "Задание из очереди" : "Job from queue",
      exact: true,
    });
    const options = () =>
      choice.locator("option").evaluateAll((items) => items.map((o) => o.value));
    const review = async (action, id) => {
      await focus("job");
      assert(await job.isEditable());
      await key("Tab");
      assert(
        await view
          .locator("#command-form button[type=submit]")
          .evaluate((b) => b.matches(":focus-visible")),
      );
      await key("Enter");
      await focus("send-command");
      const summary = JSON.parse(await view.locator("#command-summary").innerText());
      assert.equal(summary.kind, action);
      assert.equal(summary.job, id);
    };
    await kind.selectOption("retry");
    await job.clear();
    await kind.press("Tab");
    await focus("queue-job");
    assert.deepEqual(await options(), ["", ids[1]]);
    assert.equal(
      await choice.locator("option").nth(1).textContent(),
      `2 · ${ru ? "Выгрузка · Заблокировано" : "Upload · BLOCKED"} · ${ids[1]}`,
    );
    await key("ArrowDown");
    await focus("queue-job");
    assert.equal(await job.inputValue(), ids[1]);
    await key("Tab");
    await review("retry", ids[1]);
    await kind.selectOption("pause");
    assert(await view.locator("#command-review").isHidden());
    assert.deepEqual(await options(), ["", ...ids.slice(1)]);
    assert.equal(await choice.inputValue(), ids[1]);
    await kind.press("Tab");
    await focus("queue-job");
    await key("Tab");
    await review("pause", ids[1]);

    // Paging must not add a focus stop per row or renumber the queue.
    const table = view.locator("#jobs");
    await table
      .getByRole("button", { name: ru ? "Следующая страница" : "Next page", exact: true })
      .press("Enter");
    await table.locator(".table-wrap:focus-visible").waitFor();
    await key("Tab");
    assert(
      await table
        .getByRole("button", { name: ru ? "Предыдущая страница" : "Previous page", exact: true })
        .evaluate((b) => b.matches(":focus-visible")),
    );
    assert.equal(await table.locator("tbody tr").last().locator("td").first().innerText(), ids[60]);
    await kind.press("Tab");
    await focus("queue-job");
    await key("End");
    await focus("queue-job");
    assert.equal(await job.inputValue(), ids[60]);
    assert.equal(await kind.inputValue(), "pause");
    assert(await view.locator("#command-review").isHidden());
    assert.equal(await table.locator("tbody tr").count(), 11);
    assert.equal(
      await choice.locator("option").last().textContent(),
      `61 · ${ru ? "Обмен между нодами · В очереди" : "Peer transfer · QUEUED"} · ${ids[60]}`,
    );
    await key("Tab");
    await review("pause", ids[60]);
    await choice.press("Home");
    assert.equal(await choice.inputValue(), "");
    assert.equal(await job.inputValue(), ids[60]);
    await key("Tab");
    await focus("job");
    await job.fill(ids[2].slice(0, 63));
    assert.equal(await choice.inputValue(), "");
    assert(await view.locator("#command-review").isHidden());
    await job.fill(ids[2]);
    assert.equal(await choice.inputValue(), ids[2]);
    await kind.selectOption("resume");
    assert.equal(await choice.inputValue(), ids[2]);
    await kind.selectOption("scrub");
    await checkQueueUnavailable(view);
  }
}

async function checkRestoreControl(view, meta, domainURL, role) {
  const ru = role === "operator";
  const principal = await readStartupSession(view, meta.url);
  assert.deepEqual(principal.roles, [role]);
  const kind = view.locator("#kind");
  const pick = view.locator("#restore-control");
  const send = view.locator("#send-command");
  const review = view.locator("#command-form button[type=submit]");
  const reportURL = domainURL + "/report";
  const commandURL =
    meta.url + "/api/v1/tenants/" + meta.tenant + "/nodes/" + meta.node + "/commands";
  const sent = [];
  await view.route("**/commands", (route) => {
    sent.push(route.request());
    return route.abort("failed");
  });
  const noControl = async () => {
    assert(await pick.isHidden());
    assert(await pick.isDisabled());
    assert.equal(await pick.locator("option").count(), 0);
    assert.equal(await kind.locator('option[value$="Restore"]').count(), 0);
    assert(await view.locator("#command-review").isHidden());
  };
  await view.locator("#node").selectOption(meta.node);
  if (role === "owner") await view.locator("#domain").selectOption(meta.domain);
  await contains(view, "#report-state", "STALE");
  await noControl();
  if (ru) await view.locator("#language").selectOption("ru");
  // Keep the installed v6 report and receipt registry untouched. Project a
  // newer v8 view with the fixture's policy revision, audit and job list.
  const controls = ["AVAILABLE", "PAUSED", "PAUSING", "LOCKED"].map((restoreControl, i) => ({
    operationId: String(i + 1).repeat(64),
    envelopeDigest: String(i + 5).repeat(64),
    generation: meta.generation,
    kind: "restore",
    restoreControl,
    phase: i === 1 ? "QUEUED" : "RUNNING",
    startedUnix: meta.observedUnix,
    finishedUnix: 0,
    attempts: i === 1 ? 0 : 1,
    ...(i === 1 ? {} : { cleanupPending: true }),
    nextAttemptMillis: 0,
    verifiedUnix: 0,
    verifiedObjects: 0,
    totalObjects: 0,
  }));
  let report;
  let reply;
  await view.route(reportURL, async (route) => {
    if (!report) {
      const base = await (await route.fetch()).json();
      report = {
        ...base,
        format: "outpost-management-report-view-8",
        sequence: base.sequence + 1,
        documentDigest: "a".repeat(64),
        observedUnix: Math.floor(Date.now() / 1000),
        state: "CURRENT",
        commands: controls,
        ...(ru ? { peerDiscoveryState: "UNAVAILABLE" } : {}),
      };
    }
    return route.fulfill(reply ?? { json: report });
  });
  const refresh = async () => {
    await Promise.all([view.waitForResponse(reportURL), view.locator("#refresh").press("Enter")]);
    await contains(view, "#notice", ru ? "Представление загружено" : "View loaded");
  };
  await refresh();
  await contains(
    view,
    "#command-results",
    ru ? "Попытка останавливается" : "Stopping this attempt",
  );
  await contains(
    view,
    "#command-results",
    ru ? "Решение о публикации принято" : "Publication decision recorded",
  );
  if (role === "recovery") {
    await noControl();
    assert.equal(sent.length, 0);
    return;
  }
  await kind.selectOption("pause");
  await view.locator("#job").fill(report.jobs[1].operationId);
  const choose = async (action, row) => {
    await kind.selectOption(action + "Restore");
    await kind.press("Tab");
    assert(await pick.evaluate((item) => item.matches(":focus-visible") && item.required));
    assert(await view.locator("#job").isDisabled());
    await checkQueueUnavailable(view);
    assert.deepEqual(await pick.locator("option").evaluateAll((opts) => opts.map((o) => o.value)), [
      "",
      row.operationId,
    ]);
    await review.press("Enter");
    assert(await view.locator("#command-review").isHidden());
    assert(await pick.evaluate((item) => item.validity.valueMissing));
    await pick.press("ArrowDown");
    await review.press("Enter");
    await send.waitFor({ state: "visible" });
    assert.equal(await send.getAttribute("aria-describedby"), "command-scope");
    assert.deepEqual(await view.locator("#command-scope dd").allTextContents(), [
      meta.node,
      meta.domain,
      row.operationId,
      row.envelopeDigest,
    ]);
    const body = JSON.parse(await view.locator("#command-summary").innerText());
    assert.equal(body.kind, action);
    assert.equal(body.restoreOperationId, row.operationId);
    assert.equal(body.restoreEnvelopeDigest, row.envelopeDigest);
    assert.equal(body.expectedConfigurationRevision, report.configurationRevision);
    assert.equal(body.job, undefined);
    assert.match(body.operationId, /^[0-9a-f]{64}$/);
    assert.notEqual(body.operationId, row.operationId);
    return body.operationId;
  };
  const action = ru ? "resume" : "pause";
  const row = controls[ru ? 1 : 0];
  await choose(action, row);
  // A changed envelope or a response older than the reviewed report must
  // invalidate even a still eligible operation before local admission.
  reply = {
    json: ru
      ? { ...report, sequence: report.sequence - 1 }
      : {
          ...report,
          sequence: report.sequence + 1,
          documentDigest: "b".repeat(64),
          commands: controls.map((c) => (c === row ? { ...c, envelopeDigest: "f".repeat(64) } : c)),
        },
  };
  await send.press("Enter");
  await contains(
    view,
    "#notice",
    ru ? "Выбор восстановления устарел" : "The restore selection is no longer current",
  );
  await noControl();
  assert.equal(await view.locator("#operations tbody tr").count(), 0);
  assert.equal(sent.length, 0);
  report = { ...report, sequence: report.sequence + 2, documentDigest: "c".repeat(64) };
  reply = null;
  await refresh();
  const operation = await choose(action, row);
  await send.press("Enter");
  await contains(view, "#notice", ru ? "Ответ недоступен" : "Reply unavailable");
  assert.equal(sent.length, 1);
  const request = sent[0];
  assert.equal(request.url(), commandURL);
  assert.equal(request.method(), "POST");
  assert.equal(request.headers()["x-outpost-request"], "1");
  assert.equal(request.headers()["content-type"], "application/json");
  const body = request.postDataJSON();
  assert.deepEqual(Object.keys(body).sort(), [
    "authority",
    "domain",
    "expectedConfigurationRevision",
    "expiresUnix",
    "kind",
    "operationId",
    "reason",
    "restoreEnvelopeDigest",
    "restoreOperationId",
    "tenant",
  ]);
  assert.equal(body.tenant, meta.tenant);
  assert.equal(body.domain, meta.domain);
  assert.equal(body.kind, action);
  assert.equal(body.operationId, operation);
  assert.equal(body.restoreOperationId, row.operationId);
  assert.equal(body.restoreEnvelopeDigest, row.envelopeDigest);
  assert.equal(body.expectedConfigurationRevision, report.configurationRevision);
  const receiptURL = meta.url + "/api/v1/tenants/" + meta.tenant + "/operations/" + operation;
  await view.route(receiptURL, (route) =>
    route.fulfill({
      json: {
        format: "outpost-management-receipt-1",
        operationId: operation,
        state: "COMPLETE",
        requestDigest: "f".repeat(64),
        observedUnix: report.observedUnix,
        resultDigest: "e".repeat(64),
      },
    }),
  );
  const refreshReceipt = view.locator("#operations").getByRole("button", {
    name: ru ? /^Обновить квитанцию/ : /^Refresh receipt/,
  });
  await Promise.all([view.waitForResponse(receiptURL), refreshReceipt.press("Enter")]);
  await contains(view, "#notice", ru ? "Состояние изменилось" : "State changed");
  assert.doesNotMatch(await view.locator("#receipt-result").innerText(), /f{64}/);
  const retry = view.locator("#operations details.control-retry");
  await retry.locator("summary").press("Enter");
  assert.deepEqual(await retry.locator("dd").allTextContents(), [
    meta.node,
    meta.domain,
    row.operationId,
    row.envelopeDigest,
  ]);
  await Promise.all([view.waitForRequest(commandURL), retry.locator("button").press("Enter")]);
  await view.waitForFunction(() => !document.querySelector("#send-command").disabled);
  assert.equal(sent.length, 2);
  assert.equal(sent[1].postData(), request.postData());
  const exhausted = {
    ...row,
    phase: "FAILED",
    attempts: 4,
    errorCode: "RESTORE_ATTEMPTS_EXHAUSTED",
    finishedUnix: report.observedUnix,
    operationId: "9".repeat(64),
    envelopeDigest: "a".repeat(64),
  };
  delete exhausted.restoreControl;
  delete exhausted.cleanupPending;
  reply = { json: { ...report, commands: [...controls, exhausted] } };
  await refresh();
  await contains(
    view,
    "#command-results",
    ru ? "Все три попытки копирования" : "All three staging attempts",
  );
  reply = ru ? { json: { ...report, state: "STALE" } } : { status: 404, json: unavailableError };
  await refresh();
  await noControl();
  assert.equal(await retry.count(), 0);
  assert.equal(await view.locator("#command-summary").textContent(), "");
  reply = {
    json: {
      ...report,
      commands: controls.map((c) => (c === row ? { ...c, envelopeDigest: "" } : c)),
    },
  };
  await view.locator("#refresh").press("Enter");
  await contains(view, "#notice", ru ? "Некорректный ввод" : "Invalid input");
  await noControl();
  if (!ru) {
    await view.locator("#domain").selectOption(meta.otherDomain);
    await noControl();
    assert.equal(await retry.count(), 0);
  }
  assert.equal(sent.length, 2);
}

async function selectScope(page, meta) {
  await page.waitForSelector(`#node option[value="${meta.node}"]`, { state: "attached" });
  await page.locator("#node").selectOption(meta.node);
  await page.locator("#domain").selectOption(meta.domain);
  await contains(page, "#policy-state", "ACTIVE");
  await contains(page, "#report-state", "STALE");
}
async function checkRestoreHolder(view, meta) {
  // Use the fixture's real owner session. The isolated API projections model
  // two holders with different policies. No worker or destination is invoked.
  const { tenant, domain, generation } = meta;
  const issued = Math.floor(Date.now() / 1000);
  const expiresUnix = issued + 600;
  const sessionURL = meta.url + "/api/v1/session";
  const nodes = meta.url + "/api/v1/tenants/" + tenant + "/nodes";
  const other = "a".repeat(64),
    untrusted = "b".repeat(64);
  const offered = [meta.node, other];
  const holders = [...offered, untrusted];
  const cloud = meta.cloudTarget;
  const entries = holders.map((id, i) => ({ id, class: i < 2 ? "trusted" : "untrusted" }));
  const items = entries.map(({ id, class: kind }, i) => ({
    class: kind,
    target: id,
    observer: id,
    observedUnix: issued - i,
    reportDigest: String(i + 1).repeat(64),
    state: kind === "trusted" ? "COMPLETE" : "REPORTED_COMPLETE",
    ...(i === 1
      ? { verification: "DECRYPTED", verifiedUnix: issued - 3 }
      : { verification: "NONE" }),
  }));
  items.push({
    ...items[0],
    class: "external",
    target: cloud,
    verification: "CIPHERTEXT",
    verifiedUnix: issued - 5,
    expiresUnix,
  });
  const data = offered.map((node, i) => {
    const binding = {
      tenant,
      node,
      domain,
      repository: "f".repeat(64),
      writerEpoch: 2,
      configurationRevision: 7 + i,
      configurationDigest: (i ? "d" : "c").repeat(64),
    };
    const url = nodes + "/" + node + "/domains/" + domain;
    return {
      url,
      coverageURL: url + "/generations/" + generation + "/coverage",
      policy: {
        ...binding,
        format: "outpost-management-domain-policy-1",
        configurationState: "ACTIVE",
        transferState: "ACTIVE",
        expiresUnix,
        offlineUntilUnix: expiresUnix,
        capabilities: [
          { kinds: ["restore"], expiresUnix, authority: Buffer.from(node).toString("base64") },
        ],
        nodes: entries,
        sources: [],
        targets: [{ id: cloud, kind: "s3", maxObjectBytes: 4194304 }],
        placement: {
          domain,
          holders,
          transit: [],
          targets: [cloud],
          allowedClasses: ["trusted", "untrusted"],
          edges: [],
          cloudEdges: [{ node: meta.node, target: cloud }],
        },
      },
      report: {
        format: "outpost-management-report-view-5",
        tenant,
        node,
        domain,
        sequence: 17,
        configurationRevision: binding.configurationRevision,
        state: "CURRENT",
        documentDigest: items[i].reportDigest,
        observedUnix: items[i].observedUnix,
        inventoryState: "OBSERVED",
        externalState: "OBSERVED",
        jobs: [],
        generations: [
          {
            target: node,
            generation,
            sequence: 4,
            status: "COMPLETE",
            verification: items[i].verification,
            verifiedUnix: items[i].verifiedUnix ?? 0,
            restoreVerifiedUnix: 0,
            createdUnix: issued - 30,
            objects: 9,
            pinned: false,
          },
        ],
      },
      coverage: {
        ...binding,
        format: "outpost-management-generation-coverage-1",
        generation,
        confirmed: 3,
        assigned: 4,
        registryRevision: 20,
        evaluatedUnix: issued,
        items,
      },
    };
  });
  const writes = [],
    reads = [];
  view.on("request", (request) => {
    if (request.method() !== "GET") writes.push(request.method());
  });
  await view.route("**/api/v1/**", (route) => {
    const request = route.request(),
      url = request.url();
    if (request.method() !== "GET") return route.abort("blockedbyclient");
    if (url.endsWith("/report-pull")) return route.fulfill({ status: 404, json: unavailableError });
    reads.push(url);
    if (url === sessionURL) return route.continue();
    if (url === nodes + "?limit=32")
      return route.fulfill({
        json: {
          format: "outpost-management-nodes-1",
          revision: 20,
          items: offered.map((node) => ({
            node,
            tenant,
            domains: [meta.otherDomain, domain],
            class: "trusted",
            revoked: false,
          })),
        },
      });
    for (const entry of data) {
      if (url === entry.coverageURL) return route.fulfill({ json: entry.coverage });
      if (url === entry.url + "/report") return route.fulfill({ json: entry.report });
      if (url === entry.url + "/policy") return route.fulfill({ json: entry.policy });
    }
    return route.abort("blockedbyclient");
  });
  const principal = await readStartupSession(view, meta.url);
  assert.deepEqual(principal.roles, ["owner"]);
  const field = (id) => view.locator("#" + id);
  await field("node").selectOption(meta.node);
  await field("domain").selectOption(domain);
  await field("generation-coverage").waitFor();
  const choices = view.locator("#coverage-results tbody button");
  const list = async () => {
    await field("coverage-generation").clear();
    await field("coverage-generation").fill(generation);
    await field("coverage-check").press("Enter");
    await choices.first().waitFor();
    assert.equal(await choices.count(), 2);
  };
  const preview = async (index, whole, selected = generation) => {
    await field("preset").fill(meta.preset);
    if (whole) await field("restore-whole").check();
    else await field("versions").fill("5".repeat(64));
    await view.locator("#command-form button[type=submit]").press("Enter");
    await field("command-review").waitFor();
    const draft = JSON.parse(await field("command-summary").textContent());
    assert.equal(draft.node, offered[index]);
    assert.equal(draft.expectedConfigurationRevision, data[index].policy.configurationRevision);
    assert.equal(draft.tenant, tenant);
    assert.equal(draft.domain, domain);
    assert.equal(draft.kind, "restore");
    assert.equal(draft.generation, selected);
    assert.equal(draft.preset, meta.preset);
    assert.deepEqual(draft.versions, whole ? undefined : ["5".repeat(64)]);
  };
  const cleared = async () => {
    assert(await field("command-review").isHidden());
    assert.equal(await field("command-summary").textContent(), "");
    for (const id of ["preset", "versions"]) assert.equal(await field(id).inputValue(), "");
    assert(!(await field("restore-whole").isChecked()));
    assert.deepEqual(writes, []);
  };
  await field("kind").selectOption("restore");
  const previous = "6".repeat(64);
  await field("generation").fill(previous);
  await preview(0, false, previous);
  let anchor = 0;
  for (const locale of ["en", "ru"]) {
    const ru = locale === "ru";
    await field("language").selectOption(locale);
    for (const index of [anchor, 1 - anchor]) {
      await list();
      const label = ru
        ? "Подготовить восстановление с этой ноды, строка "
        : "Prepare restore from this node, row ";
      const use = view.getByRole("button", { name: label + (index + 1), exact: true });
      await view.locator("#coverage-results .table-wrap").focus();
      for (let i = 0; i <= index; i++) await view.keyboard.press("Tab");
      assert(await use.evaluate((button) => button === document.activeElement));
      const before = reads.length;
      await view.keyboard.press("Enter");
      await view.locator("#preset:focus").waitFor();
      assert.deepEqual(reads.slice(before), [
        sessionURL,
        data[index].url + "/policy",
        data[index].url + "/report",
        data[anchor].coverageURL,
      ]);
      assert.equal(await field("node").inputValue(), offered[index]);
      assert.equal(await field("scope-node").inputValue(), offered[index]);
      assert.equal(await field("domain").inputValue(), domain);
      assert.equal(await field("kind").inputValue(), "restore");
      assert.equal(await field("generation").inputValue(), generation);
      await cleared();
      await preview(index, anchor === index);
      anchor = index;
    }
  }
  await field("language").selectOption("en");
  const target = data[1];
  const expired = { ...target.policy.capabilities[0], expiresUnix: issued - 1 };
  const changed = "The copy or its report changed";
  const withdrawn = structuredClone(data[0].coverage);
  withdrawn.confirmed--;
  withdrawn.items[1].state = "CORRUPT";
  withdrawn.items[1].verification = "NONE";
  delete withdrawn.items[1].verifiedUnix;
  for (const [url, reply, message] of [
    [target.url + "/policy", { json: { ...target.policy, capabilities: [] } }, "Access denied"],
    [
      target.url + "/policy",
      { json: { ...target.policy, capabilities: [expired] } },
      "Access denied",
    ],
    [
      target.url + "/report",
      { status: 503, json: unavailableError },
      "Requested data is unavailable",
    ],
    [
      target.url + "/report",
      { json: { ...target.report, documentDigest: "9".repeat(64) } },
      changed,
    ],
    [target.url + "/report", { json: { ...target.report, state: "STALE" } }, changed],
    [target.url + "/policy", { json: { ...target.policy, writerEpoch: 3 } }, changed],
    [data[0].coverageURL, { json: withdrawn }, changed],
  ]) {
    await list();
    await view.route(url, (route) => route.fulfill(reply), { times: 1 });
    await choices.nth(1).press("Enter");
    await view.locator("#coverage-check:focus").waitFor();
    await contains(view, '#notice[data-level="error"]', message);
    await contains(view, "#coverage-summary", message);
    assert.equal(await choices.count(), 0);
    assert.equal(await field("node").inputValue(), meta.node);
    assert.equal(await field("generation").inputValue(), "");
    await cleared();
  }
  // A late reply cannot select the original domain after the user cleared it.
  await list();
  const gate = Promise.withResolvers();
  const reportURL = target.url + "/report";
  await view.route(
    reportURL,
    async (route) => {
      await gate.promise;
      try {
        await route.fulfill({ json: target.report });
      } catch {
        // The scope change can abort this request before the route is released.
      }
    },
    { times: 1 },
  );
  try {
    const requested = view.waitForRequest(reportURL);
    await choices.nth(1).press("Enter");
    const pending = await requested;
    const canceled = view.waitForEvent("requestfailed", {
      predicate: (request) => request === pending,
      timeout: 5000,
    });
    await field("domain").selectOption("");
    gate.resolve();
    await canceled;
  } finally {
    gate.resolve();
  }
  assert.equal(await field("domain").inputValue(), "");
  assert.equal(await field("node").inputValue(), meta.node);
  await cleared();
  await field("domain").selectOption(domain);
  await field("generation-coverage").waitFor();
  await list();
  await view.route(
    sessionURL,
    (route) => route.fulfill({ json: { ...principal, roles: ["recovery"] } }),
    { times: 1 },
  );
  await choices.nth(1).press("Enter");
  await contains(view, '#notice[data-level="error"]', "Access denied");
  assert(await field("generation-coverage").isHidden());
  assert.equal(await field("node").inputValue(), meta.node);
  await cleared();
}

async function checkExternalHistory(view, meta, domainURL) {
  await view.goto(meta.url);
  const url = domainURL + "/report";
  let policy;
  const base = await readReply(view, url, "GET", 200, async () => {
    policy = await readReply(view, domainURL + "/policy", "GET", 200, () =>
      selectScope(view, meta),
    );
  });
  const now = Math.floor(Date.now() / 1000);
  const id = (n) => n.toString(16).padStart(64, "0");
  const old = {
    ...base.externalCopies.find((c) => c.target === meta.cloudTarget),
    target: policy.placement.cloudEdges.find((e) => e.node === meta.node).target,
  };
  const upload = base.jobs.find((j) => j.operationId === old.operationId);
  assert.equal(old.audit.state, "MISSING");
  const newer = {
    ...old,
    operationId: id(2),
    generation: id(3),
    receiptDigest: id(4),
    verifiedUnix: now - 7,
    audit: {
      state: "VERIFIED_CIPHERTEXT",
      observedUnix: now - 3,
      finishedUnix: now - 1,
      expiresUnix: now + 600,
    },
  };
  // A separate receipt on the same pair does not inherit the audit.
  const receipt = { ...newer, operationId: id(1), receiptDigest: id(5) };
  delete receipt.audit;
  const job = (copy) => ({
    ...upload,
    operationId: copy.operationId,
    generation: copy.generation,
    updatedUnix: now - 6,
  });
  const plain = {
    ...base,
    format: "outpost-management-report-view-10",
    state: "CURRENT",
    observedUnix: now,
    generations: [
      ...base.generations,
      {
        ...base.generations[0],
        generation: newer.generation,
        sequence: 2,
        createdUnix: now - 12,
        verifiedUnix: now - 9,
      },
    ],
    jobs: [upload, job(receipt), job(newer)],
    externalCopies: [old, receipt, newer],
  };
  const mixed = {
    ...plain,
    peerDiscoveryState: "UNAVAILABLE",
    jobs: [
      ...plain.jobs,
      {
        ...base.jobs[2],
        phase: "BLOCKED",
        errorCode: "CAPACITY_BLOCKED",
        peerCapacity: {
          direction: "PULL",
          attempt: 1,
          dataBytes: "1",
          spoolBytes: "0",
          sharedBytes: "0",
        },
      },
    ],
    commands: [
      {
        operationId: id(8),
        envelopeDigest: id(9),
        generation: old.generation,
        kind: "restore",
        restoreControl: "AVAILABLE",
        phase: "QUEUED",
        startedUnix: now - 1,
        finishedUnix: 0,
        verifiedUnix: 0,
        attempts: 0,
        nextAttemptMillis: 0,
        verifiedObjects: 0,
        totalObjects: 0,
      },
    ],
  };
  const copies = view.locator("#external-copies");
  const rows = copies.locator("tbody tr").filter({ hasText: old.target });
  const cell = (i, j) => rows.nth(i).locator("td").nth(j).innerText();
  let reply;
  let sequence = base.sequence;
  await view.route(url, (route) => {
    assert.equal(route.request().method(), "GET");
    return reply ? route.fulfill({ json: reply }) : route.abort("failed");
  });
  const refresh = async (data, error) => {
    sequence++;
    reply = data && { ...data, sequence, documentDigest: id(500 + sequence) };
    await Promise.all([view.waitForRequest(url), view.locator("#refresh").press("Enter")]);
    await contains(view, error ? '#notice[data-level="error"]' : "#notice", error || "View loaded");
  };
  await refresh(mixed);
  for (const ru of [false, true]) {
    if (ru) await view.locator("#language").selectOption("ru");
    assert.equal(await rows.count(), 3);
    await contains(view, "#external-state", ru ? "Сравните поколения" : "Compare generations");
    const number = ru ? "Номер поколения" : "Generation number";
    assert.equal(await cell(0, 1), number + " 2 · " + newer.generation);
    assert.equal(await cell(0, 2), ru ? "Шифротекст проверен" : "Ciphertext verified");
    assert.equal(await cell(1, 2), ru ? "Неизвестно" : "Unknown");
    assert.equal(await cell(2, 1), number + " 1 · " + old.generation);
    assert.equal(await cell(2, 2), ru ? "Данные отсутствуют" : "Missing data");
    assert.equal(await cell(2, 7), old.operationId);
    assert.equal(await view.locator("#peer-capacity").count(), 1);
    assert.equal(await view.locator('#kind option[value="pauseRestore"]').count(), 1);
    assert.equal(
      await view.locator("#discovery-state").getAttribute("data-state"),
      "discoveryUnknown",
    );
    assert(await view.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  await view.locator("#language").selectOption("en");
  const copiesWith = (first, last = newer) => ({
    ...plain,
    externalCopies: [first, receipt, last],
  });
  await refresh(copiesWith({ ...old, audit: { ...old.audit, state: "UNAVAILABLE" } }));
  assert.equal(await cell(2, 2), "Audit unavailable");
  assert.equal(await view.locator("#peer-capacity").count(), 0);
  assert.equal(await view.locator('#kind option[value="pauseRestore"]').count(), 0);
  await refresh(
    copiesWith({ ...old, audit: { ...old.audit, expiresUnix: old.audit.finishedUnix + 1 } }),
  );
  assert.equal(await cell(2, 2), "Stale observation · Missing data");
  assert.equal(await cell(0, 2), "Ciphertext verified");
  await refresh({ ...plain, state: "STALE" });
  assert.equal(await cell(0, 2), "Stale observation · Ciphertext verified");
  for (const changed of [
    { ...plain, configurationRevision: plain.configurationRevision + 1 },
    { ...plain, generations: base.generations },
    {
      ...plain,
      externalCopies: plain.externalCopies.map((c) => ({ ...c, target: meta.otherTarget })),
    },
  ]) {
    await refresh(changed);
    await contains(view, "#report-state", "STALE");
    await contains(view, "#external-copies", "Stale observation · Ciphertext verified");
  }
  await refresh(plain);
  await refresh(null, "Connection unavailable");
  await contains(view, "#external-state", "Only historical results");
  assert.equal(await cell(2, 2), "Stale observation · Missing data");

  const extra = (count, distinctTargets) => {
    const more = Array.from({ length: count }, (_, i) => ({
      ...newer,
      operationId: id(1000 + i),
      target: distinctTargets ? id(2000 + i) : old.target,
      generation: distinctTargets ? newer.generation : id(3000 + i),
      receiptDigest: id(4000 + i),
    }));
    return {
      ...plain,
      jobs: [...plain.jobs, ...more.map(job)],
      externalCopies: [...plain.externalCopies, ...more],
    };
  };
  // 129 audits on 128 targets are legal in v10. Check the full report across pages.
  await refresh({ ...extra(127, true), state: "STALE" });
  assert.equal(await copies.locator("tbody tr").count(), 50);
  await copies.getByRole("button", { name: "Next page" }).press("Enter");
  await copies.locator('.table-wrap[data-page="2 / 3"]').waitFor();
  const noRepeat = copiesWith({ ...old, target: meta.pendingTarget });
  for (const invalid of [
    extra(128, true),
    extra(15, false),
    noRepeat,
    { ...plain, configurationRevision: 0 },
    { ...plain, externalCopies: [old, newer] },
    { ...plain, externalCopies: [old, { ...receipt, audit: newer.audit }, newer] },
    { ...plain, externalCopies: [old, { ...receipt, operationId: newer.operationId }, newer] },
    { ...plain, jobs: [upload, job(receipt), { ...job(newer), domain: meta.otherDomain }] },
    { ...plain, jobs: [upload, job(receipt), { ...job(newer), phase: "QUEUED" }] },
    copiesWith(old, { ...newer, generation: old.generation }),
    copiesWith(old, { ...newer, target: "wrong" }),
    copiesWith(old, { ...newer, verifiedUnix: now - 5 }),
    copiesWith({ ...old, audit: { ...old.audit, finishedUnix: old.audit.observedUnix + 1 } }),
    ...[6, 7, 8, 9].map((version) => ({
      ...(version === 9 ? mixed : plain),
      ...(version === 7 ? { peerDiscoveryState: "UNAVAILABLE" } : {}),
      ...(version === 8 ? { commands: mixed.commands } : {}),
      format: "outpost-management-report-view-" + version,
    })),
  ])
    await refresh(invalid, "Invalid input or response");
  await refresh(plain);
  assert.equal(await cell(0, 2), "Ciphertext verified");
  await view.locator("#domain").selectOption(meta.otherDomain);
  await contains(view, "#report-state", "No signed report");
  assert.equal(await rows.count(), 0);
  assert.doesNotMatch(await view.locator("#external-state").innerText(), /Compare generations/);
}

async function checkPeerTransferGuidance(view, meta, domainURL) {
  const principal = await readStartupSession(view, meta.url);
  assert.deepEqual(principal.roles, ["operator"]);
  assert.deepEqual(principal.scopes, [{ tenant: meta.tenant, domain: meta.domain }]);
  const url = domainURL + "/report";
  const report = await readReply(view, url, "GET", 200, async () => {
    // The operator has one domain. Selecting the node already loads it.
    await view.locator("#node").selectOption(meta.node);
    await contains(view, "#policy-state", "ACTIVE");
    await contains(view, "#report-state", "STALE");
    assert.equal(await view.locator("#domain").inputValue(), meta.domain);
  });
  // Keep the fixture's authenticated operator scope and both external jobs.
  const cases = [
    ["BLOCKED", "UPGRADE_REQUIRED", "blocked", "upgrade the node", "обновите узел"],
    [
      "BLOCKED",
      "DATA_INCOMPLETE",
      "blocked",
      "check the copy for missing data",
      "проверьте полноту копии",
    ],
    [
      "BLOCKED",
      "POLICY_BLOCKED",
      "blocked",
      "check the route and permissions",
      "проверьте маршрут и права",
    ],
    ["BLOCKED", "FUTURE_PEER_REASON", "unknown", "Cause unknown", "Причина не определена"],
    ["RETRY_WAIT", "RETRY_REQUIRED", "waiting", "Automatic retry", "Автоматический повтор"],
    [
      "PAUSED",
      "RETRY_REQUIRED",
      "paused",
      "Previous error. Check job",
      "Предыдущая ошибка. Проверьте паузу",
    ],
    [
      "RUNNING",
      "RETRY_REQUIRED",
      "running",
      "Previous error. A new attempt",
      "Предыдущая ошибка. Идёт новая попытка",
    ],
    ["RETRY_WAIT", "UPGRADE_REQUIRED", "unknown", "Cause unknown", "Причина не определена"],
  ];
  const peers = report.jobs.filter((job) => job.kind === "PEER").slice(0, cases.length);
  assert.equal(peers.length, cases.length);
  report.sequence++;
  report.documentDigest = "d".repeat(64);
  report.observedUnix = Math.floor(Date.now() / 1000);
  cases.forEach(([phase, errorCode], index) => {
    Object.assign(peers[index], { phase, errorCode, updatedUnix: report.observedUnix });
  });
  const language = view.locator("#language");
  for (const stale of [false, true]) {
    await language.selectOption("en");
    const state = stale ? "STALE" : "CURRENT";
    await view.route(url, (route) => route.fulfill({ json: { ...report, state } }), { times: 1 });
    await Promise.all([view.waitForRequest(url), view.locator("#refresh").press("Enter")]);
    await contains(view, "#report-state", stale ? "STALE" : "Current when retrieved");
    await contains(view, "#notice", "View loaded");
    for (const ru of [false, true]) {
      if (ru) await language.selectOption("ru");
      const cells = await view.locator("#jobs tbody td[data-peer-guidance]").evaluateAll((items) =>
        items.map((cell) => ({
          id: cell.parentElement.cells[0].textContent,
          marker: cell.dataset.peerGuidance,
          text: cell.innerText,
          fits:
            cell.cellIndex === 6 && cell.clientWidth > 0 && cell.scrollWidth <= cell.clientWidth,
        })),
      );
      assert.equal(cells.length, cases.length);
      assert(
        await view.evaluate(
          () => innerWidth === 320 && document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      cases.forEach(([, code, marker, en, localized], index) => {
        const cell = cells.find((item) => item.id === peers[index].operationId);
        assert(cell?.fits);
        assert.equal(cell.marker, stale ? "stale" : marker);
        assert(cell.text.endsWith("(" + code + ")"));
        const hint = stale ? (ru ? "Устаревший отчёт" : "Stale report") : ru ? localized : en;
        assert(cell.text.includes(hint));
        assert.equal(
          cell.text.includes(ru ? "До повтора" : "Before retrying"),
          !stale && marker === "blocked",
        );
        assert.equal(
          cell.text.includes(ru ? "Автоматический повтор" : "Automatic retry"),
          !stale && marker === "waiting",
        );
      });
    }
    if (!stale) {
      await view.locator("#kind").selectOption("retry");
      const choices = await view
        .locator("#queue-job option")
        .evaluateAll((items) => items.map((o) => o.value));
      for (const job of peers)
        assert.equal(choices.includes(job.operationId), job.phase === "BLOCKED");
    }
  }
}

async function checkPeerCapacity(view, meta, domainURL) {
  await view.goto(meta.url);
  const url = domainURL + "/report";
  const base = await readReply(view, url, "GET", 200, () => selectScope(view, meta));
  const jobs = view.locator("#jobs");
  const panel = jobs.locator("#peer-capacity");
  const notes = panel.locator("dl");
  assert.equal(base.jobs.length, 61);
  assert.equal(await panel.count(), 0);

  const push = {
    direction: "PUSH",
    attempt: 3,
    dataBytes: "1152921504606846976",
    spoolBytes: "1152921504606846976",
    sharedBytes: "2305843009213693952",
  };
  const pull = {
    direction: "PULL",
    attempt: 5,
    dataBytes: "9007199254740993",
    spoolBytes: "0",
    sharedBytes: "17",
  };
  const report = {
    ...base,
    format: "outpost-management-report-view-9",
    state: "CURRENT",
    sequence: base.sequence + 1,
    documentDigest: "b".repeat(64),
    observedUnix: Math.floor(Date.now() / 1000),
    peerDiscoveryState: "UNAVAILABLE",
    commands: [
      {
        operationId: "c".repeat(64),
        envelopeDigest: "d".repeat(64),
        generation: meta.generation,
        kind: "restore",
        restoreControl: "AVAILABLE",
        phase: "QUEUED",
        startedUnix: meta.observedUnix,
        finishedUnix: 0,
        verifiedUnix: 0,
        attempts: 0,
        nextAttemptMillis: 0,
        verifiedObjects: 0,
        totalObjects: 0,
      },
    ],
    jobs: structuredClone(base.jobs),
  };
  for (const index of [2, 3, 50])
    Object.assign(report.jobs[index], { phase: "BLOCKED", errorCode: "CAPACITY_BLOCKED" });
  report.jobs[2].peerCapacity = push;
  report.jobs[50].peerCapacity = pull;
  let requests = 0;
  let reply;
  await view.route(url, (route) => {
    requests++;
    assert.equal(route.request().method(), "GET");
    return reply ? route.fulfill({ json: reply }) : route.abort("failed");
  });
  const refresh = async (json, error) => {
    reply = json;
    await Promise.all([view.waitForRequest(url), view.locator("#refresh").press("Enter")]);
    await contains(view, error ? '#notice[data-level="error"]' : "#notice", error || "View loaded");
    if (error) assert.equal(await panel.count(), 0);
  };
  await refresh(report);
  assert.equal(await view.locator('#kind option[value="pauseRestore"]').count(), 1);
  assert.equal(
    await view.locator("#discovery-state").getAttribute("data-state"),
    "discoveryUnknown",
  );
  const checkPage = async (index, capacity, ru) => {
    const row = report.jobs[index];
    const expected = await view.evaluate(
      ({ updatedUnix, locale, amounts }) => [
        new Date(updatedUnix * 1000).toLocaleString(locale, { timeZoneName: "short" }),
        ...amounts.map((v) => BigInt(v).toLocaleString(locale)),
      ],
      {
        updatedUnix: row.updatedUnix,
        locale: ru ? "ru" : "en",
        amounts: [capacity.dataBytes, capacity.spoolBytes, capacity.sharedBytes],
      },
    );
    const values = await notes.first().locator("dd").allTextContents();
    assert.deepEqual(values.slice(0, 3), [row.operationId, row.generation, expected[0]]);
    assert(values[3].endsWith("(" + capacity.direction + ")"));
    assert.deepEqual(values.slice(4), [String(capacity.attempt), ...expected.slice(1)]);
    assert.equal(await jobs.locator("thead th").count(), 7);
    assert.equal(
      await jobs.locator("table").getAttribute("aria-describedby"),
      "peer-capacity-hint",
    );
    assert(
      await panel.evaluate(
        (n) =>
          innerWidth === 320 &&
          document.documentElement.scrollWidth <= innerWidth &&
          [...n.querySelectorAll("dt,dd")].every((field) => field.scrollWidth <= field.clientWidth),
      ),
    );
  };
  for (const locale of ["en", "ru"]) {
    const ru = locale === "ru";
    await view.locator("#language").selectOption(locale);
    assert.equal(await notes.count(), 2);
    await checkPage(2, push, ru);
    assert.match(await panel.innerText(), ru ? /Не складывайте/ : /Do not add/);
    assert.equal(
      await notes.last().locator("dd").last().innerText(),
      ru ? "Неизвестно" : "Unknown",
    );
    assert.equal(await notes.last().locator("dd").first().innerText(), report.jobs[3].operationId);
    const next = jobs.getByRole("button", { name: ru ? "Следующая страница" : "Next page" });
    await next.press("Enter");
    await jobs.locator('.table-wrap[data-page="2 / 2"]:focus-visible').waitFor();
    assert.equal(await notes.count(), 1);
    await checkPage(50, pull, ru);
    await view.keyboard.press("Tab");
    const back = jobs.getByRole("button", { name: ru ? "Предыдущая страница" : "Previous page" });
    assert(await back.evaluate((b) => b.matches(":focus-visible")));
    await view.keyboard.press("Enter");
    await jobs.locator('.table-wrap[data-page="1 / 2"]:focus-visible').waitFor();
    assert.equal(await notes.count(), 2);
  }
  assert.equal(requests, 1);
  await view.locator("#language").selectOption("en");
  await refresh({ ...report, state: "STALE" });
  await contains(view, "#peer-capacity", "stale report");
  await checkPage(2, push, false);
  assert.equal(await view.locator('#kind option[value="pauseRestore"]').count(), 0);
  await refresh(null, "Connection unavailable");

  // A malformed amount even on a later page invalidates the response.
  // Never reuse the previous amounts when the replacement failed.
  const plain = { ...report, sequence: report.sequence + 1, documentDigest: "e".repeat(64) };
  delete plain.commands;
  delete plain.peerDiscoveryState;
  const badJob = (patch) => ({
    ...plain,
    jobs: plain.jobs.map((job, i) => (i === 50 ? { ...job, ...patch } : job)),
  });
  for (const invalid of [
    { ...plain, format: "outpost-management-report-view-7", peerDiscoveryState: "UNAVAILABLE" },
    { ...plain, configurationRevision: 0 },
    { ...plain, jobs: base.jobs },
    badJob({ domain: meta.otherDomain }),
    badJob({ operationId: report.jobs[2].operationId }),
    badJob({ kind: "UPLOAD" }),
    badJob({ updatedUnix: report.observedUnix + 1 }),
    badJob({ completedBytes: 0 }),
    badJob({ peerCapacity: null }),
    ...[
      { attempt: 0 },
      { direction: "pull" },
      { extra: 1 },
      { spoolBytes: undefined },
      { dataBytes: 4 },
      { dataBytes: "01" },
      { dataBytes: "1152921504606846977" },
      { sharedBytes: "2305843009213693953" },
      { dataBytes: "0", sharedBytes: "0" },
    ].map((patch) => badJob({ peerCapacity: { ...pull, ...patch } })),
  ])
    await refresh(invalid, "Invalid input or response");
  await refresh(plain);
  await checkPage(2, push, false);
  assert.equal(await view.locator('#kind option[value="pauseRestore"]').count(), 0);
  const secondOnly = {
    ...plain,
    sequence: plain.sequence + 1,
    documentDigest: "f".repeat(64),
    jobs: [...base.jobs.slice(0, 50), ...plain.jobs.slice(50)],
  };
  await refresh(secondOnly);
  assert.equal(await panel.count(), 0);
  assert.equal(await jobs.locator("table").getAttribute("aria-describedby"), null);
  await jobs.getByRole("button", { name: "Next page" }).press("Enter");
  await checkPage(50, pull, false);
  await view.locator("#domain").selectOption(meta.otherDomain);
  assert.equal(await panel.count(), 0);
  await contains(view, "#notice", "View loaded");
  await contains(view, "#report-state", "No signed report");
  assert.equal(await jobs.locator("tbody tr").count(), 0);
}

async function checkReportPull(page, meta, domainURL) {
  const url = domainURL + "/report-pull";
  const panel = page.locator("#report-pull");
  const collect = page.locator("#pull-collect");
  const toggle = page.locator("#pull-toggle");
  const refresh = page.locator("#refresh");
  const observed = async () =>
    (await page.locator("#report-age").innerText()).split(" · View retrieved")[0];
  const original = await observed();
  const writes = [];
  let status = {
    format: "outpost-report-pull-status-1",
    tenant: meta.tenant,
    node: meta.node,
    domain: meta.domain,
    revision: 3,
    enabled: false,
    intervalSeconds: 120,
    phase: "IDLE",
    lastAttemptUnix: 0,
    lastSuccessUnix: 0,
    errorCode: "",
  };
  let release;
  const held = new Promise((resolve) => (release = resolve));
  const handle = async (route) => {
    const request = route.request();
    if (request.method() === "GET")
      return route.fulfill(status ? { json: status } : { status: 404, json: unavailableError });
    const body = request.postDataJSON();
    writes.push([request.method(), request.headers()["x-outpost-request"], body]);
    if (body.action === "collect") {
      await held;
      status = {
        ...status,
        phase: "FAILED",
        errorCode: "BUSY",
        lastAttemptUnix: meta.observedUnix,
      };
    } else {
      status = { ...status, enabled: body.action === "enable" };
    }
    status.revision++;
    await route.fulfill({ json: status });
  };
  await page.route(url, handle);
  try {
    await refresh.click();
    await panel.waitFor();
    await contains(page, "#pull-schedule", "120 s");
    await contains(page, "#pull-times", "Unknown");
    assert.deepEqual(writes, []);
    await toggle.press("Enter");
    await contains(page, "#pull-toggle", "Disable automatic collection");
    await page.locator("#language").selectOption("ru");
    await contains(page, "#pull-toggle", "Отключить автоматическое получение");
    await toggle.click();
    await contains(page, "#pull-toggle", "Включить автоматическое получение");
    await contains(page, "#pull-collect", "Запросить отчёт");
    await page.locator("#language").selectOption("en");
    const [post] = await Promise.all([
      page.waitForRequest((req) => req.url() === url && req.method() === "POST"),
      collect.press("Enter"),
    ]);
    assert.equal(post.postDataJSON().action, "collect");
    assert(await collect.isDisabled());
    assert(await toggle.isDisabled());
    await collect.evaluate((button) => button.click());
    await toggle.evaluate((button) => button.click());
    const refreshed = page.waitForResponse(domainURL + "/report");
    release();
    await refreshed;
    await contains(page, "#notice", "View loaded");
    await contains(page, "#pull-status", "BUSY");
    assert.equal(await observed(), original);
    assert.deepEqual(
      writes,
      ["enable", "disable", "collect"].map((action, index) => [
        "POST",
        "1",
        { format: "outpost-report-pull-control-1", action, expectedRevision: 3 + index },
      ]),
    );
    // Drop a mismatched reply without suppressing the ordinary signed report.
    status = { ...status, domain: meta.otherDomain, phase: "DELIVERED", errorCode: "" };
    const [wrong] = await Promise.all([page.waitForResponse(url), refresh.click()]);
    await wrong.finished();
    await contains(page, "#notice", "View loaded");
    assert(await panel.isHidden());
    assert.equal(await observed(), original);
    status = null;
    const [missing] = await Promise.all([page.waitForResponse(url), refresh.click()]);
    assert.equal(missing.status(), 404);
    await missing.finished();
    assert(await panel.isHidden());
    assert.equal(await observed(), original);
    assert.equal(writes.length, 3);
  } finally {
    release();
    await page.unroute(url, handle);
    await page.locator("#language").selectOption("en");
  }
}
async function checkSourceSchedule(view, meta, domainURL) {
  const url = domainURL + "/source-schedule";
  const otherURL = `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/domains/${meta.otherDomain}/source-schedule`;
  assert.notEqual(otherURL, url);
  const policyURL = domainURL + "/policy";
  const writes = [],
    requests = [];
  let status = null;
  const pending = Promise.withResolvers();
  const release = Promise.withResolvers();
  const panel = view.locator("#source-schedule");
  const mode = view.locator("#schedule-mode");
  const minutes = view.locator("#schedule-minutes");
  const confirm = view.locator("#schedule-confirm");
  const send = view.locator("#schedule-send");
  const reload = view.locator("#schedule-refresh");
  const refresh = view.locator("#refresh");
  const lang = view.locator("#language");
  const result = (text) => contains(view, "#schedule-status", text);
  let missingReply = { status: 404, json: unavailableError };
  await view.route(/\/source-schedule(?:[/?]|$)/, async (route) => {
    const request = route.request();
    requests.push([request.url(), request.method()]);
    if (request.url() === url + "/observation" && request.method() === "GET")
      return route.fulfill({ status: 404, json: unavailableError });
    // Both fixture domains have a visible direct grant. The full policy has
    // two grants, so the real service has no single-source schedule for either.
    if (
      request.method() === "GET" &&
      (request.url() === otherURL || (request.url() === url && requests.length === 1))
    )
      return route.continue();
    if (request.url() !== url || !["GET", "POST"].includes(request.method()))
      return route.abort("blockedbyclient");
    if (request.method() === "GET") return route.fulfill(status ? { json: status } : missingReply);
    const body = request.postDataJSON();
    writes.push({ body, headers: await request.allHeaders() });
    const issuedUnix = Math.floor(Date.now() / 1000);
    status = {
      ...status,
      revision: status.revision + 1,
      operationId: body.operationId,
      enabled: body.enabled,
      intervalMinutes: body.intervalMinutes,
      orderDigest: String(writes.length).repeat(64),
      issuedUnix,
      phase: "PENDING",
    };
    delete status.localRevision;
    delete status.appliedUnix;
    if (writes.length === 1) {
      pending.resolve();
      await release.promise;
      return route.fulfill({ json: status });
    }
    // Drop the reply after installation. The page may only read back the status.
    status = { ...status, phase: "APPLIED", localRevision: 9, appliedUnix: issuedUnix };
    return route.abort("timedout");
  });
  try {
    await view.goto(meta.url);
    await lang.selectOption("en");
    let direct;
    const initial = await readReply(view, url, "GET", 404, async () => {
      direct = await readReply(view, policyURL, "GET", 200, () => selectScope(view, meta));
    });
    assert.deepEqual(initial, unavailableError);
    await panel.waitFor({ state: "hidden" });
    assert.deepEqual(requests, [[url, "GET"]]);
    assert.equal(direct.tenant, meta.tenant);
    assert.equal(direct.node, meta.node);
    assert.equal(direct.domain, meta.domain);
    assert.equal(direct.sources.length, 1);
    const [grant] = direct.sources;
    const { node: source, profile } = grant;
    assert.equal(grant.state, "ACTIVE");
    assert.equal(grant.ingress, meta.node);
    assert.notEqual(source, meta.node);
    assert(
      direct.placement.edges.some(
        (edge) => edge.from === source && edge.to === meta.node && edge.mode === "push",
      ),
    );
    let policy = direct;
    await view.route(policyURL, (route) => route.fulfill({ json: policy }));
    for (const sources of [
      [],
      [{ ...grant, ingress: source }],
      [{ ...grant, state: "INACTIVE" }],
    ]) {
      policy = { ...direct, sources };
      const count = requests.length;
      await Promise.all([view.waitForResponse(domainURL + "/report"), refresh.click()]);
      await contains(view, "#notice", "View loaded");
      assert(await panel.isHidden());
      assert.equal(requests.length, count);
    }
    policy = direct;
    // Read the body before deciding that a schedule is absent. A generic
    // error page or an incomplete envelope must not hide a failed read.
    for (const [reply, message] of [
      [{ status: 404, contentType: "text/html", body: "missing" }, "response is invalid"],
      [{ status: 404, json: { code: "UNAVAILABLE" } }, "service is unavailable"],
      [{ status: 404, contentType: "application/json", body: '{"format":' }, "response is invalid"],
    ]) {
      missingReply = reply;
      await refresh.click();
      await result(message);
      assert(await view.locator("#schedule-form").isHidden());
      assert.equal(await send.getAttribute("aria-disabled"), "true");
      assert(await reload.isEnabled());
      assert.equal(writes.length, 0);
    }
    missingReply = { status: 404, json: unavailableError };
    assert.deepEqual(
      await readReply(view, url, "GET", 404, () => refresh.click()),
      unavailableError,
    );
    await panel.waitFor({ state: "hidden" });
    await contains(view, "#report-state", "STALE");
    status = {
      format: "outpost-source-schedule-status-1",
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      source,
      profile,
      service: "c".repeat(64),
      configurationDigest: direct.configurationDigest,
      expiresUnix: grant.expiresUnix,
      revision: 0,
      phase: "NONE",
      enabled: false,
      intervalMinutes: 0,
    };
    await refresh.click();
    await result("No schedule assigned");
    await contains(view, "#schedule-details", source);
    await contains(view, "#schedule-help", "offline source");
    assert.equal(await minutes.inputValue(), "1440");
    assert(!(await confirm.isChecked()));
    assert.deepEqual(writes, []);
    for (const field of [mode, minutes, confirm, send, reload])
      assert(await field.evaluate((el) => el.getBoundingClientRect().height >= 44));
    await mode.selectOption("enable");
    for (const value of ["14", "15.5", "525601"]) {
      await minutes.fill(value);
      assert(!(await minutes.evaluate((el) => el.checkValidity())));
    }
    await minutes.fill("15");
    await confirm.check();
    await minutes.fill("90");
    assert(!(await confirm.isChecked()));
    assert(!(await view.locator("#schedule-form").evaluate((el) => el.checkValidity())));
    await confirm.check();
    // A changed grant can retain the previous revision even without an order.
    status = { ...status, revision: 3 };
    await send.press("Enter");
    await result("schedule or policy changed");
    assert.equal(await mode.inputValue(), "");
    assert.equal(await minutes.inputValue(), "1440");
    assert(!(await confirm.isChecked()));
    assert.equal(writes.length, 0);
    await reload.click();
    await result("No schedule assigned");
    await mode.selectOption("enable");
    await minutes.fill("15");
    await confirm.check();
    const posted = await readReply(
      view,
      url,
      "POST",
      200,
      async () => {
        try {
          await send.press("Enter");
          await sessionDeadline(pending.promise);
          assert(await send.isDisabled());
          await send.evaluate((button) => button.click());
          const beforeSwitch = requests.length;
          const other = await readReply(view, otherURL, "GET", 404, () =>
            view.locator("#domain").selectOption(meta.otherDomain),
          );
          assert.deepEqual(other, unavailableError);
          await panel.waitFor({ state: "hidden" });
          assert.deepEqual(requests.slice(beforeSwitch), [[otherURL, "GET"]]);
          await contains(view, "#report-state", "No signed report");
          assert(await panel.isHidden());
        } finally {
          release.resolve();
        }
      },
      (request) => assert.deepEqual(request.postDataJSON(), writes[0].body),
    );
    assert.deepEqual(posted, status);
    assert(await panel.isHidden());
    assert.equal(await view.locator("#schedule-details").textContent(), "");
    await view.locator("#domain").selectOption(meta.domain);
    await result("Waiting for the source");
    assert.equal(await minutes.inputValue(), "15");
    assert(!(await confirm.isChecked()));
    const observed = await view.locator("#report-age").innerText();
    status = { ...status, phase: "APPLIED", localRevision: 8, appliedUnix: status.issuedUnix };
    await reload.click();
    await result("confirmed schedule installation");
    await view.locator('#observation-status[data-state="UNAVAILABLE"]').waitFor();
    assert.equal(await view.locator("#report-age").innerText(), observed);
    await lang.selectOption("ru");
    await result("Источник подтвердил установку расписания");
    await contains(view, "#schedule-help", "Без связи");
    await mode.selectOption("pause");
    await minutes.fill("525600");
    await confirm.check();
    const count = requests.length;
    await send.click();
    await contains(view, "#schedule-details", "525600");
    await result("Источник подтвердил установку расписания");
    assert.deepEqual(requests.slice(count), [
      [url, "GET"],
      [url, "POST"],
      [url, "GET"],
    ]);
    assert.equal(writes.length, 2);
    assert.notEqual(writes[0].body.operationId, writes[1].body.operationId);
    for (const [index, { headers, body }] of writes.entries()) {
      assert.equal(headers["content-type"], "application/json");
      assert.equal(headers["x-outpost-request"], "1");
      assert.equal(headers.origin, meta.url);
      assert.match(body.operationId, /^[0-9a-f]{64}$/);
      assert.deepEqual(body, {
        format: "outpost-source-schedule-control-1",
        operationId: body.operationId,
        expectedRevision: 3 + index,
        source,
        profile,
        configurationDigest: direct.configurationDigest,
        enabled: index === 0,
        intervalMinutes: index === 0 ? 15 : 525600,
      });
    }
    await lang.selectOption("en");
    status = { ...status, domain: meta.otherDomain };
    await reload.click();
    await result("request or response is invalid");
    assert(await view.locator("#schedule-form").isHidden());
    await contains(view, "#report-state", "STALE");
    assert.deepEqual(
      requests.filter(([target]) => target !== url),
      [
        [otherURL, "GET"],
        [url + "/observation", "GET"],
      ],
    );
    assert(requests.every(([, method]) => ["GET", "POST"].includes(method)));
    assert.equal(writes.length, 2);
  } finally {
    release.resolve();
  }
}
async function checkScheduleRefusal(view, meta, domainURL) {
  const url = domainURL + "/source-schedule";
  const otherURL = url.replace("/" + meta.domain + "/", "/" + meta.otherDomain + "/");
  const field = (name) => view.locator("#schedule-" + name);
  const mode = field("mode");
  const minutes = field("minutes");
  const confirm = field("confirm");
  const send = field("send");
  const result = (text) => contains(view, "#schedule-status", text);
  const row = (key) => field("details").locator(`dt[data-i18n="${key}"] + dd`);
  const language = view.locator("#language");
  await view.goto(meta.url);
  await language.selectOption("en");
  let policy;
  const initial = await readReply(view, url, "GET", 404, async () => {
    policy = await readReply(view, domainURL + "/policy", "GET", 200, () =>
      selectScope(view, meta),
    );
  });
  assert.deepEqual(initial, unavailableError);
  const [grant] = policy.sources;
  const issuedUnix = Math.floor(Date.now() / 1000) - 5;
  const common = {
    format: "outpost-source-schedule-status-1",
    tenant: meta.tenant,
    node: meta.node,
    domain: meta.domain,
    source: grant.node,
    profile: grant.profile,
    service: "3".repeat(64),
    configurationDigest: policy.configurationDigest,
    expiresUnix: Math.min(grant.expiresUnix, policy.offlineUntilUnix),
  };
  const pending = {
    ...common,
    phase: "PENDING",
    revision: 6,
    operationId: "4".repeat(64),
    orderDigest: "5".repeat(64),
    issuedUnix,
    enabled: false,
    intervalMinutes: 30,
  };
  const refusal = {
    phase: "REFUSED",
    refusalReason: "INTERVAL_BELOW_LOCAL_MINIMUM",
    minimumMinutes: 90,
  };
  const refused = { ...pending, ...refusal };
  const writes = [],
    calls = [],
    unexpected = [];
  let status = pending;
  // Only the owner projection is synthetic. The UI never supplies a signed
  // refusal or a local authorization when it submits a replacement order.
  await view.route(/\/source-schedule(?:[/?]|$)/, (route) => {
    const request = route.request();
    if (request.url() === otherURL && request.method() === "GET") return route.continue();
    if (request.url() !== url || !["GET", "POST"].includes(request.method())) {
      unexpected.push(request.method());
      return route.abort("blockedbyclient");
    }
    calls.push(request.method());
    if (request.method() === "GET") return route.fulfill({ json: status });
    const body = request.postDataJSON();
    writes.push(body);
    status = {
      ...common,
      phase: "PENDING",
      revision: status.revision + 1,
      operationId: body.operationId,
      orderDigest: String(writes.length).repeat(64),
      issuedUnix: Math.floor(Date.now() / 1000),
      enabled: body.enabled,
      intervalMinutes: body.intervalMinutes,
    };
    if (writes.length === 1) {
      // The reply was lost and the source has since supplied a higher minimum.
      status = { ...status, ...refusal, minimumMinutes: 120 };
      return route.abort("timedout");
    }
    return route.fulfill({ json: status });
  });
  const reload = async (text) => {
    const start = calls.length;
    await field("refresh").press("Enter");
    await result(text);
    assert.deepEqual(calls.slice(start), ["GET"]);
  };
  const choose = async (action, interval) => {
    await mode.selectOption(action);
    await minutes.fill(String(interval));
    await confirm.check();
  };
  const checkRefusal = async (minimum) => {
    await result(`local minimum of ${minimum} min`);
    await result("A local pause is unconfirmed");
    assert.equal(await field("status").getAttribute("data-level"), "error");
    assert.equal(await row("scheduleMinimum").innerText(), String(minimum));
    assert.equal(await row("scheduleInterval").innerText(), String(status.intervalMinutes));
    assert.equal(await row("operationId").innerText(), status.operationId);
    assert.equal(await row("revision").innerText(), String(status.revision));
    assert.equal(await row("scheduleInstalled").count(), 0);
    assert.equal(await row("scheduleLocal").count(), 0);
    assert(await view.locator("#source-observation").isHidden());
    assert.equal(await mode.inputValue(), "");
    assert.equal(await minutes.inputValue(), "");
    assert.equal(await minutes.getAttribute("min"), String(minimum));
    assert.equal(await minutes.getAttribute("aria-describedby"), "schedule-status");
    assert(!(await confirm.isChecked()));
    assert(await send.isEnabled());
  };
  await view.locator("#refresh").click();
  await result("Waiting for the source");
  await choose("enable", 45);
  // Same revision and order digest, but a newly arrived signed refusal.
  status = refused;
  await send.press("Enter");
  await result("schedule or policy changed");
  assert.equal(writes.length, 0);
  await reload("The source refused");
  await checkRefusal(90);
  assert.equal(await row("scheduleIntent").innerText(), "Pause scheduled backups");
  await language.selectOption("ru");
  await result("Интервал меньше локального минимума в 90 мин");
  await result("пауза на источнике не подтверждена");
  await result("подтвердите и отправьте новый запрос");
  assert.equal(await row("scheduleIntent").innerText(), "Приостановить копирование по расписанию");
  await choose("enable", 89);
  assert(await minutes.evaluate((input) => input.validity.rangeUnderflow));
  const before = calls.length;
  await send.press("Enter");
  // Check the JS guard independently of native number input validation.
  await field("form").dispatchEvent("submit");
  assert(await send.isEnabled());
  assert.equal(calls.length, before);
  await minutes.fill("90");
  assert(!(await confirm.isChecked()));
  await confirm.check();
  await language.selectOption("en");
  await view.locator("#domain").selectOption(meta.otherDomain);
  await contains(view, "#report-state", "No signed report");
  assert(await view.locator("#source-schedule").isHidden());
  assert.equal(await row("scheduleMinimum").count(), 0);
  assert.equal(await minutes.getAttribute("min"), "15");
  assert.equal(await minutes.getAttribute("aria-describedby"), null);
  assert(!(await confirm.isChecked()));
  await view.locator("#domain").selectOption(meta.domain);
  await checkRefusal(90);

  const applied = { ...pending, phase: "APPLIED", appliedUnix: issuedUnix, localRevision: 7 };
  for (const invalid of [
    { ...refused, refusalReason: undefined },
    { ...refused, refusalReason: "OTHER" },
    ...[undefined, null, true, "90", 30, 29, 90.5, 525601].map((minimumMinutes) => ({
      ...refused,
      minimumMinutes,
    })),
    { ...refused, operationId: undefined },
    { ...refused, appliedUnix: issuedUnix },
    { ...refused, localRevision: 7 },
    { ...pending, minimumMinutes: 90 },
    { ...applied, refusalReason: refusal.refusalReason },
    {
      ...common,
      phase: "NONE",
      revision: 6,
      intervalMinutes: 0,
      enabled: false,
      minimumMinutes: 90,
    },
  ]) {
    status = invalid;
    await reload("request or response is invalid");
    assert(await field("form").isHidden());
    assert.equal(await field("details").textContent(), "");
    assert.equal(await minutes.getAttribute("min"), "15");
  }
  status = { ...refused, minimumMinutes: 525600 };
  await reload("The source refused");
  await checkRefusal(525600);
  await choose("pause", 525600);
  // A concurrent owner replaced the order before this submission.
  status = { ...refused, revision: 7, operationId: "6".repeat(64), orderDigest: "7".repeat(64) };
  await send.press("Enter");
  await result("schedule or policy changed");
  assert.equal(writes.length, 0);
  assert.equal(await row("scheduleMinimum").count(), 0);
  assert(!(await confirm.isChecked()));
  await reload("The source refused");
  await checkRefusal(90);
  for (const [i, interval] of [90, 120].entries()) {
    const old = status;
    const start = calls.length;
    await choose(i ? "pause" : "enable", interval);
    await send.press("Enter");
    if (!i) await checkRefusal(120);
    else {
      await result("Waiting for the source");
      assert.equal(await row("scheduleMinimum").count(), 0);
      assert.equal(await minutes.getAttribute("min"), "15");
      assert.equal(await row("revision").innerText(), "9");
      assert(!(await confirm.isChecked()));
    }
    assert.deepEqual(calls.slice(start), i ? ["GET", "POST"] : ["GET", "POST", "GET"]);
    assert.equal(writes.length, i + 1);
    assert.match(status.operationId, /^[0-9a-f]{64}$/);
    assert.notEqual(status.operationId, old.operationId);
    assert.deepEqual(writes[i], {
      format: "outpost-source-schedule-control-1",
      operationId: status.operationId,
      expectedRevision: old.revision,
      source: grant.node,
      profile: grant.profile,
      configurationDigest: policy.configurationDigest,
      enabled: !i,
      intervalMinutes: interval,
    });
  }
  assert.deepEqual(unexpected, []);
}

async function checkScheduleFirstDue(view, meta, domainURL) {
  const url = domainURL + "/source-schedule";
  const policyURL = domainURL + "/policy";
  const field = (name) => view.locator("#schedule-" + name);
  const warning = field("first-warning");
  const due = field("first-due");
  const mode = field("mode");
  const minutes = field("minutes");
  const language = view.locator("#language");
  const unexpected = [];
  let status;
  await view.clock.install();
  await view.route(/\/source-schedule(?:[/?]|$)/, (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      if (req.url() === url) return status ? route.fulfill({ json: status }) : route.continue();
      if (req.url() === url + "/observation")
        return route.fulfill({ status: 404, json: unavailableError });
    }
    unexpected.push([req.method(), req.url()]);
    return route.abort("blockedbyclient");
  });
  await view.goto(meta.url);
  await language.selectOption("en");
  let policy;
  await readReply(view, url, "GET", 404, async () => {
    policy = await readReply(view, policyURL, "GET", 200, () => selectScope(view, meta));
  });
  // Keep the receiver's synthetic policy active beyond the schedule deadline.
  // Neither fixture lifetime nor host load should decide a one-second boundary.
  const now = Math.floor((await view.evaluate(() => Date.now())) / 1000) + 60;
  const expiresUnix = now + 31 * 60 + 1;
  const until = expiresUnix + 3600;
  const [grant] = policy.sources;
  await view.route(policyURL, (route) =>
    route.fulfill({
      json: {
        ...policy,
        expiresUnix: until,
        offlineUntilUnix: until,
        sources: [{ ...grant, expiresUnix: until }],
      },
    }),
  );
  const order = {
    format: "outpost-source-schedule-status-1",
    tenant: meta.tenant,
    node: meta.node,
    domain: meta.domain,
    source: grant.node,
    profile: grant.profile,
    configurationDigest: policy.configurationDigest,
    service: "f".repeat(64),
    issuedUnix: now - 120,
    expiresUnix,
    enabled: true,
  };
  status = {
    ...order,
    revision: 1,
    operationId: "1".repeat(64),
    orderDigest: "2".repeat(64),
    phase: "REFUSED",
    refusalReason: "INTERVAL_BELOW_LOCAL_MINIMUM",
    intervalMinutes: 15,
    minimumMinutes: 30,
  };
  await view.locator("#refresh").press("Enter");
  await contains(view, "#schedule-status", "local minimum of 30 min");
  await view.clock.pauseAt(new Date(now * 1000));
  const clear = async (item) => {
    assert(await item.isHidden());
    assert.equal(await item.textContent(), "");
    assert.equal(await item.getAttribute("data-state"), null);
  };
  const noTime = (ru) =>
    ru ? "Нет времени для нового запуска" : "No time for a new backup to start";
  await clear(due);
  await mode.press("ArrowDown");
  assert.equal(await mode.inputValue(), "enable");
  await mode.press("Tab");
  assert.equal(await view.evaluate(() => document.activeElement.id), "schedule-minutes");
  await view.keyboard.type("31");
  await clear(warning);
  await minutes.press("Tab");
  assert.equal(await view.evaluate(() => document.activeElement.id), "schedule-first-start");
  await view.keyboard.press("Tab");
  assert.equal(await view.evaluate(() => document.activeElement.id), "schedule-confirm");
  await view.keyboard.press("Space");
  assert(await field("confirm").isChecked());
  await view.clock.fastForward(999);
  await clear(warning);
  await view.clock.fastForward(1);
  assert(await field("confirm").isChecked());
  assert(await field("send").isEnabled());
  // No edit or refresh at equality. A warning must not silently submit or block a pause.
  assert(await warning.isVisible());
  assert.equal(await warning.getAttribute("role"), "status");
  assert.equal(await warning.getAttribute("data-state"), "insufficient");
  const describedBy = await field("confirm").getAttribute("aria-describedby");
  assert.match(describedBy, /\bschedule-first-warning\b/);
  for (const locale of ["en", "ru"]) {
    const ru = locale === "ru";
    await language.selectOption(locale);
    assert((await warning.innerText()).includes(noTime(ru)));
    assert((await warning.innerText()).includes(ru ? "возобновить" : "resume"));
    await minutes.fill("32");
    assert(!(await field("confirm").isChecked()));
    assert(await warning.isVisible());
    await mode.press("ArrowDown");
    assert.equal(await mode.inputValue(), "pause");
    await clear(warning);
    await mode.press("ArrowUp");
    assert(await warning.isVisible());
    await minutes.fill("29");
    assert(await minutes.evaluate((el) => el.validity.rangeUnderflow));
    await clear(warning);
    await minutes.fill("30");
    await clear(warning);
    assert.equal(await minutes.getAttribute("min"), "30");
    assert((await minutes.evaluate((el) => el.labels[0].innerText)).includes("30-525600"));
    const minimum = field("details").locator('dt[data-i18n="scheduleMinimum"] + dd');
    assert.equal(await minimum.innerText(), "30");
    await minutes.fill("31");
    assert(await warning.isVisible());
  }
  await view.clock.resume();
  // Same interval, three installation times. Using issue time or current time
  // would incorrectly collapse all three outcomes into one.
  for (const [index, offset] of [-1, 0, 1, null].entries()) {
    const appliedUnix = offset === null ? now : expiresUnix - 32 * 60 + offset;
    status = {
      ...order,
      phase: "APPLIED",
      enabled: offset !== null,
      revision: index + 2,
      localRevision: index + 5,
      operationId: String(2 * index + 3).repeat(64),
      orderDigest: (2 * index + 4).toString(16).repeat(64),
      intervalMinutes: 32,
      appliedUnix,
    };
    await field("refresh").press("Enter");
    await contains(view, "#schedule-details", status.operationId);
    await clear(warning);
    assert.equal(await minutes.getAttribute("min"), "15");
    if (offset === null) {
      await clear(due);
      assert.equal(await due.getAttribute("data-unix"), null);
      continue;
    }
    assert(await due.isVisible());
    assert.equal(await due.getAttribute("data-state"), offset < 0 ? "possible" : "insufficient");
    assert.equal(await due.getAttribute("data-unix"), String(expiresUnix + offset));
    for (const locale of ["en", "ru"]) {
      const ru = locale === "ru";
      await language.selectOption(locale);
      const text = await due.textContent();
      const when = await view.evaluate(
        (unix) =>
          new Date(unix * 1000).toLocaleString(document.documentElement.lang, {
            timeZoneName: "short",
          }),
        expiresUnix + offset,
      );
      assert(text.includes(when));
      assert(text.includes(ru ? "Первый возможный новый запуск" : "First possible new backup"));
      assert.equal(text.includes(noTime(ru)), offset >= 0);
    }
  }
  // The last observed order is an acknowledged pause. Exercise an owner
  // request, drop its reply, and require a readback without another POST.
  const paused = status;
  const first = field("first-start");
  const confirm = field("confirm");
  await language.selectOption("en");
  await mode.selectOption("enable");
  assert.equal(await first.inputValue(), "interval");
  assert(await warning.isVisible());
  await confirm.check();
  await first.selectOption("now");
  assert(!(await confirm.isChecked()));
  await clear(warning);
  await contains(view, "#schedule-confirm-text", "request the first backup");
  await confirm.check();
  await minutes.fill("45");
  assert(!(await confirm.isChecked()));
  await mode.selectOption("pause");
  assert(await first.isHidden());
  assert.equal(await first.inputValue(), "interval");
  await mode.selectOption("enable");
  await first.selectOption("now");
  await confirm.check();
  await field("refresh").click();
  await contains(view, "#schedule-details", paused.operationId);
  assert(!(await confirm.isChecked()));
  assert.equal(await first.inputValue(), "interval");
  await mode.selectOption("enable");
  await minutes.fill("45");
  await first.selectOption("now");
  await clear(warning);
  const sent = [];
  let reads = 0;
  await view.route(url, async (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      reads++;
      return route.fulfill({ json: status });
    }
    if (req.method() !== "POST") {
      unexpected.push([req.method(), req.url()]);
      return route.abort("blockedbyclient");
    }
    const body = req.postDataJSON();
    sent.push(body);
    status = {
      ...order,
      format: "outpost-source-schedule-status-2",
      phase: "PENDING",
      revision: paused.revision + 1,
      operationId: body.operationId,
      orderDigest: "b".repeat(64),
      intervalMinutes: body.intervalMinutes,
      startNow: true,
    };
    return route.abort("failed");
  });
  await confirm.check();
  await field("send").click();
  await contains(view, "#schedule-status", "Waiting for the source");
  assert.equal(reads, 2);
  assert.equal(sent.length, 1);
  assert.match(sent[0].operationId, /^[0-9a-f]{64}$/);
  assert.deepEqual(sent[0], {
    format: "outpost-source-schedule-control-2",
    operationId: status.operationId,
    expectedRevision: paused.revision,
    source: paused.source,
    profile: paused.profile,
    configurationDigest: paused.configurationDigest,
    enabled: true,
    intervalMinutes: 45,
    startNow: true,
  });
  assert(!(await confirm.isChecked()));
  await mode.selectOption("enable");
  assert(await field("first-start-now").evaluate((option) => option.disabled));
  await first.press("ArrowDown");
  assert.equal(await first.inputValue(), "interval");
  await clear(due);
  status = { ...status, phase: "APPLIED", appliedUnix: now, localRevision: 10 };
  await field("refresh").click();
  await contains(view, "#schedule-status", "confirmed schedule installation");
  await mode.selectOption("enable");
  assert(await field("first-start-now").evaluate((option) => option.disabled));
  await first.press("ArrowDown");
  assert.equal(await first.inputValue(), "interval");
  assert.equal(await due.getAttribute("data-state"), "requested");
  assert.equal(await due.getAttribute("data-unix"), String(now));
  await contains(view, "#schedule-first-due", "First run requested");
  await language.selectOption("ru");
  await contains(view, "#schedule-first-due", "Первый запуск запрошен");
  await language.selectOption("en");
  const valid = status;
  for (const bad of [
    { ...valid, startNow: false },
    { ...valid, startNow: undefined },
    { ...valid, enabled: false },
    { ...valid, format: paused.format },
    { ...paused, startNow: false },
  ]) {
    status = bad;
    await field("refresh").click();
    await contains(view, "#schedule-status", "request or response is invalid");
    assert(await field("form").isHidden());
    await clear(due);
  }
  assert.equal(sent.length, 1);
  assert.deepEqual(unexpected, []);
}

async function checkSchedulePairs(view, meta) {
  const tenant = meta.tenant,
    source = "a".repeat(64),
    profile = "b".repeat(64);
  const expiresUnix = Math.floor(Date.now() / 1000) + 600;
  const nodes = meta.url + "/api/v1/tenants/" + tenant + "/nodes";
  const pairs = [
    { node: meta.node, domain: meta.domain, digest: "c".repeat(64), revision: 3 },
    { node: "d".repeat(64), domain: meta.otherDomain, digest: "e".repeat(64), revision: 17 },
  ];
  const started = Promise.withResolvers(),
    release = Promise.withResolvers();
  const writes = [];
  await view.route("**/nodes/**", (route) => {
    writes.push({ unexpected: route.request().url() });
    return route.abort("blockedbyclient");
  });
  await view.route(nodes + "?limit=32", (route) =>
    route.fulfill({
      json: {
        format: "outpost-management-nodes-1",
        revision: 1,
        items: pairs.map(({ node, domain }) => ({ node, domains: [domain], class: "trusted" })),
      },
    }),
  );
  for (const pair of pairs) {
    const { node, domain, revision, digest: configurationDigest } = pair;
    const scope = { tenant, node, domain, configurationDigest };
    const path = nodes + "/" + node + "/domains/" + domain;
    pair.url = path + "/source-schedule";
    const policy = {
      ...scope,
      format: "outpost-management-domain-policy-1",
      configurationRevision: 2,
      configurationState: "ACTIVE",
      transferState: "ACTIVE",
      expiresUnix,
      offlineUntilUnix: expiresUnix,
      repository: "1".repeat(64),
      writerEpoch: 1,
      capabilities: [],
      targets: [],
      nodes: [source, node].map((id) => ({ id, class: "trusted" })),
      sources: [
        { node: source, profile, ingress: node, state: "ACTIVE", revision: 1, expiresUnix },
      ],
      placement: {
        domain,
        holders: [node],
        transit: [source],
        allowedClasses: ["trusted"],
        edges: [{ from: source, to: node, mode: "push" }],
      },
    };
    let status = {
      ...scope,
      format: "outpost-source-schedule-status-1",
      source,
      profile,
      service: "f".repeat(64),
      expiresUnix,
      revision,
      phase: "NONE",
      enabled: false,
      intervalMinutes: 0,
    };
    await view.route(path + "/*", async (route) => {
      const request = route.request();
      if (request.method() === "GET") {
        if (request.url() === path + "/policy") return route.fulfill({ json: policy });
        if (request.url() === pair.url) return route.fulfill({ json: status });
        return route.fulfill({ status: 404, json: unavailableError });
      }
      const body = request.postDataJSON();
      writes.push({ url: request.url(), method: request.method(), body });
      status = {
        ...status,
        phase: "PENDING",
        revision: revision + 1,
        enabled: body.enabled,
        intervalMinutes: body.intervalMinutes,
        operationId: body.operationId,
        orderDigest: String(writes.length).repeat(64),
        issuedUnix: Math.floor(Date.now() / 1000),
      };
      if (pair === pairs[0]) {
        started.resolve();
        await release.promise;
      }
      return route.fulfill({ json: status });
    });
  }
  const details = view.locator("#schedule-details");
  const check = async (pair, revision) => {
    await contains(view, "#schedule-details", pair.digest);
    assert.equal(await view.locator("#domain").inputValue(), pair.domain);
    assert.equal(await view.locator("#node").inputValue(), pair.node);
    const visible = await details
      .locator("dt")
      .evaluateAll((terms) =>
        Object.fromEntries(
          terms
            .filter((t) => t.nextElementSibling.getClientRects().length)
            .map((t) => [t.dataset.i18n, t.nextElementSibling.innerText]),
        ),
      );
    const expected = {
      tenant,
      domain: pair.domain,
      scheduleReceiver: pair.node,
      source,
      profile,
      scheduleDigest: pair.digest,
      revision: String(revision),
    };
    for (const [key, value] of Object.entries(expected)) assert.equal(visible[key], value, key);
  };
  const [a, b] = pairs;
  const select = view.locator("#node"),
    mode = view.locator("#schedule-mode");
  const minutes = view.locator("#schedule-minutes"),
    confirm = view.locator("#schedule-confirm");
  const send = view.locator("#schedule-send");
  await view.goto(meta.url);
  await select.selectOption(a.node);
  await check(a, a.revision);
  await mode.selectOption("enable");
  await minutes.fill("37");
  await confirm.check();
  const headers = (request) => assert.equal(request.headers()["x-outpost-request"], "1");
  const late = await readReply(
    view,
    a.url,
    "POST",
    200,
    async () => {
      try {
        await send.press("Enter");
        await sessionDeadline(started.promise);
        await select.selectOption(b.node);
        await check(b, b.revision);
        assert.equal(await mode.inputValue(), "");
        assert.equal(await minutes.inputValue(), "1440");
        assert(!(await confirm.isChecked()));
        await mode.selectOption("pause");
        await minutes.fill("83");
        await confirm.check();
      } finally {
        release.resolve();
      }
    },
    headers,
  );
  await check(b, b.revision);
  assert(!(await details.innerText()).includes(late.operationId));
  assert(await confirm.isChecked());
  const saved = await readReply(view, b.url, "POST", 200, () => send.press("Enter"), headers);
  await contains(view, "#schedule-details", saved.operationId);
  await check(b, b.revision + 1);
  assert.notEqual(saved.operationId, late.operationId);
  assert.equal(writes.length, 2);
  for (const [i, pair] of pairs.entries()) {
    const operationId = [late, saved][i].operationId;
    assert.match(operationId, /^[0-9a-f]{64}$/);
    assert.deepEqual(writes[i], {
      url: pair.url,
      method: "POST",
      body: {
        format: "outpost-source-schedule-control-1",
        operationId,
        source,
        profile,
        configurationDigest: pair.digest,
        expectedRevision: pair.revision,
        enabled: i === 0,
        intervalMinutes: i === 0 ? 37 : 83,
      },
    });
  }
}

async function checkSourceObservation(view, meta, domainURL) {
  const url = domainURL + "/source-schedule";
  const observationURL = url + "/observation";
  const panel = view.locator("#source-observation");
  const language = view.locator("#language");
  const reload = view.locator("#schedule-refresh");
  const details = view.locator("#observation-details");
  const field = (key) => details.locator(`dt[data-i18n="${key}"] + dd`).innerText();
  const status = (state) => view.locator(`#observation-status[data-state="${state}"]`).waitFor();
  const seen = [];
  let response;
  let delay;
  await view.route("**/source-schedule/observation", async (route) => {
    const request = route.request();
    seen.push([request.url(), request.method()]);
    const result = response;
    if (delay) {
      delay.started.resolve();
      await delay.release.promise;
    }
    return result ? route.fulfill(result) : route.abort("failed");
  });
  await view.goto(meta.url);
  let policy;
  const absent = await readReply(view, url, "GET", 404, async () => {
    policy = await readReply(view, domainURL + "/policy", "GET", 200, () =>
      selectScope(view, meta),
    );
  });
  assert.deepEqual(absent, unavailableError);
  const now = Math.floor((await view.evaluate(() => Date.now())) / 1000);
  const [grant] = policy.sources;
  const scope = {
    tenant: meta.tenant,
    node: meta.node,
    domain: meta.domain,
    source: grant.node,
    profile: grant.profile,
  };
  const order = {
    format: "outpost-source-schedule-status-1",
    ...scope,
    service: "3".repeat(64),
    configurationDigest: policy.configurationDigest,
    expiresUnix: Math.min(grant.expiresUnix, policy.offlineUntilUnix),
    revision: 4,
    phase: "PENDING",
    enabled: true,
    intervalMinutes: 45,
    operationId: "4".repeat(64),
    orderDigest: "5".repeat(64),
    issuedUnix: now - 310,
  };
  let assignment = order;
  await view.route(url, (route) => {
    assert.equal(route.request().method(), "GET");
    return route.fulfill({ json: assignment });
  });
  await view.locator("#refresh").press("Enter");
  await contains(view, "#schedule-status", "Waiting for the source");
  assert(await panel.isHidden());
  assert.equal(seen.length, 0);

  const installed = { ...order, phase: "APPLIED", appliedUnix: now - 300, localRevision: 7 };
  assignment = installed;
  const observation = {
    format: "outpost-source-observation-1",
    ...scope,
    operationId: order.operationId,
    revision: order.revision,
    orderDigest: order.orderDigest,
    localRevision: 8,
    observedUnix: now - 3,
    updatedUnix: now - 6,
    enabled: false,
    hold: true,
    blocked: true,
    phase: "PAUSED",
    nextUnix: now + 90,
    lastSequence: 11,
    lastGeneration: meta.generation,
    lastCompletedUnix: now - 120,
    attempts: 2,
    errorCode: "CAPACITY",
    signature: Buffer.alloc(64, 1).toString("base64"),
  };
  const empty = {
    format: "outpost-source-observation-view-1",
    ...scope,
    configurationDigest: order.configurationDigest,
    revision: order.revision,
    orderDigest: order.orderDigest,
    state: "NONE",
  };
  const sample = { ...empty, state: "CURRENT", observation };
  const read = async (result, state) => {
    const before = seen.length;
    response = result;
    await Promise.all([view.waitForRequest(observationURL), reload.press("Enter")]);
    await status(state);
    assert.equal(seen.length, before + 1);
    assert(await view.locator("#schedule-mode").isEnabled());
    if (!["CURRENT", "STALE"].includes(state)) assert.equal(await details.textContent(), "");
  };
  await read({ json: empty }, "NONE");
  await contains(view, "#schedule-status", "confirmed schedule installation");
  await read({ status: 404, json: unavailableError }, "UNAVAILABLE");
  await read({ status: 403, json: { ...unavailableError, code: "DENIED" } }, "DENIED");
  await read(null, "OFFLINE");
  for (const invalid of [
    { ...sample, domain: meta.otherDomain },
    { ...sample, configurationDigest: "0".repeat(64) },
    { ...sample, state: "NONE" },
    ...[
      { orderDigest: "f".repeat(64) },
      { localRevision: installed.localRevision },
      { enabled: true },
      { updatedUnix: installed.appliedUnix - 1 },
      { lastSequence: 0 },
      { errorCode: "UNRECOGNIZED" },
      { signature: "invalid" },
    ].map((patch) => ({ ...sample, observation: { ...observation, ...patch } })),
  ])
    await read({ json: invalid }, "INVALID");

  await read({ json: sample }, "CURRENT");
  const calls = seen.length;
  for (const locale of ["en", "ru"]) {
    const ru = locale === "ru";
    await language.selectOption(locale);
    await status("CURRENT");
    await contains(
      view,
      "#schedule-details",
      ru ? "Включить копирование" : "Enable scheduled backups",
    );
    await contains(
      view,
      "#schedule-status",
      ru ? "подтвердил установку" : "confirmed schedule installation",
    );
    assert.equal(
      await view.locator('#schedule-details dt[data-i18n="scheduleLocal"] + dd').innerText(),
      "7",
    );
    assert.equal(await field("observationRevision"), "8");
    assert.equal(await field("observationEnabled"), ru ? "Нет" : "No");
    assert.equal(await field("observationHold"), ru ? "Да" : "Yes");
    assert.equal(await field("observationBlocked"), ru ? "Да" : "Yes");
    assert.equal(await field("status"), ru ? "Приостановлено" : "Paused");
    assert.equal(await field("error"), "CAPACITY");
    assert.equal(await field("attempts"), "2");
    assert.equal(await field("observationGeneration"), meta.generation);
    assert.equal(await field("observationSequence"), "11");
    assert.match(await field("observationAge"), /^\d+ [sс]$/u);
    for (const [key, time] of [
      ["observed", observation.observedUnix],
      ["observationLast", observation.lastCompletedUnix],
      ["observationPausedTime", observation.nextUnix],
    ]) {
      const expected = await view.evaluate(
        ([at, lang]) => new Date(at * 1000).toLocaleString(lang, { timeZoneName: "short" }),
        [time, locale],
      );
      assert.equal(await field(key), expected);
    }
    assert.match(await details.innerText(), ru ? /не подтверждает полноту/ : /does not prove/);
    assert(!(await panel.textContent()).includes(observation.signature));
    assert(await panel.evaluate((n) => n.scrollWidth <= n.clientWidth));
  }
  assert.equal(seen.length, calls);
  await read({ json: { ...sample, state: "STALE" } }, "STALE");
  await contains(view, "#observation-status", "устаревшие данные");
  assert.equal(await field("observationGeneration"), meta.generation);
  await language.selectOption("en");
  await contains(view, "#observation-status", "Historical observation");
  await read(
    {
      json: {
        ...sample,
        observation: {
          ...observation,
          observedUnix: now - 121,
          updatedUnix: now - 125,
          lastCompletedUnix: now - 130,
        },
      },
    },
    "STALE",
  );
  await read(
    {
      json: {
        ...sample,
        observation: { ...observation, hold: false, observedUnix: now - 1, updatedUnix: now - 1 },
      },
    },
    "CURRENT",
  );
  await contains(view, "#observation-details", "remains paused until a new assignment");
  assert.equal(await field("observationHold"), "No");
  assert.equal(await field("observationEnabled"), "No");

  // A slow observation must not block a refresh or attach to a later order.
  delay = { started: Promise.withResolvers(), release: Promise.withResolvers() };
  response = { json: sample };
  const late = await readReply(view, observationURL, "GET", 200, async () => {
    try {
      await reload.press("Enter");
      await sessionDeadline(delay.started.promise);
      await status("LOADING");
      assignment = {
        ...order,
        revision: 5,
        operationId: "a".repeat(64),
        orderDigest: "b".repeat(64),
        issuedUnix: now - 2,
      };
      await reload.press("Enter");
      await contains(view, "#schedule-status", "Waiting for the source");
      assert(await panel.isHidden());
    } finally {
      delay.release.resolve();
    }
  });
  assert.deepEqual(late, sample);
  delay = null;
  await contains(view, "#schedule-details", assignment.operationId);
  assert(await panel.isHidden());
  assert.equal(await details.textContent(), "");
  assignment = { ...assignment, phase: "APPLIED", appliedUnix: now - 1, localRevision: 9 };
  await read({ json: sample }, "INVALID");
  const current = {
    ...scope,
    revision: assignment.revision,
    orderDigest: assignment.orderDigest,
  };
  const retry = {
    format: observation.format,
    ...current,
    operationId: assignment.operationId,
    localRevision: 9,
    observedUnix: now,
    updatedUnix: now,
    enabled: true,
    hold: false,
    blocked: false,
    phase: "RETRY_WAIT",
    nextUnix: now + 90,
    retryUnix: now + 30,
    lastSequence: 0,
    attempts: 1,
    errorCode: "TIMEOUT",
    signature: observation.signature,
  };
  await read({ json: { ...sample, ...current, observation: retry } }, "CURRENT");
  assert.equal(await field("status"), "Waiting to retry");
  assert.equal(await field("observationLast"), "Unknown");
  assert.equal(await field("error"), "TIMEOUT");
  assert.notEqual(await field("observationRetry"), "Unknown");
  const before = seen.length;
  await view.locator("#domain").selectOption(meta.otherDomain);
  await contains(view, "#report-state", "No signed report");
  assert(await panel.isHidden());
  assert.equal(await details.textContent(), "");
  assert.equal(seen.length, before);
  assert(seen.every(([target, method]) => target === observationURL && method === "GET"));
}

async function checkSourceScheduleExpiry(view, meta, domainURL) {
  const url = domainURL + "/source-schedule";
  const pullURL = domainURL + "/report-pull";
  const scope = { tenant: meta.tenant, node: meta.node, domain: meta.domain };
  const writes = [],
    reads = [];
  const mode = view.locator("#schedule-mode");
  const minutes = view.locator("#schedule-minutes");
  const confirm = view.locator("#schedule-confirm");
  const collect = view.locator("#pull-collect");
  const refresh = view.locator("#refresh");
  const language = view.locator("#language");
  const checkOtherControls = async () => {
    await contains(view, "#notice", "View loaded");
    assert.notEqual(await view.locator("#notice").getAttribute("data-level"), "error");
    await contains(view, "#report-state", "STALE");
    await collect.waitFor();
    assert(await collect.isEnabled());
    assert(await view.locator("#kind").isEnabled());
    await view.locator("#kind").selectOption("maintenance");
    assert(await view.locator("#command-form button[type=submit]").isEnabled());
    await checkConfigAccess(view, false);
  };
  await view.clock.install();
  await view.route(pullURL, async (route) => {
    const request = route.request();
    if (request.method() !== "GET")
      writes.push([request.url(), request.method(), request.postDataJSON()]);
    return route.fulfill({
      json: {
        format: "outpost-report-pull-status-1",
        ...scope,
        enabled: false,
        intervalSeconds: 120,
        phase: writes.length ? "DELIVERED" : "IDLE",
        revision: 1 + writes.length,
        lastAttemptUnix: 0,
        lastSuccessUnix: 0,
        errorCode: "",
      },
    });
  });
  await view.goto(meta.url);
  await language.selectOption("en");
  let policy;
  const unavailable = await readReply(view, url, "GET", 404, async () => {
    policy = await readReply(view, domainURL + "/policy", "GET", 200, () =>
      selectScope(view, meta),
    );
  });
  assert.deepEqual(unavailable, unavailableError);
  assert(await view.locator("#source-schedule").isHidden());
  await checkOtherControls();
  const now = Math.floor((await view.evaluate(() => Date.now())) / 1000);
  const [grant] = policy.sources;
  assert(Math.min(grant.expiresUnix, policy.offlineUntilUnix) > now + 181);
  let status = {
    format: "outpost-source-schedule-status-1",
    ...scope,
    source: grant.node,
    profile: grant.profile,
    configurationDigest: policy.configurationDigest,
    service: "3".repeat(64),
    expiresUnix: now + 180,
    revision: 4,
    phase: "APPLIED",
    enabled: true,
    intervalMinutes: 45,
    operationId: "4".repeat(64),
    orderDigest: "5".repeat(64),
    issuedUnix: now - 60,
    appliedUnix: now - 30,
    localRevision: 7,
  };
  await view.route(url, (route) => {
    const request = route.request();
    if (request.method() !== "GET") {
      writes.push([request.url(), request.method()]);
      return route.abort("blockedbyclient");
    }
    reads.push(request.url());
    return route.fulfill({ json: status });
  });
  const reload = async (control) => {
    await Promise.all([view.waitForResponse(url), control.click()]);
    await contains(view, "#schedule-status", "confirmed schedule installation");
    await collect.waitFor();
  };
  const choose = async () => {
    await mode.selectOption("pause");
    await minutes.fill("123");
    await confirm.check();
  };
  const reset = async () => {
    assert.equal(await mode.inputValue(), "");
    assert.equal(await minutes.inputValue(), "45");
    assert(!(await confirm.isChecked()));
  };
  await reload(refresh);
  await choose();
  await reload(collect);
  assert.equal(await mode.inputValue(), "pause");
  assert.equal(await minutes.inputValue(), "123");
  assert(!(await confirm.isChecked()));
  await confirm.check();
  await view.locator("#domain").selectOption(meta.otherDomain);
  await contains(view, "#report-state", "No signed report");
  assert.equal(await mode.inputValue(), "");
  assert(!(await confirm.isChecked()));
  await view.locator("#domain").selectOption(meta.domain);
  await contains(view, "#schedule-status", "confirmed schedule installation");
  await reset();
  await choose();
  status = { ...status, service: "6".repeat(64) };
  await reload(refresh);
  await reset();
  await choose();
  status = { ...status, revision: 5, operationId: "7".repeat(64), orderDigest: "8".repeat(64) };
  await reload(refresh);
  await reset();
  await choose();
  await view.locator("#schedule-send").focus();
  const observed = await view.locator("#report-age").innerText();
  await view.clock.fastForward(181000);
  await contains(view, "#schedule-status", "Schedule authorization has expired");
  assert.equal(await view.evaluate(() => document.activeElement.id), "schedule-status");
  assert(await view.locator("#schedule-form").isHidden());
  assert(await view.locator("#schedule-send").isDisabled());
  assert(!(await confirm.isChecked()));
  assert.equal(await view.locator("#report-age").innerText(), observed);
  await checkOtherControls();
  await language.selectOption("ru");
  await contains(view, "#schedule-status", "срок управления расписанием истёк");
  await contains(view, "#schedule-status", "не подтверждает создание копии");
  await language.selectOption("en");
  await contains(view, "#schedule-status", "Schedule authorization has expired");
  assert.equal(reads.length, 5);
  assert.deepEqual(writes, [
    [
      pullURL,
      "POST",
      {
        format: "outpost-report-pull-control-1",
        action: "collect",
        expectedRevision: 1,
      },
    ],
  ]);
}
async function sessionDeadline(pending) {
  let timer;
  try {
    return await Promise.race([
      pending,
      new Promise((_, reject) => {
        // Capture the specific wait site even if the timeout fires later.
        const timeout = new Error("Delayed response timed out");
        timer = setTimeout(() => reject(timeout), 5000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

// Keep the actual browser fetch paused while the view changes. Bind
// completion and actor to that one request, including the body the page saw.
async function holdAuthorityCheck(view, trigger, change) {
  const url = new URL("/api/v1/session", view.url()).href;
  const probe = await view.evaluateHandle(observeSessionReply, url);
  const gate = Promise.withResolvers();
  const intercepted = Promise.withResolvers();
  const forwarded = Promise.withResolvers();
  const hold = async (route) => {
    intercepted.resolve(route.request());
    await gate.promise;
    try {
      await route.continue();
      forwarded.resolve();
    } catch (error) {
      forwarded.resolve(error);
    }
  };
  try {
    await view.route(url, hold, { times: 1 });
    const [request] = await Promise.all([sessionDeadline(intercepted.promise), trigger()]);
    assert.equal(request.method(), "GET");
    assert.equal(request.url(), url);
    let released = false;
    const release = async () => {
      assert(!released);
      released = true;
      const finished = view.waitForEvent("requestfinished", {
        predicate: (item) => item === request,
        timeout: 5000,
      });
      gate.resolve();
      const [done, error] = await Promise.all([finished, forwarded.promise]);
      if (error) throw error;
      assert.equal(done, request);
      const response = await request.response();
      assert.equal(response?.status(), 200);
      assert.equal(response.request(), request);
      assert.equal(await response.finished(), null);
      assert.equal(request.failure(), null);
      const actor = await probe.evaluate((item) => item.read());
      console.log("SESSION_REPLY_PASS requests=1 status=200 actor=verified");
      return actor;
    };
    const result = await change(() => sessionDeadline(release()));
    assert(released);
    return result;
  } finally {
    gate.resolve();
    try {
      await view.unroute(url, hold);
    } finally {
      try {
        await probe.evaluate((item) => item.restore());
      } finally {
        await probe.dispose();
      }
    }
  }
}

async function changeDuringAuthorityCheck(view, trigger, change) {
  return holdAuthorityCheck(view, trigger, async (release) => {
    await change();
    return release();
  });
}
// Persist only ordinals and optional RGB pairs. Never guess a cell
// for a frame, a shadow tree, a repeated target or an ambiguous selector.
async function locateContrastCells(page, nodes) {
  assert(nodes.length <= 4096);
  const selectors = nodes.map(({ target }) =>
    Array.isArray(target) && target.length === 1 && typeof target[0] === "string"
      ? target[0]
      : null,
  );
  return page.evaluate((targets) => {
    const tables = Array.from(document.querySelectorAll("table"));
    const seen = new Set();
    const cells = [];
    const colors = [];
    const rgb = (value) => {
      const match = /^rgb\((\d+), (\d+), (\d+)\)$/.exec(value);
      if (!match) return null;
      const channels = match.slice(1).map(Number);
      return channels.every((n) => n <= 255) ? channels : null;
    };
    // Computed CSS for plain cell text only. No inference about clipped or covered pixels.
    const plainColors = (element, cell, table) => {
      if (
        element !== cell ||
        cell.childElementCount ||
        !cell.textContent.trim() ||
        table.querySelector("col, colgroup")
      )
        return null;
      const text = getComputedStyle(cell);
      const foreground = rgb(text.color);
      if (
        !foreground ||
        text.textShadow !== "none" ||
        ![text.color, "currentcolor"].includes(text.webkitTextFillColor) ||
        text.webkitTextStrokeWidth !== "0px"
      )
        return null;
      let background = null;
      // Check ancestor compositing even above the first opaque background.
      for (let layer = cell; layer; layer = layer.parentElement) {
        const style = getComputedStyle(layer);
        if (
          style.display === "none" ||
          style.visibility !== "visible" ||
          style.opacity !== "1" ||
          style.filter !== "none" ||
          style.backdropFilter !== "none" ||
          style.mixBlendMode !== "normal" ||
          style.maskImage !== "none" ||
          style.clipPath !== "none" ||
          style.boxShadow !== "none" ||
          style.backgroundImage !== "none" ||
          style.backgroundClip !== "border-box" ||
          getComputedStyle(layer, "::before").content !== "none" ||
          getComputedStyle(layer, "::after").content !== "none"
        )
          return null;
        if (!background && !/^rgba\(\d+, \d+, \d+, 0\)$/.test(style.backgroundColor)) {
          background = rgb(style.backgroundColor);
          if (!background) return null;
        }
      }
      return background ? [...foreground, ...background] : null;
    };
    for (const selector of targets) {
      if (!selector) continue;
      let elements;
      try {
        elements = document.querySelectorAll(selector);
      } catch {
        continue;
      }
      if (elements.length !== 1) continue;
      const element = elements[0];
      const cell = element.closest("td, th");
      if (!cell || seen.has(element)) continue;
      const table = cell.closest("table");
      const row = cell.closest("tr");
      if (!table || !row || row.closest("table") !== table) continue;
      const descendant =
        element === cell ? 0 : Array.from(cell.querySelectorAll("*")).indexOf(element) + 1;
      if (element !== cell && !descendant) continue;
      const key = [tables.indexOf(table) + 1, row.rowIndex + 1, cell.cellIndex + 1, descendant];
      if (
        key.some(
          (value, i) => !Number.isInteger(value) || value < (i === 3 ? 0 : 1) || value > 65535,
        )
      )
        continue;
      seen.add(element);
      cells.push(key);
      colors.push(plainColors(element, cell, table));
    }
    return { cells, colors, unlocated: targets.length - cells.length };
  }, selectors);
}
async function checkAccessibility(page, locale) {
  assert.equal(await page.locator("html").getAttribute("lang"), locale);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  assert(Array.isArray(results.violations) && results.violations.length === 0);
  assert(Array.isArray(results.incomplete));
  // These counts identify work for manual review. Never persist axe DOM or URL fields.
  const incomplete = { rules: results.incomplete.length, nodes: 0, colorContrastNodes: 0 };
  assert.equal(new Set(results.incomplete.map((rule) => rule.id)).size, incomplete.rules);
  for (const rule of results.incomplete) {
    assert(Array.isArray(rule.nodes) && rule.nodes.length > 0);
    incomplete.nodes += rule.nodes.length;
    if (rule.id === "color-contrast") incomplete.colorContrastNodes += rule.nodes.length;
  }
  const targets = results.incomplete.find((rule) => rule.id === "color-contrast")?.nodes ?? [];
  const tableTargets = await locateContrastCells(page, targets);
  assert.equal(tableTargets.cells.length + tableTargets.unlocated, incomplete.colorContrastNodes);
  assert.equal(tableTargets.colors.length, tableTargets.cells.length);
  const samples = await checkCellPaint(page, locale, tableTargets);
  console.log("TABLE_CELL_PAINT", JSON.stringify({ locale, samples }));
  const review = process.env.OUTPOST_REVIEW_COORDINATES;
  if (review) {
    assert(path.isAbsolute(review));
    assert.equal(tableTargets.unlocated, 0);
    const cells = tableTargets.cells;
    const digest = await reviewTableDigest(page, locale, cells);
    await fs.writeFile(
      path.join(review, `review-${locale}.json`),
      JSON.stringify({ digest, cells }),
      { flag: "wx", mode: 0o600 },
    );
  }
  // Keep the text, mixed-content and header results aligned across skipped targets.
  const sample = "#generations tbody tr:first-child td:first-child";
  const probe = await locateContrastCells(
    page,
    [
      [sample],
      [sample],
      ["td"],
      ["main"],
      ["#generations tbody tr:first-child td:last-child"],
      ["["],
      ["iframe", sample],
      ["#generations thead th:first-child"],
    ].map((target) => ({ target })),
  );
  assert.equal(probe.unlocated, 5);
  const table = probe.cells[0][0];
  assert.deepEqual(probe.cells, [
    [table, 2, 1, 0],
    [table, 2, 12, 0],
    [table, 1, 1, 0],
  ]);
  assert.deepEqual(probe.colors, [[22, 22, 22, 255, 255, 255], null, [22, 22, 22, 224, 224, 224]]);
  const measured = tableTargets.colors.filter((pair) => pair !== null).length;
  console.log(
    "AXE_REVIEW",
    locale,
    "contrast",
    incomplete.colorContrastNodes,
    "table",
    tableTargets.cells.length,
    "unlocated",
    tableTargets.unlocated,
    "measured",
    measured,
    "unresolved",
    incomplete.colorContrastNodes - measured,
  );
  await fs.writeFile(
    path.join(root, `axe-${locale}.json`),
    JSON.stringify({ violations: [], incomplete, tableTargets }, null, 2),
  );
}
// Observe the settled Chromium tree. This cannot tell whether a screen reader
// actually announced the update, or in which order it spoke the messages.
async function checkStatusAccess(page, selector, refreshName) {
  const expected = await page.locator(selector).innerText();
  assert(expected.length > 0);
  const client = await page.context().newCDPSession(page);
  try {
    await client.send("Accessibility.enable");
    const { root } = await client.send("DOM.getDocument", { depth: 0 });
    const backendId = async (selector) => {
      const { nodeId } = await client.send("DOM.querySelector", { nodeId: root.nodeId, selector });
      assert(nodeId, "missing notice or focused refresh button");
      const { node } = await client.send("DOM.describeNode", { nodeId });
      return node.backendNodeId;
    };
    const statusId = await backendId(selector);
    const buttonId = await backendId("#refresh:focus-visible");
    const property = (node, name) => node.properties?.find((p) => p.name === name)?.value.value;
    const deadline = performance.now() + 3000;
    let failure;
    do {
      const { nodes } = await client.send("Accessibility.getFullAXTree");
      const exposed = (id) => nodes.find((n) => !n.ignored && n.backendDOMNodeId === id);
      const status = exposed(statusId);
      const button = exposed(buttonId);
      if (status?.role.value !== "status" || property(status, "live") !== "polite") {
        failure = "missing polite status in accessibility tree";
      } else if (
        button?.role.value !== "button" ||
        button.name?.value !== refreshName ||
        property(button, "disabled") === true ||
        property(button, "focused") !== true
      ) {
        failure = "missing focused refresh button in accessibility tree";
      } else {
        const text = nodes.filter(
          (n) => !n.ignored && n.role.value === "StaticText" && status.childIds?.includes(n.nodeId),
        );
        if (text.length === 1 && text[0].name?.value === expected) return;
        failure = "incomplete or stale accessible status text";
      }
      await page.evaluate(() => new Promise(requestAnimationFrame));
    } while (performance.now() < deadline);
    throw new Error(failure);
  } finally {
    await client.detach();
  }
}
async function checkClippedAction(page, panel, action) {
  // Position the outer viewport only. The key must reveal the action on both inner axes.
  await panel.locator(".table-wrap").scrollIntoViewIfNeeded();
  assert(
    await action.evaluate((el) => {
      const wrap = el.closest(".table-wrap");
      const frame = wrap.getBoundingClientRect();
      const box = el.getBoundingClientRect();
      return box.left >= frame.right && box.top >= frame.bottom;
    }),
  );
  await page.keyboard.press("Shift+Tab");
  assert(
    await action.evaluate((el) => {
      const wrap = el.closest(".table-wrap");
      const frame = wrap.getBoundingClientRect();
      const header = el.closest("table").tHead.rows[0].cells[el.closest("td").cellIndex];
      const head = header.getBoundingClientRect();
      const box = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      const x = box.left + box.width / 2;
      return (
        el.matches(":focus-visible") &&
        style.outlineStyle !== "none" &&
        parseFloat(style.outlineWidth) > 0 &&
        wrap.scrollTop > 0 &&
        wrap.scrollLeft > 0 &&
        getComputedStyle(header).position === "sticky" &&
        Math.abs(head.top - frame.top) <= 1 &&
        header.contains(document.elementFromPoint(x, head.top + head.height / 2)) &&
        box.top >= Math.max(0, head.bottom) - 1 &&
        box.bottom <= Math.min(innerHeight, frame.top + wrap.clientHeight) + 1 &&
        box.left >= Math.max(0, frame.left) - 1 &&
        box.right <= Math.min(innerWidth, frame.left + wrap.clientWidth) + 1 &&
        el.contains(document.elementFromPoint(x, box.top + box.height / 2))
      );
    }),
  );
}
async function checkFocusContrast(page, action, locale, control, row) {
  // A locator screenshot would scroll the action into view. Keep the keyboard's
  // viewport intact and sample the painted pixels without saving another image.
  const png = await page.screenshot({ scale: "css" });
  const minimum = await action.evaluate(async (el, encoded) => {
    const wrap = el.closest(".table-wrap");
    const frame = wrap.getBoundingClientRect();
    const header = el.closest("table").tHead.rows[0].cells[el.closest("td").cellIndex];
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    const width = parseFloat(style.outlineWidth);
    const offset = parseFloat(style.outlineOffset);
    const extent = offset + width;
    const left = frame.left + wrap.clientLeft;
    const top = frame.top + wrap.clientTop;
    if (
      !el.matches(":focus-visible") ||
      style.outlineStyle === "none" ||
      !(width > 0) ||
      !(offset >= 0) ||
      getComputedStyle(header).position !== "sticky" ||
      box.left - extent < Math.max(0, left) ||
      box.right + extent > Math.min(innerWidth, left + wrap.clientWidth) ||
      box.top - extent < Math.max(0, top, header.getBoundingClientRect().bottom) ||
      box.bottom + extent > Math.min(innerHeight, top + wrap.clientHeight)
    )
      return null;

    const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    const image = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
    const canvas = new OffscreenCanvas(image.width, image.height);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(image, 0, 0);
    image.close();
    if (canvas.width !== innerWidth || canvas.height !== innerHeight) return null;
    const linear = (channel) => {
      const c = channel / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    };
    const luminance = (x, y) => {
      const [r, g, b, a] = ctx.getImageData(Math.floor(x), Math.floor(y), 1, 1).data;
      if (a !== 255) return NaN;
      return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
    };
    // Sample straight edges away from rounded corners. Compare the stroke
    // with its actual neighbours on both sides, including the transparent gap.
    const edge = (x, y, dx, dy) => {
      const sample = (d) => luminance(x + dx * d, y + dy * d) + 0.05;
      const stroke = sample(offset + width / 2);
      const ratio = (bg) => Math.max(stroke, bg) / Math.min(stroke, bg);
      return Math.min(ratio(sample(offset / 2)), ratio(sample(extent + 1.5)));
    };
    let lowest = Infinity;
    for (const fraction of [1 / 3, 1 / 2, 2 / 3]) {
      const x = box.left + box.width * fraction;
      const y = box.top + box.height * fraction;
      lowest = Math.min(
        lowest,
        edge(x, box.top, 0, -1),
        edge(x, box.bottom, 0, 1),
        edge(box.left, y, -1, 0),
        edge(box.right, y, 1, 0),
      );
    }
    return lowest;
  }, png.toString("base64"));
  console.log(
    `FOCUS_CONTRAST locale=${locale} control=${control} row=${row} minimum=${Number.isFinite(minimum) ? minimum.toFixed(3) : "unavailable"}`,
  );
  assert(Number.isFinite(minimum) && minimum >= 3);
  assert(["en", "ru"].includes(locale));
  assert(["button", "summary"].includes(control));
  assert([50, 51].includes(row));
  assert(
    !focusContrast.some(
      (sample) => sample.locale === locale && sample.control === control && sample.row === row,
    ),
  );
  focusContrast.push({ locale, control, row, minimum });
}
// The application consumes a no-store response stream. Keep a copy of that
// same response before the reader starts, even if DevTools evicts the body.
function captureReply({ url, method, status, startup = false, sessionURL = "" }) {
  if (startup && window !== window.top) return;
  const original = window.fetch;
  const copies = new Map([[url, []]]);
  if (sessionURL) copies.set(sessionURL, []);
  window.fetch = function (input, init) {
    const result = original.call(this, input, init);
    const target = input instanceof Request ? input.url : new URL(input, location.href).href;
    const verb = init?.method ?? (input instanceof Request ? input.method : "GET");
    if (copies.has(target) && verb === method) {
      if (startup && !sessionURL) window.fetch = original;
      const matches = copies.get(target);
      // A duplicate is a failed assertion. Keep at most one body per URL.
      matches.push(matches.length ? null : result.then((reply) => reply.clone()).catch(() => null));
    }
    return result;
  };
  const copy = {
    restore() {
      window.fetch = original;
    },
    async read(target = url) {
      const matches = copies.get(target);
      if (matches?.length !== 1) throw new Error("expected one API reply");
      const reply = await matches[0];
      if (
        !reply ||
        reply.url !== target ||
        reply.redirected ||
        reply.status !== status ||
        reply.headers.get("content-type") !== "application/json"
      )
        throw new Error("unexpected API reply");
      const bytes = await reply.arrayBuffer();
      if (!bytes.byteLength || bytes.byteLength > 12 * 1024 * 1024)
        throw new Error("unexpected API reply size");
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    },
  };

  if (startup) {
    window.outpostStartupReply = copy;
    return;
  }
  return copy;
}

async function readStartupSession(view, origin) {
  const url = origin + "/api/v1/session";
  await view.addInitScript(captureReply, { url, method: "GET", status: 200, startup: true });
  const [response] = await Promise.all([
    view.waitForResponse((item) => item.url() === url && item.request().method() === "GET"),
    view.goto(origin),
  ]);
  assert.equal(response.status(), 200);
  assert.equal(await response.finished(), null);
  return view.evaluate(async () => {
    const probe = window.outpostStartupReply;
    delete window.outpostStartupReply;
    return probe.read();
  });
}

async function readReply(view, url, method, status, action, checkPost) {
  const probe = await view.evaluateHandle(captureReply, { url, method, status });
  try {
    const [response] = await Promise.all([
      view.waitForResponse((item) => item.url() === url && item.request().method() === method),
      action(),
    ]);
    assert.equal(response.status(), status);
    if (method === "POST") checkPost(response.request());
    // Chromium can omit the final network event for an intercepted no-store
    // response. Read the same fetch to EOF and validate its complete JSON.
    return await sessionDeadline(probe.evaluate((item) => item.read()));
  } finally {
    await probe.evaluate((item) => item.restore());
    await probe.dispose();
  }
}

// A failed module can prevent the first session read. Retain bounded categories
// and HTTP statuses only, even when the browser error includes private content.
let startupFailure = "";
function observeStartup(view, listURL = "", sessionURL = "") {
  const expected = new Map([listURL, sessionURL].filter(Boolean).map((url) => [url, { calls: 0 }]));
  let first = "",
    complete = false;
  function fail(code) {
    first ||= code;
    startupFailure ||= code;
  }
  function mark(request, code) {
    if (request.method() !== "GET") return;
    const path = new URL(request.url()).pathname;
    const kind =
      path === "/"
        ? "document"
        : path.startsWith("/ui/")
          ? "asset"
          : path === "/api/v1/session"
            ? "session"
            : path.endsWith("/nodes")
              ? "nodes"
              : "";
    if (kind) fail(kind + "-" + code);
  }
  view.on("request", (request) => {
    const match = expected.get(request.url());
    if (match && request.method() === "GET") {
      match.calls++;
      match.request = request;
    }
  });
  view.on("requestfailed", (request) => {
    // This event alone cannot establish whether the page consumed a no-store
    // stream. Only the exact responses checked in-page to EOF qualify.
    if (request === expected.get(request.url())?.response) return;
    mark(request, "transport");
  });
  view.on("response", (response) => {
    const request = response.request();
    const match = expected.get(request.url());
    if (match && request === match.request && response.status() === 200) match.response = request;
    if (response.status() >= 400) mark(response.request(), response.status());
  });
  view.on("pageerror", () => fail("page-error"));
  return {
    async confirm(read, node, tenant, domain) {
      const body = await read(listURL);
      if (sessionURL) {
        const session = await read(sessionURL);
        assert.equal(session?.format, "outpost-management-session-1");
        assert.match(session.actor, /^[0-9a-f]{64}$/);
        assert.deepEqual(session.roles, ["viewer"]);
        assert(session.scopes.some((scope) => scope.tenant === tenant && scope.domain === domain));
      }
      assert.equal(body?.format, "outpost-management-nodes-1");
      assert(
        Array.isArray(body.items) && body.items.filter((item) => item?.node === node).length === 1,
      );
      complete = true;
    },
    check() {
      assert.equal(first, "");
      assert(complete && expected.size > 0);
      for (const match of expected.values()) {
        assert.equal(match.calls, 1);
        assert(match.response && match.request === match.response);
      }
    },
  };
}

let activeCase = "fixture";
async function test(name, fn) {
  activeCase = name;
  startupFailure = "";
  await fn();
  activeCase = "fixture";
  cases.push(name);
  console.log(`PASS ${name}`);
}
try {
  const meta = await ready();
  const tenantURL = meta.url + "/api/v1/tenants/" + meta.tenant;
  const domainURL = tenantURL + "/nodes/" + meta.node + "/domains/" + meta.domain;
  browser = await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage"] });
  browserVersion = browser.version();
  const context = async (role, extra = {}) =>
    browser.newContext({
      ignoreHTTPSErrors: true,
      locale: "en-US",
      viewport: { width: 1280, height: 900 },
      clientCertificates: [{ origin: meta.url, ...meta.clients[role] }],
      ...extra,
    });
  const owner = await context("owner"),
    page = await owner.newPage();
  let pageErrors = 0;
  let remote = 0;
  const observePage = (view) => {
    view.on("pageerror", () => pageErrors++);
    view.on("request", (req) => {
      if (!req.url().startsWith(meta.url + "/")) remote++;
    });
  };
  observePage(page);
  const checkFirstTab = async (locale) => {
    // Inherit the chosen language but start with a fresh keyboard navigation order.
    const view = await owner.newPage();
    observePage(view);
    try {
      await view.setViewportSize({ width: 320, height: 800 });
      await view.goto(meta.url);
      await view.waitForSelector(`#node option[value="${meta.node}"]`, { state: "attached" });
      const savedLanguage = () => localStorage.getItem("outpost-language");
      assert.equal(await page.evaluate(savedLanguage), locale);
      assert.equal(await view.evaluate(savedLanguage), locale);
      assert.equal(await view.locator("html").getAttribute("lang"), locale);
      assert.equal(await view.locator("#language").inputValue(), locale);
      await view.evaluate(() => {
        document.documentElement.style.fontSize = "32px";
      });
      assert(
        await view.locator("header").evaluate((header) => {
          const frame = header.getBoundingClientRect();
          const visible = (el) => {
            const box = el.getBoundingClientRect();
            return (
              box.width > 0 &&
              box.height > 0 &&
              box.left >= frame.left &&
              box.top >= frame.top &&
              box.right <= frame.right &&
              box.bottom <= frame.bottom &&
              el.contains(
                document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2),
              )
            );
          };
          return (
            frame.left >= 0 &&
            frame.top >= 0 &&
            frame.right <= document.documentElement.clientWidth &&
            frame.bottom <= document.documentElement.clientHeight &&
            header.scrollWidth <= header.clientWidth &&
            header.scrollHeight <= header.clientHeight &&
            visible(header) &&
            visible(header.querySelector(".brand")) &&
            visible(header.querySelector("#language"))
          );
        }),
      );
      const name = locale === "ru" ? "Перейти к содержимому" : "Skip to content";
      const link = view.getByRole("link", { name, exact: true });
      assert(await link.evaluate((el) => el.getBoundingClientRect().bottom <= 0));
      assert(await view.evaluate(() => document.activeElement === document.body));
      await view.keyboard.press("Tab");
      assert(
        await link.evaluate((el) => {
          const box = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          const width = parseFloat(style.outlineWidth);
          const extent = width + parseFloat(style.outlineOffset);
          return (
            innerWidth === 320 &&
            innerHeight === 800 &&
            getComputedStyle(document.documentElement).fontSize === "32px" &&
            el.scrollWidth <= el.clientWidth &&
            el.matches(":focus-visible") &&
            style.outlineStyle !== "none" &&
            style.outlineColor !== "rgba(0, 0, 0, 0)" &&
            width > 0 &&
            extent >= width &&
            box.left >= extent &&
            box.top >= extent &&
            box.right + extent <= document.documentElement.clientWidth &&
            box.bottom + extent <= document.documentElement.clientHeight &&
            el.contains(
              document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2),
            )
          );
        }),
      );
      await view.keyboard.press("Enter");
      assert.equal(await view.evaluate(() => document.activeElement.id), "main");
    } finally {
      await view.close();
    }
  };
  await test("latest logical bytes use the retained whole restore for the current trusted generation", async () => {
    const f = meta.latestLogical;
    const isolated = await context("viewer", {
      viewport: { width: 320, height: 800 },
      clientCertificates: [{ origin: f.url, ...f.viewer }],
    });
    try {
      const view = await isolated.newPage();
      view.on("pageerror", () => pageErrors++);
      view.on("request", (req) => {
        if (new URL(req.url()).origin !== f.url || req.method() !== "GET") remote++;
      });
      const base = `${f.url}/api/v1/tenants/${f.tenant}/nodes/${f.node}/domains/${f.domain}`;
      const url = base + "/report";
      const proofURL = base + "/verified-restores";
      const field = view.locator("#space #latest-logical-bytes");
      const check = async (value) => {
        assert.equal(await field.getAttribute("data-bytes"), value);
        for (const locale of ["ru", "en"]) {
          await view.locator("#language").selectOption(locale);
          const ru = locale === "ru";
          const actual = await field.evaluate(
            (el, at) => ({
              bytes: el.getAttribute("data-bytes"),
              heading: el.previousElementSibling.textContent,
              text: el.textContent,
              date: new Date(at * 1000).toLocaleString(document.documentElement.lang, {
                timeZoneName: "short",
              }),
              fits:
                innerWidth === 320 &&
                el.clientWidth > 0 &&
                el.scrollWidth <= el.clientWidth &&
                document.documentElement.scrollWidth <= innerWidth,
            }),
            f.measuredUnix,
          );
          assert(actual.fits);
          assert.equal(actual.bytes, value);
          assert.equal(
            actual.heading,
            ru
              ? "Логический объём последней полной версии домена, байт"
              : "Logical bytes in this domain’s latest complete version",
          );
          const unknown = ru ? "Неизвестно" : "Unknown";
          const source = ru ? "Полное восстановление" : "Full restore";
          assert.equal(
            actual.text,
            value === null ? unknown : `${value} · ${source} ${actual.date}`,
          );
        }
      };

      // Clone both unmodified replies consumed by this viewer, including when
      // the single node and domain are selected automatically during startup.
      await view.addInitScript(captureReply, {
        url,
        sessionURL: proofURL,
        method: "GET",
        status: 200,
        startup: true,
      });
      await view.goto(f.url);
      await view.waitForSelector(`#node option[value="${f.node}"]`, { state: "attached" });
      if ((await view.locator("#node").inputValue()) !== f.node)
        await view.locator("#node").selectOption(f.node);
      if ((await view.locator("#domain").inputValue()) !== f.domain)
        await view.locator("#domain").selectOption(f.domain);
      await contains(view, "#report-state", "Current when retrieved");
      await contains(view, "#notice", "View loaded");
      const [original, verified] = await view.evaluate(async (proof) => {
        const captured = window.outpostStartupReply;
        captured.restore();
        delete window.outpostStartupReply;
        return Promise.all([captured.read(), captured.read(proof)]);
      }, proofURL);
      assert.equal(original.inventoryState, "OBSERVED");
      assert.equal(original.state, "CURRENT");
      assert.equal(verified.documentDigest, original.documentDigest);
      const matches = (g) => g.target === f.node && g.generation === f.generation;
      const local = (r) => r.generations.find(matches);
      const observation = (p) => p.items.find(matches);
      const selected = observation(verified);
      const whole = selected.logicalMeasurement;
      assert.equal(local(original).status, "COMPLETE");
      assert.equal(selected.scope, "SELECTED_VERSIONS");
      assert.notEqual(selected.operationId, whole.operationId);
      assert(selected.verifiedUnix > whole.measuredUnix);
      assert.equal(whole.measuredUnix, f.measuredUnix);
      assert.equal(whole.logicalBytes, f.bytes);
      assert.equal(f.bytes, "9007199254740993");
      await check(f.bytes);

      // Alter only projections of this pair. No additional restore is submitted.
      let report, proof;
      let sequence = original.sequence;
      await view.route(url, (route) => route.fulfill({ json: report }));
      await view.route(proofURL, (route) => route.fulfill({ json: proof }));
      const refresh = async (change, value = null) => {
        report = structuredClone(original);
        proof = structuredClone(verified);
        report.sequence = ++sequence;
        report.documentDigest = proof.documentDigest = randomBytes(32).toString("hex");
        const command = report.commands.find((c) => c.operationId === whole.operationId);
        change(local(report), observation(proof), command.restore.restored);
        await Promise.all([view.waitForResponse(url), view.locator("#refresh").press("Enter")]);
        await contains(view, "#notice", "View loaded");
        await check(value);
      };
      await refresh((g) => {
        report.generations.push({
          ...g,
          generation: randomBytes(32).toString("hex"),
          sequence: g.sequence + 1,
        });
      });
      await refresh((g, entry, result) => {
        entry.logicalMeasurement.logicalBytes = "0";
        result.restored.bytes = 0;
      }, "0");
      await refresh((g) => {
        report.generations.push({ ...g, generation: randomBytes(32).toString("hex") });
      });
      await refresh((g, entry) => {
        g.target = entry.target = randomBytes(32).toString("hex");
      });
      await refresh(() => {
        report.inventoryState = "UNAVAILABLE";
      });
      await refresh(() => {
        report.state = "STALE";
      });
      await refresh(() => {
        report.configurationRevision++;
      });
      await refresh(() => {
        proof.documentDigest = original.documentDigest;
      });
      await refresh((g, entry, result) => {
        result.epoch++;
      });
      await refresh((g, entry, result) => {
        result.sequence++;
      });
      // A newer incomplete transfer is not the latest complete generation.
      await refresh((g) => {
        report.generations.push({
          ...g,
          generation: randomBytes(32).toString("hex"),
          sequence: g.sequence + 1,
          status: "INCOMPLETE",
          verification: "NONE",
          verifiedUnix: 0,
        });
      }, f.bytes);
    } finally {
      await isolated.close();
    }
  });
  await test("operator and recovery certificates limit keyboard previews to the permitted domain and actions", async () => {
    const actors = new Set();
    for (const [role, kinds] of [
      ["operator", ["pause", "resume", "retry", "scrub"]],
      ["recovery", ["restore"]],
    ]) {
      const session = await context(role);
      try {
        const view = await session.newPage();
        observePage(view);
        const writes = [];
        view.on("request", (req) => {
          if (req.method() !== "GET") writes.push(req.method());
          if (req.url().endsWith("/report-pull")) writes.push("owner-only report control");
          if (req.url().includes("/source-schedule")) writes.push("owner-only source schedule");
        });
        const principal = await readStartupSession(view, meta.url);
        assert.deepEqual(principal.roles, [role]);
        assert.deepEqual(principal.scopes, [{ tenant: meta.tenant, domain: meta.domain }]);
        assert.match(principal.actor, /^[0-9a-f]{64}$/);
        actors.add(principal.actor);
        // The only permitted domain loads as soon as the node is selected.
        await view.locator("#node").selectOption(meta.node);
        await contains(view, "#policy-state", "ACTIVE");
        await contains(view, "#report-state", "STALE");
        assert.equal(await view.locator("#domain").inputValue(), meta.domain);
        const choices = async (id) =>
          view.locator("#" + id + " option").evaluateAll((items) =>
            items
              .map((i) => i.value)
              .filter(Boolean)
              .sort(),
          );
        const kind = view.locator("#kind");
        const send = view.locator("#send-command");
        const job = view.locator("#job");
        const focus = async (id) => view.locator("#" + id + ":focus-visible").waitFor();
        const key = async (name) => view.keyboard.press(name);
        const absent = async () => {
          assert.equal(await view.locator("#command-scope").count(), 0);
          assert.equal(await view.locator("#restore-review-scope").count(), 0);
          assert.equal(await send.getAttribute("aria-describedby"), null);
        };
        for (const locale of ["en", "ru"]) {
          const ru = locale === "ru";
          await view.locator("#language").selectOption(locale);
          assert.deepEqual(await choices("domain"), [meta.domain]);
          assert.deepEqual(await choices("kind"), kinds);
          await checkConfigAccess(view, true);
          const review = view.getByRole("button", {
            name: ru ? "Проверить операцию" : "Review operation",
            exact: true,
          });
          const examples =
            role === "recovery"
              ? [["restore"]]
              : [
                  [
                    "pause",
                    "",
                    ru
                      ? "Приостановить работу домена на этой ноде."
                      : "Pause this domain on this node.",
                  ],
                  [
                    "resume",
                    "c".repeat(64),
                    ru
                      ? "Снять паузу только с этого задания. Если домен приостановлен, задание останется на паузе."
                      : "Resume only this job. If the domain is paused, the job stays paused.",
                  ],
                ];
          for (const [action, target, consequence] of examples) {
            await kind.selectOption(action);
            await kind.press("Tab");
            if (role === "operator") {
              await focus("job");
              assert.equal(await job.getAttribute("aria-describedby"), "command-consequence");
              await job.fill(target);
              await key("Tab");
            } else {
              assert(await job.isDisabled());
              assert.equal(await job.getAttribute("aria-describedby"), null);
              for (const [id, text] of [
                ["generation", meta.generation],
                ["preset", meta.preset],
                ["versions", ""],
              ]) {
                await focus(id);
                await view.locator("#" + id).fill(text);
                await key("Tab");
              }
              await focus("restore-whole");
              assert(!(await view.locator("#restore-whole").isChecked()));
              await key("Space");
              await key("Tab");
            }
            assert(await review.evaluate((button) => button.matches(":focus-visible")));
            await absent();
            await key("Enter");
            await focus("send-command");
            const summary = JSON.parse(await view.locator("#command-summary").innerText());
            for (const k of ["tenant", "node", "domain"]) assert.equal(summary[k], meta[k]);
            assert.equal(summary.kind, action);
            assert.equal(summary.job, target || undefined);
            if (role === "operator") {
              const scope = view.locator("#command-review #command-scope");
              assert.equal(await send.getAttribute("aria-describedby"), "command-scope");
              assert.equal(await scope.locator("p").innerText(), consequence);
              const ids = [meta.node, meta.domain];
              if (target) ids.push(target);
              assert.deepEqual(await scope.locator("dd").allTextContents(), ids);
              assert.equal(summary.generation, undefined);
            } else {
              await assertRestoreScope(view, locale, 0);
              assert.equal(summary.generation, meta.generation);
              assert.equal(summary.preset, meta.preset);
              assert.equal(summary.versions, undefined);
            }
            await key("Tab");
            await focus("cancel-review");
            await key("Enter");
            await focus("kind");
            assert(await view.locator("#command-review").isHidden());
            await absent();
          }
        }
        await checkQueueSelection(view, role, meta);
        assert.deepEqual(writes, []);
      } finally {
        await session.close();
      }
    }
    assert.equal(actors.size, 2);
  });
  await test("individual restore controls bind the observed command and never fall back to a domain", async () => {
    for (const role of ["operator", "owner", "recovery"]) {
      const session = await context(role);
      try {
        const view = await session.newPage();
        observePage(view);
        await checkRestoreControl(view, meta, domainURL, role);
      } finally {
        await session.close();
      }
    }
  });
  await test("owner rechecks abandoned and superseded enrollment requests without resubmitting", async () => {
    const m = meta.enrollment;
    const tenant = m.url + "/api/v1/tenants/" + m.tenant;
    const nodes = tenant + "/nodes?limit=32";
    const base = tenant + "/nodes/" + m.node + "/enrollment";
    const owner = await context("owner", {
      viewport: { width: 320, height: 800 },
      clientCertificates: [{ origin: m.url, ...m.owner }],
    });
    try {
      const view = await owner.newPage();
      const field = (name) => view.locator("#enrollment-" + name);
      const lookups = [];
      let expected,
        lookup,
        response,
        previousPage,
        replacement,
        puts = 0,
        unexpected = 0;
      view.on("pageerror", () => pageErrors++);
      view.on("request", (req) => {
        if (!req.url().startsWith(m.url + "/")) remote++;
      });
      // Real previews and no writes. The registry must still be at the
      // initial revision when the separate commit exercise starts.
      await view.route("**/*", (route) => {
        const req = route.request();
        if (req.method() === "GET") {
          if (req.url() === nodes && replacement) return route.fulfill({ json: replacement });
          if (!req.url().startsWith(tenant + "/operations/")) return route.continue();
          lookups.push(req.url());
          if (req.url() === lookup && response) return route.fulfill(response);
        }
        if (req.method() === "POST" && req.url() === base + "/preview") return route.continue();
        if (req.method() === "PUT" && req.url() === base + "/reviewed" && expected) {
          const body = req.postDataJSON();
          if (
            Object.keys(body).length === Object.keys(expected).length &&
            Object.entries(expected).every(([key, value]) => body[key] === value)
          ) {
            puts++;
            expected = undefined;
            return route.abort("failed");
          }
        }
        unexpected++;
        return route.abort("blockedbyclient");
      });
      const chooseDomain = async () => {
        await view.locator("#domain").selectOption(m.domain);
        assert.equal(await view.locator("#node").inputValue(), m.node);
      };
      const registration = (page) => {
        const node = page.items.find((row) => row.node === m.node);
        assert.equal(node.revoked, false);
        return node.enrollmentRevision;
      };
      await view.goto(m.url);
      await selectScope(view, m);
      for (const superseded of [false, true]) {
        const previous = lookup;
        await field("fields:enabled").waitFor();
        await field("action").selectOption("POLICY_CHANGE");
        await field("file").setInputFiles(m.renew.file);
        await field("review:enabled").waitFor();
        let body;
        const review = await readReply(
          view,
          base + "/preview",
          "POST",
          200,
          () => field("review").press("Enter"),
          (req) => (body = req.postDataJSON()),
        );
        assert.equal(review.documentDigest, m.renew.digest);
        assert.equal(review.expectedRevision, m.revision);
        assert.equal(review.operationId, body.operationId);
        assert.match(review.requestDigest, /^[0-9a-f]{64}$/);
        lookup = tenant + "/operations/" + review.operationId;
        assert.notEqual(lookup, previous);
        const admitted = {
          format: "outpost-management-receipt-1",
          operationId: review.operationId,
          requestDigest: review.requestDigest,
          observedUnix: Math.floor(Date.now() / 1000),
          state: "ADMITTED",
        };
        response = superseded
          ? { status: 404, json: unavailableError }
          : { status: 200, json: admitted };
        expected = { ...body, previewDigest: review.requestDigest };
        await field("preview").waitFor();
        await field("confirm").press("Space");
        const initial = await readReply(view, lookup, "GET", response.status, () =>
          field("apply").press("Enter"),
        );
        assert.deepEqual(initial, response.json);
        await field("recheck:enabled").waitFor();
        await contains(view, "#enrollment-result", review.operationId);
        assert.doesNotMatch(await field("result").innerText(), /COMPLETE|SUPERSEDED|ABANDONED/);
        if (superseded) {
          // A different actor installed a higher revision. Refreshing alone
          // cannot settle the missing receipt for the original operation.
          replacement = {
            ...previousPage,
            revision: previousPage.revision + 1,
            items: previousPage.items.map((row) =>
              row.node === m.node ? { ...row, enrollmentRevision: m.revision + 2 } : row,
            ),
          };
          const changed = await readReply(view, nodes, "GET", 200, () =>
            field("refresh").press("Enter"),
          );
          assert.equal(registration(changed), m.revision + 2);
          await chooseDomain();
          await field("recheck:enabled").waitFor();
          assert.equal(await field("fields").getAttribute("disabled"), "");
          for (const id of ["file", "action", "review"]) assert(await field(id).isDisabled());
          assert.doesNotMatch(await field("result").innerText(), /SUPERSEDED|COMPLETE/);
        } else {
          response = {
            status: 200,
            json: {
              ...admitted,
              state: "ABANDONED",
              errorCode: "OWNER_ABANDONED",
              resultDigest: createHash("sha256").update("abandoned registration").digest("hex"),
            },
          };
        }
        assert.equal(lookups.filter((url) => url === lookup).length, 1);
        await field("recheck:enabled").waitFor();
        const refreshed = await readReply(view, nodes, "GET", 200, async () => {
          const checked = await readReply(view, lookup, "GET", response.status, () =>
            field("recheck").press("Enter"),
          );
          assert.deepEqual(checked, response.json);
        });
        assert.equal(registration(refreshed), superseded ? m.revision + 2 : m.revision);
        previousPage = refreshed;
        await contains(view, "#enrollment-result", superseded ? "SUPERSEDED" : "ABANDONED");
        const text = await field("result").innerText();
        assert(text.includes(review.operationId));
        assert.doesNotMatch(text, /COMPLETE/);
        assert(await field("recheck").isHidden());
        await chooseDomain();
        await field("fields:enabled").waitFor();
        assert.equal(lookups.filter((url) => url === lookup).length, 2);
        assert.equal(puts, superseded ? 2 : 1);
        assert.equal(unexpected, 0);
      }
      assert.equal(lookups.length, 4);
    } finally {
      await owner.close();
    }
  });
  await test("owner reviews signed enrollment renewal and revocation without repeating a lost reply", async () => {
    const m = meta.enrollment;
    const tenant = m.url + "/api/v1/tenants/" + m.tenant;
    const nodes = tenant + "/nodes?limit=32";
    const base = tenant + "/nodes/" + m.node + "/enrollment";
    const isolated = (role) =>
      context(role, {
        viewport: { width: 320, height: 800 },
        clientCertificates: [{ origin: m.url, ...m[role] }],
      });
    const observe = (view) => {
      view.on("pageerror", () => pageErrors++);
      view.on("request", (req) => {
        if (!req.url().startsWith(m.url + "/")) remote++;
      });
    };
    const viewer = await isolated("viewer");
    try {
      const view = await viewer.newPage();
      observe(view);
      await view.goto(m.url);
      await selectScope(view, m);
      assert.equal(await view.locator("#enrollment-fields").getAttribute("disabled"), "");
      assert(await view.locator("#enrollment-file").isDisabled());
    } finally {
      await viewer.close();
    }

    const owner = await isolated("owner");
    try {
      const view = await owner.newPage();
      observe(view);
      const field = (name) => view.locator("#enrollment-" + name);
      const lookups = [];
      const putResponses = [];
      view.on("response", (reply) => {
        if (reply.url() === base + "/reviewed" && reply.request().method() === "PUT")
          putResponses.push(reply.status());
      });
      let expected,
        committed,
        puts = 0,
        previews = 0,
        unexpected = 0;
      // Commit the exact reviewed request before truncating a successful
      // renewal reply or dropping the revocation reply and its first GET.
      await view.route("**/*", async (route) => {
        const req = route.request();
        if (req.method() === "GET") {
          if (req.url().startsWith(tenant + "/operations/")) {
            lookups.push(req.url());
            if (expected?.reason === "REVOKE" && lookups.length === 2) return route.abort("failed");
          }
          return route.continue();
        }
        if (req.method() === "POST" && req.url() === base + "/preview") {
          previews++;
          return route.continue();
        }
        if (req.method() !== "PUT" || req.url() !== base + "/reviewed" || !expected || committed) {
          unexpected++;
          return route.abort("blockedbyclient");
        }
        puts++;
        const body = req.postDataJSON();
        if (
          Object.keys(body).length !== Object.keys(expected).length ||
          !Object.entries(expected).every(([key, value]) => body[key] === value)
        ) {
          unexpected++;
          return route.abort("blockedbyclient");
        }
        try {
          const reply = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
          if (reply.status() === 200) committed = await reply.json();
          else unexpected++;
        } catch {
          unexpected++;
        }
        if (committed && expected.reason === "POLICY_CHANGE")
          return route.fulfill({ status: 200, contentType: "application/json", body: "{" });
        return route.abort("failed");
      });
      const preview = async (revoke = false) => {
        const reason = revoke ? "REVOKE" : "POLICY_CHANGE";
        const doc = revoke ? m.revoke : m.renew;
        const before = m.revision + Number(revoke);
        await field("action").selectOption(reason);
        await field("file").setInputFiles(doc.file);
        await field("review:enabled").waitFor();
        let sent;
        const result = await readReply(
          view,
          base + "/preview",
          "POST",
          200,
          () => field("review").press("Enter"),
          (req) => (sent = req.postDataJSON()),
        );
        assert.equal(sent.reason, reason);
        assert.equal(sent.expectedRevision, before);
        assert.equal(
          createHash("sha256").update(sent.document, "base64").digest("hex"),
          doc.digest,
        );
        assert.match(sent.operationId, /^[0-9a-f]{64}$/);
        assert.equal(result.operationId, sent.operationId);
        assert.equal(result.tenant, m.tenant);
        assert.equal(result.node, m.node);
        assert.equal(result.reason, reason);
        assert.equal(result.expectedRevision, before);
        assert.equal(result.revision, before + 1);
        assert.match(result.requestDigest, /^[0-9a-f]{64}$/);
        assert.equal(result.documentDigest, doc.digest);
        assert.equal(result.revoked, revoke);
        assert.deepEqual(result.domains, m.domains);
        await field("preview").waitFor();
        const text = await field("preview").innerText();
        for (const id of [m.tenant, m.node, m.domain, m.otherDomain, sent.operationId, doc.digest])
          assert(text.includes(id));
        if (revoke)
          assert(
            text.includes(
              "Автономная нода может продолжать работу до истечения полномочий. Копии останутся на месте.",
            ),
          );
        assert.equal(await field("before").innerText(), String(before));
        assert.equal(await field("after").innerText(), String(before + 1));
        assert(await view.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        assert(!(await field("confirm").isChecked()));
        assert(await field("apply").isDisabled());
        return { ...sent, previewDigest: result.requestDigest };
      };
      await view.goto(m.url);
      await selectScope(view, m);
      await preview();
      await field("cancel").press("Enter");
      await field("preview").waitFor({ state: "hidden" });
      await preview();
      await field("confirm").press("Space");
      assert(await field("apply").isEnabled());
      await view.locator("#domain").selectOption("");
      assert.equal(await field("fields").getAttribute("disabled"), "");
      for (const id of ["file", "action", "review"]) assert(await field(id).isDisabled());
      assert(await field("preview").isHidden());
      assert.equal(puts + unexpected + lookups.length, 0);
      for (const revoke of [false, true]) {
        if (revoke) {
          await view.locator("#language").selectOption("ru");
          await view.locator("#node").selectOption(m.node);
        }
        await view.locator("#domain").selectOption(m.domain);
        await field("fields:enabled").waitFor();
        const change = await preview(revoke);
        const lookup = tenant + "/operations/" + change.operationId;
        await field("confirm").press("Space");
        assert(await field("apply").isEnabled());
        expected = change;
        committed = undefined;
        let receipt;
        const page = await readReply(view, nodes, "GET", 200, async () => {
          if (revoke) {
            await field("apply").press("Enter");
            await field("recheck:enabled").waitFor();
            assert.equal(lookups.filter((url) => url === lookup).length, 1);
            assert((await field("apply").isHidden()) || (await field("apply").isDisabled()));
            if (await field("result").isVisible()) {
              const pending = await field("result").innerText();
              assert(!pending.includes(change.operationId) || !pending.includes("COMPLETE"));
            }
          }
          receipt = await readReply(view, lookup, "GET", 200, () =>
            field(revoke ? "recheck" : "apply").press("Enter"),
          );
        });
        assert.deepEqual(receipt, committed);
        assert.equal(receipt.operationId, change.operationId);
        assert.equal(receipt.requestDigest, change.previewDigest);
        assert.equal(receipt.resultDigest, revoke ? m.revoke.digest : m.renew.digest);
        assert.equal(receipt.state, "COMPLETE");
        await contains(view, "#enrollment-result", change.operationId);
        await contains(view, "#enrollment-result", "COMPLETE");
        assert(await field("result").isVisible());
        const node = page.items.find((item) => item.node === m.node);
        assert.equal(node.enrollmentRevision, change.expectedRevision + 1);
        assert.equal(node.revoked, revoke);
        assert.deepEqual(putResponses, [200]);
        assert.equal(puts, revoke ? 2 : 1);
        assert.equal(lookups.length, revoke ? 3 : 1);
        assert.equal(lookups.filter((url) => url === lookup).length, revoke ? 2 : 1);
        assert.equal(unexpected, 0);
        expected = undefined;
      }
      assert.equal(previews, 4);
    } finally {
      await owner.close();
    }
  });
  await test("owner verifies one retained route against a signed inventory before changing policy", async () => {
    const m = meta.retainedVolume;
    const isolated = await context("owner", {
      clientCertificates: [{ origin: m.url, ...m.owner }],
    });
    try {
      const view = await isolated.newPage();
      const requestURL =
        m.url +
        "/api/v1/tenants/" +
        m.tenant +
        "/nodes/" +
        m.node +
        "/configuration/preview?include=retained-peer-volume";
      const field = (id) => view.locator("#" + id);
      const submit = view.locator("#config-form button[type=submit]");
      let previews = 0,
        unexpected = 0;
      const packed = await Promise.all(
        m.catalogs.map(async (path) => (await fs.readFile(path)).toString("base64")),
      );
      view.on("pageerror", () => pageErrors++);
      view.on("request", (req) => {
        if (!req.url().startsWith(m.url + "/")) remote++;
        if (req.method() === "POST" && req.url() === requestURL) previews++;
        else if (req.method() !== "GET") unexpected++;
      });
      await view.goto(m.url);
      await field("node").selectOption(m.node);
      await field("domain").selectOption(m.domain);
      await contains(view, "#policy-state", "ACTIVE");
      await view.waitForSelector("#config-fields:not(:disabled)");
      await field("config-file").setInputFiles(m.config);
      await field("retained-route").selectOption("0");
      assert(await field("peer-operation").isDisabled());
      // The service itself must reject a subset of the live inventory.
      await field("peer-catalog").setInputFiles(m.catalogs[0]);
      const refused = view.waitForResponse((r) => r.url() === requestURL);
      await submit.click();
      assert(!(await refused).ok());
      await contains(view, '#notice[data-level="error"]', "History estimate unavailable");
      assert(await field("config-preview").isHidden());
      assert(await field("apply-config").isDisabled());
      await field("peer-catalog").setInputFiles([...m.catalogs].reverse());
      // Keep the exact no-store preview before the application consumes it.
      // Do not fetch the signed catalogs again to satisfy the assertion.
      const reply = await readReply(
        view,
        requestURL,
        "POST",
        200,
        () => submit.press("Enter"),
        (request) => {
          const sent = request.postDataJSON();
          assert.deepEqual(sent.route, m.route);
          assert.deepEqual(sent.catalogs, [...packed].reverse());
          assert(!("catalogs" in sent.mutation));
        },
      );
      assert.equal(reply.preview.candidateDigest, m.candidateDigest);
      const row = field("retained-volume");
      await contains(view, "#config-changes", "Retained history on this route");
      const values = await row.locator("dd").allTextContents();
      assert.deepEqual(values.slice(0, -1), [
        m.domain,
        m.node,
        m.route.to,
        "push",
        String(m.route.epoch),
        String(m.route.peerRevision),
        "2",
        String(m.uniqueObjects),
        String(m.uniqueObjectBytes),
        String(m.catalogBytes),
        String(m.reportSequence),
      ]);
      assert.deepEqual(await row.locator("li").allTextContents(), m.generations);
      assert(await field("apply-config").isEnabled());
      await field("language").selectOption("ru");
      await contains(view, "#config-changes", "Объём истории на выбранном маршруте");
      assert.equal(previews, 2);
      assert(
        !(await view.evaluate(
          (inputs) =>
            inputs.some((raw) => JSON.stringify([localStorage, sessionStorage]).includes(raw)),
          packed,
        )),
      );
      await field("peer-catalog").setInputFiles([m.catalogs[0], m.catalogs[0]]);
      assert(await field("config-preview").isHidden());
      await submit.click();
      await contains(view, "#notice", "разных подписанных каталогов");
      assert.equal(previews, 2);
      // A valid request with a mismatched reply must not expose Apply.
      await field("peer-catalog").setInputFiles(m.catalogs);
      await view.route(requestURL, async (route) => {
        const response = await route.fetch();
        const json = await response.json();
        json.retainedVolume.generations.reverse();
        await route.fulfill({ response, json });
      });
      await submit.click();
      await contains(view, "#notice", "Некорректный ввод или ответ");
      assert(await field("config-preview").isHidden());
      assert(await field("apply-config").isDisabled());
      await view.unroute(requestURL);
      await submit.click();
      await field("config-preview").waitFor();
      await field("retained-route").selectOption("");
      assert(await field("config-preview").isHidden());
      assert(await field("apply-config").isDisabled());
      assert(await field("peer-operation").isEnabled());
      assert.equal(unexpected, 0);
      assert.equal(previews, 4);
    } finally {
      await isolated.close();
    }
  });
  await test("owner exports a Go selection and reconciles a real signed hold after response loss", async () => {
    const m = meta.retention;
    const isolated = await context("owner", {
      clientCertificates: [{ origin: m.url, certPath: m.certPath, keyPath: m.keyPath }],
    });
    try {
      const view = await isolated.newPage();
      const stage =
        m.url +
        "/api/v1/tenants/" +
        m.tenant +
        "/domains/" +
        m.domain +
        "/retention/plans/" +
        m.operationId +
        "/steps";
      const field = (name) => view.locator("#retention-" + name);
      let writes = 0,
        unexpected = 0,
        receipt;
      const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
      view.on("pageerror", () => pageErrors++);
      view.on("request", (req) => {
        if (!req.url().startsWith(m.url + "/") && !req.url().startsWith("blob:" + m.url + "/"))
          remote++;
        if (req.method() !== "GET") writes++;
      });
      // Commit the original POST to the real mTLS fixture and drop only the reply.
      await view.route("**/*", async (route) => {
        const req = route.request();
        if (req.method() === "GET") return route.continue();
        if (
          req.method() !== "POST" ||
          req.url() !== stage ||
          receipt ||
          digest(req.postDataBuffer()) !== m.digest
        ) {
          unexpected++;
          return route.abort("blockedbyclient");
        }
        try {
          const reply = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
          if (reply.status() === 200) receipt = await reply.json();
          else unexpected++;
        } finally {
          await route.abort("failed");
        }
      });
      await view.goto(m.url);
      await selectScope(view, m);
      const load = async () => {
        await field("load").press("Enter");
        await view.locator('#retention-message[data-state="listed"]').waitFor();
        await field("plan").selectOption(m.operationId);
        await view.locator('#retention-message[data-state="ready"]').waitFor();
      };
      await load();
      assert((await field("info").innerText()).includes(m.generation));
      assert((await field("export-scope").innerText()).includes(m.node));
      await view.locator("#language").selectOption("ru");
      assert.equal(await field("export-save").innerText(), "Скачать файл выбора");
      await field("export-choice").selectOption("HOLD:" + m.holdOperationId);
      const date = (unix) => new Date(unix * 1000).toISOString().slice(0, 16);
      await field("export-until").fill(date(m.expiresUnix - 86400));
      assert(await field("export-save").isDisabled());
      await field("export-until").fill(date(m.expiresUnix));
      assert(await field("export-save").isEnabled());
      const [selection] = await Promise.all([
        view.waitForEvent("download", { timeout: 7000 }),
        field("export-save").press("Enter"),
      ]);
      assert.equal(selection.suggestedFilename(), "outpost-retention-input.json");
      assert.equal(digest(await fs.readFile(await selection.path())), m.selectionDigest);
      await selection.delete();
      await view.locator('#retention-export-state[data-state="selectionDone"]').waitFor();
      assert(await field("export-save").isDisabled());
      assert.equal(writes, 0);
      await view.locator("#language").selectOption("en");
      assert.equal(await field("export-save").innerText(), "Download selection");
      assert.equal(digest(await fs.readFile(m.stepFile)), m.digest);
      const review = async () => {
        await field("step-file").setInputFiles(m.stepFile);
        await field("step-review").press("Enter");
      };
      await review();
      await field("review").waitFor();
      const reviewSummary = await field("summary").innerText();
      assert(reviewSummary.includes(m.holdOperationId) && reviewSummary.includes(m.digest));
      assert(await field("send").isDisabled());
      await field("confirm").check();
      const readback = view.waitForResponse(
        (r) => !!receipt && r.url() === stage && r.request().method() === "GET",
        { timeout: 7000 },
      );
      await field("send").press("Enter");
      assert.equal((await readback).status(), 200);
      await view.locator('#retention-result[data-state="stored"]').waitFor();
      assert.equal(receipt.operationId, m.holdOperationId);
      assert((await field("result").innerText()).includes(receipt.requestDigest));
      assert.notEqual(m.digest, receipt.requestDigest);
      assert(reviewSummary.includes(receipt.requestDigest));
      await load();
      assert.equal(await field("export-choice").locator("option").count(), 1);
      await review();
      await view.locator('#retention-result[data-state="existing"]').waitFor();
      assert(await field("send").isDisabled());
      assert.equal(writes, 1);
      assert.equal(unexpected, 0);
    } finally {
      await isolated.close();
    }
  });
  await test("owner discovers retention plans and reconciles an interrupted step in the same scope", async () => {
    for (const locale of ["en", "ru"]) {
      const isolated = await context("owner");
      try {
        const view = await isolated.newPage();
        observePage(view);
        await checkOwnerRetention(view, meta, locale, selectScope);
      } finally {
        await isolated.close();
      }
    }
  });
  await test("peer discovery explains empty queues without certifying a copy", async () => {
    const isolated = await context("viewer", { viewport: { width: 360, height: 800 } });
    const view = await isolated.newPage();
    observePage(view);
    try {
      await checkPeerDiscovery(view, meta, domainURL, selectScope);
    } finally {
      await isolated.close();
    }
  });
  await test("owners and operators check remaining pinned copies without authorizing retirement", async () => {
    const m = meta.retentionWitness;
    const url =
      m.url + "/api/v1/tenants/" + m.tenant + "/domains/" + m.domain + "/retention/preview";
    const states = {
      OBSERVED_MINIMUM_MET: ["Minimum observed", "Минимум подтверждён"],
      INSUFFICIENT_EVIDENCE: ["Insufficient evidence", "Недостаточно подтверждений"],
      CONFLICTING_EVIDENCE: [
        "Conflicting reports. Do not rely on the count.",
        "Отчёты противоречат друг другу. На число копий полагаться нельзя.",
      ],
    };
    assert.deepEqual(
      m.expected.generations.map((g) => g.state),
      Object.keys(states),
    );
    assert.equal(m.expected.authorization, "NONE");
    assert.equal(m.request.minimumCopies, 2);
    assert.deepEqual(m.request.retiringNodes, [m.node]);
    const peers = m.request.nodes.filter((node) => node !== m.node);
    for (const role of ["viewer", "owner", "operator"]) {
      const ru = role === "operator";
      const isolated = await context(role, {
        viewport: { width: 320, height: 800 },
        clientCertificates: [{ origin: m.url, ...m[role] }],
      });
      try {
        const view = await isolated.newPage();
        const field = (name) => view.locator("#" + name);
        const panel = field("survival");
        const submit = field("survival-check");
        const rows = field("survival-results").locator("article");
        const holders = view.locator('#survival-holders input[type="checkbox"]');
        const generations = view.locator('#survival-generations input[type="checkbox"]');
        const requests = [];
        let unexpected = 0;
        view.on("pageerror", () => pageErrors++);
        view.on("request", (req) => {
          if (!req.url().startsWith(m.url + "/")) remote++;
          if (req.method() === "POST" && req.url() === url) requests.push(req);
          else if (req.method() !== "GET") unexpected++;
        });
        const principal = await readStartupSession(view, m.url);
        assert.deepEqual(principal.roles, [role]);
        await view.route("**/*", (route) => {
          const req = route.request();
          return (req.method() === "GET" && req.url().startsWith(m.url + "/")) ||
            (req.method() === "POST" && req.url() === url)
            ? route.continue()
            : route.abort("blockedbyclient");
        });
        await field("node").selectOption(m.node);
        if ((await field("domain").inputValue()) !== m.domain)
          await field("domain").selectOption(m.domain);
        await contains(view, "#policy-state", "ACTIVE");
        if (role === "viewer") {
          assert(await panel.isHidden());
          assert.equal(requests.length + unexpected, 0);
          continue;
        }
        await panel.waitFor();
        if (ru) await field("language").selectOption("ru");
        await contains(view, "#survival-scope", m.node);
        const scope = (await field("survival-scope").innerText()).replaceAll(m.node, "");
        assert.match(scope, /(?:^|\D)2(?:\D|$)/);
        const checked = (items) =>
          items.evaluateAll((list) =>
            list
              .filter((el) => el.checked)
              .map((el) => el.value)
              .sort(),
          );
        assert.equal(await holders.count(), 2);
        assert.equal(await generations.count(), 3);
        assert.deepEqual(await checked(holders), peers);
        assert.deepEqual(await checked(generations), m.request.generations);
        const preview = async (input, expected) => {
          const reply = await readReply(
            view,
            url,
            "POST",
            200,
            () => submit.press("Enter"),
            (req) => assert.deepEqual(req.postDataJSON(), input),
          );
          assert(
            Number.isSafeInteger(reply.evaluatedUnix) &&
              reply.evaluatedUnix >= m.expected.evaluatedUnix &&
              reply.evaluatedUnix <= 2 ** 40,
          );
          assert.deepEqual(reply, { ...expected, evaluatedUnix: reply.evaluatedUnix });
          await contains(
            view,
            '#survival-message[data-state="survivalRead"]',
            ru ? "Проверка завершена" : "Check complete",
          );
          assert.deepEqual(
            await rows.evaluateAll((list) =>
              list.map(({ dataset: d }) => [d.generation, d.state, d.count]),
            ),
            expected.generations.map((g) => [g.generation, g.state, String(g.witnesses.length)]),
          );
        };
        assert.equal(requests.length, 0);
        await preview(m.request, m.expected);
        for (const [i, item] of m.expected.generations.entries()) {
          const row = rows.nth(i);
          assert((await row.locator("h4").innerText()).includes(states[item.state][Number(ru)]));
          const evidence = row.locator("details");
          assert.equal(await evidence.count(), 1);
          if (!(await evidence.evaluate((el) => el.open)))
            await evidence.locator("summary").press("Enter");
          const text = await evidence.innerText();
          for (const w of item.witnesses) {
            assert.equal(w.configurationRevision, m.configurationRevision);
            assert(text.includes(w.node) && text.includes(w.reportDigest));
          }
          assert(!text.includes(m.node));
          assert(
            await row.evaluate((el) => {
              const box = el.getBoundingClientRect();
              return (
                innerWidth === 320 &&
                box.left >= 0 &&
                box.right <= innerWidth &&
                el.scrollWidth <= el.clientWidth
              );
            }),
          );
        }
        assert((await field("survival-results").locator("dd").count()) > 0);
        const clear = async () => {
          assert.equal(await rows.count(), 0);
          const text = (await field("survival-results").allTextContents()).join("");
          assert(
            m.expected.generations.every((g) =>
              g.witnesses.every((w) => !text.includes(w.reportDigest)),
            ),
          );
        };
        if (role === "owner") {
          const omitted = await holders.first().inputValue();
          const skipped = await generations.first().inputValue();
          await holders.first().press("Space");
          await clear();
          await generations.first().press("Space");
          const chosen = {
            ...m.request,
            nodes: m.request.nodes.filter((n) => n !== omitted),
            generations: m.request.generations.filter((g) => g !== skipped),
          };
          assert.equal(requests.length, 1);
          await preview(chosen, {
            ...m.expected,
            generations: m.expected.generations
              .filter((g) => g.generation !== skipped)
              .map((g) => ({
                ...g,
                state: "INSUFFICIENT_EVIDENCE",
                witnesses: g.witnesses.filter((w) => w.node !== omitted),
              })),
          });
          await generations.and(view.locator('[value="' + skipped + '"]')).press("Space");
          await clear();
          await holders.and(view.locator('[value="' + omitted + '"]')).press("Space");
          // A rejected reply must also remove a prior success for the same selection.
          await preview(m.request, m.expected);
          const error = (code) => ({ format: "outpost-management-error-1", code });
          for (const [state, reply] of [
            ["survivalFailed", { json: { ...m.expected, authorization: "GRANTED" } }],
            ["survivalDenied", { status: 403, json: error("DENIED") }],
            ["survivalMissing", { status: 503, json: error("UNAVAILABLE") }],
            ["survivalOffline", null],
          ]) {
            await view.route(
              url,
              (route) => (reply ? route.fulfill(reply) : route.abort("failed")),
              { times: 1 },
            );
            await submit.press("Enter");
            await view.locator('#survival-message[data-state="' + state + '"]').waitFor();
            await clear();
          }
          assert.equal(requests.length, 7);
          for (const req of requests.slice(2)) assert.deepEqual(req.postDataJSON(), m.request);
        } else {
          // Deliver a real, fully read reply after scope reset, even when aborting
          // an in-flight network request would normally hide that race.
          const delayed = await view.evaluateHandle((target) => {
            const original = window.fetch;
            const ready = Promise.withResolvers(),
              gate = Promise.withResolvers();
            window.fetch = async (...args) => {
              const reply = await original(...args);
              if (reply.url !== target) return reply;
              const bytes = await reply.arrayBuffer();
              ready.resolve(reply.status);
              await gate.promise;
              return new Response(bytes, { status: reply.status, headers: reply.headers });
            };
            return {
              ready: ready.promise,
              release() {
                window.fetch = original;
                gate.resolve();
              },
            };
          }, url);
          try {
            await submit.press("Enter");
            assert.equal(await sessionDeadline(delayed.evaluate((d) => d.ready)), 200);
            await field("domain").selectOption("");
            await clear();
          } finally {
            await delayed.evaluate((d) => d.release());
            await delayed.dispose();
          }
          await view.evaluate(
            () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
          );
          assert.equal(await field("domain").inputValue(), "");
          assert(await panel.isHidden());
          await clear();
          assert.equal(requests.length, 2);
          assert.deepEqual(requests[1].postDataJSON(), m.request);
        }
        assert.equal(unexpected, 0);
      } finally {
        await isolated.close();
      }
    }
  });
  await test("external audit history separates missing and verified generations per target", async () => {
    const isolated = await context("owner", { viewport: { width: 320, height: 800 } });
    const view = await isolated.newPage();
    observePage(view);
    try {
      await checkExternalHistory(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("operator distinguishes blocked peer transfers from retries and historical errors", async () => {
    const isolated = await context("operator", { viewport: { width: 320, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkPeerTransferGuidance(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("peer capacity shortfalls stay exact and scoped to the visible queue page", async () => {
    const isolated = await context("owner", { viewport: { width: 320, height: 800 } });
    const view = await isolated.newPage();
    observePage(view);
    try {
      await checkPeerCapacity(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("owner source schedule checks direct grants, stale scope and lost replies", async () => {
    const view = await owner.newPage();
    observePage(view);
    try {
      await checkSourceSchedule(view, meta, domainURL);
    } finally {
      await view.close();
    }
  });
  await test("owner reviews a signed interval refusal before replacing the source schedule", async () => {
    const isolated = await context("owner", { viewport: { width: 375, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkScheduleRefusal(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("owner checks the first scheduled start against exclusive authorization expiry", async () => {
    const isolated = await context("owner", { viewport: { width: 320, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkScheduleFirstDue(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("source schedule dispatch isolates two receivers sharing one source profile", async () => {
    const view = await owner.newPage();
    observePage(view);
    try {
      await checkSchedulePairs(view, meta);
    } finally {
      await view.close();
    }
  });
  await test("owner reads installed source observations without replacing intent or accepting late replies", async () => {
    const isolated = await context("owner", { viewport: { width: 320, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkSourceObservation(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("source schedule expiry and drafts stay separate from domain controls", async () => {
    const isolated = await context("owner");
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkSourceScheduleExpiry(view, meta, domainURL);
    } finally {
      await isolated.close();
    }
  });
  await test("authenticated coverage retains original report age and unknown space", async () => {
    await page.goto(meta.url);
    await selectScope(page, meta);
    assert.equal(await page.locator("#generations tbody tr").count(), 1);
    assert.match(await page.locator("#space").innerText(), /Unknown/);
    assert.match(await page.locator("#generations").innerText(), /No verified restore reported/);
    await checkReportPull(page, meta, domainURL);
    const original = await page.locator("#report-age").innerText();
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
    assert.equal(
      (await page.locator("#report-age").innerText()).split(" · View retrieved")[0],
      original.split(" · View retrieved")[0],
    );
    const reportText = page.locator("#generations");
    const tableRows = page.locator("#generations tbody tr");
    const english = "Complete in report at";
    const russian = "Полная копия в отчёте от";
    const heading = '#space dt[data-i18n="latestKnownComplete"]';
    const latest = page.locator(heading + " + dd");
    const checkLatest = async (ru, sequence, row) => {
      assert.equal(
        await page.locator(heading).innerText(),
        ru ? "Последняя известная полная версия" : "Latest known complete version",
      );
      const [snapshot, report] = await page.evaluate(
        (seen) =>
          [seen - 60, seen].map((t) =>
            new Date(t * 1000).toLocaleString(document.documentElement.lang, {
              timeZoneName: "short",
            }),
          ),
        meta.observedUnix,
      );
      const id = `${ru ? "Номер поколения" : "Generation number"} ${sequence} · ${meta.generation}`;
      assert.equal(await tableRows.nth(row).locator("td").first().textContent(), id);
      assert.equal(
        await latest.textContent(),
        [
          id,
          `${ru ? "Время снимка" : "Snapshot time"} ${snapshot}`,
          `${ru ? "Время отчёта" : "Report time"} ${report}`,
        ].join(" · "),
      );
    };
    await checkLatest(false, 1, 0);
    assert.doesNotMatch(await reportText.innerText(), new RegExp(english));
    const reportRoute = "**/domains/**/report";
    const policyRoute = "**/domains/**/policy";
    let boundary = "matching";
    await page.route(reportRoute, async (intercepted) => {
      if (boundary === "offline") return intercepted.abort("failed");
      const response = await intercepted.fetch();
      const report = await response.json();
      report.state = boundary === "stale" ? "STALE" : "CURRENT";
      report.inventoryState = "OBSERVED";
      if (boundary === "different revision") report.configurationRevision++;
      if (boundary === "withdrawn") report.generations = [];
      if (boundary === "catching up" || boundary === "duplicate sequence") {
        // Equal capture times, a later scrub of the older copy and a newer unfinished one.
        const [copy] = report.generations;
        report.state = "STALE";
        report.generations = [
          {
            ...copy,
            generation: "a".repeat(64),
            sequence: boundary === "catching up" ? 3 : 4,
            verifiedUnix: report.observedUnix - 1,
          },
          { ...copy, sequence: 4 },
          {
            ...copy,
            generation: "b".repeat(64),
            sequence: 5,
            status: "INCOMPLETE",
            verification: "NONE",
            verifiedUnix: 0,
          },
        ];
      }
      await intercepted.fulfill({ response, json: report });
    });
    await page.route(policyRoute, async (intercepted) => {
      if (boundary !== "inactive policy" && boundary !== "unassigned")
        return intercepted.continue();
      const response = await intercepted.fetch();
      const policy = await response.json();
      if (boundary === "inactive policy") policy.configurationState = "INACTIVE";
      if (boundary === "unassigned") policy.placement.holders = [];
      await intercepted.fulfill({ response, json: policy });
    });
    try {
      await page.locator("#refresh").click();
      await contains(page, "#generations", english);
      const observed = original.split(" · View retrieved")[0].replace("Original observation: ", "");
      assert.ok((await reportText.innerText()).includes(`${english} ${observed}`));
      await page.locator("#language").selectOption("ru");
      await contains(page, "#generations", russian);
      const observedRussian = (await page.locator("#report-age").innerText())
        .split(" · Представление получено")[0]
        .replace("Исходное наблюдение: ", "");
      assert.ok((await reportText.innerText()).includes(`${russian} ${observedRussian}`));
      await page.locator("#language").selectOption("en");

      boundary = "offline";
      await page.locator("#refresh").click();
      await contains(page, "#notice", "Connection unavailable");
      await contains(page, "#report-state", "Last known view");
      assert.equal(await tableRows.count(), 1);
      assert.ok(!(await reportText.innerText()).includes(english));
      await checkLatest(false, 1, 0);

      for (boundary of [
        "different revision",
        "inactive policy",
        "unassigned",
        "stale",
        "withdrawn",
      ]) {
        await page.locator("#refresh").click();
        await contains(page, "#notice", "View loaded");
        assert.equal(await tableRows.count(), boundary === "withdrawn" ? 0 : 1, boundary);
        assert.ok(!(await reportText.innerText()).includes(english), boundary);
      }
      assert.equal(await latest.innerText(), "Unknown");
      for (boundary of ["catching up", "duplicate sequence"]) {
        await page.locator("#refresh").click();
        await contains(page, "#notice", "View loaded");
        assert.equal(await tableRows.count(), 3);
        for (const locale of ["ru", "en"]) {
          await page.locator("#language").selectOption(locale);
          if (boundary === "catching up") await checkLatest(locale === "ru", 4, 1);
          else assert.equal(await latest.innerText(), locale === "ru" ? "Неизвестно" : "Unknown");
        }
      }
    } finally {
      await page.unroute(reportRoute);
      await page.unroute(policyRoute);
    }
    await page.locator("#refresh").click();
    // The injected three-row inventory and the original signed report are both
    // stale. Wait for the refresh to replace the rows before installing new routes.
    await contains(page, "#notice", "View loaded");
    await contains(page, "#report-state", "STALE");
    assert.equal(await tableRows.count(), 1);
    await checkLatest(false, 1, 0);
  });
  await test("verified restore time and selection are separate from copy coverage", async () => {
    const reportRoute = "**/domains/**/report";
    const proofRoute = "**/domains/**/verified-restores";
    const identifier = () => randomBytes(32).toString("hex");
    const commandId = identifier(),
      selectedId = identifier(),
      failedId = identifier(),
      otherGeneration = identifier(),
      otherTarget = identifier();
    const originalState = await page
      .locator("#generations tbody tr")
      .locator("td")
      .allTextContents();
    let documentDigest, verifiedUnix;
    let scope = "WHOLE_GENERATION";
    let proofState = "MATCHED";
    const logicalBytes = "9007199254740993";
    await page.route(reportRoute, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      documentDigest = body.documentDigest;
      verifiedUnix = body.observedUnix - 300;
      const [original] = body.generations;
      original.logicalBytes = 451;
      body.generations.push(
        { ...original, generation: otherGeneration },
        { ...original, target: otherTarget },
      );
      original.restoreVerifiedUnix = verifiedUnix + 1;
      const observation = (operationId, timestamp, bytes) => ({
        operationId,
        kind: "restore",
        phase: "COMPLETE",
        generation: meta.generation,
        verification: "DECRYPTED",
        verifiedUnix: timestamp,
        restore: {
          verifiedUnix: timestamp,
          restored: { generation: meta.generation, restored: { bytes } },
        },
      });
      body.commands = [
        observation(commandId, verifiedUnix, Number(logicalBytes)),
        observation(selectedId, verifiedUnix + 2, 128),
        { operationId: failedId, kind: "restore", phase: "FAILED", generation: otherGeneration },
      ];
      await route.fulfill({ response, json: body });
    });
    await page.route(proofRoute, (route) => {
      if (proofState === "UNAVAILABLE") return route.fulfill({ status: 404 });
      const selected = scope === "SELECTED_VERSIONS";
      const invalidMeasurement = proofState === "SELECTION_AS_MEASUREMENT";
      const result = {
        operationId: selected ? selectedId : commandId,
        generation: meta.generation,
        target: meta.node,
        verifiedUnix: selected ? verifiedUnix + 2 : verifiedUnix,
        scope,
        logicalMeasurement: {
          operationId: invalidMeasurement ? selectedId : commandId,
          logicalBytes: invalidMeasurement ? "128" : logicalBytes,
          measuredUnix: invalidMeasurement ? verifiedUnix + 2 : verifiedUnix,
        },
      };
      return route.fulfill({
        json: {
          format: "outpost-management-verified-restores-1",
          documentDigest: proofState === "MISMATCHED" ? identifier() : documentDigest,
          items: [
            { ...result, target: otherTarget, verifiedUnix: verifiedUnix + 5 },
            { ...result, generation: otherGeneration },
            { ...result, generation: otherGeneration, operationId: failedId },
            result,
          ],
        },
      });
    });
    const rows = page.locator("#generations tbody tr");
    try {
      await page.locator("#refresh").click();
      await contains(page, "#generations", "Whole generation");
      const expected = await page.evaluate(
        (t) => new Date(t * 1000).toLocaleString("en", { timeZoneName: "short" }),
        verifiedUnix,
      );
      assert.deepEqual(
        (await rows.nth(0).locator("td").allTextContents()).slice(2, 6),
        originalState.slice(2, 6),
      );
      assert.equal(
        await rows.nth(0).locator("td").nth(6).innerText(),
        `${expected} · Whole generation`,
      );
      assert.equal(
        await rows.nth(0).locator("td").nth(9).innerText(),
        `${logicalBytes} · ${expected}`,
      );
      for (const n of [1, 2])
        assert.equal(
          await rows.nth(n).locator("td").nth(6).innerText(),
          "No verified restore reported",
        );
      for (const n of [1, 2])
        assert.equal(await rows.nth(n).locator("td").nth(9).innerText(), "Unknown");
      scope = "SELECTED_VERSIONS";
      await page.locator("#refresh").click();
      await contains(page, "#generations", "Selected file versions");
      const selectedDate = await page.evaluate(
        (t) => new Date(t * 1000).toLocaleString("en", { timeZoneName: "short" }),
        verifiedUnix + 2,
      );
      assert.equal(
        await rows.nth(0).locator("td").nth(6).innerText(),
        `${selectedDate} · Selected file versions`,
      );
      assert.equal(
        await rows.nth(0).locator("td").nth(9).innerText(),
        `${logicalBytes} · ${expected}`,
      );
      proofState = "SELECTION_AS_MEASUREMENT";
      await page.locator("#refresh").click();
      await contains(page, "#notice", "View loaded");
      assert.equal(await rows.nth(0).locator("td").nth(9).innerText(), "Unknown");
      const legacyDate = await page.evaluate(
        (t) => new Date(t * 1000).toLocaleString("en", { timeZoneName: "short" }),
        verifiedUnix + 1,
      );
      for (const unavailable of ["MISMATCHED", "UNAVAILABLE"]) {
        proofState = unavailable;
        await page.locator("#refresh").click();
        await contains(page, "#notice", "View loaded");
        assert.equal(
          await rows.nth(0).locator("td").nth(6).innerText(),
          `${legacyDate} · Reported by node · Scope unavailable`,
        );
        assert.equal(
          await rows.nth(1).locator("td").nth(6).innerText(),
          "No verified restore reported",
        );
        assert.equal(await rows.nth(0).locator("td").nth(9).innerText(), "Unknown");
      }
    } finally {
      await page.unroute(reportRoute);
      await page.unroute(proofRoute);
      await page.locator("#refresh").click();
      await contains(page, "#notice", "View loaded");
    }
  });
  await test("external target observations preserve original readback age and unconfirmed state", async () => {
    const row = page.locator("#external-copies tbody tr").filter({ hasText: meta.cloudTarget });
    assert.equal(await row.count(), 1);
    assert.match(await row.innerText(), /Complete at the recorded check time/);
    assert.match(await row.innerText(), /Missing data/);
    const verified = await row.locator("td").nth(4).innerText();
    const expected = await page.evaluate(
      (t) => new Date(t * 1000).toLocaleString("en", { timeZoneName: "short" }),
      meta.cloudVerifiedUnix,
    );
    assert.equal(verified, expected);
    const pending = page
      .locator("#external-copies tbody tr")
      .filter({ hasText: meta.pendingTarget });
    assert.match(await pending.innerText(), /Completeness unconfirmed/);
    assert.equal(await pending.locator("td").nth(4).innerText(), "Unknown");
    assert.match(await page.locator("#external-state").innerText(), /not current cloud health/);
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
    assert.equal(await row.locator("td").nth(4).innerText(), verified);
  });
  await test("expired scheduled audit remains a separate historical observation", async () => {
    await page.route("**/domains/**/report", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      const copy = body.externalCopies.find((entry) => entry.target === meta.cloudTarget);
      copy.audit.expiresUnix = copy.audit.observedUnix + 1;
      await route.fulfill({ response, json: body });
    });
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
    const row = page.locator("#external-copies tbody tr").filter({ hasText: meta.cloudTarget });
    assert.match(await row.innerText(), /Stale observation · Missing data/);
    assert.match(await row.innerText(), /Complete at the recorded check time/);
    await page.unroute("**/domains/**/report");
  });
  await test("legacy external report and assigned target without receipts remain unknown", async () => {
    const missing = "d".repeat(64);
    await page.route("**/domains/**/policy", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      body.targets.push({ id: missing, kind: "s3", maxObjectBytes: 65536 });
      await route.fulfill({ response, json: body });
    });
    await page.route("**/domains/**/report", async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      body.format = "outpost-management-report-view-1";
      delete body.externalState;
      delete body.externalCopies;
      await route.fulfill({ response, json: body });
    });
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
    const row = page.locator("#external-copies tbody tr").filter({ hasText: missing });
    assert.equal(await row.count(), 1);
    assert.equal(await row.locator("td").nth(2).innerText(), "Unknown");
    assert.match(
      await page.locator("#external-state").innerText(),
      /no external-copy observation support/,
    );
    await page.unroute("**/domains/**/report");
    await page.unroute("**/domains/**/policy");
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
  });
  await test("bounded table pages preserve measured unknown progress", async () => {
    assert.equal(await page.locator("#jobs tbody tr").count(), 50);
    assert.match(await page.locator("#jobs").innerText(), /Unknown \/ Unknown/);
    const jobs = page.locator("#jobs");
    for (const [locale, title, next, back] of [
      ["ru", "Страница", "Следующая страница", "Предыдущая страница"],
      ["en", "Page", "Next page", "Previous page"],
    ]) {
      await page.locator("#language").selectOption(locale);
      const problem = jobs.locator("tbody tr").nth(1).locator("td").last();
      const reason =
        locale === "ru"
          ? "На этом воркере не заданы реквизиты для цели"
          : "No credentials configured for this target on this worker";
      assert.equal(await problem.innerText(), reason + " (TARGET_CREDENTIALS_MISSING)");
      const forward = jobs.getByRole("button", { name: next, exact: true });
      const previous = jobs.getByRole("button", { name: back, exact: true });
      const focused = jobs.locator(".table-wrap:focus-visible");
      await forward.press("Enter");
      assert.equal(await jobs.locator("tbody tr").count(), 11);
      assert((await focused.getAttribute("aria-label")).startsWith(title + " 2 / 2, "));
      assert(await forward.isDisabled());
      await page.keyboard.press("Tab");
      assert(await previous.evaluate((button) => button.matches(":focus-visible")));
      await page.keyboard.press("Enter");
      assert.equal(await jobs.locator("tbody tr").count(), 50);
      assert((await focused.getAttribute("aria-label")).startsWith(title + " 1 / 2, "));
      assert(await previous.isDisabled());
      await page.keyboard.press("Tab");
      assert(await forward.evaluate((button) => button.matches(":focus-visible")));
      await page.locator("#language").focus();
      await forward.evaluate((button) => button.click());
      assert.equal(await jobs.locator("tbody tr").count(), 11);
      assert.equal(await page.locator(":focus").getAttribute("id"), "language");
      tableAccess[locale] = await checkJobTableAccess(page, locale, previous, forward);
    }
    console.log("TABLE_ACCESS", JSON.stringify({ en: tableAccess.en, ru: tableAccess.ru }));
  });
  await test("English keyboard navigation and automated accessibility", async () => {
    await page.reload();
    await checkFirstTab("en");
    await selectScope(page, meta);
    await page.keyboard.press("Control+Home");
    await page.locator(".skip").focus();
    await page.keyboard.press("Enter");
    assert.equal(await page.evaluate(() => document.activeElement.id), "main");
    await checkAccessibility(page, "en");
    await page.screenshot({ path: path.join(root, "desktop-en.png"), fullPage: true });
    await page.screenshot({ path: path.join(root, "desktop-viewport.png") });
    const links = page.locator("nav .links a");
    assert.equal(await links.count(), 6);
    assert.equal(
      await page.locator("header").evaluate((n) => getComputedStyle(n).backgroundColor),
      "rgb(22, 22, 22)",
    );
    await page.locator('nav a[href="#activity"]').click();
    await page.locator('nav a[href="#activity"][aria-current="location"]').waitFor();
    assert.equal(await page.locator("nav a[aria-current]").count(), 1);
    await page.locator('nav a[href="#scope"]').click();
    await page.locator('nav a[href="#scope"][aria-current="location"]').waitFor();
    await page.keyboard.press("Control+Home");
  });
  await test("Russian narrow-screen layout and automated accessibility", async () => {
    await page.locator("#language").selectOption("ru");
    await checkFirstTab("ru");
    assert.equal(await page.locator("html").getAttribute("lang"), "ru");
    assert.match(await page.locator("h1").innerText(), /Управление/);
    assert.match(await page.locator("#notice").innerText(), /Представление загружено/);
    await page.setViewportSize({ width: 375, height: 900 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await checkAccessibility(page, "ru");
    await page.screenshot({ path: path.join(root, "narrow-ru.png"), fullPage: true });
    await page.screenshot({ path: path.join(root, "narrow-viewport.png") });
    const summary = page.locator("#scope-ids summary");
    const selected = [
      ["tenant", "Tenant ID", "Идентификатор контура"],
      ["node", "Node ID", "Идентификатор ноды"],
      ["domain", "Domain ID", "Идентификатор домена"],
    ];
    const checkIDs = async (ru, filled) => {
      assert.equal(await page.locator("#scope-ids[open]").count(), 1);
      assert.equal(
        await summary.innerText(),
        ru ? "Выбранные идентификаторы" : "Selected identifiers",
      );
      for (const [id, english, russian] of selected) {
        const field = page.getByRole("textbox", { name: ru ? russian : english, exact: true });
        assert.equal(await field.getAttribute("id"), "scope-" + id);
        const expected = filled ? meta[id] : "";
        assert((await page.locator("#" + id).inputValue()) === expected);
        assert((await field.inputValue()) === expected);
        assert(
          await field.evaluate(
            (el) =>
              el.readOnly && el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight,
          ),
        );
      }
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    };
    const language = page.locator("#language");
    let writes = 0;
    const blockWrites = (route) => {
      if (route.request().method() !== "PUT") return route.fallback();
      writes++;
      return route.abort("failed");
    };
    await page.route("**/configuration", blockWrites);
    try {
      for (const ru of [true, false]) {
        await language.selectOption(ru ? "ru" : "en");
        await page.locator("#refresh").press("Tab");
        assert(await summary.evaluate((el) => el.matches(":focus-visible")));
        if (ru) await page.keyboard.press("Enter");
        await checkIDs(ru, true);
        for (const [id] of selected) {
          await page.keyboard.press("Tab");
          const field = page.locator("#scope-" + id);
          assert(await field.evaluate((el) => el.matches(":focus-visible")));
          // Verify that the whole value is selectable without touching the clipboard.
          await page.keyboard.press("Control+a");
          assert(
            await field.evaluate(
              (el) => el.selectionStart === 0 && el.selectionEnd === el.value.length,
            ),
          );
        }

        await page.locator("#config-file").setInputFiles(meta.config);
        await page.locator("#config-form button[type=submit]").press("Enter");
        await page.locator("#apply-config:focus-visible").waitFor();
        // Change scope while the signed preview is waiting for its authority check.
        await changeDuringAuthorityCheck(
          page,
          () => page.keyboard.press("Enter"),
          async () => {
            assert(await page.locator("#apply-config").isDisabled());
            await page.locator("#tenant").press("Home");
            await contains(page, "#notice", ru ? "Выберите контур." : "Select a tenant.");
          },
        );
        // The outstanding submission has settled. Its preview was invalidated,
        // so the hidden Apply control must remain unavailable.
        await page.locator("#send-command:enabled").waitFor({ state: "attached", timeout: 5000 });
        assert(await page.locator("#apply-config").isDisabled());
        assert.equal(writes, 0);
        for (const russian of [ru, !ru]) {
          if (russian !== ru) await language.selectOption(russian ? "ru" : "en");
          await checkIDs(russian, false);
          await contains(page, "#notice", russian ? "Выберите контур." : "Select a tenant.");
          for (const id of ["node", "domain"]) {
            const control = page.locator("#" + id);
            assert(await control.isDisabled());
            assert.equal(await control.locator("option").count(), 1);
          }
          assert.equal(
            await page.locator("#generations tbody tr, #external-copies tbody tr").count(),
            0,
          );
          for (const id of [
            "nodes-more",
            "audit-more",
            "command-review",
            "config-preview",
            "apply-config",
          ])
            assert(await page.locator("#" + id).isHidden());
          assert(await page.locator("#command-form button[type=submit]").isDisabled());
          assert(await page.locator("#config-form button[type=submit]").isDisabled());
          assert.equal(await page.locator("#config-file").inputValue(), "");
        }
        await language.selectOption(ru ? "ru" : "en");
        await page.locator("#tenant").focus();
        for (const [id] of selected) {
          const control = page.locator("#" + id);
          await control.locator(`option[value="${meta[id]}"]`).waitFor({ state: "attached" });
          if (id !== "tenant") await page.keyboard.press("Tab");
          assert(await control.evaluate((el) => el === document.activeElement));
          const index = await control.evaluate(
            (el, value) => Array.from(el.options).findIndex((option) => option.value === value),
            meta[id],
          );
          assert(index > 0);
          await page.keyboard.press("Home");
          for (let i = 0; i < index; i++) {
            await page.keyboard.press("ArrowDown");
            // A node with one admitted domain starts a read immediately.
            // Observe each keyboard choice before requesting the next one.
            if (id !== "tenant") {
              assert((await control.inputValue()).length > 0);
              await page
                .locator("#config-fields:enabled")
                .waitFor({ state: "attached", timeout: 5000 });
            }
          }
          assert((await control.inputValue()) === meta[id]);
        }
        await contains(page, "#notice", ru ? "Представление загружено" : "View loaded");
        await contains(page, "#generations", meta.generation);
        await checkIDs(ru, true);
        assert(await page.locator("#config-form button[type=submit]").isEnabled());
        assert(await page.locator("#apply-config").isHidden());
        assert.equal(writes, 0);
      }
    } finally {
      await page.unroute("**/configuration", blockWrites);
    }
    await summary.press("Enter");
    assert.equal(await page.locator("#scope-ids[open]").count(), 0);
    await page.setViewportSize({ width: 1280, height: 900 });
  });
  await test("owner checks generation coverage against all policy targets and rejects mismatched replies", async () => {
    const form = page.locator("#generation-coverage");
    const id = page.locator("#coverage-generation");
    const check = page.locator("#coverage-check");
    const rows = page.locator("#coverage-results tbody tr");
    const path = "/generations/" + meta.generation + "/coverage";
    const seen = [];
    const count = (request) => {
      if (request.url().endsWith(path)) seen.push(request.method());
    };
    page.on("request", count);
    try {
      await page.locator("#language").selectOption("en");
      await form.waitFor({ state: "visible" });
      await id.fill(meta.generation);
      const coverageURL = domainURL + path;
      const actual = await readReply(page, coverageURL, "GET", 200, () => check.press("Enter"));
      // The signed report is deliberately older than this fixture's 5 s window.
      // Transit is not a third assignment and stale evidence cannot become current.
      assert.equal(actual.assigned, 2);
      assert.equal(actual.confirmed, 0);
      assert.deepEqual(
        actual.items.map((row) => row.class),
        ["trusted", "external"],
      );
      assert(actual.items.every((item) => item.state === "UNKNOWN"));
      await contains(page, "#coverage-summary", "Confirmed copies 0/2");
      assert.equal(await rows.count(), 2);
      assert.equal(await rows.first().getByRole("cell").first().innerText(), meta.node);
      // Exercise translation and consistency checks on a current observation.
      const current = structuredClone(actual);
      current.confirmed = 1;
      Object.assign(current.items[0], {
        state: "COMPLETE",
        observer: meta.node,
        observedUnix: current.evaluatedUnix - 1,
        reportDigest: "b".repeat(64),
      });
      await page.route(coverageURL, (route) => route.fulfill({ json: current }), { times: 1 });
      await check.press("Enter");
      await contains(page, "#coverage-summary", "Confirmed copies 1/2");
      assert.equal(await rows.first().getByRole("cell").nth(8).innerText(), "1");
      await page.locator("#language").selectOption("ru");
      await contains(page, "#coverage-summary", "Подтверждённые копии 1/2");
      assert.equal(await rows.first().getByRole("cell").nth(2).innerText(), "Подтверждена");
      await page.locator("#language").selectOption("en");
      assert.deepEqual(seen, ["GET", "GET"]);
      for (const invalid of [
        { ...current, configurationDigest: "0".repeat(64) },
        { ...current, items: [current.items[0], current.items[0]], confirmed: 2 },
        { ...current, confirmed: 2 },
      ]) {
        await page.route(coverageURL, (route) => route.fulfill({ json: invalid }), { times: 1 });
        await check.press("Enter");
        await contains(page, "#coverage-summary", "Could not match this result");
        assert.equal(await rows.count(), 0);
      }
      assert.equal(seen.length, 5);
      await id.clear();
      assert.equal(await page.locator("#coverage-summary").innerText(), "");
    } finally {
      page.off("request", count);
      await page.locator("#language").selectOption("en");
    }
  });
  await test("owner prepares restore from a rechecked trusted generation holder without sending commands", async () => {
    const isolated = await context("owner", { viewport: { width: 375, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      await checkRestoreHolder(view, meta);
    } finally {
      await isolated.close();
    }
  });
  await test("320px reflow and 200 percent text size retain operable controls", async () => {
    await page.setViewportSize({ width: 320, height: 800 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const generation = page.locator("#generation");
    const kind = page.locator("#kind");
    const originalKind = await kind.inputValue();
    const useGeneration = async (targetID) => {
      for (const [language, label] of [
        ["en", "Use this generation, row 1"],
        ["ru", "Выбрать это поколение, строка 1"],
      ]) {
        await page.locator("#language").selectOption(language);
        if (targetID === "generation") await generation.clear();
        const button = page
          .locator("#generations")
          .getByRole("button", { name: label, exact: true });
        await button.focus();
        await page.keyboard.press("Enter");
        assert.equal(await generation.inputValue(), meta.generation);
        const focused = page.locator(":focus-visible");
        assert.equal(await focused.getAttribute("id"), targetID);
        assert(
          await focused.evaluate((element) => {
            const { top, bottom } = element.getBoundingClientRect();
            return top >= 0 && bottom <= innerHeight;
          }),
        );
        if (targetID === "commands-title") {
          await page.keyboard.press("Tab");
          assert.equal(await focused.getAttribute("id"), "kind");
        }
      }
      await page.locator("#language").selectOption("en");
    };
    await kind.selectOption("restore");
    assert.equal(await generation.isEnabled(), true);
    await useGeneration("generation");
    await generation.clear();
    const limitedPolicy = "**/domains/**/policy";
    await page.route(limitedPolicy, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      for (const capability of json.capabilities) {
        capability.kinds = capability.kinds.filter((kind) => !["restore", "scrub"].includes(kind));
      }
      await route.fulfill({ response, json });
    });
    try {
      await page.locator("#refresh").click();
      await contains(page, "#notice", "View loaded");
      assert.equal(await kind.locator('option[value="restore"]').count(), 0);
      await kind.selectOption("pause");
      assert.equal(await generation.isDisabled(), true);
      await useGeneration("commands-title");
    } finally {
      await page.unroute(limitedPolicy);
      await page.locator("#refresh").click();
      await contains(page, "#notice", "View loaded");
      await kind.selectOption(originalKind);
    }
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.evaluate(() => {
      document.documentElement.style.fontSize = "32px";
    });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.locator("#refresh").focus();
    await page.keyboard.press("Enter");
    await contains(page, "#notice", "View loaded");
    await page.screenshot({ path: path.join(root, "text-200.png"), fullPage: true });
    await page.evaluate(() => {
      document.documentElement.style.removeProperty("font-size");
    });
  });
  await test("localized table names and keyboard access at 200 percent text", async () => {
    const report = "**/domains/**/report";
    const ids = Array.from({ length: 51 }, () => randomBytes(32).toString("hex"));
    let lastCommand;
    await page.route(report, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      const [copy] = body.generations;
      body.generations = ids.map((generation) => ({ ...copy, generation }));
      body.commands = ids.map((generation) => ({
        operationId: randomBytes(32).toString("hex"),
        generation,
        kind: "scrub",
        phase: "COMPLETE",
        attempts: 1,
        verifiedObjects: 1,
        totalObjects: 1,
        startedUnix: body.observedUnix - 1,
        finishedUnix: body.observedUnix,
      }));
      lastCommand = body.commands[50];
      await route.fulfill({ response, json: body });
    });
    try {
      await page.locator("#refresh").click();
      await contains(page, "#generations", ids[0]);
      await page.evaluate(() => {
        document.documentElement.style.fontSize = "32px";
      });
      for (const locale of ["en", "ru"]) {
        const ru = locale === "ru";
        await page.locator("#language").selectOption(locale);
        const exact = (name) => ({ name, exact: true });
        assert.equal(
          await page.getByRole("navigation", exact(ru ? "Разделы" : "Sections")).count(),
          1,
        );
        assert.equal(await page.getByRole("region", exact(ru ? "Область" : "Scope")).count(), 1);
        assert(
          await page.evaluate(
            () =>
              getComputedStyle(document.documentElement).fontSize === "32px" &&
              document.documentElement.scrollWidth <= innerWidth,
          ),
        );
        for (const [selector, control, label] of [
          ["#generations", "button", ru ? "Выбрать это поколение" : "Use this generation"],
          ["#command-results", "summary", ru ? "Результат воркера" : "Worker result"],
        ]) {
          const panel = page.locator(selector);
          const controls = panel.locator("tbody " + control);
          const name = (number) => `${label}, ${ru ? "строка" : "row"} ${number}`;
          assert.equal(await controls.count(), 50);
          assert.equal(await controls.first().getAttribute("aria-label"), name(1));
          assert.equal(await controls.nth(1).getAttribute("aria-label"), name(2));
          const next = panel.getByRole("button", exact(ru ? "Следующая страница" : "Next page"));
          const toggleResult = async (id) => {
            await page.keyboard.press("Enter");
            assert((await panel.locator("details[open] pre").innerText()).includes(id));
            await page.keyboard.press("Space");
            assert.equal(await panel.locator("details[open]").count(), 0);
          };
          const kind = page.locator("#kind");
          const generation = page.locator("#generation");
          const originalKind = await kind.inputValue();
          if (control === "button") {
            await kind.selectOption("restore");
            await generation.clear();
          }
          await next.focus();
          await checkClippedAction(page, panel, controls.last());
          await checkFocusContrast(page, controls.last(), locale, control, 50);
          assert.equal(await controls.last().getAttribute("aria-label"), name(50));
          if (control === "summary") {
            await toggleResult(ids[49]);
          } else {
            await page.keyboard.press("Enter");
            assert.equal(await generation.inputValue(), ids[49]);
            assert(await generation.evaluate((el) => el.matches(":focus-visible")));
            await generation.clear();
            await kind.selectOption(originalKind);
          }
          await next.press("Enter");
          const region = panel.locator(".table-wrap:focus-visible");
          assert.equal(await controls.count(), 1);
          assert.equal(await controls.textContent(), label);
          assert.equal(await controls.getAttribute("aria-label"), name(51));
          assert(
            await region.evaluate((el) => el.scrollWidth > el.clientWidth && el.scrollLeft === 0),
          );
          // Tab should bring the rightmost action into view without scrolling the whole page.
          await page.keyboard.press("Tab");
          assert(
            await controls.evaluate((el) => {
              const wrap = el.closest(".table-wrap");
              const box = el.getBoundingClientRect();
              const edge = wrap.getBoundingClientRect().left;
              return (
                el.matches(":focus-visible") &&
                wrap.scrollLeft > 0 &&
                box.left >= edge - 1 &&
                box.right <= edge + wrap.clientWidth + 1
              );
            }),
          );
          await checkFocusContrast(page, controls, locale, control, 51);
          if (control === "summary") {
            await toggleResult(ids[50]);
            resultRead[locale] = await checkWorkerResultRead(page, locale, lastCommand);
          }
        }
      }
    } finally {
      await page.unroute(report);
      await page.evaluate(() => {
        document.documentElement.style.removeProperty("font-size");
      });
      await page.locator("#language").selectOption("en");
      await page.locator("#refresh").click();
      await contains(page, "#generations", meta.generation);
    }
    await checkCommandProgress(page, meta);
  });
  await test("peer byte counts describe the current attempt without claiming publication", async () => {
    const isolated = await context("operator", { viewport: { width: 320, height: 800 } });
    try {
      const view = await isolated.newPage();
      observePage(view);
      const principal = await readStartupSession(view, meta.url);
      assert.deepEqual(principal.roles, ["operator"]);
      assert.deepEqual(principal.scopes, [{ tenant: meta.tenant, domain: meta.domain }]);
      const url = domainURL + "/report";
      const report = await readReply(view, url, "GET", 200, async () => {
        await view.locator("#node").selectOption(meta.node);
        await contains(view, "#policy-state", "ACTIVE");
        await contains(view, "#report-state", "STALE");
        assert.equal(await view.locator("#domain").inputValue(), meta.domain);
      });
      // PUSH and PULL both arrive as PEER. Retain the report's operation IDs
      // and the independent external observations for its two upload jobs.
      const measured = [0, 7, 32];
      const invalid = [
        [null, null],
        [null, 32],
        [7, null],
        [undefined, 32],
        [7, undefined],
        [0, 0],
        [-1, 32],
        [33, 32],
        [1.5, 32],
        [7, 32.5],
        ["7", 32],
        [7, "32"],
        [7, Number.MAX_SAFE_INTEGER + 1],
      ];
      const peers = report.jobs.filter((job) => job.kind === "PEER");
      const upload = report.jobs.find((job) => job.kind === "UPLOAD" && job.phase === "BLOCKED");
      const complete = peers[measured.length + invalid.length];
      report.sequence++;
      report.documentDigest = "c".repeat(64);
      report.state = "CURRENT";
      report.observedUnix = Math.floor(Date.now() / 1000);
      const setProgress = (job, completedBytes, totalBytes, phase = "RUNNING") => {
        delete job.errorCode;
        Object.assign(job, { phase, completedBytes, totalBytes, updatedUnix: report.observedUnix });
      };
      measured.forEach((value, i) => setProgress(peers[i], value, 32));
      invalid.forEach(([done, total], i) => setProgress(peers[measured.length + i], done, total));
      setProgress(complete, 32, 32, "COMPLETE");
      setProgress(upload, 7, 32);
      await view.route(url, (route) => route.fulfill({ json: report }), { times: 1 });
      await Promise.all([view.waitForRequest(url), view.locator("#refresh").press("Enter")]);
      await contains(view, "#report-state", "Current when retrieved");
      await contains(view, "#notice", "View loaded");
      for (const ru of [false, true]) {
        if (ru) await view.locator("#language").selectOption("ru");
        const note = ru
          ? "Подтверждено за эту попытку. Публикация проверяется отдельно."
          : "Confirmed in this attempt. Publication is checked separately.";
        const bytes = ru ? "Байты" : "Bytes";
        const unknown = ru ? "Неизвестно" : "Unknown";
        const rows = await view.locator("#jobs tbody tr").evaluateAll((items) =>
          items.map(({ cells }) => ({
            id: cells[0].textContent,
            progress: cells[4].innerText,
            fits: cells[4].clientWidth > 0 && cells[4].scrollWidth <= cells[4].clientWidth,
          })),
        );
        const progress = (job) => {
          const row = rows.find((item) => item.id === job.operationId);
          assert(row?.fits);
          return row.progress;
        };
        measured.forEach((done, i) => {
          const value = progress(peers[i]);
          assert(value.startsWith(`${done} / 32 ${bytes}`));
          assert(value.includes(note));
        });
        invalid.forEach((_, i) => {
          const value = progress(peers[measured.length + i]);
          assert([unknown, `${unknown} / ${unknown} ${bytes}`].includes(value), value);
        });
        assert(!progress(complete).includes(note));
        const parts = ru ? "Части, подтверждённые этим воркером" : "Parts confirmed by this worker";
        assert.equal(progress(upload), `7 / 32 ${bytes} · ${parts}`);
        assert.equal(rows.filter((row) => row.progress.includes(note)).length, measured.length);
      }
    } finally {
      await isolated.close();
    }
  });
  await test("scope change clears previous report and missing is not empty coverage", async () => {
    // Read a clone of the exact response used by this page. Do not fetch
    // again, supply a route or depend on a later DevTools body lookup.
    const expected = `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/domains/${meta.otherDomain}/report`;
    const probe = await page.evaluateHandle((url) => {
      const original = window.fetch;
      const copies = [];
      window.fetch = function (input, init) {
        const result = original.call(this, input, init);
        const target = input instanceof Request ? input.url : new URL(input, location.href).href;
        if (target === url) {
          // Register the observer before the application's await resumes.
          copies.push(result.then((response) => response.clone()).catch(() => null));
        }
        return result;
      };
      return {
        restore() {
          window.fetch = original;
        },
        async read() {
          if (copies.length !== 1) throw new Error("expected one report lookup");
          const response = await copies[0];
          if (
            !response ||
            response.url !== url ||
            response.redirected ||
            response.status !== 404 ||
            response.headers.get("content-type") !== "application/json"
          )
            throw new Error("unexpected report reply");
          const bytes = await response.arrayBuffer();
          if (!bytes.byteLength || bytes.byteLength > 1024)
            throw new Error("unexpected error size");
          return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
        },
      };
    }, expected);
    try {
      const [missing] = await Promise.all([
        page.waitForResponse(expected),
        page.locator("#domain").selectOption(meta.otherDomain),
      ]);
      assert.equal(missing.request().method(), "GET");
      assert.equal(missing.status(), 404);
      assert.equal(await missing.finished(), null);
      assert.deepEqual(await probe.evaluate((item) => item.read()), unavailableError);
    } finally {
      await probe.evaluate((item) => item.restore());
      await probe.dispose();
    }
    await contains(page, "#notice", "View loaded");
    await contains(page, "#report-state", "No signed report");
    await checkQueueUnavailable(page);
    assert.equal(await page.locator("#job").inputValue(), "");
    assert.equal(await page.locator("#generations tbody tr").count(), 0);
    const copies = page.locator("#external-copies tbody tr");
    assert.equal(await copies.count(), 1);
    assert.equal(await copies.locator("td").nth(0).innerText(), meta.otherTarget);
    assert.equal(await copies.locator("td").nth(2).innerText(), "Unknown");
    assert.equal(await copies.filter({ hasText: meta.cloudTarget }).count(), 0);
    assert.equal(await copies.filter({ hasText: meta.pendingTarget }).count(), 0);
    assert.equal(await page.locator("#command-form button[type=submit]").isDisabled(), true);
    console.log(
      "MISSING_REPORT_PASS requests=1 status=404 generations=0 unknownTargets=1 commands=false",
    );
    await page.locator("#domain").selectOption(meta.domain);
    await contains(page, "#report-state", "STALE");
  });
  await test("offline refresh retains explicitly last-known report and disables commands", async () => {
    await page.route("**/domains/**", (route) => route.abort("failed"));
    await page.locator("#refresh").click();
    await contains(page, "#notice", "Connection unavailable");
    assert.match(await page.locator("#report-state").innerText(), /Last known view/);
    assert.equal(await page.locator("#command-form button[type=submit]").isDisabled(), true);
    await page.unroute("**/domains/**");
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");

    // Keep policy available. A report-only 503 must differ from the empty
    // scope's 404, and a successful reread must retain the observation time.
    const report = "**/domains/**/report";
    const statusAccess = { ru: [], en: [] };
    for (const locale of ["ru", "en"]) {
      const ru = locale === "ru";
      await page.locator("#language").selectOption(locale);
      const refreshName = ru ? "Обновить" : "Refresh";
      const refresh = page.getByRole("button", { name: refreshName, exact: true });
      const notice = '#notice[role="status"][aria-live="polite"]';
      const checkNotice = async (state) => {
        await checkPaintedContrast(page, locale, state);
        await checkStatusAccess(page, notice, refreshName);
        statusAccess[locale].push(state);
      };
      const age = await page.locator("#report-age").innerText();
      const lastKnown = ru ? "Показано последнее известное состояние" : "Last known view";
      const gate = Promise.withResolvers();
      await page.route(report, async (route) => {
        await gate.promise;
        await route.fulfill({
          status: 503,
          json: { format: "outpost-management-error-1", code: "UNAVAILABLE" },
        });
      });
      try {
        // Start with the focused button at the top and the old status entirely
        // above the viewport. Only the application may move it after Enter.
        await refresh.focus();
        assert(
          await refresh.evaluate((button) => {
            button.scrollIntoView({ block: "start", behavior: "instant" });
            const box = button.getBoundingClientRect();
            return (
              button === document.activeElement &&
              box.top >= 0 &&
              box.bottom <= innerHeight &&
              document.getElementById("notice").getBoundingClientRect().bottom <= 0
            );
          }),
        );
        await Promise.all([page.waitForRequest(report), page.keyboard.press("Enter")]);
        await contains(page, notice, ru ? "Загрузка…" : "Loading…");
        assert(await page.locator("#command-form button[type=submit]").isDisabled());
        assert.equal(await page.locator("#refresh:focus-visible").count(), 1);
        await checkNotice("loading");
        gate.resolve();
        await contains(
          page,
          notice + '[data-level="error"]',
          ru ? "Запрошенные данные недоступны" : "Requested data is unavailable",
        );
        await contains(page, "#report-state", lastKnown);
        assert(await page.locator("#command-form button[type=submit]").isDisabled());
        assert.equal(await page.locator("#report-age").innerText(), age);
        assert.equal(await page.locator("#generations tbody tr").count(), 1);
        assert.equal(await page.locator("#refresh:focus-visible").count(), 1);
        await checkNotice("error");
      } finally {
        gate.resolve();
        await page.unroute(report);
      }
      const [response] = await Promise.all([
        page.waitForResponse(report),
        page.keyboard.press("Enter"),
      ]);
      assert.equal(response.status(), 200);
      await contains(
        page,
        notice + '[data-level="info"]',
        ru ? "Представление загружено" : "View loaded",
      );
      assert(!(await page.locator("#report-state").innerText()).includes(lastKnown));
      assert(await page.locator("#command-form button[type=submit]").isEnabled());
      assert.equal(
        (await page.locator("#report-age").innerText()).split(" · ")[0],
        age.split(" · ")[0],
      );
      assert.equal(await page.locator("#refresh:focus-visible").count(), 1);
      await checkNotice("loaded");
    }
    for (const states of Object.values(statusAccess)) {
      assert.deepEqual(states, ["loading", "error", "loaded"]);
    }
    console.log("STATUS_ACCESS", JSON.stringify(statusAccess));

    // Delay the session check for an explicit journal retry. A failed report
    // must stop both entry points, even if the response arrives after recovery.
    const { actor } = await (await owner.request.get(`${meta.url}/api/v1/session`)).json();
    const pending = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      type: "command",
      operation: meta.pendingCommand.operationId,
      fingerprint: meta.pendingCommand.operationId,
      body: meta.pendingCommand,
      saved: true,
    };
    const storage = {
      name: `outpost-operations-2-${actor}`,
      value: JSON.stringify({
        format: "outpost-browser-journal-2",
        revision: 1,
        records: [pending],
      }),
    };
    const isolated = await context("owner", {
      storageState: { cookies: [], origins: [{ origin: meta.url, localStorage: [storage] }] },
    });
    try {
      const view = await isolated.newPage();
      let posts = 0;
      await view.route("**/commands", (route) => {
        posts++;
        return route.abort("failed");
      });
      await view.clock.install();
      await view.goto(meta.url);
      const policyURL = domainURL + "/policy";
      const originalPolicy = await readReply(view, policyURL, "GET", 200, () =>
        selectScope(view, meta),
      );
      assert.equal(originalPolicy.transferState, "ACTIVE");
      assert.equal(originalPolicy.offlineUntilUnix, originalPolicy.expiresUnix);
      const review = view.locator("#command-form button[type=submit]");
      const refresh = view.locator("#refresh");
      const row = view.locator("#operations tbody tr").filter({ hasText: pending.operation });
      const action = (label) => row.getByRole("button", { name: label, exact: true });
      const retry = (ru) =>
        action(ru ? "Повторить тот же запрос, строка 1" : "Retry same request, row 1");
      const receipt = (ru) =>
        action(ru ? "Обновить квитанцию, строка 1" : "Refresh receipt, row 1");
      const abandon = (ru) =>
        action(ru ? "Проверить возможность отказа, строка 1" : "Review abandonment, row 1");
      const idle = () =>
        view.locator("#send-command:enabled").waitFor({ state: "attached", timeout: 5000 });
      const job = view.locator("#jobs tbody tr").nth(1);
      const id = await job.locator("td").first().innerText();
      assert.match(id, /^[0-9a-f]{64}$/);
      // The policy is still active, so only a failed read blocks both paths.
      const observed = await view.locator("#report-age").innerText();
      for (const reply of unconfirmed404) {
        await checkUnavailableLookup(view, domainURL + "/report", refresh, reply);
        await contains(view, "#report-state", "Last known view");
        assert.equal(await view.locator("#report-age").innerText(), observed);
        assert(await review.isDisabled());
        assert(await retry(false).isDisabled());
        assert(await receipt(false).isEnabled());
        assert.equal(posts, 0);
      }
      await refresh.press("Enter");
      await contains(view, "#notice", "View loaded");
      assert(await review.isEnabled());
      assert(await retry(false).isEnabled());
      for (const ru of [false, true]) {
        const age = await view.locator("#report-age").innerText();
        const policy = await view.locator("#policy-state").innerText();
        await holdAuthorityCheck(
          view,
          () => retry(ru).press("Enter", { timeout: 5000 }),
          async (release) => {
            const releaseSession = async () => {
              const observed = await release();
              assert(observed === actor);
            };
            await view.route(report, (route) => route.abort("failed"), { times: 1 });
            await refresh.press("Enter");
            await contains(view, "#notice", ru ? "Связь недоступна" : "Connection unavailable");
            assert.equal(await view.locator("#policy-state").innerText(), policy);
            assert.equal(await view.locator("#report-age").innerText(), age);
            assert.equal(await view.locator("#refresh:focus-visible").count(), 1);
            for (const russian of [ru, !ru]) {
              if (russian !== ru)
                await view.locator("#language").selectOption(russian ? "ru" : "en");
              await contains(
                view,
                "#report-state",
                russian ? "Показано последнее известное состояние" : "Last known view",
              );
              assert(await review.isDisabled());
              assert(await retry(russian).isDisabled());
              await checkQueueUnavailable(view);
              assert(await view.locator("#generations tbody button").first().isDisabled());
              assert(await receipt(russian).isEnabled());
              assert(await abandon(russian).isEnabled());
            }
            if (!ru) {
              // Complete one session lookup offline and the other only after recovery.
              await releaseSession();
              await idle();
              await receipt(true).press("Enter");
              await contains(view, "#receipt-result", "ADMITTED");
              await abandon(true).press("Enter");
              await contains(view, "#resolution-summary", pending.operation);
              await view.locator("#cancel-resolution").press("Enter");
              assert(await retry(true).isDisabled());
            }

            // Project a later observation on the same policy and job. The fixture
            // exercises rendering and command admission, not a worker transfer.
            const step = ru ? 2 : 1;
            await view.route(
              report,
              async (route) => {
                const response = await route.fetch();
                const body = await response.json();
                body.state = "CURRENT";
                body.sequence += step;
                body.observedUnix += step;
                delete body.jobs[1].errorCode;
                Object.assign(body.jobs[1], {
                  phase: "RUNNING",
                  completedBytes: step * 8,
                  totalBytes: 32,
                  updatedUnix: body.observedUnix,
                });
                await route.fulfill({ response, json: body });
              },
              { times: 1 },
            );
            await refresh.press("Enter");
            await contains(view, "#notice", ru ? "View loaded" : "Представление загружено");
            await contains(
              view,
              "#report-state",
              ru ? "Current when retrieved" : "Актуален на момент получения",
            );
            const lastKnown = ru ? "Last known view" : "Показано последнее известное состояние";
            assert(!(await view.locator("#report-state").innerText()).includes(lastKnown));
            assert.equal(await job.locator("td").first().innerText(), id);
            assert((await job.innerText()).includes(`${step * 8} / 32`));
            assert.equal(await job.locator("td").last().innerText(), "-");
            assert.equal(await view.locator("#refresh:focus-visible").count(), 1);
            if (ru) await releaseSession();
          },
        );
        await idle();
        assert(await retry(!ru).isEnabled());
        assert(await review.isEnabled());
        assert.equal(posts, 0);
        await view.locator("#kind").selectOption("pause");
        await view.locator("#job").fill(id);
        assert.equal(await view.locator("#queue-job").inputValue(), id);
        await review.press("Enter");
        await view.locator("#send-command:focus-visible").waitFor();
        assert.equal(JSON.parse(await view.locator("#command-summary").innerText()).job, id);
        await view.locator("#cancel-review").press("Enter");
        assert.equal(await view.locator("#kind:focus-visible").count(), 1);
        assert.equal(posts, 0);
      }

      // Keep the real grant in these projections. The selected domain can close
      // before the node policy, even while a command is open for confirmation.
      const project = async (offlineUntilUnix, transferState) => {
        await view.route(
          policyURL,
          (route) =>
            route.fulfill({ json: { ...originalPolicy, offlineUntilUnix, transferState } }),
          { times: 1 },
        );
        await refresh.press("Enter");
        await contains(view, "#notice", "View loaded");
      };
      const detail = (title) =>
        view
          .locator("#policy-details dt")
          .filter({ hasText: title })
          .locator("xpath=following-sibling::dd[1]")
          .textContent();
      const deadline = "Domain offline deadline";
      const authority = "Transfer authority when the policy was retrieved";
      await project(); // Both absent on older servers.
      assert.equal(await detail(deadline), "Unknown");
      assert.equal(await detail(authority), "Unknown");
      assert(await review.isEnabled());
      for (const invalid of [null, 0, undefined]) {
        await project(invalid, "ACTIVE");
        assert.equal(await detail(deadline), "Unknown");
        assert.equal(await detail(authority), "Unknown");
        assert(await review.isDisabled());
        assert(await retry(false).isDisabled());
      }
      const until = await view.evaluate(() => Math.floor(Date.now() / 1000) + 60);
      assert(until < originalPolicy.expiresUnix);
      const displayed = (locale) =>
        view.evaluate(
          ({ until, locale }) =>
            new Date(until * 1000).toLocaleString(locale, { timeZoneName: "short" }),
          { until, locale },
        );
      await project(until, "INACTIVE");
      assert.equal(await detail(deadline), await displayed("en"));
      assert.equal(await detail(authority), "Inactive");
      assert(await review.isDisabled());
      assert(await retry(false).isDisabled());
      await projectQueueReport(view);
      await project(until, "ACTIVE");
      assert.equal(await detail(authority), "Active");
      assert(await retry(false).isEnabled());
      await view.locator("#kind").selectOption("pause");
      await view.locator("#job").fill(id);
      assert(await view.locator("#queue-job").isVisible());
      assert.equal(await view.locator("#queue-job").inputValue(), id);
      await review.press("Enter");
      await view.locator("#send-command:focus-visible").waitFor();
      assert.equal(
        JSON.parse(await view.locator("#command-summary").innerText()).expires,
        await displayed("en"),
      );
      await view.clock.fastForward(61000);
      await contains(view, "#domain-expiry", "on this device’s clock");
      assert.equal(await detail(authority), "Active");
      assert(await view.locator("#command-review").isHidden());
      assert.equal(await view.locator("#commands-title:focus").count(), 1);
      await checkQueueUnavailable(view);
      await view.locator("#language").selectOption("ru");
      assert.equal(await detail("Срок автономной работы домена"), await displayed("ru"));
      assert.equal(await detail("Полномочия на передачу при получении политики"), "Действовали");
      await contains(view, "#domain-expiry", "По часам устройства срок истёк");
      assert(await review.isDisabled());
      assert(await retry(true).isDisabled());
      assert(await view.locator("#generations tbody button").first().isDisabled());
      assert(await receipt(true).isEnabled());
      assert(await abandon(true).isEnabled());
      await checkConfigAccess(view, false);
      assert.equal(posts, 0);
    } catch (error) {
      // Teardown must not hide a failed transition or session check.
      await isolated.close().catch(() => {});
      throw error;
    }
    await isolated.close();
  });
  await test("forbidden response removes previously displayed coverage", async () => {
    await page.route("**/domains/**", (route) =>
      route.fulfill({
        status: 403,
        contentType: "application/json",
        body: JSON.stringify({ format: "outpost-management-error-1", code: "DENIED" }),
      }),
    );
    await page.locator("#refresh").click();
    await contains(page, "#notice", "Access denied");
    assert.equal(await page.locator("#generations tbody tr").count(), 0);
    assert.equal(await page.locator("#external-copies tbody tr").count(), 0);
    await checkQueueUnavailable(page);
    assert.equal(await page.locator("#command-form button[type=submit]").isDisabled(), true);
    await page.unroute("**/domains/**");
    await page.locator("#refresh").click();
    await contains(page, "#notice", "View loaded");
  });
  await test("owner selects restore versions locally and confirms whole generation explicitly", async () => {
    for (const locale of ["en", "ru"]) {
      const session = await context("owner");
      try {
        const view = await session.newPage();
        observePage(view);
        await view.goto(meta.url);
        await selectScope(view, meta);
        await checkRestoreChoice(view, meta, locale);
      } finally {
        await session.close();
      }
    }
  });
  let commandBody;
  await test("restore uses exact generation and preset, lost reply reuses original operation", async () => {
    // Keep these admitted selections out of the whole-generation replay journal.
    for (const locale of ["en", "ru"]) {
      const session = await context("owner");
      try {
        const view = await session.newPage();
        const ru = locale === "ru";
        const sent = [];
        const payloads = new Set();
        view.on("request", (req) => {
          if (req.method() === "POST" && req.url().endsWith("/commands")) {
            payloads.add(req.postData());
            sent.push(req.postDataJSON());
          }
        });
        await view.goto(meta.url);
        await selectScope(view, meta);
        await view.locator("#language").selectOption(locale);
        await view.locator("#kind").selectOption("restore");
        await view.locator("#generation").fill(meta.generation);
        await view.locator("#preset").fill(meta.preset);
        const versions = ["a".repeat(64), "b".repeat(64)];
        const field = view.locator("#versions");
        const review = view.getByRole("button", {
          name: ru ? "Проверить операцию" : "Review operation",
          exact: true,
        });
        const enter = async () => {
          await view.keyboard.press("Tab");
          assert(await review.evaluate((button) => button.matches(":focus-visible")));
          await view.keyboard.press("Enter");
        };
        await field.fill(versions[0] + "\n" + versions[0]);
        await enter();
        await contains(
          view,
          '#notice[data-level="error"]',
          ru ? "Некорректный ввод" : "Invalid input",
        );
        assert(await view.locator("#command-review").isHidden());
        assert.equal(sent.length, 0);

        await view.keyboard.press("Shift+Tab");
        assert.equal(await view.locator("#versions:focus-visible").count(), 1);
        await view.keyboard.press("Control+A");
        await view.keyboard.insertText(versions.join("\n"));
        await enter();
        await view.locator("#send-command:focus-visible").waitFor();
        await view.keyboard.press("Tab");
        assert.equal(await view.locator("#cancel-review:focus-visible").count(), 1);
        await view.keyboard.press("Enter");
        assert.equal(await view.locator("#kind:focus-visible").count(), 1);
        assert(await view.locator("#command-review").isHidden());
        assert.equal(await field.inputValue(), versions.join("\n"));
        assert.equal(sent.length, 0);

        for (const id of ["generation", "preset", "versions"]) {
          await view.keyboard.press("Tab");
          assert.equal(await view.locator("#" + id + ":focus-visible").count(), 1);
        }
        await enter();
        await view.locator("#send-command:focus-visible").waitFor();
        const summary = JSON.parse(await view.locator("#command-summary").innerText());
        assert.equal(summary.node, meta.node);
        assert.equal(summary.domain, meta.domain);
        assert.equal(summary.generation, meta.generation);
        assert.equal(summary.preset, meta.preset);
        assert.deepEqual(summary.versions, versions);
        await assertRestoreScope(view, locale, versions.length);
        assert.equal(sent.length, 0);
        await view.keyboard.press("Enter");
        await contains(view, "#notice", ru ? "Квитанция получена" : "Receipt received");
        assert.equal(sent.length, 1);
        assert.equal(sent[0].kind, "restore");
        assert.equal(sent[0].operationId, summary.operationId);
        assert.equal(sent[0].generation, meta.generation);
        assert.equal(sent[0].preset, meta.preset);
        assert.deepEqual(sent[0].versions, versions);
        const focused = view.locator("#send-command:enabled:focus-visible");
        await focused.waitFor({ timeout: 5000 });

        // Lose the real reply to an exact replay, then retry with the keyboard.
        let lost;
        await view.route(
          "**/commands",
          async (route) => {
            const response = await route.fetch();
            lost = { status: response.status(), receipt: await response.json() };
            await route.abort("failed");
          },
          { times: 1 },
        );
        await view.keyboard.press("Enter");
        await contains(view, "#notice", ru ? "Ответ недоступен" : "Reply unavailable");
        await focused.waitFor({ timeout: 5000 });
        assert.equal(lost.status, 202);
        assert.equal(lost.receipt.operationId, summary.operationId);
        assert.equal(lost.receipt.state, "ADMITTED");

        // Let Tab choose the next control while the same submission is pending.
        const gate = Promise.withResolvers();
        await view.route(
          "**/commands",
          async (route) => {
            await gate.promise;
            await route.continue();
          },
          { times: 1 },
        );
        let chosen;
        try {
          await Promise.all([
            view.waitForRequest("**/commands", { timeout: 5000 }),
            view.keyboard.press("Enter"),
          ]);
          assert(await view.locator("#send-command").isDisabled());
          await view.keyboard.press("Tab");
          chosen = await view.evaluateHandle(() => document.activeElement);
          assert(
            await chosen.evaluate(
              (el) =>
                el !== document.body && el.id !== "send-command" && el.matches(":focus-visible"),
            ),
          );
        } finally {
          gate.resolve();
        }
        await contains(view, "#notice", ru ? "Квитанция получена" : "Receipt received");
        await view.locator("#send-command:enabled").waitFor({ timeout: 5000 });
        assert(
          await chosen.evaluate(
            (el) => document.activeElement === el && el.matches(":focus-visible"),
          ),
        );
        await chosen.dispose();
        assert.equal(sent.length, 3);
        assert.equal(payloads.size, 1);
      } finally {
        await session.close();
      }
    }
    await page.locator("#kind").selectOption("restore");
    await page.locator("#generation").fill(meta.generation);
    await page.locator("#preset").fill(meta.preset);
    await page.locator("#restore-whole").check();
    await page
      .locator("#command-form")
      .getByRole("button", { name: "Review operation", exact: true })
      .click();
    await page.locator("#send-command").waitFor({ state: "visible" });
    assert.match(await page.locator("#command-summary").innerText(), new RegExp(meta.generation));
    let first = true;
    const bodies = [];
    await page.route("**/commands", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      bodies.push(route.request().postData());
      const response = await route.fetch();
      if (first) {
        first = false;
        await route.abort("failed");
      } else await route.fulfill({ response });
    });
    await page.locator("#send-command").click();
    await contains(page, "#notice", "Reply unavailable");
    commandBody = JSON.parse(bodies[0]);
    assert.equal(commandBody.generation, meta.generation);
    assert.equal(commandBody.preset, meta.preset);
    assert.equal(commandBody.kind, "restore");
    assert.equal(commandBody.versions, undefined);
    await page.reload();
    await selectScope(page, meta);
    const retryScope = page.locator("#operations details.restore-retry");
    assert(!(await retryScope.evaluate((el) => el.open)));
    assert(await retryScope.locator("button").isHidden());
    await retryScope.locator("summary").press("Enter");
    await contains(
      page,
      "#operations [data-restore-scope]",
      "Restore the whole generation to this preset",
    );
    const target = JSON.parse(await retryScope.locator("pre").textContent());
    assert.equal(target.generation, meta.generation);
    assert.equal(target.preset, meta.preset);
    assert.deepEqual(target.versions, []);
    assert.equal(bodies.length, 1);
    await page
      .locator("#operations")
      .getByRole("button", { name: "Retry same request, row 1", exact: true })
      .click();
    await contains(page, "#notice", "Receipt received");
    assert.equal(bodies.length, 2);
    assert.equal(bodies[0], bodies[1]);
    assert.match(await page.locator("#operations").innerText(), /ADMITTED/);
    await page.unroute("**/commands");
  });
  await test("owner placement preview shows declared upload volume separately from capacity", async () => {
    const query = /\/configuration\/preview\?include=declared-upload-volume$/;
    const target = "c".repeat(64);
    await page.route(query, async (route) => {
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      const body = await response.json();
      assert.equal(body.format, "outpost-management-preview-with-upload-volume-1");
      assert.deepEqual(body.uploadVolumes, []);
      body.uploadVolumes.push({
        operationId: "b".repeat(64),
        domain: meta.domain,
        generation: meta.generation,
        target,
        uniquePartBytes: 65553,
        uniqueParts: 4,
        catalogBytes: 372,
      });
      await route.fulfill({ response, json: body });
    });
    try {
      await page.locator("#config-file").setInputFiles(meta.config);
      await page
        .locator("#config-form")
        .getByRole("button", { name: "Preview changes", exact: true })
        .click();
      await contains(page, "#config-changes", "Declared external upload volume");
      const row = page.locator("#config-changes").getByRole("row").filter({ hasText: target });
      assert.deepEqual(await row.getByRole("cell").allTextContents(), [
        "b".repeat(64),
        meta.domain,
        target,
        meta.generation,
        "4",
        "65553",
        "372",
      ]);
    } finally {
      await page.unroute(query);
    }
    // This candidate changes only placement edges. No replication rule or
    // external job is needed for a newly authorized recipient to be visible.
    const signed = await fs.readFile(meta.routeConfig);
    const placement = JSON.parse(signed.toString("utf8")).domains.find(
      (d) => d.placement.domain === meta.domain,
    ).placement;
    const details = `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/configuration/preview?routeDomain=${meta.domain}`;
    const box = page.locator("#config-changes");
    const rows = box.locator("section tbody tr");
    const previewButton = page.locator("#config-form").getByRole("button", {
      name: "Preview changes",
      exact: true,
    });
    await page.locator("#config-file").setInputFiles(meta.routeConfig);
    const permissions = await readReply(
      page,
      details,
      "POST",
      200,
      () => previewButton.click(),
      (request) => assert(request.postDataJSON().document === signed.toString("base64")),
    );
    assert.equal(permissions.candidateDigest, createHash("sha256").update(signed).digest("hex"));
    await contains(page, "#config-changes", "Where data may go");
    assert.equal(await rows.count(), 2);
    for (const locale of ["en", "ru", "en"]) {
      if ((await page.locator("#language").inputValue()) !== locale)
        await page.locator("#language").selectOption(locale);
      const ru = locale === "ru";
      assert.deepEqual(await rows.nth(0).getByRole("cell").allTextContents(), [
        ru ? "Разрешение отозвано" : "Permission removed",
        ru ? "Внешнее хранилище" : "External storage",
        meta.node,
        placement.targets[0],
        ru ? "Выгрузка" : "Upload",
      ]);
      assert.deepEqual(await rows.nth(1).getByRole("cell").allTextContents(), [
        ru ? "Передача разрешена" : "Allowed by this change",
        ru ? "Между нодами" : "Between nodes",
        placement.transit[0],
        meta.node,
        "pull",
      ]);
    }
    // Copy only the real ROUTE hashes and permission rows into a second allowed
    // domain. Keep the signed candidate and both reads of its actual domain.
    await page.route(
      query,
      async (route) => {
        const response = await route.fetch();
        const body = await response.json();
        const preview = body.preview;
        const actual = preview.changes.find((c) => c.kind === "ROUTE" && c.domain === meta.domain);
        preview.changes.push({ ...actual, domain: meta.otherDomain });
        if (!preview.changedDomains.includes(meta.otherDomain))
          preview.changedDomains.push(meta.otherDomain);
        await route.fulfill({ response, json: body });
      },
      { times: 1 },
    );
    await previewButton.click();
    const choice = box.getByRole("combobox", { name: "Domain with changed routes", exact: true });
    await choice.waitFor({ timeout: 5000 });
    assert.equal(await choice.inputValue(), meta.domain);
    const second = new URL(details);
    second.searchParams.set("routeDomain", meta.otherDomain);
    await page.route(
      second.href,
      (route) =>
        route.fulfill({
          json: {
            ...permissions,
            domain: meta.otherDomain,
            changes: permissions.changes.map((c) => ({ ...c, domain: meta.otherDomain })),
          },
        }),
      { times: 1 },
    );
    await choice.press("Home");
    await page.keyboard.press("ArrowDown");
    const selected = "#config-changes section code";
    await contains(page, selected, meta.otherDomain);
    assert.equal(await rows.count(), 2);
    assert.equal(await choice.inputValue(), meta.otherDomain);
    assert(await choice.evaluate((select) => select.matches(":focus-visible")));

    // Hold the return to the original domain. A disabled button and a direct
    // click event must both leave the durable journal and remote policy alone.
    const apply = page.locator("#apply-config");
    const savedRestore = page
      .locator("#operations tbody tr")
      .filter({ hasText: commandBody.operationId })
      .locator("details.restore-retry");
    const retry = page
      .locator("#operations tbody tr")
      .filter({ hasText: commandBody.operationId })
      .getByRole("button", { name: /^Retry same request,/ });
    let puts = 0;
    const blockPut = (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      puts++;
      return route.abort("failed");
    };
    // Finish or fail before the application aborts its 12 s request.
    const deadline = performance.now() + 10000;
    const remaining = () => Math.max(1, Math.floor(deadline - performance.now()));
    const checkBlocked = async () => {
      assert(await apply.isDisabled());
      assert(
        await apply.evaluate(async (button, timeout) => {
          const key = Object.keys(localStorage).find((k) => k.startsWith("outpost-operations-2-"));
          const before = localStorage.getItem(key);
          button.click();
          button.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
          // The UI schedules submit in a microtask. Wait behind any dispatch it started.
          await Promise.resolve();
          await navigator.locks.request(
            key + "-dispatch",
            { signal: AbortSignal.timeout(timeout) },
            () => {},
          );
          return before !== null && localStorage.getItem(key) === before;
        }, remaining()),
      );
      assert.equal(puts, 0);
    };
    const exactReplay = (route) =>
      route.request().postData() === JSON.stringify(commandBody)
        ? route.continue()
        : route.abort("failed");
    await page.route("**/configuration", blockPut);
    await page.route("**/commands", exactReplay);
    // Pause delivery to the application, not the browser's network route.
    // The real API has answered before we run the concurrent journal action.
    const held = await page.evaluateHandle((expected) => {
      const original = window.fetch;
      const arrived = Promise.withResolvers();
      const gate = Promise.withResolvers();
      let count = 0;
      window.fetch = function (input, init) {
        const response = original.call(this, input, init);
        const url = input instanceof Request ? input.url : new URL(input, location.href).href;
        if (url !== expected) return response;
        count++;
        return response.then(async (result) => {
          arrived.resolve(result.url === expected && result.status === 200 && !result.redirected);
          await gate.promise;
          return result;
        });
      };
      return {
        ready: () => arrived.promise,
        restore() {
          window.fetch = original;
          gate.resolve();
          return count;
        },
      };
    }, details);
    let reads;
    try {
      await page.keyboard.press("ArrowUp");
      assert(await sessionDeadline(held.evaluate((item) => item.ready())));
      assert(await choice.isDisabled());
      await checkBlocked();
      // Replay only the previously admitted command. Its submit finally must
      // not enable configuration approval during the outstanding domain read.
      if (!(await savedRestore.evaluate((el) => el.open)))
        await savedRestore.locator("summary").press("Enter");
      const [replay] = await Promise.all([
        page.waitForResponse("**/commands", { timeout: remaining() }),
        retry.press("Enter", { timeout: remaining() }),
      ]);
      assert.equal(replay.status(), 202);
      assert.equal(replay.request().postData(), JSON.stringify(commandBody));
      await page.waitForFunction(
        () =>
          document.querySelector("#notice").textContent.includes("Receipt received") &&
          document.querySelector("#send-command:enabled") !== null,
        null,
        { timeout: remaining() },
      );
      await checkBlocked();
      assert(performance.now() < deadline);
    } finally {
      try {
        reads = await held.evaluate((item) => item.restore());
      } finally {
        await held.dispose();
        await page.unroute("**/commands", exactReplay);
        await page.unroute("**/configuration", blockPut);
      }
    }
    assert.equal(reads, 1);
    await contains(page, selected, meta.domain);
    assert.equal(await choice.inputValue(), meta.domain);
    assert.equal(await rows.count(), 2);
    assert(await apply.isEnabled());
    assert(await retry.evaluate((button) => button === document.activeElement));
    const routeQuery = /\/configuration\/preview\?routeDomain=[0-9a-f]{64}$/;
    await page.route(routeQuery, async (route) => {
      const current = await route.fetch();
      const data = await current.json();
      data.changes[1].after[0] = "mode=push";
      await route.fulfill({ response: current, json: data });
    });
    try {
      await previewButton.click();
      await contains(page, "#notice", "Invalid input or response");
      assert(await page.locator("#config-preview").isHidden());
    } finally {
      await page.unroute(routeQuery);
    }
  });
  await test("open preview keeps focus and page in English and Russian", async () => {
    const query = /\/configuration\/preview\?include=declared-upload-volume$/;
    const signed = await fs.readFile(meta.config);
    const { domains, revision } = JSON.parse(signed.toString("utf8"));
    const source = domains.find((d) => d.placement.domain === meta.domain).placement.transit[0];
    // The signed epoch exceeds Number.MAX_SAFE_INTEGER. Never reserialize the document.
    const epoch = "9007199254740993";
    let sentSignedFile, preview;
    let requests = 0;
    const trackPreview = (request) => {
      if (new URL(request.url()).pathname.endsWith("/configuration/preview")) requests++;
    };
    page.on("request", trackPreview);
    await page.route(query, async (route) => {
      sentSignedFile = Buffer.from(route.request().postDataJSON().document, "base64").equals(
        signed,
      );
      const response = await route.fetch();
      const body = await response.json();
      preview = body.preview;
      // Only the upload rows for pagination are synthetic. Preserve the service's changes.
      body.uploadVolumes = Array.from({ length: 51 }, (_, index) => ({
        operationId: randomBytes(32).toString("hex"),
        domain: meta.domain,
        target: randomBytes(32).toString("hex"),
        generation: meta.generation,
        uniqueParts: 1,
        uniquePartBytes: 65536 + index,
        catalogBytes: 372,
      }));
      await route.fulfill({ response, json: body });
    });
    try {
      await page.locator("#config-file").setInputFiles(meta.config);
      await page
        .locator("#config-form")
        .getByRole("button", { name: "Preview changes", exact: true })
        .click();
      const box = page.locator("#config-changes");
      await box.getByRole("button", { name: "Next page", exact: true }).press("Enter");
      assert.equal(sentSignedFile, true);
      assert.equal(preview.candidateDigest, createHash("sha256").update(signed).digest("hex"));
      assert.equal(preview.estimatedBytes, null);
      assert.deepEqual(
        preview.changes.filter((change) => change.kind === "REPLICATION"),
        [
          {
            kind: "REPLICATION",
            domain: meta.domain,
            before: [],
            after: [
              "mode=push",
              "from=" + source,
              "to=" + meta.node,
              "epoch=" + epoch,
              "peerRevision=" + revision,
              "repair=true",
              "scope=RETAINED_COMPLETE",
              "estimatedBytes=UNKNOWN",
            ],
          },
        ],
      );
      const regions = box.getByRole("region");
      const summary = page.locator("#config-changes > dl");
      const values = await summary.locator("dd").allTextContents();
      const unchanged = box.locator("tbody tr:not(:has(dl)) > td");
      const data = await unchanged.allTextContents();
      const rule = regions.first().locator("tbody tr:has(dl)");
      const cells = rule.getByRole("cell");
      const after = cells.nth(3);
      assert.equal(await regions.count(), 2);
      assert.equal(await rule.count(), 1);
      assert.equal(await cells.count(), 4);
      assert.equal(data.at(-2), String(65536 + 50));
      for (const locale of ["en", "ru", "en"]) {
        const ru = locale === "ru";
        if ((await page.locator("#language").inputValue()) !== locale)
          await page.locator("#language").selectOption(locale);
        const title = ru ? "Объём внешней загрузки по плану" : "Declared external upload volume";
        const fields = ru
          ? ["Нода", "Хеш", "Ревизия", "Ревизия кандидата", "Оценка объёма", "Байты"]
          : ["Node", "Digest", "Revision", "Candidate revision", "Capacity estimate", "Bytes"];
        const changes = ru
          ? ["Изменение", "Домен", "Было", "Станет"]
          : ["Change", "Domain", "Before", "After"];
        const volumes = ru
          ? [
              "Идентификатор операции",
              "Домен",
              "Назначение",
              "Точное поколение",
              "Уникальные части",
              "Байты уникальных частей",
              "Байты каталога",
            ]
          : [
              "Operation identifier",
              "Domain",
              "Target",
              "Exact generation",
              "Unique parts",
              "Unique part bytes",
              "Catalog bytes",
            ];
        const number = ru ? "Страница 2 / 2" : "Page 2 / 2";
        assert.equal(await box.locator("h3").innerText(), title);
        assert(
          (await box.locator("p").innerText()).startsWith(ru ? "Размеры частей" : "Part bytes"),
        );
        assert.deepEqual(await summary.locator("dt").allTextContents(), fields);
        assert.deepEqual((await cells.allTextContents()).slice(0, 3), [
          ru ? "Правило репликации" : "Replication rule",
          meta.domain,
          ru ? "Нет правила" : "No rule",
        ]);
        assert.deepEqual(
          await after.locator("dt").allTextContents(),
          ru
            ? [
                "Отправляющий узел",
                "Принимающий узел",
                "Режим",
                "Эпоха",
                "Ревизия смежного узла",
                "Ремонт",
                "Охват",
                "Ожидаемый объём передачи",
              ]
            : [
                "Sending node",
                "Receiving node",
                "Mode",
                "Epoch",
                "Peer revision",
                "Repair",
                "Scope",
                "Estimated transfer size",
              ],
        );
        assert.deepEqual(await after.locator("dd").allTextContents(), [
          source,
          meta.node,
          "push",
          epoch,
          String(revision),
          ru ? "Да" : "Yes",
          ru ? "Все сохранённые полные поколения" : "All retained complete generations",
          ru ? "Неизвестно" : "Unknown",
        ]);
        assert.deepEqual(await box.locator("th").allTextContents(), [...changes, ...volumes]);
        assert.equal(await regions.first().getAttribute("aria-label"), changes.join(", "));
        assert.equal(
          await regions.last().getAttribute("aria-label"),
          [number, ...volumes].join(", "),
        );
        assert.equal(await box.locator(".pager span").innerText(), number);
        assert.deepEqual(
          await box.locator(".pager button").allTextContents(),
          ru ? ["Предыдущая страница", "Следующая страница"] : ["Previous page", "Next page"],
        );
        assert(await regions.last().evaluate((el) => el.matches(":focus-visible")));
        assert.deepEqual(await summary.locator("dd").allTextContents(), [
          ...values.slice(0, -1),
          ru ? "Неизвестно" : "Unknown",
        ]);
        assert.deepEqual(await unchanged.allTextContents(), data);
        assert.equal(requests, 1);
      }
    } finally {
      page.off("request", trackPreview);
      await page.unroute(query);
    }
  });
  await test("owner can preview one exact peer catalog without retaining it", async () => {
    const query = /\/configuration\/preview\?include=declared-peer-volume$/;
    const catalog = Buffer.from('{"fixture":"opaque signed catalog bytes"}');
    const generation = createHash("sha256").update(catalog).digest("hex");
    const operation = "d".repeat(64);
    const peer = "b".repeat(64);
    await page.route(query, async (route) => {
      const request = route.request().postDataJSON();
      assert.equal(request.peerOperation, operation);
      assert.equal(request.catalog, catalog.toString("base64"));
      assert(!("catalog" in request.mutation));
      const response = await route.fetch({
        url: route.request().url().replace("declared-peer-volume", "declared-upload-volume"),
        postData: JSON.stringify(request.mutation),
      });
      assert.equal(response.status(), 200);
      const body = await response.json();
      body.format = "outpost-management-preview-with-peer-volume-1";
      body.peerVolume = {
        operationId: operation,
        domain: meta.domain,
        generation,
        from: peer,
        to: meta.node,
        mode: "pull",
        uniqueObjectBytes: 122,
        uniqueObjects: 3,
        catalogBytes: catalog.length,
      };
      await route.fulfill({ response, json: body });
    });
    try {
      await page.locator("#config-file").setInputFiles(meta.config);
      await page.locator("#peer-catalog").setInputFiles({
        name: "catalog.json",
        mimeType: "application/json",
        buffer: catalog,
      });
      await page.locator("#peer-operation").fill(operation);
      await page
        .locator("#config-form")
        .getByRole("button", { name: "Preview changes", exact: true })
        .click();
      await contains(page, "#config-changes", "Peer transfer catalog volume");
      await contains(page, "#config-changes", "122");
      await contains(page, "#config-changes", generation);
      await contains(page, "#config-changes", peer);
      assert(
        !(await page.evaluate(
          (raw) => JSON.stringify(localStorage).includes(raw),
          catalog.toString("base64"),
        )),
      );
      await page.locator("#peer-operation").fill("e".repeat(64));
      assert(await page.locator("#config-preview").isHidden());
    } finally {
      await page.locator("#peer-catalog").setInputFiles([]);
      await page.locator("#peer-operation").fill("");
      await page.unroute(query);
    }
  });
  await test("superseded peer preview cannot change the current notice", async () => {
    const query = /\/configuration\/preview\?include=declared-peer-volume$/;
    const preview = page
      .locator("#config-form")
      .getByRole("button", { name: "Preview changes", exact: true });
    await page.locator("#config-file").setInputFiles(meta.config);
    await page.locator("#peer-catalog").setInputFiles({
      name: "catalog",
      mimeType: "application/octet-stream",
      buffer: Buffer.from("opaque catalog"),
    });
    try {
      for (const [status, json] of [
        [403, { code: "DENIED" }],
        [200, { format: "superseded" }],
      ]) {
        await page.locator("#peer-operation").fill("d".repeat(64));
        const gate = Promise.withResolvers();
        const handled = Promise.withResolvers();
        await page.route(query, async (route) => {
          try {
            await gate.promise;
            await route.fulfill({ status, json });
          } catch {
            // The request may already be canceled by the browser.
          } finally {
            handled.resolve();
          }
        });
        try {
          const requested = page.waitForRequest(query);
          await preview.click();
          await requested;
          const before = await page.locator("#notice").textContent();
          const canceled = page.waitForEvent("requestfailed", {
            predicate: (request) => query.test(request.url()),
            timeout: 5000,
          });
          await page.locator("#peer-operation").fill("e".repeat(64));
          gate.resolve();
          await canceled;
          await handled.promise;
          assert.equal(await page.locator("#notice").textContent(), before);
          assert(await page.locator("#config-preview").isHidden());
        } finally {
          gate.resolve();
          await page.unroute(query);
        }
      }
    } finally {
      await page.locator("#peer-catalog").setInputFiles([]);
      await page.locator("#peer-operation").fill("");
    }
  });
  await test("signed maintenance keeps one request across tabs and journal upgrades", async () => {
    await checkMaintenanceJournal(page, meta);
  });
  await test("owner reviews a signed permit and reconciles a lost maintenance reply", async () => {
    await checkMaintenanceForm({ meta, context, observePage, contains, selectScope, readReply });
  });
  await test("owner signed policy preview and lost apply reply survive reload", async () => {
    await page.locator("#config-file").setInputFiles(meta.config);
    const preview = page
      .locator("#config-form")
      .getByRole("button", { name: "Preview changes", exact: true });
    await preview.press("Enter");
    await page.locator("#apply-config:focus-visible").waitFor();
    assert.match(await page.locator("#config-changes").innerText(), /Candidate revision/);
    const bodies = [];
    let first = true;
    await page.route("**/configuration", async (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      bodies.push(route.request().postData());
      const response = await route.fetch();
      if (first) {
        first = false;
        await route.abort("failed");
      } else await route.fulfill({ response });
    });
    await page.keyboard.press("Enter");
    await contains(page, "#notice", "Reply unavailable");
    await page.reload();
    await selectScope(page, meta);
    await page.locator("#config-file").setInputFiles(meta.config);

    // The PUT reached the real service. An unavailable receipt lookup must
    // neither authorize a fresh preview nor leave the earlier one actionable.
    const operation = JSON.parse(bodies[0]).operationId;
    const lookup = tenantURL + "/operations/" + operation;
    const query = /\/configuration\/preview\?include=declared-upload-volume$/;
    const previews = [];
    await page.route(query, async (route) => {
      previews.push(route.request().postDataJSON().operationId);
      await route.fulfill({
        status: 409,
        json: { format: "outpost-management-error-1", code: "CONFLICT" },
      });
    });
    try {
      for (const locale of ["ru", "en"]) {
        const ru = locale === "ru";
        await page.locator("#language").selectOption(locale);
        const review = page.getByRole("button", {
          name: ru ? "Просмотреть изменения" : "Preview changes",
          exact: true,
        });
        await review.press("Enter");
        await page.locator("#apply-config:focus-visible").waitFor();
        await contains(page, "#config-changes", ru ? "Ревизия кандидата" : "Candidate revision");
        const gate = Promise.withResolvers();
        await page.route(lookup, async (route) => {
          await gate.promise;
          await route.fulfill({
            status: 503,
            json: { format: "outpost-management-error-1", code: "UNAVAILABLE" },
          });
        });
        try {
          await Promise.all([page.waitForRequest(lookup), review.press("Enter")]);
          assert(await page.locator("#config-preview").isHidden());
          assert(await review.evaluate((button) => button.matches(":focus-visible")));
          gate.resolve();
          await contains(
            page,
            '#notice[data-level="error"]',
            ru ? "Запрошенные данные недоступны" : "Requested data is unavailable",
          );
          assert(await page.locator("#apply-config").isHidden());
          assert(await review.evaluate((button) => button.matches(":focus-visible")));
          assert.equal(previews.length, 0);
          assert.equal(bodies.length, 1);
        } finally {
          gate.resolve();
          await page.unroute(lookup);
        }
      }
      for (const reply of unconfirmed404) {
        // Start each failure with a confirmed preview and a fresh notice.
        await preview.press("Enter");
        await page.locator("#apply-config:focus-visible").waitFor();
        await checkUnavailableLookup(page, lookup, preview, reply);
        assert(await page.locator("#config-preview").isHidden());
        assert.equal(previews.length, 0);
        assert.equal(bodies.length, 1);
      }
      // Only a missing receipt allows a fresh review against the original revision.
      await page.route(lookup, (route) => route.fulfill({ status: 404, json: unavailableError }));
      await preview.press("Enter");
      await contains(page, '#notice[data-level="error"]', "operation conflicts");
      assert.deepEqual(previews, [operation]);
      assert(await page.locator("#config-preview").isHidden());
      assert.equal(bodies.length, 1);
    } finally {
      await page.unroute(lookup);
      await page.unroute(query);
    }
    await preview.press("Enter");
    await page.locator("#apply-config:focus-visible").waitFor();
    const input = page.locator("#peer-catalog");
    await input.setInputFiles({
      name: "catalog",
      mimeType: "application/octet-stream",
      buffer: Buffer.from("unverified catalog for retained preview"),
    });
    await preview.click();
    await page.waitForFunction(() => document.querySelector("#notice").dataset.level === "error");
    assert(await page.locator("#config-preview").isHidden());
    await page.locator("#peer-operation").fill("a".repeat(64));
    const peerQuery = /\/configuration\/preview\?include=declared-peer-volume$/;
    let peerRequests = 0;
    await page.route(peerQuery, async (route) => {
      peerRequests++;
      await route.abort();
    });
    try {
      await preview.click();
      await contains(
        page,
        "#config-changes",
        "Peer volume is unavailable for this retained preview.",
      );
      await page.locator("#apply-config").click();
      await contains(page, "#notice", "Receipt received");
      assert.equal(peerRequests, 0);
    } finally {
      await page.unroute(peerQuery);
      await input.setInputFiles([]);
      await page.locator("#peer-operation").fill("");
    }
    assert.equal(bodies.length, 2);
    assert.equal(bodies[0], bodies[1]);
    assert(!("catalog" in JSON.parse(bodies[1])));
    assert.match(await page.locator("#operations").innerText(), /COMPLETE/);
    await page.unroute("**/configuration");
  });
  await test("receipt lookup and audit expose actual admission without claiming restore", async () => {
    await page.locator("#operation-id").fill(commandBody.operationId);
    await page
      .locator("#receipt-form")
      .getByRole("button", { name: "Read receipt", exact: true })
      .click();
    await contains(page, "#receipt-result", "ADMITTED");
    await page.locator("#audit-refresh").click();
    await page.waitForSelector("#audit tbody tr");
    assert.match(await page.locator("#audit").innerText(), new RegExp(commandBody.operationId));
    assert.match(await page.locator("#generations").innerText(), /No verified restore reported/);
    await page.reload();
    await selectScope(page, meta);
    const retained = await page.evaluate((id) => {
      const key = Object.keys(localStorage).find((key) => key.startsWith("outpost-operations-2-"));
      return JSON.parse(localStorage.getItem(key)).records.find((r) => r.operation === id);
    }, commandBody.operationId);
    assert.equal(retained.type, "command");
    assert.equal(retained.node, meta.node);
    assert.deepEqual(retained.body, commandBody);
  });
  await test("audit cursors and keyboard focus in English and Russian", async () => {
    for (const locale of ["en", "ru"]) {
      const session = await context("owner");
      const view = await session.newPage();
      const refresh = view.locator("#audit-refresh");
      const more = view.locator("#audit-more");
      const audit = view.locator("#audit");
      const pageData = (sequence, reason, nextCursor) => ({
        format: "outpost-management-audit-1",
        revision: 1,
        items: [{ sequence, operationId: "1".repeat(64), actor: "owner", action: "read", reason }],
        nextCursor,
      });
      let first = pageData(1, "audit-start", "cursor1");
      const last = pageData(2, "audit-final");
      const delayed = new Set();
      let intercept;
      await view.route(
        (url) => url.pathname.endsWith("/audit"),
        async (route) => {
          const cursor = new URL(route.request().url()).searchParams.get("cursor");
          if (cursor === null) return route.fulfill({ json: first });
          assert.equal(cursor, "cursor1");
          if (!intercept) return route.fulfill({ json: last });
          const reply = intercept;
          intercept = null;
          await reply.promise;
          return route.fulfill(reply.response);
        },
      );
      const holdNext = async (response) => {
        const reply = Promise.withResolvers();
        delayed.add(reply);
        intercept = { ...reply, response };
        const sent = view.waitForRequest(
          (req) => new URL(req.url()).searchParams.get("cursor") === "cursor1",
          { timeout: 5000 },
        );
        await more.press("Enter");
        const request = await sent;
        return async () => {
          const finished = view.waitForEvent("requestfinished", {
            predicate: (req) => req === request,
            timeout: 5000,
          });
          reply.resolve();
          await finished;
          await view.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
        };
      };
      try {
        await view.goto(meta.url);
        await selectScope(view, meta);
        await view.locator("#language").selectOption(locale);
        await refresh.press("Enter");
        await contains(view, "#audit", "audit-start");
        const releaseOld = await holdNext({ json: pageData(2, "audit-old", "cursor2") });
        await more.press("Enter");
        await contains(view, "#audit", "audit-final");
        assert(await more.isHidden());
        assert.equal(await audit.locator(".table-wrap:focus-visible").count(), 1);
        await releaseOld();
        assert.match(await audit.innerText(), /audit-final/);
        assert(await more.isHidden());
        assert.equal(await audit.locator(".table-wrap:focus-visible").count(), 1);

        await refresh.press("Enter");
        await contains(view, "#audit", "audit-start");
        const releaseConflict = await holdNext({ status: 409, json: { code: "CONFLICT" } });
        const notice = await view.locator("#notice").innerText();
        // The refreshed page has the same cursor. The older failure is still obsolete.
        first = pageData(1, "audit-renewed", "cursor1");
        await refresh.press("Enter");
        await contains(view, "#audit", "audit-renewed");
        await releaseConflict();
        assert.match(await audit.innerText(), /audit-renewed/);
        assert.equal(await view.locator("#notice").innerText(), notice);
        const releaseLast = await holdNext({ json: last });
        await view.keyboard.press("Shift+Tab");
        assert.equal(await view.locator(":focus").getAttribute("id"), "audit-refresh");
        await releaseLast();
        await contains(view, "#audit", "audit-final");
        assert(await more.isHidden());
        assert.equal(await view.locator(":focus").getAttribute("id"), "audit-refresh");

        const details = locale === "ru" ? "Подробности записи аудита" : "Details for audit entry";
        const empty =
          locale === "ru" ? "В этом представлении нет записей." : "No records in this view.";
        const entry = (number) => audit.getByLabel(`${details} ${number}`, { exact: true });
        const focusedRegion = audit.locator(".table-wrap:focus-visible");
        first = pageData(17, "audit-first", "cursor1");
        first.items.push(...pageData(35, "audit-second").items);
        const loadFirst = async () => {
          await refresh.press("Enter");
          await contains(view, "#audit", "audit-second");
        };
        await loadFirst();
        const middle = pageData(56, "audit-middle", "cursor2");
        const releaseMiddle = await holdNext({ json: middle });
        await view.keyboard.press("Tab");
        assert.equal(await focusedRegion.count(), 1);
        await view.keyboard.press("Tab");
        assert(await entry(17).evaluate((el) => el.matches("summary:focus-visible")));
        await view.keyboard.press("Enter");
        assert.match(await audit.locator("details[open] pre").innerText(), /audit-first/);
        await view.keyboard.press("Space");
        assert.equal(await audit.locator("details[open]").count(), 0);
        await view.keyboard.press("Tab");
        assert(await entry(35).evaluate((el) => el.matches("summary:focus-visible")));
        await releaseMiddle();
        await contains(view, "#audit", "audit-middle");
        assert(await more.isVisible());
        assert.equal(await focusedRegion.count(), 1);
        await view.keyboard.press("Tab");
        assert(await entry(56).evaluate((el) => el.matches("summary:focus-visible")));

        // A still-visible Next button must keep focus when the rows change.
        await loadFirst();
        const releaseMore = await holdNext({ json: middle });
        await releaseMore();
        await contains(view, "#audit", "audit-middle");
        assert(await more.evaluate((el) => el.matches(":focus-visible")));

        await loadFirst();
        const releaseFinal = await holdNext({ json: last });
        await view.keyboard.press("Tab");
        assert.equal(await focusedRegion.count(), 1);
        await releaseFinal();
        await contains(view, "#audit", "audit-final");
        assert(await more.isHidden());
        assert.equal(await focusedRegion.count(), 1);

        for (const fromRegion of [true, false]) {
          await loadFirst();
          const releaseEmpty = await holdNext({ json: { ...last, items: [] } });
          if (fromRegion) {
            await view.keyboard.press("Tab");
            assert.equal(await focusedRegion.count(), 1);
          }
          await releaseEmpty();
          await contains(view, "#audit", empty);
          assert(await more.isHidden());
          assert(await refresh.evaluate((el) => el.matches(":focus-visible")));
        }
      } finally {
        for (const reply of delayed) reply.resolve();
        await session.close();
      }
    }
  });
  await test("stale owner preview cannot overwrite a concurrent signed policy", async () => {
    await page.locator("#config-file").setInputFiles(meta.futureConfig);
    await page
      .locator("#config-form")
      .getByRole("button", { name: "Preview changes", exact: true })
      .click();
    await page.locator("#apply-config").waitFor({ state: "visible" });
    const raw = await fs.readFile(meta.futureConfig);
    const digest = createHash("sha256").update(raw).digest("hex");
    const body = {
      operationId: randomBytes(32).toString("hex"),
      reason: "POLICY_CHANGE",
      document: raw.toString("base64"),
      expectedRevision: 3,
      previewDigest: digest,
    };
    const response = await owner.request.put(
      `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/configuration`,
      { headers: { "X-Outpost-Request": "1", Origin: meta.url }, data: body },
    );
    assert.equal(response.status(), 200);
    await page.locator("#apply-config").click();
    await contains(page, "#notice", "State changed");
    assert.equal(await page.locator("#config-file").evaluate((input) => input.files.length), 1);
    const current = await owner.request.get(
      `${meta.url}/api/v1/tenants/${meta.tenant}/nodes/${meta.node}/configuration`,
    );
    assert.equal((await current.json()).digest, digest);
  });
  await test("owner cannot abandon an already published command", async () => {
    const row = page.locator("#operations tbody tr").filter({ hasText: commandBody.operationId });
    await row
      .getByRole("button", { name: "Review abandonment, row 1", exact: true })
      .press("Enter");
    await contains(page, "#resolution-summary", "COMMAND_PUBLISHED");
    assert.equal(await page.locator("#confirm-resolution").isDisabled(), true);
    await contains(page, "#notice", "cannot be abandoned");
    assert.equal(await page.locator(":focus").getAttribute("id"), "resolution-title");
    await page.keyboard.press("Tab");
    assert.equal(await page.locator(":focus").getAttribute("id"), "cancel-resolution");
    await page.keyboard.press("Enter");
    await page.locator("#resolution-review").waitFor({ state: "hidden" });
    assert.equal(await page.locator(":focus").getAttribute("id"), "activity-title");
  });
  await test("operation journal shows command delivery stages in both languages", async () => {
    const { actor } = await (await owner.request.get(meta.url + "/api/v1/session")).json();
    const operation = meta.pendingCommand.operationId;
    const url = tenantURL + "/operations/" + operation;
    const original = await owner.request.get(url);
    assert.equal(original.status(), 200);
    assert.equal(original.headers()["outpost-command-stage"], "UNPUBLISHED");
    const admitted = await original.json();
    assert.equal(admitted.format, "outpost-management-receipt-1");
    assert.equal(admitted.operationId, operation);
    assert.equal(admitted.state, "ADMITTED");
    const key = `outpost-operations-2-${actor}`;
    const saved = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      type: "command",
      operation,
      fingerprint: operation,
      body: meta.pendingCommand,
      saved: true,
    };
    const value = JSON.stringify({
      format: "outpost-browser-journal-2",
      revision: 1,
      records: [saved],
    });
    const completed = {
      ...admitted,
      state: "COMPLETE",
      observedUnix: admitted.observedUnix + 2,
      resultDigest: createHash("sha256").update("fixture acknowledgement").digest("hex"),
    };
    for (const locale of ["en", "ru"]) {
      const ru = locale === "ru";
      const isolated = await context("owner", {
        storageState: {
          cookies: [],
          origins: [{ origin: meta.url, localStorage: [{ name: key, value }] }],
        },
      });
      try {
        const view = await isolated.newPage();
        const writes = [];
        await view.route(meta.url + "/api/v1/**", (route) => {
          const method = route.request().method();
          if (method === "GET") return route.continue();
          writes.push(method);
          return route.abort("failed");
        });
        await view.goto(meta.url);
        await selectScope(view, meta);
        await view.locator("#language").selectOption(locale);
        const row = view.locator("#operations tbody tr").filter({ hasText: operation });
        const refresh = row.getByRole("button", {
          name: ru ? "Обновить квитанцию, строка 1" : "Refresh receipt, row 1",
          exact: true,
        });
        const stage = view.locator("#receipt-stage");
        const rowStage = (phase) => `#operations [data-command-stage="${phase}"]`;
        const read = async (receipt, header, live = false) => {
          if (!live) {
            const headers = header === undefined ? {} : { "Outpost-Command-Stage": header };
            await view.route(url, (route) => route.fulfill({ json: receipt, headers }), {
              times: 1,
            });
          }
          await refresh.focus();
          const reply = await readReply(view, url, "GET", 200, () => view.keyboard.press("Enter"));
          assert.deepEqual(reply, receipt);
          await contains(view, "#receipt-result", `"observedUnix": ${receipt.observedUnix}`);
          const shown = JSON.parse(await view.locator("#receipt-result").textContent());
          assert.deepEqual(shown, receipt);
          assert(await refresh.evaluate((button) => button.matches(":focus-visible")));
        };
        const unattributed = async () => {
          assert(await stage.isHidden());
          assert.equal(await view.locator("#operations [data-command-stage]").count(), 0);
        };

        assert.equal(await row.count(), 1);
        await read({ ...admitted, observedUnix: admitted.observedUnix - 3 });
        await unattributed();
        const unknown = "UNRECOGNIZED_COMMAND_STAGE";
        await read({ ...admitted, observedUnix: admitted.observedUnix - 2 }, unknown);
        await unattributed();
        assert(!(await row.textContent()).includes(unknown));
        assert(!(await stage.textContent()).includes(unknown));
        await read({ ...admitted, observedUnix: admitted.observedUnix - 1 }, "ACKNOWLEDGED");
        await unattributed();

        await read(admitted, undefined, true);
        await stage.waitFor({ state: "visible" });
        await view.locator(rowStage("UNPUBLISHED")).waitFor({ state: "visible" });
        if (!ru) await contains(view, "#receipt-stage", "Publication pending");

        await read({ ...admitted, observedUnix: admitted.observedUnix + 1 }, "PUBLISHED");
        await stage.waitFor({ state: "visible" });
        const published = ru ? "Опубликована" : "Published";
        await contains(view, "#receipt-stage", published);
        await contains(view, "#receipt-stage", ru ? "подтверждение" : "acknowledgement");
        await contains(view, rowStage("PUBLISHED"), published);

        await read(completed, "ACKNOWLEDGED");
        const acknowledged = ru ? "Подтверждение получено" : "Acknowledgement received";
        await contains(view, "#receipt-stage", acknowledged);
        await view.locator(rowStage("ACKNOWLEDGED")).waitFor({ state: "visible" });
        assert.equal(await view.locator("#operations tbody tr").count(), 1);
        const records = await view.evaluate(
          (journalKey) => JSON.parse(localStorage.getItem(journalKey)).records,
          key,
        );
        assert.equal(records.length, 1);
        assert.equal(records[0].operation, operation);
        assert.deepEqual(records[0].body, saved.body);
        assert.deepEqual(records[0].receipt, completed);
        assert.deepEqual(writes, []);
      } finally {
        await isolated.close();
      }
    }
    const unchanged = await owner.request.get(url);
    assert.equal(unchanged.status(), 200);
    assert.equal(unchanged.headers()["outpost-command-stage"], "UNPUBLISHED");
    assert.deepEqual(await unchanged.json(), admitted);
  });
  await test("owner abandonment at full journal survives lost reply with exact resolution replay", async () => {
    const session = await (await owner.request.get(`${meta.url}/api/v1/session`)).json();
    const original = await (
      await owner.request.get(
        `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${meta.pendingCommand.operationId}`,
      )
    ).json();
    assert.equal(original.state, "ADMITTED");
    const record = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      type: "command",
      operation: meta.pendingCommand.operationId,
      fingerprint: meta.pendingCommand.operationId,
      body: meta.pendingCommand,
      receipt: original,
      saved: true,
    };
    const records = [record];
    while (records.length < 16) {
      const copy = structuredClone(record);
      copy.operation = (records.length + 200).toString(16).padStart(64, "0");
      copy.fingerprint = copy.operation;
      copy.body.operationId = copy.operation;
      copy.receipt.operationId = copy.operation;
      records.push(copy);
    }
    const resolving = await context("owner");
    await resolving.addInitScript(
      ({ actor, records }) => {
        const key = `outpost-operations-2-${actor}`;
        if (!localStorage.getItem(key))
          localStorage.setItem(
            key,
            JSON.stringify({ format: "outpost-browser-journal-2", revision: 1, records }),
          );
      },
      { actor: session.actor, records },
    );
    let view = await resolving.newPage();
    const bodies = [];
    await resolving.route("**/operations/*/resolution", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      bodies.push(route.request().postData());
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      if (bodies.length === 1) await route.abort("failed");
      else await route.fulfill({ response });
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    const row = () => view.locator("#operations tbody tr").filter({ hasText: record.operation });
    await row().getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#resolution-summary", original.requestDigest);
    assert.equal(await view.locator("#confirm-resolution").isDisabled(), false);
    await view.locator("#confirm-resolution").click();
    await contains(view, "#notice", "Reply unavailable");
    assert.equal(await view.locator("#operations tbody tr").count(), 16);
    await view.close();
    view = await resolving.newPage();
    await view.goto(meta.url);
    await selectScope(view, meta);
    await row().getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#resolution-summary", "ALREADY_ABANDONED");
    await view.locator("#confirm-resolution").click();
    await contains(view, "#notice", "confirmed abandonment before publication");
    assert.equal(bodies.length, 2);
    assert.equal(bodies[0], bodies[1]);
    assert.equal(JSON.parse(bodies[0]).targetRequestDigest, original.requestDigest);
    await contains(view, "#operations", "Abandoned before publication");
    assert.equal(
      await row()
        .getByRole("button", { name: /^Retry same request/ })
        .count(),
      0,
    );
    await row()
      .getByRole("button", { name: "Remove completed local record, row 1", exact: true })
      .click();
    await view.waitForFunction(
      () => document.querySelectorAll("#operations tbody tr").length === 15,
    );
    const receipt = await (
      await resolving.request.get(
        `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${record.operation}`,
      )
    ).json();
    assert.equal(receipt.state, "ABANDONED");
    const resolved = await (
      await resolving.request.get(
        `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${JSON.parse(bodies[0]).operationId}`,
      )
    ).json();
    assert.equal(resolved.state, "COMPLETE");
    await resolving.close();
  });
  await test("browser pause reserve preserves unresolved history and replays a lost receipt", async () => {
    const shared = await context("operator");
    const release = Promise.withResolvers();
    const admitted = Promise.withResolvers();
    const base = `${meta.url}/api/v1/tenants/${meta.tenant}`;
    const commands = `${base}/nodes/${meta.node}/commands`;
    const sent = [];
    const size = 16;
    const records = Array.from({ length: size }, (_, index) => {
      const operation = createHash("sha256")
        .update(`unresolved browser command ${index}`)
        .digest("hex");
      return {
        tenant: meta.tenant,
        node: meta.node,
        domain: meta.domain,
        type: "command",
        operation,
        fingerprint: operation,
        body: { ...meta.pendingCommand, kind: "resume", operationId: operation },
        receipt: {
          format: "outpost-management-receipt-1",
          operationId: operation,
          requestDigest: operation,
          state: "ADMITTED",
          observedUnix: meta.observedUnix,
        },
        saved: true,
      };
    });
    try {
      const sessionResponse = await shared.request.get(`${meta.url}/api/v1/session`);
      assert.equal(sessionResponse.status(), 200);
      const principal = await sessionResponse.json();
      assert.deepEqual(principal.roles, ["operator"]);
      assert.deepEqual(principal.scopes, [{ tenant: meta.tenant, domain: meta.domain }]);
      const key = `outpost-operations-2-${principal.actor}`;
      const format = "outpost-browser-journal-2";
      await shared.addInitScript(
        ({ key, origin, value }) => {
          if (location.origin === origin && localStorage.getItem(key) === null)
            localStorage.setItem(key, value);
        },
        { key, origin: meta.url, value: JSON.stringify({ format, revision: 1, records }) },
      );
      const open = async () => {
        const view = await shared.newPage();
        observePage(view);
        await view.goto(meta.url);
        await selectScope(view, meta);
        return view;
      };
      const prepare = async (view, job) => {
        await view.locator("#kind").selectOption("pause");
        if (job) await view.locator("#job").fill(job);
        await view.locator("#command-form button[type=submit]").click();
        await view.locator("#send-command").waitFor({ state: "visible" });
        return JSON.parse(await view.locator("#command-summary").innerText());
      };
      const readJournal = (view) => view.evaluate((name) => localStorage.getItem(name), key);
      const checkJournal = (raw) => {
        assert(Buffer.byteLength(raw, "utf8") <= 3 * 1024 * 1024);
        const value = JSON.parse(raw);
        assert.equal(value.format, format);
        assert.equal(value.records.length, size + 1);
        assert.deepEqual(value.records.slice(0, size), records);
        return value.records[size];
      };
      const a = await open();
      const b = await open();
      for (const view of [a, b]) {
        assert.equal(await view.locator("#operations tbody tr").count(), size);
        assert.equal(
          await view.getByRole("button", { name: /^Remove completed local record/ }).count(),
          0,
        );
      }
      const { operationId } = await prepare(a);
      assert.notEqual((await prepare(b)).operationId, operationId);
      shared.on("request", (request) => {
        if (request.method() === "POST" && request.url() === commands)
          sent.push(request.postData());
      });
      const loseReply = async (route, view) => {
        // Check the durable browser record before any bytes reach the service.
        const raw = route.request().postData();
        const saved = checkJournal(await readJournal(view));
        assert.equal(saved.operation, operationId);
        assert.equal(saved.saved, true);
        assert.equal(saved.receipt, undefined);
        assert.equal(JSON.stringify(saved.body), raw);
        const response = await route.fetch();
        assert.equal(response.status(), 202);
        const receipt = await response.json();
        if (view === a) {
          admitted.resolve(receipt);
          await release.promise;
        } else assert.deepEqual(receipt, await admitted.promise);
        await route.abort("failed");
      };
      await a.route(commands, (route) => loseReply(route, a), { times: 1 });
      await b.route(commands, (route) => loseReply(route, b), { times: 1 });
      await a.locator("#send-command").click();
      const original = await sessionDeadline(admitted.promise);
      assert.equal(original.format, "outpost-management-receipt-1");
      assert.equal(original.operationId, operationId);
      assert.equal(original.state, "ADMITTED");
      assert.match(original.requestDigest, /^[a-f0-9]{64}$/);
      await b.locator("#send-command").click();
      await b.waitForFunction(
        async (name) => (await navigator.locks.query()).pending.some((lock) => lock.name === name),
        `${key}-dispatch`,
        { timeout: 5000 },
      );
      assert.equal(sent.length, 1);
      release.resolve();
      for (const view of [a, b]) {
        await contains(view, "#notice", "Reply unavailable");
        await view.close();
      }
      assert.equal(sent.length, 2);
      assert.equal(sent[1], sent[0]);

      const reopened = await open();
      const row = reopened.locator("#operations tbody tr").filter({ hasText: operationId });
      assert.equal(await reopened.locator("#operations tbody tr").count(), size + 1);
      const saved = checkJournal(await readJournal(reopened));
      assert.equal(saved.operation, operationId);
      assert.equal(saved.receipt, undefined);
      assert.equal(JSON.stringify(saved.body), sent[0]);
      const replay = await readReply(
        reopened,
        commands,
        "POST",
        202,
        () => row.getByRole("button", { name: /^Retry same request/ }).click(),
        (request) => assert.equal(request.postData(), sent[0]),
      );
      assert.deepEqual(replay, original);
      await contains(reopened, "#notice", "Receipt received");
      assert.equal(sent.length, 3);
      assert.equal(sent[2], sent[0]);

      const receiptURL = `${base}/operations/${operationId}`;
      const refresh = () => row.getByRole("button", { name: /^Refresh receipt/ }).click();
      assert.deepEqual(await readReply(reopened, receiptURL, "GET", 200, refresh), original);
      await row.locator('[data-command-stage="PUBLISHED"]').waitFor({ state: "visible" });
      await fs.writeFile(path.join(fixture, "ack-pause"), operationId, { flag: "wx", mode: 0o600 });
      assert(child.kill("SIGUSR1"));
      const done = path.join(fixture, "ack-pause-done");
      const deadline = performance.now() + 5000;
      let acknowledged;
      while (performance.now() < deadline) {
        try {
          acknowledged = await fs.readFile(done, "utf8");
          break;
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
        }
        await delay(50);
      }
      assert.equal(acknowledged, operationId, "fixture did not acknowledge the exact pause");
      const completed = await readReply(reopened, receiptURL, "GET", 200, refresh);
      assert.equal(completed.operationId, operationId);
      assert.equal(completed.requestDigest, original.requestDigest);
      assert.equal(completed.state, "COMPLETE");
      assert.match(completed.resultDigest, /^[a-f0-9]{64}$/);
      await row.locator('[data-command-stage="ACKNOWLEDGED"]').waitFor({ state: "visible" });
      const final = await readJournal(reopened);
      assert.deepEqual(checkJournal(final).receipt, completed);

      const job = createHash("sha256").update("second browser pause reserve request").digest("hex");
      const next = await prepare(reopened, job);
      assert.notEqual(next.operationId, operationId);
      assert.equal(next.job, job);
      await reopened.locator("#send-command").click();
      await contains(reopened, '#notice[data-level="error"]', "pause reserve is in use");
      assert.equal(await readJournal(reopened), final);
      assert.equal(sent.length, 3);
      // Readback must reject a relabeled or oversized history, even when
      // the actor has enough browser storage and the JSON is well formed.
      const checks = await reopened.evaluate(
        async ({ final, actor }) => {
          const { OperationJournal } = await import("/ui/journal.js");
          const journal = new OperationJournal(actor, () => {});
          const snapshot = JSON.parse(final);
          const invalid = (mutate) => {
            const value = structuredClone(snapshot);
            mutate(value);
            localStorage.setItem(journal.key, JSON.stringify(value));
            try {
              journal.snapshot();
              return false;
            } catch (error) {
              return error.message === "STORAGE";
            }
          };
          try {
            const tamper = invalid((v) => {
              v.records.at(-1).body.kind = "resume";
            });
            const reorder = invalid((v) => v.records.reverse());
            const extra = invalid((v) => {
              const row = structuredClone(v.records.at(-1));
              row.operation = row.body.operationId = "e".repeat(64);
              delete row.receipt;
              v.records.push(row);
            });
            snapshot.records.pop();
            localStorage.setItem(journal.key, JSON.stringify(snapshot));
            const before = localStorage.getItem(journal.key);
            const op = "f".repeat(64);
            const row = structuredClone(snapshot.records[0]);
            delete row.saved;
            delete row.receipt;
            row.journalRevision = snapshot.revision;
            row.operation = row.fingerprint = row.body.operationId = op;
            row.body.kind = "pause";
            // Code units fit. UTF-8 bytes would exceed the unchanged journal bound.
            row.body.reason = "ж".repeat(1536 * 1024);
            let tooLarge = false;
            try {
              await journal.admit(row);
            } catch (error) {
              tooLarge = error.message === "STORAGE";
            }
            return {
              tamper,
              reorder,
              extra,
              tooLarge,
              preserved: before === localStorage.getItem(journal.key),
            };
          } finally {
            localStorage.removeItem(journal.key);
          }
        },
        { final, actor: randomBytes(32).toString("hex") },
      );
      assert.deepEqual(checks, {
        tamper: true,
        reorder: true,
        extra: true,
        tooLarge: true,
        preserved: true,
      });
      assert.equal(await readJournal(reopened), final);
    } finally {
      release.resolve();
      await shared.close();
    }
  });
  await test("operation journal keeps keyboard focus across receipt and tab updates in both languages", async () => {
    // Reopen two real fixture operations as if neither final receipt had reached this browser.
    const { key, config } = await page.evaluate(() => {
      const key = Object.keys(localStorage).find((key) => key.startsWith("outpost-operations-2-"));
      const config = JSON.parse(localStorage.getItem(key)).records.find(
        (r) => r.type === "config" && r.receipt?.state === "COMPLETE",
      );
      return { key, config };
    });
    assert(config);
    delete config.receipt;
    const command = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      type: "command",
      operation: meta.pendingCommand.operationId,
      fingerprint: meta.pendingCommand.operationId,
      body: meta.pendingCommand,
      saved: true,
    };
    const value = JSON.stringify({
      format: "outpost-browser-journal-2",
      revision: 1,
      records: [config, command],
    });
    for (const locale of ["en", "ru"]) {
      const ru = locale === "ru";
      const refresh = ru ? "Обновить квитанцию" : "Refresh receipt";
      const review = ru ? "Проверить возможность отказа" : "Review abandonment";
      const retry = ru ? "Повторить тот же запрос" : "Retry same request";
      const forget = ru ? "Убрать завершённую локальную запись" : "Remove completed local record";
      const shared = await context("owner", {
        storageState: {
          cookies: [],
          origins: [{ origin: meta.url, localStorage: [{ name: key, value }] }],
        },
      });
      try {
        const other = await shared.newPage();
        const view = await shared.newPage();
        // Both tabs share the language preference. Complete the English setup before changing it.
        for (const tab of [other, view]) {
          await tab.goto(meta.url);
          await selectScope(tab, meta);
        }
        for (const tab of [other, view]) await tab.locator("#language").selectOption(locale);
        const rows = view.locator("#operations tbody tr");
        const action = (label, index, tab = view) =>
          tab
            .locator("#operations tbody tr")
            .nth(index - 1)
            .getByRole("button", {
              name: `${label}, ${ru ? "строка" : "row"} ${index}`,
              exact: true,
            });
        const delayedRead = async (control, suffix, target, expected) => {
          const url = `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${suffix}`;
          const release = Promise.withResolvers();
          await view.route(
            url,
            async (route) => {
              await release.promise;
              await route.continue();
            },
            { times: 1 },
          );
          try {
            const [sent] = await Promise.all([
              view.waitForRequest(url, { timeout: 5000 }),
              control.press("Enter"),
            ]);
            assert.equal(sent.method(), "GET");
            await view.locator("#language").focus();
          } finally {
            release.resolve();
          }
          await contains(view, target, expected);
          assert.equal(await view.locator("#language:focus").count(), 1);
        };
        assert.equal(await rows.count(), 2);
        for (const label of [refresh, review, retry]) {
          for (const index of [1, 2]) assert.equal(await action(label, index).innerText(), label);
        }
        await delayedRead(
          action(review, 2),
          `${command.operation}/resolution`,
          "#resolution-summary",
          "ALREADY_ABANDONED",
        );
        await view.locator("#cancel-resolution").press("Enter");
        await view.locator("#resolution-review").waitFor({ state: "hidden" });

        // The other tab receives the final receipt. Retry disappears, but the table remains.
        await action(retry, 1).focus();
        await action(refresh, 1, other).press("Enter");
        await action(forget, 1).waitFor({ state: "visible" });
        assert.equal(await action(forget, 1).innerText(), forget);
        assert.equal(await view.locator('#operations [role="region"]:focus-visible').count(), 1);
        await delayedRead(action(refresh, 1), config.operation, "#receipt-result", "COMPLETE");

        // Removing the first record changes the row number, not the focused operation.
        await action(refresh, 2).focus();
        await action(forget, 1, other).press("Enter");
        await rows.nth(1).waitFor({ state: "detached" });
        assert.equal(await rows.count(), 1);
        assert(
          await rows
            .first()
            .evaluate((el, id) => el.cells[0].textContent === id, command.operation),
        );
        assert(await action(refresh, 1).evaluate((el) => el.matches(":focus-visible")));
        await view.keyboard.press("Enter");
        await contains(view, "#receipt-result", "ABANDONED");
        assert(await action(refresh, 1).evaluate((el) => el.matches(":focus-visible")));
        assert.equal(await action(forget, 1).innerText(), forget);
        await action(forget, 1).press("Enter");
        await rows.first().waitFor({ state: "detached" });
        assert.equal(await view.locator("#activity-title:focus-visible").count(), 1);
      } finally {
        await shared.close();
      }
    }
  });
  await test("never-admitted command requires a durable refusal and survives lost reply and reload", async () => {
    const session = await (await owner.request.get(`${meta.url}/api/v1/session`)).json();
    const operation = "c1".repeat(32);
    const record = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      type: "command",
      operation,
      fingerprint: operation,
      body: { ...meta.pendingCommand, operationId: operation },
      saved: true,
    };
    const resolving = await context("owner");
    await resolving.addInitScript(
      ({ actor, record }) => {
        const key = `outpost-operations-2-${actor}`;
        if (!localStorage.getItem(key))
          localStorage.setItem(
            key,
            JSON.stringify({
              format: "outpost-browser-journal-2",
              revision: 1,
              records: [record],
            }),
          );
      },
      { actor: session.actor, record },
    );
    let view = await resolving.newPage();
    let previewRequests = 0;
    const bodies = [];
    const lookup = tenantURL + "/operations/" + operation + "/resolution";
    await resolving.route(lookup, async (route) => {
      if (route.request().method() === "POST") bodies.push(route.request().postDataJSON());
      return route.continue();
    });
    await resolving.route("**/operations/*/refusal-preview", async (route) => {
      previewRequests++;
      return route.continue();
    });
    await resolving.route("**/operations/*/refusal", async (route) => {
      bodies.push(route.request().postDataJSON().resolution);
      assert.deepEqual(route.request().postDataJSON().original.command, record.body);
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      await route.abort("failed");
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    const row = () => view.locator("#operations tbody tr").filter({ hasText: operation });
    const review = row().getByRole("button", { name: "Review abandonment, row 1", exact: true });
    const key = "outpost-operations-2-" + session.actor;
    const readRevision = () =>
      view.evaluate((key) => JSON.parse(localStorage.getItem(key)).revision, key);
    const initial = await readRevision();
    for (const reply of [{ status: 503, json: unavailableError }, ...unconfirmed404]) {
      await checkUnavailableLookup(view, lookup, review, reply);
      assert.equal(previewRequests, 0);
      assert.equal(bodies.length, 0);
      assert.equal(await readRevision(), initial);
      assert(await view.locator("#resolution-review").isHidden());
      await view.locator("#refresh").press("Enter");
      await contains(view, "#notice", "View loaded");
    }
    const missing = await readReply(view, lookup, "GET", 404, () => review.click());
    assert.deepEqual(missing, unavailableError);
    await contains(view, "#resolution-summary", "UNSEEN_UNPUBLISHED");
    assert.equal(previewRequests, 1);
    assert.equal(
      await row()
        .getByRole("button", { name: /^Remove completed local record/ })
        .count(),
      0,
    );
    // Neither a reviewed refusal nor a retry from another permitted domain
    // should survive a scope change while authority is being checked.
    const effects = /\/(commands|resolution|refusal)$/;
    let attempts = 0;
    const blockEffect = (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      attempts++;
      return route.abort("failed");
    };
    const interrupt = async (button, control, notice) => {
      const revision = await readRevision();
      const actor = await changeDuringAuthorityCheck(
        view,
        () => button.press("Enter"),
        async () => {
          assert(
            await view.evaluate(
              async (key) =>
                (await navigator.locks.query()).held.some(
                  (lock) => lock.name === key + "-dispatch",
                ),
              key,
            ),
          );
          await view.locator(control).press("Home");
          await contains(view, "#notice", notice);
          assert.equal(await view.locator(control).inputValue(), "");
          assert(await view.locator("#resolution-review").isHidden());
        },
      );
      assert(actor === session.actor);
      // The hidden resolution button stays disabled. Wait for the actual
      // dispatch to finish before checking for remote effects or a journal edit.
      const after = await view.evaluate(
        (key) =>
          navigator.locks.request(
            key + "-dispatch",
            { signal: AbortSignal.timeout(5000) },
            () => JSON.parse(localStorage.getItem(key)).revision,
          ),
        key,
      );
      assert.equal(after, revision);
      assert.equal(attempts, 0);
      assert.equal(bodies.length, 0);
      assert.equal(await view.locator(control + ":focus-visible").count(), 1);
    };
    await view.route(effects, blockEffect);
    try {
      await interrupt(view.locator("#confirm-resolution"), "#domain", "Select a node and domain.");
      await view.locator("#domain").selectOption(meta.otherDomain);
      await contains(view, "#notice", "View loaded");
      await contains(view, "#report-state", "No signed report");
      const retry = row().getByRole("button", { name: "Retry same request, row 1", exact: true });
      assert(await retry.isEnabled());
      await interrupt(retry, "#tenant", "Select a tenant.");
      await view.locator("#send-command:enabled").waitFor({ state: "attached", timeout: 5000 });
    } finally {
      await view.unroute(effects, blockEffect);
    }
    await view.locator("#tenant").selectOption(meta.tenant);
    await selectScope(view, meta);
    await row()
      .getByRole("button", { name: "Review abandonment, row 1", exact: true })
      .press("Enter");
    await view.locator("#resolution-review").waitFor({ state: "visible" });
    await contains(view, "#resolution-summary", "UNSEEN_UNPUBLISHED");
    assert.equal(previewRequests, 2);
    await view.locator("#confirm-resolution").click();
    await contains(view, "#notice", "Reply unavailable");
    await view.close();
    view = await resolving.newPage();
    await view.goto(meta.url);
    await selectScope(view, meta);
    await row().getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#resolution-summary", "ALREADY_ABANDONED");
    assert.equal(await view.locator(":focus").getAttribute("id"), "resolution-title");
    await view.locator("#confirm-resolution").click();
    await view.locator("#resolution-review").waitFor({ state: "hidden" });
    assert.equal(await view.locator(":focus").getAttribute("id"), "activity-title");
    await contains(view, "#operations", "Abandoned before publication");
    assert.equal(bodies.length, 2);
    assert.deepEqual(bodies[0], bodies[1]);
    const receipt = await (
      await resolving.request.get(
        `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${operation}`,
      )
    ).json();
    assert.equal(receipt.state, "ABANDONED");
    await resolving.close();
  });
  await test("never-admitted configuration requires the exact reselected signed file", async () => {
    const session = await (await owner.request.get(`${meta.url}/api/v1/session`)).json();
    const file = await fs.readFile(meta.config);
    const operation = "c2".repeat(32);
    const record = {
      tenant: meta.tenant,
      node: meta.node,
      domain: meta.domain,
      accessDomains: session.scopes.filter((s) => s.tenant === meta.tenant).map((s) => s.domain),
      type: "config",
      operation,
      fingerprint: operation,
      digest: createHash("sha256").update(file).digest("hex"),
      expected: 0,
      saved: true,
    };
    const resolving = await context("owner");
    await resolving.addInitScript(
      ({ actor, record }) => {
        localStorage.setItem(
          `outpost-operations-2-${actor}`,
          JSON.stringify({
            format: "outpost-browser-journal-2",
            revision: 1,
            records: [record],
          }),
        );
      },
      { actor: session.actor, record },
    );
    const view = await resolving.newPage();
    await view.goto(meta.url);
    await selectScope(view, meta);
    const row = view.locator("#operations tbody tr").filter({ hasText: operation });
    await view.locator("#config-file").setInputFiles(meta.futureConfig);
    await row.getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#notice", "operation conflicts");
    assert.equal(await view.locator("#resolution-review").isHidden(), true);
    await view.locator("#config-file").setInputFiles(meta.config);
    await row.getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#resolution-summary", "UNSEEN_UNPUBLISHED");
    await view.locator("#config-file").setInputFiles(meta.futureConfig);
    assert.equal(await view.locator("#resolution-review").isHidden(), true);
    await view.locator("#config-file").setInputFiles(meta.config);
    await row.getByRole("button", { name: "Review abandonment, row 1", exact: true }).click();
    await contains(view, "#resolution-summary", "UNSEEN_UNPUBLISHED");
    await view.locator("#confirm-resolution").click();
    await contains(view, "#operations", "Abandoned before publication");
    const receipt = await (
      await resolving.request.get(
        `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${operation}`,
      )
    ).json();
    assert.equal(receipt.state, "ABANDONED");
    await resolving.close();
  });
  await test("viewer has no mutation controls or cross-scope API access", async () => {
    const viewer = await context("viewer"),
      view = await viewer.newPage();
    await view.goto(meta.url);
    await selectScope(view, meta);
    assert.equal(await view.locator("#command-form button[type=submit]").isDisabled(), true);
    assert.equal(await view.locator("#config-form button[type=submit]").isDisabled(), true);
    await checkQueueUnavailable(view);
    const response = await viewer.request.get(`${meta.url}/api/v1/tenants/${"0".repeat(64)}/nodes`);
    assert.equal(response.status(), 403);
    await viewer.close();
  });
  await test("unknown certificate cannot receive interface or session", async () => {
    const unknown = await context("unknown");
    for (const p of ["/", "/ui/app.js", "/api/v1/session"]) {
      const response = await unknown.request.get(meta.url + p);
      assert.equal(response.status(), 403);
    }
    await unknown.close();
  });
  await test("empty node list explains the next step instead of requesting an impossible selection", async () => {
    const empty = await context("owner"),
      view = await empty.newPage();
    await view.route("**/nodes?limit=32", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ format: "outpost-management-nodes-1", revision: 1, items: [] }),
      }),
    );
    await view.goto(meta.url);
    await contains(view, "#notice", "No enrolled nodes");
    assert.equal(await view.locator("#node").isDisabled(), true);
    await empty.close();
  });
  await test("late replies for an advanced node cursor leave the selection and pagination intact", async () => {
    const owner = await context("owner"),
      view = await owner.newPage();
    const ids = ["1", "2", "3", "4"].map((part) => part.repeat(64));
    const revision = 1;
    const pageData = (nodes, nextCursor) => ({
      format: "outpost-management-nodes-1",
      revision,
      items: nodes.map((node) => ({ node, tenant: meta.tenant, class: "trusted", domains: [] })),
      nextCursor,
    });
    const firstPage = "first_cursor",
      finalPage = "last_cursor";
    const firstReply = Promise.withResolvers(),
      lateReply = Promise.withResolvers(),
      finalReply = Promise.withResolvers();
    let requestsForFirstPage = 0;
    let requestsForFinalPage = 0;
    await view.route(
      (url) => url.pathname.endsWith("/nodes"),
      async (route) => {
        const cursor = new URL(route.request().url()).searchParams.get("cursor");
        if (cursor === null) return route.fulfill({ json: pageData(ids.slice(0, 2), firstPage) });
        if (cursor === firstPage) {
          const reply = ++requestsForFirstPage === 1 ? firstReply : lateReply;
          await reply.promise;
          return route.fulfill({ json: pageData([ids[2]], finalPage) });
        }
        if (cursor === finalPage) {
          if (++requestsForFinalPage === 2) await finalReply.promise;
          return route.fulfill({ json: pageData([ids[3]]) });
        }
        throw new Error("unexpected node cursor");
      },
    );
    try {
      await view.goto(meta.url);
      const node = view.locator("#node");
      const more = view.locator("#nodes-more");
      await more.waitFor({ state: "visible" });
      await node.selectOption(ids[0]);
      let seen = 0;
      const matchingRequests = view.waitForEvent("request", {
        predicate: (request) =>
          new URL(request.url()).searchParams.get("cursor") === firstPage && ++seen === 2,
        timeout: 5000,
      });
      await more.evaluate((button) => {
        button.click();
        button.click();
      });
      await matchingRequests;
      firstReply.resolve();
      await node.locator(`option[value="${ids[2]}"]`).waitFor({ state: "attached" });
      const finished = view.waitForEvent("requestfinished", {
        predicate: (request) => new URL(request.url()).searchParams.get("cursor") === firstPage,
        timeout: 5000,
      });
      lateReply.resolve();
      await finished;
      await view.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
      await contains(view, "#notice", "View loaded");
      await more.press("Enter");
      await more.waitFor({ state: "hidden" });
      assert.equal(await view.locator(":focus").getAttribute("id"), "node");
      const options = await node
        .locator("option")
        .evaluateAll((rows) => rows.map((option) => option.value).filter(Boolean));
      assert.deepEqual(options, ids);
      assert.equal(await node.inputValue(), ids[0]);
      await view.reload();
      await more.waitFor({ state: "visible" });
      await node.selectOption(ids[0]);
      await more.press("Enter");
      await node.locator(`option[value="${ids[2]}"]`).waitFor({ state: "attached" });
      const lastRequest = view.waitForEvent("request", {
        predicate: (request) => new URL(request.url()).searchParams.get("cursor") === finalPage,
        timeout: 5000,
      });
      await more.press("Enter");
      await lastRequest;
      await view.keyboard.press("Shift+Tab");
      assert.equal(await view.locator(":focus").getAttribute("id"), "refresh");
      finalReply.resolve();
      await more.waitFor({ state: "hidden" });
      assert.equal(await view.locator(":focus").getAttribute("id"), "refresh");
      assert.equal(await node.inputValue(), ids[0]);
    } finally {
      firstReply.resolve();
      lateReply.resolve();
      finalReply.resolve();
      await owner.close();
    }
  });
  await test("persistent-storage failure blocks a new mutation before transmission", async () => {
    const blocked = await context("owner");
    await blocked.addInitScript(() => {
      Storage.prototype.setItem = function () {
        throw new DOMException("quota", "QuotaExceededError");
      };
    });
    const view = await blocked.newPage();
    let writes = 0;
    view.on("request", (r) => {
      if (r.method() === "POST" && r.url().endsWith("/commands")) writes++;
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#kind").selectOption("pause");
    await view
      .locator("#command-form")
      .getByRole("button", { name: "Review operation", exact: true })
      .click();
    await view.locator("#send-command").click();
    await contains(view, "#notice", "cannot safely retain");
    assert.equal(writes, 0);
    await blocked.close();
  });
  await test("receipt storage failure after admission preserves original request and truthful status", async () => {
    const limited = await context("owner");
    await limited.addInitScript(() => {
      const original = Storage.prototype.setItem;
      let writes = 0;
      Storage.prototype.setItem = function (key, value) {
        if (key.startsWith("outpost-operations-2-") && ++writes === 2)
          throw new DOMException("quota", "QuotaExceededError");
        return original.call(this, key, value);
      };
    });
    const view = await limited.newPage();
    let request;
    view.on("request", (r) => {
      if (r.method() === "POST" && r.url().endsWith("/commands")) request = r.postDataJSON();
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#kind").selectOption("pause");
    await view
      .locator("#command-form")
      .getByRole("button", { name: "Review operation", exact: true })
      .click();
    await view.locator("#send-command").click();
    await contains(view, "#notice", "The service returned a receipt");
    assert(request?.operationId);
    assert.doesNotMatch(await view.locator("#notice").innerText(), /no request was sent/);
    await view.reload();
    await selectScope(view, meta);
    const row = view.locator("#operations tbody tr").filter({ hasText: request.operationId });
    await row.getByRole("button", { name: "Refresh receipt, row 1", exact: true }).click();
    await contains(view, "#receipt-result", "ADMITTED");
    await limited.close();
  });
  await test("startup checks bind one complete node list to each tab", async () => {
    const url = tenantURL + "/nodes?limit=32";
    const req = () => ({ method: () => "GET", url: () => url });
    const observation = (status = 200) => {
      const view = new EventEmitter();
      const record = observeStartup(view, url);
      const request = req();
      view.emit("request", request);
      view.emit("response", { request: () => request, status: () => status });
      view.emit("requestfailed", request);
      return { view, record };
    };
    const full = async () => ({
      format: "outpost-management-nodes-1",
      items: [{ node: meta.node }],
    });
    const { record } = observation();
    await record.confirm(full, meta.node);
    record.check();
    const partial = observation().record;
    await assert.rejects(
      partial.confirm(async () => {
        throw new Error("truncated");
      }, meta.node),
    );
    await assert.rejects(partial.confirm(full, meta.otherDomain));
    assert.throws(() => partial.check());
    const duplicate = observation();
    await duplicate.record.confirm(full, meta.node);
    duplicate.view.emit("request", req());
    assert.throws(() => duplicate.record.check());
    const busy = observation(429).record;
    await busy.confirm(full, meta.node);
    assert.throws(() => busy.check());
    const other = observation();
    await other.record.confirm(full, meta.node);
    other.view.emit("requestfailed", req());
    assert.throws(() => other.record.check());
    record.check();

    const sessionURL = meta.url + "/api/v1/session";
    const viewer = {
      format: "outpost-management-session-1",
      actor: meta.node,
      roles: ["viewer"],
      scopes: [{ tenant: meta.tenant, domain: meta.domain }],
    };
    const pair = async (count, status, session) => {
      const view = new EventEmitter();
      const tracked = observeStartup(view, url, sessionURL);
      for (const target of [url, ...Array(count).fill(sessionURL)]) {
        const request = { method: () => "GET", url: () => target };
        view.emit("request", request);
        view.emit("response", {
          request: () => request,
          status: () => (target === url ? 200 : status),
        });
        view.emit("requestfailed", request);
      }
      await tracked.confirm(
        (target) => (target === url ? full() : session()),
        meta.node,
        meta.tenant,
        meta.domain,
      );
      tracked.check();
    };
    await pair(1, 200, () => viewer);
    await assert.rejects(
      pair(1, 200, () => {
        throw new Error("truncated");
      }),
    );
    await assert.rejects(pair(1, 200, () => ({ ...viewer, roles: ["owner"] })));
    await assert.rejects(pair(1, 200, () => ({ ...viewer, scopes: [] })));
    await assert.rejects(pair(0, 200, () => viewer));
    await assert.rejects(pair(2, 200, () => viewer));
    await assert.rejects(pair(1, 429, () => viewer));
  });
  await test("two tabs load authenticated modules in parallel within the request limit", async () => {
    const shared = await context("viewer");
    try {
      const tabs = [await shared.newPage(), await shared.newPage()];
      const url = tenantURL + "/nodes?limit=32";
      const records = [];
      for (const view of tabs) {
        observePage(view);
        const sessionURL = meta.url + "/api/v1/session";
        const record = observeStartup(view, url, sessionURL);
        records.push(record);
        await view.addInitScript(captureReply, {
          url,
          method: "GET",
          status: 200,
          startup: true,
          sessionURL,
        });
        await view.goto(meta.url);
        await view.waitForSelector(`#node option[value="${meta.node}"]`, { state: "attached" });
        const responses = await sessionDeadline(
          view.evaluate(
            async (targets) => {
              const probe = window.outpostStartupReply;
              delete window.outpostStartupReply;
              probe.restore();
              return Promise.all(targets.map((target) => probe.read(target)));
            },
            [url, sessionURL],
          ),
        );
        await record.confirm(
          (target) => (target === url ? responses[0] : responses[1]),
          meta.node,
          meta.tenant,
          meta.domain,
        );
      }
      const reads = await Promise.all(
        tabs.map((view) =>
          view.evaluate(async () =>
            Promise.all(
              ["journal", "recovery-list", "retention", "retention-panel"].map(async (name) => {
                const res = await fetch("/ui/" + name + ".js", {
                  cache: "no-store",
                  redirect: "error",
                });
                const body = await res.arrayBuffer();
                return [
                  res.status,
                  res.headers.get("content-type"),
                  res.headers.get("cache-control"),
                  body.byteLength > 0,
                ];
              }),
            ),
          ),
        ),
      );
      for (const row of reads) {
        assert.equal(row.length, 4);
        for (const entry of row)
          assert.deepEqual(entry, [200, "text/javascript; charset=utf-8", "no-store", true]);
      }
      for (const record of records) record.check();
      assert.equal(startupFailure, "");
    } finally {
      await shared.close();
    }
  });
  await test("simultaneous tabs reuse one request and retain independent operations", async () => {
    const shared = await context("owner");
    const a = await shared.newPage(),
      b = await shared.newPage();
    const prepare = async (view, kind) => {
      observeStartup(view);
      await view.goto(meta.url);
      await selectScope(view, meta);
      await view.locator("#kind").selectOption(kind);
      await view.locator("#command-form button[type=submit]").click();
      await view.locator("#send-command").waitFor({ state: "visible" });
    };
    // The API has one large-response lane; prepare independently, submit concurrently.
    await prepare(a, "pause");
    await prepare(b, "pause");
    const sent = [];
    shared.on("request", (request) => {
      if (request.method() === "POST" && request.url().endsWith("/commands"))
        sent.push(request.postData());
    });
    await Promise.all([a.locator("#send-command").click(), b.locator("#send-command").click()]);
    await contains(a, "#notice", "Receipt received");
    await contains(b, "#notice", "Receipt received");
    assert.equal(sent.length, 2);
    assert.equal(sent[0], sent[1]);
    const first = JSON.parse(sent[0]).operationId;
    assert.equal(await a.locator("#operations tbody tr").count(), 1);
    assert.equal(await b.locator("#operations tbody tr").count(), 1);
    // A new, different request cannot overwrite the first tab's receipt.
    await b.locator("#kind").selectOption("resume");
    await b.locator("#command-form button[type=submit]").click();
    await b.locator("#send-command").click();
    await contains(b, "#notice", "Receipt received");
    await a.waitForFunction(() => document.querySelectorAll("#operations tbody tr").length === 2);
    await a.close();
    await b.close();
    const reopened = await shared.newPage();
    await reopened.goto(meta.url);
    await selectScope(reopened, meta);
    assert.equal(await reopened.locator("#operations tbody tr").count(), 2);
    await reopened
      .locator("#operations tbody tr")
      .filter({ hasText: first })
      .getByRole("button", { name: "Refresh receipt, row 1", exact: true })
      .click();
    await contains(reopened, "#receipt-result", first);
    await shared.close();
  });
  await test("legacy tab journal migrates without losing request bytes or pending receipts", async () => {
    const legacy = await page.evaluate(() => {
      const key = Object.keys(localStorage).find((key) => key.startsWith("outpost-operations-2-"));
      return {
        key: key.replace("operations-2-", "operations-1-"),
        records: JSON.parse(localStorage.getItem(key)).records,
      };
    });
    const migrated = await context("owner");
    await migrated.addInitScript(({ key, records }) => {
      if (!sessionStorage.getItem("migration-fixture")) {
        sessionStorage.setItem(key, JSON.stringify(records));
        sessionStorage.setItem("migration-fixture", "1");
      }
    }, legacy);
    const view = await migrated.newPage();
    let writes = 0;
    view.on("request", (request) => {
      if (["POST", "PUT"].includes(request.method())) writes++;
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    const result = await view.evaluate(
      (key) => ({
        legacy: sessionStorage.getItem(key),
        current: JSON.parse(localStorage.getItem(key.replace("operations-1-", "operations-2-"))),
      }),
      legacy.key,
    );
    assert.equal(result.legacy, null);
    assert.deepEqual(
      result.current.records.map((r) => r.body),
      legacy.records.map((r) => r.body),
    );
    assert.equal(writes, 0);
    await migrated.close();
  });
  await test("changed role and domain scope hide saved records and reject stale review", async () => {
    const restricted = await context("owner");
    const view = await restricted.newPage();
    // A changed authorization response models the next authenticated session.
    // The actual API continues enforcing its own independent mTLS policy.
    const stored = await page.evaluate(() => {
      const key = Object.keys(localStorage).find((key) => key.startsWith("outpost-operations-2-"));
      return { key, raw: localStorage.getItem(key) };
    });
    await restricted.addInitScript(({ key, raw }) => localStorage.setItem(key, raw), stored);
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#kind").selectOption("pause");
    await view.locator("#command-form button[type=submit]").click();
    await view.locator("#send-command").waitFor({ state: "visible" });
    let writes = 0;
    view.on("request", (request) => {
      if (request.method() === "POST" && request.url().endsWith("/commands")) writes++;
    });
    await view.route("**/api/v1/session", async (route) => {
      const response = await route.fetch();
      const value = await response.json();
      value.roles = ["viewer"];
      value.scopes = value.scopes.filter((scope) => scope.domain !== meta.domain);
      await route.fulfill({ response, json: value });
    });
    await view.locator("#send-command").click();
    await contains(view, "#notice", "Access denied");
    assert.equal(await view.locator("#operations tbody tr").count(), 0);
    assert.equal(await view.locator("#generations tbody tr").count(), 0);
    assert.equal(await view.locator("#command-form button[type=submit]").isDisabled(), true);
    assert.equal(writes, 0);
    await restricted.close();
  });
  await test("missing browser locks and corrupt journal never fall back to unsafe admission", async () => {
    for (const fault of ["locks", "corrupt"]) {
      const blocked = await context("owner");
      await blocked.addInitScript((fault) => {
        if (fault === "locks") Object.defineProperty(navigator, "locks", { value: undefined });
        else {
          const read = Storage.prototype.getItem;
          Storage.prototype.getItem = function (key) {
            return key.startsWith("outpost-operations-2-") ? "broken" : read.call(this, key);
          };
        }
      }, fault);
      const view = await blocked.newPage();
      let writes = 0;
      view.on("request", (request) => {
        if (request.method() === "POST" && request.url().endsWith("/commands")) writes++;
      });
      await view.goto(meta.url);
      await selectScope(view, meta);
      await view.locator("#kind").selectOption("pause");
      await view.locator("#command-form button[type=submit]").click();
      if (fault === "locks") await view.locator("#send-command").click();
      await contains(view, "#notice", "cannot safely retain");
      assert.equal(writes, 0);
      await blocked.close();
    }
  });
  await test("journal capacity preserves pending work and requires fresh review after removal", async () => {
    const seeded = await page.evaluate(() => {
      const key = Object.keys(localStorage).find((key) => key.startsWith("outpost-operations-2-"));
      const value = JSON.parse(localStorage.getItem(key));
      const pending = value.records.find((r) => r.receipt?.state === "ADMITTED");
      while (value.records.length < 16) {
        const record = structuredClone(pending);
        record.operation = (value.records.length + 100).toString(16).padStart(64, "0");
        record.body.operationId = record.operation;
        record.receipt.operationId = record.operation;
        record.fingerprint = record.operation;
        value.records.push(record);
      }
      return { key, raw: JSON.stringify(value), pending: pending.operation };
    });
    const full = await context("owner");
    await full.addInitScript(({ key, raw }) => localStorage.setItem(key, raw), seeded);
    const view = await full.newPage();
    let writes = 0;
    view.on("request", (request) => {
      if (request.method() === "POST" && request.url().endsWith("/commands")) writes++;
    });
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#kind").selectOption("resume");
    await view.locator("#command-form button[type=submit]").click();
    await view.locator("#send-command").click();
    await contains(view, "#notice", "holds 16 operations");
    assert.equal(writes, 0);
    const pending = view.locator("#operations tbody tr").filter({ hasText: seeded.pending });
    assert.equal(
      await pending.getByRole("button", { name: /^Remove completed local record/ }).count(),
      0,
    );
    await view
      .locator("#operations")
      .getByRole("button", { name: "Remove completed local record, row 2", exact: true })
      .click();
    await view.locator("#send-command").click();
    await contains(view, "#notice", "State changed");
    assert.equal(writes, 0);
    await view.locator("#command-form button[type=submit]").click();
    await view.locator("#send-command").click();
    await contains(view, "#notice", "Receipt received");
    assert.equal(writes, 1);
    assert.equal(await view.locator("#operations tbody tr").count(), 16);
    await full.close();
  });
  await test("terminal removal cannot resurrect stale requests or downgrade confirmed receipts", async () => {
    const result = await page.evaluate(async () => {
      const { OperationJournal } = await import("/ui/journal.js");
      const session = await (await fetch("/api/v1/session")).json();
      const journal = new OperationJournal(session.actor, () => {});
      const records = journal.snapshot().records;
      const complete = records.find((r) => r.receipt?.state === "COMPLETE");
      const pending = records.find((r) => r.receipt?.state === "ADMITTED");
      const receipt = await journal.receipt(complete.operation, {
        ...complete.receipt,
        state: "ADMITTED",
      });
      let pendingRejected = false,
        staleRejected = false;
      try {
        await journal.remove(pending.operation);
      } catch (e) {
        pendingRejected = e.message === "CONFLICT";
      }
      await journal.remove(complete.operation);
      try {
        await journal.admit(complete);
      } catch (e) {
        staleRejected = e.message === "CONFLICT";
      }
      return {
        state: receipt.state,
        pendingRejected,
        staleRejected,
        retained: journal.snapshot().records.some((r) => r.operation === pending.operation),
      };
    });
    assert.deepEqual(result, {
      state: "COMPLETE",
      pendingRejected: true,
      staleRejected: true,
      retained: true,
    });
  });
  await test("operator tabs preserve one pause receipt after a lost response", async () => {
    const shared = await context("operator");
    const base = meta.url + "/api/v1/tenants/" + meta.tenant;
    const commands = base + "/nodes/" + meta.node + "/commands";
    const release = Promise.withResolvers();
    const sent = [];
    let actor, first;
    const open = async () => {
      const view = await shared.newPage();
      observePage(view);
      const principal = await readStartupSession(view, meta.url);
      assert.deepEqual(principal.roles, ["operator"]);
      assert.deepEqual(principal.scopes, [{ tenant: meta.tenant, domain: meta.domain }]);
      actor ??= principal.actor;
      assert.equal(principal.actor, actor);
      await view.locator("#node").selectOption(meta.node);
      await contains(view, "#policy-state", "ACTIVE");
      await contains(view, "#report-state", "STALE");
      assert.equal(await view.locator("#domain").inputValue(), meta.domain);
      return view;
    };
    try {
      const a = await open();
      const b = await open();
      for (const view of [a, b]) {
        await view.locator("#kind").selectOption("pause");
        await view.locator("#command-form button[type=submit]").click();
        await view.locator("#send-command").waitFor({ state: "visible" });
      }
      const id = JSON.parse(await a.locator("#command-summary").innerText()).operationId;
      shared.on("request", (request) => {
        if (request.method() === "POST" && request.url() === commands)
          sent.push(request.postData());
      });
      await a.route(commands, async (route) => {
        const response = await route.fetch();
        first = { status: response.status(), receipt: await response.json() };
        await release.promise;
        await route.abort("failed");
      });
      // The first tab holds the dispatch lock until its response is lost.
      // Confirm in the second tab while it must still wait for that lock.
      await Promise.all([a.waitForRequest(commands), a.locator("#send-command").click()]);
      const second = await readReply(
        b,
        commands,
        "POST",
        202,
        async () => {
          await b.locator("#send-command").click();
          assert(await b.locator("#send-command").isDisabled());
          release.resolve();
        },
        (request) => assert.equal(request.postData(), sent[0]),
      );
      await contains(a, "#notice", "Reply unavailable");
      await contains(b, "#notice", "Receipt received");
      assert.equal(sent.length, 2);
      assert.equal(sent[0], sent[1]);
      const body = JSON.parse(sent[0]);
      assert.equal(body.operationId, id);
      assert.equal(body.kind, "pause");
      assert.equal(body.tenant, meta.tenant);
      assert.equal(body.domain, meta.domain);
      assert.equal(first.status, 202);
      assert.equal(first.receipt.operationId, id);
      assert.equal(first.receipt.state, "ADMITTED");
      assert.match(first.receipt.requestDigest, /^[0-9a-f]{64}$/);
      assert.equal(first.receipt.format, "outpost-management-receipt-1");
      assert.deepEqual(second, first.receipt);
      await a.close();
      await b.close();
      const reopened = await open();
      await contains(reopened, "#operations", id);
      assert.equal(await reopened.locator("#operations tbody tr").count(), 1);
      const records = await reopened.evaluate(
        (actor) => JSON.parse(localStorage.getItem("outpost-operations-2-" + actor)).records,
        actor,
      );
      assert.equal(records.length, 1);
      assert.deepEqual(records[0].body, body);
      assert.deepEqual(records[0].receipt, first.receipt);
      const receipt = await readReply(reopened, base + "/operations/" + id, "GET", 200, () =>
        reopened
          .locator("#operations")
          .getByRole("button", { name: "Refresh receipt, row 1", exact: true })
          .click(),
      );
      assert.deepEqual(receipt, first.receipt);
      await contains(reopened, "#receipt-result", id);
      const entries = [];
      const seen = new Set();
      let cursor = "";
      do {
        assert(!seen.has(cursor));
        seen.add(cursor);
        const query = cursor ? "&cursor=" + encodeURIComponent(cursor) : "";
        const history = await readReply(
          reopened,
          base + "/audit?limit=50" + query,
          "GET",
          200,
          () => reopened.locator(cursor ? "#audit-more" : "#audit-refresh").click(),
        );
        assert.equal(history.format, "outpost-management-audit-1");
        assert(Array.isArray(history.items) && history.items.length <= 50);
        if (history.items.length) {
          await contains(reopened, "#audit", history.items.at(-1).operationId);
        } else {
          assert(!history.nextCursor);
          await reopened.locator("#audit > p.muted").waitFor({ state: "visible" });
          assert.equal(await reopened.locator("#audit tbody tr").count(), 0);
          if (cursor)
            assert(
              await reopened
                .locator("#audit-refresh")
                .evaluate((button) => document.activeElement === button),
            );
        }
        await reopened
          .locator("#audit-more")
          .waitFor({ state: history.nextCursor ? "visible" : "hidden" });
        entries.push(...history.items.filter((item) => item.operationId === id));
        cursor = history.nextCursor;
      } while (cursor);
      assert.equal(entries.length, 1);
      assert.equal(entries[0].actor, actor);
      assert.equal(entries[0].tenant, meta.tenant);
      assert.equal(entries[0].domain, meta.domain);
      assert.equal(entries[0].action, "COMMAND_PAUSE");
      assert.equal(entries[0].state, first.receipt.state);
      assert.equal(entries[0].requestDigest, first.receipt.requestDigest);
      assert.equal(sent.length, 2);
    } finally {
      release.resolve();
      await shared.close();
    }
  });
  assert.equal(pageErrors, 0);
  assert.equal(remote, 0);
  await owner.close();
  await browser.close();
  browser = null;
  await test("actual browser restart preserves an uncertain operation and exact retry", async () => {
    const profile = path.join(root, "persistent-browser");
    const options = {
      headless: true,
      ignoreHTTPSErrors: true,
      locale: "en-US",
      clientCertificates: [{ origin: meta.url, ...meta.clients.owner }],
      args: ["--disable-dev-shm-usage"],
    };
    let persistent = await chromium.launchPersistentContext(profile, options);
    persistentBrowser = persistent;
    let view = await persistent.newPage();
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#kind").selectOption("pause");
    await view.locator("#command-form button[type=submit]").click();
    let original;
    await view.route("**/commands", async (route) => {
      original = route.request().postData();
      await route.fetch();
      await route.abort("failed");
    });
    await view.locator("#send-command").click();
    await contains(view, "#notice", "Reply unavailable");
    await persistent.close();
    persistent = await chromium.launchPersistentContext(profile, options);
    persistentBrowser = persistent;
    try {
      view = await persistent.newPage();
      await view.goto(meta.url);
      await selectScope(view, meta);
      let replay;
      view.on("request", (request) => {
        if (request.method() === "POST" && request.url().endsWith("/commands"))
          replay = request.postData();
      });
      await view
        .locator("#operations")
        .getByRole("button", { name: "Retry same request, row 1", exact: true })
        .click();
      await contains(view, "#notice", "Receipt received");
      assert.equal(replay, original);
      await contains(view, "#operations", JSON.parse(original).operationId);
    } finally {
      await persistent.close();
    }
  });
  assert.equal(focusContrast.length, 8);
  await fs.writeFile(
    path.join(root, "result.json"),
    JSON.stringify(
      {
        state: "PASS",
        cases,
        browser: browserVersion,
        focusContrast,
        tableAccess,
        resultRead,
        limits:
          "Synthetic loopback API; admission and UI checks do not establish worker execution, full accessibility or installed-service acceptance.",
      },
      null,
      2,
    ),
  );
  console.log(`BROWSER_PASS ${cases.length}`);
} catch (error) {
  // Browser errors and assertion diffs can contain URLs, selectors and rendered data.
  // Keep the caller of shared assertions too. Only allowlisted source
  // locations are retained, never selectors, response text or arguments.
  const source =
    String(error?.stack).match(
      /\b(?:check|table-access|maintenance-form|maintenance-journal|painted-contrast|cell-paint|session-observation|restore-choice)\.mjs:\d{1,5}:\d{1,5}\b/g,
    ) ?? [];
  const location = source.slice(0, 3).join(", ") || "check.mjs";
  const diagnostic = startupFailure ? " " + startupFailure : "";
  const fixtureState =
    child.exitCode !== null || child.signalCode !== null ? " fixture-exited" : "";
  const failure = `BROWSER_FAIL ${activeCase} (${location})${diagnostic}${fixtureState}`;
  await fs.writeFile(
    path.join(root, "result.json"),
    JSON.stringify({ state: "FAIL", cases, error: failure }, null, 2),
  );
  console.error(failure);
  process.exitCode = 1;
} finally {
  await persistentBrowser?.close();
  await browser?.close();
  child.kill("SIGTERM");
  let stopTimer;
  try {
    stopTimer = setTimeout(() => child.kill("SIGKILL"), 5000);
    await exited;
  } finally {
    clearTimeout(stopTimer);
  }
  await log.close();
}
