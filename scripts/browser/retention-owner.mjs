import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";

const id = (name) => createHash("sha256").update(name).digest("hex");

// Match TestManagementRetentionPlanDispatchesSignedStepsAndReconcilesReleases
// after staging CLOSE, before any survivor has supplied a confirmed HOLD.
function waitingPlan(meta, now) {
  const { tenant, domain, node, generation } = meta;
  const { repository, epoch } = JSON.parse(meta.maintenancePermit);
  const actor = id("synthetic registering owner");
  const operationId = id("planned-retirement");
  const common = { registryRevision: 10, authorization: "NONE" };
  const entry = { operationId, node, registeredUnix: now - 2, registrationRevision: 9 };
  const index = {
    format: "outpost-retention-plan-index-1",
    tenant,
    domain,
    ...common,
    plans: [
      entry,
      {
        operationId: id("earlier plan"),
        node,
        registeredUnix: now - 30,
        registrationRevision: 5,
      },
    ],
  };
  const status = {
    format: "outpost-retention-plan-status-1",
    state: "WAITING_FOR_HOLDS",
    ...common,
    plan: {
      format: "outpost-retention-plan-1",
      tenant,
      actor,
      registeredUnix: entry.registeredUnix,
      registrationRevision: entry.registrationRevision,
      request: {
        format: "outpost-retention-plan-request-1",
        preview: {
          format: "outpost-maintenance-permit-2",
          domain,
          repository,
          epoch,
          revision: 3,
          operation: operationId,
          retire: [generation],
          window: {
            node,
            startUnix: entry.registeredUnix,
            expiresUnix: entry.registeredUnix + 300,
          },
        },
        holdCommands: ["hold-a1", "hold-a2", "hold-b"].map(id).sort(),
      },
    },
    draft: {
      format: "outpost-retention-draft-1",
      state: "INSUFFICIENT_EVIDENCE",
      ...common,
      targetConfigurationRevision: meta.pendingCommand.expectedConfigurationRevision,
      evaluatedUnix: now,
      minimumCopies: 2,
      missingGenerations: [generation],
      sources: [],
    },
    closeRequired: false,
  };
  const steps = {
    format: "outpost-retention-step-index-1",
    tenant,
    domain,
    ...common,
    planOperationId: operationId,
    steps: [
      {
        node,
        kind: "retention",
        receipt: {
          format: "outpost-retention-step-1",
          planOperationId: operationId,
          operationId: id("close"),
          actor,
          requestDigest: id("synthetic request digest"),
          stagedUnix: now - 1,
          stagingRevision: 10,
        },
      },
    ],
  };
  return { index, status, steps };
}

// Each synthetic document uses its own throwaway signer. These keys have
// no relationship to the loopback registry and never leave the test process.
function signedBytes(doc) {
  const { privateKey } = generateKeyPairSync("ed25519");
  const bytes = Buffer.from(doc.format + "\0" + JSON.stringify(doc));
  const signature = sign(null, bytes, privateKey).toString("base64");
  return Buffer.from(JSON.stringify({ ...doc, signature })).toString("base64");
}

function holdStep(plan, actor, now, stagingRevision) {
  const { tenant, request } = plan;
  const { domain, repository, epoch, retire, operation, window } = request.preview;
  const spki = () =>
    generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "der" });
  const node = id(spki());
  const authority = signedBytes({
    format: "outpost-command-authority-1",
    servicePublicKey: spki().subarray(-32).toString("base64"),
    node,
    tenant,
    domain,
    repository,
    writerEpoch: epoch,
    authorityEpoch: 1,
    kinds: ["retention"],
    notBefore: now - 60,
    expiresUnix: now + 900,
  });
  const retentionGrant = signedBytes({
    format: "outpost-retention-protection-1",
    node,
    domain,
    repository,
    epoch,
    operationId: id("pin on survivor"),
    generation: retire[0],
    action: "HOLD",
    retirement: { node: window.node, operationId: operation },
    notBefore: now - 60,
    expiresUnix: now + 600,
  });
  const command = {
    operationId: id("hold-a1"),
    reason: "OWNER_MAINTENANCE",
    tenant,
    domain,
    kind: "retention",
    expectedConfigurationRevision: 27,
    authority,
    retentionGrant,
    expiresUnix: now + 300,
  };
  const input = { format: "outpost-retention-step-request-1", node, command };
  const receipt = {
    format: "outpost-retention-step-1",
    planOperationId: operation,
    operationId: command.operationId,
    actor,
    requestDigest: id(JSON.stringify({ Actor: actor, Node: node, Request: command })),
    stagedUnix: now,
    stagingRevision,
  };
  return { input, receipt };
}

async function checkPrivateFields(view, command) {
  const encoded = [command.authority, command.retentionGrant];
  const signatures = encoded.map(
    (value) => JSON.parse(Buffer.from(value, "base64").toString()).signature,
  );
  const leaked = await view.evaluate(
    (values) => {
      const fields = Array.from(
        document.querySelectorAll("input,textarea"),
        (field) => field.value,
      );
      const text =
        document.documentElement.outerHTML + JSON.stringify([localStorage, sessionStorage, fields]);
      return values.some((value) => text.includes(value));
    },
    [...encoded, ...signatures],
  );
  assert.equal(leaked, false);
}

// Delay delivery after the bytes have arrived. Switching domains can cancel
// a fetch, but an already completed read can still reach the UI later.
function holdSteps(url) {
  const original = window.fetch;
  const gate = Promise.withResolvers();
  let received = false;
  window.fetch = async (...args) => {
    const response = await original.apply(window, args);
    if (response.url !== url) return response;
    const bytes = await response.arrayBuffer();
    received = true;
    await gate.promise;
    return new Response(bytes, { status: response.status, headers: response.headers });
  };
  return {
    get received() {
      return received;
    },
    async release() {
      window.fetch = original;
      gate.resolve();
      await new Promise(requestAnimationFrame);
    },
  };
}

export async function checkOwnerRetention(view, meta, locale, selectScope) {
  const ru = locale === "ru";
  const root =
    meta.url + "/api/v1/tenants/" + meta.tenant + "/domains/" + meta.domain + "/retention/plans";
  const sessionURL = meta.url + "/api/v1/session";
  const reads = [];
  const writes = [];
  const timeline = [];
  let actor;
  let afterPost;
  let original;
  let replies = new Map();
  const blockWrite = async (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.continue();
    writes.push(request);
    timeline.push(request.method());
    if (request.method() === "POST" && request.url() === afterPost?.url && writes.length === 1) {
      await afterPost.release.promise;
      replies.set(request.url(), afterPost.index);
      return route.abort("failed");
    }
    return route.abort("blockedbyclient");
  };
  const routeRequest = async (route) => {
    const request = route.request();
    if (request.method() !== "GET") return route.fallback();
    const url = request.url();
    if (url === sessionURL) {
      timeline.push(url);
      if (!actor) {
        const response = await route.fetch({ maxRedirects: 0 });
        actor = (await response.json()).actor;
        return route.fulfill({ response });
      }
      return route.continue();
    }
    if (!url.includes("/retention/")) return route.continue();
    reads.push(url);
    timeline.push(url);
    if (reads.length === 1 && url === root) {
      // Inspect the same no-store response the page will consume.
      const response = await route.fetch({ maxRedirects: 0 });
      original = await response.json();
      return route.fulfill({ response });
    }
    return replies.has(url)
      ? route.fulfill({ json: replies.get(url) })
      : route.abort("blockedbyclient");
  };
  const panel = view.locator("#retention-owner");
  const load = panel.locator("#retention-load");
  const plan = panel.locator("#retention-plan");
  const message = panel.locator("#retention-message");
  const info = panel.locator("#retention-info");
  const staged = panel.locator("#retention-staged");
  const file = panel.locator("#retention-step-file");
  const review = panel.locator("#retention-step-review");
  const wait = async (state) => {
    await panel
      .locator('#retention-message[data-state="' + state + '"]')
      .waitFor({ timeout: 5000 });
    assert((await message.innerText()).trim());
  };
  const options = () =>
    plan.locator("option").evaluateAll((items) => items.map((item) => item.value).filter(Boolean));
  const locked = async () => {
    for (const control of [file, review])
      assert((await control.isHidden()) || (await control.isDisabled()));
  };
  const cleared = async () => {
    await locked();
    assert.deepEqual(await options(), []);
    for (const target of [message, info, staged])
      assert.equal((await target.textContent()).trim(), "");
  };

  // Keep the write block on this dedicated page until the caller closes it,
  // even if an assertion fails while an asynchronous request is pending.
  await view.route("**/*", blockWrite);
  await view.route("**/*", routeRequest);
  try {
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.locator("#language").selectOption(locale);
    assert(await panel.isVisible());
    assert.equal(await load.innerText(), ru ? "Загрузить планы" : "Load plans");
    await cleared();
    assert.deepEqual(reads, []);
    const [response] = await Promise.all([
      view.waitForResponse(root, { timeout: 5000 }),
      load.press("Enter"),
    ]);
    assert.equal(response.status(), 200);
    await wait("empty");
    assert.deepEqual(reads, [root]);
    assert.deepEqual(original, {
      format: "outpost-retention-plan-index-1",
      tenant: meta.tenant,
      domain: meta.domain,
      registryRevision: original.registryRevision,
      authorization: "NONE",
      plans: [],
    });
    assert(Number.isSafeInteger(original.registryRevision) && original.registryRevision > 0);
    assert.deepEqual(await options(), []);
    await locked();

    const fixture = waitingPlan(meta, await view.evaluate(() => Math.floor(Date.now() / 1000)));
    const ids = fixture.index.plans.map((item) => item.operationId);
    const detail = root + "/" + ids[0];
    const receipts = detail + "/steps";
    const receipt = fixture.steps.steps[0].receipt;
    const list = async (change = () => {}) => {
      const sample = structuredClone(fixture);
      change(sample);
      replies = new Map([
        [root, sample.index],
        [detail, sample.status],
        [receipts, sample.steps],
      ]);
      const start = reads.length;
      await load.press("Enter");
      await wait("listed");
      assert.deepEqual(reads.slice(start), [root]);
      assert.deepEqual(await options(), ids);
      assert.equal(await plan.inputValue(), "");
      await locked();
    };
    const choose = () => plan.press("ArrowDown");
    await list();
    await choose();
    await wait("ready");
    assert.equal(await plan.inputValue(), ids[0]);
    assert.deepEqual(reads.slice(2).sort(), [detail, receipts]);
    assert((await info.innerText()).includes("WAITING_FOR_HOLDS"));
    assert((await info.innerText()).includes(meta.generation));
    await staged.locator("summary").first().press("Enter");
    const stagedText = await staged.innerText();
    for (const value of [receipt.operationId, receipt.actor, receipt.requestDigest])
      assert(stagedText.includes(value));
    for (const control of [file, review])
      assert((await control.isVisible()) && (await control.isEnabled()));

    for (const change of [
      ({ steps }) => steps.registryRevision++,
      ({ steps }) => {
        steps.domain = meta.otherDomain;
      },
      ({ steps }) => {
        steps.steps[0].receipt.planOperationId = ids[1];
      },
      ({ status }) => {
        status.plan.request.preview.domain = meta.otherDomain;
      },
    ]) {
      await list(change);
      await choose();
      await wait("error");
      await locked();
      assert(!(await info.textContent()).includes(meta.generation));
      assert(!(await staged.textContent()).includes(receipt.operationId));
    }

    replies.set(root, { ...fixture.index, domain: meta.otherDomain });
    const beforeInvalid = reads.length;
    await load.press("Enter");
    await wait("error");
    await locked();
    assert.deepEqual(await options(), []);
    assert.deepEqual(reads.slice(beforeInvalid), [root]);

    await list();
    const pending = await view.evaluateHandle(holdSteps, receipts);
    const start = reads.length;
    try {
      await choose();
      await view.waitForFunction((probe) => probe.received, pending, { timeout: 5000 });
      await wait("loading");
      await locked();
      assert.deepEqual(reads.slice(start).sort(), [detail, receipts]);
      await view.locator("#domain").selectOption(meta.otherDomain);
      await view
        .locator("#report-state")
        .filter({
          hasText: ru ? "Подписанного отчёта" : "No signed report",
        })
        .waitFor({ timeout: 5000 });
      await cleared();
    } finally {
      await pending.evaluate((probe) => probe.release());
      await pending.dispose();
    }
    await cleared();
    await view.locator("#domain").selectOption(meta.domain);
    await view
      .locator("#report-state")
      .filter({ hasText: ru ? "Устарел" : "STALE" })
      .waitFor({ timeout: 5000 });
    await cleared();
    assert.deepEqual(reads.slice(start).sort(), [detail, receipts]);
    assert(reads.every((url) => [root, detail, receipts].includes(url)));
    assert.deepEqual(writes, []);

    await list();
    await choose();
    await wait("ready");
    assert.match(actor, /^[a-f0-9]{64}$/);
    const now = await view.evaluate(() => Math.floor(Date.now() / 1000));
    const revision = fixture.index.registryRevision + (ru ? 0 : 1);
    const step = holdStep(fixture.status.plan, actor, now, revision + 1);
    const { input, receipt: expected } = step;
    const raw = JSON.stringify(input);
    const preview = panel.locator("#retention-review");
    const confirm = panel.locator("#retention-confirm");
    const cancel = panel.locator("#retention-cancel");
    const send = panel.locator("#retention-send");
    const reviewFile = async () => {
      await file.setInputFiles({
        name: "synthetic-hold.json",
        mimeType: "application/json",
        buffer: Buffer.from(raw + "\n"),
      });
      await review.press("Enter");
      await preview.waitFor({ timeout: 5000 });
      assert((await panel.locator("#retention-action").innerText()).trim());
      const summary = await panel.locator("#retention-summary").innerText();
      for (const field of [
        "HOLD",
        input.node,
        meta.generation,
        expected.operationId,
        expected.requestDigest,
      ])
        assert(summary.includes(field));
      assert(!/"(?:authority|retentionGrant|signature)"\s*:/.test(summary));
      assert(!(await confirm.isChecked()));
      assert(await send.isDisabled());
      await checkPrivateFields(view, input.command);
      await confirm.press("Space");
      assert(await confirm.isChecked());
      assert(await send.isEnabled());
      assert.equal(writes.length, 0);
    };
    await reviewFile();
    await cancel.press("Enter");
    await preview.waitFor({ state: "hidden", timeout: 5000 });
    assert.equal(writes.length, 0);
    await checkPrivateFields(view, input.command);
    await reviewFile();

    // Another report can advance the registry after review. Keep the index
    // and immutable registration untouched, but read both fresh views at 11.
    if (!ru) {
      const current = replies.get(detail);
      current.registryRevision = current.draft.registryRevision = revision;
      replies.get(receipts).registryRevision = revision;
    }
    assert.equal(replies.get(root).registryRevision, 10);
    // The failed transport leaves one new receipt. A different digest must
    // stay unconfirmed even with the correct actor, plan, node and command.
    const observed = ru ? { ...expected, requestDigest: id("another HOLD request") } : expected;
    afterPost = {
      url: receipts,
      release: Promise.withResolvers(),
      index: {
        ...fixture.steps,
        registryRevision: expected.stagingRevision,
        steps: [
          ...fixture.steps.steps,
          { node: input.node, kind: input.command.kind, receipt: observed },
        ],
      },
    };
    const mark = timeline.length;
    const result = await panel.locator("#retention-result").elementHandle();
    try {
      const [intercepted] = await Promise.all([
        view.waitForRequest((req) => req.url() === receipts && req.method() === "POST", {
          timeout: 5000,
        }),
        send.press("Enter"),
      ]);
      assert.equal(await result.getAttribute("data-state"), "sending");
      assert(await result.isVisible());
      assert((await result.innerText()).trim());
      for (const control of [cancel, confirm, send]) {
        assert(await control.isDisabled());
        await control.evaluate((item) => item.click());
      }
      assert(await preview.isVisible());
      assert(await confirm.isChecked());
      assert.equal(await result.getAttribute("data-state"), "sending");
      assert.equal(writes.length, 1);
      assert.equal(writes[0], intercepted);
      assert.deepEqual(
        timeline.slice(mark, mark + 3).sort(),
        [sessionURL, detail, receipts].sort(),
      );
      assert.deepEqual(timeline.slice(mark + 3), ["POST"]);
      await checkPrivateFields(view, input.command);

      const response = view.waitForResponse(
        (reply) => reply.url() === receipts && reply.request().method() === "GET",
        { timeout: 5000 },
      );
      afterPost.release.resolve();
      const reconciled = await response;
      assert.equal(reconciled.status(), 200);
      assert.equal(reconciled.request().method(), "GET");
      const state = ru ? "uncertain" : "stored";
      await panel
        .locator('#retention-result[data-state="' + state + '"]')
        .waitFor({ timeout: 5000 });
      assert(await result.evaluate((node) => node === document.getElementById("retention-result")));
      assert.equal(await result.getAttribute("data-state"), state);
      const text = await result.innerText();
      assert(text.trim());
      if (!ru) {
        assert(text.includes(expected.operationId));
        assert(text.includes(expected.requestDigest));
      }
    } finally {
      afterPost.release.resolve();
      await result.dispose();
    }
    await checkPrivateFields(view, input.command);
    assert.equal(writes.length, 1);
    const [post] = writes;
    assert.equal(post.method(), "POST");
    assert.equal(post.url(), receipts);
    assert.equal(post.headers()["content-type"], "application/json");
    assert.equal(post.headers()["x-outpost-request"], "1");
    assert(post.postData() === raw);
    assert.deepEqual(timeline.slice(mark + 3), ["POST", receipts]);
  } finally {
    await view.unroute("**/*", routeRequest);
  }
}
