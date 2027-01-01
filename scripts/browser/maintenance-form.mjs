import assert from "node:assert/strict";

const upload = async (view, raw) => {
  await view.locator("#permit").setInputFiles({
    name: "permit.json",
    mimeType: "application/json",
    buffer: Buffer.from(raw),
  });
  await view.locator("#command-form button[type=submit]").click();
};

async function review(view, meta, raw, ru = false) {
  await view.locator("#language").selectOption(ru ? "ru" : "en");
  await view.locator("#kind").selectOption("maintenance");
  await upload(view, raw);
  await view.locator("#send-command").waitFor({ state: "visible" });
  const permit = JSON.parse(raw);
  const summary = JSON.parse(await view.locator("#command-summary").innerText());
  assert.equal(summary.kind, "maintenance");
  assert.equal(summary.reason, "OWNER_MAINTENANCE");
  assert.equal(summary.operationId, meta.maintenanceOperation);
  assert.equal(
    summary.expectedConfigurationRevision,
    meta.pendingCommand.expectedConfigurationRevision,
  );
  assert(!("authority" in summary || "maintenancePermit" in summary));
  const effect = summary.signedMaintenancePermit;
  assert(!("signature" in effect || "witnesses" in effect));
  assert.deepEqual(effect, {
    format: permit.format,
    operation: meta.maintenanceOperation,
    domain: meta.domain,
    repository: permit.repository,
    epoch: permit.epoch,
    revision: permit.revision,
    retireCount: 1,
    retire: [meta.generation],
    physicalBytesFreed: null,
    window: permit.window,
  });
  assert.equal(
    await view.locator("#retire-count").innerText(),
    ru ? "Поколений к удалению 1" : "Generations selected for removal 1",
  );
  assert(
    (await view.locator("#command-consequence").innerText()).includes(
      ru ? "Объём освобождаемого места неизвестен" : "Freed disk space is unknown",
    ),
  );
}

// Two browser profiles can both see an absent operation before the first
// submission. Only one of the two independently signed revisions can win.
export async function checkMaintenanceForm({
  meta,
  context,
  observePage,
  contains,
  selectScope,
  readReply,
}) {
  const profiles = [];
  const posts = [];
  async function open() {
    const profile = await context("owner");
    profiles.push(profile);
    const view = await profile.newPage();
    observePage(view);
    await view.goto(meta.url);
    await selectScope(view, meta);
    await view.route("**/commands", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      const request = route.request().postData();
      const response = await route.fetch();
      const reply = await response.json();
      posts.push({ request, status: response.status(), reply });
      if (posts.length === 1) return route.abort("failed");
      await route.fulfill({ response });
    });
    return view;
  }
  try {
    const view = await open();
    const file = meta.maintenancePermit;
    const permit = JSON.parse(file);
    const now = Math.floor(Date.now() / 1000);
    const window = permit.window;
    await view.locator("#kind").selectOption("maintenance");
    for (const [changes, text] of [
      [{ operation: "bad-id" }, "Invalid input or response"],
      [{ window: { ...window, startUnix: now - 100, expiresUnix: now - 1 } }, "does not overlap"],
      [{ domain: meta.otherDomain }, "Access denied"],
      [
        { window: { ...window, startUnix: now + 3700, expiresUnix: now + 3800 } },
        "does not overlap",
      ],
    ]) {
      await upload(view, JSON.stringify({ ...permit, ...changes }));
      await contains(view, "#notice", text);
      assert(await view.locator("#command-review").isHidden());
      await view.locator("#kind").selectOption("");
      await view.locator("#kind").selectOption("maintenance");
    }
    const lookup = "**/operations/" + meta.maintenanceOperation;
    await view.route(
      lookup,
      (route) =>
        route.fulfill({
          status: 404,
          json: { format: "other", code: "UNAVAILABLE" },
        }),
      { times: 1 },
    );
    await upload(view, file);
    await contains(view, "#notice", "Requested data is unavailable");
    assert(await view.locator("#command-review").isHidden());
    await review(view, meta, file, true);
    await view.locator("#cancel-review").click();
    await review(view, meta, file);
    const rival = await open();
    await review(rival, meta, meta.otherPermit);
    assert.equal(posts.length, 0);

    await view.locator("#send-command").click();
    await contains(view, "#notice", "Reply unavailable");
    assert.equal(posts.length, 1);
    const accepted = posts[0];
    assert.equal(accepted.status, 202);
    assert.equal(accepted.reply.state, "ADMITTED");
    assert.equal(accepted.reply.operationId, meta.maintenanceOperation);
    const request = JSON.parse(accepted.request);
    assert.equal(request.operationId, meta.maintenanceOperation);
    assert.equal(request.kind, "maintenance");
    assert.equal(request.reason, "OWNER_MAINTENANCE");
    assert(Buffer.from(request.maintenancePermit, "base64").equals(Buffer.from(file)));

    await view.reload();
    await selectScope(view, meta);
    const action = (page, name) =>
      page.locator("#operations").getByRole("button", { name: name + ", row 1", exact: true });
    await action(view, "Retry same request").click();
    await contains(view, "#notice", "Receipt received");
    assert.equal(posts.length, 2);
    assert(posts[1].request === accepted.request);
    assert.equal(posts[1].status, 202);
    assert.deepEqual(posts[1].reply, accepted.reply);
    await contains(view, "#operations", "ADMITTED");

    await rival.locator("#send-command").click();
    await contains(rival, "#notice", "State changed or operation conflicts");
    assert.equal(posts.length, 3);
    assert.equal(posts[2].status, 409);
    assert(posts[2].request !== accepted.request);
    const competing = JSON.parse(posts[2].request);
    assert.equal(competing.operationId, meta.maintenanceOperation);
    assert(Number.isSafeInteger(competing.expiresUnix) && competing.expiresUnix > 0);
    // Independent reviews can choose different expiries. Check the signed
    // document itself and every other field of the competing request.
    const rivalPermit = Buffer.from(meta.otherPermit);
    assert(!rivalPermit.equals(Buffer.from(file)));
    assert(JSON.parse(meta.otherPermit).revision !== permit.revision);
    assert(
      posts[2].request ===
        JSON.stringify({
          ...request,
          maintenancePermit: rivalPermit.toString("base64"),
          expiresUnix: competing.expiresUnix,
        }),
    );
    assert(await rival.locator("#command-review").isHidden());
    await rival.reload();
    await selectScope(rival, meta);
    // Observe the exact no-store response while the page consumes it. A later
    // DevTools body lookup can fail even though the receipt was delivered.
    const receipt = await readReply(
      rival,
      `${meta.url}/api/v1/tenants/${meta.tenant}/operations/${meta.maintenanceOperation}`,
      "GET",
      200,
      () => action(rival, "Refresh receipt").click(),
    );
    assert.deepEqual(receipt, accepted.reply);
    await contains(rival, "#notice", "State changed or operation conflicts");
    assert(!(await rival.locator("#operations").innerText()).includes("ADMITTED"));
    assert(
      !(await rival.locator("#receipt-result").innerText()).includes(accepted.reply.requestDigest),
    );

    // Checking a used permit from a third, empty journal is a read, not a resubmission.
    const empty = await open();
    await empty.locator("#kind").selectOption("maintenance");
    await upload(empty, file);
    await contains(empty, "#notice", "This permit already has an operation");
    assert(await empty.locator("#command-review").isHidden());
    assert.equal(posts.length, 3);
    console.log(
      "MAINTENANCE_PERMIT_PASS locales=2 profiles=3 admissions=1 replays=1 conflicts=1 worker=false",
    );
  } finally {
    await Promise.all(profiles.map((profile) => profile.close()));
  }
}
