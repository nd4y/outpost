import assert from "node:assert/strict";

// The viewer first reads the actual fixture. Only the two scoped GETs below
// are replaced, without starting discovery or publishing a report.
export async function checkPeerDiscovery(view, meta, domainURL, selectScope) {
  await view.goto(meta.url);
  await selectScope(view, meta);
  const language = view.locator("#language");
  await language.selectOption("en");
  const message = view.locator("#discovery-state");
  const table = view.locator("#discovery-rows");
  const rows = table.locator("tbody tr");
  assert.equal(await message.getAttribute("data-state"), "discoveryLegacy");
  assert.match(await message.innerText(), /no peer discovery section/);
  assert.equal(await rows.count(), 0);

  const { node, tenant, domain } = meta;
  const scope = { node, tenant, domain, configurationRevision: 12 };
  const now = Math.floor(Date.now() / 1000);
  const sender = "a".repeat(64);
  const receiver = "b".repeat(64);
  const nodes = [node, sender, receiver].map((id) => ({ id, class: "trusted" }));
  const edges = [
    { mode: "push", from: node, to: receiver },
    { mode: "pull", from: sender, to: node },
  ];
  const placement = { holders: [node, sender, receiver], allowedClasses: ["trusted"], edges };
  const policy = {
    ...scope,
    format: "outpost-management-domain-policy-1",
    repository: "c".repeat(64),
    writerEpoch: 1,
    configurationDigest: "d".repeat(64),
    configurationState: "ACTIVE",
    transferState: "ACTIVE",
    offlineUntilUnix: now + 600,
    expiresUnix: now + 900,
    placement,
    nodes,
    targets: [],
    sources: [],
    capabilities: [],
  };
  const push = {
    ruleId: "1".repeat(64),
    peer: receiver,
    mode: "push",
    checkedUnix: now - 240,
    generations: 3,
    phase: "DISCOVERED",
  };
  const pull = {
    ruleId: "2".repeat(64),
    peer: sender,
    mode: "pull",
    checkedUnix: 0,
    generations: 0,
    phase: "PENDING",
  };
  const base = {
    ...scope,
    format: "outpost-management-report-view-7",
    state: "CURRENT",
    observedUnix: now,
    inventoryState: "OBSERVED",
    externalState: "OBSERVED",
    generations: [],
    jobs: [],
    space: { state: "UNKNOWN" },
    peerDiscoveryState: "OBSERVED",
    peerDiscovery: [push, pull],
  };

  const policyURL = domainURL + "/policy";
  const reportURL = domainURL + "/report";
  let sequence = 100;
  let policyReply, reportReply;
  const serve = (getBody) => (route) =>
    route.request().method() === "GET" ? route.fulfill({ json: getBody() }) : route.abort();
  const servePolicy = serve(() => policyReply);
  const serveReport = serve(() => reportReply);
  async function refresh(expected, reportChanges = {}, policyChanges = {}, invalid = false) {
    policyReply = { ...policy, ...policyChanges };
    sequence++;
    reportReply = {
      ...base,
      sequence,
      documentDigest: sequence.toString(16).padStart(64, "0"),
      ...reportChanges,
    };
    await Promise.all([
      view.waitForResponse(policyURL, { timeout: 5000 }),
      view.waitForResponse(reportURL, { timeout: 5000 }),
      view.locator("#refresh").click(),
    ]);
    // Several failure modes have the same message. Require a new sequence
    // or an explicit parse failure rather than reading a previous result.
    await view.waitForFunction(
      ({ expected, sequence, invalid }) =>
        document.querySelector("#discovery-state").dataset.state === expected &&
        (invalid
          ? document.querySelector("#notice").dataset.level === "error"
          : document
              .querySelector("#report-age")
              .textContent.includes("Report sequence: " + sequence)),
      { expected, sequence, invalid },
      { timeout: 5000 },
    );
    if (expected === "discoveryUnknown") {
      assert.equal(await table.textContent(), "");
      assert.equal(await rows.count(), 0);
    }
  }

  async function checkEmpty() {
    for (const selector of ["#jobs", "#generations", "#external-copies"]) {
      assert.equal(await view.locator(selector).innerText(), "No records in this view.");
    }
    assert.equal(await view.locator("#generation-list option").count(), 0);
    assert.equal(await view.locator("#space dd").last().innerText(), "Unknown");
  }

  await view.route(policyURL, servePolicy);
  await view.route(reportURL, serveReport);
  try {
    const retry = { ...push, checkedUnix: now - 300, phase: "RETRY_WAIT", errorCode: "DEADLINE" };
    await refresh("discoveryHint", { peerDiscovery: [retry, pull] });
    await checkEmpty();
    assert.equal(await rows.count(), 2);
    const first = rows.first().locator("td");
    const second = rows.last().locator("td");
    const saved = (at) =>
      view.evaluate(
        (seconds) => new Date(seconds * 1000).toLocaleString("en", { timeZoneName: "short" }),
        at,
      );
    assert.deepEqual(await first.allTextContents(), [
      receiver,
      "Send to peer (PUSH)",
      "Waiting to retry",
      await saved(retry.checkedUnix),
      "3",
      "The time limit was reached. Check the connection. (DEADLINE)",
      push.ruleId,
    ]);
    assert.deepEqual((await second.allTextContents()).slice(0, 5), [
      sender,
      "Receive from peer (PULL)",
      "Awaiting first check",
      "Unknown",
      "Unknown",
    ]);

    // There are no jobs, copies or owner controls before the viewer's table.
    await view.locator('nav a[href="#activity"]').press("Tab");
    const region = table.getByRole("region", { name: /Last saved check/ });
    assert(
      await region.evaluate((n) => n === document.activeElement && n.matches(":focus-visible")),
    );
    await language.selectOption("ru");
    assert.match(await rows.first().innerText(), /Ожидает повтора/);
    assert.match(await rows.first().innerText(), /Проверьте соединение\. \(DEADLINE\)/);
    assert.match(await rows.last().innerText(), /Получение от соседа \(PULL\)/);
    assert.match(await message.innerText(), /Сверьте задания и полные копии отдельно/);
    await language.selectOption("en");
    assert.match(await rows.first().innerText(), /Waiting to retry/);

    await refresh("discoveryHint");
    assert.equal(await first.nth(2).innerText(), "Check succeeded");
    assert.equal(await first.nth(5).innerText(), "Check the queue and copy status.");
    assert.doesNotMatch(await table.innerText(), /DEADLINE|Waiting to retry/);
    await checkEmpty();

    const blocked = { ...pull, phase: "BLOCKED", checkedUnix: now - 200, errorCode: "CONFLICT" };
    await refresh("discoveryHistory", {
      state: "STALE",
      peerDiscovery: [push, blocked],
    });
    assert.match(await message.innerText(), /Historical observation only/);
    assert.equal(await first.nth(3).textContent(), await saved(push.checkedUnix));
    assert.equal(await second.nth(4).textContent(), "0");
    assert.match(await rows.last().innerText(), /Resolve the reported conflict/);
    await checkEmpty();

    await refresh(
      "discoveryUnknown",
      { peerDiscovery: [{ ...retry, errorCode: "CONFLICT" }, pull] },
      {},
      true,
    );
    assert.match(await view.locator("#notice").innerText(), /Invalid input or response/);
    await refresh("discoveryUnknown", { configurationRevision: 11 });
    await refresh(
      "discoveryUnknown",
      {},
      { placement: { ...placement, edges: [edges[0], { mode: "pull", from: node, to: sender }] } },
    );
    await refresh("discoveryUnknown", {}, { nodes: nodes.filter((n) => n.id !== sender) });
    await refresh("discoveryUnknown", {
      peerDiscoveryState: "UNAVAILABLE",
      peerDiscovery: undefined,
    });
    await refresh("discoveryHint");
    assert.equal(await rows.count(), 2);
    await view.locator("#domain").selectOption("");
    assert.equal(await message.getAttribute("data-state"), "discoveryChoose");
    assert.equal(await table.textContent(), "");
  } finally {
    await view.unroute(policyURL, servePolicy);
    await view.unroute(reportURL, serveReport);
  }
}
