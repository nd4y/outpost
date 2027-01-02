import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const binary = process.env.OUTPOST_BROWSER_BINARY;
assert(binary && path.isAbsolute(binary));
const hook = fileURLToPath(new URL("command_reserve_fixture.py", import.meta.url));
const scenario = "TestManagementCommandReserveBrowserFixture";

async function ready(dir, service) {
  for (let i = 0; i < 200; i++) {
    assert.equal(service.exitCode, null, "fixture terminated");
    try {
      return JSON.parse(await fs.readFile(path.join(dir, "ready.json"), "utf8"));
    } catch (e) {
      if (e.code !== "ENOENT") throw e;
      await delay(50);
    }
  }
  throw new Error("fixture unavailable");
}

async function journey(browser, lang) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "op-cmd-"));
  const dir = path.join(root, "service");
  const sockets = new Set();
  // As in the private port tunnel, the bridge never edits a request.
  const forward = net.createServer((client) => {
    sockets.add(client);
    client.on("error", () => client.destroy());
    client.once("close", () => sockets.delete(client));
    client.once("readable", () => {
      if (!client.readableLength || client.destroyed) return;
      const upstream = net.createConnection(path.join(dir, "web", "management.sock"));
      upstream.on("error", () => client.destroy());
      client.once("close", () => upstream.destroy());
      client.pipe(upstream).pipe(client);
    });
  });
  const service = spawn(binary, ["-test.run=^" + scenario + "$", "-test.v", "-test.timeout=90s"], {
    env: { ...process.env, OUTPOST_RESERVE_FIXTURE: dir, OUTPOST_TEST_ROOT: root, TMPDIR: root },
    stdio: ["ignore", "pipe", "inherit"],
  });
  const done = once(service, "exit");
  let serviceLog = "";
  service.stdout.on("data", (data) => (serviceLog += String(data)));
  let proxy, closed, context;
  const held = [];
  try {
    const meta = await ready(dir, service);
    forward.listen(0, "127.0.0.1");
    await once(forward, "listening");
    const port = String(forward.address().port);
    const origin = "http://127.0.0.1:" + port;
    proxy = spawn("python3", ["-I", "-B", hook, dir, port], { stdio: ["pipe", "pipe", "inherit"] });
    closed = once(proxy, "exit");
    const lines = createInterface({ input: proxy.stdout })[Symbol.asyncIterator]();
    async function expect(event) {
      let timer;
      try {
        const result = await Promise.race([
          lines.next(),
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error("waiting for " + event)), 12000);
          }),
        ]);
        assert.equal(result.value, event);
      } finally {
        clearTimeout(timer);
      }
    }
    await expect("ready");
    context = await browser.newContext({
      locale: lang,
      viewport: { width: lang === "ru" ? 320 : 1024, height: 800 },
    });
    const page = await context.newPage();
    page.setDefaultTimeout(9000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.name));
    const base = origin + "/api/v1/tenants/" + meta.tenant + "/nodes/" + meta.node;
    const report = base + "/domains/" + meta.domain + "/report";
    const route = base + "/commands";
    const session = origin + "/api/v1/session";
    // Retain copies of the application's own no-store replies. Chromium can
    // evict a body before an independent DevTools read. Never retry a command.
    await page.addInitScript(
      (targets) => {
        if (window !== window.top) return;
        const fetch = window.fetch;
        const replies = new Map(targets.map((url) => [url, []]));
        window.fetch = function (input, init) {
          const result = fetch.call(this, input, init);
          const url = input instanceof Request ? input.url : new URL(input, location.href).href;
          const queue = replies.get(url);
          if (queue) {
            queue.push(
              result
                .then((r) => {
                  if (!r.ok || r.redirected || r.url !== url) throw new Error("unexpected reply");
                  return r.clone().json();
                })
                .catch(() => null),
            );
          }
          return result;
        };
        window.reserveReply = (url) => replies.get(url).shift();
      },
      [session, report, route],
    );
    const read = async (r, status) => {
      assert.equal(r.status(), status);
      const value = await page.evaluate((url) => window.reserveReply(url), r.url());
      assert(value);
      return value;
    };
    const assets = new Set();
    page.on("response", (response) => {
      if (response.ok() && response.url().startsWith(origin + "/ui/"))
        assets.add(new URL(response.url()).pathname);
    });
    // A single eligible node and domain are selected automatically on
    // startup. A second selection would cancel the same report mid-read.
    let reports = 0;
    page.on("request", (r) => {
      if (r.url() === report) reports++;
    });
    const first = page.waitForResponse(session);
    const seen = page.waitForResponse(report);
    const initial = await page.goto(origin + "/");
    assert.equal(initial.status(), 200);
    const principal = await read(await first, 200);
    assert.deepEqual(principal.roles, ["operator"]);
    assert(assets.has("/ui/locales.js") && assets.has("/ui/app.js"));
    assert.equal((await read(await seen, 200)).state, "STALE");
    assert.equal(reports, 1);
    assert.equal(await page.locator("#node").inputValue(), meta.node);
    assert.equal(await page.locator("#domain").inputValue(), meta.domain);
    await page.locator("#kind").selectOption("pause");
    await page.locator("#command-form button[type=submit]").press("Enter");
    const submit = page.locator("#send-command");
    await submit.waitFor({ state: "visible" });
    const operation = JSON.parse(await page.locator("#command-summary").innerText()).operationId;
    proxy.stdin.write("hold\n");
    await expect("armed");
    let completed = 0;
    for (let i = 0; i < 3; i++) {
      held.push(
        fetch(report, { signal: AbortSignal.timeout(25000) })
          .then(async (response) => {
            const state = (await response.json()).state;
            completed++;
            return [response.status, state];
          })
          .catch(() => [0, "FAILED"]),
      );
      await expect("held");
    }
    const busy = await fetch(report, { signal: AbortSignal.timeout(3500) });
    assert.equal(busy.status, 429);
    assert.equal((await busy.json()).code, "BUSY");
    const order = [];
    page.on("request", (r) => {
      if (r.url() === session || r.url() === route) order.push([r.method(), r.url()]);
    });
    const renewals = [];
    page.on("response", (r) => {
      if (r.url() === session) renewals.push(r);
    });
    const answer = page.waitForResponse(
      (r) => r.url() === route && r.request().method() === "POST",
    );
    await submit.press("Enter");
    const response = await answer;
    assert.equal(renewals.length, 2);
    for (const identity of renewals) assert.deepEqual(await read(identity, 200), principal);
    assert.equal(response.status(), 202);
    const command = response.request().postDataJSON();
    assert.equal(command.kind, "pause");
    assert.equal(command.operationId, operation);
    assert.equal(command.domain, meta.domain);
    assert.equal(command.tenant, meta.tenant);
    const receipt = await read(response, 202);
    assert.equal(receipt.state, "ADMITTED");
    assert.equal(receipt.operationId, operation);
    assert.match(receipt.requestDigest, /^[a-f0-9]{64}$/);
    assert.deepEqual(order, [
      ["GET", session],
      ["GET", session],
      ["POST", route],
    ]);
    assert.equal(completed, 0);
    proxy.stdin.write("release\n");
    await expect("released");
    assert.deepEqual(
      await Promise.all(held),
      Array.from({ length: 3 }, () => [200, "STALE"]),
    );
    assert.equal((await fetch(report, { signal: AbortSignal.timeout(5000) })).status, 200);
    await page
      .locator("#operations tbody tr")
      .filter({ hasText: operation })
      .first()
      .waitFor({ state: "attached" });
    assert.deepEqual(errors, []);
  } finally {
    if (proxy) proxy.stdin.end();
    if (context) await context.close();
    for (const socket of sockets) socket.destroy();
    if (forward.listening) forward.close();
    await Promise.allSettled(held);
    const proxyExit = closed ? await closed : null;
    if (service.exitCode === null)
      await fs.writeFile(path.join(dir, "stop"), "", { mode: 0o600 }).catch(() => service.kill());
    const exited = await done;
    await fs.rm(root, { recursive: true, force: true });
    assert.deepEqual(
      exited,
      [0, null],
      serviceLog
        .split("\n")
        .filter((l) => l.includes("FAIL") || l.includes("_test.go:"))
        .slice(-4)
        .join("\n"),
    );
    assert(serviceLog.includes("--- PASS: " + scenario + " "));
    if (proxyExit) assert.deepEqual(proxyExit, [0, null]);
  }
  console.log("COMMAND_RESERVE_PASS", lang, "busy=3 session=2 pause=1 receipt=ADMITTED");
}

const browser = await chromium.launch();
try {
  for (const lang of ["en", "ru"]) await journey(browser, lang);
} finally {
  await browser.close();
}
