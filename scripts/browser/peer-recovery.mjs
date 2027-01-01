import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import AxeBuilder from "@axe-core/playwright";

async function journey(browser, lang) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "op-view-"));
  const socketPath = path.join(root, "web", "management.sock");
  // Forward untouched HTTP bytes like a private port tunnel. An idle browser
  // preconnection must not occupy the console's single Unix socket handler.
  const sockets = new Set();
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on("error", () => client.destroy());
    client.once("close", () => sockets.delete(client));
    client.once("readable", () => {
      if (!client.readableLength || client.destroyed) return;
      const upstream = net.createConnection(socketPath);
      upstream.on("error", () => client.destroy());
      client.once("close", () => upstream.destroy());
      client.pipe(upstream).pipe(client);
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  const origin = "http://127.0.0.1:" + port;
  const fixture = fileURLToPath(new URL("peer_recovery_fixture.py", import.meta.url));
  const child = spawn("python3", ["-I", "-B", fixture, root, String(port)], {
    stdio: ["ignore", "pipe", "ignore"],
  });
  const exited = once(child, "exit");
  let context;
  try {
    assert.equal(
      String((await Promise.race([once(child.stdout, "data"), exited]))[0]).trim(),
      "ready",
    );
    context = await browser.newContext({
      locale: lang,
      viewport: { width: lang === "ru" ? 320 : 1024, height: 800 },
    });
    const page = await context.newPage();
    page.setDefaultTimeout(7500);
    const rejected = [];
    const submissions = [];
    let leaks = 0;
    await context.route("**/*", (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== origin || !["/setup", "/favicon.ico"].includes(url.pathname)) {
        leaks++;
        return route.abort();
      }
      if (request.method() === "POST") {
        const data = new URLSearchParams(request.postData());
        submissions.push(data.get("action"));
        if (
          Array.from(data.keys()).some(
            (key) => !["action", "token", "reason", "version", "page", "confirm"].includes(key),
          ) ||
          /sample|alias|example|\.txt|private|reader|policy/i.test(request.postData())
        )
          leaks++;
      }
      return route.continue();
    });
    page.on("pageerror", () => rejected.push("script"));
    page.on("response", (response) => {
      if (response.url().endsWith("/favicon.ico")) return;
      if (
        ![200, 202].includes(response.status()) ||
        response.headers()["cache-control"] !== "no-store" ||
        !response.headers()["content-security-policy"]?.includes("form-action 'self'")
      )
        rejected.push("response");
    });
    async function state(phase) {
      await page.locator('main[data-phase="' + phase + '"]').waitFor();
      assert.equal(await page.locator("html").getAttribute("lang"), lang);
      assert.equal(page.url(), origin + "/setup?lang=" + lang);
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    const form = (action) =>
      page
        .locator("form")
        .filter({ has: page.locator('input[name="action"][value="' + action + '"]') })
        .first();
    async function submit(action, target) {
      const button = form(action).locator("button");
      await button.focus();
      await Promise.all([page.waitForEvent("domcontentloaded"), button.press("Enter")]);
      await state(target);
    }
    async function consent(action, transient, terminal) {
      const panel = form(action);
      if (action !== "release") await panel.locator("select").selectOption("RECOVERY_DRILL");
      const check = panel.locator('[name="confirm"]');
      await check.focus();
      await page.keyboard.press("Space");
      assert(await check.isChecked());
      await page.keyboard.press("Tab");
      assert(
        await panel
          .locator("button")
          .evaluate((el) => el === document.activeElement && el.matches(":focus-visible")),
      );
      await Promise.all([page.waitForEvent("domcontentloaded"), page.keyboard.press("Enter")]);
      await state(transient);
      for (let i = 0; i < 20; i++) {
        const refresh = page.locator("main .bar a");
        await Promise.all([page.waitForEvent("domcontentloaded"), refresh.press("Enter")]);
        if ((await page.locator("main").getAttribute("data-phase")) === terminal) break;
        await delay(50);
      }
      await state(terminal);
    }
    async function accessibility() {
      const result = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
        .analyze();
      assert.deepEqual(
        result.violations.map((v) => v.id),
        [],
      );
    }
    await page.goto(origin + "/setup?lang=" + lang);
    await state("READY");
    await accessibility();
    await consent("list", "LISTING", "LISTED");
    assert.equal(await page.locator("article").count(), 20);
    const jump = async (value) => {
      await form("page").locator("select").selectOption({ value });
      assert.equal(await form("page").locator("select").inputValue(), value);
      await submit("page", "LISTED");
    };
    await jump("1");
    assert.equal(await page.locator("article").count(), 1);
    assert((await page.locator("article").innerText()).includes("<test>&-"));
    await jump("0");
    await submit("choose", "REVIEW");
    const text = await page.locator("main").innerText();
    assert(
      text.includes("sample.txt") && text.includes("alias.txt") && !text.includes("example-2.txt"),
    );
    await accessibility();
    await consent("restore", "RESTORING", "VERIFIED");
    assert.equal(await form("restore").count(), 0);
    await consent("release", "RELEASING", "VERIFIED");
    assert.equal(await page.locator("form").count(), 0);
    assert((await page.locator("main time").innerText()).includes(" UTC"));
    await accessibility();
    assert.equal(leaks, 0);
    assert.deepEqual(rejected, []);
    assert.deepEqual(submissions, ["list", "page", "page", "choose", "restore", "release"]);
    await fs.writeFile(path.join(root, "done"), "", { flag: "wx", mode: 0o600 });
    assert.equal((await exited)[0], 0);
    console.log("PEER_CONSOLE_PASS", lang, page.viewportSize().width, submissions.length);
  } finally {
    await context?.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
    for (const socket of sockets) socket.destroy();
    server.close();
    await fs.rm(root, { recursive: true, force: true });
  }
}

const browser = await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage"] });
try {
  for (const locale of ["en", "ru"]) await journey(browser, locale);
} catch (error) {
  // Do not export URLs, form contents, selectors, or local paths on failure.
  const source = String(error?.stack).match(/peer-recovery\.mjs:\d+:\d+/g) ?? [];
  console.error("PEER_CONSOLE_FAIL", source.slice(0, 3).join(", "));
  process.exitCode = 1;
} finally {
  await browser.close();
}
