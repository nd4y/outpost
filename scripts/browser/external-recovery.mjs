import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import AxeBuilder from "@axe-core/playwright";

async function journey(browser, lang, kind) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "op-ext-"));
  const socketPath = path.join(root, "web", "management.sock");
  // Forward the original browser headers to the private Unix handler. Idle
  // preconnections must not consume any of the expected navigations.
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
  let child, exited, context;
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const port = String(server.address().port);
    const origin = "http://127.0.0.1:" + port;
    const url = origin + "/setup?lang=" + lang;
    const fixture = fileURLToPath(new URL("external_recovery_fixture.py", import.meta.url));
    child = spawn("python3", ["-I", "-B", fixture, root, port, kind], {
      env: { PATH: process.env.PATH, HOME: root, TMPDIR: root },
      stdio: ["ignore", "pipe", "ignore"],
    });
    exited = once(child, "exit");
    const ready = once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
    assert.equal(String((await Promise.race([ready, exited]))[0]).trim(), "ready");
    context = await browser.newContext({
      locale: lang,
      viewport: { width: 320, height: 800 },
      serviceWorkers: "block",
    });
    const page = await context.newPage();
    page.setDefaultTimeout(7500);
    const requests = [];
    const responses = [];
    const version = (4096 + 2).toString(16).padStart(64, "0");
    const name = "<test>&-" + "д".repeat(100) + ".txt";
    const source = page.locator("#external-source");
    const actions = ["list", "choose", "restore", "pause", "resume", "stop", "choose", "restore"];
    let controlToken = null;
    let failures = 0;
    let posts = 0;
    await context.route("**/*", (route) => {
      const request = route.request();
      if (request.url() === origin + "/favicon.ico" && request.method() === "GET")
        return route.fulfill({ status: 204 });
      try {
        assert.equal(request.url(), url);
        assert.equal(request.resourceType(), "document");
        assert(request.isNavigationRequest());
        if (request.method() === "POST") {
          const action = actions[posts++];
          const fields = new URLSearchParams(request.postData());
          const expected = { action, token: fields.get("token") };
          assert.match(expected.token, /^[a-f0-9]{64}$/);
          if (action === "pause" || action === "resume") assert.equal(expected.token, controlToken);
          if (action === "choose" || action === "restore") expected.version = version;
          if (action === "stop") expected.confirm = "yes";
          if (action === "list" || action === "restore")
            Object.assign(expected, { confirm: "yes", reason: "RECOVERY_DRILL" });
          assert.equal([...fields].length, Object.keys(expected).length);
          assert.deepEqual(Object.fromEntries(fields), expected);
          requests.push(action);
        } else {
          assert.equal(request.method(), "GET");
          assert.equal(request.postData(), null);
          requests.push("GET");
        }
      } catch {
        failures++;
        return route.abort();
      }
      return route.continue();
    });
    page.on("pageerror", () => failures++);
    page.on("response", (response) => {
      if (response.url() === origin + "/favicon.ico") return;
      if (
        response.headers()["cache-control"] !== "no-store" ||
        !response.headers()["content-security-policy"]?.includes("form-action 'self'")
      )
        failures++;
      responses.push(response.status());
    });

    let identity;
    async function state(phase, forms = []) {
      await page.locator('main[data-phase="' + phase + '"]').waitFor();
      assert.equal(page.url(), url);
      assert.equal(await page.locator("html").getAttribute("lang"), lang);
      assert.equal(await source.getAttribute("data-storage-kind"), kind);
      const ids = await source.locator("code").allTextContents();
      assert.equal(ids.length, 3);
      assert.match(ids[0], /^[a-f0-9]{64}$/);
      assert.deepEqual(ids.slice(1), ["1".repeat(64), "3".repeat(64)]);
      identity ??= ids;
      assert.deepEqual(ids, identity);
      const type = lang === "ru" ? "S3-совместимое" : "S3-compatible";
      assert((await source.innerText()).includes(kind === "s3" ? type : "WebDAV"));
      assert.equal(await page.locator("form").count(), forms.length);
      assert.deepEqual(
        await page
          .locator('form input[name="action"]')
          .evaluateAll((els) => els.map((e) => e.value)),
        forms,
      );
      assert.equal(await page.locator("script,img,iframe,[name=release]").count(), 0);
      const html = await page.content();
      assert(!/example\.invalid|opaque access|opaque owner|management\.sock/.test(html));
      assert(
        await page.evaluate(() => {
          const controls = [...document.querySelectorAll("button,select,main a")];
          return (
            document.documentElement.scrollWidth <= innerWidth &&
            controls.every((el) => {
              const box = el.getBoundingClientRect();
              return box.height >= 40 && box.left >= 0 && box.right <= innerWidth;
            })
          );
        }),
      );
    }
    async function enter(locator) {
      await Promise.all([page.waitForEvent("domcontentloaded"), locator.press("Enter")]);
    }
    async function consent(action, transient, terminal) {
      const panel = page.locator(action === "stop" ? "#stop-read" : "form");
      if (action !== "stop") {
        const charge = lang === "ru" ? "плату за запросы" : "charge for requests";
        assert((await page.locator("#external-cost").innerText()).includes(charge));
        const reason = panel.locator("select");
        assert.equal(await reason.inputValue(), "");
        await reason.selectOption("RECOVERY_DRILL");
      }
      const check = panel.locator('[name="confirm"]');
      const button = panel.locator("button");
      assert.equal(await check.isChecked(), false);
      assert(await panel.evaluate((form) => !form.checkValidity()));
      const before = posts;
      await button.press("Enter");
      assert.equal(posts, before);
      assert(await check.evaluate((el) => el.required && el === document.activeElement));
      await page.keyboard.press("Space");
      assert(await check.isChecked());
      await page.keyboard.press("Tab");
      assert(
        await button.evaluate(
          (el) => el === document.activeElement && el.matches(":focus-visible"),
        ),
      );
      await enter(button);
      await state(transient, action === "stop" ? [] : ["stop"]);
      if (action === "restore" && terminal === "VERIFIED")
        assert.equal(await page.locator("#restore-progress").count(), 0);
      if (action === "stop") {
        assert(await page.locator("#read-stopping[role=status]").isVisible());
        assert.equal(await page.locator("#restore-progress,#read-stopped").count(), 0);
      }
      assert.equal(requests.at(-1), action);
      await enter(page.locator("main .bar a"));
      if (terminal === "RESTORING") await state(terminal, ["pause", "stop"]);
      else if (terminal === "VERIFIED") await state(terminal);
      else await state(terminal, ["choose", "choose"]);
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

    await page.goto(url);
    await state("READY", ["list"]);
    const consentText =
      lang === "ru" ? "Разрешаю прочитать метаданные" : "I authorize reading metadata";
    assert((await page.locator("form").innerText()).includes(consentText));
    await accessibility();
    await consent("list", "LISTING", "LISTED");
    async function choose() {
      const selected = page.locator("article").nth(1);
      assert((await selected.innerText()).includes(name));
      assert(!(await selected.innerText()).includes("alias.txt"));
      await enter(selected.locator("button"));
      await state("REVIEW", ["restore"]);
      const review = await page.locator("main").innerText();
      assert(
        review.includes(name) && review.includes("alias.txt") && !review.includes("other.txt"),
      );
      assert(review.includes(lang === "ru" ? "новый каталог" : "new directory"));
      return page.locator('form input[name="token"]').inputValue();
    }
    const token = await choose();
    await accessibility();
    await consent("restore", "RESTORING", "RESTORING");
    assert.equal(page.viewportSize().width, 320);
    const label = lang === "ru" ? "Проверено блоков 1 из 2" : "Blocks verified 1 of 2";
    const progress = page.getByRole("progressbar");
    assert(await progress.isVisible());
    assert.deepEqual(await progress.evaluate((el) => [...el.labels].map((l) => l.innerText)), [
      label,
    ]);
    assert.equal(await progress.getAttribute("id"), "restore-progress");
    assert.equal(await progress.getAttribute("value"), "1");
    assert.equal(await progress.getAttribute("max"), "2");
    assert.equal(await progress.getAttribute("aria-describedby"), "restore-progress-note");
    assert(await page.locator("#restore-progress-note").isVisible());
    assert(await page.locator("form#stop-read").isVisible());
    await accessibility();
    async function control(action, pending, next) {
      const panel = page.locator("#" + action + "-read");
      const button = panel.locator("button");
      assert.equal(await panel.locator('input[type="checkbox"]').count(), 0);
      controlToken = await panel.locator('[name="token"]').inputValue();
      assert.match(controlToken, /^[a-f0-9]{64}$/);
      const refresh = page.locator("main .bar a");
      await refresh.focus();
      await page.keyboard.press("Tab");
      const focused = (el) => el === document.activeElement && el.matches(":focus-visible");
      assert(await button.evaluate(focused));
      await page.keyboard.press("Tab");
      assert(await page.locator("#stop-read [name=confirm]").evaluate(focused));
      await page.keyboard.press("Shift+Tab");
      assert(await button.evaluate(focused));
      await Promise.all([page.waitForEvent("domcontentloaded"), page.keyboard.press("Enter")]);
      controlToken = null;
      const waiting = await page.locator("#read-" + pending).isVisible();
      await state("RESTORING", waiting ? ["stop"] : [next, "stop"]);
      assert(await page.locator("#stop-read button").isEnabled());
      // Refresh by link even if the POST already displayed the confirmation.
      await Promise.all([page.waitForEvent("domcontentloaded"), refresh.press("Enter")]);
      await state("RESTORING", [next, "stop"]);
      assert(await page.locator("#" + next + "-read button").isVisible());
      assert.equal(await page.locator("#read-paused").isVisible(), next === "resume");
      assert.equal(await page.locator("#read-pausing,#read-resuming").count(), 0);
      assert(await page.locator("#stop-read button").isEnabled());
      assert(await progress.isVisible());
      assert.equal(await progress.getAttribute("value"), "1");
      assert.equal(await progress.getAttribute("max"), "2");
    }
    await control("pause", "pausing", "resume");
    await control("resume", "resuming", "pause");
    await consent("stop", "RESTORING", "STOPPED");
    const notice = await page.locator("#read-stopped[role=status]").innerText();
    assert(notice.includes(lang === "ru" ? "с начала" : "from the beginning"));
    assert.equal(await page.locator("#restore-progress,#stop-read,#read-stopping").count(), 0);
    assert.notEqual(await choose(), token);
    await accessibility();
    await consent("restore", "RESTORING", "VERIFIED");
    const result = await page.locator("main").innerText();
    assert(result.includes(name) && result.includes("alias.txt") && !result.includes("other.txt"));
    assert.equal(await page.locator("time").innerText(), "2024-01-01 00:00:00 UTC");
    await accessibility();
    // The fixture reopens the durable session before this final GET.
    await page.goto(url);
    await state("VERIFIED");
    assert.equal(await page.locator("main").innerText(), result);
    assert.deepEqual(requests, [
      "GET",
      "list",
      "GET",
      "choose",
      "restore",
      "GET",
      "pause",
      "GET",
      "resume",
      "GET",
      "stop",
      "GET",
      "choose",
      "restore",
      "GET",
      "GET",
    ]);
    assert.deepEqual(
      responses,
      [200, 202, 200, 200, 202, 200, 202, 200, 202, 200, 202, 200, 200, 202, 200, 200],
    );
    assert.equal(failures, 0);
    assert.equal((await exited)[0], 0);
    console.log("RESTORE_PAUSE_PASS", lang, kind);
    console.log("RESTORE_STOP_PASS", lang, kind);
    console.log("EXTERNAL_CONSOLE_PASS", lang, kind, page.viewportSize().width, posts);
  } finally {
    await context?.close();
    if (child && child.exitCode === null && child.signalCode === null) child.kill();
    if (exited) await exited;
    for (const socket of sockets) socket.destroy();
    server.close();
    await fs.rm(root, { recursive: true, force: true });
  }
}

const browser = await chromium.launch({ headless: true, args: ["--disable-dev-shm-usage"] });
try {
  for (const locale of ["en", "ru"])
    for (const kind of ["s3", "webdav"]) await journey(browser, locale, kind);
} catch (error) {
  const source = String(error?.stack).match(/external-recovery\.mjs:\d+:\d+/g) ?? [];
  console.error("EXTERNAL_CONSOLE_FAIL", source.slice(0, 3).join(", "));
  process.exitCode = 1;
} finally {
  await browser.close();
}
