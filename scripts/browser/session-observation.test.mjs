import assert from "node:assert/strict";
import { observeSessionReply } from "./session-observation.mjs";

const url = "https://example.invalid/api/v1/session";
const value = {
  format: "outpost-management-session-1",
  actor: "a".repeat(64),
  roles: ["owner"],
  scopes: [{ tenant: "b".repeat(64), domain: "c".repeat(64) }],
};
const json = JSON.stringify(value);
function reply(body = json, status = 200, redirect = false, path = url, type = "application/json") {
  const response = new Response(body, { status, headers: { "content-type": type } });
  Object.defineProperties(response, { url: { value: path }, redirected: { value: redirect } });
  return response;
}
globalThis.location = new URL("/ui/", url);
async function exercise(factory, run) {
  let calls = 0;
  const original = () => {
    calls++;
    return factory();
  };
  globalThis.window = { fetch: original };
  const probe = observeSessionReply(url);
  try {
    await run(probe);
    return calls;
  } finally {
    probe.restore();
    assert.equal(window.fetch, original);
    delete globalThis.window;
  }
}
const missing = (probe) =>
  assert.rejects(probe.read(), /^Error: Missing or invalid session reply$/);
try {
  const response = reply();
  const result = Promise.resolve(response);
  assert.equal(
    await exercise(
      () => result,
      async (probe) => {
        const pending = window.fetch("/api/v1/session");
        assert.equal(pending, result);
        assert.equal(await pending, response);
        assert.deepEqual(await response.json(), value);
        assert.equal(response.bodyUsed, true);
        assert.equal(await probe.read(), value.actor);
      },
    ),
    1,
  );
  assert.equal(
    await exercise(
      () => Promise.resolve(reply()),
      async (probe) => {
        await window.fetch("/api/v1/other");
        await missing(probe);
        await window.fetch(new Request(url));
        assert.equal(await probe.read(), value.actor);
        await window.fetch(url);
        await missing(probe);
      },
    ),
    3,
  );
  for (const create of [
    () => reply("", 200),
    () => reply("{}", 200),
    () => reply(json, 503),
    () => reply(json, 200, true),
    () => reply(json, 200, false, url + "/other"),
    () => reply(json, 200, false, url, "text/plain"),
    () => reply(JSON.stringify({ ...value, actor: "invalid" })),
    () => reply(JSON.stringify({ ...value, roles: null })),
    () => reply(JSON.stringify({ ...value, scopes: null })),
    () => reply(JSON.stringify({ ...value, format: "invalid" })),
    () => reply(new Uint8Array([0xfe, 0xff])),
    () =>
      reply(
        new ReadableStream({
          start(controller) {
            controller.error(new Error("interrupted"));
          },
        }),
      ),
  ]) {
    assert.equal(
      await exercise(
        () => Promise.resolve(create()),
        async (probe) => {
          const actual = await window.fetch(url);
          await actual.arrayBuffer().catch(() => {});
          await missing(probe);
        },
      ),
      1,
    );
  }
  assert.equal(
    await exercise(
      () => Promise.reject(new Error("offline")),
      async (probe) => {
        await assert.rejects(window.fetch(url), /offline/);
        await missing(probe);
      },
    ),
    1,
  );
} finally {
  delete globalThis.location;
}
