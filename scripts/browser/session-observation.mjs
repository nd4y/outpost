// Playwright runs this function in the fixture page. Attach the clone
// before application code starts consuming the same response. Never replay
// the request or send the session body back to the test process.
export function observeSessionReply(expected) {
  const original = window.fetch;
  let requests = 0;
  let observed;
  window.fetch = function (input, init) {
    const result = original.call(this, input, init);
    const url = input instanceof Request ? input.url : new URL(input, location.href).href;
    if (url === expected && ++requests === 1) {
      observed = result
        .then(async (reply) => {
          if (
            reply.url !== expected ||
            reply.redirected ||
            reply.status !== 200 ||
            reply.headers.get("content-type") !== "application/json"
          )
            return null;
          const body = await reply.clone().arrayBuffer();
          if (!body.byteLength || body.byteLength > 12 * 1024 * 1024) return null;
          const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
          if (
            value?.format !== "outpost-management-session-1" ||
            typeof value.actor !== "string" ||
            !/^[0-9a-f]{64}$/.test(value.actor) ||
            !Array.isArray(value.roles) ||
            !Array.isArray(value.scopes)
          )
            return null;
          return value.actor;
        })
        .catch(() => null);
    }
    return result;
  };
  return {
    restore() {
      window.fetch = original;
    },
    async read() {
      const actor = await observed;
      if (requests !== 1 || !actor) throw new Error("Missing or invalid session reply");
      return actor;
    },
  };
}
