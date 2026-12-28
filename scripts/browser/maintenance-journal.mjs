import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

const id = () => randomBytes(32).toString("hex");
const jsonDigest = (value) => createHash("sha256").update(JSON.stringify(value)).digest("hex");

// Independent of the browser implementation. Match the Go command.Request
// field order for pause and maintenance, including the original expiry.
function commandDigest(actor, node, body) {
  return jsonDigest({
    Actor: actor,
    Node: node,
    Request: {
      operationId: body.operationId,
      reason: body.reason,
      tenant: body.tenant,
      domain: body.domain,
      kind: body.kind,
      expectedConfigurationRevision: body.expectedConfigurationRevision,
      authority: body.authority,
      maintenancePermit: body.maintenancePermit,
      expiresUnix: body.expiresUnix,
    },
  });
}

// Hold the actor's Web Lock until both tabs have called the real admit() with
// revision zero. Either tab can win. Only the winning ordinal leaves each tab.
async function race(page, other, actor, drafts) {
  const gate = await page.evaluateHandle(async (actor) => {
    const { OperationJournal } = await import("/ui/journal.js");
    const journal = new OperationJournal(actor, () => {});
    const ready = Promise.withResolvers();
    const release = Promise.withResolvers();
    const held = navigator.locks.request(journal.key, { ifAvailable: true }, (lock) => {
      if (!lock) throw new Error("journal already in use");
      ready.resolve();
      return release.promise;
    });
    await Promise.race([ready.promise, held]);
    return () => {
      release.resolve();
      return held;
    };
  }, actor);
  let attempts;
  try {
    attempts = await Promise.all(
      [page, other].map((tab, index) =>
        tab.evaluateHandle(
          async ({ actor, draft }) => {
            const { OperationJournal } = await import("/ui/journal.js");
            const journal = new OperationJournal(actor, () => {});
            const { revision, records } = journal.snapshot();
            if (revision !== 0 || records.length) throw new Error("expected an empty journal");
            return { pending: journal.admit({ ...draft, journalRevision: revision }) };
          },
          { actor, draft: drafts[index] },
        ),
      ),
    );
  } finally {
    await gate.evaluate((release) => release());
    await gate.dispose();
  }
  const bodies = drafts.map((draft) => JSON.stringify(draft.body));
  try {
    const [first, second] = await Promise.all(
      attempts.map((handle) =>
        handle.evaluate(async ({ pending }, bodies) => {
          const record = await pending;
          return record.saved ? bodies.indexOf(JSON.stringify(record.body)) : -1;
        }, bodies),
      ),
    );
    assert(first >= 0 && first === second);
    return drafts[first];
  } finally {
    await Promise.all(attempts.map((handle) => handle.dispose()));
  }
}

export async function checkMaintenanceJournal(page, meta) {
  const { tenant, node, domain, pendingCommand, maintenanceOperation: operation } = meta;
  const permit = JSON.parse(meta.maintenancePermit);
  assert(permit.operation === operation && permit.domain === domain && permit.window.node === node);
  const signature = Buffer.from(permit.signature, "base64");
  assert.equal(signature.length, 64);
  signature[0] ^= 1;
  const changed = meta.maintenancePermit.replace(permit.signature, signature.toString("base64"));
  assert(changed !== meta.maintenancePermit);
  const fields = {
    reason: "OWNER_MAINTENANCE",
    tenant,
    domain,
    kind: "maintenance",
    expectedConfigurationRevision: pendingCommand.expectedConfigurationRevision,
    maintenancePermit: Buffer.from(meta.maintenancePermit).toString("base64"),
  };
  const actor = id();
  const draft = {
    tenant,
    node,
    domain,
    operation,
    type: "command",
    fingerprint: jsonDigest({ node, ...fields }),
    body: {
      ...fields,
      operationId: operation,
      authority: pendingCommand.authority,
      expiresUnix: pendingCommand.expiresUnix,
    },
  };
  const later = structuredClone(draft);
  later.body.expiresUnix--;
  const keys = await page.evaluate(async (actor) => {
    const { OperationJournal } = await import("/ui/journal.js");
    const { key, legacy } = new OperationJournal(actor, () => {});
    if (localStorage.getItem(key) !== null || sessionStorage.getItem(legacy) !== null)
      throw new Error("journal already exists");
    return { key, legacy };
  }, actor);
  const other = await page.context().newPage();
  try {
    // Same origin, without starting another application session or touching its journal.
    await other.goto(meta.url + "/ui/journal.js");
    const winner = await race(page, other, actor, [draft, later]);
    const spare = id();
    const digests = {
      winner: commandDigest(actor, node, winner.body),
      loser: commandDigest(actor, node, winner === draft ? later.body : draft.body),
      legacy: commandDigest(actor, node, { ...winner.body, operationId: spare }),
      pause: commandDigest(actor, node, pendingCommand),
    };
    assert.equal(new Set(Object.values(digests)).size, 4);
    const abandon = {
      operationId: id(),
      targetRequestDigest: digests.legacy,
      reason: "ABANDON_UNPUBLISHED",
    };
    const resolveDigest = jsonDigest({
      Actor: actor,
      Tenant: tenant,
      Target: spare,
      Request: abandon,
    });
    await page.evaluate(
      async ({
        actor,
        winner,
        changedPermit,
        spare,
        pendingCommand,
        pauseFingerprint,
        digests,
        abandon,
        resolveDigest,
      }) => {
        const { OperationJournal, terminal } = await import("/ui/journal.js");
        const journal = new OperationJournal(actor, () => {});
        const { operation, body } = winner;
        const saved = () => localStorage.getItem(journal.key);
        const admit = (candidate) =>
          journal.admit({ ...candidate, journalRevision: journal.snapshot().revision });
        const reject = async (action, reason = "CONFLICT") => {
          const before = saved();
          try {
            await action();
          } catch (error) {
            if (error.message === reason && saved() === before) return;
          }
          throw new Error("unexpected journal admission or mutation");
        };
        const state = await journal.open();
        const [record] = state.records;
        if (
          state.revision !== 1 ||
          state.records.length !== 1 ||
          record.operation !== operation ||
          record.fingerprint !== winner.fingerprint ||
          JSON.stringify(record.body) !== JSON.stringify(body)
        )
          throw new Error("journal did not retain the winning request");
        const receipt = (operationId, state, requestDigest) => ({
          format: "outpost-management-receipt-1",
          operationId,
          state,
          requestDigest,
        });
        // A genuine digest for the other tab's expiry is invalid for this request.
        await reject(() =>
          journal.receipt(operation, receipt(operation, "ADMITTED", digests.loser)),
        );
        await journal.receipt(operation, receipt(operation, "ADMITTED", digests.winner));
        const retry = await admit({ ...winner, body: { ...body, authority: btoa("renewed") } });
        if (
          terminal(retry) ||
          retry.receipt?.state !== "ADMITTED" ||
          retry.receipt.requestDigest !== digests.winner ||
          JSON.stringify(retry.body) !== JSON.stringify(body)
        )
          throw new Error("pending retry changed the original bytes");
        // Keep the original fingerprint when changing individual signed fields.
        for (const change of [
          { tenant: spare, body: { ...body, tenant: spare } },
          { domain: spare, body: { ...body, domain: spare } },
          { node: spare },
          { fingerprint: spare },
          { body: { ...body, maintenancePermit: changedPermit } },
          {
            body: {
              ...body,
              expectedConfigurationRevision: body.expectedConfigurationRevision + 1,
            },
          },
          { body: { ...body, kind: "pause" } },
          { body: { ...body, operationId: spare } },
        ])
          await reject(() => admit({ ...winner, ...change }));

        const pause = await admit({
          type: "command",
          tenant: winner.tenant,
          node: winner.node,
          domain: winner.domain,
          operation: pendingCommand.operationId,
          fingerprint: pauseFingerprint,
          body: pendingCommand,
        });
        const resolution = {
          operationId: operation,
          targetRequestDigest: digests.pause,
          reason: "ABANDON_UNPUBLISHED",
        };
        await reject(() => journal.prepareResolution(pause.operation, resolution));
        await reject(() =>
          journal.prepareResolution(operation, { ...abandon, targetRequestDigest: digests.loser }),
        );
        await reject(() =>
          journal.receipt(operation, receipt(operation, "COMPLETE", digests.loser)),
        );
        await journal.receipt(operation, receipt(operation, "COMPLETE", digests.winner));
        await reject(() => admit(winner), "PERMIT_USED");
        await reject(() => admit(retry), "PERMIT_USED");
        await journal.remove(operation);
        await reject(() => admit(retry));

        // A pre-upgrade tab could assign a random ID to this same permit.
        const legacy = { ...winner, operation: spare, body: { ...body, operationId: spare } };
        for (const invalid of [
          { receipt: receipt(spare, "ADMITTED", digests.winner) },
          { resolution: { body: { ...abandon, targetRequestDigest: digests.winner } } },
          {
            resolution: {
              body: abandon,
              receipt: receipt(abandon.operationId, "COMPLETE", digests.legacy),
            },
          },
        ]) {
          const raw = JSON.stringify([{ ...legacy, ...invalid }]);
          sessionStorage.setItem(journal.legacy, raw);
          await reject(() => journal.open());
          if (sessionStorage.getItem(journal.legacy) !== raw)
            throw new Error("failed migration changed the legacy journal");
        }
        sessionStorage.setItem(journal.legacy, JSON.stringify([legacy]));
        await journal.open();
        await reject(() => admit(winner));
        // No original receipt is available yet. Check the target against the
        // legacy request itself, then bind the separate resolution receipt.
        await reject(() =>
          journal.prepareResolution(spare, { ...abandon, targetRequestDigest: digests.winner }),
        );
        await journal.prepareResolution(spare, abandon);
        await reject(() =>
          journal.resolved(spare, receipt(abandon.operationId, "COMPLETE", digests.legacy)),
        );
        await journal.resolved(spare, receipt(abandon.operationId, "COMPLETE", resolveDigest));
        await reject(() => journal.receipt(spare, receipt(spare, "ABANDONED", resolveDigest)));
        await journal.receipt(spare, receipt(spare, "ABANDONED", digests.legacy));
        const closed = journal.snapshot().records.find((r) => r.operation === spare);
        if (
          !terminal(closed) ||
          closed.receipt.state !== "ABANDONED" ||
          closed.receipt.requestDigest !== digests.legacy ||
          closed.resolution?.body.targetRequestDigest !== digests.legacy ||
          closed.resolution.receipt?.requestDigest !== resolveDigest
        )
          throw new Error("journal did not preserve the separate resolution and command receipts");
        await journal.remove(spare);
        await journal.prepareResolution(pause.operation, resolution);
        await reject(() => admit(winner));
      },
      {
        actor,
        winner,
        changedPermit: Buffer.from(changed).toString("base64"),
        spare,
        pendingCommand,
        pauseFingerprint: jsonDigest({ node, ...pendingCommand }),
        digests,
        abandon,
        resolveDigest,
      },
    );
  } finally {
    await other.close();
    await page.evaluate(({ key, legacy }) => {
      localStorage.removeItem(key);
      sessionStorage.removeItem(legacy);
    }, keys);
  }
}
