import assert from "node:assert/strict";
import { test } from "node:test";
import {
  checkPlan,
  checkPlans,
  checkSteps,
  retentionOptions,
} from "../../internal/management/ui/retention-panel.js";

const id = (n) => n.toString(16).padStart(64, "0");
const scope = { tenant: id(1), domain: id(2) };
const common = { registryRevision: 20, authorization: "NONE" };
const node = id(3);
const peer = id(4);
const operationId = id(5);
const entry = { operationId, node, registeredUnix: 100, registrationRevision: 10 };
const preview = {
  format: "outpost-maintenance-permit-2",
  domain: scope.domain,
  repository: id(6),
  epoch: 1,
  revision: 3,
  operation: operationId,
  retire: [id(7), id(8)],
  window: { node, startUnix: 120, expiresUnix: 220 },
};
const plan = {
  format: "outpost-retention-plan-1",
  tenant: scope.tenant,
  actor: id(9),
  registeredUnix: entry.registeredUnix,
  registrationRevision: entry.registrationRevision,
  request: { format: "outpost-retention-plan-request-1", preview, holdCommands: [id(11), id(12)] },
};
const status = {
  format: "outpost-retention-plan-status-1",
  ...common,
  state: "WINDOW_EXPIRED",
  closeRequired: true,
  plan,
};
const step = (n) => ({
  node: peer,
  kind: "retention",
  receipt: {
    format: "outpost-retention-step-1",
    planOperationId: operationId,
    operationId: id(n),
    actor: id(9),
    requestDigest: id(1000 + n),
    stagedUnix: 110,
    stagingRevision: n,
  },
});
const steps = {
  format: "outpost-retention-step-index-1",
  ...scope,
  ...common,
  planOperationId: operationId,
  steps: [step(11), step(12)],
};
const invalid = (run) => assert.throws(run, { message: "INVALID" });
const read = (s, data = steps) => checkPlan(s, data, scope, entry, common.registryRevision);

test("plan index binds scope and bounds unique, newest-first registrations", () => {
  const plans = Array.from({ length: 128 }, (_, i) => ({
    ...entry,
    operationId: id(i + 100),
    registrationRevision: 129 - i,
  }));
  const index = {
    format: "outpost-retention-plan-index-1",
    ...scope,
    ...common,
    registryRevision: 129,
    plans,
  };
  assert.deepEqual(checkPlans(index, scope), index);
  for (const patch of [
    { tenant: peer },
    { domain: peer },
    { authorization: "GRANTED" },
    { plans: plans.toReversed() },
    { plans: [...plans, { ...entry, registrationRevision: 1 }] },
    { plans: [entry, entry] },
    { plans: [{ ...entry, node: "invalid" }] },
    { plans: [{ ...entry, registrationRevision: 130 }] },
    { plans: [{ ...entry, registeredUnix: 2 ** 40 + 1 }] },
  ])
    invalid(() => checkPlans({ ...index, ...patch }, scope));
});

test("receipts keep staging order, exact plan, unique operations and command kind", () => {
  const verify = (rows) => checkSteps({ ...steps, steps: rows }, scope, entry, 20);
  const maintenance = { kind: "maintenance", node, receipt: { ...step(13).receipt, operationId } };
  verify([...steps.steps, maintenance]);
  const full = {
    ...steps,
    registryRevision: 139,
    steps: Array.from({ length: 128 }, (_, i) => step(i + 11)),
  };
  checkSteps(full, scope, entry, 20);
  invalid(() => checkSteps({ ...full, steps: [...full.steps, step(139)] }, scope, entry, 20));
  for (const rows of [
    steps.steps.toReversed(),
    [step(11), { ...step(12), receipt: { ...step(12).receipt, operationId: id(11) } }],
    [step(12), { ...step(13), receipt: { ...step(13).receipt, stagingRevision: 12 } }],
    [step(10)],
    [step(21)],
    [{ ...maintenance, node: peer }],
    [{ ...maintenance, kind: "retention" }],
  ])
    invalid(() => verify(rows));
  for (const patch of [
    { planOperationId: peer },
    { requestDigest: "invalid" },
    { actor: "" },
    { stagedUnix: 99 },
    { stagingRevision: 11.5 },
  ])
    invalid(() => verify([{ ...step(11), receipt: { ...step(11).receipt, ...patch } }]));
});

test("a newer consistent status, draft and step list supersede the index revision", () => {
  const newer = { ...steps, registryRevision: 21 };
  const draft = {
    ...common,
    format: "outpost-retention-draft-1",
    registryRevision: 21,
    state: "INSUFFICIENT_EVIDENCE",
    minimumCopies: 1,
    evaluatedUnix: 121,
    targetConfigurationRevision: 7,
    missingGenerations: preview.retire,
    sources: [],
  };
  const waiting = {
    ...status,
    registryRevision: 21,
    state: "WAITING_FOR_HOLDS",
    closeRequired: false,
    draft,
  };
  assert.deepEqual(read(waiting, newer), { status: waiting, steps: newer });
  invalid(() => read(waiting));
  invalid(() => read(status, newer));
  invalid(() => read({ ...waiting, draft: { ...draft, registryRevision: 20 } }, newer));
  invalid(() => read({ ...status, registryRevision: 19 }, { ...steps, registryRevision: 19 }));
});

test("the plan keeps its original target, window, sorted generations and distinct hold IDs", () => {
  assert.deepEqual(read(status), { status, steps });
  for (const edit of [
    (s) => (s.plan.tenant = peer),
    (s) => s.plan.registrationRevision++,
    (s) => (s.plan.request.holdCommands = [operationId]),
    (s) => (s.plan.request.holdCommands = [id(11), id(11)]),
    (s) => (s.plan.request.preview.window.node = peer),
    (s) => (s.plan.request.preview.window.expiresUnix = preview.window.startUnix + 86401),
    (s) => s.plan.request.preview.retire.reverse(),
    (s) => (s.plan.request.preview.retire = Array.from({ length: 65 }, (_, i) => id(i))),
  ]) {
    const changed = structuredClone(status);
    edit(changed);
    invalid(() => read(changed));
  }
});

const proof = (node) => ({
  commandOperationId: id(23),
  node,
  digest: id(24),
  observedUnix: 221,
  proof: "e30=",
});

test("closure pending or expiry still requires closure and cannot show a proof", () => {
  for (const state of ["WINDOW_EXPIRED", "CLOSURE_PENDING"]) {
    const pending = { ...status, state };
    read(pending);
    invalid(() => read({ ...pending, closeRequired: false }));
    invalid(() => read({ ...pending, closure: proof(node) }));
  }
});

test("settlement requires closure and the release of every tracked hold", () => {
  const closed = {
    ...status,
    state: "CLOSED_AWAITING_RELEASES",
    closeRequired: false,
    closure: proof(node),
  };
  const held = { node: peer, holdDigest: id(25), state: "HOLD_UNCONFIRMED" };
  const released = { node: peer, holdDigest: id(26), state: "RELEASED", release: proof(peer) };
  const settled = { ...closed, state: "SETTLED" };
  read({ ...closed, holds: [held, released] });
  read({ ...settled, holds: [released] });
  read(settled);
  invalid(() => read({ ...closed, holds: [held, held] }));
  invalid(() => read({ ...closed, holds: [released] }));
  invalid(() => read({ ...settled, holds: [held] }));
  invalid(() => read({ ...settled, closure: proof(peer) }));
  invalid(() => read({ ...settled, holds: [{ ...released, release: proof(node) }] }));
});

const waiting = {
  ...status,
  state: "WAITING_FOR_HOLDS",
  closeRequired: false,
  draft: {
    ...common,
    format: "outpost-retention-draft-1",
    state: "INSUFFICIENT_EVIDENCE",
    minimumCopies: 1,
    evaluatedUnix: 111,
    targetConfigurationRevision: 7,
    missingGenerations: preview.retire,
    sources: [],
  },
};
const ready = {
  ...waiting,
  state: "READY_TO_SIGN",
  draft: {
    ...waiting.draft,
    state: "READY_TO_SIGN",
    missingGenerations: [],
    permit: { ...preview, format: "outpost-maintenance-permit-3" },
  },
};
const cap = (kind, expiresUnix) => ({ authority: "e30=", kinds: [kind], expiresUnix });
function options(s, selected, { now = 115, rows = [], policy = {} } = {}) {
  const pair = read(s, { ...steps, steps: rows, registryRevision: s.registryRevision });
  const selection = { ...scope, node: selected };
  const current = {
    ...selection,
    format: "outpost-management-domain-policy-1",
    configurationState: "ACTIVE",
    transferState: "ACTIVE",
    configurationRevision: 7,
    configurationDigest: id(27),
    repository: preview.repository,
    writerEpoch: preview.epoch,
    placement: { domain: scope.domain, holders: [node, peer], allowedClasses: ["trusted"] },
    nodes: [node, peer].map((id) => ({ id, class: "trusted" })),
    expiresUnix: 840,
    offlineUntilUnix: 720,
    capabilities: [cap("retention", 540), cap("maintenance", 360)],
    ...policy,
  };
  return retentionOptions(pair.status, pair.steps, current, selection, now);
}
const option = (action, ref, limit = 540, earliest = 0) => ({
  key: action + ":" + ref,
  action,
  ref,
  limit,
  earliest,
});
const close = option("CLOSE", operationId);

test("HOLD uses unused command IDs across all peers and stops at window expiry", () => {
  const holds = plan.request.holdCommands.map((ref) => option("HOLD", ref));
  assert.deepEqual(options(waiting, peer), holds);
  assert.deepEqual(options(waiting, node), [close]);
  assert.deepEqual(options(waiting, peer, { rows: [{ ...step(11), node: id(28) }] }), [holds[1]]);
  assert.deepEqual(options(waiting, peer, { rows: steps.steps }), []);
  assert.deepEqual(options(waiting, peer, { now: preview.window.expiresUnix }), []);
  assert.deepEqual(options(ready, peer), []);
});

test("RETIRE requires the target revision, an unused operation and a reachable window", () => {
  const retire = option("RETIRE", operationId, 360, preview.window.startUnix);
  const staged = { node, kind: "maintenance", receipt: { ...step(13).receipt, operationId } };
  assert.deepEqual(options(ready, node), [retire, close]);
  assert.deepEqual(options(ready, node, { rows: [...steps.steps, staged] }), [close]);
  assert.deepEqual(options(ready, node, { policy: { configurationRevision: 8 } }), [close]);
  assert.deepEqual(options(ready, node, { now: preview.window.expiresUnix }), [close]);
  const policy = { capabilities: [cap("maintenance", preview.window.startUnix)] };
  assert.deepEqual(options(ready, node, { policy }), []);
  assert.deepEqual(options(ready, node, { policy: { capabilities: [cap("maintenance", 360)] } }), [
    retire,
  ]);
});

test("selection requires the current node, policy scope and a live grant of the right kind", () => {
  for (const policy of [
    { tenant: peer },
    { domain: peer },
    { node },
    { writerEpoch: 2 },
    { repository: peer },
    { configurationRevision: 0 },
    { configurationState: "INACTIVE" },
    { transferState: "INACTIVE" },
    { nodes: [{ id: peer, class: "untrusted" }] },
    {
      nodes: [
        { id: peer, class: "trusted" },
        { id: peer, class: "trusted" },
      ],
    },
    { placement: { domain: scope.domain, holders: [node], allowedClasses: ["trusted"] } },
    { placement: { domain: scope.domain, holders: [peer], allowedClasses: ["untrusted"] } },
    { expiresUnix: 115 },
    { offlineUntilUnix: 115 },
    { capabilities: [] },
    { capabilities: [cap("maintenance", 540), cap("retention", 115)] },
  ])
    assert.deepEqual(options(waiting, peer, { policy }), []);
});

test("the deadline must allow a whole minute after the current time and action start", () => {
  const available = (kind, end) => ({ capabilities: [cap(kind, end)] });
  assert.deepEqual(options(waiting, peer, { policy: available("retention", 119) }), []);
  assert.equal(options(waiting, peer, { policy: available("retention", 120) }).length, 2);
  assert.deepEqual(options(ready, node, { policy: available("maintenance", 179) }), []);
  assert.deepEqual(options(ready, node, { policy: available("maintenance", 180) }), [
    option("RETIRE", operationId, 180, 120),
  ]);
});

test("a previous staging receipt is not evidence that the target has closed", () => {
  const rows = [{ ...step(16), node }];
  assert.deepEqual(options(status, node, { rows, now: 240 }), [close]);
  assert.deepEqual(options({ ...status, state: "CLOSURE_PENDING" }, node, { rows, now: 240 }), [
    close,
  ]);
});

test("the command deadline respects the capability, domain, node and one-day ceiling", () => {
  const limits = (policy) => options(waiting, peer, { policy }).map((o) => o.limit);
  assert.deepEqual(
    limits({ capabilities: [cap("retention", 240), cap("retention", 420)] }),
    [420, 420],
  );
  assert.deepEqual(limits({ offlineUntilUnix: 300 }), [300, 300]);
  assert.deepEqual(limits({ expiresUnix: 240 }), [240, 240]);
  const long = {
    expiresUnix: 100000,
    offlineUntilUnix: 99000,
    capabilities: [cap("retention", 96000)],
  };
  assert.deepEqual(limits(long), [115 + 86400, 115 + 86400]);
});

test("only confirmed closure enables RELEASE, keyed by each outstanding local hold digest", () => {
  const held = { node: peer, holdDigest: id(29), state: "HELD" };
  const unconfirmed = { ...held, holdDigest: id(30), state: "HOLD_UNCONFIRMED" };
  const released = { ...held, holdDigest: id(31), state: "RELEASED", release: proof(peer) };
  const closed = {
    ...status,
    state: "CLOSED_AWAITING_RELEASES",
    closeRequired: false,
    closure: proof(node),
    holds: [held, unconfirmed, released, { ...held, node: id(33), holdDigest: id(32) }],
  };
  const after = { now: 240 };
  assert.deepEqual(options(status, node, after), [close]);
  assert.deepEqual(options(status, peer, after), []);
  assert.deepEqual(options({ ...status, state: "CLOSURE_PENDING" }, peer, after), []);
  assert.deepEqual(options(closed, peer, after), [
    option("RELEASE", held.holdDigest),
    option("RELEASE", unconfirmed.holdDigest),
  ]);
  assert.deepEqual(options(closed, node, after), []);
  assert.deepEqual(options({ ...closed, state: "SETTLED", holds: [released] }, peer, after), []);
});

test("conflicted, policy-blocked or full plans cannot offer a new action", () => {
  for (const state of ["COMMAND_CONFLICT", "POLICY_BLOCKED"]) {
    for (const selected of [node, peer])
      assert.deepEqual(options({ ...status, state, closeRequired: false }, selected), []);
  }
  const full = { ...status, registryRevision: 138 };
  const rows = Array.from({ length: 128 }, (_, i) => step(i + 11));
  assert.deepEqual(options(full, node, { now: 240, rows }), []);
});
