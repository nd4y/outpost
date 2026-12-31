import assert from "node:assert/strict";
import { test } from "node:test";
import { checkPlan, checkPlans, checkSteps } from "../../internal/management/ui/retention-panel.js";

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
