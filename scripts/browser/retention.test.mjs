import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  encodeRetentionInput,
  matchesRetentionReceipt,
  matchesRetentionRelease,
  readRetentionStep,
} from "../../internal/management/ui/retention.js";

// Only synthetic shapes. These keys and signatures do not grant any authority.
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const key = (n) => Buffer.alloc(32, n).toString("base64");
const identity = (n) =>
  hash(Buffer.from("302a300506032b6570032100" + Buffer.alloc(32, n).toString("hex"), "hex"));
const signature = Buffer.alloc(64, 1).toString("base64");
const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64");
const unpack = (text) => JSON.parse(Buffer.from(text, "base64"));
const now = 1800000000;
const actor = hash("owner");
const tenant = hash("tenant");
const scope = { domain: hash("domain"), repository: hash("repository"), epoch: 5 };
const target = identity(1);
const peer = identity(2);
const operation = hash("plan");
const generation = hash("generation");
const holdCommand = hash("hold command");
const retirement = { node: target, operationId: operation };
const preview = {
  format: "outpost-maintenance-permit-2",
  ...scope,
  revision: 15,
  operation,
  retire: [generation],
  window: { node: target, startUnix: now + 100, expiresUnix: now + 300 },
};
const plan = {
  format: "outpost-retention-plan-1",
  tenant,
  actor: hash("registering owner"),
  registeredUnix: now - 60,
  registrationRevision: 10,
  request: { format: "outpost-retention-plan-request-1", preview, holdCommands: [holdCommand] },
};
const grant = {
  format: "outpost-retention-protection-1",
  node: peer,
  ...scope,
  operationId: hash("pin"),
  generation,
};
const windowFields = { notBefore: now + 1, expiresUnix: now + 600, signature };
const hold = { ...grant, action: "HOLD", retirement, ...windowFields };
const holdDigest = hash(JSON.stringify(hold));

function proof(held) {
  return {
    format: "outpost-retention-protection-receipt-1",
    node: held ? peer : target,
    nodeKey: key(held ? 2 : 1),
    ...scope,
    operationId: held ? grant.operationId : operation,
    generation: held ? generation : "",
    state: held ? "HELD" : "CLOSED",
    grantDigest: held ? holdDigest : hash("close grant"),
    holdDigest: held ? holdDigest : "",
    ...(held ? { retirement } : {}),
    revision: 6,
    observedUnix: now,
    signature,
  };
}

function document(action) {
  if (action === "HOLD") return structuredClone(hold);
  if (action === "RELEASE") {
    return {
      ...grant,
      action,
      holdDigest,
      retirement,
      closure: proof(false),
      pendingHold: encode(hold),
      ...windowFields,
    };
  }
  if (action === "CLOSE") {
    return {
      ...grant,
      node: target,
      operationId: operation,
      generation: "",
      action,
      ...windowFields,
    };
  }
  return {
    ...structuredClone(preview),
    format: "outpost-maintenance-permit-3",
    coverage: { minimumCopies: 1, witnesses: [proof(true)] },
    signature,
  };
}

function step(action) {
  const node = ["RETIRE", "CLOSE"].includes(action) ? target : peer;
  const authority = {
    format: "outpost-command-authority-1",
    servicePublicKey: key(3),
    node,
    tenant,
    domain: scope.domain,
    repository: scope.repository,
    writerEpoch: scope.epoch,
    authorityEpoch: 1,
    kinds: ["retention", "maintenance"],
    notBefore: now - 60,
    expiresUnix: now + 86401,
    signature,
  };
  const permit = action === "RETIRE";
  return {
    format: "outpost-retention-step-request-1",
    node,
    command: {
      operationId: permit ? operation : action === "HOLD" ? holdCommand : hash(action),
      reason: "OWNER_MAINTENANCE",
      tenant,
      domain: scope.domain,
      kind: permit ? "maintenance" : "retention",
      expectedConfigurationRevision: 27,
      authority: encode(authority),
      [permit ? "maintenancePermit" : "retentionGrant"]: encode(document(action)),
      expiresUnix: now + 900,
    },
  };
}

function read(input, at = now, record = plan, owner = actor) {
  return readRetentionStep(Buffer.from(JSON.stringify(input)), owner, record, at);
}

async function invalid(promise) {
  await assert.rejects(promise, { message: "INVALID" });
}

function changed(action, field, edit) {
  const input = step(action);
  const object = unpack(input.command[field]);
  edit(object);
  input.command[field] = encode(object);
  return input;
}

function selection(action) {
  const { node, command } = step(action);
  const policy = {
    format: "outpost-management-domain-policy-1",
    tenant,
    node,
    domain: scope.domain,
    repository: scope.repository,
    writerEpoch: scope.epoch,
    configurationRevision: 27,
    configurationDigest: hash("policy"),
    configurationState: "ACTIVE",
    expiresUnix: now + 90000,
    offlineUntilUnix: now + 86400,
    transferState: "ACTIVE",
    placement: {
      domain: scope.domain,
      allowedClasses: ["trusted"],
      holders: [peer, target],
      transit: [],
      targets: [],
      edges: [],
      cloudEdges: [],
    },
    nodes: [peer, target].map((id) => ({ id, class: "trusted" })),
    sources: [],
    targets: [],
    capabilities: [
      {
        authority: command.authority,
        kinds: ["maintenance", "retention"],
        expiresUnix: now + 86400,
      },
    ],
  };
  return {
    plan: structuredClone(plan),
    policy,
    operationId: command.operationId,
    action,
    expiresUnix: command.expiresUnix,
    ...(action === "RELEASE"
      ? { holdDigest, closureDigest: hash(JSON.stringify(proof(false))) }
      : {}),
  };
}

test("retention input preserves Go field order and the original selection for all four actions", async () => {
  const reverse = (value) => Object.fromEntries(Object.entries(value).reverse());
  for (const action of ["HOLD", "RETIRE", "CLOSE", "RELEASE"]) {
    const input = selection(action);
    const p = input.plan.request.preview;
    p.window = reverse(p.window);
    input.plan.request.preview = reverse(p);
    input.plan.request = reverse(input.plan.request);
    input.plan = reverse(input.plan);
    const pending = encodeRetentionInput(input, now);
    input.plan.request.holdCommands.length = 0;
    input.policy.capabilities[0].authority = "";
    input.policy.configurationRevision++;
    const bytes = await pending;
    const { node, command } = step(action);
    const expected = {
      format: "outpost-retention-step-input-1",
      plan,
      authority: command.authority,
      expectedConfigurationRevision: 27,
      operationId: command.operationId,
      action,
      expiresUnix: now + 900,
      node,
      ...(action === "RELEASE"
        ? { holdDigest, closureDigest: hash(JSON.stringify(proof(false))) }
        : {}),
    };
    assert.deepEqual(bytes, new TextEncoder().encode(JSON.stringify(expected)));
  }
});

test("retention input binds the recipient, operation and retirement window", async () => {
  for (const action of ["HOLD", "RETIRE", "CLOSE", "RELEASE"]) {
    const input = selection(action);
    const other = selection(input.policy.node === peer ? "CLOSE" : "HOLD");
    await invalid(encodeRetentionInput({ ...input, policy: other.policy }, now));
    const wrong = [operation, holdCommand].filter((value) => value !== input.operationId);
    if (action === "HOLD" || action === "RETIRE") wrong.push(hash("fresh"));
    for (const operationId of [...wrong, "not an ID"]) {
      await invalid(encodeRetentionInput({ ...input, operationId }, now));
    }
    const atEnd = encodeRetentionInput(input, preview.window.expiresUnix);
    if (action === "HOLD" || action === "RETIRE") await invalid(atEnd);
    else await atEnd;
  }
  const retire = selection("RETIRE");
  retire.expiresUnix = preview.window.startUnix;
  await invalid(encodeRetentionInput(retire, now));
  retire.expiresUnix++;
  await encodeRetentionInput(retire, now);
});

test("retention input requires an active trusted holder and matching domain policy", async () => {
  const { placement } = selection("HOLD").policy;
  for (const patch of [
    { format: "other" },
    { tenant: actor },
    { domain: peer },
    { repository: actor },
    { writerEpoch: scope.epoch + 1 },
    { configurationRevision: 0 },
    { configurationRevision: 2 ** 53 },
    { configurationDigest: "" },
    { configurationState: "INACTIVE" },
    { transferState: "INACTIVE" },
    { expiresUnix: now + 899 },
    { offlineUntilUnix: now + 899 },
    { offlineUntilUnix: now + 90001 },
    { nodes: [{ id: peer, class: "untrusted" }] },
    { placement: { ...placement, domain: actor } },
    { placement: { ...placement, holders: [target] } },
    { placement: { ...placement, allowedClasses: ["untrusted"] } },
    { capabilities: [] },
  ]) {
    const input = selection("HOLD");
    Object.assign(input.policy, patch);
    await invalid(encodeRetentionInput(input, now));
  }
  const input = selection("CLOSE");
  input.policy.offlineUntilUnix = input.policy.capabilities[0].expiresUnix = now + 86401;
  for (const expiresUnix of [now, now + 0.1, now + 86401, String(now + 60)]) {
    await invalid(encodeRetentionInput({ ...input, expiresUnix }, now));
  }
  await invalid(encodeRetentionInput(input, now + 0.5));
  await encodeRetentionInput({ ...input, expiresUnix: now + 86400 }, now);
});

test("retention input uses the first matching capability and checks its signed scope", async () => {
  for (const action of ["HOLD", "RETIRE"]) {
    const input = selection(action);
    const cap = input.policy.capabilities[0];
    const other = action === "HOLD" ? "maintenance" : "retention";
    const original = unpack(cap.authority);
    const alternate = encode({ ...original, authorityEpoch: 2 });
    input.policy.capabilities = [
      { ...cap, authority: alternate, kinds: [other] },
      { ...cap, authority: alternate, expiresUnix: input.expiresUnix - 1 },
      { ...cap, expiresUnix: input.expiresUnix },
      { ...cap, authority: alternate },
    ];
    const result = await encodeRetentionInput(input, now);
    assert.equal(JSON.parse(new TextDecoder().decode(result)).authority, cap.authority);
    for (const patch of [
      { kinds: [other] },
      { node: actor },
      { writerEpoch: scope.epoch + 1 },
      { notBefore: now + 1 },
      { expiresUnix: input.expiresUnix - 1 },
      { signature: "" },
      { privateKey: "unexpected" },
    ]) {
      input.policy.capabilities = [{ ...cap, authority: encode({ ...original, ...patch }) }];
      await invalid(encodeRetentionInput(input, now));
    }
    input.policy.capabilities = [{ ...cap, kinds: [other] }];
    await invalid(encodeRetentionInput(input, now));
    input.policy.capabilities = [{ ...cap, expiresUnix: input.expiresUnix - 1 }];
    await invalid(encodeRetentionInput(input, now));
  }
});

test("retention input rejects unknown fields, ambiguous plans and misplaced evidence", async () => {
  for (const field of ["holdDigest", "closureDigest"]) {
    const release = selection("RELEASE");
    delete release[field];
    await invalid(encodeRetentionInput(release, now));
    await invalid(encodeRetentionInput({ ...release, [field]: "bad" }, now));
    for (const action of ["HOLD", "RETIRE", "CLOSE"]) {
      await invalid(encodeRetentionInput({ ...selection(action), [field]: holdDigest }, now));
    }
  }
  for (const edit of [
    (s) => (s.node = peer),
    (s) => (s.action = "UNKNOWN"),
    (s) => (s.plan.registeredUnix = now + 1),
    (s) => (s.plan.registrationRevision = 2 ** 53),
    (s) => (s.plan.privateKey = "unexpected"),
    (s) => (s.plan.request.extra = true),
    (s) => s.plan.request.holdCommands.push(holdCommand),
    (s) => (s.plan.request.preview.signature = signature),
    (s) => (s.plan.request.preview.window.extra = true),
    (s) => (s.policy.capabilities[0].privateKey = "unexpected"),
  ]) {
    const input = selection("HOLD");
    edit(input);
    await invalid(encodeRetentionInput(input, now));
  }
});

test("all four actions hash the exact Go command wrapper and preserve the original input", async () => {
  for (const action of ["HOLD", "CLOSE", "RELEASE", "RETIRE"]) {
    const input = step(action);
    const raw = Buffer.from(JSON.stringify(input) + "\n");
    const pending = readRetentionStep(raw, actor, plan, now);
    raw.fill(0);
    const reviewed = await pending;
    const c = input.command;
    const key = action === "RETIRE" ? "maintenancePermit" : "retentionGrant";
    const wire =
      `{"Actor":"${actor}","Node":"${input.node}","Request":{"operationId":"${c.operationId}",` +
      `"reason":"OWNER_MAINTENANCE","tenant":"${tenant}","domain":"${scope.domain}",` +
      `"kind":"${c.kind}","expectedConfigurationRevision":27,"authority":"${c.authority}",` +
      `"${key}":"${c[key]}","expiresUnix":${now + 900}}}`;
    assert.deepEqual(reviewed, {
      input,
      fileDigest: hash(JSON.stringify(input) + "\n"),
      requestDigest: hash(wire),
      action,
      ...(["HOLD", "RELEASE"].includes(action) ? { generation } : {}),
      ...(action === "RELEASE"
        ? { holdDigest, closureDigest: hash(JSON.stringify(proof(false))) }
        : {}),
    });
    const compact = await read(input);
    assert.equal(compact.requestDigest, reviewed.requestDigest);
    assert.equal(compact.fileDigest, hash(JSON.stringify(input)));
    assert.notEqual(compact.fileDigest, reviewed.fileDigest);
    assert.notEqual(
      (await read(input, now, plan, plan.actor)).requestDigest,
      reviewed.requestDigest,
    );
    assert.throws(() => (reviewed.input.command.operationId = operation), TypeError);
  }
});

test("reject ambiguous fields, noncanonical data and oversized input without disclosing it", async () => {
  const input = step("HOLD");
  const raw = JSON.stringify(input);
  const duplicate = raw.replace('{"format":', '{"format":"ignored","format":');
  for (const text of [
    duplicate,
    raw.replace('"node":', '"Node":'),
    raw.replace('"node":', '"extra":1,"node":'),
    raw.replace('"operationId":', '"operationId":null,"operationId":'),
    raw.replace(":27,", ":27.0,"),
    raw.replace(":27,", ":9007199254740992,"),
    JSON.stringify({ node: input.node, format: input.format, command: input.command }),
    " " + raw,
    raw + "\r\n",
    raw + "\n\n",
    "\ufeff" + raw,
    "x".repeat((96 << 10) + 1),
  ]) {
    await invalid(readRetentionStep(Buffer.from(text), actor, plan, now));
  }
  await invalid(readRetentionStep(new Uint8Array([255]), actor, plan, now));
  await invalid(readRetentionStep(raw, actor, plan, now));
  for (const field of ["authority", "retentionGrant"]) {
    const original = input.command[field];
    const nested = Buffer.from(original, "base64").toString();
    for (const bad of [
      original + "\n",
      Buffer.from('{"node":"ignored",' + nested.slice(1)).toString("base64"),
      Buffer.from(nested + "\n").toString("base64"),
      Buffer.alloc(65537).toString("base64"),
    ]) {
      await invalid(read({ ...input, command: { ...input.command, [field]: bad } }));
    }
  }
});

test("command, active authority and plan must agree in the current scope", async () => {
  const input = step("HOLD");
  await invalid(read(input, now, plan, "not-an-id"));
  await invalid(read(input, now + 0.1));
  await invalid(read(input, now, { ...plan, tenant: hash("another tenant") }));
  await invalid(
    read(input, now, { ...plan, request: { ...plan.request, holdCommands: [operation] } }),
  );
  await invalid(read(input, now, { ...plan, request: { ...plan.request, holdCommands: [actor] } }));
  for (const patch of [
    { operationId: grant.operationId },
    { operationId: operation },
    { reason: "OPERATOR_REQUEST" },
    { kind: "maintenance" },
    { expectedConfigurationRevision: 0 },
    { expiresUnix: now },
    { expiresUnix: now + 86401 },
    { generation },
    { maintenancePermit: input.command.retentionGrant },
  ]) {
    await invalid(read({ ...input, command: { ...input.command, ...patch } }));
  }
  for (const patch of [
    { node: target },
    { tenant: peer },
    { domain: peer },
    { repository: actor },
    { servicePublicKey: key(2) },
    { writerEpoch: 6 },
    { authorityEpoch: 0 },
    { kinds: ["maintenance"] },
    { kinds: ["retention", "retention"] },
    { notBefore: now + 1 },
    { expiresUnix: input.command.expiresUnix - 1 },
    { signature: "" },
  ]) {
    await invalid(read(changed("HOLD", "authority", (a) => Object.assign(a, patch))));
  }
});

test("protection commands bind the correct target, hold, closure and optional pending grant", async () => {
  for (const [action, edit] of [
    ["HOLD", (g) => (g.node = target)],
    ["HOLD", (g) => (g.retirement.operationId = actor)],
    ["HOLD", (g) => (g.retirement.node = peer)],
    ["HOLD", (g) => (g.generation = actor)],
    ["HOLD", (g) => (g.signature = key(1))],
    ["HOLD", (g) => (g.notBefore = now + 900)],
    ["HOLD", (g) => (g.notBefore = now - 86400)],
    ["CLOSE", (g) => (g.operationId = actor)],
    ["CLOSE", (g) => (g.generation = generation)],
    ["CLOSE", (g) => (g.expiresUnix = now)],
    ["RELEASE", (g) => (g.closure.state = "HELD")],
    ["RELEASE", (g) => (g.closure.nodeKey = key(3))],
    ["RELEASE", (g) => (g.closure.operationId = peer)],
    ["RELEASE", (g) => (g.holdDigest = actor)],
    ["RELEASE", (g) => (g.operationId = peer)],
    ["RELEASE", (g) => delete g.closure],
  ]) {
    await invalid(read(changed(action, "retentionGrant", edit)));
  }
  const short = changed("RELEASE", "retentionGrant", (g) => delete g.pendingHold);
  assert.equal((await read(short)).action, "RELEASE");
  const later = preview.window.expiresUnix;
  await invalid(read(step("HOLD"), later));
  await invalid(read(step("RETIRE"), later));
  for (const action of ["CLOSE", "RELEASE"]) {
    assert.equal((await read(step(action), later)).action, action);
    await invalid(read(step(action), windowFields.expiresUnix));
  }
});

test("retirement binds the exact preview and distinct eligible witness identities", async () => {
  for (const edit of [
    (p) => p.revision++,
    (p) => p.epoch++,
    (p) => p.window.startUnix++,
    (p) => p.window.expiresUnix++,
    (p) => (p.window.node = actor),
    (p) => (p.operation = actor),
    (p) => (p.retire = [actor]),
    (p) => (p.coverage.minimumCopies = 2),
    (p) => p.coverage.witnesses.push(proof(true)),
    (p) => (p.coverage.witnesses[0].nodeKey = key(3)),
    (p) => (p.coverage.witnesses[0].holdDigest = actor),
    (p) => (p.coverage.witnesses[0].retirement.operationId = actor),
    (p) => delete p.signature,
  ]) {
    await invalid(read(changed("RETIRE", "maintenancePermit", edit)));
  }
  const early = step("RETIRE");
  early.command.expiresUnix = preview.window.startUnix;
  await invalid(read(early));
});

function closedStatus() {
  const closed = proof(false);
  return {
    format: "outpost-retention-plan-status-1",
    state: "CLOSED_AWAITING_RELEASES",
    authorization: "NONE",
    registryRevision: 20,
    plan: structuredClone(plan),
    closeRequired: false,
    closure: {
      commandOperationId: hash("close command"),
      node: target,
      digest: hash(JSON.stringify(closed)),
      observedUnix: closed.observedUnix,
      proof: encode(closed),
    },
    holds: [
      { node: peer, holdDigest, state: "HELD" },
      { node: peer, holdDigest: hash("second pin"), state: "HELD" },
    ],
  };
}

test("release matches the outstanding hold by digest even on a shared node", async () => {
  const release = await read(step("RELEASE"));
  const status = closedStatus();
  assert(matchesRetentionRelease(status, release));
  assert(!matchesRetentionRelease(status, await read(step("HOLD"))));
  assert(!matchesRetentionRelease(status, structuredClone(release)));
  const [first, second] = status.holds;
  first.state = "HOLD_UNCONFIRMED";
  assert(matchesRetentionRelease(status, release));
  first.state = "RELEASED";
  assert(!matchesRetentionRelease(status, release));
  first.state = "HELD";
  second.state = "RELEASED";
  assert(matchesRetentionRelease(status, release));
  for (const holds of [
    [second],
    [first, first],
    [{ ...first, node: target }, second],
    [{ ...first, state: "UNKNOWN" }],
    [{ ...first, release: status.closure }],
  ]) {
    assert(!matchesRetentionRelease({ ...status, holds }, release));
  }
});

test("release requires the same closed receipt, plan and scope", async () => {
  const release = await read(step("RELEASE"));
  const other = changed("RELEASE", "retentionGrant", (g) => g.closure.revision++);
  assert(!matchesRetentionRelease(closedStatus(), await read(other)));
  for (const edit of [
    (s) => (s.state = "SETTLED"),
    (s) => (s.closeRequired = true),
    (s) => (s.authorization = "GRANTED"),
    (s) => (s.plan.tenant = actor),
    (s) => (s.plan.request.preview.operation = actor),
    (s) => (s.plan.request.preview.domain = actor),
    (s) => delete s.closure,
    (s) => (s.closure.node = peer),
    (s) => (s.closure.digest = hash("wrong closure")),
    (s) => (s.closure.proof = encode(proof(true))),
    (s) => s.closure.observedUnix++,
  ]) {
    const status = closedStatus();
    edit(status);
    assert(!matchesRetentionRelease(status, release));
  }
});

test("only the original step receipt matches the same review, actor and plan", async () => {
  const reviewed = await read(step("HOLD"));
  const receipt = {
    format: "outpost-retention-step-1",
    planOperationId: operation,
    operationId: holdCommand,
    actor,
    requestDigest: reviewed.requestDigest,
    stagedUnix: now,
    stagingRevision: 11,
  };
  assert(matchesRetentionReceipt(receipt, reviewed, actor, operation));
  assert(matchesRetentionReceipt(structuredClone(receipt), reviewed, actor, operation));
  assert(!matchesRetentionReceipt(null, reviewed, actor, operation));
  assert(!matchesRetentionReceipt(receipt, structuredClone(reviewed), actor, operation));
  for (const patch of [
    { format: "outpost-management-receipt-1" },
    { planOperationId: peer },
    { operationId: peer },
    { actor: peer },
    { requestDigest: peer },
    { stagedUnix: plan.registeredUnix - 1 },
    { stagedUnix: 2 ** 40 + 1 },
    { stagingRevision: plan.registrationRevision },
    { stagingRevision: 1.5 },
    { state: "COMPLETE" },
  ]) {
    const other = { ...receipt, ...patch };
    assert(!matchesRetentionReceipt(other, reviewed, actor, operation));
    assert(!matchesRetentionReceipt(other, reviewed, other.actor, other.planOperationId));
  }
});
