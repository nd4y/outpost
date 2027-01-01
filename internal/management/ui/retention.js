// Local structural review only. The registry checks signatures, current
// enrollment, configuration, policy and the state of earlier steps.
const reviews = new WeakMap();
const maxStepBytes = 96 << 10;
const kinds = ["retry", "pause", "resume", "scrub", "restore", "maintenance", "retention"];
const id = (v) => typeof v === "string" && v.length === 64 && /^[0-9a-f]+$/.test(v);
const positive = (v) => Number.isSafeInteger(v) && v > 0;
const time = (v) => positive(v) && v <= 2 ** 40;

function check(ok) {
  if (!ok) throw new Error("INVALID");
}

function fields(value, names, ordered = true) {
  check(value && typeof value === "object" && !Array.isArray(value));
  const keys = Object.keys(value);
  const expected = names.split(" ");
  check(keys.length === expected.length);
  for (const [i, name] of expected.entries()) {
    check(ordered ? keys[i] === name : Object.hasOwn(value, name));
  }
}

// The Go wire format here contains only fixed ASCII tokens, identifiers,
// standard base64 and safe integers. Round-trip before trusting any key, so
// duplicate keys, aliases, alternate numeric spellings and extra LF fail.
function parse(bytes, allowLF = false) {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const raw = allowLF && text.endsWith("\n") ? text.slice(0, -1) : text;
  const value = JSON.parse(raw);
  check(JSON.stringify(value) === raw);
  return value;
}

function decode(value, max, exact = false) {
  check(typeof value === "string" && value.length > 0 && value.length <= 4 * Math.ceil(max / 3));
  const raw = atob(value);
  check((exact ? raw.length === max : raw.length <= max) && btoa(raw) === value);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

async function hash(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

function identity(key) {
  // Ed25519 SubjectPublicKeyInfo prefix, matching command.Identity.
  return hash(
    new Uint8Array([48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0, ...decode(key, 32, true)]),
  );
}

function sortedIDs(ids) {
  check(Array.isArray(ids) && ids.length > 0 && ids.length <= 64);
  for (const [i, value] of ids.entries()) check(id(value) && (!i || ids[i - 1] < value));
}

// API object order is immaterial. The private CLI input must follow the Go
// struct order at every level, including the unsigned permit preview.
function planFields(value, names) {
  fields(value, names, false);
  return Object.fromEntries(names.split(" ").map((name) => [name, value[name]]));
}

function canonicalPlan(value) {
  const plan = planFields(value, "format tenant actor registeredUnix registrationRevision request");
  check(plan.format === "outpost-retention-plan-1" && id(plan.tenant) && id(plan.actor));
  check(time(plan.registeredUnix) && positive(plan.registrationRevision));
  const r = planFields(plan.request, "format preview holdCommands");
  check(r.format === "outpost-retention-plan-request-1");
  const p = planFields(
    r.preview,
    "format domain repository epoch revision operation retire window",
  );
  check(p.format === "outpost-maintenance-permit-2" && id(p.domain) && id(p.repository));
  check(id(p.operation) && positive(p.epoch) && positive(p.revision));
  sortedIDs(p.retire);
  sortedIDs(r.holdCommands);
  check(!r.holdCommands.includes(p.operation));
  const w = planFields(p.window, "node startUnix expiresUnix");
  check(id(w.node) && time(w.startUnix) && time(w.expiresUnix));
  check(w.startUnix < w.expiresUnix && w.expiresUnix - w.startUnix <= 86400);
  check(plan.registeredUnix < w.expiresUnix);
  return { ...plan, request: { ...r, preview: { ...p, window: w } } };
}

function scope(doc, p) {
  check(doc.domain === p.domain && doc.repository === p.repository && doc.epoch === p.epoch);
  decode(doc.signature, 64, true);
}

function binding(value, p) {
  fields(value, "node operationId");
  check(value.node === p.window.node && value.operationId === p.operation);
}

async function authority(input, p, now) {
  const { node, command: c } = input;
  const a = parse(decode(c.authority, 64 << 10));
  fields(
    a,
    "format servicePublicKey node tenant domain repository writerEpoch authorityEpoch kinds notBefore expiresUnix signature",
  );
  check(a.format === "outpost-command-authority-1" && a.node === node && a.tenant === c.tenant);
  check(a.domain === p.domain && a.repository === p.repository && a.writerEpoch === p.epoch);
  check(positive(a.authorityEpoch) && time(a.notBefore) && time(a.expiresUnix));
  check(a.notBefore <= now && c.expiresUnix <= a.expiresUnix);
  check(Array.isArray(a.kinds) && a.kinds.length <= kinds.length && a.kinds.includes(c.kind));
  check(a.kinds.every((k) => kinds.includes(k)) && new Set(a.kinds).size === a.kinds.length);
  decode(a.signature, 64, true);
  check((await identity(a.servicePublicKey)) !== node);
}

function inputCapability(policy, plan, kind, expiresUnix) {
  const p = plan.request.preview;
  const { node, placement, nodes, capabilities } = policy;
  check(policy.format === "outpost-management-domain-policy-1" && id(node));
  check(policy.tenant === plan.tenant && policy.domain === p.domain);
  check(policy.repository === p.repository && policy.writerEpoch === p.epoch);
  check(positive(policy.configurationRevision) && id(policy.configurationDigest));
  check(policy.configurationState === "ACTIVE" && policy.transferState === "ACTIVE");
  check(time(policy.expiresUnix) && time(policy.offlineUntilUnix));
  check(expiresUnix <= policy.offlineUntilUnix && policy.offlineUntilUnix <= policy.expiresUnix);
  check(placement.domain === p.domain && Array.isArray(placement.allowedClasses));
  check(placement.allowedClasses.includes("trusted") && Array.isArray(placement.holders));
  check(placement.holders.length <= 128 && placement.holders.includes(node));
  check(Array.isArray(nodes) && nodes.length <= 128);
  const matches = nodes.filter((n) => n.id === node);
  check(matches.length === 1 && matches[0].class === "trusted");
  check(Array.isArray(capabilities) && capabilities.length <= 128);
  for (const cap of capabilities) {
    fields(cap, "authority kinds expiresUnix", false);
    check(Array.isArray(cap.kinds) && cap.kinds.length > 0 && cap.kinds.length <= kinds.length);
    check(
      cap.kinds.every((k) => kinds.includes(k)) && new Set(cap.kinds).size === cap.kinds.length,
    );
    check(time(cap.expiresUnix) && cap.expiresUnix <= policy.offlineUntilUnix);
    if (cap.kinds.includes(kind) && cap.expiresUnix >= expiresUnix) return cap;
  }
  throw new Error("INVALID");
}

// Export only the selection and the existing public command authority. The
// offline builder verifies the signatures and binds the separate grant or permit.
export async function encodeRetentionInput(selection, nowUnix) {
  try {
    const { policy, operationId, action, expiresUnix, holdDigest, closureDigest } = selection;
    const release = action === "RELEASE";
    fields(
      selection,
      "plan policy operationId action expiresUnix" + (release ? " holdDigest closureDigest" : ""),
      false,
    );
    check(["HOLD", "RETIRE", "CLOSE", "RELEASE"].includes(action) && id(operationId));
    check(time(nowUnix) && time(expiresUnix));
    check(nowUnix < expiresUnix && expiresUnix <= nowUnix + 86400);
    const plan = canonicalPlan(structuredClone(selection.plan));
    check(plan.registeredUnix <= nowUnix);
    const { preview: p, holdCommands } = plan.request;
    const { node, configurationRevision } = policy;
    const retire = action === "RETIRE";
    check((node === p.window.node) === (retire || action === "CLOSE"));
    check((operationId === p.operation) === retire);
    check(holdCommands.includes(operationId) === (action === "HOLD"));
    if (retire || action === "HOLD") check(nowUnix < p.window.expiresUnix);
    if (retire) check(p.window.startUnix < expiresUnix);
    if (release) check(id(holdDigest) && id(closureDigest));
    const kind = retire ? "maintenance" : "retention";
    const cap = inputCapability(policy, plan, kind, expiresUnix);
    const command = {
      authority: cap.authority,
      tenant: plan.tenant,
      kind,
      expiresUnix: cap.expiresUnix,
    };
    await authority({ node, command }, p, nowUnix);
    const input = {
      format: "outpost-retention-step-input-1",
      plan,
      authority: command.authority,
      expectedConfigurationRevision: configurationRevision,
      operationId,
      action,
      expiresUnix,
      node,
      ...(release ? { holdDigest, closureDigest } : {}),
    };
    return new TextEncoder().encode(JSON.stringify(input));
  } catch {
    throw new Error("INVALID");
  }
}

async function proof(value, p, state) {
  const held = state === "HELD";
  fields(
    value,
    "format node nodeKey domain repository epoch operationId generation state grantDigest holdDigest " +
      (held ? "retirement " : "") +
      "revision observedUnix signature",
  );
  check(value.format === "outpost-retention-protection-receipt-1" && value.state === state);
  scope(value, p);
  check(id(value.operationId) && id(value.grantDigest));
  check(positive(value.revision) && time(value.observedUnix));
  if (held) {
    binding(value.retirement, p);
    check(value.node !== p.window.node && p.retire.includes(value.generation));
    check(value.holdDigest === value.grantDigest);
  } else {
    check(value.node === p.window.node && value.operationId === p.operation);
    check(value.generation === "" && value.holdDigest === "");
  }
  check((await identity(value.nodeKey)) === value.node);
}

async function retire(input, p, now) {
  const c = input.command;
  check(input.node === p.window.node && c.operationId === p.operation);
  check(p.window.startUnix < c.expiresUnix && now < p.window.expiresUnix);
  const permit = parse(decode(c.maintenancePermit, maxStepBytes));
  fields(
    permit,
    "format domain repository epoch revision operation retire window coverage signature",
  );
  check(permit.format === "outpost-maintenance-permit-3");
  scope(permit, p);
  check(permit.revision === p.revision && permit.operation === p.operation);
  check(JSON.stringify(permit.retire) === JSON.stringify(p.retire));
  const w = permit.window;
  fields(w, "node startUnix expiresUnix");
  check(w.node === p.window.node && w.startUnix === p.window.startUnix);
  check(w.expiresUnix === p.window.expiresUnix);
  fields(permit.coverage, "minimumCopies witnesses");
  const { minimumCopies, witnesses } = permit.coverage;
  check(positive(minimumCopies) && minimumCopies <= 8);
  check(Array.isArray(witnesses) && witnesses.length <= 64);
  const holders = new Map(p.retire.map((generation) => [generation, new Set()]));
  for (const witness of witnesses) {
    await proof(witness, p, "HELD");
    const nodes = holders.get(witness.generation);
    check(!nodes.has(witness.node));
    nodes.add(witness.node);
  }
  for (const nodes of holders.values()) check(nodes.size >= minimumCopies);
  return { action: "RETIRE" };
}

function grantShape(g, p, node) {
  const { action } = g;
  check(["HOLD", "CLOSE", "RELEASE"].includes(action));
  let extra = "";
  if (action === "HOLD") extra = "retirement ";
  if (action === "RELEASE") {
    extra = "holdDigest retirement closure ";
    if (Object.hasOwn(g, "pendingHold")) extra += "pendingHold ";
  }
  fields(
    g,
    "format node domain repository epoch operationId generation action " +
      extra +
      "notBefore expiresUnix signature",
  );
  check(g.format === "outpost-retention-protection-1" && g.node === node && id(g.operationId));
  scope(g, p);
  check(time(g.notBefore) && time(g.expiresUnix));
  check(g.notBefore < g.expiresUnix && g.expiresUnix - g.notBefore <= 86400);
  if (action === "CLOSE") {
    check(node === p.window.node && g.operationId === p.operation && g.generation === "");
  } else {
    binding(g.retirement, p);
    check(node !== p.window.node && p.retire.includes(g.generation));
  }
}

async function protect(input, p, holdCommands, now) {
  const { node, command: c } = input;
  const g = parse(decode(c.retentionGrant, 4096));
  grantShape(g, p, node);
  check(c.operationId !== p.operation && c.operationId !== g.operationId);
  check(g.notBefore < c.expiresUnix && now < g.expiresUnix);
  const { action, generation } = g;
  // A fresh close or release can settle an expired retirement.
  if (action === "CLOSE") return { action };
  if (action === "HOLD") {
    check(now < p.window.expiresUnix && holdCommands.includes(c.operationId));
    return { action, generation };
  }
  check(id(g.holdDigest));
  await proof(g.closure, p, "CLOSED");
  if (Object.hasOwn(g, "pendingHold")) {
    const raw = decode(g.pendingHold, 4096);
    const hold = parse(raw);
    grantShape(hold, p, node);
    check(hold.action === "HOLD" && hold.operationId === g.operationId);
    check(hold.generation === generation && (await hash(raw)) === g.holdDigest);
  }
  // admitStagedRetentionRelease hashes the signed Go receipt itself.
  const closure = JSON.stringify(g.closure);
  const closureDigest = await hash(new TextEncoder().encode(closure));
  return { action, generation, holdDigest: g.holdDigest, closureDigest };
}

export async function readRetentionStep(bytes, actor, plan, nowUnix) {
  try {
    check(bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= maxStepBytes);
    check(id(actor) && time(nowUnix));
    const raw = new Uint8Array(bytes);
    const input = parse(raw, true);
    fields(input, "format node command");
    check(input.format === "outpost-retention-step-request-1" && id(input.node));
    const snapshot = structuredClone(plan);
    const p = canonicalPlan(snapshot).request.preview;
    const c = input.command;
    const maintenance = c.kind === "maintenance";
    check(maintenance || c.kind === "retention");
    fields(
      c,
      "operationId reason tenant domain kind expectedConfigurationRevision authority " +
        (maintenance ? "maintenancePermit" : "retentionGrant") +
        " expiresUnix",
    );
    check(id(c.operationId) && c.reason === "OWNER_MAINTENANCE");
    check(c.tenant === snapshot.tenant && c.domain === p.domain);
    check(positive(c.expectedConfigurationRevision) && time(c.expiresUnix));
    check(nowUnix < c.expiresUnix && c.expiresUnix <= nowUnix + 86400);
    await authority(input, p, nowUnix);
    const details = maintenance
      ? await retire(input, p, nowUnix)
      : await protect(input, p, snapshot.request.holdCommands, nowUnix);
    // commandRequestDigest hashes the Go wrapper, not the uploaded file.
    const wire = JSON.stringify({ Actor: actor, Node: input.node, Request: c });
    const requestDigest = await hash(new TextEncoder().encode(wire));
    Object.freeze(c);
    Object.freeze(input);
    const reviewed = Object.freeze({
      input,
      fileDigest: await hash(raw),
      requestDigest,
      ...details,
    });
    reviews.set(reviewed, {
      actor,
      operation: p.operation,
      registered: snapshot.registeredUnix,
      revision: snapshot.registrationRevision,
      releasePlan: details.action === "RELEASE" ? JSON.stringify(snapshot) : undefined,
    });
    return reviewed;
  } catch {
    throw new Error("INVALID");
  }
}

// A single holder can have several pins for this plan. A missing HOLD
// acknowledgement still allows settlement of that exact pin.
export function matchesRetentionRelease(status, reviewed) {
  try {
    const original = reviews.get(reviewed);
    check(original && reviewed.action === "RELEASE");
    check(status.format === "outpost-retention-plan-status-1" && status.authorization === "NONE");
    check(status.state === "CLOSED_AWAITING_RELEASES" && status.closeRequired === false);
    check(positive(status.registryRevision) && status.registryRevision >= original.revision);
    check(JSON.stringify(status.plan) === original.releasePlan);
    const { closure, holds } = status;
    check(closure.node === status.plan.request.preview.window.node);
    check(closure.digest === reviewed.closureDigest && id(closure.commandOperationId));
    const grant = parse(decode(reviewed.input.command.retentionGrant, 4096));
    check(closure.observedUnix === grant.closure.observedUnix);
    check(closure.proof === btoa(JSON.stringify(grant.closure)));
    check(Array.isArray(holds) && holds.length <= 128);
    const exact = holds.filter((h) => h.holdDigest === reviewed.holdDigest);
    return (
      exact.length === 1 &&
      exact[0].node === reviewed.input.node &&
      ["HELD", "HOLD_UNCONFIRMED"].includes(exact[0].state) &&
      !Object.hasOwn(exact[0], "release")
    );
  } catch {
    return false;
  }
}

// Match the original review in this tab, including after a lost response.
// This is a staging receipt, not the worker's acknowledgement.
export function matchesRetentionReceipt(receipt, reviewed, actor, planOperationId) {
  try {
    const original = reviews.get(reviewed);
    check(original && actor === original.actor && planOperationId === original.operation);
    fields(
      receipt,
      "format planOperationId operationId actor requestDigest stagedUnix stagingRevision",
      false,
    );
    return (
      receipt.format === "outpost-retention-step-1" &&
      receipt.planOperationId === planOperationId &&
      receipt.operationId === reviewed.input.command.operationId &&
      receipt.actor === actor &&
      receipt.requestDigest === reviewed.requestDigest &&
      time(receipt.stagedUnix) &&
      receipt.stagedUnix >= original.registered &&
      positive(receipt.stagingRevision) &&
      receipt.stagingRevision > original.revision
    );
  } catch {
    return false;
  }
}
