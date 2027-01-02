import { words, stateNames } from "./locales.js";
import { OperationJournal, hash, retainedMaintenance, terminal } from "./journal.js";
import { MAX_LIST_BYTES, readRecoveryList } from "./recovery-list.js";
import {
  readRetentionStep,
  matchesRetentionReceipt,
  matchesRetentionRelease,
  encodeRetentionInput,
} from "./retention.js";
import { createRetentionPanel } from "./retention-panel.js";
const $ = (id) => document.getElementById(id);
const ID = /^[a-f0-9]{64}$/;
let lang = navigator.language.startsWith("ru") ? "ru" : "en";
try {
  if (["en", "ru"].includes(localStorage.getItem("outpost-language")))
    lang = localStorage.getItem("outpost-language");
} catch {
  /* Language preference is optional. */
}
const tr = (key) => words[lang][key] || words.en[key] || key;
const label = (value) => stateNames[lang][value] || value || tr("unknown");
const peerJobReasons = new Map([
  ["UPGRADE_REQUIRED", ["BLOCKED", "blocked", "transferUpgrade"]],
  ["DATA_INCOMPLETE", ["BLOCKED", "blocked", "transferIncomplete"]],
  ["POLICY_BLOCKED", ["BLOCKED", "blocked", "transferPolicy"]],
  ["CAPACITY_BLOCKED", ["BLOCKED", "blocked", "transferCapacity"]],
  ["CONFLICT", ["BLOCKED", "blocked", "transferConflict"]],
  ["CANCELED", ["RETRY_WAIT", "waiting", "transferCanceled"]],
  ["DEADLINE", ["RETRY_WAIT", "waiting", "transferDeadline"]],
  ["POLICY_EXPIRED", ["RETRY_WAIT", "waiting", "transferExpired"]],
  ["RETRY_REQUIRED", ["RETRY_WAIT", "waiting", "transferRetry"]],
  ["POLICY_WITHDRAWN", ["WITHDRAWN", "withdrawn", "transferWithdrawn"]],
]);
function peerJobGuidance(job, report) {
  const p = state.policy;
  if (report.state === "STALE") return ["stale", "transferStale"];
  if (
    state.reportIssue ||
    report.state !== "CURRENT" ||
    !p ||
    p.tenant !== report.tenant ||
    p.node !== report.node ||
    p.domain !== report.domain ||
    !positiveInteger(p.configurationRevision) ||
    p.configurationRevision !== report.configurationRevision
  )
    return ["stale", "transferUnconfirmed"];
  const reason = peerJobReasons.get(job.errorCode);
  if (reason && job.domain === report.domain) {
    const [phase, mode, key] = reason;
    if (job.phase === phase) return [mode, key];
    // Both a pause and a new attempt can retain the previous attempt's error.
    if (phase === "RETRY_WAIT" && job.phase === "PAUSED") return ["paused", "transferPaused"];
    if (phase === "RETRY_WAIT" && job.phase === "RUNNING") return ["running", "transferRunning"];
    if (phase === "RETRY_WAIT" && job.phase === "QUEUED" && job.errorCode !== "RETRY_REQUIRED")
      return ["queued", "transferQueued"];
  }
  return ["unknown", "transferUnknown"];
}
function jobError(job, report) {
  const code = job.errorCode;
  if (!code) return "-";
  if (job.kind === "PEER")
    return (cell) => {
      const [mode, key] = peerJobGuidance(job, report);
      cell.dataset.peerGuidance = mode;
      return typeof code === "string" && /^[A-Z0-9_]{1,48}$/.test(code)
        ? `${tr(key)} (${code})`
        : tr(key);
    };
  if (
    job.kind === "UPLOAD" &&
    job.phase === "BLOCKED" &&
    typeof code === "string" &&
    code.startsWith("TARGET_") &&
    Object.hasOwn(words[lang], code)
  ) {
    return tr(code) + " (" + code + ")";
  }
  return code;
}
const missing = (value) => value === null || value === undefined || value === "";
const text = (value) => (missing(value) ? tr("unknown") : String(value));
const rowLabel = (key, index) => `${tr(key)}, ${tr("row")} ${index + 1}`;
const date = (value) =>
  Number.isSafeInteger(value) && value > 0
    ? new Date(value * 1000).toLocaleString(lang, { timeZoneName: "short" })
    : tr("unknown");
const el = (tag, content, cls) => {
  const n = document.createElement(tag);
  if (content !== undefined) n.textContent = content;
  if (cls) n.className = cls;
  return n;
};
function localized(tag, key, cls) {
  const node = el(tag, tr(key), cls);
  node.dataset.i18n = key;
  return node;
}
const valueCell = (tag, value) =>
  missing(value) ? localized(tag, "unknown") : el(tag, String(value));
const state = {
  session: null,
  nodes: [],
  cursor: "",
  policy: null,
  deadlineReached: false,
  report: null,
  reportIssue: null,
  pull: null,
  schedule: null,
  coverage: null,
  retrieved: 0,
  epoch: 0,
  edit: 0,
  configEdit: 0,
  configAbort: null,
  abort: null,
  journal: [],
  command: null,
  config: null,
  audit: null,
  auditCursor: "",
  auditRequest: 0,
  busy: false,
  loading: false,
};
const scope = () => ({
  tenant: $("tenant").value,
  node: $("node").value,
  domain: $("domain").value,
});
const scopeKey = () => JSON.stringify(scope());
const commandInView = (record) =>
  record.type === "command" &&
  record.tenant === $("tenant").value &&
  record.node === $("node").value &&
  record.domain === $("domain").value;
// Older policies omit both fields. A malformed or partial pair does not grant authority.
function domainDeadline(p) {
  const until = p.offlineUntilUnix;
  if (until === undefined && p.transferState === undefined) return null;
  return Number.isSafeInteger(until) &&
    until > 0 &&
    until <= 2 ** 40 &&
    Number.isSafeInteger(p.expiresUnix) &&
    until <= p.expiresUnix &&
    ["ACTIVE", "INACTIVE"].includes(p.transferState)
    ? until
    : 0;
}
function commandsBlocked() {
  const p = state.policy;
  if (state.loading || state.reportIssue === "failed" || p?.configurationState !== "ACTIVE")
    return true;
  const until = domainDeadline(p);
  return (
    until !== null &&
    (!until || p.transferState !== "ACTIVE" || state.deadlineReached || Date.now() >= until * 1000)
  );
}
const nodePath = (s) => {
  if (!ID.test(s.tenant) || !ID.test(s.node)) throw new Error("INVALID");
  return `/api/v1/tenants/${s.tenant}/nodes/${s.node}`;
};
const domainPath = (s) => {
  if (!ID.test(s.domain)) throw new Error("INVALID");
  return `${nodePath(s)}/domains/${s.domain}`;
};
let journal;
function sessionValid(value) {
  return (
    value?.format === "outpost-management-session-1" &&
    ID.test(value.actor) &&
    Array.isArray(value.roles) &&
    Array.isArray(value.scopes) &&
    value.scopes.every((s) => ID.test(s.tenant) && ID.test(s.domain))
  );
}
function recordAllowed(record) {
  const session = state.session;
  if (!session || !session.roles.some((r) => ["owner", "operator", "recovery"].includes(r)))
    return false;
  const domains = record.type === "command" ? [record.domain] : record.accessDomains;
  return (
    Array.isArray(domains) &&
    domains.length > 0 &&
    domains.every((d) => session.scopes.some((s) => s.tenant === record.tenant && s.domain === d))
  );
}
async function currentAuthority(record, signal) {
  const session = await api("/api/v1/session", { signal });
  if (signal?.aborted) return;
  const previous = state.session;
  if (!sessionValid(session) || session.actor !== previous?.actor) {
    state.session = null;
    state.journal = [];
    resetView();
    throw new Error("DENIED");
  }
  state.session = session;
  if (
    JSON.stringify(previous.roles) !== JSON.stringify(session.roles) ||
    JSON.stringify(previous.scopes) !== JSON.stringify(session.scopes)
  ) {
    // Previously rendered grants and reports do not establish current access.
    resetView();
  }
  renderOperations();
  if (!recordAllowed(record)) throw new Error("DENIED");
  if (
    [
      "config",
      "report-pull",
      "source-schedule",
      "retention-step",
      "restore-holder",
      "enrollment",
    ].includes(record.type) &&
    !session.roles.includes("owner")
  )
    throw new Error("DENIED");
  if (record.type === "command") {
    const roles = ["restore"].includes(record.body.kind)
      ? ["owner", "recovery"]
      : record.body.kind === "maintenance"
        ? ["owner"]
        : ["owner", "operator"];
    if (!session.roles.some((role) => roles.includes(role))) throw new Error("DENIED");
  }
}
function journalSnapshot() {
  if (state.storageInvalid || !journal) throw new Error("STORAGE");
  return journal.snapshot();
}
function currentJournal(source, epoch = state.epoch) {
  return (
    epoch === state.epoch &&
    source === journal &&
    (!source || source.actor === state.session?.actor)
  );
}
window.addEventListener("storage", (event) => {
  if (!journal || (event.key !== null && event.key !== journal.key)) return;
  try {
    journalSnapshot();
  } catch (e) {
    state.journal = [];
    state.storageInvalid = true;
    renderOperations();
    showError(e);
  }
});
function notice(key, level = "info") {
  state.noticeKey = key;
  state.noticeLevel = level;
  const status = $("notice");
  const button = $("refresh");
  // A late reply must not scroll an operator back from the job list.
  const before = button.matches(":focus-visible") && button.getBoundingClientRect();
  status.textContent = tr(key);
  status.dataset.level = level;
  if (!before) return;
  const height = document.documentElement.clientHeight;
  if (before.bottom <= 0 || before.top >= height) return;
  const margin = 8; // Include the complete focus ring and its outer surface.
  const { top, bottom } = button.getBoundingClientRect();
  const heading = status.getBoundingClientRect().top;
  const start = bottom - heading <= height - 2 * margin ? heading : top;
  if (start < margin) window.scrollBy({ top: Math.floor(start - margin), behavior: "instant" });
  else if (bottom > height - margin)
    window.scrollBy({ top: Math.ceil(bottom - height + margin), behavior: "instant" });
}
function showError(e) {
  const keys = {
    DENIED: "denied",
    CONFLICT: "conflict",
    RESTORE_CHANGED: "restoreChanged",
    PERMIT_USED: "permitUsed",
    PERMIT_WINDOW: "permitWindow",
    CAPACITY: "capacityError",
    BUSY: "busy",
    UNAVAILABLE: "unavailable",
    INVALID: "invalid",
    STORAGE: "storageError",
    STORAGE_AFTER: "storageAfterReply",
    LIMIT: "recordLimit",
    PAUSE_LIMIT: "pauseLimit",
    OFFLINE: "offline",
    RETAINED_FILES: "retainedFiles",
    RETAINED_UNAVAILABLE: "retainedUnavailable",
    RETAINED_REPLAY: "retainedReplay",
    FILE: "pendingConfig",
  };
  notice(keys[e.message] || "invalid", "error");
}
function translate() {
  document.documentElement.lang = lang;
  $("language").value = lang;
  document.querySelectorAll("[data-i18n]").forEach((n) => {
    n.textContent = tr(n.dataset.i18n);
  });
  document.querySelector("nav").setAttribute("aria-label", tr("sections"));
  // Keep the validated preview, its current page and focused controls in place.
  $("config-changes").querySelectorAll(".table-wrap").forEach(labelTable);
  if (state.session)
    $("session").textContent = `${tr("roles")}: ${state.session.roles.map(label).join(", ")}`;
  for (const id of ["tenant", "node", "domain"])
    if ($(id).options.length) $(id).options[0].textContent = tr("choose");
  if (state.nodes.length)
    options(
      "node",
      state.nodes.map((n) => [
        n.node,
        `${n.node} · ${label(n.class)}${n.revoked ? ` · ${tr("revoked")}` : ""}`,
      ]),
      $("node").value,
    );
  renderPolicy();
  renderReport();
  renderOperations();
  renderAudit();
  if (state.noticeKey) notice(state.noticeKey, state.noticeLevel);
}
async function api(path, options = {}) {
  const controller = new AbortController();
  const external = options.signal;
  const abort = () => controller.abort();
  external?.addEventListener("abort", abort, { once: true });
  if (external?.aborted) controller.abort();
  const timer = setTimeout(abort, 12000);
  try {
    const response = await fetch(path, {
      method: options.method || "GET",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
      headers: options.body ? { "Content-Type": "application/json", "X-Outpost-Request": "1" } : {},
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    if (!response.headers.get("content-type")?.startsWith("application/json"))
      throw new Error("INVALID");
    const reader = response.body.getReader();
    let size = 0;
    const chunks = [];
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 12 * 1024 * 1024) {
        await reader.cancel();
        throw new Error("INVALID");
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    let result;
    try {
      result = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      throw new Error("INVALID");
    }
    if (!response.ok) {
      const error = new Error(
        ["DENIED", "CONFLICT", "CAPACITY", "BUSY", "UNAVAILABLE", "INVALID"].includes(result.code)
          ? result.code
          : "UNAVAILABLE",
      );
      // The fallback message for an unknown error is not proof of absence.
      error.absent =
        response.status === 404 &&
        result.format === "outpost-management-error-1" &&
        result.code === "UNAVAILABLE";
      throw error;
    }
    if (!result || typeof result !== "object" || Array.isArray(result)) throw new Error("INVALID");
    options.delivery?.(response.headers.get("Outpost-Command-Stage"));
    return result;
  } catch (e) {
    if (e.name === "AbortError" || e instanceof TypeError) throw new Error("OFFLINE");
    throw e;
  } finally {
    clearTimeout(timer);
    external?.removeEventListener("abort", abort);
  }
}
function syncScopeID(id) {
  const field = $("scope-" + id);
  // Keep the focus and text selection intact when translating or appending nodes.
  if (field && field.value !== $(id).value) field.value = $(id).value;
}
function options(id, values, selected = "") {
  const input = $(id);
  input.replaceChildren(new Option(tr("choose"), ""));
  for (const [value, name] of values) input.add(new Option(name, value));
  if (values.some(([value]) => value === selected)) input.value = selected;
  input.disabled = values.length === 0;
  syncScopeID(id);
}
function pairs(container, values) {
  const dl = el("dl");
  for (const [name, value] of values) {
    dl.append(localized("dt", name), valueCell("dd", value));
  }
  container.append(dl);
  return dl;
}
function labelTable(wrap) {
  const labels = Array.from(wrap.querySelectorAll("th"), (th) => th.textContent);
  if (wrap.dataset.page) {
    const page = `${tr("page")} ${wrap.dataset.page}`;
    labels.unshift(page);
    wrap.nextElementSibling.querySelector("span").textContent = page;
  }
  wrap.setAttribute("aria-label", labels.join(", "));
}
function table(container, headers, rows, start = 0) {
  container.replaceChildren();
  if (!rows.length) {
    container.append(localized("p", "empty", "muted"));
    return;
  }
  const wrap = el("div", undefined, "table-wrap");
  wrap.tabIndex = 0;
  wrap.setAttribute("role", "region");
  const grid = el("table"),
    head = el("thead"),
    hr = el("tr");
  if (container.id === "command-results" && $("restore-progress-help"))
    grid.setAttribute("aria-describedby", "restore-progress-help");
  for (const title of headers) {
    const th = localized("th", title);
    th.scope = "col";
    hr.append(th);
  }
  head.append(hr);
  grid.append(head);
  const body = el("tbody");
  for (const row of rows.slice(start, start + 50)) {
    const line = el("tr");
    for (const value of row) {
      if (typeof value === "function") {
        const cell = el("td");
        cell.append(value(cell));
        line.append(cell);
      } else line.append(valueCell("td", value));
    }
    body.append(line);
  }
  grid.append(body);
  wrap.append(grid);
  container.append(wrap);
  if (rows.length > 50) {
    wrap.dataset.page = `${Math.floor(start / 50) + 1} / ${Math.ceil(rows.length / 50)}`;
    const pager = el("div", undefined, "pager");
    const turn = (control, offset) => {
      if (!container.contains(control)) return;
      const moveFocus = document.activeElement === control;
      const region = table(container, headers, rows, start + offset);
      if (moveFocus && region) {
        // A replaced table can be only partly in view. Position the new page
        // once, including the outline and space for its sticky heading.
        region.focus({ preventScroll: true });
        region.scrollIntoView({
          block: region.getBoundingClientRect().height + 16 <= innerHeight ? "center" : "start",
          inline: "nearest",
          behavior: "instant",
        });
      }
    };
    const back = button("previous", () => turn(back, -50));
    back.disabled = start === 0;
    const next = button("more", () => turn(next, 50));
    next.disabled = start + 50 >= rows.length;
    pager.append(back, el("span"), next);
    container.append(pager);
  }
  labelTable(wrap);
  if (container.id === "jobs") renderPeerCapacity(container, grid, start);
  if (container.id === "external-copies") refreshAuditTimes();
  return wrap;
}
function button(key, action) {
  const b = localized("button", key);
  b.type = "button";
  b.addEventListener("click", () => Promise.resolve().then(action).catch(showError));
  return b;
}
function resetView() {
  clearEnrollment();
  clearRetainedRoutes();
  clearRecoveryList();
  state.loading = false;
  clearCoverage();
  invalidateCommand();
  invalidateConfigPreview();
  state.epoch++;
  state.abort?.abort();
  state.abort = new AbortController();
  state.policy = null;
  state.report = null;
  state.controlHead = null;
  state.reportIssue = null;
  state.pull = null;
  state.schedule = null;
  state.retrieved = 0;
  state.resolution = null;
  $("resolution-review").hidden = true;
  state.audit = null;
  state.auditCursor = "";
  $("audit-more").hidden = true;
  readSequence++;
  observedCommands.clear();
  showReceiptStage(null);
  $("receipt-result").textContent = "";
  for (const id of [
    "generation",
    "coverage-generation",
    "job",
    "preset",
    "versions",
    "permit",
    "config-file",
    "peer-catalog",
    "peer-operation",
  ])
    $(id).value = "";
  renderPolicy();
  renderReport();
  renderOperations();
  renderAudit();
}
async function loadSession() {
  notice("loading");
  try {
    const value = await api("/api/v1/session");
    if (!sessionValid(value)) throw new Error("INVALID");
    state.session = value;
    try {
      const source = new OperationJournal(value.actor, (records) => {
        if (!currentJournal(source)) return;
        state.journal = records;
        renderOperations();
      });
      journal = source;
      state.storageInvalid = false;
      await journal.open();
    } catch {
      state.journal = [];
      state.storageInvalid = true;
    }
    const tenants = [...new Set(value.scopes.map((v) => v.tenant))].filter((v) => ID.test(v));
    options(
      "tenant",
      tenants.map((v) => [v, v]),
      tenants.length === 1 ? tenants[0] : "",
    );
    translate();
    await loadNodes(false, "");
  } catch (e) {
    showError(e);
    $("session").textContent = tr("sessionUnavailable");
  }
}
function renderNodePagination() {
  const more = $("nodes-more");
  const moveFocus = !state.cursor && document.activeElement === more;
  more.hidden = !state.cursor;
  if (moveFocus) {
    const node = $("node");
    (node.disabled ? $("refresh") : node).focus();
  }
}
async function loadNodes(more = false, oldNode = $("node").value, findSelected = false) {
  const tenant = $("tenant").value;
  if (!more || !ID.test(tenant)) {
    state.nodes = [];
    state.cursor = "";
    options("node", []);
    options("domain", []);
    renderNodePagination();
    resetView();
  }
  if (!ID.test(tenant)) {
    notice("selectTenant");
    return;
  }
  const epoch = state.epoch;
  const cursor = state.cursor;
  if (more && !cursor) return;
  const current = () =>
    epoch === state.epoch && tenant === $("tenant").value && (!more || cursor === state.cursor);
  notice("loading");
  try {
    const page = await api(
      `/api/v1/tenants/${tenant}/nodes?limit=32${more ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
      { signal: state.abort?.signal },
    );
    if (!current()) return;
    if (
      page.format !== "outpost-management-nodes-1" ||
      !Array.isArray(page.items) ||
      page.items.length > 32 ||
      page.items.some((n) => !n || !ID.test(n.node) || !Array.isArray(n.domains))
    )
      throw new Error("INVALID");
    const nodes = more ? [...state.nodes, ...page.items] : page.items;
    const nextCursor = page.nextCursor ?? "";
    if (
      typeof nextCursor !== "string" ||
      nextCursor.length > 512 ||
      (more && nextCursor === cursor) ||
      nodes.length > 128 ||
      new Set(nodes.map((n) => n.node)).size !== nodes.length
    )
      throw new Error("INVALID");
    state.nodes = nodes;
    state.cursor = nextCursor;
    options(
      "node",
      state.nodes.map((n) => [
        n.node,
        `${n.node} · ${label(n.class)}${n.revoked ? ` · ${tr("revoked")}` : ""}`,
      ]),
      oldNode || (state.nodes.length === 1 ? state.nodes[0].node : ""),
    );
    renderNodePagination();
    if (findSelected && ID.test(oldNode) && nextCursor && !nodes.some((n) => n.node === oldNode)) {
      if (!page.items.length) throw new Error("INVALID");
      return loadNodes(true, oldNode, true);
    }
    if (!state.nodes.length) notice("noNodes");
    else if (!more || findSelected) await selectNode();
    else notice("loaded");
  } catch (e) {
    if (!current()) return;
    if (e.message === "CONFLICT") {
      state.cursor = "";
      renderNodePagination();
    }
    showError(e);
  }
}
async function selectNode(domain = "", prepared = null) {
  resetView();
  const n = state.nodes.find((v) => v.node === $("node").value);
  const domains = n?.domains.filter((v) => ID.test(v)) || [];
  options(
    "domain",
    domains.map((v) => [v, v]),
    domain || (domains.length === 1 ? domains[0] : ""),
  );
  if ($("domain").value) await loadDomain(null, prepared);
  else notice("selectScope");
}
const pullPhases = {
  IDLE: "pullIdle",
  ACTIVE: "pullActive",
  DELIVERED: "pullDelivered",
  FAILED: "pullFailed",
};
const pullErrors = {
  UNAVAILABLE: "pullUnavailable",
  DENIED: "pullDenied",
  CONFLICT: "pullConflict",
  CAPACITY: "pullCapacity",
  INVALID: "pullInvalid",
  BUSY: "pullBusy",
};
const pullWrites = new Map();
function ownsReports(s) {
  return (
    state.session?.roles.includes("owner") &&
    state.session.scopes.some((v) => v.tenant === s.tenant && v.domain === s.domain)
  );
}
function samePullScope(status, s) {
  return status.tenant === s.tenant && status.node === s.node && status.domain === s.domain;
}
function checkedPull(status, s) {
  if (
    status.format !== "outpost-report-pull-status-1" ||
    !samePullScope(status, s) ||
    !Number.isSafeInteger(status.revision) ||
    status.revision < 1 ||
    typeof status.enabled !== "boolean" ||
    !Number.isSafeInteger(status.intervalSeconds) ||
    status.intervalSeconds < 30 ||
    status.intervalSeconds > 86400 ||
    typeof status.phase !== "string" ||
    !Object.hasOwn(pullPhases, status.phase) ||
    ![status.lastAttemptUnix, status.lastSuccessUnix].every(
      (v) => Number.isSafeInteger(v) && v >= 0 && v <= 2 ** 40,
    ) ||
    typeof status.errorCode !== "string" ||
    (status.errorCode !== "" && !Object.hasOwn(pullErrors, status.errorCode))
  )
    throw new Error("INVALID");
  return status;
}
async function loadReportPull(s, signal) {
  // A refresh may race an already submitted write. Never replay it or read past it.
  const key = JSON.stringify(s);
  if (pullWrites.has(key)) await pullWrites.get(key);
  if (signal.aborted || key !== scopeKey() || !ownsReports(s)) return;
  try {
    const status = checkedPull(await api(`${domainPath(s)}/report-pull`, { signal }), s);
    if (signal.aborted || key !== scopeKey() || !ownsReports(s)) return;
    state.pull = { status };
    renderReportPull();
  } catch {
    // Older services and unconfigured domains have no report collector.
    // This optional read must never replace a report, its age or its error.
  }
}
function renderReportPull() {
  const pull = state.pull;
  const s = scope();
  const box = $("report-pull");
  box.hidden = !pull || !ownsReports(s) || !samePullScope(pull.status, s);
  if (box.hidden) {
    for (const id of ["pull-schedule", "pull-times", "pull-toggle", "pull-status"])
      $(id).textContent = "";
    return;
  }
  const p = pull.status;
  $("pull-schedule").textContent =
    `${tr(p.enabled ? "pullEnabled" : "pullDisabled")} · ` +
    `${tr("pullInterval")} ${p.intervalSeconds} ${tr("secondUnit")}`;
  $("pull-times").textContent =
    `${tr("pullAttempt")} · ${date(p.lastAttemptUnix)} · ` +
    `${tr("pullSuccess")} · ${date(p.lastSuccessUnix)}`;
  $("pull-toggle").textContent = tr(p.enabled ? "pullDisable" : "pullEnable");
  // Preserve keyboard focus while the write and subsequent report reload are in flight.
  for (const id of ["pull-collect", "pull-toggle"]) {
    $(id).setAttribute("aria-disabled", String(pullBlocked(pull)));
  }
  const status = $("pull-status");
  const error = pull.error || p.errorCode;
  const phase = tr(pull.error ? "pullUnknown" : pullPhases[p.phase]);
  const detail = Object.hasOwn(pullErrors, error) ? ` · ${tr(pullErrors[error])} (${error})` : "";
  status.dataset.level = !pull.pending && (error || p.phase === "FAILED") ? "error" : "info";
  status.textContent = pull.pending ? tr("pullPending") : phase + detail;
}
function pullBlocked(pull) {
  return Boolean(state.loading || pull.pending || pull.error || pull.status.phase === "ACTIVE");
}
async function controlReportPull(choice) {
  const s = scope();
  const pull = state.pull;
  if (!pull || !ownsReports(s) || !samePullScope(pull.status, s) || pullBlocked(pull)) return;
  const key = scopeKey();
  const signal = state.abort.signal;
  const current = () =>
    !signal.aborted && state.pull === pull && key === scopeKey() && ownsReports(s);
  const action = choice === "collect" ? "collect" : pull.status.enabled ? "disable" : "enable";
  const body = {
    format: "outpost-report-pull-control-1",
    action,
    expectedRevision: pull.status.revision,
  };
  pull.pending = true;
  renderReportPull();
  const send = async () => {
    try {
      await currentAuthority(
        { type: "report-pull", tenant: s.tenant, accessDomains: [s.domain] },
        signal,
      );
      if (!current()) return;
      const result = await api(`${domainPath(s)}/report-pull`, { method: "POST", body });
      if (!current()) return;
      const status = checkedPull(result, s);
      if (status.revision < body.expectedRevision) throw new Error("INVALID");
      pull.status = status;
    } catch (e) {
      if (current()) pull.error = e.message || "INVALID";
    }
  };
  const write = send();
  pullWrites.set(key, write);
  await write;
  pullWrites.delete(key);
  if (!current()) return;
  pull.pending = false;
  // Keep the command outcome separate from the reload's own notice.
  if (action === "collect") await loadDomain(pull);
  else renderReportPull();
}
const scheduleWrites = new Map();
let immediateScheduleConfirmation = null;
const schedulePhases = {
  NONE: "scheduleNone",
  PENDING: "schedulePending",
  APPLIED: "scheduleApplied",
  REFUSED: "scheduleRefused",
};
const scheduleFields = new Set([
  "format",
  "tenant",
  "node",
  "domain",
  "source",
  "profile",
  "service",
  "configurationDigest",
  "expiresUnix",
  "revision",
  "phase",
  "enabled",
  "intervalMinutes",
  "operationId",
  "orderDigest",
  "issuedUnix",
  "appliedUnix",
  "localRevision",
  "refusalReason",
  "minimumMinutes",
  "startNow",
]);
const scheduleTime = (n) => Number.isSafeInteger(n) && n > 0 && n <= 2 ** 40;
const scheduleInterval = (n) => Number.isInteger(n) && n >= 15 && n <= 525600;
function scheduleGrant(s, includeExpired = false) {
  const p = state.policy;
  if (
    state.loading ||
    !p ||
    !ownsReports(s) ||
    !samePullScope(p, s) ||
    p.configurationState !== "ACTIVE" ||
    !coverageID(p.configurationDigest) ||
    p.transferState !== "ACTIVE" ||
    state.deadlineReached ||
    !(domainDeadline(p) * 1000 > Date.now())
  )
    return null;
  // The endpoint identifies the receiver, not an arbitrary source chosen by the browser.
  const [g] = p.sources;
  if (
    p.sources.length !== 1 ||
    g?.ingress !== s.node ||
    g.state !== "ACTIVE" ||
    !p.nodes.some((n) => n.id === s.node && n.class === "trusted") ||
    !p.placement.edges?.some((e) => e.from === g.node && e.to === s.node && e.mode === "push")
  )
    return null;
  return coverageID(g.node) &&
    g.node !== s.node &&
    coverageID(g.profile) &&
    scheduleTime(g.expiresUnix) &&
    (includeExpired || g.expiresUnix * 1000 > Date.now())
    ? g
    : null;
}
function checkedSchedule(result, s, grant, policy) {
  const immediate = result?.format === "outpost-source-schedule-status-2";
  if (
    (!immediate && result?.format !== "outpost-source-schedule-status-1") ||
    (immediate
      ? result.startNow !== true || result.enabled !== true || result.phase === "NONE"
      : Object.hasOwn(result, "startNow")) ||
    Object.keys(result).some((key) => !scheduleFields.has(key)) ||
    !samePullScope(result, s) ||
    result.source !== grant.node ||
    result.profile !== grant.profile ||
    result.configurationDigest !== policy.configurationDigest ||
    !coverageID(result.service) ||
    !scheduleTime(result.expiresUnix) ||
    result.expiresUnix > Math.min(grant.expiresUnix, domainDeadline(policy)) ||
    !Number.isSafeInteger(result.revision) ||
    typeof result.enabled !== "boolean" ||
    typeof result.phase !== "string" ||
    !Object.hasOwn(schedulePhases, result.phase)
  )
    throw new Error("INVALID");
  if (result.phase === "REFUSED") {
    if (
      result.refusalReason !== "INTERVAL_BELOW_LOCAL_MINIMUM" ||
      !scheduleInterval(result.minimumMinutes) ||
      result.minimumMinutes <= result.intervalMinutes
    )
      throw new Error("INVALID");
  } else if ("refusalReason" in result || "minimumMinutes" in result) throw new Error("INVALID");
  if (result.phase === "NONE") {
    // A changed grant invalidates the order but retains its revision fence.
    if (
      result.revision < 0 ||
      result.enabled ||
      result.intervalMinutes !== 0 ||
      ["operationId", "orderDigest", "issuedUnix", "appliedUnix", "localRevision"].some(
        (key) => key in result,
      )
    )
      throw new Error("INVALID");
  } else {
    if (
      result.revision < 1 ||
      !scheduleInterval(result.intervalMinutes) ||
      !coverageID(result.operationId) ||
      !coverageID(result.orderDigest) ||
      !scheduleTime(result.issuedUnix) ||
      result.issuedUnix >= result.expiresUnix
    )
      throw new Error("INVALID");
    if (result.phase === "APPLIED") {
      if (
        !Number.isSafeInteger(result.localRevision) ||
        result.localRevision < 1 ||
        !scheduleTime(result.appliedUnix) ||
        result.appliedUnix < result.issuedUnix ||
        result.appliedUnix >= result.expiresUnix
      )
        throw new Error("INVALID");
    } else if ("appliedUnix" in result || "localRevision" in result) throw new Error("INVALID");
  }
  return result;
}
function scheduleDraft(s) {
  const view = state.schedule;
  if (
    !view?.status ||
    view.busy ||
    view.error ||
    view.expired ||
    view.grant !== scheduleGrant(s) ||
    view.status.expiresUnix * 1000 <= Date.now()
  )
    return null;
  return {
    actor: state.session.actor,
    status: view.status,
    mode: $("schedule-mode").value,
    minutes: $("schedule-minutes").value,
  };
}
function sameScheduleOrder(a, b) {
  // An installation receipt can arrive without changing the order. A refusal
  // changes what the owner must review, even when the revision stays the same.
  return [
    "tenant",
    "node",
    "domain",
    "source",
    "profile",
    "service",
    "configurationDigest",
    "expiresUnix",
    "revision",
    "operationId",
    "orderDigest",
    "issuedUnix",
    "intervalMinutes",
    "enabled",
    "startNow",
    "refusalReason",
    "minimumMinutes",
  ].every((key) => a[key] === b[key]);
}
function resetScheduleForm(status, draft = null) {
  // Keep only unsent choices after a report refresh. Never carry consent over.
  const keep =
    draft && draft.actor === state.session?.actor && sameScheduleOrder(draft.status, status);
  $("schedule-mode").value = keep ? draft.mode : "";
  $("schedule-first-start").value = "interval";
  $("schedule-minutes").value = keep
    ? draft.minutes
    : status?.phase === "REFUSED"
      ? ""
      : String(status?.intervalMinutes || 1440);
  clearScheduleConfirmation();
}
function clearScheduleConfirmation() {
  $("schedule-confirm").checked = false;
  immediateScheduleConfirmation = null;
}
function scheduleCanStartNow(status) {
  return (
    status?.phase === "NONE" ||
    status?.phase === "REFUSED" ||
    (status?.phase === "APPLIED" && !status.enabled)
  );
}
function renderScheduleStart(status) {
  const enabled = $("schedule-mode").value === "enable";
  const start = $("schedule-first-start");
  const allowed = scheduleCanStartNow(status);
  $("schedule-first-start-label").hidden = !enabled;
  start.disabled = !enabled || $("schedule-mode").disabled;
  $("schedule-first-start-now").disabled = !allowed;
  if ((!enabled || !allowed) && start.value !== "interval") {
    start.value = "interval";
    clearScheduleConfirmation();
  }
  const help = $("schedule-first-start-help");
  help.hidden = !enabled || (allowed && start.value !== "now");
  const guidance = help.hidden
    ? ""
    : tr(allowed ? "scheduleStartNowHelp" : "scheduleStartNeedsPause");
  if (help.textContent !== guidance) help.textContent = guidance;
  $("schedule-confirm-text").textContent = tr(
    enabled && allowed && start.value === "now" ? "scheduleConfirmNow" : "scheduleConfirm",
  );
}
const observationPhases = {
  READY: "observationReady",
  PAUSED: "observationPaused",
  RUNNING: "observationRunning",
  RETRY_WAIT: "observationWaiting",
};
const observationErrors = new Set([
  "CANCELLED",
  "TIMEOUT",
  "COPY_THRESHOLD_PENDING",
  "AUTHORITY_UNAVAILABLE",
  "CAPACITY",
  "SOURCE_CHANGED",
  "IO_UNAVAILABLE",
  "SCHEDULE_CHANGED",
  "EXPORT_NOT_ADVANCED",
  "REQUIRED_FILE_METADATA",
]);
const observationMessages = {
  LOADING: "loading",
  REFRESH: "observationRefresh",
  NONE: "observationNone",
  CURRENT: "observationCurrent",
  STALE: "observationStale",
  OFFLINE: "offline",
  DENIED: "pullDenied",
  UNAVAILABLE: "pullUnavailable",
  INVALID: "observationInvalid",
};
const observationScope = [
  "tenant",
  "node",
  "domain",
  "source",
  "profile",
  "revision",
  "orderDigest",
];
const observationViewFields = new Set([
  "format",
  ...observationScope,
  "configurationDigest",
  "state",
  "observation",
]);
const observationFields = new Set([
  "format",
  ...observationScope,
  "operationId",
  "localRevision",
  "observedUnix",
  "updatedUnix",
  "enabled",
  "hold",
  "blocked",
  "phase",
  "nextUnix",
  "retryUnix",
  "lastSequence",
  "lastGeneration",
  "lastCompletedUnix",
  "attempts",
  "errorCode",
  "signature",
]);

// The registry authenticates the source signature. Match its projection to
// this exact installation before showing even an empty or historical result.
function checkedObservation(data, order) {
  const matches = (item) => observationScope.every((key) => item[key] === order[key]);
  if (
    data?.format !== "outpost-source-observation-view-1" ||
    Object.keys(data).some((key) => !observationViewFields.has(key)) ||
    !matches(data) ||
    data.configurationDigest !== order.configurationDigest
  )
    throw new Error("INVALID");
  if (data.state === "NONE" && !Object.hasOwn(data, "observation")) return { state: "NONE" };
  const o = data.observation;
  const now = Math.floor(Date.now() / 1000);
  if (
    !["CURRENT", "STALE"].includes(data.state) ||
    o?.format !== "outpost-source-observation-1" ||
    Object.keys(o).some((key) => !observationFields.has(key)) ||
    !matches(o) ||
    o.operationId !== order.operationId ||
    !positiveInteger(o.localRevision) ||
    o.localRevision !== order.localRevision + (order.enabled && !o.enabled ? 1 : 0) ||
    (!order.enabled && o.enabled) ||
    !scheduleTime(o.observedUnix) ||
    o.observedUnix > now ||
    o.observedUnix >= order.expiresUnix ||
    !scheduleTime(o.updatedUnix) ||
    o.updatedUnix < order.appliedUnix ||
    o.updatedUnix > o.observedUnix ||
    ![o.enabled, o.hold, o.blocked].every((v) => typeof v === "boolean") ||
    (o.hold && o.enabled) ||
    typeof o.phase !== "string" ||
    !Object.hasOwn(observationPhases, o.phase) ||
    (o.phase === "PAUSED") !== !o.enabled ||
    !scheduleTime(o.nextUnix) ||
    (Object.hasOwn(o, "retryUnix") && !scheduleTime(o.retryUnix)) ||
    ![o.lastSequence, o.attempts].every((v) => Number.isSafeInteger(v) && v >= 0) ||
    (o.lastSequence === 0
      ? Object.hasOwn(o, "lastGeneration") || Object.hasOwn(o, "lastCompletedUnix")
      : !coverageID(o.lastGeneration) ||
        !scheduleTime(o.lastCompletedUnix) ||
        o.lastCompletedUnix > o.updatedUnix) ||
    (Object.hasOwn(o, "errorCode") && !observationErrors.has(o.errorCode)) ||
    typeof o.signature !== "string" ||
    !/^[A-Za-z0-9+/]{85}[AQgw]==$/.test(o.signature)
  )
    throw new Error("INVALID");
  return { state: data.state, sample: o, age: now - o.observedUnix };
}

function observationCurrent(view, order) {
  return (
    order?.phase === "APPLIED" &&
    state.schedule === view &&
    view.status === order &&
    !view.busy &&
    !view.error &&
    !view.expired &&
    view.policy === state.policy &&
    view.grant === scheduleGrant(scope()) &&
    order.expiresUnix * 1000 > Date.now()
  );
}

let observationTimer;
function renderSourceObservation() {
  clearTimeout(observationTimer);
  const view = state.schedule;
  const box = $("source-observation");
  const status = $("observation-status");
  const details = $("observation-details");
  box.hidden = !observationCurrent(view, view?.status);
  details.replaceChildren();
  status.textContent = "";
  delete status.dataset.state;
  if (box.hidden) return;
  const info = view.observation || { state: "REFRESH" };
  const o = info.sample;
  if (info.state === "CURRENT") {
    // The server can impose a shorter age. Never reclassify STALE as current.
    const remaining = (o.observedUnix + 120 + 1) * 1000 - Date.now();
    if (remaining <= 0) info.state = "STALE";
    else observationTimer = setTimeout(renderSourceObservation, remaining);
  }
  status.dataset.state = info.state;
  status.textContent = tr(observationMessages[info.state]);
  if (!o) return;
  const rows = [
    ["observed", date(o.observedUnix)],
    ["observationAge", `${info.age} ${tr("secondUnit")}`],
    ["observationUpdated", date(o.updatedUnix)],
    ["observationRevision", o.localRevision],
    ["status", tr(observationPhases[o.phase])],
    ["observationEnabled", tr(o.enabled ? "yes" : "no")],
    ["observationHold", tr(o.hold ? "yes" : "no")],
    ["observationBlocked", tr(o.blocked ? "yes" : "no")],
    [o.enabled ? "observationNext" : "observationPausedTime", date(o.nextUnix)],
  ];
  if (o.retryUnix) rows.push(["observationRetry", date(o.retryUnix)]);
  rows.push(
    ["attempts", o.attempts],
    ["error", o.errorCode || tr("observationNoCode")],
    ["observationLast", date(o.lastCompletedUnix)],
  );
  if (o.lastSequence)
    rows.push(["observationSequence", o.lastSequence], ["observationGeneration", o.lastGeneration]);
  if (o.hold) details.append(localized("p", "observationHeld"));
  else if (view.status.enabled && !o.enabled) details.append(localized("p", "observationReleased"));
  pairs(details, rows);
  details.append(localized("p", "observationHint", "muted"));
}

async function loadSourceObservation(view, s, signal) {
  const order = view.status;
  if (signal.aborted || !observationCurrent(view, order)) return;
  view.observation = { state: "LOADING" };
  renderSourceObservation();
  let info;
  try {
    const data = await api(`${domainPath(s)}/source-schedule/observation`, { signal });
    info = checkedObservation(data, order);
  } catch (e) {
    const code = ["OFFLINE", "DENIED", "INVALID"].includes(e.message) ? e.message : "UNAVAILABLE";
    info = { state: code };
  }
  if (signal.aborted || !observationCurrent(view, order)) return;
  view.observation = info;
  renderSourceObservation();
}

// Use the requested timing for fresh work. A pending operation may resume
// sooner, so timing guidance must never disable submission or change consent.
function renderFirstStart(order, now) {
  const due = $("schedule-first-due");
  due.hidden = !order?.enabled || order.phase !== "APPLIED";
  if (due.hidden) {
    due.textContent = "";
    delete due.dataset.unix;
    delete due.dataset.state;
  } else {
    const first = order.appliedUnix + (order.startNow ? 0 : order.intervalMinutes * 60);
    const late = !order.startNow && first >= order.expiresUnix;
    due.dataset.unix = String(first);
    due.dataset.state = order.startNow ? "requested" : late ? "insufficient" : "possible";
    const message =
      tr(order.startNow ? "scheduleFirstDueNow" : "scheduleFirstDue").replace(
        "{time}",
        date(first),
      ) + (late ? " " + tr("scheduleFirstWarning") : "");
    if (due.textContent !== message) due.textContent = message;
  }

  const warning = $("schedule-first-warning");
  const minutes = $("schedule-minutes").valueAsNumber;
  const cutoff =
    order &&
    $("schedule-mode").value === "enable" &&
    $("schedule-first-start").value === "interval" &&
    scheduleInterval(minutes) &&
    minutes >= (order.minimumMinutes ?? 15)
      ? order.expiresUnix - minutes * 60
      : null;
  warning.hidden = cutoff === null || now < cutoff;
  if (warning.hidden) {
    warning.textContent = "";
    delete warning.dataset.state;
  } else {
    warning.dataset.state = "insufficient";
    const message = tr("scheduleFirstWarning") + " " + tr("scheduleFirstDraft");
    if (warning.textContent !== message) warning.textContent = message;
  }
  return cutoff;
}

let scheduleTimer;
function checkScheduleDeadline() {
  clearTimeout(scheduleTimer);
  const view = state.schedule;
  const now = Date.now();
  const seconds = Math.floor(now / 1000);
  const current =
    view?.status &&
    !view.busy &&
    !view.error &&
    !view.expired &&
    view.policy === state.policy &&
    view.grant === scheduleGrant(scope()) &&
    seconds < view.status.expiresUnix;
  const cutoff = renderFirstStart(current ? view.status : null, seconds);
  if (!view?.status || view.expired) return;
  const remaining = view.status.expiresUnix * 1000 - now;
  if (remaining > 0) {
    const delay = cutoff !== null && cutoff > seconds ? cutoff * 1000 - now : remaining;
    scheduleTimer = setTimeout(checkScheduleDeadline, Math.min(delay, 60000));
    return;
  }
  // Earlier enrollment deadlines affect this panel alone. A clock rollback
  // cannot unlock the form without a fresh status from the service.
  view.expired = true;
  renderSchedule();
}
document.addEventListener("visibilitychange", checkScheduleDeadline);
window.addEventListener("pageshow", checkScheduleDeadline);
function renderSchedule() {
  const view = state.schedule;
  const panel = $("source-schedule");
  const details = $("schedule-details");
  const message = $("schedule-status");
  const p = view?.status;
  const active =
    view &&
    view.policy === state.policy &&
    view.grant === scheduleGrant(scope(), true) &&
    !(view.busy === "loading" && view.initial);
  panel.hidden = !active;
  renderSourceObservation();
  details.replaceChildren();
  message.textContent = "";
  if (active && (p?.expiresUnix ?? view.grant.expiresUnix) * 1000 <= Date.now())
    view.expired = true;
  const refused = active && !view.error && !view.expired && p?.phase === "REFUSED";
  const interval = $("schedule-minutes");
  interval.min = refused ? String(p.minimumMinutes) : "15";
  interval.labels[0].querySelector("span").textContent = refused
    ? `${tr("scheduleInterval")} (${interval.min}-${interval.max})`
    : tr("scheduleMinutes");
  if (refused) interval.setAttribute("aria-describedby", "schedule-status");
  else interval.removeAttribute("aria-describedby");
  checkScheduleDeadline();
  if (!active) {
    resetScheduleForm(null);
    return;
  }
  const issue = view.expired ? "scheduleExpired" : view.error;
  const focusExpired = view.expired && $("schedule-form").contains(document.activeElement);
  if (issue) resetScheduleForm(null);
  const blocked = Boolean(view.busy || issue || !p);
  $("schedule-form").hidden = !p || Boolean(view.expired);
  for (const id of ["schedule-mode", "schedule-minutes", "schedule-confirm"])
    $(id).disabled = blocked;
  $("schedule-send").setAttribute("aria-disabled", String(blocked));
  $("schedule-refresh").setAttribute("aria-disabled", String(Boolean(view.busy || view.expired)));
  renderScheduleStart(p);
  message.dataset.level = issue || (refused && !view.busy) ? "error" : "info";
  const status = tr(issue || view.busy || schedulePhases[p?.phase] || "pullInvalid");
  message.textContent = refused ? status.replace("{minutes}", interval.min) : status;
  if (focusExpired) {
    message.tabIndex = -1;
    message.focus();
  }
  if (!p) return;
  const rows = [
    ["tenant", p.tenant],
    ["domain", p.domain],
    ["source", p.source],
    ["scheduleReceiver", p.node],
    ["profile", p.profile],
    ["scheduleDigest", p.configurationDigest],
    ["scheduleService", p.service],
    ["revision", p.revision],
    ["expires", date(p.expiresUnix)],
  ];
  if (p.phase !== "NONE") {
    rows.push(
      ["scheduleIntent", tr(p.enabled ? "scheduleEnable" : "schedulePause")],
      ["scheduleInterval", p.intervalMinutes],
      ["operationId", p.operationId],
      ["scheduleIssued", date(p.issuedUnix)],
    );
    if (p.enabled)
      rows.push([
        "scheduleStartMode",
        tr(p.startNow ? "scheduleStartNow" : "scheduleStartInterval"),
      ]);
    if (p.phase === "APPLIED")
      rows.push(["scheduleInstalled", date(p.appliedUnix)], ["scheduleLocal", p.localRevision]);
    if (refused) rows.push(["scheduleMinimum", p.minimumMinutes]);
  }
  if (view.operation && view.operation !== p.operationId)
    rows.push(["scheduleLastRequest", view.operation]);
  pairs(details, rows);
}
function scheduleError(e) {
  if (e.message === "CONFLICT") return "scheduleChanged";
  if (e.message === "OFFLINE") return "offline";
  if (e.message === "STORAGE") return "storageError";
  return Object.hasOwn(pullErrors, e.message) ? pullErrors[e.message] : "pullInvalid";
}
async function loadSourceSchedule(draft = null) {
  const s = scope(),
    grant = scheduleGrant(s);
  if (!grant || state.schedule?.busy || state.schedule?.expired) return;
  const signal = state.abort.signal;
  const key = scopeKey();
  const view = { grant, policy: state.policy, busy: "loading", initial: !state.schedule };
  state.schedule = view;
  resetScheduleForm(null);
  renderSchedule();
  const current = () =>
    !signal.aborted &&
    state.schedule === view &&
    key === scopeKey() &&
    view.policy === state.policy &&
    grant === scheduleGrant(s);
  try {
    if (scheduleWrites.has(key)) await scheduleWrites.get(key);
    if (!current()) return;
    const data = await api(`${domainPath(s)}/source-schedule`, { signal });
    if (!current()) return;
    view.status = checkedSchedule(data, s, grant, view.policy);
    resetScheduleForm(view.status, draft);
  } catch (e) {
    if (!current()) return;
    // Only the complete management error document confirms that this scope
    // has no schedule endpoint. Other replies keep the read failure visible.
    if (e.absent) state.schedule = null;
    else view.error = scheduleError(e);
  } finally {
    view.busy = null;
    if (!signal.aborted) renderSchedule();
  }
  if (current()) void loadSourceObservation(view, s, signal);
}
async function sendSourceSchedule() {
  const view = state.schedule,
    s = scope(),
    key = scopeKey();
  const p = view?.status;
  const mode = $("schedule-mode").value,
    firstStart = $("schedule-first-start").value,
    minutes = Number($("schedule-minutes").value);
  const startNow = mode === "enable" && firstStart === "now";
  if (
    !p ||
    view.busy ||
    view.error ||
    view.expired ||
    !["enable", "pause"].includes(mode) ||
    (mode === "enable" && !["interval", "now"].includes(firstStart)) ||
    (startNow &&
      (!scheduleCanStartNow(p) ||
        immediateScheduleConfirmation?.status !== p ||
        immediateScheduleConfirmation.minutes !== minutes)) ||
    !scheduleInterval(minutes) ||
    (p.phase === "REFUSED" && minutes < p.minimumMinutes) ||
    !$("schedule-confirm").checked
  )
    return;
  const signal = state.abort.signal;
  const source = journal;
  const current = () =>
    !signal.aborted &&
    state.schedule === view &&
    !view.expired &&
    key === scopeKey() &&
    view.policy === state.policy &&
    view.grant === scheduleGrant(s) &&
    currentJournal(source);
  if (!current() || p.expiresUnix * 1000 <= Date.now()) return renderSchedule();
  const body = {
    format: startNow ? "outpost-source-schedule-control-2" : "outpost-source-schedule-control-1",
    ...(startNow ? { startNow: true } : {}),
    operationId: newID(),
    expectedRevision: p.revision,
    source: p.source,
    profile: p.profile,
    configurationDigest: p.configurationDigest,
    enabled: mode === "enable",
    intervalMinutes: minutes,
  };
  const url = `${domainPath(s)}/source-schedule`;
  const check = (r) => checkedSchedule(r, s, view.grant, view.policy);
  view.observation = null;
  view.busy = "pullPending";
  clearScheduleConfirmation();
  renderSchedule();
  const send = async () => {
    try {
      // Share the actor's dispatch lock. Schedule receipts live on the schedule
      // resource, never in the command/configuration receipt journal.
      journalSnapshot();
      await source.dispatch(async () => {
        if (!current()) return;
        await currentAuthority(
          { type: "source-schedule", tenant: s.tenant, accessDomains: [s.domain] },
          signal,
        );
        if (!current()) return;
        const latest = check(await api(url, { signal }));
        if (!current()) return;
        if (
          !sameScheduleOrder(latest, p) ||
          (startNow && !scheduleCanStartNow(latest)) ||
          p.expiresUnix * 1000 <= Date.now()
        )
          throw new Error("CONFLICT");
        view.operation = body.operationId;
        let result;
        try {
          result = await api(url, { method: "POST", body });
        } catch (e) {
          if (!current()) return;
          if (!["OFFLINE", "UNAVAILABLE"].includes(e.message)) throw e;
          view.busy = "scheduleChecking";
          renderSchedule();
          // A lost response is ambiguous. Read the current order once, never replay the write.
          view.error = "scheduleUnknown";
          result = await api(url, { signal });
        }
        if (!current()) return;
        const saved = check(result);
        if (
          saved.service !== p.service ||
          saved.operationId !== body.operationId ||
          saved.expiresUnix !== p.expiresUnix ||
          saved.revision !== p.revision + 1 ||
          saved.enabled !== body.enabled ||
          saved.startNow !== body.startNow ||
          saved.intervalMinutes !== minutes
        )
          throw new Error("INVALID");
        view.status = saved;
        view.error = null;
        resetScheduleForm(saved);
      });
    } catch (e) {
      if (current()) view.error ||= scheduleError(e);
    }
  };
  const write = send();
  scheduleWrites.set(key, write);
  await write;
  scheduleWrites.delete(key);
  view.busy = null;
  if (!signal.aborted) renderSchedule();
}

const capacityView = "outpost-management-report-view-9";
const historyView = "outpost-management-report-view-10";
const supportsCapacity = (r) => r?.format === capacityView || r?.format === historyView;
const peerRefused = (job) =>
  job.kind === "PEER" && job.phase === "BLOCKED" && job.errorCode === "CAPACITY_BLOCKED";

function validPeerCapacity(report) {
  if (!supportsCapacity(report))
    return report.jobs.every((job) => job && !Object.hasOwn(job, "peerCapacity"));
  const amount = (value, limit) =>
    typeof value === "string" && /^(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= limit;
  const seen = new Set();
  let measured = false;
  for (const job of report.jobs) {
    if (
      !coverageID(job?.operationId) ||
      seen.has(job.operationId) ||
      job.domain !== report.domain ||
      !coverageID(job.generation)
    )
      return false;
    seen.add(job.operationId);
    if (!Object.hasOwn(job, "peerCapacity")) continue;
    const c = job.peerCapacity;
    if (
      !peerRefused(job) ||
      job.completedBytes !== null ||
      job.totalBytes !== null ||
      !coverageTime(job.updatedUnix) ||
      job.updatedUnix > report.observedUnix ||
      !c ||
      typeof c !== "object" ||
      Array.isArray(c) ||
      Object.keys(c).length !== 5 ||
      !["PUSH", "PULL"].includes(c.direction) ||
      !positiveInteger(c.attempt) ||
      !amount(c.dataBytes, 1n << 60n) ||
      !amount(c.spoolBytes, 1n << 60n) ||
      !amount(c.sharedBytes, 1n << 61n) ||
      (c.dataBytes === "0" && c.spoolBytes === "0" && c.sharedBytes === "0")
    )
      return false;
    measured = true;
  }
  return measured || report.format === historyView;
}

// Keep the seven keyboard-navigable columns intact. A page turn replaces
// the notes with the same slice of the same validated report as the rows.
function renderPeerCapacity(container, grid, start) {
  const report = state.report;
  if (!report || state.loading || state.reportIssue) return;
  const jobs = report.jobs.slice(start, start + 50).filter(peerRefused);
  if (!jobs.length) return;
  const panel = el("div");
  panel.id = "peer-capacity";
  const hint = el("p", tr("peerCapacityHint"));
  hint.id = "peer-capacity-hint";
  if (report.state === "STALE") hint.prepend(tr("peerCapacityHistory") + " ");
  panel.append(localized("h4", "peerCapacity"), hint);
  grid.setAttribute("aria-describedby", hint.id);
  const formatter = new Intl.NumberFormat(lang);
  const bytes = (value) => formatter.format(BigInt(value));
  for (const job of jobs) {
    const c = job.peerCapacity;
    const fields = [
      ["operationId", job.operationId],
      ["generation", job.generation],
      ["peerRefusal", date(job.updatedUnix)],
    ];
    if (c) {
      const direction = tr(c.direction === "PUSH" ? "discoverySend" : "discoveryReceive");
      fields.push(
        ["mode", `${direction} (${c.direction})`],
        ["peerAttempt", c.attempt],
        ["peerData", bytes(c.dataBytes)],
        ["peerSpool", bytes(c.spoolBytes)],
        ["peerShared", bytes(c.sharedBytes)],
      );
    } else fields.push(["peerShortfall", null]);
    pairs(panel, fields);
  }
  container.append(panel);
}

function checkReport(r, s, policy = state.policy) {
  if (
    r.node !== s.node ||
    r.domain !== s.domain ||
    r.tenant !== s.tenant ||
    !Array.isArray(r.generations) ||
    r.generations.length > 256 ||
    !Array.isArray(r.jobs) ||
    r.jobs.length > 4096 ||
    (r.commands !== undefined && (!Array.isArray(r.commands) || r.commands.length > 2048)) ||
    typeof r.format !== "string" ||
    !/^outpost-management-report-view-([1-9]|10)$/.test(r.format) ||
    !validPeerCapacity(r) ||
    !validRestoreControls(r) ||
    !validDiscovery(r) ||
    !validExternalCopies(r)
  )
    throw new Error("INVALID");
  // The policy and report are separate reads. A policy change between them
  // can only downgrade a view, never turn historical evidence into current.
  if (r.format === historyView && r.state === "CURRENT" && !historyMatchesPolicy(r, policy))
    r.state = "STALE";
}
async function readDomainPolicy(s, signal) {
  const p = await api(`${domainPath(s)}/policy`, { signal });
  if (
    p.format !== "outpost-management-domain-policy-1" ||
    p.node !== s.node ||
    p.domain !== s.domain ||
    p.tenant !== s.tenant ||
    !Array.isArray(p.capabilities) ||
    !Array.isArray(p.nodes) ||
    !Array.isArray(p.sources) ||
    !Array.isArray(p.targets)
  )
    throw new Error("INVALID");
  return p;
}
async function loadDomain(pull = null, prepared = null) {
  if (!ID.test($("node").value) || !ID.test($("domain").value)) {
    notice("selectScope");
    return;
  }
  const s = scope(),
    key = scopeKey();
  const draft = scheduleDraft(s);
  clearEnrollment();
  const epoch = ++state.epoch;
  invalidateCommand();
  invalidateConfigPreview();
  state.loading = true;
  showLatestLogicalBytes();
  clearRestoreControl();
  $("peer-capacity")?.remove();
  $("jobs").querySelector("table")?.removeAttribute("aria-describedby");
  retentionPanel.sync();
  renderDiscovery();
  state.pull = pull;
  state.schedule = null;
  renderSchedule();
  renderReportPull();
  clearCoverage();
  renderCoverage();
  state.abort?.abort();
  state.abort = new AbortController();
  const signal = state.abort.signal;
  state.resolution = null;
  $("resolution-review").hidden = true;
  $("command-fields").disabled = true;
  renderQueueJobs();
  $("config-fields").disabled = true;
  renderEnrollment();
  renderOperations();
  notice("loading");
  let error = null;
  try {
    const p = prepared?.policy ?? (await readDomainPolicy(s, signal));
    if (epoch !== state.epoch || key !== scopeKey()) return;
    if (
      state.policy?.configurationRevision !== p.configurationRevision ||
      state.policy?.configurationDigest !== p.configurationDigest
    ) {
      clearRecoveryList();
      $("versions").value = "";
    }
    state.policy = p;
    state.deadlineReached = false;
  } catch (e) {
    if (epoch !== state.epoch) return;
    state.policy = null;
    error = e;
  }
  try {
    const r = prepared?.report ?? (await api(`${domainPath(s)}/report`, { signal }));
    if (epoch !== state.epoch || key !== scopeKey()) return;
    checkReport(r, s);
    rememberControlReport(r);
    r.verifiedRestores = new Map();
    if (r.commands?.some((c) => c?.kind === "restore" && c.phase === "COMPLETE")) {
      try {
        const proof = await api(`${domainPath(s)}/verified-restores`, { signal });
        r.verifiedRestores = verifiedRestoreProjection(r, proof);
      } catch {
        // The signed copy report remains useful when its restore summary is unavailable.
      }
    }
    if (epoch !== state.epoch || key !== scopeKey()) return;
    state.report = r;
    state.retrieved = Date.now();
    state.reportIssue = null;
  } catch (e) {
    if (epoch !== state.epoch) return;
    // A confirmed absence of a signed report is distinct from a failed read.
    state.reportIssue = e.absent ? "missing" : "failed";
    if (e.message === "DENIED") state.report = null;
    if (state.reportIssue === "failed") error = e;
  }
  state.loading = false;
  renderPolicy();
  renderReport();
  renderOperations();
  if (error) showError(error);
  else notice("loaded");
  if (!pull && ownsReports(s)) void loadReportPull(s, signal);
  if (scheduleGrant(s)) void loadSourceSchedule(draft);
}
let domainTimer;
function checkDomainDeadline() {
  clearTimeout(domainTimer);
  const warning = $("domain-expiry");
  if (!warning || state.loading || !state.policy) return;
  const remaining = domainDeadline(state.policy) * 1000 - Date.now();
  if (!state.deadlineReached && remaining > 0) {
    domainTimer = setTimeout(checkDomainDeadline, Math.min(remaining, 60000));
    return;
  }
  // The device clock can stop new actions, never change the server's observation.
  if (!warning.textContent) warning.textContent = tr("deadlineReached");
  if (state.deadlineReached) return;
  state.deadlineReached = true;
  showLatestLogicalBytes();
  retentionPanel.sync();
  renderDiscovery();
  renderSchedule();
  const moveFocus = document.activeElement?.closest(
    "#command-fields, #command-review, #generations tbody",
  );
  invalidateCommand();
  clearRecoveryList();
  $("command-fields").disabled = true;
  clearRestoreControl();
  renderQueueJobs();
  for (const button of $("generations").querySelectorAll("tbody button")) button.disabled = true;
  renderOperations();
  if (moveFocus) $("commands-title").focus();
}
document.addEventListener("visibilitychange", checkDomainDeadline);
function renderPolicy() {
  renderEnrollment();
  retentionPanel.sync();
  clearTimeout(domainTimer);
  renderSchedule();
  renderCoverage();
  const p = state.policy,
    box = $("policy-details");
  box.replaceChildren();
  $("policy-state").textContent = p
    ? `${tr("status")}: ${label(p.configurationState)} · ${tr("revision")}: ${p.configurationRevision}`
    : tr("policyAbsent");
  $("config-fields").disabled =
    state.loading ||
    !state.session?.roles.includes("owner") ||
    !ID.test($("tenant").value) ||
    !ID.test($("node").value);
  if (!p) {
    options("kind", []);
    $("command-fields").disabled = true;
    commandFields();
    return;
  }
  const until = domainDeadline(p);
  pairs(box, [
    ["repository", p.repository],
    ["epoch", p.writerEpoch],
    ["digest", p.configurationDigest],
    ["expires", date(p.expiresUnix)],
    ["offlineUntil", date(until)],
    [
      "transferState",
      until
        ? tr(p.transferState === "ACTIVE" ? "transferActive" : "transferInactive")
        : tr("unknown"),
    ],
    ["allowedClasses", p.placement.allowedClasses.map(label).join(", ")],
    ["holders", p.placement.holders.join(", ")],
    ["transit", (p.placement.transit || []).join(", ")],
  ]);
  if (until && p.transferState === "ACTIVE") {
    const warning = el("div");
    warning.id = "domain-expiry";
    warning.setAttribute("role", "status");
    box.append(warning);
    checkDomainDeadline();
  }
  for (const [title, headers, rows] of [
    [
      "sources",
      ["source", "profile", "ingress", "revision", "status", "expires"],
      p.sources.map((s) => [
        s.node,
        s.profile,
        s.ingress,
        s.revision,
        label(s.state),
        date(s.expiresUnix),
      ]),
    ],
    ["nodes", ["node", "class"], p.nodes.map((n) => [n.id, label(n.class)])],
    [
      "targets",
      ["target", "protocol", "maxObject"],
      p.targets.map((t) => [t.id, t.kind, t.maxObjectBytes]),
    ],
    [
      "routes",
      ["from", "to", "mode"],
      (p.placement.edges || []).map((e) => [e.from, e.to, e.mode]),
    ],
    [
      "cloudRoutes",
      ["node", "target"],
      (p.placement.cloudEdges || []).map((e) => [e.node, e.target]),
    ],
  ]) {
    box.append(el("h3", tr(title)));
    const div = el("div");
    table(div, headers, rows);
    box.append(div);
  }
  const kinds = [
    ...new Set(
      p.capabilities
        .filter((c) => c.expiresUnix > Math.floor(Date.now() / 1000))
        .flatMap((c) => c.kinds),
    ),
  ].filter((k) => ["pause", "resume", "retry", "scrub", "restore", "maintenance"].includes(k));
  $("command-fields").disabled = commandsBlocked() || !kinds.length;
  for (const action of ["pause", "resume"]) {
    if (restoreChoices(action).length) kinds.push(action + "Restore");
  }
  options(
    "kind",
    kinds.map((k) => [k, label(k)]),
    $("kind").value,
  );
  commandFields();
}
const coverageStates = {
  trusted: ["COMPLETE", "INCOMPLETE", "CORRUPT", "STALE", "UNKNOWN", "CONFLICT", "UNAVAILABLE"],
  untrusted: ["REPORTED_COMPLETE", "UNKNOWN"],
  external: ["COMPLETE", "HISTORICAL", "MISSING", "CORRUPT", "UNAVAILABLE", "UNKNOWN", "CONFLICT"],
};
const coverageLabels = {
  COMPLETE: "copyConfirmed",
  INCOMPLETE: "copyIncomplete",
  CORRUPT: "copyCorrupt",
  STALE: "copyStale",
  UNKNOWN: "unknown",
  CONFLICT: "copyConflict",
  REPORTED_COMPLETE: "copyReported",
  HISTORICAL: "copyHistorical",
  MISSING: "copyMissing",
  UNAVAILABLE: "copyUnavailable",
  NONE: "noCheck",
  CIPHERTEXT: "ciphertextCheck",
  DECRYPTED: "decryptedCheck",
};
const coverageID = (id) => typeof id === "string" && ID.test(id);
const positiveInteger = (v) => Number.isSafeInteger(v) && v > 0;
const coverageTime = (v) => positiveInteger(v) && v <= 2 ** 40;

function validCoverageItem(item, evaluated) {
  const {
    target,
    state,
    verification,
    observer,
    reportDigest,
    observedUnix,
    verifiedUnix,
    expiresUnix,
  } = item;
  const external = item.class === "external";
  if (
    !coverageID(target) ||
    typeof item.class !== "string" ||
    !Object.hasOwn(coverageStates, item.class) ||
    !coverageStates[item.class].includes(state) ||
    !["NONE", "CIPHERTEXT", "DECRYPTED"].includes(verification)
  )
    return false;
  if (state === "UNKNOWN" || (external && state === "CONFLICT"))
    return (
      verification === "NONE" &&
      [observer, reportDigest, observedUnix, verifiedUnix, expiresUnix].every(
        (v) => v === undefined,
      )
    );
  if (
    !coverageID(observer) ||
    !coverageID(reportDigest) ||
    !coverageTime(observedUnix) ||
    observedUnix > evaluated ||
    (verifiedUnix !== undefined && (!coverageTime(verifiedUnix) || verifiedUnix > observedUnix))
  )
    return false;
  if (external) {
    // A failed audit has a time too. A historical receipt never renews it.
    if (verification !== (state === "COMPLETE" ? "CIPHERTEXT" : "NONE")) return false;
    return (
      verifiedUnix !== undefined &&
      (state === "HISTORICAL"
        ? expiresUnix === undefined
        : coverageTime(expiresUnix) && expiresUnix > evaluated)
    );
  }
  return (
    observer === target &&
    expiresUnix === undefined &&
    (verification === "NONE"
      ? verifiedUnix === undefined
      : state === "COMPLETE" && verifiedUnix !== undefined)
  );
}

function validCoverage(data, policy, generation) {
  if (
    data.format !== "outpost-management-generation-coverage-1" ||
    data.generation !== generation ||
    !["tenant", "node", "domain", "repository", "configurationDigest"].every(
      (key) => coverageID(data[key]) && data[key] === policy[key],
    ) ||
    !positiveInteger(data.writerEpoch) ||
    data.writerEpoch !== policy.writerEpoch ||
    !positiveInteger(data.configurationRevision) ||
    data.configurationRevision !== policy.configurationRevision ||
    !positiveInteger(data.registryRevision) ||
    !coverageTime(data.evaluatedUnix) ||
    !Array.isArray(data.items) ||
    data.items.length < 1 ||
    data.items.length > 256 ||
    data.items.length !== data.assigned ||
    data.assigned !== policy.placement.holders.length + policy.targets.length
  )
    return false;
  const classes = new Map(policy.nodes.map((node) => [node.id, node.class]));
  const expected = new Set(policy.placement.holders.map((id) => classes.get(id) + "/" + id));
  for (const target of policy.targets) expected.add("external/" + target.id);
  const observers = new Set(
    policy.placement.cloudEdges
      .filter((edge) => classes.get(edge.node) === "trusted")
      .map((edge) => edge.node + "/" + edge.target),
  );
  let confirmed = 0;
  for (const item of data.items) {
    if (
      !item ||
      !validCoverageItem(item, data.evaluatedUnix) ||
      (item.class === "external" &&
        item.observer &&
        !observers.has(item.observer + "/" + item.target)) ||
      !expected.delete(item.class + "/" + item.target)
    )
      return false;
    if (item.state === "COMPLETE") confirmed++;
  }
  return !expected.size && confirmed === data.confirmed;
}

function clearCoverage() {
  state.coverage?.controller.abort();
  state.coverage = null;
  $("coverage-summary").textContent = "";
  $("coverage-results").replaceChildren();
  $("coverage-check").removeAttribute("aria-disabled");
}

function restoreHolder(item) {
  return item.class === "trusted" && item.state === "COMPLETE" && item.observer === item.target;
}

function holderGrant(policy) {
  const grant = commandCapability(policy, "restore");
  return (
    policy.transferState === "ACTIVE" &&
    domainDeadline(policy) > Math.floor(Date.now() / 1000) + 5 &&
    Array.isArray(grant?.kinds) &&
    typeof grant.authority === "string" &&
    grant.authority.trim().length > 0 &&
    coverageTime(grant.expiresUnix) &&
    grant.expiresUnix <= domainDeadline(policy)
  );
}

// Coverage describes copies, not command authority. Read the selected node's
// own policy and report before changing scope. Only the generation travels.
async function prepareHolder(current, item) {
  const { data, controller } = current;
  const { generation, tenant, domain } = data;
  const anchor = state.policy;
  const actor = state.session?.actor;
  const live = () =>
    state.coverage === current &&
    state.policy === anchor &&
    state.session?.actor === actor &&
    ownsReports(data) &&
    samePullScope(data, scope()) &&
    $("coverage-generation").value === generation;
  if (!live() || current.selecting || state.busy || !restoreHolder(item)) return;
  invalidateCommand();
  state.newAfter = null;
  $("command-summary").textContent = "";
  clearRecoveryList();
  for (const id of ["kind", "generation", "preset", "versions"]) $(id).value = "";
  commandFields();
  const target = { tenant, node: item.target, domain };
  const node = state.nodes.find((n) => n.node === target.node);
  if (!node) {
    notice("holderMissing", "error");
    if (!$("nodes-more").hidden) $("nodes-more").focus();
    return;
  }
  if (
    node.tenant !== tenant ||
    node.class !== "trusted" ||
    node.revoked !== false ||
    !node.domains.includes(domain)
  ) {
    notice("denied", "error");
    return;
  }
  const edit = state.edit;
  const ready = () => live() && edit === state.edit && !state.command && !state.busy;
  const { signal } = controller;
  current.selecting = true;
  $("coverage-summary").textContent = tr("loading");
  for (const action of $("coverage-results").querySelectorAll('button[data-i18n="prepareHolder"]'))
    action.setAttribute("aria-disabled", "true");
  try {
    await currentAuthority({ ...target, type: "restore-holder", accessDomains: [domain] }, signal);
    if (!ready()) return;
    const policy = await readDomainPolicy(target, signal);
    if (!ready()) return;
    if (!holderGrant(policy)) throw new Error("DENIED");
    const report = await api(`${domainPath(target)}/report`, { signal });
    if (!ready()) return;
    checkReport(report, target, policy);
    const fresh = await api(`${domainPath(data)}/generations/${generation}/coverage`, { signal });
    if (!ready()) return;
    const copies = report.generations.filter(
      (g) => g.target === target.node && g.generation === generation,
    );
    if (
      !validCoverage(fresh, anchor, generation) ||
      fresh.registryRevision < data.registryRevision ||
      fresh.evaluatedUnix < data.evaluatedUnix ||
      !fresh.items.some(
        (row) =>
          restoreHolder(row) &&
          row.target === target.node &&
          row.reportDigest === item.reportDigest &&
          row.observedUnix === item.observedUnix &&
          row.verification === item.verification &&
          row.verifiedUnix === item.verifiedUnix,
      ) ||
      policy.repository !== data.repository ||
      policy.writerEpoch !== data.writerEpoch ||
      policy.placement?.domain !== domain ||
      !Array.isArray(policy.placement.allowedClasses) ||
      !coverageID(policy.configurationDigest) ||
      (target.node === data.node &&
        (policy.configurationDigest !== data.configurationDigest ||
          policy.configurationRevision !== data.configurationRevision)) ||
      !assignedCopyObservation(report, policy, null) ||
      !positiveInteger(report.sequence) ||
      report.documentDigest !== item.reportDigest ||
      report.observedUnix !== item.observedUnix ||
      copies.length !== 1 ||
      !positiveInteger(copies[0].sequence) ||
      copies[0].status !== "COMPLETE" ||
      copies[0].metadataState ||
      copies[0].verification !== item.verification ||
      copies[0].verifiedUnix !== (item.verifiedUnix ?? 0)
    )
      throw new Error("HOLDER_CHANGED");
    if (!holderGrant(policy)) throw new Error("DENIED");
    const prepared = { policy, report };
    $("node").value = target.node;
    syncScopeID("node");
    const loading =
      target.node === data.node ? loadDomain(null, prepared) : selectNode(domain, prepared);
    const epoch = state.epoch;
    await loading;
    if (
      state.epoch !== epoch ||
      state.session?.actor !== actor ||
      !ownsReports(target) ||
      !samePullScope(target, scope()) ||
      state.policy !== policy ||
      state.report !== report ||
      state.reportIssue ||
      commandsBlocked() ||
      !holderGrant(policy)
    )
      return;
    $("kind").value = "restore";
    $("generation").value = generation;
    commandFields();
    notice("holderReady");
    $("preset").focus();
  } catch (e) {
    if (!ready()) {
      if (e.message === "DENIED" && samePullScope(data, scope()) && !ownsReports(data)) {
        notice("denied", "error");
        $("refresh").focus();
      }
      return;
    }
    if (e.message === "HOLDER_CHANGED") notice("holderChanged", "error");
    else showError(e);
    current.error = state.noticeKey;
    current.data = null;
    $("coverage-results").replaceChildren();
    $("coverage-check").focus();
  } finally {
    if (live()) {
      current.selecting = false;
      renderCoverage();
    }
  }
}

function renderCoverage() {
  const form = $("generation-coverage");
  // The standalone review page has no registry and must never offer a live lookup.
  form.hidden =
    location.protocol === "file:" ||
    !state.session?.roles.includes("owner") ||
    !state.policy ||
    state.loading;
  const current = state.coverage;
  if (form.hidden || !current) return;
  const summary = $("coverage-summary");
  const data = current.data;
  if (!data) {
    summary.textContent = tr(current.error || "loading");
    return;
  }
  const count = `${tr("confirmedCopies")} ${data.confirmed}/${data.assigned}`;
  summary.textContent = current.selecting
    ? tr("loading")
    : `${count} · ${tr("evaluated")} ${date(data.evaluatedUnix)}`;
  const results = $("coverage-results");
  const page = parseInt(results.querySelector(".table-wrap")?.dataset.page, 10) || 1;
  results.replaceChildren();
  pairs(results, [
    ["generation", data.generation],
    ["revision", data.configurationRevision],
    ["registryRevision", data.registryRevision],
  ]);
  const grid = el("div");
  results.append(grid);
  table(
    grid,
    [
      "target",
      "class",
      "status",
      "verification",
      "resultTime",
      "observer",
      "observed",
      "expires",
      "coverageAge",
      "reportDigest",
      "source",
    ],
    data.items.map((item, index) => {
      const time = item.verifiedUnix ?? item.observedUnix;
      return [
        item.target,
        label(item.class),
        tr(coverageLabels[item.state]),
        tr(coverageLabels[item.verification]),
        date(item.verifiedUnix),
        item.observer,
        date(item.observedUnix),
        date(item.expiresUnix),
        time ? data.evaluatedUnix - time : null,
        item.reportDigest,
        () => {
          if (!restoreHolder(item)) return el("span", "-");
          const action = button("prepareHolder", () => prepareHolder(current, item));
          action.setAttribute("aria-label", rowLabel("prepareHolder", index));
          action.disabled = !!current.selecting;
          return action;
        },
      ];
    }),
    (page - 1) * 50,
  );
}

async function checkCopies() {
  const generation = $("coverage-generation").value;
  const policy = state.policy;
  const s = scope();
  const key = scopeKey();
  const actor = state.session?.actor;
  if (
    $("generation-coverage").hidden ||
    $("coverage-check").hasAttribute("aria-disabled") ||
    !state.session?.roles.includes("owner") ||
    !policy ||
    state.loading ||
    !["tenant", "node", "domain"].every((key) => policy[key] === s[key]) ||
    !coverageID(generation)
  )
    return;
  clearCoverage();
  const request = { controller: new AbortController() };
  state.coverage = request;
  const current = () =>
    state.coverage === request &&
    state.policy === policy &&
    state.session?.actor === actor &&
    state.session?.roles.includes("owner") &&
    scopeKey() === key &&
    $("coverage-generation").value === generation;
  $("coverage-check").setAttribute("aria-disabled", "true");
  renderCoverage();
  try {
    const data = await api(`${domainPath(s)}/generations/${generation}/coverage`, {
      signal: request.controller.signal,
    });
    if (!current()) return;
    if (!validCoverage(data, policy, generation)) throw new Error("INVALID");
    request.data = data;
  } catch (e) {
    if (!current()) return;
    request.error =
      { DENIED: "denied", OFFLINE: "offline", UNAVAILABLE: "unavailable" }[e.message] ||
      "coverageInvalid";
  } finally {
    if (current()) {
      $("coverage-check").removeAttribute("aria-disabled");
      renderCoverage();
    }
  }
}

const externalAuditLabels = new Map([
  ["VERIFIED_CIPHERTEXT", "auditVerified"],
  ["MISSING", "auditMissing"],
  ["INVALID_CONTENT", "auditInvalid"],
  ["UNAVAILABLE", "auditUnavailable"],
]);

const discoveryReasons = new Map([
  ["CANCELED", ["RETRY_WAIT", "discoveryCanceled"]],
  ["DEADLINE", ["RETRY_WAIT", "discoveryDeadline"]],
  ["POLICY_EXPIRED", ["RETRY_WAIT", "discoveryPolicyExpired"]],
  ["RETRY_REQUIRED", ["RETRY_WAIT", "discoveryRetryNeeded"]],
  ["CAPACITY_BLOCKED", ["BLOCKED", "discoveryCapacity"]],
  ["POLICY_BLOCKED", ["BLOCKED", "discoveryPolicy"]],
  ["CONFLICT", ["BLOCKED", "discoveryConflict"]],
  ["DATA_INCOMPLETE", ["BLOCKED", "discoveryIncomplete"]],
  ["UPGRADE_REQUIRED", ["BLOCKED", "discoveryUpgrade"]],
]);
const discoveryPhases = new Map([
  ["PENDING", "discoveryPending"],
  ["DISCOVERED", "discoveryListed"],
  ["RETRY_WAIT", "discoveryRetry"],
  ["BLOCKED", "discoveryBlocked"],
]);

function validDiscovery(report) {
  if (
    report.format !== "outpost-management-report-view-7" &&
    !(supportsRestoreControl(report) && report.peerDiscoveryState !== undefined)
  ) {
    return report.peerDiscoveryState === undefined && report.peerDiscovery === undefined;
  }
  if (
    !Number.isSafeInteger(report.configurationRevision) ||
    report.configurationRevision <= 0 ||
    !["CURRENT", "STALE"].includes(report.state) ||
    !Number.isSafeInteger(report.observedUnix) ||
    report.observedUnix <= 0 ||
    report.observedUnix > 2 ** 40 ||
    report.externalState !== "OBSERVED"
  )
    return false;
  if (report.peerDiscoveryState === "UNAVAILABLE") return report.peerDiscovery === undefined;
  const rows = report.peerDiscovery;
  if (
    report.peerDiscoveryState !== "OBSERVED" ||
    !Array.isArray(rows) ||
    !rows.length ||
    rows.length > 128
  )
    return false;
  const seen = new Set();
  let prior = "";
  for (const row of rows) {
    if (
      !row ||
      !discoveryPhases.has(row.phase) ||
      typeof row.ruleId !== "string" ||
      !ID.test(row.ruleId) ||
      prior >= row.ruleId ||
      typeof row.peer !== "string" ||
      !ID.test(row.peer) ||
      row.peer === report.node ||
      !["push", "pull"].includes(row.mode) ||
      seen.has(row.mode + row.peer) ||
      !Number.isSafeInteger(row.generations) ||
      row.generations < 0 ||
      row.generations > 256 ||
      !Number.isSafeInteger(row.checkedUnix) ||
      row.checkedUnix < 0 ||
      row.checkedUnix > report.observedUnix ||
      Object.keys(row).some(
        (k) =>
          !["ruleId", "peer", "mode", "phase", "checkedUnix", "generations", "errorCode"].includes(
            k,
          ),
      )
    )
      return false;
    if (
      row.phase === "PENDING"
        ? row.checkedUnix !== 0 || row.generations !== 0
        : row.checkedUnix === 0
    )
      return false;
    if (row.phase === "RETRY_WAIT" || row.phase === "BLOCKED") {
      if (discoveryReasons.get(row.errorCode)?.[0] !== row.phase) return false;
    } else if (row.errorCode !== undefined) return false;
    prior = row.ruleId;
    seen.add(row.mode + row.peer);
  }
  return true;
}

function visiblePeer(row, policy) {
  if (!policy.nodes.some((n) => n?.id === row.peer)) return false;
  const [from, to] = row.mode === "push" ? [policy.node, row.peer] : [row.peer, policy.node];
  return policy.placement.edges.some(
    (edge) => edge?.mode === row.mode && edge.from === from && edge.to === to,
  );
}

function renderDiscovery() {
  const message = $("discovery-state"),
    grid = $("discovery-rows");
  grid.replaceChildren();
  const r = state.report,
    p = state.policy;
  const tell = (key) => {
    message.dataset.state = key;
    message.textContent = tr(key);
  };
  if (state.loading) return tell("loading");
  if (state.reportIssue === "failed") return tell("discoveryUnknown");
  if (state.reportIssue === "missing") return tell("discoveryAbsent");
  if (!r) return tell("discoveryChoose");
  if (r.peerDiscoveryState === undefined) return tell("discoveryLegacy");
  if (
    !p ||
    commandsBlocked() ||
    r.peerDiscoveryState !== "OBSERVED" ||
    p.configurationRevision !== r.configurationRevision ||
    p.node !== r.node ||
    p.domain !== r.domain ||
    p.tenant !== r.tenant ||
    !Array.isArray(p.placement?.edges) ||
    !r.peerDiscovery.every((row) => visiblePeer(row, p))
  )
    return tell("discoveryUnknown");
  tell(r.state === "STALE" ? "discoveryHistory" : "discoveryHint");
  if (r.state === "STALE") message.textContent += " " + tr("discoveryHint");
  table(
    grid,
    [
      "discoveryPeer",
      "mode",
      "status",
      "discoveryChecked",
      "discoveryFound",
      "discoveryReason",
      "discoveryRule",
    ],
    r.peerDiscovery.map((row) => {
      const pending = row.phase === "PENDING";
      const hint = row.errorCode
        ? tr(discoveryReasons.get(row.errorCode)[1]) + " (" + row.errorCode + ")"
        : tr(pending ? "discoveryWait" : "discoverySuccess");
      return [
        row.peer,
        tr(row.mode === "push" ? "discoverySend" : "discoveryReceive") +
          " (" +
          row.mode.toUpperCase() +
          ")",
        tr(discoveryPhases.get(row.phase)),
        date(row.checkedUnix),
        pending ? tr("unknown") : row.generations,
        hint,
        row.ruleId,
      ];
    }),
  );
}

const copyFields = new Set([
  "operationId",
  "generation",
  "target",
  "state",
  "verification",
  "verifiedUnix",
  "receiptDigest",
  "errorCode",
  "audit",
]);
function validUploadReceipt(copy, job) {
  if (copy.state === "OBSERVED_COMPLETE")
    return (
      ["full-target-readback", "cached-target-readback"].includes(copy.verification) &&
      coverageTime(copy.verifiedUnix) &&
      copy.verifiedUnix <= job.updatedUnix &&
      coverageID(copy.receiptDigest) &&
      copy.errorCode === undefined
    );
  return (
    copy.verification === "NONE" &&
    copy.verifiedUnix === 0 &&
    copy.receiptDigest === undefined &&
    copy.audit === undefined &&
    (copy.state === "UNCONFIRMED"
      ? copy.errorCode === undefined
      : copy.state === "UNAVAILABLE" &&
        typeof copy.errorCode === "string" &&
        /^[A-Z0-9_]{1,48}$/.test(copy.errorCode))
  );
}

function validExternalCopies(report) {
  if (/^outpost-management-report-view-[1-4]$/.test(report.format))
    return report.externalState === undefined && report.externalCopies === undefined;
  const { externalCopies: copies = [] } = report;
  if (
    report.externalState !== "OBSERVED" ||
    !Array.isArray(copies) ||
    copies.length > 4096 ||
    !coverageTime(report.observedUnix) ||
    !["CURRENT", "STALE"].includes(report.state)
  )
    return false;
  const history = report.format === historyView;
  const uploads = new Map();
  const operations = new Set();
  for (const job of report.jobs) {
    if (!coverageID(job?.operationId) || operations.has(job.operationId)) return false;
    operations.add(job.operationId);
    if (job.kind !== "UPLOAD") continue;
    if (
      job.domain !== report.domain ||
      !coverageID(job.generation) ||
      !coverageTime(job.updatedUnix) ||
      job.updatedUnix > report.observedUnix
    )
      return false;
    uploads.set(job.operationId, job);
  }
  if (copies.length !== uploads.size) return false;
  const audited = new Set();
  const targets = new Set();
  const generations = new Set();
  for (const copy of copies) {
    const job = uploads.get(copy?.operationId);
    if (
      !job ||
      job.generation !== copy.generation ||
      !coverageID(copy.target) ||
      Object.keys(copy).some((key) => !copyFields.has(key)) ||
      !validUploadReceipt(copy, job)
    )
      return false;
    uploads.delete(copy.operationId);
    // The scheduler excludes repairs, which are indistinguishable from normal
    // uploads here. Bind the audit to its exact operation, never infer a winner.
    if (copy.audit === undefined) continue;
    const pair = copy.target + "/" + copy.generation;
    if (
      job.phase !== "COMPLETE" ||
      !validExternalAudit(copy, report) ||
      audited.has(pair) ||
      (!history && targets.has(copy.target))
    )
      return false;
    audited.add(pair);
    targets.add(copy.target);
    generations.add(copy.generation);
    if (targets.size > 128 || (history && (generations.size > 16 || audited.size > 2048)))
      return false;
  }
  if (!history) return report.format !== "outpost-management-report-view-6" || audited.size > 0;
  return audited.size > targets.size;
}

function historyMatchesPolicy(report, policy) {
  if (
    !policy ||
    policy.configurationState !== "ACTIVE" ||
    policy.configurationRevision !== report.configurationRevision ||
    !Array.isArray(policy.placement?.cloudEdges) ||
    report.inventoryState !== "OBSERVED"
  )
    return false;
  const targets = new Set(
    policy.placement.cloudEdges.filter((e) => e?.node === report.node).map((e) => e.target),
  );
  const complete = new Map();
  for (const g of report.generations) {
    if (g.target !== report.node || g.status !== "COMPLETE" || g.metadataState) continue;
    if (!coverageID(g.generation) || !positiveInteger(g.sequence) || complete.has(g.sequence))
      return false;
    complete.set(g.sequence, g.generation);
  }
  // The service knows the configured window. The UI can enforce its maximum.
  const recent = new Set(
    [...complete.keys()]
      .sort((a, b) => b - a)
      .slice(0, 16)
      .map((seq) => complete.get(seq)),
  );
  return report.externalCopies.every(
    (c) => !c.audit || (targets.has(c.target) && recent.has(c.generation)),
  );
}

function validExternalAudit(copy, report) {
  const a = copy.audit;
  return (
    report.format !== "outpost-management-report-view-5" &&
    copy.state === "OBSERVED_COMPLETE" &&
    a &&
    Object.keys(a).length === 4 &&
    externalAuditLabels.has(a.state) &&
    [a.observedUnix, a.finishedUnix, a.expiresUnix].every(coverageTime) &&
    a.observedUnix >= copy.verifiedUnix &&
    a.finishedUnix >= a.observedUnix &&
    a.finishedUnix <= report.observedUnix &&
    a.expiresUnix > a.observedUnix &&
    a.expiresUnix - a.observedUnix <= 2592000 &&
    (a.state === "VERIFIED_CIPHERTEXT" || a.observedUnix === a.finishedUnix)
  );
}

function historicalAudits(report) {
  return (
    report.state !== "CURRENT" ||
    state.reportIssue ||
    !state.policy ||
    state.policy.configurationState !== "ACTIVE" ||
    (supportsCapacity(report) &&
      state.policy.configurationRevision !== report.configurationRevision)
  );
}

// Update only the visible cells, preserving the current page and keyboard focus.
let auditTimer;
function refreshAuditTimes() {
  clearTimeout(auditTimer);
  const report = state.report;
  if (!report) return;
  const now = Date.now();
  let next = Infinity;
  for (const cell of $("external-copies").querySelectorAll("[data-audit-expires]")) {
    const expires = Number(cell.dataset.auditExpires) * 1000;
    if (historicalAudits(report) || expires <= now || expires <= report.observedUnix * 1000) {
      cell.textContent = `${tr("auditStale")} · ${cell.textContent}`;
      delete cell.dataset.auditExpires;
    } else next = Math.min(next, expires);
  }
  if (Number.isFinite(next))
    auditTimer = setTimeout(refreshAuditTimes, Math.min(next - now, 2147483647));
}

function renderExternalCopies() {
  clearTimeout(auditTimer);
  const report = state.report;
  const supported = report?.externalState === "OBSERVED" && state.reportIssue !== "missing";
  const history = supported && report.format === historyView;
  const help = $("external-state");
  help.textContent = supported ? tr("externalHelp") : tr("externalUnknown");
  if (history) {
    help.append(" " + tr("externalHistory"));
    if (historicalAudits(report)) help.prepend(tr("externalHistorical") + " ");
  }
  const desired = new Set((state.policy?.targets || []).map((t) => t.id));
  const observations = supported ? [...(report.externalCopies || [])] : [];
  const local = new Map();
  if (history) {
    // A generation may have left this node. Never infer its order from a receipt time.
    for (const g of report.generations)
      if (g.target === report.node && coverageID(g.generation) && positiveInteger(g.sequence))
        local.set(g.generation, local.has(g.generation) ? null : g);
    const sequence = (c) => local.get(c.generation)?.sequence || 0;
    observations.sort(
      (a, b) =>
        a.target.localeCompare(b.target) ||
        sequence(b) - sequence(a) ||
        a.generation.localeCompare(b.generation) ||
        Number(Boolean(b.audit)) - Number(Boolean(a.audit)),
    );
  }
  const seen = new Set(observations.map((c) => c.target));
  for (const target of desired) if (!seen.has(target)) observations.push({ target });
  const rows = observations.map((c) => {
    const generation = local.get(c.generation);
    const status =
      c.state === "OBSERVED_COMPLETE"
        ? tr("observedComplete")
        : c.state === "UNCONFIRMED"
          ? tr("unconfirmedCopy")
          : c.state
            ? label(c.state)
            : tr("unknown");
    const audit = [
      (cell) => {
        if (!c.audit) return tr("unknown");
        cell.dataset.auditExpires = c.audit.expiresUnix;
        return tr(externalAuditLabels.get(c.audit.state));
      },
      () => date(c.audit?.observedUnix),
    ];
    const receipt = [
      status,
      c.verification ? label(c.verification) : tr("unknown"),
      () => date(c.verifiedUnix),
      c.operationId,
      desired.has(c.target) ? tr("currentAssignment") : tr("historicalAssignment"),
      c.errorCode || "-",
    ];
    return [
      c.target,
      generation ? generationLabel(generation) : c.generation,
      ...(history ? [...audit, ...receipt] : [...receipt, ...audit]),
    ];
  });
  const audit = ["externalAudit", "externalAuditObserved"];
  const receipt = [
    history ? "externalReceipt" : "status",
    "verification",
    "verified",
    "operationId",
    "assignment",
    "error",
  ];
  table(
    $("external-copies"),
    ["target", "generation", ...(history ? [...audit, ...receipt] : [...receipt, ...audit])],
    rows,
  );
}
function matchesRestoreCommand(command, generation, verifiedUnix, observedUnix) {
  return (
    command?.kind === "restore" &&
    command.phase === "COMPLETE" &&
    (command.verifiedObjects === undefined || command.verifiedObjects === 0) &&
    (command.totalObjects === undefined || command.totalObjects === 0) &&
    command.verification === "DECRYPTED" &&
    command.generation === generation &&
    command.verifiedUnix === verifiedUnix &&
    command.restore?.verifiedUnix === verifiedUnix &&
    command.restore?.restored?.generation === generation &&
    Number.isSafeInteger(verifiedUnix) &&
    verifiedUnix > 0 &&
    verifiedUnix <= observedUnix
  );
}
function verifiedRestoreProjection(report, proof) {
  const results = new Map();
  if (
    !proof ||
    proof.format !== "outpost-management-verified-restores-1" ||
    !ID.test(proof.documentDigest) ||
    proof.documentDigest !== report.documentDigest ||
    !Array.isArray(proof.items) ||
    proof.items.length > 256
  )
    return results;
  const commands = new Map(report.commands.map((command) => [command.operationId, command]));
  const generations = new Set(
    report.generations
      .filter((copy) => copy.target === report.node && copy.metadataState !== "UNAVAILABLE")
      .map((copy) => copy.generation),
  );
  for (const entry of proof.items) {
    if (!entry || entry.target !== report.node || !generations.has(entry.generation)) continue;
    const command = commands.get(entry.operationId);
    if (
      !matchesRestoreCommand(command, entry.generation, entry.verifiedUnix, report.observedUnix) ||
      !["WHOLE_GENERATION", "SELECTED_VERSIONS"].includes(entry.scope)
    )
      continue;
    if ((results.get(entry.generation)?.verifiedUnix || 0) >= entry.verifiedUnix) continue;
    const measurement = entry.logicalMeasurement;
    const measured = commands.get(measurement?.operationId);
    const validMeasurement =
      measurement &&
      typeof measurement.logicalBytes === "string" &&
      /^(0|[1-9][0-9]{0,17})$/.test(measurement.logicalBytes) &&
      BigInt(measurement.logicalBytes) <= 1n << 58n &&
      matchesRestoreCommand(
        measured,
        entry.generation,
        measurement.measuredUnix,
        entry.verifiedUnix,
      ) &&
      Number(measurement.logicalBytes) === measured.restore.restored.restored?.bytes &&
      (measurement.operationId !== entry.operationId || entry.scope === "WHOLE_GENERATION");
    results.set(entry.generation, {
      ...entry,
      logicalMeasurement: validMeasurement ? measurement : undefined,
    });
  }
  return results;
}
function assignedCopyObservation(report, p = state.policy, issue = state.reportIssue) {
  if (
    issue ||
    report.state !== "CURRENT" ||
    report.inventoryState !== "OBSERVED" ||
    !p ||
    p.configurationState !== "ACTIVE" ||
    p.tenant !== report.tenant ||
    p.node !== report.node ||
    p.domain !== report.domain ||
    !Number.isSafeInteger(p.configurationRevision) ||
    p.configurationRevision <= 0 ||
    p.configurationRevision !== report.configurationRevision ||
    !Array.isArray(p.placement?.holders) ||
    !p.placement.holders.includes(report.node) ||
    !p.nodes.some((node) => node.id === report.node && node.class === "trusted") ||
    !Number.isSafeInteger(report.observedUnix) ||
    report.observedUnix <= 0 ||
    !Number.isSafeInteger(p.expiresUnix) ||
    report.observedUnix >= p.expiresUnix
  )
    return "";
  return date(report.observedUnix);
}
function generationLabel(g) {
  const number = positiveInteger(g.sequence) ? g.sequence : tr("unknown");
  return `${tr("generationNumber")} ${number} · ${g.generation}`;
}

// As in latestCompleteSnapshotMetric, order the full local inventory by generation
// sequence. Neither the report number nor a later scrub advances the snapshot.
function latestLocalComplete(report) {
  if (
    report.inventoryState !== "OBSERVED" ||
    !coverageTime(report.observedUnix) ||
    !state.nodes.some((n) => n.node === report.node && n.class === "trusted" && !n.revoked)
  )
    return null;
  const ids = new Set();
  const sequences = new Set();
  let latest;
  for (const g of report.generations) {
    if (
      g.target !== report.node ||
      !coverageID(g.generation) ||
      !positiveInteger(g.sequence) ||
      ids.has(g.generation) ||
      sequences.has(g.sequence)
    )
      return null;
    ids.add(g.generation);
    sequences.add(g.sequence);
    if (g.status === "CORRUPT" || g.status === "INCOMPLETE") continue;
    if (
      g.status !== "COMPLETE" ||
      (g.metadataState !== undefined && g.metadataState !== "") ||
      !coverageTime(g.createdUnix) ||
      g.createdUnix > report.observedUnix
    )
      return null;
    if (!latest || g.sequence > latest.sequence) latest = g;
  }
  return latest;
}

function latestKnownComplete(report, latest) {
  if (!latest) return null;
  return [
    generationLabel(latest),
    `${tr("snapshotTime")} ${date(latest.createdUnix)}`,
    `${tr("reportTime")} ${date(report.observedUnix)}`,
  ].join(" · ");
}

// A newer selected restore can coexist with the last whole restore. Use the
// latter's exact count only for this copy, never as a filesystem total.
function latestLogicalMeasurement(report, latest, copyObservedAt) {
  const measurement = latest && report.verifiedRestores.get(latest.generation)?.logicalMeasurement;
  const p = state.policy;
  const until = p && domainDeadline(p);
  if (
    !measurement ||
    !copyObservedAt ||
    !until ||
    commandsBlocked() ||
    !positiveInteger(p.writerEpoch) ||
    report.observedUnix >= until ||
    measurement.measuredUnix < latest.createdUnix
  )
    return;
  const matches = report.commands.filter((c) => c.operationId === measurement.operationId);
  const [command] = matches;
  if (
    matches.length !== 1 ||
    command.generation !== latest.generation ||
    command.verifiedUnix !== measurement.measuredUnix ||
    command.restore?.restored?.sequence !== latest.sequence ||
    command.restore.restored.epoch !== p.writerEpoch ||
    restoredCommandBytes(command, report) !== measurement.logicalBytes
  )
    return;
  return measurement;
}

function showLatestLogicalBytes(measurement) {
  const cell = $("latest-logical-bytes");
  if (!cell) return;
  if (!measurement) {
    delete cell.dataset.bytes;
    cell.textContent = tr("unknown");
    return;
  }
  cell.dataset.bytes = measurement.logicalBytes;
  cell.textContent = `${measurement.logicalBytes} · ${tr("fullRestore")} ${date(measurement.measuredUnix)}`;
}

function restoredCommandBytes(c, report) {
  if (
    ![c.operationId, c.generation, c.envelopeDigest, c.resultDigest].every(coverageID) ||
    c.nextAttemptMillis !== 0 ||
    ["errorCode", "maintenance", "retentionProof"].some((key) => Object.hasOwn(c, key)) ||
    !matchesRestoreCommand(c, c.generation, c.verifiedUnix, report.observedUnix) ||
    !coverageTime(c.startedUnix) ||
    c.startedUnix > c.verifiedUnix ||
    !coverageTime(c.finishedUnix) ||
    c.finishedUnix < c.verifiedUnix ||
    c.finishedUnix > report.observedUnix
  )
    return;
  const receipt = c.restore;
  if (
    receipt.format !== "outpost-recovery-result-1" ||
    receipt.operation !== c.operationId ||
    receipt.binding !== c.envelopeDigest ||
    receipt.restored.checkpointMatch !== true
  )
    return;
  const bytes = receipt.restored.restored?.bytes;
  if (!Number.isInteger(bytes) || bytes < 0) return;
  if (Number.isSafeInteger(bytes)) return String(bytes);

  // The generation may retain an earlier whole restore's exact decimal count
  // alongside a later selection. Only the matching operation can use it.
  const measurement = report.verifiedRestores.get(c.generation)?.logicalMeasurement;
  if (
    measurement?.operationId === c.operationId &&
    measurement.measuredUnix === c.verifiedUnix &&
    Number(measurement.logicalBytes) === bytes
  )
    return measurement.logicalBytes;
}

function runningRestoreProgress(c, report) {
  return (
    c.kind === "restore" &&
    c.phase === "RUNNING" &&
    [c.generation, c.operationId, c.envelopeDigest].every(coverageID) &&
    coverageTime(report.observedUnix) &&
    coverageTime(c.startedUnix) &&
    c.startedUnix <= report.observedUnix &&
    c.finishedUnix === 0 &&
    positiveInteger(c.attempts) &&
    c.cleanupPending === true &&
    c.nextAttemptMillis === 0 &&
    c.verifiedUnix === 0 &&
    ["errorCode", "resultDigest", "verification", "restore", "maintenance", "retentionProof"].every(
      (key) => !Object.hasOwn(c, key),
    ) &&
    positiveInteger(c.totalObjects) &&
    c.totalObjects <= 4096 * 524288 &&
    Number.isSafeInteger(c.verifiedObjects) &&
    c.verifiedObjects >= 0 &&
    c.verifiedObjects <= c.totalObjects
  );
}

function commandProgress(c, report, restoreHelp) {
  if (runningRestoreProgress(c, report)) {
    restoreHelp.add("restoreBlocksHelp");
    return `${tr("restoreBlocks")} ${c.verifiedObjects} / ${c.totalObjects}`;
  }
  if (c.kind === "scrub")
    return positiveInteger(c.totalObjects) &&
      Number.isSafeInteger(c.verifiedObjects) &&
      c.verifiedObjects >= 0 &&
      c.verifiedObjects <= c.totalObjects
      ? `${c.verifiedObjects} / ${c.totalObjects}`
      : tr("unknown");
  if (c.phase !== "COMPLETE" || !coverageTime(report.observedUnix)) return tr("unknown");
  if (c.kind === "restore") {
    const bytes = restoredCommandBytes(c, report);
    if (bytes === undefined) return tr("unknown");
    restoreHelp.add("restoreElapsedHelp");
    return `${bytes} ${tr("byteUnit")} · ${tr("restoreElapsed")} ${c.finishedUnix - c.startedUnix} ${tr("secondUnit")}`;
  }
  if (
    (c.kind === "maintenance" || c.kind === "retention") &&
    coverageTime(c.startedUnix) &&
    coverageTime(c.finishedUnix) &&
    c.startedUnix <= c.finishedUnix &&
    c.finishedUnix <= report.observedUnix
  )
    return `${c.finishedUnix - c.startedUnix} ${tr("secondUnit")}`;
  return tr("unknown");
}

function jobProgress(j) {
  const valid = Number.isSafeInteger(j.completedBytes) && Number.isSafeInteger(j.totalBytes);
  if (j.kind === "PEER" && j.phase === "RUNNING") {
    if (!valid || j.completedBytes < 0 || j.totalBytes <= 0 || j.completedBytes > j.totalBytes)
      return tr("unknown");
    return `${j.completedBytes} / ${j.totalBytes} ${tr("bytes")} · ${tr("peerProgress")}`;
  }
  return `${text(j.completedBytes)} / ${text(j.totalBytes)} ${tr("bytes")}${
    j.kind === "UPLOAD" && valid ? ` · ${tr("uploadProgress")}` : ""
  }`;
}

function renderReport() {
  renderReportPull();
  renderDiscovery();
  const r = state.report;
  $("report-state").textContent = r
    ? `${tr("reportState")}: ${label(r.state)}${state.reportIssue ? ` · ${tr("lastKnown")}` : ""}`
    : tr("reportAbsent");
  $("report-age").textContent = r
    ? `${tr("observed")}: ${date(r.observedUnix)} · ${tr("retrieved")}: ${date(Math.floor(state.retrieved / 1000))} · ${tr("reportSequence")}: ${r.sequence} · ${tr("inventory")}: ${label(r.inventoryState)}`
    : "";
  $("space").replaceChildren();
  $("generation-list").replaceChildren();
  for (const id of ["generations", "jobs", "command-results"]) $(id).replaceChildren();
  $("restore-progress-help")?.remove();
  renderExternalCopies();
  if (!r) return;
  const s = r.space || {};
  const latest = latestLocalComplete(r);
  const space = pairs($("space"), [
    ["space", label(s.state)],
    ["spaceScope", s.scope],
    ["accounted", s.accountedBytes],
    ["logical", s.logicalBytes],
    ["physical", s.physicalBytes],
    ["free", s.freeBytes],
    ["reserved", s.reservedBytes],
    ["observed", date(s.observedUnix)],
    ["latestKnownComplete", latestKnownComplete(r, latest)],
  ]);
  const copyObservedAt = assignedCopyObservation(r);
  const bytes = el("dd");
  bytes.id = "latest-logical-bytes";
  space.append(localized("dt", "latestLogicalBytes"), bytes);
  showLatestLogicalBytes(latestLogicalMeasurement(r, latest, copyObservedAt));
  for (const g of r.generations)
    if (ID.test(g.generation)) $("generation-list").append(new Option(g.generation, g.generation));
  table(
    $("generations"),
    [
      "generation",
      "target",
      "status",
      "created",
      "verification",
      "verified",
      "restored",
      "metadata",
      "objects",
      "logical",
      "pinned",
      "recoveryScope",
    ],
    r.generations.map((g, index) => [
      generationLabel(g),
      g.target,
      copyObservedAt && g.target === r.node && g.status === "COMPLETE" && !g.metadataState
        ? `${label(g.status)} · ${tr("copyReportedAt")} ${copyObservedAt}`
        : label(g.status),
      date(g.createdUnix),
      label(g.verification),
      date(g.verifiedUnix),
      () => {
        const restore = g.target === r.node ? r.verifiedRestores.get(g.generation) : undefined;
        if (restore)
          return `${date(restore.verifiedUnix)} · ${tr(restore.scope === "WHOLE_GENERATION" ? "restoredWhole" : "restoredSelection")}`;
        if (g.target === r.node && g.restoreVerifiedUnix)
          return `${date(g.restoreVerifiedUnix)} · ${tr("restoredScopeUnknown")}`;
        return tr("noRestore");
      },
      label(g.metadataState || "OBSERVED"),
      g.metadataState === "UNAVAILABLE" ? tr("unknown") : g.objects,
      () => {
        const restore = g.target === r.node ? r.verifiedRestores.get(g.generation) : undefined;
        const measurement = restore?.logicalMeasurement;
        return measurement
          ? `${measurement.logicalBytes} · ${date(measurement.measuredUnix)}`
          : tr("unknown");
      },
      tr(g.pinned ? "yes" : "no"),
      () => {
        const b = button("selectedGeneration", () => {
          const generation = $("generation");
          if (generation.value !== g.generation) {
            clearRecoveryList();
            $("versions").value = "";
            syncRecoveryOptions();
          }
          generation.value = g.generation;
          if (!$("generation-coverage").hidden && $("coverage-generation").value !== g.generation) {
            clearCoverage();
            $("coverage-generation").value = g.generation;
          }
          invalidateCommand();
          $("commands").scrollIntoView();
          (generation.matches(":disabled") ? $("commands-title") : generation).focus();
        });
        b.setAttribute("aria-label", rowLabel("selectedGeneration", index));
        b.disabled = $("command-fields").disabled;
        return b;
      },
    ]),
  );
  table(
    $("jobs"),
    ["operationId", "kind", "generation", "status", "progress", "observed", "error"],
    r.jobs.map((j) => [
      j.operationId,
      label(j.kind),
      j.generation,
      label(j.phase),
      jobProgress(j),
      date(j.updatedUnix),
      jobError(j, r),
    ]),
  );
  const restoreHelp = new Set();
  const progress = (r.commands || []).map((c) => commandProgress(c, r, restoreHelp));
  if (restoreHelp.size) {
    const help = el("p", [...restoreHelp].map(tr).join(" "), "muted");
    help.id = "restore-progress-help";
    $("command-results").after(help);
  }
  table(
    $("command-results"),
    [
      "operationId",
      "kind",
      "status",
      "generation",
      "progress",
      "started",
      "finished",
      "attempts",
      "error",
      "details",
    ],
    (r.commands || []).map((c, index) => [
      c.operationId,
      label(c.kind),
      c.restoreControl && !state.reportIssue && r.state === "CURRENT"
        ? label(c.phase) + " · " + tr(restoreLabels.get(c.restoreControl))
        : label(c.phase),
      c.generation,
      progress[index],
      date(c.startedUnix),
      date(c.finishedUnix),
      c.attempts,
      c.kind === "restore" && c.errorCode === "RESTORE_ATTEMPTS_EXHAUSTED"
        ? c.errorCode + " · " + tr("restoreAttemptsExhausted")
        : c.errorCode || "-",
      () => {
        const d = el("details");
        const summary = el("summary", tr("workerResult"));
        summary.setAttribute("aria-label", rowLabel("workerResult", index));
        d.append(summary, el("pre", JSON.stringify(c, null, 2)));
        return d;
      },
    ]),
  );
}
function commandCapability(policy, kind) {
  return policy.capabilities.find(
    (c) => c.kinds.includes(kind) && c.expiresUnix > Math.floor(Date.now() / 1000) + 5,
  );
}

// Keep the two individual actions separate from the optional job field.
// An empty job means the entire domain, which is never a restore fallback.
const restoreView = "outpost-management-report-view-8";
const supportsRestoreControl = (r) => r?.format === restoreView || supportsCapacity(r);
const restoreLabels = new Map([
  ["AVAILABLE", "restoreAvailable"],
  ["PAUSING", "restorePausing"],
  ["PAUSED", "restorePaused"],
  ["LOCKED", "restoreLocked"],
]);
function validRestoreControls(r) {
  const rows = r.commands || [];
  if (!supportsRestoreControl(r))
    return rows.every((c) => c && !Object.hasOwn(c, "restoreControl"));
  if (
    (r.format === restoreView && !Array.isArray(r.commands)) ||
    !positiveInteger(r.configurationRevision) ||
    !positiveInteger(r.sequence) ||
    !coverageID(r.documentDigest) ||
    !coverageTime(r.observedUnix) ||
    !["CURRENT", "STALE"].includes(r.state) ||
    r.externalState !== "OBSERVED"
  )
    return false;
  const seen = new Set();
  let hasControl = false;
  for (const c of rows) {
    if (!coverageID(c?.operationId) || seen.has(c.operationId)) return false;
    seen.add(c.operationId);
    if (!Object.hasOwn(c, "restoreControl")) continue;
    if (
      c.kind !== "restore" ||
      !restoreLabels.has(c.restoreControl) ||
      !["QUEUED", "RETRY_WAIT", "RUNNING"].includes(c.phase) ||
      (c.restoreControl === "PAUSING" && c.phase !== "RUNNING") ||
      (c.restoreControl === "PAUSED" && c.phase === "RUNNING") ||
      !coverageID(c.envelopeDigest) ||
      !coverageID(c.generation) ||
      !coverageTime(c.startedUnix) ||
      c.startedUnix > r.observedUnix ||
      c.finishedUnix !== 0 ||
      c.verifiedUnix !== 0 ||
      ![c.attempts, c.nextAttemptMillis].every((v) => Number.isSafeInteger(v) && v >= 0) ||
      c.nextAttemptMillis > 2 ** 50 ||
      (Object.hasOwn(c, "cleanupPending") ? c.cleanupPending : false) !== c.attempts > 0 ||
      (c.attempts === 0 && (c.phase !== "QUEUED" || c.restoreControl === "LOCKED")) ||
      (c.nextAttemptMillis !== 0) !== (c.phase === "RETRY_WAIT") ||
      ["restore", "maintenance", "retentionProof", "resultDigest", "verification"].some((key) =>
        Object.hasOwn(c, key),
      ) ||
      ((c.totalObjects !== 0 || c.verifiedObjects !== 0) && !runningRestoreProgress(c, r))
    )
      return false;
    hasControl = true;
  }
  return hasControl || supportsCapacity(r);
}
function restoreAction() {
  const value = $("kind").value;
  return value === "pauseRestore" ? "pause" : value === "resumeRestore" ? "resume" : null;
}
function restoreChoices(action) {
  const report = state.report;
  if (
    !["pause", "resume"].includes(action) ||
    !supportsRestoreControl(report) ||
    queueJobDeadline(action) <= Date.now() ||
    !state.nodes.some((n) => n.node === report.node && n.class === "trusted" && !n.revoked)
  )
    return [];
  return (report.commands || []).filter(
    (c) => c.restoreControl === (action === "pause" ? "AVAILABLE" : "PAUSED"),
  );
}
function followsReport(next, current) {
  return next.sequence > current.sequence
    ? next.observedUnix >= current.observedUnix
    : next.sequence === current.sequence &&
        next.documentDigest === current.documentDigest &&
        next.observedUnix === current.observedUnix;
}
function rememberControlReport(r) {
  if (!state.controlHead && !supportsRestoreControl(r)) return;
  const previous = state.controlHead || state.report;
  if (previous && !followsReport(r, previous)) throw new Error("RESTORE_CHANGED");
  const { sequence, documentDigest, observedUnix } = r;
  state.controlHead = { sequence, documentDigest, observedUnix };
}
function isRestoreControl(record) {
  return (
    record.type === "command" &&
    (record.restoreControl === true ||
      Object.hasOwn(record.body, "restoreOperationId") ||
      Object.hasOwn(record.body, "restoreEnvelopeDigest"))
  );
}
function sameControl(a, b) {
  return (
    isRestoreControl(a) &&
    isRestoreControl(b) &&
    a.node === b.node &&
    a.fingerprint === b.fingerprint &&
    [
      "kind",
      "tenant",
      "domain",
      "expectedConfigurationRevision",
      "restoreOperationId",
      "restoreEnvelopeDigest",
    ].every((key) => a.body[key] === b.body[key])
  );
}
function currentControl(record) {
  const b = record.body;
  return (
    commandInView(record) &&
    b.operationId !== b.restoreOperationId &&
    b.expectedConfigurationRevision === state.policy?.configurationRevision &&
    !["job", "generation", "preset", "versions", "maintenancePermit", "retentionGrant"].some(
      (key) => Object.hasOwn(b, key),
    ) &&
    restoreChoices(b.kind).some(
      (c) => c.operationId === b.restoreOperationId && c.envelopeDigest === b.restoreEnvelopeDigest,
    )
  );
}
// CURRENT describes the time of the read. A new report may advance progress,
// but it must still authorize this exact operation and signed envelope.
async function recheckControl(record, interrupted) {
  const r = await api(`${domainPath(record)}/report`, { signal: state.abort.signal });
  if (interrupted()) return;
  checkReport(r, record);
  rememberControlReport(r);
  const b = record.body;
  if (
    !supportsRestoreControl(r) ||
    r.state !== "CURRENT" ||
    r.configurationRevision !== b.expectedConfigurationRevision ||
    !r.commands?.some(
      (c) =>
        c.operationId === b.restoreOperationId &&
        c.envelopeDigest === b.restoreEnvelopeDigest &&
        state.report.commands.some(
          (old) => old.operationId === c.operationId && old.generation === c.generation,
        ) &&
        c.restoreControl === (b.kind === "pause" ? "AVAILABLE" : "PAUSED"),
    )
  )
    throw new Error("RESTORE_CHANGED");
}
let restoreTimer;
function clearRestoreControl() {
  clearTimeout(restoreTimer);
  const pick = $("restore-control");
  pick.replaceChildren();
  pick.closest("label").hidden = true;
  pick.required = false;
  pick.disabled = true;
  if (restoreAction()) $("kind").value = "";
}
function renderRestoreControl() {
  clearTimeout(restoreTimer);
  const action = restoreAction();
  if (!action) return clearRestoreControl();
  const rows = restoreChoices(action);
  const pick = $("restore-control");
  if (!rows.length) {
    invalidateCommand();
    clearRestoreControl();
    return;
  }
  options(
    "restore-control",
    rows.map((c) => [c.operationId, c.operationId + " · " + tr("generation") + " " + c.generation]),
    pick.value,
  );
  pick.closest("label").hidden = false;
  pick.required = true;
  restoreTimer = setTimeout(
    () => {
      const focused = document.activeElement?.closest("#command-fields, #command-review");
      renderPolicy();
      if (!restoreAction()) {
        invalidateCommand();
        if (focused) ($("kind").matches(":disabled") ? $("commands-title") : $("kind")).focus();
      }
      renderOperations();
    },
    Math.min(2147483647, queueJobDeadline(action) - Date.now()),
  );
}

// The picker is a shortcut for the editable ID field. Never clear that field
// when a report or grant changes: a blank pause or resume targets the domain.
function queueJobDeadline(kind) {
  const r = state.report,
    p = state.policy,
    s = scope();
  if (
    !["pause", "resume", "retry"].includes(kind) ||
    commandsBlocked() ||
    $("command-fields").disabled ||
    state.reportIssue ||
    r?.state !== "CURRENT" ||
    r.tenant !== s.tenant ||
    r.domain !== s.domain ||
    r.node !== s.node ||
    p.tenant !== s.tenant ||
    p.domain !== s.domain ||
    p.node !== s.node ||
    !positiveInteger(p.configurationRevision) ||
    p.configurationRevision !== r.configurationRevision ||
    !state.session?.roles.some((role) => role === "owner" || role === "operator") ||
    !state.session.scopes.some((item) => item.tenant === s.tenant && item.domain === s.domain)
  )
    return 0;
  const grant = commandCapability(p, kind);
  if (!grant || !positiveInteger(grant.expiresUnix) || !positiveInteger(p.expiresUnix)) return 0;
  return Math.min(grant.expiresUnix - 5, p.expiresUnix, domainDeadline(p) ?? p.expiresUnix) * 1000;
}
function selectableJob(j, kind, domain) {
  return (
    j.domain === domain &&
    typeof j.operationId === "string" &&
    ID.test(j.operationId) &&
    ["PEER", "UPLOAD"].includes(j.kind) &&
    (kind === "retry"
      ? j.phase === "BLOCKED"
      : ["QUEUED", "RUNNING", "RETRY_WAIT", "PAUSED", "BLOCKED"].includes(j.phase))
  );
}
function syncQueueJob() {
  const pick = $("queue-job");
  pick.value = $("job").value;
  if (pick.selectedIndex < 0) pick.selectedIndex = 0;
}
let queueJobTimer;
function renderQueueJobs() {
  clearTimeout(queueJobTimer);
  const pick = $("queue-job"),
    kind = $("kind").value,
    report = state.report;
  const deadline = queueJobDeadline(kind);
  const choices = document.createDocumentFragment();
  if (deadline > Date.now()) {
    report.jobs.forEach((j, i) => {
      if (!selectableJob(j, kind, report.domain)) return;
      const type = tr(j.kind === "PEER" ? "peerJob" : "uploadJob");
      choices.append(
        new Option(`${i + 1} · ${type} · ${label(j.phase)} · ${j.operationId}`, j.operationId),
      );
    });
  }
  const hide = !choices.childElementCount;
  if (hide && document.activeElement === pick)
    ($("kind").matches(":disabled") ? $("commands-title") : $("kind")).focus();
  pick.disabled = hide;
  pick.closest("label").hidden = hide;
  if (hide) {
    pick.replaceChildren();
    return;
  }
  pick.replaceChildren(new Option(tr("manualJob"), ""), choices);
  syncQueueJob();
  queueJobTimer = setTimeout(renderQueueJobs, Math.min(2147483647, deadline - Date.now()));
}
function chooseQueueJob() {
  const id = $("queue-job").value,
    kind = $("kind").value;
  if (!id) return;
  if (
    state.busy ||
    queueJobDeadline(kind) <= Date.now() ||
    !state.report.jobs.some(
      (j) => j.operationId === id && selectableJob(j, kind, state.report.domain),
    )
  ) {
    renderQueueJobs();
    return;
  }
  invalidateCommand();
  $("job").value = id;
}
// Only version IDs can enter a command. Private names and search terms stay in
// this tab and disappear together with their generation or policy binding.
let localList = null;
let listRequest = 0;
const perListPage = 20;
function listMessage(code = "", key = "") {
  const box = $("restore-list-status");
  box.dataset.state = code;
  if (key) box.dataset.i18n = key;
  else delete box.dataset.i18n;
  box.textContent = key ? tr(key) : "";
}
function listScope() {
  return JSON.stringify([
    state.session?.actor,
    scopeKey(),
    state.policy?.configurationRevision,
    $("generation").value,
  ]);
}
function clearRecoveryList() {
  listRequest++;
  if (localList) $("versions").value = "";
  localList = null;
  $("restore-whole").checked = false;
  $("versions").readOnly = false;
  for (const id of ["restore-list-input", "restore-list-sha256", "restore-list-filter"])
    $(id).value = "";
  $("restore-list-panel").hidden = true;
  $("restore-list-only").checked = false;
  $("restore-list-choices").replaceChildren();
  $("restore-list-count").replaceChildren();
  listMessage();
}
function syncRecoveryOptions() {
  const active = $("kind").value === "restore";
  if (
    !active ||
    (localList && localList.scope !== listScope()) ||
    (!state.loading && commandsBlocked())
  )
    clearRecoveryList();
  $("restore-whole-label").hidden = $("restore-picker").hidden = !active;
  const manual = !localList && $("versions").value.trim() !== "";
  const whole = $("restore-whole");
  const reading = $("restore-list-status").dataset.state === "reading";
  whole.disabled = !active || manual || !!localList || reading;
  if (whole.disabled) whole.checked = false;
  const locked = manual || whole.checked;
  $("versions").readOnly = !!localList || reading;
  for (const id of ["restore-list-open", "restore-list-input", "restore-list-sha256"])
    $(id).disabled = !active || !!localList || locked || reading;
  if (locked) listMessage("locked", "listLocked");
  else if ($("restore-list-status").dataset.state === "locked") listMessage();
}
function listMatches() {
  const needle = $("restore-list-filter").value.toLowerCase();
  const only = $("restore-list-only").checked;
  return localList.entries.filter(
    (item) =>
      (!only || localList.selected.has(item.version)) &&
      (!needle ||
        item.version.includes(needle) ||
        item.names.some((name) => name.toLowerCase().includes(needle))),
  );
}
function updateListTotals() {
  const { selected, matches, page } = localList;
  const show = $("restore-list-count");
  show.replaceChildren(
    localized("span", "listChosen"),
    " " + selected.size + " / 256 · ",
    localized("span", "listFound"),
    " " + matches.length,
  );
  const pages = Math.ceil(matches.length / perListPage);
  if (pages > 1) show.append(" · ", localized("span", "page"), " " + (page + 1) + " / " + pages);
  $("restore-list-prev").disabled = page === 0;
  $("restore-list-next").disabled = page + 1 >= pages;
  $("restore-list-prev").hidden = $("restore-list-next").hidden = pages <= 1;
}
function selectedListIDs() {
  return localList.entries
    .filter((entry) => localList.selected.has(entry.version))
    .map((entry) => entry.version);
}
function changeListChoice(event) {
  const box = event.target;
  const id = box.value;
  if (
    !localList ||
    localList.scope !== listScope() ||
    commandsBlocked() ||
    !localList.versions.has(id)
  ) {
    box.checked = false;
    invalidateCommand();
    clearRecoveryList();
    syncRecoveryOptions();
    return;
  }
  if (box.checked && localList.selected.size >= 256) {
    box.checked = false;
    listMessage("limit", "listMax");
    return;
  }
  invalidateCommand();
  if (box.checked) localList.selected.add(id);
  else localList.selected.delete(id);
  $("versions").value = selectedListIDs().join("\n");
  listMessage("ready", "listReady");
  if ($("restore-list-only").checked) renderListPage(localList.page, true);
  else updateListTotals();
}
function renderListPage(page = 0, focus = false) {
  if (!localList) return;
  const matches = listMatches();
  const host = $("restore-list-choices");
  localList.matches = matches;
  localList.page = Math.max(0, Math.min(page, Math.ceil(matches.length / perListPage) - 1));
  host.replaceChildren();
  const start = localList.page * perListPage;
  for (const item of matches.slice(start, start + perListPage)) {
    const row = el("label", undefined, "restore-option");
    const box = el("input");
    box.type = "checkbox";
    box.autocomplete = "off";
    box.value = item.version;
    box.checked = localList.selected.has(item.version);
    box.addEventListener("change", changeListChoice);
    const description = el("span");
    for (const name of item.names) {
      // Make whitespace and directional controls visible instead of allowing
      // an imported name to disguise its extension or adjacent controls.
      const display = JSON.stringify(name).replace(
        /[\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
        (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
      );
      description.append(el("bdi", display));
    }
    description.append(
      localized(
        "span",
        { file: "listFileKind", directory: "listDirKind", symlink: "listLinkKind" }[item.kind],
      ),
      " · " + item.size + " ",
      localized("span", "byteUnit"),
      el("code", item.version),
    );
    row.append(box, description);
    host.append(row);
  }
  updateListTotals();
  if (focus) (host.querySelector("input") || $("restore-list-filter")).focus();
}
async function openLocalList() {
  if (
    $("restore-list-open").matches(":disabled") ||
    commandsBlocked() ||
    $("kind").value !== "restore"
  )
    return;
  invalidateCommand();
  const token = ++listRequest,
    binding = listScope(),
    generation = $("generation").value;
  const current = () =>
    token === listRequest &&
    binding === listScope() &&
    !commandsBlocked() &&
    $("kind").value === "restore";
  const digest = $("restore-list-sha256").value.trim().toLowerCase();
  listMessage("reading", "listReading");
  syncRecoveryOptions();
  try {
    if (!ID.test(generation) || !ID.test(digest)) throw new Error("INVALID");
    const bytes = await fileBytes("restore-list-input", MAX_LIST_BYTES);
    const list = await readRecoveryList(bytes, generation, digest);
    if (!current()) return;
    localList = {
      scope: binding,
      entries: list.entries,
      versions: new Set(list.entries.map((item) => item.version)),
      selected: new Set(),
      page: 0,
    };
    $("restore-list-input").value = $("restore-list-sha256").value = "";
    $("versions").value = "";
    $("restore-list-panel").hidden = false;
    listMessage("ready", "listReady");
    renderListPage();
    $("restore-list-filter").focus();
  } catch {
    if (!current()) return;
    if (localList) clearRecoveryList();
    listMessage("invalid", "listInvalid");
  } finally {
    if (token === listRequest && !current()) clearRecoveryList();
    syncRecoveryOptions();
    if (
      $("restore-list-status").dataset.state === "invalid" &&
      $("restore-list-open").matches(":enabled")
    )
      $("restore-list-open").focus();
  }
}
function requireRestoreChoice(versions) {
  const whole = $("restore-whole").checked && !$("restore-whole").disabled;
  if (
    localList &&
    (localList.scope !== listScope() || versions.join("\n") !== selectedListIDs().join("\n"))
  )
    throw new Error("INVALID");
  if (whole && (localList || versions.length)) throw new Error("INVALID");
  if (!whole && !versions.length) {
    invalidateCommand();
    notice("wholeMissing", "error");
    if (localList) {
      $("restore-list-only").checked = false;
      $("restore-list-filter").value = "";
      renderListPage(0, true);
    } else if ($("restore-whole").disabled) $("restore-list-clear").focus();
    else $("restore-whole").focus();
    return false;
  }
  return true;
}

function commandFields() {
  renderRestoreControl();
  const kind = $("kind").value;
  $("job").closest("label").hidden = !!restoreAction();
  for (const [id, enabled, required] of [
    ["generation", ["scrub", "restore"].includes(kind), true],
    ["job", ["retry", "pause", "resume"].includes(kind), kind === "retry"],
    ["preset", kind === "restore", true],
    ["versions", kind === "restore", false],
    ["permit", kind === "maintenance", true],
  ]) {
    $(id).disabled = !enabled;
    $(id).required = enabled && required;
  }
  if (kind === "pause" || kind === "resume")
    $("job").setAttribute("aria-describedby", "command-consequence");
  else $("job").removeAttribute("aria-describedby");
  $("command-consequence").textContent = tr(
    !kind
      ? $("kind").options.length > 1
        ? "chooseOperation"
        : "noCommands"
      : kind === "restore"
        ? "restoreHelp"
        : kind === "maintenance"
          ? "maintenanceHelp"
          : kind === "scrub"
            ? "scrubHelp"
            : kind === "retry"
              ? "retryHelp"
              : restoreAction()
                ? kind + "Help"
                : "pausedHelp",
  );
  syncRecoveryOptions();
  renderQueueJobs();
}
function restoreTarget(record) {
  const b = record.body;
  if (
    record.type !== "command" ||
    b?.kind !== "restore" ||
    b.operationId !== record.operation ||
    b.tenant !== record.tenant ||
    b.domain !== record.domain ||
    ![record.node, b.domain, b.generation, b.preset].every(
      (id) => typeof id === "string" && ID.test(id),
    ) ||
    !Number.isSafeInteger(b.expectedConfigurationRevision) ||
    b.expectedConfigurationRevision < 1
  )
    return null;
  const versions = b.versions === undefined ? [] : b.versions;
  if (
    !Array.isArray(versions) ||
    versions.length > 256 ||
    new Set(versions).size !== versions.length ||
    versions.some((id) => typeof id !== "string" || !ID.test(id))
  )
    return null;
  return {
    node: record.node,
    domain: b.domain,
    generation: b.generation,
    preset: b.preset,
    expectedConfigurationRevision: b.expectedConfigurationRevision,
    versions,
  };
}
function restoreScopeText(count) {
  const target = el("p");
  target.setAttribute("data-restore-scope", "");
  target.append(localized("strong", count ? "listSelection" : "wholeIntent"));
  if (count) target.append(" " + count);
  return target;
}
function renderPauseScope(record) {
  const send = $("send-command");
  $("command-scope")?.remove();
  $("restore-review-scope")?.remove();
  send.removeAttribute("aria-describedby");
  const kind = record?.body.kind;
  if (kind === "restore") {
    const target = restoreScopeText(record.body.versions?.length);
    target.id = "restore-review-scope";
    $("command-summary").before(target);
    send.setAttribute("aria-describedby", target.id);
    return;
  }
  if (kind !== "pause" && kind !== "resume") return;
  const job = record.body.job;
  const target = el("div");
  target.id = "command-scope";
  const values = [
    ["node", record.node],
    ["domain", record.domain],
  ];
  const single = isRestoreControl(record);
  if (single)
    values.push(
      ["restoreOperationId", record.body.restoreOperationId],
      ["restoreEnvelopeDigest", record.body.restoreEnvelopeDigest],
    );
  else if (job) values.push(["job", job]);
  pairs(target, values);
  target.append(localized("p", kind + (single ? "RestoreHelp" : job ? "Job" : "Domain")));
  send.parentElement.before(target);
  send.setAttribute("aria-describedby", target.id);
}
function invalidateCommand() {
  state.edit++;
  if (state.command && isRestoreControl(state.command)) $("command-summary").textContent = "";
  state.command = null;
  $("command-review").hidden = true;
  renderPauseScope(null);
}
const newID = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(32)), (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
function base64(bytes) {
  let value = "";
  for (let i = 0; i < bytes.length; i += 16384)
    value += String.fromCharCode(...bytes.subarray(i, i + 16384));
  return btoa(value);
}
async function fileBytes(input, max) {
  const file = $(input).files[0];
  if (!file || file.size === 0 || file.size > max) throw new Error("INVALID");
  return new Uint8Array(await file.arrayBuffer());
}
// A replica revision is a uint64, independent of the command's configuration
// revision. Keep a large value exact or refuse to present a rounded limit.
function permitNumber(key, value, context) {
  if (key !== "revision" || typeof value !== "number" || Number.isSafeInteger(value)) return value;
  if (!/^[1-9]\d{0,19}$/.test(context?.source) || BigInt(context.source) >= 1n << 64n)
    throw new Error("INVALID");
  return BigInt(context.source);
}

// Only project fields needed to identify the effect. The worker verifies the
// original signed bytes, including any retention witnesses, against its trust.
function maintenanceSummary(bytes, s, policy) {
  let permit;
  try {
    permit = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes), permitNumber);
  } catch {
    throw new Error("INVALID");
  }
  const { format, operation, domain, repository, epoch, revision, retire, window, coverage } =
    permit ?? {};
  const scheduled = format === "outpost-maintenance-permit-2";
  const protectedCopies = format === "outpost-maintenance-permit-3";
  const ids = retire === null ? [] : retire;
  if (
    (!scheduled && !protectedCopies && format !== "outpost-generation-1") ||
    ![operation, domain, repository].every((v) => typeof v === "string" && ID.test(v)) ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1 ||
    (typeof revision !== "bigint" && !Number.isSafeInteger(revision)) ||
    revision < 0 ||
    typeof permit.signature !== "string" ||
    !/^[A-Za-z0-9+/]{86}==$/.test(permit.signature) ||
    !Array.isArray(ids) ||
    ids.length > 256 ||
    ids.some((v, i) => typeof v !== "string" || !ID.test(v) || (i > 0 && ids[i - 1] >= v)) ||
    (scheduled || protectedCopies) !== (window !== undefined) ||
    protectedCopies !== (coverage !== undefined)
  )
    throw new Error("INVALID");
  if (domain !== s.domain || repository !== policy.repository || epoch !== policy.writerEpoch)
    throw new Error("DENIED");
  const summary = {
    format,
    operation,
    domain,
    repository,
    epoch,
    revision: typeof revision === "bigint" ? revision.toString() : revision,
    retireCount: ids.length,
    retire: ids,
    physicalBytesFreed: null,
  };
  if (window !== undefined) {
    const { node, startUnix, expiresUnix } = window ?? {};
    if (
      typeof node !== "string" ||
      !ID.test(node) ||
      !Number.isSafeInteger(startUnix) ||
      !Number.isSafeInteger(expiresUnix) ||
      startUnix <= 0 ||
      expiresUnix > 2 ** 40 ||
      expiresUnix <= startUnix ||
      expiresUnix - startUnix > 86400
    )
      throw new Error("INVALID");
    if (node !== s.node) throw new Error("DENIED");
    summary.window = { node, startUnix, expiresUnix };
  }
  if (protectedCopies) {
    const { minimumCopies, witnesses } = coverage ?? {};
    if (
      !Number.isInteger(minimumCopies) ||
      minimumCopies < 1 ||
      minimumCopies > 8 ||
      !ids.length ||
      !Array.isArray(witnesses) ||
      witnesses.length < ids.length * minimumCopies ||
      witnesses.length > 64
    )
      throw new Error("INVALID");
    summary.coverage = { minimumCopies, witnessCount: witnesses.length };
  }
  return summary;
}

// A delayed start is valid if the worker has time to run before both
// deadlines. Retries reuse their original bytes so a lost receipt can be read.
function checkNewWindow(window, expiresUnix) {
  if (
    window &&
    Math.max(window.startUnix, Math.floor(Date.now() / 1000)) >=
      Math.min(window.expiresUnix, expiresUnix)
  )
    throw new Error("PERMIT_WINDOW");
}

async function reviewCommand() {
  if (commandsBlocked()) return;
  const edit = state.edit;
  const s = scope(),
    key = scopeKey(),
    actor = state.session?.actor,
    p = state.policy,
    control = restoreAction(),
    kind = control || $("kind").value;
  const current = () =>
    actor === state.session?.actor &&
    p === state.policy &&
    key === scopeKey() &&
    edit === state.edit &&
    !commandsBlocked();
  if (!p || p.configurationState !== "ACTIVE") throw new Error("DENIED");
  const capability = commandCapability(p, kind);
  if (!capability) throw new Error("DENIED");
  const body = {
    reason: kind === "maintenance" ? "OWNER_MAINTENANCE" : "OPERATOR_REQUEST",
    tenant: s.tenant,
    domain: s.domain,
    kind,
    expectedConfigurationRevision: p.configurationRevision,
  };
  if (control) {
    const c = restoreChoices(control).find((row) => row.operationId === $("restore-control").value);
    if (!c) throw new Error("RESTORE_CHANGED");
    body.restoreOperationId = c.operationId;
    body.restoreEnvelopeDigest = c.envelopeDigest;
  } else {
    for (const id of ["generation", "job", "preset"])
      if (!$(id).disabled && $(id).value) {
        if (!ID.test($(id).value)) throw new Error("INVALID");
        body[id] = $(id).value;
      }
  }
  if (kind === "restore") {
    // Reject oversized pasted text in full. maxlength can silently turn
    // an oversized selection into a different, apparently valid one.
    if ($("versions").value.length > 16639) throw new Error("INVALID");
    const versions = $("versions").value.trim().split(/\s+/).filter(Boolean);
    if (
      versions.length > 256 ||
      versions.some((v) => !ID.test(v)) ||
      new Set(versions).size !== versions.length
    )
      throw new Error("INVALID");
    if (!requireRestoreChoice(versions)) return;
    if (versions.length) body.versions = versions;
  }
  let permitView = null;
  if (kind === "maintenance") {
    if (!state.session?.roles.includes("owner")) throw new Error("DENIED");
    const bytes = await fileBytes("permit", 64 << 10);
    if (!current()) return;
    permitView = maintenanceSummary(bytes, s, p);
    body.maintenancePermit = base64(bytes);
  }
  const fingerprint = await hash(JSON.stringify({ node: s.node, ...body }));
  if (!current()) return;
  const snapshot = journalSnapshot();
  const latest = snapshot.records.findLast(
    (r) => r.type === "command" && r.fingerprint === fingerprint,
  );
  const operation = permitView?.operation ?? newID();
  const candidate = {
    ...s,
    type: "command",
    ...(control ? { restoreControl: true } : {}),
    operation,
    fingerprint,
    journalRevision: snapshot.revision,
    basedOn: latest?.operation,
    body: {
      ...body,
      operationId: operation,
      authority: capability.authority,
      expiresUnix: Math.min(
        capability.expiresUnix,
        domainDeadline(p) ?? capability.expiresUnix,
        Math.floor(Date.now() / 1000) + 3600,
      ),
    },
  };
  const existing = permitView
    ? retainedMaintenance(snapshot.records, candidate)
    : latest && !(terminal(latest) && state.newAfter === latest.operation)
      ? latest
      : null;
  const record = existing || candidate;
  if (
    (control || isRestoreControl(record)) &&
    (!sameControl(candidate, record) || !currentControl(record))
  )
    throw new Error("RESTORE_CHANGED");
  if (
    kind === "restore" &&
    (!restoreTarget(candidate) ||
      JSON.stringify(restoreTarget(record)) !== JSON.stringify(restoreTarget(candidate)))
  )
    throw new Error("CONFLICT");
  // A removed local receipt or a different browser does not free a permit ID.
  // Only an explicit absence permits a new draft. Admission still arbitrates races.
  if (permitView && !existing) {
    checkNewWindow(permitView.window, record.body.expiresUnix);
    try {
      const receipt = await api(`/api/v1/tenants/${s.tenant}/operations/${operation}`);
      if (!current()) return;
      if (receipt.operationId !== operation) throw new Error("INVALID");
      throw new Error("PERMIT_USED");
    } catch (e) {
      if (!current()) return;
      if (!e.absent) throw e;
    }
  }
  if (!current()) return;
  state.command = record;
  $("retire-count")?.remove();
  if (permitView) {
    const count = el("p");
    count.id = "retire-count";
    count.append(localized("span", "retireCount"), " " + permitView.retireCount);
    $("command-summary").before(count);
  }
  $("command-summary").textContent = JSON.stringify(
    {
      tenant: record.tenant,
      node: record.node,
      domain: record.domain,
      operationId: record.operation,
      ...body,
      expires: date(record.body.expiresUnix),
      ...(permitView ? { signedMaintenancePermit: permitView } : {}),
    },
    (k, v) => (k === "authority" || k === "maintenancePermit" ? undefined : v),
    2,
  );
  renderPauseScope(record);
  $("command-review").hidden = false;
  $("send-command").focus();
  notice(existing ? "operationReused" : "reviewed");
}
// A rejected binding is a conflict, not a local storage or transport failure.
async function saveResponse(write) {
  try {
    return await write;
  } catch (e) {
    if (e.message === "CONFLICT" || e.message === "INVALID") throw e;
    throw new Error("STORAGE_AFTER");
  }
}
function watchDisabledFocus(control) {
  // A disabled control loses keyboard focus. A later reply may restore it
  // only if the operator has not moved on, even if a new control also lost focus.
  const keyboard = control.matches(":focus-visible");
  const watch = new AbortController();
  const relinquish = () => watch.abort();
  for (const type of ["focusin", "pointerdown", "keydown"])
    document.addEventListener(type, relinquish, { capture: true, signal: watch.signal });
  window.addEventListener("blur", relinquish, { signal: watch.signal });
  const lostFocus = () => !watch.signal.aborted && document.activeElement === document.body;
  return { keyboard, lostFocus, relinquish };
}
function canApplyConfig() {
  return state.config && !state.config.reviewingRoutes && !state.busy;
}
async function submit(record, configBody, reviewed = false) {
  let draft = record;
  const edit = state.edit;
  const control = isRestoreControl(record) ? record : null;
  const restore =
    record.type === "command" && record.body?.kind === "restore" ? restoreTarget(record) : null;
  if (record.body?.kind === "restore" && !restore) throw new Error("INVALID");
  // A scope change during admission also invalidates a journal retry for another domain.
  const epoch = state.epoch;
  const source = journal;
  const interrupted = () =>
    !currentJournal(source, epoch) ||
    (reviewed && (state.edit !== edit || state.command !== draft)) ||
    record.tenant !== $("tenant").value ||
    (control &&
      (!currentControl(control) ||
        (reviewed &&
          (restoreAction() !== control.body.kind ||
            $("restore-control").value !== control.body.restoreOperationId)))) ||
    (commandInView(record) && commandsBlocked()) ||
    (record.type === "config" &&
      (!state.config || state.config.reviewingRoutes || state.config.body !== configBody));
  if (state.busy || interrupted()) return;
  // Old browsers assigned a random ID even for signed permits. Keep their
  // records available for receipt lookup or refusal, never rewrite or resend them.
  let newWindow;
  if (record.type === "command" && record.body.kind === "maintenance") {
    let permit;
    try {
      permit = JSON.parse(atob(record.body.maintenancePermit));
    } catch {
      throw new Error("INVALID");
    }
    if (permit?.operation !== record.operation) throw new Error("CONFLICT");
    newWindow = permit.window;
  }
  const button = $(record.type === "config" ? "apply-config" : "send-command");
  const { keyboard, lostFocus, relinquish } = watchDisabledFocus(button);
  state.busy = true;
  $("send-command").disabled = true;
  $("apply-config").disabled = true;
  try {
    await source.dispatch(async () => {
      if (interrupted()) return;
      if (state.storageInvalid) throw new Error("STORAGE");
      await currentAuthority(record);
      if (interrupted()) return;
      if (control) {
        try {
          await recheckControl(control, interrupted);
        } catch (e) {
          if (interrupted()) return;
          invalidateCommand();
          clearRestoreControl();
          state.reportIssue = e.absent ? "missing" : "failed";
          if (e.message === "DENIED") state.report = null;
          renderPolicy();
          renderReport();
          renderOperations();
          $("commands-title").focus();
          throw e;
        }
        if (interrupted()) return;
      }
      if (record.type === "config" && (!configBody || configBody.previewDigest !== record.digest))
        throw new Error("FILE");
      let firstSubmission = false;
      record = await source.admit(record, () => {
        if (newWindow) checkNewWindow(newWindow, record.body.expiresUnix);
        firstSubmission = true;
      });
      if (interrupted()) return;
      if (
        (control || isRestoreControl(record)) &&
        (!control ||
          !sameControl(control, record) ||
          !currentControl(record) ||
          (control.saved && control.operation !== record.operation))
      )
        throw new Error("CONFLICT");
      if (
        (restore || record.body?.kind === "restore") &&
        (!restore || JSON.stringify(restoreTarget(record)) !== JSON.stringify(restore))
      )
        throw new Error("CONFLICT");
      await currentAuthority(record);
      if (interrupted()) return;
      const body =
        record.type === "command"
          ? record.body
          : { ...configBody, operationId: record.operation, expectedRevision: record.expected };
      if (!body || body.operationId !== record.operation) throw new Error("FILE");
      if (firstSubmission) checkNewWindow(newWindow, body.expiresUnix);
      if (commandInView(record) && state.command?.operation === record.operation) {
        state.command = record;
        draft = record;
      }
      let result;
      try {
        result = await api(
          `${nodePath(record)}/${record.type === "command" ? "commands" : "configuration"}`,
          { method: record.type === "command" ? "POST" : "PUT", body },
        );
        if (result.operationId !== record.operation) throw new Error("INVALID");
        await saveResponse(source.receipt(record.operation, result, record));
      } catch (e) {
        if (!currentJournal(source, epoch)) return;
        if (
          e.message === "CONFLICT" &&
          record.body?.kind === "maintenance" &&
          state.command?.operation === record.operation
        ) {
          // Keep the original journal request for lookup or explicit resolution.
          invalidateCommand();
          if (lostFocus()) $("kind").focus();
        }
        if (e.message === "OFFLINE" || e.message === "UNAVAILABLE") notice("uncertain", "error");
        else showError(e);
        return;
      }
      if (currentJournal(source, epoch)) {
        if (record.type === "config") clearCoverage();
        notice("admitted");
      }
    });
  } finally {
    state.busy = false;
    $("send-command").disabled = false;
    $("apply-config").disabled = !canApplyConfig();
    const restore = keyboard && lostFocus();
    relinquish();
    if (
      restore &&
      !interrupted() &&
      (record.type === "config" || state.command?.operation === record.operation)
    )
      button.focus();
  }
}
function invalidateConfigPreview() {
  state.configEdit++;
  state.configAbort?.abort();
  state.configAbort = null;
  state.config = null;
  $("apply-config").disabled = true;
  $("config-preview").hidden = true;
}
async function previewConfig() {
  // A new review must succeed before the configuration can be confirmed again.
  invalidateConfigPreview();
  const request = new AbortController();
  state.configAbort = request;
  const s = scope(),
    key = scopeKey(),
    edit = state.configEdit;
  const current = () => !request.signal.aborted && key === scopeKey() && edit === state.configEdit;
  try {
    await prepareConfigPreview(s, request.signal, current);
  } catch (e) {
    if (current()) throw e;
  } finally {
    if (state.configAbort === request) state.configAbort = null;
  }
}
function previewFields(fields, keys) {
  if (fields.length !== keys.length) throw new Error("INVALID");
  const rule = {};
  for (const [i, key] of keys.entries()) {
    const field = fields[i];
    if (typeof field !== "string" || !field.startsWith(key + "=")) throw new Error("INVALID");
    rule[key] = field.slice(key.length + 1);
  }
  return rule;
}
function replicationRule(fields, node) {
  if (!Array.isArray(fields)) throw new Error("INVALID");
  if (!fields.length) return null;
  const keys = ["mode", "from", "to", "epoch", "peerRevision", "repair", "scope", "estimatedBytes"];
  const rule = previewFields(fields, keys);
  // Keep the original decimal strings for display, including values above 2^53.
  if (
    !["push", "pull"].includes(rule.mode) ||
    !ID.test(rule.from) ||
    !ID.test(rule.to) ||
    rule.from === rule.to ||
    (rule.from !== node && rule.to !== node) ||
    ![rule.epoch, rule.peerRevision].every(
      (value) => /^[1-9]\d{0,19}$/.test(value) && BigInt(value) < 1n << 64n,
    ) ||
    !["true", "false"].includes(rule.repair) ||
    rule.scope !== "RETAINED_COMPLETE" ||
    rule.estimatedBytes !== "UNKNOWN"
  )
    throw new Error("INVALID");
  return rule;
}
function replicationSummary(rule) {
  if (!rule) return localized("span", "noRule");
  const dl = el("dl");
  for (const [name, value] of [
    ["peerFrom", rule.from],
    ["peerTo", rule.to],
    ["mode", rule.mode],
    ["replicationEpoch", rule.epoch],
    ["peerRevision", rule.peerRevision],
  ])
    dl.append(localized("dt", name), el("dd", value));
  for (const [name, key] of [
    ["repair", rule.repair === "true" ? "yes" : "no"],
    ["replicationScope", "retainedComplete"],
    ["estimatedTransferSize", "unknown"],
  ])
    dl.append(localized("dt", name), localized("dd", key));
  return dl;
}
// A permission authorizes a data path, not a replication schedule. Match the
// complete domain diff against the hashes from the original signed preview.
async function permissionRows(detail, preview, route) {
  if (
    detail?.format !== "outpost-management-route-permissions-1" ||
    detail.node !== preview.node ||
    detail.domain !== route.domain ||
    detail.currentRevision !== preview.currentRevision ||
    detail.candidateRevision !== preview.candidateRevision ||
    detail.candidateDigest !== preview.candidateDigest ||
    !Array.isArray(detail.changes) ||
    !detail.changes.length ||
    detail.changes.length > 2048
  )
    throw new Error("CONFLICT");
  const old = new Set(route.before),
    next = new Set(route.after);
  const added = new Set(route.after.filter((key) => !old.has(key)));
  const removed = new Set(route.before.filter((key) => !next.has(key)));
  if (added.size + removed.size !== detail.changes.length) throw new Error("INVALID");
  return Promise.all(
    detail.changes.map(async (row) => {
      const peer = row?.kind === "PEER_ROUTE";
      if (
        (!peer && row?.kind !== "CLOUD_ROUTE") ||
        row.domain !== route.domain ||
        !Array.isArray(row.before) ||
        !Array.isArray(row.after) ||
        Boolean(row.before.length) === Boolean(row.after.length)
      )
        throw new Error("INVALID");
      const grant = row.after.length > 0;
      const fields = previewFields(
        grant ? row.after : row.before,
        peer ? ["mode", "from", "to"] : ["node", "target"],
      );
      const edge = peer ? { from: fields.from, to: fields.to, mode: fields.mode } : fields;
      if (
        peer
          ? !ID.test(edge.from) ||
            !ID.test(edge.to) ||
            edge.from === edge.to ||
            !["push", "pull"].includes(edge.mode)
          : !ID.test(edge.node) || !ID.test(edge.target)
      )
        throw new Error("INVALID");
      // Match Go's fixed field order. Identifiers and modes contain only ASCII.
      const digest = await hash(JSON.stringify(edge));
      if (!(grant ? added : removed).delete(digest)) throw new Error("INVALID");
      return [
        () => localized("span", grant ? "permissionAdded" : "permissionRemoved"),
        () => localized("span", peer ? "peerPermission" : "cloudPermission"),
        peer ? edge.from : edge.node,
        peer ? edge.to : edge.target,
        peer ? edge.mode : () => localized("span", "permissionUpload"),
      ];
    }),
  );
}

async function routeReview(s, mutation, preview, replay, current, signal) {
  const routes = preview.changes.filter((change) => change.kind === "ROUTE");
  if (!routes.length) return null;
  if (replay) return localized("p", "retainedPermissions");
  const domains = new Set();
  for (const route of routes) {
    if (
      typeof route.domain !== "string" ||
      !ID.test(route.domain) ||
      domains.has(route.domain) ||
      ![route.before, route.after].every(
        (ids) =>
          Array.isArray(ids) &&
          ids.length <= 1024 &&
          ids.every((id) => typeof id === "string" && ID.test(id)) &&
          new Set(ids).size === ids.length,
      )
    )
      throw new Error("INVALID");
    domains.add(route.domain);
  }
  // Request one domain at a time. Never attach the expanded result to the
  // durable operation journal, and never refetch on a language change.
  const section = el("section"),
    content = el("div");
  section.append(localized("h3", "routePermissions"), localized("p", "permissionHelp"));
  async function display(route) {
    const response = await api(`${nodePath(s)}/configuration/preview?routeDomain=${route.domain}`, {
      signal,
      method: "POST",
      body: mutation,
    });
    if (!current()) return;
    const rows = await permissionRows(response, preview, route);
    if (!current()) return;
    const grid = el("div");
    table(grid, ["change", "permissionType", "peerFrom", "permissionRecipient", "mode"], rows);
    content.replaceChildren(el("code", route.domain), grid);
  }
  if (routes.length > 1) {
    const label = el("label"),
      choice = el("select");
    label.append(localized("span", "routeDomain"), choice);
    for (const domain of domains) choice.append(el("option", domain));
    choice.addEventListener("change", async () => {
      if (!current() || !section.isConnected || choice.disabled) return;
      if (state.busy) {
        choice.value = content.firstChild.textContent;
        return;
      }
      const config = state.config;
      if (!config || config.reviewingRoutes) return;
      const { keyboard, lostFocus, relinquish } = watchDisabledFocus(choice);
      config.reviewingRoutes = true;
      choice.disabled = true;
      $("apply-config").disabled = true;
      content.replaceChildren(localized("p", "loading"));
      try {
        await display(routes[choice.selectedIndex]);
      } catch (e) {
        if (current()) {
          const restore = lostFocus();
          invalidateConfigPreview();
          showError(e);
          if (restore) $("config-file").focus();
        }
      } finally {
        config.reviewingRoutes = false;
        choice.disabled = false;
        const restore = keyboard && lostFocus();
        relinquish();
        if (current() && state.config === config) {
          $("apply-config").disabled = !canApplyConfig();
          if (restore) choice.focus();
        }
      }
    });
    section.append(label);
  }
  section.append(content);
  await display(routes[0]);
  return section;
}
function configurationChange(c, node) {
  if (c.kind !== "REPLICATION") return [c.kind, c.domain, c.before.join(", "), c.after.join(", ")];
  const before = replicationRule(c.before, node);
  const after = replicationRule(c.after, node);
  if (
    typeof c.domain !== "string" ||
    !ID.test(c.domain) ||
    (!before && !after) ||
    (before && after && ["from", "to", "mode"].some((key) => before[key] !== after[key]))
  )
    throw new Error("INVALID");
  return [
    () => localized("span", "replicationRule"),
    c.domain,
    () => replicationSummary(before),
    () => replicationSummary(after),
  ];
}
// The file is local input until the service verifies the entire signed policy.
// Do not place a catalog, file name or route preview in the operation journal.
function retainedRule(value, node) {
  if (
    !value ||
    ![value.domain, value.from, value.to].every((v) => typeof v === "string" && ID.test(v)) ||
    !["push", "pull"].includes(value.mode) ||
    value.from === value.to ||
    ![value.from, value.to].includes(node) ||
    ![value.epoch, value.peerRevision].every(positiveInteger) ||
    (value.repair !== undefined && value.repair !== true) ||
    !Object.keys(value).every((k) =>
      ["domain", "from", "to", "mode", "epoch", "peerRevision", "repair"].includes(k),
    )
  )
    throw new Error("INVALID");
  const { domain, from, to, mode, epoch, peerRevision, repair } = value;
  return { domain, from, to, mode, epoch, peerRevision, ...(repair ? { repair } : {}) };
}
function retainedRules(bytes, node) {
  const rules = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)).replication;
  if (!Array.isArray(rules) || rules.length > 128) return [];
  return rules.map((rule) => {
    try {
      return retainedRule(rule, node);
    } catch {
      return null;
    }
  });
}
function clearRetainedRoutes() {
  const option = localized("option", "singlePreview");
  option.value = "";
  $("retained-route").replaceChildren(option);
  $("peer-operation").disabled = false;
}
async function offerRetainedRoutes() {
  clearRetainedRoutes();
  const file = $("config-file").files[0];
  const node = scope().node;
  if (!file || file.size === 0 || file.size > 32 << 20 || !ID.test(node)) return;
  let rules;
  try {
    rules = retainedRules(await file.arrayBuffer(), node);
  } catch {
    return;
  }
  if (file !== $("config-file").files[0] || node !== scope().node) return;
  for (const [i, route] of rules.entries()) {
    if (!route) continue;
    const label = [route.mode.toUpperCase(), route.from, "→", route.to, "·", route.domain].join(
      " ",
    );
    $("retained-route").append(new Option(label, String(i)));
  }
}
async function retainedInputs(bytes, selected, node, current) {
  const route = retainedRules(bytes, node)[Number(selected)];
  const files = Array.from($("peer-catalog").files);
  const size = files.reduce((sum, file) => sum + file.size, 0);
  if (!route || !files.length || files.length > 256 || files.some((f) => !f.size) || size > 8 << 20)
    throw new Error("RETAINED_FILES");
  const catalogs = [],
    generations = new Set();
  for (const file of files) {
    const raw = new Uint8Array(await file.arrayBuffer());
    if (!current()) return;
    if (raw.length !== file.size) throw new Error("RETAINED_FILES");
    const id = await hash(raw);
    if (!current()) return;
    if (generations.has(id)) throw new Error("RETAINED_FILES");
    generations.add(id);
    catalogs.push(base64(raw));
  }
  return { route, catalogs, size, ids: [...generations].sort() };
}
function verifyRetainedVolume(row, request, node) {
  if (
    !row ||
    JSON.stringify(retainedRule(row.route, node)) !== JSON.stringify(request.route) ||
    !Array.isArray(row.generations) ||
    row.generations.length !== request.ids.length ||
    !row.generations.every((id, i) => id === request.ids[i]) ||
    row.catalogBytes !== request.size ||
    ![row.uniqueObjects, row.uniqueObjectBytes, row.reportSequence].every(positiveInteger) ||
    row.uniqueObjects > 32768 * request.ids.length ||
    row.uniqueObjectBytes < row.uniqueObjects ||
    row.uniqueObjectBytes > row.uniqueObjects * (8 << 20) ||
    !coverageTime(row.observedUnix)
  )
    throw new Error("INVALID");
  return row;
}
function renderRetainedVolume(box, row) {
  const volumes = el("div");
  volumes.id = "retained-volume";
  pairs(volumes, [
    ["domain", row.route.domain],
    ["peerFrom", row.route.from],
    ["peerTo", row.route.to],
    ["peerMode", row.route.mode],
    ["replicationEpoch", row.route.epoch],
    ["peerRevision", row.route.peerRevision],
    ["generations", row.generations.length],
    ["uniqueObjects", row.uniqueObjects],
    ["uniqueObjectBytes", row.uniqueObjectBytes],
    ["retainedCatalogBytes", row.catalogBytes],
    ["reportSequence", row.reportSequence],
    ["reportTime", date(row.observedUnix)],
  ]);
  const details = el("details");
  details.append(localized("summary", "generations"));
  const ids = el("ul");
  for (const id of row.generations) ids.append(el("li", id));
  details.append(ids);
  volumes.append(details);
  box.append(localized("h3", "retainedTitle"), localized("p", "retainedHelp"), volumes);
}
async function prepareConfigPreview(s, signal, current) {
  if (!state.session?.roles.includes("owner")) throw new Error("DENIED");
  const peerOperation = $("peer-operation").value.trim();
  const hasCatalog = $("peer-catalog").files.length > 0;
  const selected = $("retained-route").value;
  if (selected !== "" && (!hasCatalog || peerOperation)) throw new Error("RETAINED_FILES");
  if (
    selected === "" &&
    ($("peer-catalog").files.length > 1 ||
      hasCatalog !== Boolean(peerOperation) ||
      (hasCatalog && !ID.test(peerOperation)))
  )
    throw new Error("INVALID");
  const file = await fileBytes("config-file", 32 << 20);
  if (!current()) return;
  const retained = selected !== "" ? await retainedInputs(file, selected, s.node, current) : null;
  if (!current()) return;
  const catalog = !retained && hasCatalog ? await fileBytes("peer-catalog", 8 << 20) : null;
  if (!current()) return;
  const digest = await hash(file);
  if (!current()) return;
  const expected = state.policy?.configurationRevision || 0;
  const fingerprint = await hash(JSON.stringify({ tenant: s.tenant, node: s.node, digest }));
  if (!current()) return;
  const snapshot = journalSnapshot();
  const old = snapshot.records.findLast(
    (r) => r.type === "config" && r.fingerprint === fingerprint,
  );
  const record = old || {
    ...s,
    type: "config",
    fingerprint,
    operation: newID(),
    digest,
    expected,
    journalRevision: snapshot.revision,
  };
  // Retain all original owner domains conservatively, including unchanged ones.
  // Old tab-format records get authority only after the server checks their receipt.
  const legacyScope = old && !old.accessDomains;
  if (!record.accessDomains)
    record.accessDomains = state.session.scopes
      .filter((v) => v.tenant === s.tenant)
      .map((v) => v.domain);
  await currentAuthority(record, signal);
  if (!current()) return;
  const body = {
    operationId: record.operation,
    reason: "POLICY_CHANGE",
    document: base64(file),
    expectedRevision: record.expected,
  };
  // An uncertain previously submitted operation must replay its original
  // preview, even if the effect already advanced the configuration pointer.
  let preview = old?.preview;
  if (preview) {
    try {
      await api(`/api/v1/tenants/${s.tenant}/operations/${record.operation}`, { signal });
    } catch (e) {
      if (!current()) return;
      if (!e.absent) throw e;
      // A retained request may never have reached the service. In that case
      // the original revision must still pass a fresh authorized preview.
      preview = null;
    }
  }
  if (!current()) return;
  const replay = Boolean(preview);
  if (replay && retained) throw new Error("RETAINED_REPLAY");
  let uploadVolumes = [],
    retainedVolume,
    peerVolume;
  if (!preview) {
    const query = retained
      ? "retained-peer-volume"
      : catalog
        ? "declared-peer-volume"
        : "declared-upload-volume";
    const result = await api(`${nodePath(s)}/configuration/preview?include=${query}`, {
      signal,
      method: "POST",
      body: retained
        ? { mutation: body, route: retained.route, catalogs: retained.catalogs }
        : catalog
          ? { mutation: body, peerOperation, catalog: base64(catalog) }
          : body,
    }).catch((error) => {
      if (retained && ["UNAVAILABLE", "INVALID"].includes(error.message))
        throw new Error("RETAINED_UNAVAILABLE");
      throw error;
    });
    if (!current()) return;
    const format = retained
      ? "outpost-management-preview-with-retained-peer-volume-1"
      : catalog
        ? "outpost-management-preview-with-peer-volume-1"
        : "outpost-management-preview-with-upload-volume-1";
    if (
      result.format !== format ||
      result.preview?.format !== "outpost-management-preview-1" ||
      !Array.isArray(result.uploadVolumes) ||
      result.uploadVolumes.length > 64 ||
      !result.uploadVolumes.every(
        (row) =>
          row &&
          [row.operationId, row.domain, row.generation, row.target].every(
            (id) => typeof id === "string" && ID.test(id),
          ) &&
          [row.uniquePartBytes, row.uniqueParts, row.catalogBytes].every(
            (value) => Number.isSafeInteger(value) && value > 0,
          ),
      )
    )
      throw new Error("INVALID");
    preview = result.preview;
    uploadVolumes = result.uploadVolumes;
    if (retained) retainedVolume = verifyRetainedVolume(result.retainedVolume, retained, s.node);
    if (catalog) {
      const catalogDigest = await hash(catalog);
      if (!current()) return;
      const row = result.peerVolume;
      if (
        !row ||
        row.operationId !== peerOperation ||
        ![row.domain, row.generation, row.from, row.to].every(
          (id) => typeof id === "string" && ID.test(id),
        ) ||
        (row.from !== s.node && row.to !== s.node) ||
        !["push", "pull"].includes(row.mode) ||
        row.from === row.to ||
        row.generation !== catalogDigest ||
        row.catalogBytes !== catalog.length ||
        ![row.uniqueObjectBytes, row.uniqueObjects].every(
          (value) => Number.isSafeInteger(value) && value > 0,
        )
      )
        throw new Error("INVALID");
      peerVolume = row;
    }
  }
  if (legacyScope) await journal.authorize(record.operation, record.accessDomains);
  if (!current()) return;
  if (
    preview.candidateDigest !== digest ||
    preview.node !== s.node ||
    preview.currentRevision !== record.expected ||
    !Array.isArray(preview.changes)
  )
    throw new Error("CONFLICT");
  // Validate every page before making any part of the preview actionable.
  const changes = preview.changes.map((c) => configurationChange(c, s.node));
  const routes = await routeReview(s, { ...body }, preview, replay, current, signal);
  if (!current()) return;
  body.previewDigest = digest;
  record.preview = preview;
  state.config = { record, body, reviewingRoutes: false };
  const box = $("config-changes");
  box.replaceChildren();
  pairs(box, [
    ["node", s.node],
    ["digest", digest],
    ["revision", preview.currentRevision],
    ["candidateRevision", preview.candidateRevision],
    ["capacity", preview.capacityState],
    ["bytes", preview.estimatedBytes],
  ]);
  if (routes) box.append(routes);
  const list = el("div");
  table(list, ["change", "domain", "before", "after"], changes);
  box.append(list);
  if (uploadVolumes.length) {
    const volumes = el("div");
    table(
      volumes,
      [
        "operationId",
        "domain",
        "target",
        "generation",
        "uniqueParts",
        "uniquePartBytes",
        "catalogBytes",
      ],
      uploadVolumes.map((row) => [
        row.operationId,
        row.domain,
        row.target,
        row.generation,
        row.uniqueParts,
        row.uniquePartBytes,
        row.catalogBytes,
      ]),
    );
    box.append(
      localized("h3", "declaredUploadVolume"),
      localized("p", "declaredUploadHelp"),
      volumes,
    );
  }
  if (retainedVolume) renderRetainedVolume(box, retainedVolume);
  if (peerVolume) {
    const volumes = el("div");
    pairs(volumes, [
      ["operationId", peerVolume.operationId],
      ["domain", peerVolume.domain],
      ["generation", peerVolume.generation],
      ["peerFrom", peerVolume.from],
      ["peerTo", peerVolume.to],
      ["peerMode", peerVolume.mode],
      ["uniqueObjects", peerVolume.uniqueObjects],
      ["uniqueObjectBytes", peerVolume.uniqueObjectBytes],
      ["catalogBytes", peerVolume.catalogBytes],
    ]);
    box.append(localized("h3", "declaredPeerVolume"), localized("p", "declaredPeerHelp"), volumes);
  } else if (catalog) {
    box.append(localized("p", "retainedPeerVolume"));
  }
  $("apply-config").disabled = !canApplyConfig();
  $("config-preview").hidden = false;
  $("apply-config").focus();
  notice("configReady");
}
// Delivery detail is an observation from the last successful receipt GET.
// It is local to this view, never part of a replay body or saved receipt.
const commandStages = new Map([
  ["UNPUBLISHED", ["commandWaitingPublication", ["ADMITTED"]]],
  ["PUBLISHED", ["commandWaitingAck", ["ADMITTED"]]],
  ["ACKNOWLEDGED", ["commandAckReceived", ["COMPLETE", "FAILED"]]],
  ["ABANDONED", ["commandAbandoned", ["ABANDONED"]]],
]);
const observedCommands = new Map();
let readSequence = 0;
function receiptStage(stage, received, confirmed) {
  const match = commandStages.get(stage);
  return match &&
    received.format === "outpost-management-receipt-1" &&
    ID.test(received.requestDigest) &&
    received.requestDigest === confirmed.requestDigest &&
    received.state === confirmed.state &&
    received.resultDigest === confirmed.resultDigest &&
    match[1].includes(confirmed.state)
    ? stage
    : null;
}
function showReceiptStage(stage) {
  const hint = $("receipt-stage");
  hint.hidden = !stage;
  if (stage) {
    hint.dataset.i18n = commandStages.get(stage)[0];
    hint.textContent = tr(hint.dataset.i18n);
  } else {
    delete hint.dataset.i18n;
    hint.textContent = "";
  }
}
function journalStatus(record) {
  const receipt = record.receipt;
  const text = receipt ? label(receipt.state) : tr("pending");
  const observed = observedCommands.get(record.operation);
  if (
    !observed ||
    record.type !== "command" ||
    observed.tenant !== record.tenant ||
    !receipt ||
    !receiptStage(observed.stage, observed.receipt, receipt)
  )
    return text;
  return () => {
    const node = el("div", text);
    const hint = localized("p", commandStages.get(observed.stage)[0]);
    hint.dataset.commandStage = observed.stage;
    node.append(hint);
    return node;
  };
}
async function readReceipt(record, epoch = state.epoch, source = journal) {
  if (!ID.test(record.tenant) || !ID.test(record.operation)) throw new Error("INVALID");
  if (!currentJournal(source)) return;
  const sequence = ++readSequence;
  const retained = record.saved
    ? record
    : state.journal.find((r) => r.operation === record.operation);
  let delivery = null;
  const result = await api(`/api/v1/tenants/${record.tenant}/operations/${record.operation}`, {
    delivery: (value) => {
      delivery = value;
    },
  });
  if (result.operationId !== record.operation) throw new Error("INVALID");
  const confirmed =
    source && retained
      ? await saveResponse(source.receipt(record.operation, result, retained))
      : result;
  if (!currentJournal(source, epoch) || sequence !== readSequence) return;
  const stage = receiptStage(delivery, result, confirmed);
  if (
    stage &&
    retained?.type === "command" &&
    retained.tenant === record.tenant &&
    recordAllowed(retained)
  )
    observedCommands.set(record.operation, { tenant: record.tenant, stage, receipt: confirmed });
  else observedCommands.delete(record.operation);
  showReceiptStage(stage);
  renderOperations();
  $("receipt-result").textContent = JSON.stringify(confirmed, null, 2);
  notice("admitted");
}
function resolutionPath(record) {
  if (!ID.test(record.tenant) || !ID.test(record.operation)) throw new Error("INVALID");
  return `/api/v1/tenants/${record.tenant}/operations/${record.operation}/resolution`;
}
async function retainedUnseenRequest(record) {
  if (record.type === "command" && record.body?.operationId === record.operation)
    return { node: record.node, command: record.body };
  if (record.type !== "config" || !ID.test(record.digest)) throw new Error("INVALID");
  const file = await fileBytes("config-file", 32 << 20);
  if ((await hash(file)) !== record.digest) throw new Error("CONFLICT");
  return {
    node: record.node,
    configuration: {
      operationId: record.operation,
      reason: "POLICY_CHANGE",
      document: base64(file),
      expectedRevision: record.expected,
      previewDigest: record.digest,
    },
  };
}
// Row positions can change in another tab. Keep the operation identity off the controls.
const operationActions = new WeakMap();
async function reviewResolution(record) {
  if (state.busy || !state.session?.roles.includes("owner")) throw new Error("DENIED");
  const epoch = state.epoch;
  const source = journal;
  await currentAuthority(record);
  if (!currentJournal(source, epoch)) return;
  if (!state.session.roles.includes("owner")) throw new Error("DENIED");
  let preview, original;
  try {
    preview = await api(resolutionPath(record));
  } catch (error) {
    if (!currentJournal(source, epoch)) return;
    if (!error.absent) throw error;
    original = await retainedUnseenRequest(record);
    if (!currentJournal(source, epoch)) return;
    preview = await api(resolutionPath(record).replace(/resolution$/, "refusal-preview"), {
      method: "POST",
      body: original,
    });
  }
  if (!currentJournal(source, epoch)) return;
  if (
    preview.format !== "outpost-management-resolution-preview-1" ||
    preview.operationId !== record.operation ||
    preview.node !== record.node ||
    !ID.test(preview.targetRequestDigest) ||
    !Array.isArray(preview.domains) ||
    !preview.domains.every((d) => ID.test(d))
  )
    throw new Error("INVALID");
  const retained = journalSnapshot().records.find((r) => r.operation === record.operation);
  if (!retained) throw new Error("CONFLICT");
  if (retained.body?.kind === "maintenance" || isRestoreControl(retained)) {
    try {
      await source.checkCommandTarget(retained, preview.targetRequestDigest);
      if (
        retained.resolution &&
        retained.resolution.body.targetRequestDigest !== preview.targetRequestDigest
      )
        throw new Error("CONFLICT");
    } catch (e) {
      if (!currentJournal(source, epoch)) return;
      if (state.resolution?.record.operation === record.operation) closeResolution();
      throw e;
    }
    if (!currentJournal(source, epoch)) return;
  }
  const body = retained.resolution?.body || {
    operationId: newID(),
    targetRequestDigest: preview.targetRequestDigest,
    reason: "ABANDON_UNPUBLISHED",
  };
  const retry = preview.reason === "ALREADY_ABANDONED" && retained.resolution;
  state.resolution = {
    record: retained,
    body,
    preview,
    original,
    allowed: preview.canAbandon || Boolean(retry),
  };
  $("resolution-summary").textContent = JSON.stringify(
    { ...preview, resolutionOperationId: body.operationId },
    null,
    2,
  );
  $("resolution-review").hidden = false;
  $("confirm-resolution").disabled = !state.resolution.allowed;
  notice(
    state.resolution.allowed ? "resolutionReady" : "resolutionUnavailable",
    state.resolution.allowed ? "info" : "error",
  );
  const focused = operationActions.get(document.activeElement);
  if (focused?.operation === record.operation && focused.key === "reviewResolution")
    $("resolution-title").focus();
}
function closeResolution() {
  const panel = $("resolution-review");
  const focused = document.activeElement;
  const restoreFocus = panel.contains(focused) || focused === document.body;
  state.resolution = null;
  panel.hidden = true;
  if (restoreFocus) $("activity-title").focus();
}
async function submitResolution() {
  const review = state.resolution;
  if (!review?.allowed || state.busy) return;
  const epoch = state.epoch;
  const source = journal;
  const current = () => state.resolution === review && currentJournal(source, epoch);
  state.busy = true;
  $("apply-config").disabled = true;
  $("confirm-resolution").disabled = true;
  try {
    await source.dispatch(async () => {
      if (!current()) return;
      await currentAuthority(review.record);
      if (!current()) return;
      if (!state.session.roles.includes("owner")) throw new Error("DENIED");
      const body = await source.prepareResolution(review.record.operation, review.body);
      if (!current()) return;
      $("resolution-summary").textContent = JSON.stringify(
        { ...review.preview, resolutionOperationId: body.operationId },
        null,
        2,
      );
      let result;
      try {
        const path = review.original
          ? resolutionPath(review.record).replace(/resolution$/, "refusal")
          : resolutionPath(review.record);
        result = await api(path, {
          method: "POST",
          body: review.original ? { resolution: body, original: review.original } : body,
        });
      } catch (e) {
        if (!current()) return;
        if (e.message === "CONFLICT" && review.record.body?.kind === "maintenance")
          closeResolution();
        if (["OFFLINE", "UNAVAILABLE"].includes(e.message)) notice("uncertain", "error");
        else showError(e);
        return;
      }
      if (result.operationId !== body.operationId || result.state !== "COMPLETE")
        throw new Error("INVALID");
      await saveResponse(source.resolved(review.record.operation, result));
      // Always persist both receipts, but never render them in a newly selected scope.
      await readReceipt(review.record, epoch, source);
      if (!current()) return;
      closeResolution();
      notice("resolutionDone");
    });
  } finally {
    state.busy = false;
    $("apply-config").disabled = !canApplyConfig();
    $("confirm-resolution").disabled = !state.resolution?.allowed;
  }
}
function renderOperations() {
  const container = $("operations");
  const moveFocus = container.contains(document.activeElement);
  const focused = operationActions.get(document.activeElement);
  let replacement;
  const records = state.journal.filter((r) => r.tenant === $("tenant").value && recordAllowed(r));
  const retained = new Set(records.map((r) => r.operation));
  for (const id of observedCommands.keys()) if (!retained.has(id)) observedCommands.delete(id);
  const region = table(
    container,
    ["operationId", "node", "kind", "status", "details"],
    records.map((r, index) => [
      r.operation,
      r.node,
      r.type === "command"
        ? label(r.body.kind + (isRestoreControl(r) ? "Restore" : ""))
        : tr("configuration"),
      journalStatus(r),
      () => {
        const box = el("div", undefined, "actions");
        const add = (key, action) => {
          const control = button(key, action);
          if (key === "retry" && commandInView(r)) control.disabled = commandsBlocked();
          control.setAttribute("aria-label", rowLabel(key, index));
          operationActions.set(control, { operation: r.operation, key });
          if (!control.disabled && focused?.operation === r.operation && focused.key === key)
            replacement = control;
          if (key === "retry" && isRestoreControl(r)) {
            if (!currentControl(r)) return;
            const review = el("details", undefined, "control-retry");
            const scope = localized("p", r.body.kind + "RestoreHelp");
            scope.id = "control-retry-scope-" + index;
            control.setAttribute("aria-describedby", scope.id);
            review.append(el("summary", label(r.body.kind + "Restore")), scope);
            pairs(review, [
              ["node", r.node],
              ["domain", r.domain],
              ["restoreOperationId", r.body.restoreOperationId],
              ["restoreEnvelopeDigest", r.body.restoreEnvelopeDigest],
            ]);
            review.append(control);
            if (replacement === control) review.open = true;
            box.append(review);
          } else if (key === "retry" && r.type === "command" && r.body?.kind === "restore") {
            // A saved request can predate explicit whole-generation consent.
            // Keep its exact bytes and expose the scope before the retry button.
            const target = restoreTarget(r);
            if (!target) return;
            const review = el("details", undefined, "restore-retry");
            const scope = restoreScopeText(target.versions.length);
            scope.id = "restore-retry-scope-" + index;
            control.setAttribute("aria-describedby", scope.id);
            review.append(
              localized("summary", "reviewRestoreRetry"),
              scope,
              el("pre", JSON.stringify(target, null, 2)),
              control,
            );
            if (replacement === control) review.open = true;
            box.append(review);
          } else box.append(control);
        };
        add("refreshReceipt", () => readReceipt(r));
        if (!terminal(r) && state.session?.roles.includes("owner"))
          add("reviewResolution", () => reviewResolution(r));
        if (!terminal(r))
          add("retry", () =>
            r.type === "command" ? submit(r) : Promise.reject(new Error("FILE")),
          );
        else add("forget", () => journal.remove(r.operation));
        return box;
      },
    ]),
  );
  if (moveFocus) (replacement || region || $("activity-title")).focus();
}
async function loadAudit(more = false) {
  const tenant = $("tenant").value,
    epoch = state.epoch;
  if (!ID.test(tenant)) throw new Error("INVALID");
  const cursor = more ? state.auditCursor : "";
  if (more && !cursor) return;
  const request = ++state.auditRequest;
  const current = () =>
    request === state.auditRequest &&
    epoch === state.epoch &&
    tenant === $("tenant").value &&
    (!more || cursor === state.auditCursor);
  try {
    const page = await api(
      `/api/v1/tenants/${tenant}/audit?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
      { signal: state.abort?.signal },
    );
    if (!current()) return;
    const next = page.nextCursor ?? "";
    if (
      page.format !== "outpost-management-audit-1" ||
      !Array.isArray(page.items) ||
      page.items.length > 50 ||
      typeof next !== "string" ||
      next.length > 512 ||
      (more && next === cursor)
    )
      throw new Error("INVALID");
    state.audit = page.items;
    state.auditCursor = next;
    renderAudit();
  } catch (e) {
    if (!current()) return;
    if (e.message === "CONFLICT") {
      state.audit = null;
      state.auditCursor = "";
      renderAudit();
    }
    throw e;
  }
}
function renderAudit() {
  const audit = $("audit");
  const more = $("audit-more");
  const active = document.activeElement;
  const moveFocus = audit.contains(active) || (!state.auditCursor && active === more);
  more.hidden = !state.auditCursor;
  const region = table(
    audit,
    ["sequence", "operationId", "actor", "kind", "reason", "details"],
    (state.audit || []).map((a) => [
      a.sequence,
      a.operationId,
      a.actor,
      a.action,
      a.reason,
      () => {
        const d = el("details");
        const summary = el("summary", tr("details"));
        summary.setAttribute("aria-label", `${tr("auditDetails")} ${text(a.sequence)}`);
        d.append(summary, el("pre", JSON.stringify(a, null, 2)));
        return d;
      },
    ]),
  );
  if (moveFocus) (region || $("audit-refresh")).focus();
}
// A registration is signed offline. Only the identity of an unresolved
// request survives a reload. Resubmission always needs the same file.
let enrollmentDraft = null,
  enrollmentEdit = 0,
  enrollmentWorking = false,
  enrollmentResult = null;
const enrollmentID = (value) => typeof value === "string" && ID.test(value);
const enrollmentNode = () =>
  state.nodes.find((n) => n.tenant === $("tenant").value && n.node === $("node").value);
const enrollmentKey = (actor, tenant, node) =>
  ["outpost-enrollment-1", actor, tenant, node].join(":");
const enrollmentScope = (n) => ({
  type: "enrollment",
  tenant: n.tenant,
  node: n.node,
  actor: state.session.actor,
  accessDomains: n.domains,
});
function canReviewEnrollment(n) {
  return (
    n &&
    state.session?.roles.includes("owner") &&
    positiveInteger(n.enrollmentRevision) &&
    enrollmentID(n.node) &&
    enrollmentID(n.tenant) &&
    Array.isArray(n.domains) &&
    n.domains.length > 0 &&
    n.domains.length <= 128 &&
    n.domains.every(enrollmentID) &&
    new Set(n.domains).size === n.domains.length &&
    recordAllowed(enrollmentScope(n))
  );
}
function enrollmentPointer(n) {
  const key = enrollmentKey(state.session.actor, n.tenant, n.node);
  try {
    const raw = localStorage.getItem(key);
    if (raw === null) return null;
    if (raw.length > 16384) throw new Error();
    const p = JSON.parse(raw);
    if (
      p.type !== "enrollment" ||
      p.actor !== state.session.actor ||
      p.tenant !== n.tenant ||
      p.node !== n.node ||
      ![p.operationId, p.requestDigest, p.documentDigest].every(enrollmentID) ||
      !["REVOKE", "POLICY_CHANGE"].includes(p.reason) ||
      !positiveInteger(p.expectedRevision) ||
      !positiveInteger(p.revision) ||
      p.revision <= p.expectedRevision ||
      !Array.isArray(p.accessDomains) ||
      p.accessDomains.length === 0 ||
      p.accessDomains.length > 128 ||
      !p.accessDomains.every(enrollmentID) ||
      new Set(p.accessDomains).size !== p.accessDomains.length
    )
      throw new Error();
    if (!recordAllowed(p)) throw new Error("DENIED");
    return p;
  } catch (e) {
    throw new Error(e.message === "DENIED" ? "DENIED" : "STORAGE");
  }
}
function saveEnrollmentPointer(n, p, remove = false) {
  const key = enrollmentKey(p.actor, p.tenant, p.node);
  const old = enrollmentPointer(n);
  if (old && (p.operationId !== old.operationId || old.requestDigest !== p.requestDigest))
    throw new Error("CONFLICT");
  try {
    if (remove) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify(p));
    if (localStorage.getItem(key) !== (remove ? null : JSON.stringify(p))) throw new Error();
  } catch {
    throw new Error("STORAGE");
  }
}
function clearEnrollment(resetFile = true) {
  enrollmentEdit++;
  enrollmentDraft = null;
  $("enrollment-preview").hidden = true;
  $("enrollment-comparison").replaceChildren();
  $("enrollment-confirm").checked = false;
  $("enrollment-apply").disabled = true;
  if (resetFile) $("enrollment-form").reset();
}
function renderEnrollment() {
  const n = enrollmentNode(),
    box = $("enrollment-result"),
    check = $("enrollment-recheck");
  const owner = state.session?.roles.includes("owner");
  $("enrollment").hidden = !owner;
  box.replaceChildren();
  check.hidden = true;
  $("enrollment-fields").disabled = true;
  $("enrollment-refresh").disabled = state.loading || enrollmentWorking;
  if (!canReviewEnrollment(n)) return;
  let p;
  try {
    p = enrollmentPointer(n);
  } catch (e) {
    box.textContent = tr(e.message === "DENIED" ? "denied" : "storageError");
    return;
  }
  const done = enrollmentResult;
  const receipt =
    p ||
    (done &&
    done.node === n.node &&
    done.tenant === n.tenant &&
    done.actor === state.session.actor &&
    recordAllowed(done)
      ? done
      : null);
  $("enrollment-fields").disabled = Boolean(
    state.loading ||
    enrollmentWorking ||
    n.revoked ||
    !n.domains.includes($("domain").value) ||
    (p && p.expectedRevision !== n.enrollmentRevision),
  );
  if (receipt) {
    const stale = p && n.enrollmentRevision > p.expectedRevision;
    const message = p
      ? enrollmentWorking
        ? "enrollmentSubmitting"
        : stale
          ? "enrollmentDiscard"
          : "enrollmentWaiting"
      : receipt.state === "ABANDONED"
        ? "enrollmentAbandoned"
        : receipt.state === "SUPERSEDED"
          ? "enrollmentSuperseded"
          : "enrollmentDone";
    box.append(
      localized("p", message),
      el(
        "p",
        [
          tr("enrollmentReceipt"),
          receipt.operationId,
          tr("revision"),
          receipt.revision,
          p ? "" : receipt.state,
        ].join(" "),
      ),
    );
    check.hidden = !p;
    check.disabled = enrollmentWorking || state.loading;
  }
  if (enrollmentDraft) drawEnrollmentReview(enrollmentDraft);
}
function drawEnrollmentReview(draft) {
  const { review: x, retry } = draft;
  $("enrollment-heading").textContent = tr(x.revoked ? "enrollmentRevoke" : "enrollmentRenew");
  const details = $("enrollment-comparison");
  const dl = el("dl");
  const field = (title, value, id) => {
    const dd = el("dd", value);
    if (id) dd.id = id;
    dl.append(localized("dt", title), dd);
  };
  field("tenant", x.tenant);
  field("node", x.node);
  field("class", label(x.class));
  field("enrollmentOld", x.expectedRevision, "enrollment-before");
  field("enrollmentNew", x.revision, "enrollment-after");
  if (!retry)
    field("enrollmentPrevious", date(x.previousNotBefore) + " - " + date(x.previousExpiresUnix));
  if (!x.revoked) {
    field("enrollmentFrom", date(x.notBefore));
    field("expires", date(x.expiresUnix));
  }
  field("enrollmentDocument", x.documentDigest);
  field("operationId", x.operationId);
  field("enrollmentRequest", x.requestDigest);
  for (const a of x.domains) {
    field("domain", a.domain);
    field("repository", a.repository);
    field("epoch", a.epoch);
  }
  details.replaceChildren(localized("p", x.revoked ? "enrollmentWarning" : "enrollmentEffect"), dl);
  if (retry) details.prepend(localized("p", "enrollmentRetry"));
  $("enrollment-preview").hidden = false;
  $("enrollment-apply").disabled =
    enrollmentWorking || !$("enrollment-confirm").checked || $("enrollment-fields").disabled;
  $("enrollment-apply").textContent = tr(x.revoked ? "enrollmentRevoke" : "enrollmentRenew");
}

function enrollmentDocument(bytes, n, reason) {
  const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const x = JSON.parse(decoded);
  const exact = (value, keys) => Object.keys(value).join(",") === keys;
  if (
    !x ||
    !exact(
      x,
      "format,tenant,node,publicKey,class,revision,notBefore,expiresUnix,domains,revoked,signature",
    ) ||
    // Refuse to upload an unrelated file, including JSON with extra private fields.
    JSON.stringify(x) !== decoded ||
    x.format !== "outpost-management-enrollment-1" ||
    x.node !== n.node ||
    x.tenant !== n.tenant ||
    x.class !== n.class ||
    n.revoked ||
    !["trusted", "untrusted"].includes(x.class) ||
    !["REVOKE", "POLICY_CHANGE"].includes(reason) ||
    x.revoked !== (reason === "REVOKE") ||
    !positiveInteger(x.revision) ||
    x.revision <= n.enrollmentRevision ||
    !coverageTime(x.notBefore) ||
    !coverageTime(x.expiresUnix) ||
    x.expiresUnix <= x.notBefore ||
    typeof x.publicKey !== "string" ||
    !/^[A-Za-z0-9+/]{43}=$/.test(x.publicKey) ||
    typeof x.signature !== "string" ||
    !/^[A-Za-z0-9+/]{86}==$/.test(x.signature) ||
    !Array.isArray(x.domains) ||
    x.domains.length !== n.domains.length ||
    x.domains.some(
      (d) =>
        !d ||
        !exact(d, "domain,repository,epoch") ||
        !n.domains.includes(d.domain) ||
        !enrollmentID(d.repository) ||
        !positiveInteger(d.epoch),
    ) ||
    new Set(x.domains.map((d) => d.domain)).size !== x.domains.length
  )
    throw new Error("INVALID");
  return x;
}
function sameEnrollmentReview(x, p, document) {
  return (
    x?.format === "outpost-enrollment-review-1" &&
    [
      "tenant",
      "node",
      "reason",
      "operationId",
      "requestDigest",
      "documentDigest",
      "revision",
      "expectedRevision",
    ].every((k) => x[k] === p[k]) &&
    ["class", "revoked", "notBefore", "expiresUnix"].every((k) => x[k] === document[k]) &&
    coverageTime(x.previousNotBefore) &&
    coverageTime(x.previousExpiresUnix) &&
    x.previousNotBefore < x.previousExpiresUnix &&
    (x.revoked || x.expiresUnix > x.previousExpiresUnix) &&
    JSON.stringify(x.domains) === JSON.stringify(document.domains)
  );
}
async function previewEnrollment() {
  if (enrollmentWorking || $("enrollment-fields").disabled) return;
  clearEnrollment(false);
  const n = enrollmentNode(),
    key = scopeKey(),
    edit = enrollmentEdit,
    epoch = state.epoch;
  if (!canReviewEnrollment(n)) throw new Error("DENIED");
  const current = () => enrollmentEdit === edit && epoch === state.epoch && key === scopeKey();
  const reason = $("enrollment-action").value;
  const file = $("enrollment-file").files[0];
  const record = enrollmentScope(n);
  try {
    const bytes = await fileBytes("enrollment-file", 65536);
    const signed = enrollmentDocument(bytes, n, reason);
    if (!current()) return;
    await currentAuthority(record);
    if (!current()) return;
    const pending = enrollmentPointer(n);
    const operationId = pending?.operationId ?? newID();
    const expectedRevision = n.enrollmentRevision;
    const body = { operationId, reason, document: base64(bytes), expectedRevision };
    // Match the request digest in Registry.enrollmentRequest byte for byte.
    const requestDigest = await hash(
      JSON.stringify({
        Actor: record.actor,
        Operation: operationId,
        Reason: reason,
        Document: body.document,
        Expected: expectedRevision,
      }),
    );
    const documentDigest = await hash(bytes);
    if (!current()) return;
    const pointer = {
      ...record,
      operationId,
      reason,
      expectedRevision,
      revision: signed.revision,
      requestDigest,
      documentDigest,
    };
    let review;
    if (pending) {
      // An admitted request cannot obtain a second preview. Never invent
      // another operation ID or trust saved labels in place of the file.
      if (
        pending.requestDigest !== requestDigest ||
        pending.documentDigest !== documentDigest ||
        pending.expectedRevision !== expectedRevision ||
        pending.reason !== reason ||
        pending.revision !== signed.revision
      )
        throw new Error("CONFLICT");
      review = {
        ...pointer,
        domains: signed.domains,
        class: signed.class,
        notBefore: signed.notBefore,
        expiresUnix: signed.expiresUnix,
        revoked: signed.revoked,
      };
    } else {
      review = await api(nodePath(n) + "/enrollment/preview", {
        method: "POST",
        body,
        signal: state.abort?.signal,
      });
      if (!sameEnrollmentReview(review, pointer, signed)) throw new Error("INVALID");
    }
    if (!current() || $("enrollment-file").files[0] !== file) return;
    enrollmentDraft = {
      review,
      retry: Boolean(pending),
      pointer,
      body: { ...body, previewDigest: requestDigest },
      edit,
      key,
      epoch,
      file,
    };
    renderEnrollment();
    $("enrollment-heading").focus();
    notice("reviewed");
  } catch (e) {
    if (current()) throw e;
  }
}

function enrollmentReceipt(p, reply) {
  if (
    reply.format !== "outpost-management-receipt-1" ||
    reply.operationId !== p.operationId ||
    reply.requestDigest !== p.requestDigest ||
    !coverageTime(reply.observedUnix)
  )
    throw new Error("INVALID");
  if (reply.state === "COMPLETE" && !reply.errorCode && reply.resultDigest === p.documentDigest)
    return "COMPLETE";
  if (reply.state === "ADMITTED" && !reply.errorCode && reply.resultDigest === undefined)
    return "ADMITTED";
  if (
    reply.state === "ABANDONED" &&
    reply.errorCode === "OWNER_ABANDONED" &&
    enrollmentID(reply.resultDigest)
  )
    return "ABANDONED";
  throw new Error("INVALID");
}
async function submitEnrollment(send) {
  if (enrollmentWorking) return;
  const n = enrollmentNode();
  if (!canReviewEnrollment(n)) throw new Error("DENIED");
  const source = journal,
    epoch = state.epoch,
    key = scopeKey();
  const draft = send ? enrollmentDraft : null;
  if (
    send &&
    (!draft ||
      !$("enrollment-confirm").checked ||
      $("enrollment-apply").disabled ||
      draft.key !== key ||
      draft.edit !== enrollmentEdit ||
      draft.epoch !== epoch ||
      draft.file !== $("enrollment-file").files[0] ||
      draft.body.reason !== $("enrollment-action").value)
  )
    throw new Error("INVALID");
  const p = send ? draft.pointer : enrollmentPointer(n);
  if (!p) throw new Error("INVALID");
  const current = () => currentJournal(source, epoch) && key === scopeKey();
  journalSnapshot();
  enrollmentWorking = true;
  renderEnrollment();
  let confirmed = false;
  try {
    await source.dispatch(async () => {
      if (!current()) return;
      await currentAuthority(p);
      if (!current()) return;
      const previous = enrollmentPointer(n);
      const read = async () => {
        try {
          return enrollmentReceipt(
            p,
            await api("/api/v1/tenants/" + n.tenant + "/operations/" + p.operationId),
          );
        } catch (e) {
          // A scoped 404 alone proves nothing. A newer registration read
          // from this service also fences the old expected revision.
          if (e.absent && n.enrollmentRevision > p.expectedRevision) return "SUPERSEDED";
          throw e;
        }
      };
      let outcome;
      if (send) {
        if (
          draft !== enrollmentDraft ||
          !$("enrollment-confirm").checked ||
          draft.file !== $("enrollment-file").files[0] ||
          draft.retry !== Boolean(previous)
        )
          throw new Error("CONFLICT");
        saveEnrollmentPointer(n, p);
        clearEnrollment();
        renderEnrollment();
        try {
          outcome = enrollmentReceipt(
            p,
            await api(nodePath(n) + "/enrollment/reviewed", { method: "PUT", body: draft.body }),
          );
        } catch (e) {
          if (!current()) return;
          // No second write on transport loss. Only a scoped receipt can
          // resolve an uncertain reply, including after a page reload.
          outcome = await read();
        }
      } else {
        if (previous?.requestDigest !== p.requestDigest) throw new Error("CONFLICT");
        clearEnrollment();
        outcome = await read();
      }
      if (!current()) return;
      confirmed = outcome !== "ADMITTED";
      if (confirmed) {
        saveEnrollmentPointer(n, p, true);
        enrollmentResult = { ...p, state: outcome };
      }
    });
  } catch (e) {
    if (current()) throw e;
  } finally {
    enrollmentWorking = false;
    renderEnrollment();
  }
  if (!current()) return;
  if (confirmed) await loadNodes(false, n.node, true);
  if (enrollmentNode()?.node === n.node && !$("enrollment").hidden) $("enrollment-result").focus();
}
on("enrollment-form", "submit", previewEnrollment);
on("enrollment-apply", "click", () => submitEnrollment(true));
on("enrollment-recheck", "click", () => submitEnrollment(false));
on("enrollment-cancel", "click", () => {
  clearEnrollment();
  $("enrollment-action").focus();
});
on("enrollment-refresh", "click", () => loadNodes(false, $("node").value, true));
$("enrollment-confirm").addEventListener("change", renderEnrollment);
for (const id of ["enrollment-file", "enrollment-action"])
  $(id).addEventListener("change", () => clearEnrollment(false));
window.addEventListener("storage", (e) => {
  const n = enrollmentNode();
  if (
    !canReviewEnrollment(n) ||
    (e.key !== null && e.key !== enrollmentKey(state.session.actor, n.tenant, n.node))
  )
    return;
  clearEnrollment();
  renderEnrollment();
});

function on(id, event, action) {
  $(id).addEventListener(event, (e) => {
    e.preventDefault();
    Promise.resolve().then(action).catch(showError);
  });
}
on("language", "change", () => {
  lang = $("language").value;
  try {
    localStorage.setItem("outpost-language", lang);
  } catch {
    /* Optional preference. */
  }
  translate();
});
for (const id of ["tenant", "node", "domain"])
  $(id).addEventListener("change", () => syncScopeID(id));
on("tenant", "change", () => {
  $("operation-id").value = "";
  return loadNodes(false, "");
});
on("node", "change", selectNode);
on("domain", "change", () => {
  resetView();
  return loadDomain();
});
on("refresh", "click", () =>
  !state.session ? loadSession() : $("domain").value ? loadDomain() : loadNodes(),
);
on("nodes-more", "click", () => loadNodes(true));
on("pull-collect", "click", () => controlReportPull("collect"));
on("pull-toggle", "click", () => controlReportPull("toggle"));
on("schedule-refresh", "click", loadSourceSchedule);
on("schedule-form", "submit", sendSourceSchedule);
for (const id of ["schedule-mode", "schedule-minutes", "schedule-first-start"]) {
  $(id).addEventListener("input", () => {
    if (id === "schedule-mode") $("schedule-first-start").value = "interval";
    clearScheduleConfirmation();
    renderScheduleStart(state.schedule?.status);
    checkScheduleDeadline();
  });
}
$("schedule-confirm").addEventListener("change", () => {
  immediateScheduleConfirmation =
    $("schedule-confirm").checked &&
    $("schedule-mode").value === "enable" &&
    $("schedule-first-start").value === "now" &&
    scheduleCanStartNow(state.schedule?.status)
      ? { status: state.schedule.status, minutes: $("schedule-minutes").valueAsNumber }
      : null;
});
$("coverage-generation").addEventListener("input", clearCoverage);
on("generation-coverage", "submit", checkCopies);
on("kind", "change", () => {
  clearRecoveryList();
  invalidateCommand();
  $("restore-control").value = "";
  commandFields();
});
on("restore-control", "change", invalidateCommand);
on("queue-job", "change", chooseQueueJob);
on("job", "input", () => {
  invalidateCommand();
  syncQueueJob();
});
on("permit", "input", invalidateCommand);
$("generation").addEventListener("input", () => {
  clearRecoveryList();
  $("versions").value = "";
  invalidateCommand();
  syncRecoveryOptions();
});
$("preset").addEventListener("input", () => {
  $("restore-whole").checked = false;
  invalidateCommand();
  syncRecoveryOptions();
});
$("versions").addEventListener("input", () => {
  clearRecoveryList();
  invalidateCommand();
  syncRecoveryOptions();
});
$("restore-whole").addEventListener("change", () => {
  invalidateCommand();
  if ($("restore-whole").checked) {
    clearRecoveryList();
    $("restore-whole").checked = true;
  }
  syncRecoveryOptions();
});
for (const id of ["restore-list-input", "restore-list-sha256"])
  $(id).addEventListener(id === "restore-list-input" ? "change" : "input", () => {
    if (localList) return;
    listRequest++;
    listMessage();
    invalidateCommand();
    syncRecoveryOptions();
  });
on("restore-list-open", "click", openLocalList);
on("restore-list-clear", "click", () => {
  clearRecoveryList();
  invalidateCommand();
  syncRecoveryOptions();
  ($("restore-list-input").disabled ? $("versions") : $("restore-list-input")).focus();
});
$("restore-list-filter").addEventListener("input", () => renderListPage());
$("restore-list-only").addEventListener("change", () => renderListPage());
for (const [id, delta] of [
  ["restore-list-prev", -1],
  ["restore-list-next", 1],
])
  on(id, "click", () => {
    if (localList) renderListPage(localList.page + delta, true);
  });
$("restore-picker").addEventListener("keydown", (event) => {
  if (
    event.key === "Enter" &&
    event.target.matches("input[type=search],input#restore-list-sha256")
  ) {
    event.preventDefault();
    if (event.target.id === "restore-list-sha256") $("restore-list-open").click();
    else $("restore-list-choices").querySelector("input")?.focus();
  }
});
window.addEventListener("pagehide", () => {
  clearCoverage();
  clearRestoreControl();
  clearRecoveryList();
  invalidateCommand();
  syncRecoveryOptions();
});
on("command-form", "submit", reviewCommand);
on("send-command", "click", () => (state.command ? submit(state.command, undefined, true) : null));
on("cancel-review", "click", () => {
  invalidateCommand();
  $("kind").focus();
});
on("new-command", "click", () => {
  const old = state.command && state.journal.find((r) => r.operation === state.command.operation);
  if (old && !terminal(old)) {
    notice("uncertain", "error");
    return;
  }
  if (old) state.newAfter = old.operation;
  invalidateCommand();
  clearRecoveryList();
  $("command-form").reset();
  commandFields();
  notice("newReady");
});
on("retained-route", "change", () => {
  invalidateConfigPreview();
  const active = $("retained-route").value !== "";
  $("peer-operation").disabled = active;
  if (active) $("peer-operation").value = "";
});
for (const id of ["config-file", "peer-catalog", "peer-operation"]) {
  on(id, id === "peer-operation" ? "input" : "change", () => {
    invalidateConfigPreview();
    if (id === "config-file" && state.resolution?.original?.configuration) {
      state.resolution = null;
      $("resolution-review").hidden = true;
    }
    if (id === "config-file") return offerRetainedRoutes();
  });
}
on("config-form", "submit", previewConfig);
on("apply-config", "click", () =>
  canApplyConfig() ? submit(state.config.record, state.config.body) : null,
);
on("confirm-resolution", "click", submitResolution);
on("cancel-resolution", "click", closeResolution);
on("receipt-form", "submit", () =>
  readReceipt({ tenant: $("tenant").value, operation: $("operation-id").value }),
);
on("audit-refresh", "click", () => loadAudit());
on("audit-more", "click", () => loadAudit(true));
const retentionPanel = createRetentionPanel({
  api,
  scope,
  state,
  language: () => lang,
  blocked: commandsBlocked,
  currentAuthority,
  checkReport,
  readDomainPolicy,
  journal: () => journal,
  readRetentionStep,
  matchesRetentionReceipt,
  matchesRetentionRelease,
  encodeRetentionInput,
});
translate();
loadSession();

// Native anchors still work without observers. Moving through a section must
// never change focus or the address while an operation is being reviewed.
function followSections() {
  const links = [...document.querySelectorAll("nav .links a")];
  const sections = links.map((link) => document.getElementById(link.hash.slice(1)));
  let pending = false;
  let last;
  function paint() {
    pending = false;
    const edge = Math.min(180, innerHeight / 3);
    const end = document.documentElement.scrollHeight - innerHeight <= scrollY + 1;
    const active = end
      ? links.at(-1)
      : links[
          Math.max(
            0,
            sections.findLastIndex((section) => section.getBoundingClientRect().top <= edge),
          )
        ];
    if (active === last) return;
    last?.removeAttribute("aria-current");
    active.setAttribute("aria-current", "location");
    last = active;
  }
  function queue() {
    if (!pending) {
      pending = true;
      requestAnimationFrame(paint);
    }
  }
  window.addEventListener("scroll", queue, { passive: true });
  window.addEventListener("resize", queue);
  new ResizeObserver(queue).observe(document.querySelector("main"));
  paint();
}
followSections();
