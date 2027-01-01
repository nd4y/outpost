const ID = /^[a-f0-9]{64}$/;
const FORMAT = "outpost-browser-journal-2";
const MAX = 3 * 1024 * 1024;
const ORDINARY_LIMIT = 16;
const pause = (r) => r?.type === "command" && r.body?.kind === "pause";
// The extra slot is append-only. A read or receipt update must preserve it.
// Removing an earlier terminal record moves the pause into the ordinary set.
const withinLimit = (records) =>
  records.length <= ORDINARY_LIMIT ||
  (records.length === ORDINARY_LIMIT + 1 && pause(records[ORDINARY_LIMIT]));
const oversized = (raw) => raw.length > MAX || new TextEncoder().encode(raw).byteLength > MAX;
export const terminal = (record) =>
  ["COMPLETE", "FAILED", "ABANDONED"].includes(record.receipt?.state);
const copy = (value) => structuredClone(value);
const maintenance = (r) => r?.type === "command" && r.body?.kind === "maintenance";
const restoreControl = (r) =>
  r?.type === "command" &&
  (r.restoreControl === true ||
    Object.hasOwn(r.body, "restoreOperationId") ||
    Object.hasOwn(r.body, "restoreEnvelopeDigest"));
const boundCommand = (r) => maintenance(r) || restoreControl(r);

export async function hash(value) {
  return Array.from(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        typeof value === "string" ? new TextEncoder().encode(value) : value,
      ),
    ),
    (v) => v.toString(16).padStart(2, "0"),
  ).join("");
}

// Match commandRequestDigest and the Go command.Request field order. Optional
// fields absent from these commands are omitted by JSON.stringify. Keep the
// original authority and expiry even if the actor has since renewed a grant.
async function commandDigest(actor, record) {
  const b = record.body;
  if (
    restoreControl(record) &&
    (!["pause", "resume"].includes(b.kind) ||
      !ID.test(b.restoreOperationId) ||
      !ID.test(b.restoreEnvelopeDigest) ||
      b.restoreOperationId === b.operationId ||
      ["job", "generation", "preset", "versions", "maintenancePermit", "retentionGrant"].some(
        (key) => Object.hasOwn(b, key),
      ))
  )
    throw new Error("INVALID");
  return hash(
    JSON.stringify({
      Actor: actor,
      Node: record.node,
      Request: {
        operationId: b.operationId,
        reason: b.reason,
        tenant: b.tenant,
        domain: b.domain,
        kind: b.kind,
        expectedConfigurationRevision: b.expectedConfigurationRevision,
        restoreOperationId: b.restoreOperationId,
        restoreEnvelopeDigest: b.restoreEnvelopeDigest,
        authority: b.authority,
        maintenancePermit: b.maintenancePermit,
        expiresUnix: b.expiresUnix,
      },
    }),
  );
}

// The refusal has its own receipt. Both refusal routes use resolveDigest,
// while the ABANDONED target retains the digest of the original command.
async function resolutionDigest(actor, record, body) {
  return hash(
    JSON.stringify({
      Actor: actor,
      Tenant: record.tenant,
      Target: record.operation,
      Request: {
        operationId: body.operationId,
        targetRequestDigest: body.targetRequestDigest,
        reason: body.reason,
      },
    }),
  );
}

// A maintenance ID comes from a signed file, not browser randomness. A matching
// ID alone must never substitute another operation, even across concurrent tabs.
export function retainedMaintenance(records, candidate) {
  const { operation, tenant, node, domain, fingerprint, body } = candidate;
  const same = records.find((r) => r.operation === operation);
  if (
    !maintenance(candidate) ||
    !body.maintenancePermit ||
    body.operationId !== operation ||
    body.tenant !== tenant ||
    body.domain !== domain ||
    records.some(
      (r) =>
        r.resolution?.body.operationId === operation ||
        (r !== same &&
          r.type === "command" &&
          (r.fingerprint === fingerprint || r.body.maintenancePermit === body.maintenancePermit)),
    )
  )
    throw new Error("CONFLICT");
  if (!same) return null;
  if (
    !maintenance(same) ||
    same.tenant !== tenant ||
    same.node !== node ||
    same.domain !== domain ||
    same.fingerprint !== fingerprint ||
    same.body.maintenancePermit !== body.maintenancePermit ||
    same.body.expectedConfigurationRevision !== body.expectedConfigurationRevision ||
    same.body.reason !== body.reason
  )
    throw new Error("CONFLICT");
  if (terminal(same)) throw new Error("PERMIT_USED");
  return same;
}

function recordsValid(records) {
  return (
    Array.isArray(records) &&
    withinLimit(records) &&
    new Set(records.map((r) => r?.operation)).size === records.length &&
    records.every(
      (r) =>
        r &&
        [r.operation, r.tenant, r.node, r.domain, r.fingerprint].every((v) => ID.test(v)) &&
        (r.accessDomains === undefined ||
          (Array.isArray(r.accessDomains) &&
            r.accessDomains.length <= 128 &&
            r.accessDomains.every((d) => ID.test(d)))) &&
        (!r.receipt || r.receipt.operationId === r.operation) &&
        (!r.resolution ||
          (ID.test(r.resolution.body?.operationId) &&
            r.resolution.body.operationId !== r.operation &&
            ID.test(r.resolution.body.targetRequestDigest) &&
            r.resolution.body.reason === "ABANDON_UNPUBLISHED" &&
            (!r.resolution.receipt ||
              r.resolution.receipt.operationId === r.resolution.body.operationId))) &&
        (r.type === "command"
          ? r.body &&
            r.body.operationId === r.operation &&
            r.body.tenant === r.tenant &&
            r.body.domain === r.domain &&
            typeof r.body.kind === "string"
          : r.type === "config" &&
            ID.test(r.digest) &&
            Number.isSafeInteger(r.expected) &&
            r.expected >= 0),
    )
  );
}

// Only this module writes the shared journal. Every read/modify/write is under
// the same origin/actor Web Lock. Network I/O never holds the lock.
export class OperationJournal {
  constructor(actor, changed) {
    if (!ID.test(actor)) throw new Error("STORAGE");
    this.actor = actor;
    this.key = `outpost-operations-2-${actor}`;
    this.legacy = `outpost-operations-1-${actor}`;
    this.changed = changed;
  }
  async checkCommandTarget(record, target) {
    if (boundCommand(record) && (await commandDigest(this.actor, record)) !== target)
      throw new Error("CONFLICT");
  }
  async checkCommandReceipt(record, receipt, resolution = null) {
    if (!boundCommand(record)) return;
    if (
      receipt.format !== "outpost-management-receipt-1" ||
      receipt.operationId !== (resolution ? resolution.operationId : record.operation) ||
      !["ADMITTED", "COMPLETE", "FAILED", "ABANDONED"].includes(receipt.state)
    )
      throw new Error("INVALID");
    if (!resolution) return this.checkCommandTarget(record, receipt.requestDigest);
    await this.checkCommandTarget(record, resolution.targetRequestDigest);
    if ((await resolutionDigest(this.actor, record, resolution)) !== receipt.requestDigest)
      throw new Error("CONFLICT");
  }
  read() {
    try {
      const raw = localStorage.getItem(this.key);
      if (raw === null) return { format: FORMAT, revision: 0, records: [] };
      if (oversized(raw)) throw new Error();
      const value = JSON.parse(raw);
      if (
        value.format !== FORMAT ||
        !Number.isSafeInteger(value.revision) ||
        value.revision < 1 ||
        !recordsValid(value.records)
      )
        throw new Error();
      return value;
    } catch {
      throw new Error("STORAGE");
    }
  }
  snapshot() {
    const value = this.read();
    this.changed(copy(value.records));
    return copy(value);
  }
  async locked(fn) {
    if (!navigator.locks?.request) throw new Error("STORAGE");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      return await navigator.locks.request(this.key, { signal: controller.signal }, async () => {
        const value = this.read();
        // Keep the lock across local digest checks and the checked write.
        const result = await fn(value);
        if (result.write) {
          if (!Number.isSafeInteger(value.revision + 1) || !recordsValid(value.records))
            throw new Error("STORAGE");
          value.revision++;
          const raw = JSON.stringify(value);
          try {
            if (oversized(raw)) throw new Error();
            localStorage.setItem(this.key, raw);
            if (localStorage.getItem(this.key) !== raw) throw new Error();
          } catch {
            throw new Error("STORAGE");
          }
        }
        this.changed(copy(value.records));
        return copy(result.value);
      });
    } catch (e) {
      if (e.name === "AbortError") throw new Error("BUSY");
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }
  async dispatch(action) {
    if (!navigator.locks?.request) throw new Error("STORAGE");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      return await navigator.locks.request(
        `${this.key}-dispatch`,
        { signal: controller.signal },
        action,
      );
    } catch (e) {
      if (e.name === "AbortError") throw new Error("BUSY");
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }
  async open() {
    // Migration preserves uncertain request IDs and bytes. It never clears a
    // previous journal until the merged new version has been read back.
    let raw;
    try {
      raw = sessionStorage.getItem(this.legacy);
    } catch {
      throw new Error("STORAGE");
    }
    if (raw !== null) {
      let records;
      try {
        if (oversized(raw)) throw new Error();
        records = JSON.parse(raw);
        if (!recordsValid(records) || records.length > ORDINARY_LIMIT) throw new Error();
      } catch {
        throw new Error("STORAGE");
      }
      await this.locked(async (value) => {
        for (const record of records) {
          if (record.receipt) await this.checkCommandReceipt(record, record.receipt);
          if (record.resolution) {
            const { body, receipt } = record.resolution;
            if (receipt) await this.checkCommandReceipt(record, receipt, body);
            else await this.checkCommandTarget(record, body.targetRequestDigest);
          }
          const old = value.records.find((r) => r.operation === record.operation);
          if (old) {
            for (const field of [
              "tenant",
              "node",
              "domain",
              "fingerprint",
              "type",
              "body",
              "digest",
              "expected",
            ])
              if (JSON.stringify(old[field]) !== JSON.stringify(record[field]))
                throw new Error("CONFLICT");
            if (!terminal(old) && terminal(record)) old.receipt = record.receipt;
          } else value.records.push({ ...record, saved: true });
        }
        if (!withinLimit(value.records)) throw new Error("LIMIT");
        return { write: true };
      });
      try {
        sessionStorage.removeItem(this.legacy);
      } catch {
        /* Repeated merge is idempotent. */
      }
    }
    return this.snapshot();
  }
  async admit(candidate, beforeSave) {
    return this.locked((value) => {
      const exact = value.records.find((r) => r.operation === candidate.operation);
      if (maintenance(candidate) || maintenance(exact)) {
        const retained = retainedMaintenance(value.records, candidate);
        if (retained) return { value: retained };
      }
      if (exact) return { value: exact };
      // A removed completed record must not be resurrected by a stale tab.
      if (candidate.saved) throw new Error("CONFLICT");
      const latest = value.records.findLast(
        (r) => r.type === candidate.type && r.fingerprint === candidate.fingerprint,
      );
      if (latest && (latest.operation !== candidate.basedOn || !terminal(latest)))
        return { value: latest };
      if (candidate.journalRevision !== value.revision) throw new Error("CONFLICT");
      if (value.records.length > ORDINARY_LIMIT) throw new Error("PAUSE_LIMIT");
      if (value.records.length === ORDINARY_LIMIT && !pause(candidate)) throw new Error("LIMIT");
      // Only a new request needs a live window. A concurrent tab may
      // already have saved and submitted the exact request.
      beforeSave?.();
      const { journalRevision, basedOn, freshDraft, ...record } = candidate;
      record.saved = true;
      value.records.push(record);
      return { write: true, value: record };
    });
  }
  async receipt(operation, receipt, requested = null) {
    if (receipt.operationId !== operation) throw new Error("INVALID");
    // Another tab can remove a terminal record or reuse its ID while a POST
    // or GET is outstanding. Check both the request in flight and the record
    // that would receive the response under the lock.
    if (requested) await this.checkCommandReceipt(requested, receipt);
    return this.locked(async (value) => {
      const old = value.records.find((r) => r.operation === operation);
      if (!old) return { value: receipt }; // A different tab removed a terminal record.
      if (requested && boundCommand(requested) !== boundCommand(old)) throw new Error("CONFLICT");
      await this.checkCommandReceipt(old, receipt);
      if (terminal(old)) return { value: old.receipt };
      old.receipt = receipt;
      return { write: true, value: receipt };
    });
  }
  async authorize(operation, accessDomains) {
    return this.locked((value) => {
      const old = value.records.find((r) => r.operation === operation);
      if (!old) throw new Error("CONFLICT");
      if (old.accessDomains) return {};
      old.accessDomains = accessDomains;
      return { write: true };
    });
  }
  async prepareResolution(operation, body) {
    return this.locked(async (value) => {
      const old = value.records.find((r) => r.operation === operation);
      if (!old) throw new Error("CONFLICT");
      await this.checkCommandTarget(old, body.targetRequestDigest);
      if (old.resolution) {
        if (old.resolution.body.targetRequestDigest !== body.targetRequestDigest)
          throw new Error("CONFLICT");
        return { value: old.resolution.body };
      }
      if (terminal(old)) throw new Error("CONFLICT");
      if (
        value.records.some(
          (r) =>
            r.operation === body.operationId || r.resolution?.body.operationId === body.operationId,
        )
      )
        throw new Error("CONFLICT");
      old.resolution = { body };
      return { write: true, value: body };
    });
  }
  async resolved(operation, receipt) {
    return this.locked(async (value) => {
      const old = value.records.find((r) => r.operation === operation);
      if (!old) return {};
      if (old.resolution?.body.operationId !== receipt.operationId || receipt.state !== "COMPLETE")
        throw new Error("INVALID");
      await this.checkCommandReceipt(old, receipt, old.resolution.body);
      if (old.resolution.receipt) return {};
      old.resolution.receipt = receipt;
      return { write: true };
    });
  }
  async remove(operation) {
    return this.locked((value) => {
      const old = value.records.find((r) => r.operation === operation);
      if (!old) return {};
      if (!terminal(old)) throw new Error("CONFLICT");
      value.records = value.records.filter((r) => r.operation !== operation);
      return { write: true };
    });
  }
}
