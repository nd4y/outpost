// Embedded via toString() before the application starts. No network fallback.
export function installReviewData(sample) {
  const { tenant, node, domain, actor, role, documentBase64, documentSHA256 } = sample;
  const tables = sample.layout === "tables";
  const scope = { tenant, node, domain };
  const root = `/api/v1/tenants/${tenant}`;
  const base = `${root}/nodes/${node}`;
  const selected = `${base}/domains/${domain}`;
  const start = Math.floor(Date.now() / 1000);
  const expiresUnix = start + (tables ? 1800 : 86400);
  const prefix = tables ? "3c2b71e96f50ad84" : "0";
  const id = (number) => number.toString(16).padStart(4, "0").padStart(64, prefix);
  const rows = (count, row) => Array.from({ length: count }, (_, i) => row(i));
  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const error = (code = "DENIED", status = 403) =>
    json({ format: "outpost-management-error-1", code }, status);
  const wait = (ms, signal) =>
    new Promise((resolve, reject) => {
      const abort = () => {
        clearTimeout(timer);
        reject(signal.reason);
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", abort);
        resolve();
      }, ms);
      signal?.addEventListener("abort", abort, { once: true });
    });

  // Only a failed report followed by a ready reply advances the synthetic upload.
  // Ordinary refreshes, retries and language changes keep the same observation.
  let offline = false;
  let current = { sequence: 2, observedUnix: start - 10, completedBytes: 8, digest: id(4) };

  function report(stale, observation) {
    // The generation and command timestamps do not move with the upload.
    const observedUnix = start - (stale ? 86400 : 10);
    const generations = rows(51, (i) => ({
      generation: id(100 + i),
      sequence: i + 1,
      createdUnix: observedUnix - 70 + i,
      target: node,
      status: "COMPLETE",
      verification: "CIPHERTEXT",
      verifiedUnix: observedUnix - 10,
      restoreVerifiedUnix: 0,
      logicalBytes: null,
      objects: 1,
      pinned: i === 50,
    }));
    return json({
      format: "outpost-management-report-view-2",
      ...scope,
      sequence: stale ? 1 : observation.sequence,
      configurationRevision: 1,
      observedUnix: stale ? observedUnix : observation.observedUnix,
      inventoryState: "OBSERVED",
      state: stale ? "STALE" : "CURRENT",
      documentDigest: stale ? id(3) : observation.digest,
      space: { state: "UNKNOWN" },
      generations,
      commands: generations.map(({ generation }, i) => ({
        operationId: id(200 + i),
        envelopeDigest: id(300 + i),
        generation,
        kind: "scrub",
        phase: "COMPLETE",
        attempts: 1,
        startedUnix: observedUnix - 2,
        finishedUnix: observedUnix,
        verifiedObjects: 1,
        totalObjects: 1,
        verification: "CIPHERTEXT",
        verifiedUnix: observedUnix,
        resultDigest: id(400 + i),
        nextAttemptMillis: 0,
      })),
      jobs: rows(61, (i) => ({
        operationId: id(500 + i),
        domain,
        generation: generations[i % generations.length].generation,
        kind: i === 0 ? "UPLOAD" : "PEER",
        phase: i === 0 && !stale ? "RUNNING" : "QUEUED",
        updatedUnix: i === 0 && !stale ? observation.observedUnix : observedUnix,
        completedBytes: i === 0 && !stale ? observation.completedBytes : null,
        totalBytes: i === 0 && !stale ? 32 : null,
      })),
    });
  }

  // Match the initial browser fixture before any of the pagination scenarios
  // add rows. The report is already older than the fixture's five-second limit.
  function tableReport() {
    const observedUnix = start - 20;
    const generation = id(100);
    const jobs = rows(61, (i) => ({
      operationId: id(500 + i),
      domain,
      generation,
      kind: i < 2 ? "UPLOAD" : "PEER",
      phase: i === 0 ? "COMPLETE" : "QUEUED",
      updatedUnix: observedUnix,
      completedBytes: null,
      totalBytes: null,
    }));
    return json({
      format: "outpost-management-report-view-6",
      ...scope,
      sequence: 1,
      configurationRevision: 2,
      observedUnix,
      state: "STALE",
      documentDigest: id(3),
      space: {
        state: "UNKNOWN",
        logicalBytes: null,
        physicalBytes: null,
        freeBytes: null,
        reservedBytes: null,
        observedUnix: 0,
      },
      generations: [
        {
          generation,
          sequence: 1,
          createdUnix: observedUnix - 60,
          status: "COMPLETE",
          target: node,
          verification: "CIPHERTEXT",
          verifiedUnix: observedUnix - 30,
          restoreVerifiedUnix: 0,
          logicalBytes: 4096,
          objects: 1,
          pinned: true,
        },
      ],
      jobs,
      externalState: "OBSERVED",
      // The app appends the third row for the unobserved, currently assigned target.
      externalCopies: [
        {
          operationId: jobs[0].operationId,
          generation,
          target: id(701),
          state: "OBSERVED_COMPLETE",
          verification: "cached-target-readback",
          verifiedUnix: observedUnix - 300,
          receiptDigest: id(703),
          audit: {
            state: "MISSING",
            observedUnix: observedUnix - 1,
            finishedUnix: observedUnix - 1,
            expiresUnix: observedUnix + 600,
          },
        },
        {
          operationId: jobs[1].operationId,
          generation,
          target: id(702),
          state: "UNCONFIRMED",
          verification: "NONE",
          verifiedUnix: 0,
        },
      ],
    });
  }

  window.fetch = async (path, { method = "GET", signal, body } = {}) => {
    signal?.throwIfAborted();
    if (role !== "owner" && role !== "viewer") return error();
    if (method === "POST") {
      if (
        tables ||
        role !== "owner" ||
        path !== `${base}/configuration/preview?include=declared-upload-volume` ||
        typeof body !== "string"
      )
        return error();
      let request;
      try {
        request = JSON.parse(body);
      } catch {
        return error("INVALID", 400);
      }
      if (
        !documentBase64 ||
        request?.document !== documentBase64 ||
        request.reason !== "POLICY_CHANGE" ||
        request.expectedRevision !== 1 ||
        typeof request.operationId !== "string" ||
        !/^[0-9a-f]{64}$/.test(request.operationId) ||
        Object.keys(request).length !== 4
      )
        return error();
      sample.previews = (sample.previews ?? 0) + 1;
      return json({
        format: "outpost-management-preview-with-upload-volume-1",
        preview: {
          format: "outpost-management-preview-1",
          node,
          currentRevision: 1,
          candidateRevision: 2,
          candidateDigest: documentSHA256,
          changedDomains: [],
          changes: [],
          capacityState: "UNKNOWN",
          estimatedBytes: null,
        },
        uploadVolumes: rows(51, (i) => ({
          operationId: id(600 + i),
          domain,
          generation: id(100 + i),
          target: id(700),
          uniqueParts: 1,
          uniquePartBytes: 65536 + i,
          catalogBytes: 372,
        })),
      });
    }
    if (method !== "GET" || body != null) return error();
    if (path === "/api/v1/session")
      return json({
        format: "outpost-management-session-1",
        actor,
        roles: [role],
        scopes: [{ tenant, domain }],
      });
    const nodes = `${root}/nodes?limit=32`;
    if (path === nodes || (!tables && path === `${nodes}&cursor=more-nodes`)) {
      const first = path === nodes;
      return json({
        format: "outpost-management-nodes-1",
        revision: 18,
        items: [
          {
            tenant,
            node: first ? node : node === id(1) ? id(2) : id(1),
            class: "trusted",
            domains: first ? [domain] : [],
            enrollmentRevision: 1,
            revoked: false,
            reportSequence: tables ? 1 : first ? current.sequence : 0,
            observedUnix: tables ? start - 20 : first ? current.observedUnix : 0,
            reportState: tables ? "STALE" : first ? "CURRENT" : "MISSING",
          },
        ],
        nextCursor: first && !tables ? "more-nodes" : undefined,
      });
    }
    if (path === `${selected}/policy`) {
      const source = node === id(7) ? id(8) : id(7);
      const target = id(700);
      const kinds = tables
        ? ["maintenance", "pause", "restore", "resume", "retry", "scrub"]
        : ["pause", "restore", "resume"];
      const members = tables ? [node, source].sort() : [node];
      const ingress = {
        node: source,
        profile: id(9),
        ingress: node,
        revision: 2,
        state: "ACTIVE",
        expiresUnix,
      };
      return json({
        format: "outpost-management-domain-policy-1",
        ...scope,
        repository: id(5),
        writerEpoch: 1,
        configurationRevision: tables ? 2 : 1,
        configurationDigest: id(6),
        configurationState: "ACTIVE",
        expiresUnix,
        offlineUntilUnix: expiresUnix,
        transferState: "ACTIVE",
        placement: {
          domain,
          holders: [node],
          allowedClasses: tables ? ["trusted", "external"] : ["trusted"],
          transit: tables ? [source] : [],
          targets: tables ? [target] : [],
          edges: tables ? [{ from: source, to: node, mode: "push" }] : [],
          cloudEdges: tables ? [{ node, target }] : [],
        },
        nodes: members.map((member) => ({ id: member, class: "trusted" })),
        sources: tables ? [ingress] : [],
        targets: tables ? [{ id: target, kind: "webdav", maxObjectBytes: 65536 }] : [],
        capabilities:
          role === "owner" ? [{ kinds, expiresUnix, authority: btoa("review-only") }] : [],
      });
    }
    if (path === `${selected}/report`) {
      if (tables) return tableReport();
      const mode = sample.mode;
      if (offline && mode === "ready")
        current = { sequence: 3, observedUnix: start - 9, completedBytes: 16, digest: id(10) };
      offline = mode === "offline";
      if (offline) throw new TypeError("Offline");
      if (mode === "forbidden") return error();
      if (mode === "empty") return error("UNAVAILABLE", 404);
      if (mode === "invalid") return json({ format: "invalid" });
      const observation = current;
      if (mode === "delayed") await wait(2000, signal);
      if (mode === "ready" || mode === "delayed" || mode === "stale")
        return report(mode === "stale", observation);
      return error();
    }
    const audit = `${root}/audit?limit=50`;
    if (path === audit || path === `${audit}&cursor=more-audit`) {
      if (tables || role !== "owner") return error();
      const first = path === audit;
      const sequence = first ? 17 : 18;
      const empty = !first && sample.auditEmpty;
      if (!first) await wait(3000, signal);
      const entry = {
        sequence,
        actor,
        tenant,
        domain,
        operationId: id(800 + sequence),
        requestDigest: id(900 + sequence),
        action: "COMMAND_PAUSE",
        reason: "OPERATOR_REQUEST",
        observedUnix: start - 100 + sequence,
        state: "ADMITTED",
      };
      return json({
        format: "outpost-management-audit-1",
        revision: 18,
        items: empty ? [] : [entry],
        nextCursor: first ? "more-audit" : undefined,
      });
    }
    return error();
  };
}
