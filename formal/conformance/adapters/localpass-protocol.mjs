/**
 * TLA+ trace adapter for formal/LocalPassProtocol.tla.
 */

function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaSet(items) {
  return `{${items.map(tlaStr).join(", ")}}`;
}

export function toNumericId(raw, fallback = 1) {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 1) return raw;
  if (typeof raw === "string") {
    const direct = /^\d+$/.exec(raw.trim());
    if (direct) return Math.max(1, Number(direct[0]));
    const suffix = /(\d+)$/.exec(raw.trim());
    if (suffix) return Math.max(1, Number(suffix[1]));
  }
  return fallback;
}

function toTlaOrigin(raw, fallback = "https://bank.example") {
  if (!raw) return fallback;
  if (raw === "origin-bank" || raw === "bank.example") return "https://bank.example";
  if (raw === "origin-phish" || raw === "phish.example") return "https://phish.example";
  if (raw.startsWith("https://") || raw.startsWith("http://")) return raw;
  return `https://${raw}.example`;
}

function collectConstants(trace) {
  const init = trace.initialState ?? {};
  const origins = new Set(init.origins ?? ["https://bank.example", "https://phish.example"]);
  const vaultOrigins = new Set(init.vaultOrigins ?? ["https://bank.example"]);
  const pairedClients = new Set(init.pairedClients ?? ["pc1"]);
  const allClients = new Set(init.allClients ?? ["pc1", "pc2", "attacker"]);
  const newTrustedClient = init.newTrustedClient ?? "pc2";
  let maxRequestId = Number.isInteger(init.maxRequestId) ? init.maxRequestId : 2;

  for (const ev of trace.events) {
    if (ev.ids?.originId) origins.add(toTlaOrigin(ev.ids.originId));
    if (ev.ids?.targetId) origins.add(toTlaOrigin(ev.ids.targetId));
    if (ev.ids?.frameId) origins.add(toTlaOrigin(ev.ids.frameId));
    if (ev.ids?.peerId) allClients.add(ev.ids.peerId);
    if (ev.ids?.reqId) {
      maxRequestId = Math.max(maxRequestId, toNumericId(ev.ids.reqId, 1));
    }
  }
  for (const vo of vaultOrigins) origins.add(vo);
  for (const pc of pairedClients) allClients.add(pc);
  allClients.add(newTrustedClient);

  return {
    origins: Array.from(origins),
    vaultOrigins: Array.from(vaultOrigins),
    pairedClients: Array.from(pairedClients),
    allClients: Array.from(allClients),
    newTrustedClient,
    maxRequestId,
  };
}

function mapEvent(ev) {
  const ids = ev.ids ?? {};
  const params = ev.params ?? {};
  const expected = ev.expectedState ?? {};
  const clauses = [];
  let desc = `${ev.action} (${ev.decision})`;

  const extraAssertions = () => {
    const out = [];
    if (typeof expected.vaultLocked === "boolean") {
      out.push(`phoneVaultLocked' = ${expected.vaultLocked ? "TRUE" : "FALSE"}`);
    }
    if (typeof expected.deliveredCount === "number") {
      out.push(`Len(deliveredCreds') = ${expected.deliveredCount}`);
    }
    if (expected.pendingReq === "none") {
      out.push(`pendingReq' = NoRequest`);
    }
    return out;
  };

  switch (ev.action) {
    case "SendFillRequest": {
      const client = ids.peerId ?? "pc1";
      const reqId = toNumericId(ids.reqId, 1);
      const origin = toTlaOrigin(ids.originId, "https://bank.example");
      const topOrigin = toTlaOrigin(ids.targetId ?? ids.frameId, origin);
      clauses.push(
        `SendFillRequest(${tlaStr(client)}, ${reqId}, ${tlaStr(origin)}, ${tlaStr(topOrigin)})`
      );
      if (ev.decision === "allow" || ev.decision === "accept") {
        clauses.push(`pendingReq' /= NoRequest`);
        clauses.push(`pendingReq'.reqId = ${reqId}`);
        desc = `SendFillRequest(${client}, req=${reqId}, ${origin}, top=${topOrigin}) must be admitted to pendingReq`;
      } else {
        clauses.push(`pendingReq' = pendingReq`);
        desc = `SendFillRequest(${client}, req=${reqId}, ${origin}, top=${topOrigin}) must be rejected without setting pendingReq`;
      }
      break;
    }

    case "AttackerReplay": {
      clauses.push("AttackerReplay");
      if (ev.decision === "allow" || ev.decision === "accept") {
        clauses.push("pendingReq' /= NoRequest");
        desc = "AttackerReplay claimed allow, but ReplayGuard must reject replayed reqId";
      } else {
        clauses.push("pendingReq' = pendingReq");
        desc = "AttackerReplay must be rejected by ReplayGuard";
      }
      break;
    }

    case "DenyConcurrentFill": {
      const client = ids.peerId ?? "pc1";
      const reqId = toNumericId(ids.reqId, 2);
      const origin = toTlaOrigin(ids.originId, "https://bank.example");
      const topOrigin = toTlaOrigin(ids.targetId ?? ids.frameId, origin);
      clauses.push(
        `DenyConcurrentFill(${tlaStr(client)}, ${reqId}, ${tlaStr(origin)}, ${tlaStr(topOrigin)})`
      );
      clauses.push("pendingReq' = pendingReq");
      desc = "Concurrent fill request must be denied while pendingReq is active";
      break;
    }

    case "PhoneDeny": {
      clauses.push("PhoneDeny");
      clauses.push("pendingReq' = NoRequest");
      clauses.push("Len(deliveredCreds') = Len(deliveredCreds)");
      desc = "PhoneDeny must clear pendingReq without delivering credentials";
      break;
    }

    case "PhoneBiometricApprove": {
      if (params.biometricApproved === false) {
        clauses.push("FALSE");
        desc = "Credential release requires biometricApproved = TRUE (NoSecretWithoutBiometricApproval)";
        break;
      }
      if (ids.originId && ids.targetId && ids.originId !== ids.targetId) {
        clauses.push("FALSE");
        desc = "Cannot deliver credentials after target/origin mismatch";
        break;
      }
      clauses.push("PhoneBiometricApprove");
      if (ev.decision === "allow" || ev.decision === "complete" || ev.decision === "accept") {
        clauses.push("Len(deliveredCreds') = Len(deliveredCreds) + 1");
        clauses.push("pendingReq' = NoRequest");
        if (typeof params.ttlMs === "number") {
          clauses.push(`deliveredCreds'[Len(deliveredCreds')].ttlMs = ${params.ttlMs}`);
        }
        desc = "PhoneBiometricApprove must deliver bound credential with ttlMs <= 5000 and clear pendingReq";
      } else {
        clauses.push("Len(deliveredCreds') = Len(deliveredCreds)");
        clauses.push("pendingReq' = NoRequest");
        desc = "PhoneBiometricApprove for non-vault origin must not deliver credentials";
      }
      break;
    }

    case "PairStart": {
      const client = ids.peerId ?? "pc2";
      clauses.push(`PairStart(${tlaStr(client)})`);
      clauses.push(`sas'.candidate = ${tlaStr(client)}`);
      desc = `PairStart(${client}) must initialize SAS ceremony`;
      break;
    }

    case "PairDecision": {
      const side = params.side ?? "pc";
      const sasDecision = params.sasDecision ?? (ev.decision === "reject" ? "reject" : "confirm");
      clauses.push(`PairDecision(${tlaStr(side)}, ${tlaStr(sasDecision)})`);
      clauses.push(`sas'[${tlaStr(side)}] = ${tlaStr(sasDecision)}`);
      desc = `PairDecision(${side}, ${sasDecision}) must record SAS decision`;
      break;
    }

    case "PairCommit": {
      clauses.push("PairCommit");
      desc = "PairCommit requires both pc and phone SAS confirmation";
      break;
    }

    case "PairAbort": {
      clauses.push("PairAbort");
      clauses.push(`sas'.candidate = "none"`);
      desc = "PairAbort must reset SAS ceremony without pairing candidate";
      break;
    }

    default:
      throw new Error(`Unknown LocalPassProtocol action "${ev.action}".`);
  }

  clauses.push(...extraAssertions());
  return { clauses, desc };
}

export const localPassProtocolAdapter = {
  model: "LocalPassProtocol",
  invariants: [
    "TypeOK",
    "ZeroPcDiskPersistence",
    "NoSecretWithoutBiometricApproval",
    "NoPhishingOrCrossOriginRelease",
    "NoUnpairedPendingRequest",
    "NoUnconfirmedPairing",
    "ApprovalRemainsBound",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const c = collectConstants(trace);
    const steps = [];
    const stepDescriptions = [];

    trace.events.forEach((ev, idx) => {
      const { clauses, desc } = mapEvent(ev);
      stepDescriptions.push(desc);
      const body = [
        `traceIdx = ${idx}`,
        ...clauses,
        `traceIdx' = ${idx + 1}`,
      ]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      steps.push(`Step_${idx} ==\n${body}`);
    });

    const n = trace.events.length;
    const nextCases = trace.events.map((_, idx) => `    \\/ Step_${idx}`).join("\n");

    const tlaContent = `---- MODULE ${moduleId} ----
EXTENDS LocalPassProtocol, Naturals, Sequences

VARIABLE traceIdx
traceVars == <<vars, traceIdx>>

TraceInit ==
    /\\ Init
    /\\ traceIdx = 0

${steps.join("\n\n")}

TraceDone ==
    /\\ traceIdx = ${n}
    /\\ UNCHANGED traceVars

TraceNext ==
${nextCases}
    \\/ TraceDone

====
`;

    const cfgContent = `INIT TraceInit
NEXT TraceNext
CONSTANTS
    Origins = ${tlaSet(c.origins)}
    VaultOrigins = ${tlaSet(c.vaultOrigins)}
    PairedClients = ${tlaSet(c.pairedClients)}
    AllClients = ${tlaSet(c.allClients)}
    NewTrustedClient = ${tlaStr(c.newTrustedClient)}
    MaxRequestId = ${c.maxRequestId}
INVARIANTS
${this.invariants.map((inv) => `    ${inv}`).join("\n")}
`;

    return { tlaContent, cfgContent, stepDescriptions };
  },
};
