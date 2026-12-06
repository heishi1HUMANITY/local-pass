import { toNumericId } from "./localpass-protocol.mjs";

function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaBool(val) {
  return val ? "TRUE" : "FALSE";
}

function isPositiveDecision(decision) {
  return (
    decision === "allow" ||
    decision === "accept" ||
    decision === "approve" ||
    decision === "complete"
  );
}

function buildSpec({ model, moduleId, invariants, initClauses = ["Init"], steps }) {
  const n = steps.length;
  const stepBlocks = steps.map((s) => s.block);
  const stepDescriptions = steps.map((s) => s.desc);
  const nextCases = steps.map((_, idx) => `    \\/ Step_${idx}`).join("\n");

  const tlaContent = `---- MODULE ${moduleId} ----
EXTENDS ${model}, Naturals, Sequences

VARIABLE traceIdx
traceVars == <<vars, traceIdx>>

TraceInit ==
${initClauses.map((c) => `    /\\ ${c}`).join("\n")}
    /\\ traceIdx = 0

${stepBlocks.join("\n\n")}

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
CONSTANT Fault = "none"
INVARIANTS
${invariants.map((inv) => `    ${inv}`).join("\n")}
`;

  return { tlaContent, cfgContent, stepDescriptions };
}

const AUTOFILL_ORIGIN_MAP = {
  "origin-bank": "https://bank.example",
  "bank.example": "https://bank.example",
  "origin-other": "https://other.example",
  "origin-phish": "https://other.example",
  "other.example": "https://other.example",
};

function toAutofillOrigin(raw, fallback = "https://bank.example") {
  if (!raw) return fallback;
  if (AUTOFILL_ORIGIN_MAP[raw]) return AUTOFILL_ORIGIN_MAP[raw];
  if (raw.startsWith("https://") || raw.startsWith("http://")) return raw;
  return `https://${raw}.example`;
}

export const localPassAutofillAdapter = {
  model: "LocalPassAutofill",
  invariants: [
    "TypeOK",
    "ZeroPcDiskPersistence",
    "BoundDeliveryOnly",
    "NoLateResultAccepted",
    "TransientSecretCleared",
    "ActiveRequestBinding",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "StartFillRequest": {
          const reqId = toNumericId(ids.reqId, 1);
          const origin = toAutofillOrigin(ids.originId, "https://bank.example");
          const kind = params.credentialKind ?? "login";
          clauses.push(`StartFillRequest(${reqId}, ${tlaStr(origin)}, ${tlaStr(kind)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`req'.phase = "requested"`);
            clauses.push(`activeReqId' = ${reqId}`);
            desc = `StartFillRequest(${reqId}, ${origin}, ${kind}) must transition to requested`;
          } else {
            clauses.push("FALSE");
            desc = `StartFillRequest(${reqId}) cannot succeed with negative decision "${ev.decision}"`;
          }
          break;
        }
        case "PhoneApprove": {
          const account = ids.accountId ?? "acc1";
          clauses.push(`PhoneApprove(${tlaStr(account)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`phonePending'.status = "APPROVED"`);
            desc = `PhoneApprove(${account}) must record APPROVED status`;
          } else {
            clauses.push("FALSE");
            desc = `PhoneApprove(${account}) cannot claim negative decision "${ev.decision}"`;
          }
          break;
        }
        case "PhoneDeny":
          clauses.push("PhoneDeny");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `PhoneDeny cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`phonePending'.status = "DENIED"`);
            desc = "PhoneDeny must record DENIED status";
          }
          break;
        case "PhoneNotFound":
          clauses.push("PhoneNotFound");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `PhoneNotFound cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`phonePending'.status = "NOT_FOUND"`);
            desc = "PhoneNotFound must record NOT_FOUND status";
          }
          break;
        case "PhoneExpire":
          clauses.push("PhoneExpire");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `PhoneExpire cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`phonePending'.status = "EXPIRED"`);
            desc = "PhoneExpire must record EXPIRED status";
          }
          break;
        case "CancelRequest":
          clauses.push("CancelRequest");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `CancelRequest cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`req'.phase = "cancelled"`);
            clauses.push("activeReqId' = 0");
            desc = "CancelRequest must transition to cancelled and clear activeReqId";
          }
          break;
        case "ExpireRequest":
          clauses.push("ExpireRequest");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `ExpireRequest cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`req'.phase = "timedOut"`);
            clauses.push("activeReqId' = 0");
            desc = "ExpireRequest must transition to timedOut and clear activeReqId";
          }
          break;
        case "ReceivePhoneResponse":
          clauses.push("ReceivePhoneResponse");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`req'.phase = "received"`);
            clauses.push("pcResponse' /= NoResponse");
            desc = "ReceivePhoneResponse with allow/accept must accept a timely APPROVED response";
          } else {
            clauses.push(`req'.phase /= "received"`);
            clauses.push("pcResponse' = NoResponse");
            desc = "ReceivePhoneResponse with reject/deny must discard late/stale or non-approved response";
          }
          break;
        case "ChangeTab":
          clauses.push(`ChangeTab(${tlaStr(ids.targetId ?? "tab2")})`);
          desc = `ChangeTab(${ids.targetId ?? "tab2"}) updates active browser tab`;
          break;
        case "ChangeOrigin":
          clauses.push(`ChangeOrigin(${tlaStr(toAutofillOrigin(ids.originId, "https://other.example"))})`);
          desc = `ChangeOrigin updates active browser origin`;
          break;
        case "ChangeFrame":
          clauses.push(`ChangeFrame(${tlaStr(ids.frameId ?? "frame1")})`);
          desc = `ChangeFrame(${ids.frameId ?? "frame1"}) updates active browser frame`;
          break;
        case "ChangeField":
          clauses.push(`ChangeField(${tlaStr(params.field ?? "field2")})`);
          desc = `ChangeField(${params.field ?? "field2"}) updates active browser field`;
          break;
        case "DeliverCredential":
          clauses.push("DeliverCredential");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`req'.phase = "delivered"`);
            clauses.push("Len(deliveries') = Len(deliveries) + 1");
            clauses.push("pcResponse' = NoResponse");
            desc = "DeliverCredential must deliver bound credential within TTL and clear pcResponse";
          } else {
            clauses.push("FALSE");
            desc = `DeliverCredential cannot claim negative decision "${ev.decision}" (use DiscardCredential)`;
          }
          break;
        case "DiscardCredential":
          clauses.push("DiscardCredential");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `DiscardCredential cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`req'.phase = "discarded"`);
            clauses.push("pcResponse' = NoResponse");
            desc = "DiscardCredential must transition to discarded and clear pcResponse";
          }
          break;
        case "Tick":
          clauses.push("Tick");
          desc = "Tick advances logical clock";
          break;
        default:
          throw new Error(`Unknown LocalPassAutofill action "${ev.action}".`);
      }

      if (typeof expected.phase === "string") {
        clauses.push(`req'.phase = ${tlaStr(expected.phase)}`);
      }
      if (typeof expected.activeReqId === "number") {
        clauses.push(`activeReqId' = ${expected.activeReqId}`);
      }
      if (typeof expected.deliveredCount === "number") {
        clauses.push(`Len(deliveries') = ${expected.deliveredCount}`);
      }
      if (typeof expected.now === "number") {
        clauses.push(`now' = ${expected.now}`);
      }
      if (typeof expected.phonePendingStatus === "string") {
        clauses.push(`phonePending'.status = ${tlaStr(expected.phonePendingStatus)}`);
      }
      if (typeof expected.hasPcResponse === "boolean") {
        clauses.push(`pcResponse' ${expected.hasPcResponse ? "/=" : "="} NoResponse`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });
    return buildSpec({ model: this.model, moduleId, invariants: this.invariants, steps });
  },
};

const ORIGIN_REPLAY_ORIGIN_MAP = {
  "origin-bank": "https://bank.example",
  "bank.example": "https://bank.example",
  "origin-app-bank": "https://app.bank.example",
  "app.bank.example": "https://app.bank.example",
  "origin-other": "https://evilbank.example",
  "origin-phish": "https://evilbank.example",
  "origin-evil": "https://evilbank.example",
  "evilbank.example": "https://evilbank.example",
  "origin-bank-8443": "https://bank.example:8443",
  "origin-idn": "https://xn--bcher-kva.example",
  "origin-localhost": "http://localhost",
  "origin-http": "http://bank.example",
  "origin-lan": "http://lan-ip",
  "origin-invalid": "untrusted",
  "origin-untrusted": "untrusted",
  untrusted: "untrusted",
};

function toTlaOrigin(raw, fallback = "https://bank.example") {
  if (!raw) return fallback;
  if (ORIGIN_REPLAY_ORIGIN_MAP[raw]) return ORIGIN_REPLAY_ORIGIN_MAP[raw];
  if (raw.startsWith("https://") || raw.startsWith("http://")) return raw;
  return `https://${raw}.example`;
}

function toTlaPeer(raw, fallback = "paired1") {
  if (!raw) return fallback;
  if (raw === "pc1" || raw === "paired1") return "paired1";
  if (raw === "attacker" || raw === "unpaired") return "unpaired";
  return raw;
}

export const localPassOriginReplayAdapter = {
  model: "LocalPassOriginReplay",
  invariants: [
    "TypeOK",
    "PairedAndNoiseRequiredForPending",
    "OriginPolicyEnforcedBeforePending",
    "ReplayGuardRecordedForPending",
    "PunycodeAlwaysFlagged",
    "ReleaseRequiresFullAdmissionAndBiometric",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const hasAllowedLocalhost = trace.events.some((ev) => {
      if (ev.action !== "AdmitRequest" || !isPositiveDecision(ev.decision)) return false;
      const origin = toTlaOrigin(ev.ids?.originId, "https://bank.example");
      return origin === "http://localhost";
    });
    const allowDevLocalhost =
      typeof trace.initialState?.allowDevLocalhost === "boolean"
        ? trace.initialState.allowDevLocalhost
        : hasAllowedLocalhost;

    const initClauses = ["Init", `allowDevLocalhost = ${tlaBool(allowDevLocalhost)}`];

    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "AdmitRequest": {
          const peer = toTlaPeer(ids.peerId, "paired1");
          const noiseAuth = Boolean(params.noiseAuth ?? true);
          const reqId = toNumericId(ids.reqId, 1);
          const origin = toTlaOrigin(ids.originId, "https://bank.example");
          const topOrigin = toTlaOrigin(ids.targetId ?? ids.frameId, origin);
          clauses.push(
            `AdmitRequest(${tlaStr(peer)}, ${tlaBool(noiseAuth)}, ${reqId}, ${ev.logicalTime}, ${tlaStr(origin)}, ${tlaStr(topOrigin)})`
          );
          if (isPositiveDecision(ev.decision)) {
            clauses.push("pendingSlot' /= NoPending");
            clauses.push(`pendingSlot'.reqId = ${reqId}`);
            clauses.push(`outcomes'[Len(outcomes')].result = "ADMITTED"`);
            desc = `AdmitRequest(${peer}, req=${reqId}, ${origin}, top=${topOrigin}) must be admitted to pendingSlot`;
          } else {
            clauses.push("pendingSlot' = pendingSlot");
            clauses.push(`outcomes'[Len(outcomes')].result /= "ADMITTED"`);
            desc = `AdmitRequest(${peer}, req=${reqId}, ${origin}, top=${topOrigin}) must be rejected without mutating pendingSlot`;
          }
          break;
        }
        case "BiometricApprove": {
          const entryOrigin = toTlaOrigin(params.entryOrigin ?? ids.originId, "https://bank.example");
          const allowSubdomains = Boolean(params.allowSubdomains ?? false);
          clauses.push(`BiometricApprove(${tlaStr(entryOrigin)}, ${tlaBool(allowSubdomains)})`);
          clauses.push("pendingSlot' = NoPending");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("Len(releasedCreds') = Len(releasedCreds) + 1");
            desc = `BiometricApprove(${entryOrigin}, sub=${allowSubdomains}) must release credential and clear pendingSlot`;
          } else {
            clauses.push("Len(releasedCreds') = Len(releasedCreds)");
            desc = `BiometricApprove(${entryOrigin}, sub=${allowSubdomains}) must not release credential on policy mismatch`;
          }
          break;
        }
        case "BiometricDeny":
          clauses.push("BiometricDeny");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `BiometricDeny cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push("pendingSlot' = NoPending");
            clauses.push("Len(releasedCreds') = Len(releasedCreds)");
            desc = "BiometricDeny must clear pendingSlot without releasing credentials";
          }
          break;
        case "ExpirePending":
          clauses.push("ExpirePending");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `ExpirePending cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push("pendingSlot' = NoPending");
            desc = "ExpirePending must clear expired pendingSlot";
          }
          break;
        case "Tick":
          clauses.push("Tick");
          desc = "Tick advances logical clock and prunes replayCache";
          break;
        default:
          throw new Error(`Unknown LocalPassOriginReplay action "${ev.action}".`);
      }

      if (typeof expected.pending === "boolean") {
        clauses.push(`pendingSlot' ${expected.pending ? "/=" : "="} NoPending`);
      }
      if (typeof expected.releasedCount === "number") {
        clauses.push(`Len(releasedCreds') = ${expected.releasedCount}`);
      }
      if (typeof expected.lastOutcome === "string") {
        clauses.push(`outcomes'[Len(outcomes')].result = ${tlaStr(expected.lastOutcome)}`);
      }
      if (typeof expected.idnWarning === "boolean") {
        clauses.push(`pendingSlot'.idnWarning = ${tlaBool(expected.idnWarning)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      invariants: this.invariants,
      initClauses,
      steps,
    });
  },
};
