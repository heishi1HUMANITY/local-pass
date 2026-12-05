import { toNumericId } from "./localpass-protocol.mjs";

function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaBool(val) {
  return val ? "TRUE" : "FALSE";
}

function buildSpec({ model, moduleId, invariants = ["TypeOK"], steps }) {
  const n = steps.length;
  const stepBlocks = steps.map((s) => s.block);
  const stepDescriptions = steps.map((s) => s.desc);
  const nextCases = steps.map((_, idx) => `    \\/ Step_${idx}`).join("\n");

  const tlaContent = `---- MODULE ${moduleId} ----
EXTENDS ${model}, Naturals, Sequences

VARIABLE traceIdx
traceVars == <<vars, traceIdx>>

TraceInit ==
    /\\ Init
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
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "StartFillRequest":
          clauses.push(
            `StartFillRequest(${toNumericId(ids.reqId, 1)}, ${tlaStr(toAutofillOrigin(ids.originId, "https://bank.example"))}, ${tlaStr(params.credentialKind ?? "login")})`
          );
          break;
        case "PhoneApprove":
          clauses.push(`PhoneApprove(${tlaStr(ids.accountId ?? "acct1")})`);
          break;
        case "PhoneDeny":
          clauses.push("PhoneDeny");
          break;
        case "PhoneNotFound":
          clauses.push("PhoneNotFound");
          break;
        case "PhoneExpire":
          clauses.push("PhoneExpire");
          break;
        case "CancelRequest":
          clauses.push("CancelRequest");
          break;
        case "ExpireRequest":
          clauses.push("ExpireRequest");
          break;
        case "ReceivePhoneResponse":
          clauses.push("ReceivePhoneResponse");
          break;
        case "ChangeTab":
          clauses.push(`ChangeTab(${tlaStr(ids.targetId ?? "tab2")})`);
          break;
        case "ChangeOrigin":
          clauses.push(`ChangeOrigin(${tlaStr(toAutofillOrigin(ids.originId, "https://other.example"))})`);
          break;
        case "ChangeFrame":
          clauses.push(`ChangeFrame(${tlaStr(ids.frameId ?? "frame2")})`);
          break;
        case "ChangeField":
          clauses.push(`ChangeField(${tlaStr(params.field ?? "field2")})`);
          break;
        case "DeliverCredential":
          clauses.push("DeliverCredential");
          break;
        case "DiscardCredential":
          clauses.push("DiscardCredential");
          break;
        case "Tick":
          clauses.push("Tick");
          break;
        default:
          throw new Error(`Unknown LocalPassAutofill action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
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
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "AdmitRequest": {
          const origin = toTlaOrigin(ids.originId, "https://bank.example");
          const topOrigin = toTlaOrigin(ids.targetId ?? ids.frameId, origin);
          clauses.push(
            `AdmitRequest(${tlaStr(toTlaPeer(ids.peerId, "paired1"))}, ${tlaBool(Boolean(params.noiseAuth ?? true))}, ${toNumericId(ids.reqId, 1)}, ${ev.logicalTime}, ${tlaStr(origin)}, ${tlaStr(topOrigin)})`
          );
          break;
        }
        case "BiometricApprove":
          clauses.push(
            `BiometricApprove(${tlaStr(toTlaOrigin(params.entryOrigin ?? ids.originId, "https://bank.example"))}, ${tlaBool(Boolean(params.allowSubdomains ?? false))})`
          );
          break;
        case "BiometricDeny":
          clauses.push("BiometricDeny");
          break;
        case "ExpirePending":
          clauses.push("ExpirePending");
          break;
        case "Tick":
          clauses.push("Tick");
          break;
        default:
          throw new Error(`Unknown LocalPassOriginReplay action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({ model: this.model, moduleId, invariants: this.invariants, steps });
  },
};
