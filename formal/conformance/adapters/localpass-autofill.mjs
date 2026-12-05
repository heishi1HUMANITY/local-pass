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
            `StartFillRequest(${toNumericId(ids.reqId, 1)}, ${tlaStr(ids.originId ?? "origin-bank")}, ${tlaStr(params.credentialKind ?? "login")})`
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
          clauses.push(`ChangeOrigin(${tlaStr(ids.originId ?? "origin-phish")})`);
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

export const localPassOriginReplayAdapter = {
  model: "LocalPassOriginReplay",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "AdmitRequest":
          clauses.push(
            `AdmitRequest(${tlaStr(ids.peerId ?? "pc1")}, ${tlaBool(Boolean(params.noiseAuth ?? true))}, ${toNumericId(ids.reqId, 1)}, ${ev.logicalTime}, ${tlaStr(ids.originId ?? "origin-bank")}, ${tlaStr(ids.targetId ?? ids.originId ?? "origin-bank")})`
          );
          break;
        case "BiometricApprove":
          clauses.push(
            `BiometricApprove(${tlaStr(params.entryOrigin ?? ids.originId ?? "origin-bank")}, ${tlaBool(Boolean(params.allowSubdomains ?? false))})`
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
