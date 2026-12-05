/**
 * TLA+ trace adapters for LocalPassPairing (FEAT-01) and LocalPassAndroidAutofill (FEAT-07).
 */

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
INVARIANTS
${invariants.map((inv) => `    ${inv}`).join("\n")}
`;

  return { tlaContent, cfgContent, stepDescriptions };
}

export const localPassPairingAdapter = {
  model: "LocalPassPairing",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "TickClock":
          clauses.push("TickClock");
          break;
        case "StartQrPairing":
          clauses.push(`StartQrPairing(${tlaBool(Boolean(params.tokenValid ?? true))})`);
          break;
        case "PhoneConnectAndRequest":
          clauses.push(`PhoneConnectAndRequest(${tlaBool(Boolean(params.keyConflict ?? false))})`);
          break;
        case "PcDecideSas":
          clauses.push(`PcDecideSas(${tlaStr(params.sasDecision ?? "confirm")})`);
          break;
        case "PhoneDecideSas":
          clauses.push(`PhoneDecideSas(${tlaStr(params.sasDecision ?? "confirm")})`);
          break;
        case "RejectPairing":
          clauses.push("RejectPairing");
          break;
        case "PcCommitTrust":
          clauses.push("PcCommitTrust");
          break;
        case "PhoneCommitTrust":
          clauses.push("PhoneCommitTrust");
          break;
        case "InterruptDuringCommit":
          clauses.push("InterruptDuringCommit");
          break;
        case "PcRollbackHalfTrust":
          clauses.push("PcRollbackHalfTrust");
          break;
        case "ExpireSession":
          clauses.push("ExpireSession");
          break;
        case "AttemptFillSession":
          clauses.push("AttemptFillSession");
          break;
        case "PcUnpair":
          clauses.push("PcUnpair");
          break;
        case "PhoneUnpair":
          clauses.push("PhoneUnpair");
          break;
        case "IdleTerminalStutter":
          clauses.push("IdleTerminalStutter");
          break;
        default:
          throw new Error(`Unknown LocalPassPairing action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({ model: this.model, moduleId, invariants: this.invariants, steps });
  },
};

export const localPassAndroidAutofillAdapter = {
  model: "LocalPassAndroidAutofill",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "TickClock":
          clauses.push("TickClock");
          break;
        case "ChangeTargetApp":
          clauses.push(`ChangeTargetApp(${tlaStr(ids.appId ?? "app1")})`);
          break;
        case "ChangeTargetCert":
          clauses.push(`ChangeTargetCert(${tlaStr(params.cert ?? "cert1")})`);
          break;
        case "ChangeTargetFields":
          clauses.push(`ChangeTargetFields(${tlaStr(ids.targetId ?? "fields1")})`);
          break;
        case "RotateWrapEpoch":
          clauses.push("RotateWrapEpoch");
          break;
        case "ReceiveFillRequest":
          clauses.push(
            `ReceiveFillRequest(${tlaStr(ids.appId ?? "app1")}, ${tlaStr(params.cert ?? "cert1")}, ${tlaStr(ids.targetId ?? "fields1")})`
          );
          break;
        case "LaunchFillActivity":
          clauses.push("LaunchFillActivity");
          break;
        case "BiometricApprove":
          clauses.push("BiometricApprove");
          break;
        case "BiometricCancelOrError":
          clauses.push("BiometricCancelOrError");
          break;
        case "DeliverCredential":
          clauses.push("DeliverCredential");
          break;
        case "ExpireRequest":
          clauses.push("ExpireRequest");
          break;
        case "TerminalStutter":
          clauses.push("TerminalStutter");
          break;
        default:
          throw new Error(`Unknown LocalPassAndroidAutofill action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({ model: this.model, moduleId, invariants: this.invariants, steps });
  },
};
