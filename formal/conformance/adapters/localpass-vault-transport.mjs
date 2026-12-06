/**
 * TLA+ trace adapters for LocalPassVault, LocalPassBackup, and LocalPassTransport
 * (FEAT-04, FEAT-05, FEAT-06).
 */

function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaBool(val) {
  return val ? "TRUE" : "FALSE";
}

function buildSpec({ model, moduleId, constants = [], invariants = ["TypeOK"], steps }) {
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

  const constantsBlock =
    constants.length > 0
      ? `CONSTANTS\n${constants.map((c) => `    ${c}`).join("\n")}\n`
      : "";

  const cfgContent = `INIT TraceInit
NEXT TraceNext
${constantsBlock}INVARIANTS
${invariants.map((inv) => `    ${inv}`).join("\n")}
`;

  return { tlaContent, cfgContent, stepDescriptions };
}

export const localPassVaultAdapter = {
  model: "LocalPassVault",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "Unlock":
          clauses.push(`Unlock(${tlaStr(params.keyTag ?? "k1")})`);
          break;
        case "Relock":
          clauses.push("Relock");
          break;
        case "TickClock":
          clauses.push("TickClock");
          break;
        case "ExpireSession":
          clauses.push("ExpireSession");
          break;
        case "KeystoreInvalidate":
          clauses.push(`KeystoreInvalidate(${tlaStr(params.reason ?? "biometric_changed")})`);
          break;
        case "BeginWrite":
          clauses.push(`BeginWrite(${tlaStr(params.valueTag ?? "v1")})`);
          break;
        case "CommitWrite":
          clauses.push("CommitWrite");
          break;
        case "AbortWrite":
          clauses.push("AbortWrite");
          break;
        case "UncertainWriteOutcome":
          clauses.push(`UncertainWriteOutcome(${tlaBool(Boolean(params.committed ?? false))})`);
          break;
        case "BeginRecovery":
          clauses.push(
            `BeginRecovery(${tlaStr(params.keyTag ?? "k2")}, ${tlaStr(params.valueTag ?? "v1")})`
          );
          break;
        case "CommitRecovery":
          clauses.push("CommitRecovery");
          break;
        case "AbortRecovery":
          clauses.push("AbortRecovery");
          break;
        default:
          throw new Error(`Unknown LocalPassVault action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: ['Values = {"v1", "v2"}', 'Keys = {"k1", "k2"}', "MaxClock = 3", "MaxGen = 3"],
      invariants: this.invariants,
      steps,
    });
  },
};

export const localPassBackupAdapter = {
  model: "LocalPassBackup",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "UnlockSession":
          clauses.push("UnlockSession");
          break;
        case "LockSession":
          clauses.push("LockSession");
          break;
        case "LaunchPicker":
          clauses.push("LaunchPicker");
          break;
        case "CompletePicker":
          clauses.push(
            `CompletePicker(${tlaStr(typeof params.lpbkAuth === "string" ? params.lpbkAuth : params.lpbkAuth === false ? "invalid_auth" : "valid")}, ${tlaStr(params.valueTag ?? "b1")})`
          );
          break;
        case "CommitRestore":
          clauses.push("CommitRestore");
          break;
        case "FailRestore":
          clauses.push("FailRestore");
          break;
        case "UncertainRestore":
          clauses.push(`UncertainRestore(${tlaBool(Boolean(params.committed ?? false))})`);
          break;
        default:
          throw new Error(`Unknown LocalPassBackup action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: ['BackupValues = {"b1", "b2"}', "MaxEpoch = 3", "MaxGen = 3"],
      invariants: this.invariants,
      steps,
    });
  },
};

export const localPassTransportAdapter = {
  model: "LocalPassTransport",
  invariants: ["TypeOK"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      switch (ev.action) {
        case "MdnsDiscover":
          clauses.push(`MdnsDiscover(${tlaStr(params.endpoint ?? "lan_local")})`);
          break;
        case "SelectEndpoint":
          clauses.push(`SelectEndpoint(${tlaStr(params.endpoint ?? "lan_local")})`);
          break;
        case "SendDemux":
          clauses.push(`SendDemux(${tlaStr(params.kind ?? "pairing")})`);
          break;
        case "AdmitFrame":
          clauses.push(`AdmitFrame(${tlaBool(Boolean(params.validLen ?? true))})`);
          break;
        case "BlePushChunk":
          clauses.push(
            `BlePushChunk(${tlaBool(Boolean(params.isStart ?? true))}, ${tlaBool(Boolean(params.isEnd ?? true))}, ${Number(params.seq ?? 0)}, ${tlaBool(Boolean(params.validHeader ?? true))})`
          );
          break;
        case "Disconnect":
          clauses.push("Disconnect");
          break;
        default:
          throw new Error(`Unknown LocalPassTransport action "${ev.action}".`);
      }
      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc: `${ev.action} (${ev.decision})` };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: [
        'Endpoints = {"lan_local", "lan_routable", "ble"}',
        'DemuxKinds = {"pairing", "session", "save"}',
        "MaxSeq = 2",
      ],
      invariants: this.invariants,
      steps,
    });
  },
};
