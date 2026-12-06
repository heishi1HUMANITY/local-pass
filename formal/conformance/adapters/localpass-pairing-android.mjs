/**
 * TLA+ trace adapters for LocalPassPairing (FEAT-01) and LocalPassAndroidAutofill (FEAT-07).
 */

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

function toAppId(raw, fallback = "appA") {
  if (!raw) return fallback;
  if (raw === "app1" || raw === "app-a") return "appA";
  if (raw === "app2" || raw === "app-b") return "appB";
  return raw;
}

function buildSpec({ model, moduleId, constants = [], invariants, steps }) {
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

export const localPassPairingAdapter = {
  model: "LocalPassPairing",
  invariants: [
    "TypeOK",
    "NoTrustWithoutDualSas",
    "NoHalfTrustedFillPrivilege",
    "PhoneNeverCommitsBeforePc",
    "PairedImpliesMutualTrust",
    "CleanFailureState",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const startCount = trace.events.filter((e) => e.action === "StartQrPairing").length;
    const tickCount = trace.events.filter((e) => e.action === "TickClock").length;
    const maxSessions = Math.max(2, startCount, Number(trace.initialState?.maxSessions ?? 2));
    const maxClock = Math.max(4, tickCount, Number(trace.initialState?.maxClock ?? 4));

    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "TickClock":
          clauses.push("TickClock");
          desc = "TickClock advances pairing logical clock";
          break;
        case "StartQrPairing": {
          const tokenValid = Boolean(params.tokenValid ?? true);
          clauses.push(`StartQrPairing(${tlaBool(tokenValid)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`pcStage' = "listening"`);
            desc = `StartQrPairing(tokenValid=${tokenValid}) must enter listening stage`;
          } else {
            clauses.push("FALSE");
            desc = `StartQrPairing cannot claim negative decision "${ev.decision}"`;
          }
          break;
        }
        case "PhoneConnectAndRequest": {
          const keyConflict = Boolean(params.keyConflict ?? false);
          clauses.push(`PhoneConnectAndRequest(${tlaBool(keyConflict)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`pcStage' = "awaiting_sas"`);
            clauses.push(`phoneStage' = "awaiting_sas"`);
            clauses.push("sasSessionId' = qr.sessionId");
            desc = `PhoneConnectAndRequest(keyConflict=${keyConflict}) must enter awaiting_sas`;
          } else {
            clauses.push(`pcStage' = "rejected"`);
            clauses.push(`phoneStage' = "rejected"`);
            clauses.push("sasSessionId' = 0");
            desc = `PhoneConnectAndRequest(keyConflict=${keyConflict}) must reject invalid token or key conflict`;
          }
          break;
        }
        case "PcDecideSas": {
          const sasDecision = params.sasDecision ?? (isPositiveDecision(ev.decision) ? "confirm" : "reject");
          clauses.push(`PcDecideSas(${tlaStr(sasDecision)})`);
          clauses.push(`pcSasDecision' = ${tlaStr(sasDecision)}`);
          if (
            (sasDecision === "confirm" && !isPositiveDecision(ev.decision)) ||
            (sasDecision === "reject" && isPositiveDecision(ev.decision))
          ) {
            clauses.push("FALSE");
          }
          desc = `PcDecideSas(${sasDecision}) must record PC SAS decision`;
          break;
        }
        case "PhoneDecideSas": {
          const sasDecision = params.sasDecision ?? (isPositiveDecision(ev.decision) ? "confirm" : "reject");
          clauses.push(`PhoneDecideSas(${tlaStr(sasDecision)})`);
          clauses.push(`phoneSasDecision' = ${tlaStr(sasDecision)}`);
          if (
            (sasDecision === "confirm" && !isPositiveDecision(ev.decision)) ||
            (sasDecision === "reject" && isPositiveDecision(ev.decision))
          ) {
            clauses.push("FALSE");
          }
          desc = `PhoneDecideSas(${sasDecision}) must record Phone SAS decision`;
          break;
        }
        case "RejectPairing":
          clauses.push("RejectPairing");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `RejectPairing cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`pcStage' = "rejected"`);
            clauses.push(`phoneStage' = "rejected"`);
            desc = "RejectPairing must reject without persisting trust";
          }
          break;
        case "PcCommitTrust":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("PcCommitTrust");
            clauses.push("pcTrusted' = TRUE");
            clauses.push(`pcStage' = "committing"`);
            clauses.push(`phoneStage' = "awaiting_accept"`);
            desc = "PcCommitTrust requires dual SAS confirmation and transitions to committing";
          } else {
            clauses.push(
              '~(pcStage = "awaiting_sas" /\\ phoneStage = "awaiting_sas" /\\ clock < qr.expiresAt /\\ sasSessionId = qr.sessionId /\\ pcSasDecision = "confirm" /\\ phoneSasDecision = "confirm")'
            );
            clauses.push("UNCHANGED vars");
            desc = "PcCommitTrust must be rejected when dual SAS confirmation or expiry preconditions fail";
          }
          break;
        case "PhoneCommitTrust":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("PhoneCommitTrust");
            clauses.push("phoneTrusted' = TRUE");
            clauses.push(`pcStage' = "paired"`);
            clauses.push(`phoneStage' = "paired"`);
            desc = "PhoneCommitTrust requires pcTrusted=TRUE and transitions both sides to paired";
          } else {
            clauses.push(
              '~(pcStage = "committing" /\\ phoneStage = "awaiting_accept" /\\ clock < qr.expiresAt /\\ sasSessionId = qr.sessionId /\\ pcTrusted = TRUE)'
            );
            clauses.push("UNCHANGED vars");
            desc = "PhoneCommitTrust must be rejected when PC has not committed or session expired";
          }
          break;
        case "InterruptDuringCommit":
          clauses.push("InterruptDuringCommit");
          clauses.push("interrupted' = TRUE");
          desc = "InterruptDuringCommit marks transport interruption during commit";
          break;
        case "PcRollbackHalfTrust":
          clauses.push("PcRollbackHalfTrust");
          clauses.push("pcTrusted' = FALSE");
          clauses.push(`pcStage' = "aborted"`);
          clauses.push(`phoneStage' = "aborted"`);
          desc = "PcRollbackHalfTrust clears pcTrusted and aborts cleanly";
          break;
        case "ExpireSession":
          clauses.push("ExpireSession");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `ExpireSession cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`pcStage' = "expired"`);
            clauses.push(`phoneStage' = "expired"`);
            desc = "ExpireSession transitions active session to expired";
          }
          break;
        case "AttemptFillSession":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("AttemptFillSession");
            clauses.push("fillGranted' = TRUE");
            desc = "AttemptFillSession requires mutual trust (pcTrusted /\\ phoneTrusted)";
          } else {
            clauses.push('~(pcTrusted /\\ phoneTrusted /\\ pcStage = "paired" /\\ phoneStage = "paired")');
            clauses.push("UNCHANGED vars");
            desc = "AttemptFillSession must be rejected without mutual trust";
          }
          break;
        case "PcUnpair":
          clauses.push("PcUnpair");
          clauses.push("pcTrusted' = FALSE");
          clauses.push("fillGranted' = FALSE");
          desc = "PcUnpair revokes PC trust and fill privileges";
          break;
        case "PhoneUnpair":
          clauses.push("PhoneUnpair");
          clauses.push("phoneTrusted' = FALSE");
          clauses.push("fillGranted' = FALSE");
          desc = "PhoneUnpair revokes Phone trust and fill privileges";
          break;
        case "IdleTerminalStutter":
          clauses.push("IdleTerminalStutter");
          desc = "IdleTerminalStutter stutters in terminal state";
          break;
        default:
          throw new Error(`Unknown LocalPassPairing action "${ev.action}".`);
      }

      if (typeof expected.pcStage === "string") {
        clauses.push(`pcStage' = ${tlaStr(expected.pcStage)}`);
      }
      if (typeof expected.phoneStage === "string") {
        clauses.push(`phoneStage' = ${tlaStr(expected.phoneStage)}`);
      }
      if (typeof expected.pcTrusted === "boolean") {
        clauses.push(`pcTrusted' = ${tlaBool(expected.pcTrusted)}`);
      }
      if (typeof expected.phoneTrusted === "boolean") {
        clauses.push(`phoneTrusted' = ${tlaBool(expected.phoneTrusted)}`);
      }
      if (typeof expected.fillGranted === "boolean") {
        clauses.push(`fillGranted' = ${tlaBool(expected.fillGranted)}`);
      }
      if (typeof expected.interrupted === "boolean") {
        clauses.push(`interrupted' = ${tlaBool(expected.interrupted)}`);
      }
      if (typeof expected.unpaired === "boolean") {
        clauses.push(`unpaired' = ${tlaBool(expected.unpaired)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: [`MaxClock = ${maxClock}`, `MaxSessions = ${maxSessions}`, "PairTtl = 2"],
      invariants: this.invariants,
      steps,
    });
  },
};

export const localPassAndroidAutofillAdapter = {
  model: "LocalPassAndroidAutofill",
  invariants: [
    "TypeOK",
    "StrongBiometricAndCryptoObjectRequired",
    "AppIdentityAndFieldBindingPreserved",
    "NoDeliveryAfterExpiry",
    "NoDeliveryAfterTargetChange",
    "NoResidualDekAfterTermination",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const receiveCount = trace.events.filter((e) => e.action === "ReceiveFillRequest").length;
    const tickCount = trace.events.filter((e) => e.action === "TickClock").length;
    const maxRequests = Math.max(1, receiveCount, Number(trace.initialState?.maxRequests ?? 1));
    const maxClock = Math.max(3, tickCount, Number(trace.initialState?.maxClock ?? 3));

    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "TickClock":
          clauses.push("TickClock");
          desc = "TickClock advances Android autofill logical clock";
          break;
        case "ChangeTargetApp":
          clauses.push(`ChangeTargetApp(${tlaStr(toAppId(ids.appId, "appA"))})`);
          desc = `ChangeTargetApp(${toAppId(ids.appId, "appA")}) changes foreground app`;
          break;
        case "ChangeTargetCert":
          clauses.push(`ChangeTargetCert(${tlaStr(params.cert ?? "cert1")})`);
          desc = `ChangeTargetCert(${params.cert ?? "cert1"}) changes foreground cert`;
          break;
        case "ChangeTargetFields":
          clauses.push(`ChangeTargetFields(${tlaStr(ids.targetId ?? "fields1")})`);
          desc = `ChangeTargetFields(${ids.targetId ?? "fields1"}) changes foreground form fields`;
          break;
        case "RotateWrapEpoch":
          clauses.push("RotateWrapEpoch");
          desc = "RotateWrapEpoch rotates keystore wrap epoch";
          break;
        case "ReceiveFillRequest": {
          const app = toAppId(ids.appId, "appA");
          const cert = params.cert ?? "cert1";
          const fields = ids.targetId ?? "fields1";
          clauses.push(`ReceiveFillRequest(${tlaStr(app)}, ${tlaStr(cert)}, ${tlaStr(fields)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`phase' = "pending_activity"`);
            desc = `ReceiveFillRequest(${app}, ${cert}, ${fields}) must bind target and enter pending_activity`;
          } else {
            clauses.push("FALSE");
            desc = `ReceiveFillRequest cannot claim negative decision "${ev.decision}"`;
          }
          break;
        }
        case "LaunchFillActivity":
          clauses.push("LaunchFillActivity");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`phase' = "awaiting_biometric"`);
            desc = "LaunchFillActivity must validate target/TTL and enter awaiting_biometric";
          } else {
            clauses.push(`phase' = "rejected"`);
            desc = "LaunchFillActivity must reject mismatched target or expired request";
          }
          break;
        case "BiometricApprove":
          clauses.push("BiometricApprove");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`phase' = "ready_to_deliver"`);
            clauses.push("dekPresent' = TRUE");
            desc = "BiometricApprove must verify target/vault binding and enter ready_to_deliver";
          } else {
            clauses.push(`phase' = "rejected"`);
            clauses.push("dekPresent' = FALSE");
            desc = "BiometricApprove must reject on target/vault mismatch or expiry";
          }
          break;
        case "BiometricCancelOrError":
          clauses.push("BiometricCancelOrError");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `BiometricCancelOrError cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`phase' = "rejected"`);
            clauses.push("dekPresent' = FALSE");
            desc = "BiometricCancelOrError must reject and zeroize DEK";
          }
          break;
        case "DeliverCredential":
          clauses.push("DeliverCredential");
          clauses.push("dekPresent' = FALSE");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`phase' = "delivered"`);
            clauses.push("Len(delivered') = Len(delivered) + 1");
            desc = "DeliverCredential must re-validate target/TTL/biometric and deliver credential";
          } else {
            clauses.push(`phase' = "rejected"`);
            clauses.push("Len(delivered') = Len(delivered)");
            desc = "DeliverCredential must reject and not deliver when target changed or expired";
          }
          break;
        case "ExpireRequest":
          clauses.push("ExpireRequest");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `ExpireRequest cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`phase' = "expired"`);
            clauses.push("dekPresent' = FALSE");
            desc = "ExpireRequest must expire active request and zeroize DEK";
          }
          break;
        case "TerminalStutter":
          clauses.push("TerminalStutter");
          desc = "TerminalStutter stutters in terminal state";
          break;
        default:
          throw new Error(`Unknown LocalPassAndroidAutofill action "${ev.action}".`);
      }

      if (typeof expected.phase === "string") {
        clauses.push(`phase' = ${tlaStr(expected.phase)}`);
      }
      if (typeof expected.dekPresent === "boolean") {
        clauses.push(`dekPresent' = ${tlaBool(expected.dekPresent)}`);
      }
      if (typeof expected.deliveredCount === "number") {
        clauses.push(`Len(delivered') = ${expected.deliveredCount}`);
      }
      if (typeof expected.tokenTaken === "boolean") {
        clauses.push(`tokenTaken' = ${tlaBool(expected.tokenTaken)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: [
        'AppIds = {"appA", "appB"}',
        'Certs = {"cert1", "cert2"}',
        'FieldIds = {"fields1", "fields2"}',
        `MaxClock = ${maxClock}`,
        `MaxRequests = ${maxRequests}`,
        "RequestTtl = 1",
        "MaxWrapEpoch = 2",
      ],
      invariants: this.invariants,
      steps,
    });
  },
};
