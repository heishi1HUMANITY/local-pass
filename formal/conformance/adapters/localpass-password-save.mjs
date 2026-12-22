import { toNumericId } from "./localpass-protocol.mjs";

function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaBool(val) {
  return val ? "TRUE" : "FALSE";
}

function buildWrapperSpec({ model, moduleId, invariants, initClauses, steps, extraCfg = "" }) {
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
${extraCfg}INVARIANTS
${invariants.map((inv) => `    ${inv}`).join("\n")}
`;

  return { tlaContent, cfgContent, stepDescriptions };
}

export const localPassPasswordSaveAdapter = {
  model: "LocalPassPasswordSave",
  invariants: [
    "TypeOK",
    "CommitRequiresBoundApproval",
    "CommitRequiresVerifiedSource",
    "CommitRequiresFreshVersion",
    "CommitPreservesTargetAndHistory",
    "AnchorSurvivesAutomaticReplacement",
    "AtMostOneCommit",
    "DoneRequiresApprovedResolution",
    "StatusIsOwnerOnlyAndGeneric",
    "PreApprovalStatusIsVaultIndependent",
    "PreviousPasswordRequiresLocalApproval",
    "AcceptedCancellationExcludesCompletion",
    "OnlyOwnerCanCancel",
    "VersionAccountsForAllResolutions",
    "ManualDraftMustBeCurrent",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const initialPrimary = trace.initialState?.primaryVaultState ?? "old";
    const initClauses = [
      "Init",
      `vault["primary"].password = ${tlaStr(initialPrimary)}`,
    ];

    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const opId = toNumericId(ids.reqId, 1);
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Quote": {
          const channel = params.channel ?? "pc";
          clauses.push(`Quote(${opId}, ${tlaStr(channel)})`);
          clauses.push(`ops'[${opId}].phase = "quoted"`);
          desc = `Quote(${opId}, ${channel}) must transition op to quoted`;
          break;
        }
        case "Capture": {
          const account = ids.accountId ?? "primary";
          const mode = params.mode ?? "replace";
          const source = params.source ?? "verified";
          const valueTag = params.valueTag ?? (opId === 1 ? "new1" : "new2");
          clauses.push(
            `Capture(${opId}, ${tlaStr(account)}, ${tlaStr(mode)}, ${tlaStr(source)}, ${tlaStr(valueTag)})`
          );
          if (ev.decision === "allow" || ev.decision === "accept") {
            clauses.push(`ops'[${opId}].phase = "candidate"`);
            desc = `Capture(${opId}, ${source}) must enter candidate phase`;
          } else {
            clauses.push(`ops'[${opId}].phase = "closed"`);
            desc = `Capture(${opId}, ${source}) must close unverified capture`;
          }
          break;
        }
        case "ConfirmServiceSuccess": {
          clauses.push(`ConfirmServiceSuccess(${opId})`);
          clauses.push(`ops'[${opId}].phase = "review"`);
          desc = `ConfirmServiceSuccess(${opId}) must enter review phase`;
          break;
        }
        case "Biometric": {
          if (params.biometricApproved === false) {
            clauses.push("FALSE");
            desc = "Biometric approval cannot be bypassed";
            break;
          }
          const approvedId = toNumericId(params.approvedReqId ?? ids.reqId, opId);
          clauses.push(`Biometric(${opId}, ${approvedId})`);
          clauses.push(`ops'[${opId}].phase = "ready"`);
          desc = `Biometric(${opId}, ${approvedId}) must bind grant to matching op`;
          break;
        }
        case "UseCachedKey": {
          if (ev.decision === "allow" || ev.decision === "accept" || ev.decision === "complete") {
            clauses.push(`UseCachedKey(${opId})`);
            clauses.push(`ops'[${opId}].phase = "ready"`);
            desc = `UseCachedKey(${opId}) is forbidden without fresh biometric approval (Fault="none")`;
          } else {
            clauses.push(`ops[${opId}].phase = "review"`);
            clauses.push(`Fault /= "cachedKey"`);
            clauses.push("UNCHANGED vars");
            desc = `UseCachedKey(${opId}) must be rejected in review phase without bypassing biometric`;
          }
          break;
        }
        case "Commit": {
          clauses.push(`Commit(${opId})`);
          if (ev.decision === "allow" || ev.decision === "complete" || ev.decision === "accept") {
            clauses.push(`ops'[${opId}].phase = "awaitingAck"`);
            desc = `Commit(${opId}) must succeed and enter awaitingAck`;
          } else {
            clauses.push(`ops'[${opId}].phase = "failed"`);
            desc = `Commit(${opId}) must fail safely without mutating vault`;
          }
          break;
        }
        case "FailOrExpire": {
          clauses.push(`FailOrExpire(${opId})`);
          desc = `FailOrExpire(${opId}) must clear grant and close/fail op`;
          break;
        }
        case "Cancel": {
          const isOwner = params.isOwner !== undefined ? Boolean(params.isOwner) : true;
          clauses.push(`Cancel(${opId}, ${tlaBool(isOwner)})`);
          clauses.push(`ops'[${opId}].phase = "cancelled"`);
          desc = `Cancel(${opId}, owner=${isOwner}) must cancel only for owner`;
          break;
        }
        case "Receipt": {
          const next = params.nextPhase ?? "reported";
          clauses.push(`Receipt(${opId}, ${tlaStr(next)})`);
          clauses.push(`ops'[${opId}].phase = ${tlaStr(next)}`);
          desc = `Receipt(${opId}, ${next}) must advance receipt phase`;
          break;
        }
        case "OtherVaultWrite": {
          clauses.push("OtherVaultWrite");
          desc = "OtherVaultWrite must advance vault head";
          break;
        }
        case "RestorePrevious": {
          const account = ids.accountId ?? "primary";
          const freshLocalApproval = Boolean(params.freshLocalApproval ?? true);
          clauses.push(`RestorePrevious(${tlaStr(account)}, ${tlaBool(freshLocalApproval)})`);
          desc = "RestorePrevious requires fresh local approval";
          break;
        }
        case "Restart": {
          clauses.push("Restart");
          desc = "Restart must close all in-flight operations";
          break;
        }
        default:
          throw new Error(`Unknown LocalPassPasswordSave action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.phase === "string") {
        clauses.push(`ops'[${opId}].phase = ${tlaStr(ev.expectedState.phase)}`);
      }
      if (typeof ev.expectedState?.head === "number") {
        clauses.push(`head' = ${ev.expectedState.head}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");

      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildWrapperSpec({
      model: this.model,
      moduleId,
      invariants: this.invariants,
      initClauses,
      steps,
    });
  },
};

export const localPassPasswordSaveIngressAdapter = {
  model: "LocalPassPasswordSaveIngress",
  invariants: ["QuoteNeedsConsent", "PcSecretWithinBudget"],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Enable":
          clauses.push("Enable");
          clauses.push("permission' = TRUE");
          desc = "Enable must grant save-ingress permission";
          break;
        case "PageFocus":
          clauses.push("PageFocus");
          clauses.push("focused' = TRUE");
          desc = "PageFocus must mark page focused";
          break;
        case "Arm": {
          const gesture = params.gesture !== undefined ? Boolean(params.gesture) : true;
          clauses.push(`Arm(${tlaBool(gesture)})`);
          clauses.push(`phase' = "quoted"`);
          desc = `Arm(gesture=${gesture}) requires explicit user gesture`;
          break;
        }
        case "Capture":
          clauses.push("Capture");
          clauses.push(`phase' = "pc"`);
          desc = "Capture must stage secret on PC within budget";
          break;
        case "Tick":
          clauses.push("Tick");
          desc = "Tick must advance age and close if TTL >= 5";
          break;
        case "Deliver":
          if (ev.decision === "allow" || ev.decision === "complete" || ev.decision === "accept") {
            clauses.push("Deliver");
            clauses.push(`phase' = "phone"`);
            desc = "Deliver requires phase=pc, age < 5, permission, consent, and verified source";
          } else {
            clauses.push("~(phase = \"pc\" /\\ age < 5 /\\ permission /\\ consent /\\ sourceOK)");
            clauses.push("UNCHANGED vars");
            desc = "Deliver must be rejected when expired, unpermitted, or invalidated";
          }
          break;
        case "Invalidate": {
          const revoke = params.revoke !== undefined ? Boolean(params.revoke) : true;
          clauses.push(`Invalidate(${tlaBool(revoke)})`);
          desc = `Invalidate(revoke=${revoke}) must close active ingress`;
          break;
        }
        default:
          throw new Error(`Unknown LocalPassPasswordSaveIngress action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.phase === "string") {
        clauses.push(`phase' = ${tlaStr(ev.expectedState.phase)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildWrapperSpec({
      model: this.model,
      moduleId,
      invariants: this.invariants,
      initClauses: ["Init"],
      steps,
    });
  },
};

export const localPassPasswordSaveAdmissionAdapter = {
  model: "LocalPassPasswordSaveAdmission",
  invariants: [
    "PhoneMustOptInByPeer",
    "SaveIsLanOnly",
    "OnlyVerifiedBrowsersStartLocalSave",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const ids = ev.ids ?? {};
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "GrantLocally": {
          const gate = params.gate !== undefined ? Boolean(params.gate) : true;
          const peers = Array.isArray(params.allowedPeers) ? params.allowedPeers : ["allowedCandidate"];
          const peerSet = `{${peers.map(tlaStr).join(", ")}}`;
          clauses.push(`GrantLocally(${tlaBool(gate)}, ${peerSet})`);
          desc = `GrantLocally(gate=${gate}) must update opt-in peers`;
          break;
        }
        case "RemoteOffer": {
          const peer = ids.peerId ?? "allowedCandidate";
          const transport = params.transport ?? "lan";
          if (ev.decision === "allow" || ev.decision === "accept") {
            clauses.push(`RemoteOffer(${tlaStr(peer)}, ${tlaStr(transport)})`);
            desc = `RemoteOffer(${peer}, ${transport}) must be opted-in and LAN-only`;
          } else {
            clauses.push(`~(peer \\in Paired /\\ enabled /\\ peer \\in allow /\\ transport = "lan")`
              .replace(/\bpeer\b/g, tlaStr(peer))
              .replace(/\btransport\b/g, tlaStr(transport)));
            clauses.push("UNCHANGED vars");
            desc = `RemoteOffer(${peer}, ${transport}) must be rejected`;
          }
          break;
        }
        case "LocalAutofillOffer": {
          const source = params.source ?? "verifiedBrowser";
          clauses.push(`LocalAutofillOffer(${tlaStr(source)})`);
          desc = `LocalAutofillOffer(${source}) requires verifiedBrowser`;
          break;
        }
        default:
          throw new Error(`Unknown LocalPassPasswordSaveAdmission action "${ev.action}".`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildWrapperSpec({
      model: this.model,
      moduleId,
      invariants: this.invariants,
      initClauses: ["Init"],
      steps,
    });
  },
};

export const localPassSaveReceiptAdapter = {
  model: "LocalPassSaveReceipt",
  invariants: [
    "TypeOK",
    "NoSendWithoutPersistedReceipt",
    "NoSendAfterDeadline",
    "AtMostOnePasswordTransmission",
    "SecretZeroizedAfterHandoffOrDeadline",
    "PendingPhoneAlwaysRecoverable",
    "NoMemoryStorageSplitBrain",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Prepare":
          clauses.push("Prepare");
          clauses.push(`armState' = "armed"`);
          desc = "Prepare must arm a new save session with available storage";
          break;
        case "BeginPersist":
          clauses.push("BeginPersist");
          clauses.push(`armState' = "persisting"`);
          desc = "BeginPersist must stage receipt persistence before handoff";
          break;
        case "DeadlineTick":
          clauses.push("DeadlineTick");
          clauses.push("deadlineExpired' = TRUE");
          desc = "DeadlineTick must expire deadline and zeroize secret";
          break;
        case "PersistInitialSuccess":
          clauses.push("PersistInitialSuccess");
          clauses.push(`storedReceipt' = "UNKNOWN"`);
          desc = "PersistInitialSuccess must verify UNKNOWN receipt in storage";
          break;
        case "PersistInitialFail":
          clauses.push("PersistInitialFail");
          clauses.push(`armState' = "closed"`);
          desc = "PersistInitialFail must abort without sending and cancel quote";
          break;
        case "AbortPersistOnDeadline":
          clauses.push("AbortPersistOnDeadline");
          clauses.push(`armState' = "closed"`);
          desc = "AbortPersistOnDeadline must clean up staged receipt without sending";
          break;
        case "SendPassword":
          if (ev.decision === "allow" || ev.decision === "accept" || ev.decision === "complete") {
            clauses.push("SendPassword");
            clauses.push(`armState' = "handoff"`);
            desc = "SendPassword requires persisted UNKNOWN receipt within deadline";
          } else {
            clauses.push(`~(armState = "persisted" /\\ ~deadlineExpired /\\ storedReceipt = "UNKNOWN")`);
            clauses.push("UNCHANGED vars");
            desc = "SendPassword must be rejected without persisted receipt or after deadline";
          }
          break;
        case "ReceiveInitialAck": {
          const persistOk = params.persistOk !== undefined ? Boolean(params.persistOk) : true;
          clauses.push(`ReceiveInitialAck(${tlaBool(persistOk)})`);
          clauses.push(`memReceipt' = "PENDING"`);
          desc = `ReceiveInitialAck(persistOk=${persistOk}) must retain PENDING in memory`;
          break;
        }
        case "LoseInitialAck":
          clauses.push("LoseInitialAck");
          clauses.push(`armState' = "closed"`);
          desc = "LoseInitialAck must keep unconfirmed UNKNOWN handle for recovery";
          break;
        case "PhoneResolve": {
          const st = params.status ?? "DONE";
          clauses.push(`PhoneResolve(${tlaStr(st)})`);
          desc = `PhoneResolve(${st}) transitions phone state`;
          break;
        }
        case "QueryStatus": {
          const reachable = params.reachable !== undefined ? Boolean(params.reachable) : true;
          const persistOk = params.persistOk !== undefined ? Boolean(params.persistOk) : true;
          clauses.push(`QueryStatus(${tlaBool(reachable)}, ${tlaBool(persistOk)})`);
          desc = `QueryStatus(reachable=${reachable}, persistOk=${persistOk})`;
          break;
        }
        case "CancelOperation": {
          const reachable = params.reachable !== undefined ? Boolean(params.reachable) : true;
          const persistOk = params.persistOk !== undefined ? Boolean(params.persistOk) : true;
          clauses.push(`CancelOperation(${tlaBool(reachable)}, ${tlaBool(persistOk)})`);
          desc = `CancelOperation(reachable=${reachable}, persistOk=${persistOk})`;
          break;
        }
        case "DismissReceipt": {
          const removeOk = params.removeOk !== undefined ? Boolean(params.removeOk) : true;
          if (ev.decision === "allow" || ev.decision === "accept" || ev.decision === "complete") {
            clauses.push(`DismissReceipt(${tlaBool(removeOk)})`);
            clauses.push(`memReceipt' = "none"`);
            clauses.push(`storedReceipt' = "none"`);
            desc = "DismissReceipt may only clear terminal or confirmed-UNKNOWN receipts";
          } else {
            clauses.push(`~(memReceipt \\in {"DONE", "NOT_SAVED"} \\/ (memReceipt = "UNKNOWN" /\\ memConfirmedUnknown))`);
            clauses.push("UNCHANGED vars");
            desc = "DismissReceipt must reject PENDING or unconfirmed UNKNOWN receipts";
          }
          break;
        }
        case "WorkerRestart":
          clauses.push("WorkerRestart");
          clauses.push("hydrated' = FALSE");
          desc = "WorkerRestart clears in-memory state while preserving session storage";
          break;
        case "Hydrate":
          clauses.push("Hydrate");
          clauses.push("hydrated' = TRUE");
          desc = "Hydrate restores receipt from session storage";
          break;
        default:
          throw new Error(`Unknown LocalPassSaveReceipt action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.armState === "string") {
        clauses.push(`armState' = ${tlaStr(ev.expectedState.armState)}`);
      }
      if (typeof ev.expectedState?.memReceipt === "string") {
        clauses.push(`memReceipt' = ${tlaStr(ev.expectedState.memReceipt)}`);
      }
      if (typeof ev.expectedState?.storedReceipt === "string") {
        clauses.push(`storedReceipt' = ${tlaStr(ev.expectedState.storedReceipt)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildWrapperSpec({
      model: this.model,
      moduleId,
      invariants: this.invariants,
      initClauses: ["Init", "storageAvail = TRUE"],
      steps,
    });
  },
};

