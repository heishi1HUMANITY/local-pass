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

function isPositiveDecision(decision) {
  return (
    decision === "allow" ||
    decision === "accept" ||
    decision === "approve" ||
    decision === "complete"
  );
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

export const localPassVaultAdapter = {
  model: "LocalPassVault",
  invariants: [
    "TypeOK",
    "ZeroPcDiskPersistence",
    "NoPartialOrCorruptedDiskVault",
    "LockedMeansZeroizedDek",
    "UnlockedRequiresValidKeyAndActiveSession",
    "StagingNeverOverwritesDiskUntilCommit",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Unlock": {
          const keyTag = params.keyTag ?? "k1";
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`Unlock(${tlaStr(keyTag)})`);
            clauses.push(`vaultState' = "unlocked"`);
            clauses.push(`inMemDek' = ${tlaStr(keyTag)}`);
            desc = `Unlock(${keyTag}) must unlock vault with valid active key`;
          } else {
            clauses.push(
              `~(vaultState = "locked" /\\ writePhase = "idle" /\\ keystoreState = "valid" /\\ ${tlaStr(keyTag)} = activeKeyId /\\ ${tlaStr(keyTag)} = diskVault.keyId /\\ clock < MaxClock /\\ sessionEpoch < MaxGen)`
            );
            clauses.push("UNCHANGED vars");
            desc = `Unlock(${keyTag}) must be rejected when preconditions fail`;
          }
          break;
        }
        case "Relock":
          clauses.push("Relock");
          clauses.push(`vaultState' = "locked"`);
          clauses.push(`inMemDek' = "none"`);
          desc = "Relock must lock vault and zeroize in-memory DEK";
          break;
        case "TickClock":
          clauses.push("TickClock");
          desc = "TickClock advances vault logical clock";
          break;
        case "ExpireSession":
          clauses.push("ExpireSession");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `ExpireSession cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`vaultState' = "locked"`);
            clauses.push(`inMemDek' = "none"`);
            desc = "ExpireSession must relock vault and zeroize DEK";
          }
          break;
        case "KeystoreInvalidate": {
          const reason = params.reason ?? "invalidated";
          clauses.push(`KeystoreInvalidate(${tlaStr(reason)})`);
          clauses.push(`keystoreState' = ${tlaStr(reason)}`);
          clauses.push(`vaultState' = "locked"`);
          clauses.push(`inMemDek' = "none"`);
          desc = `KeystoreInvalidate(${reason}) must invalidate key and lock vault`;
          break;
        }
        case "BeginWrite": {
          const valueTag = params.valueTag ?? "v1";
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`BeginWrite(${tlaStr(valueTag)})`);
            clauses.push(`writePhase' = "staging"`);
            desc = `BeginWrite(${valueTag}) must stage atomic vault write`;
          } else {
            clauses.push(
              '~(vaultState = "unlocked" /\\ writePhase = "idle" /\\ keystoreState = "valid" /\\ inMemDek = diskVault.keyId /\\ clock < sessionExpiry /\\ diskVault.gen < MaxGen)'
            );
            clauses.push("UNCHANGED vars");
            desc = `BeginWrite(${valueTag}) must be rejected when vault is locked or session expired`;
          }
          break;
        }
        case "CommitWrite":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("CommitWrite");
            clauses.push(`writePhase' = "idle"`);
            clauses.push("diskVault'.gen = diskVault.gen + 1");
            desc = "CommitWrite must atomically promote staged vault to disk";
          } else {
            clauses.push('~(writePhase = "staging" /\\ stagingVault /= NoStage)');
            clauses.push("UNCHANGED vars");
            desc = "CommitWrite must be rejected when no staged write exists";
          }
          break;
        case "AbortWrite":
          clauses.push("AbortWrite");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `AbortWrite cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`writePhase' = "idle"`);
            clauses.push("diskVault' = diskVault");
            desc = "AbortWrite must discard staging without modifying diskVault";
          }
          break;
        case "UncertainWriteOutcome": {
          const committed = Boolean(params.committed ?? false);
          clauses.push(`UncertainWriteOutcome(${tlaBool(committed)})`);
          clauses.push(`writePhase' = "idle"`);
          clauses.push(`vaultState' = "locked"`);
          clauses.push(`inMemDek' = "none"`);
          desc = `UncertainWriteOutcome(committed=${committed}) must lock vault immediately`;
          break;
        }
        case "BeginRecovery": {
          const keyTag = params.keyTag ?? "k2";
          const valueTag = params.valueTag ?? "v1";
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`BeginRecovery(${tlaStr(keyTag)}, ${tlaStr(valueTag)})`);
            clauses.push(`writePhase' = "recovering"`);
            desc = `BeginRecovery(${keyTag}, ${valueTag}) must enter recovering phase`;
          } else {
            clauses.push(
              `~(writePhase = "idle" /\\ keystoreState \\in {"invalidated", "missing"} /\\ ${tlaStr(keyTag)} /= diskVault.keyId /\\ diskVault.gen < MaxGen)`
            );
            clauses.push("UNCHANGED vars");
            desc = `BeginRecovery(${keyTag}, ${valueTag}) must be rejected when preconditions fail`;
          }
          break;
        }
        case "CommitRecovery":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("CommitRecovery");
            clauses.push(`writePhase' = "idle"`);
            clauses.push(`keystoreState' = "valid"`);
            clauses.push(`vaultState' = "locked"`);
            desc = "CommitRecovery must activate new key and leave vault locked";
          } else {
            clauses.push('~(writePhase = "recovering" /\\ stagingVault /= NoStage)');
            clauses.push("UNCHANGED vars");
            desc = "CommitRecovery must be rejected when no recovery is staged";
          }
          break;
        case "AbortRecovery":
          clauses.push("AbortRecovery");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `AbortRecovery cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`writePhase' = "idle"`);
            desc = "AbortRecovery must clear staged recovery";
          }
          break;
        default:
          throw new Error(`Unknown LocalPassVault action "${ev.action}".`);
      }

      if (typeof expected.vaultState === "string") {
        clauses.push(`vaultState' = ${tlaStr(expected.vaultState)}`);
      }
      if (typeof expected.writePhase === "string") {
        clauses.push(`writePhase' = ${tlaStr(expected.writePhase)}`);
      }
      if (typeof expected.keystoreState === "string") {
        clauses.push(`keystoreState' = ${tlaStr(expected.keystoreState)}`);
      }
      if (typeof expected.activeKeyId === "string") {
        clauses.push(`activeKeyId' = ${tlaStr(expected.activeKeyId)}`);
      }
      if (typeof expected.diskGen === "number") {
        clauses.push(`diskVault'.gen = ${expected.diskGen}`);
      }
      if (typeof expected.diskContent === "string") {
        clauses.push(`diskVault'.content = ${tlaStr(expected.diskContent)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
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
  invariants: [
    "TypeOK",
    "ZeroPcDiskPersistence",
    "NoPartialOrCorruptedVault",
    "RestoreRequiresCurrentSessionAndAuth",
    "LockedClearsDraft",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "UnlockSession":
          clauses.push("UnlockSession");
          clauses.push("vaultUnlocked' = TRUE");
          desc = "UnlockSession must unlock vault and bind draftEpoch";
          break;
        case "LockSession":
          clauses.push("LockSession");
          clauses.push("vaultUnlocked' = FALSE");
          clauses.push("draftEpoch' = 0");
          desc = "LockSession must lock vault and clear draftEpoch";
          break;
        case "LaunchPicker":
          clauses.push("LaunchPicker");
          clauses.push("pickerPending' = TRUE");
          desc = "LaunchPicker must record pickerPending and current sessionEpoch";
          break;
        case "CompletePicker": {
          const lpbkAuth =
            typeof params.lpbkAuth === "string"
              ? params.lpbkAuth
              : params.lpbkAuth === false
                ? "invalid_auth"
                : "valid";
          const valueTag = params.valueTag ?? "b1";
          clauses.push(`CompletePicker(${tlaStr(lpbkAuth)}, ${tlaStr(valueTag)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`restorePhase' = "staging"`);
            clauses.push("stagedRestore' /= NoStage");
            desc = `CompletePicker(${lpbkAuth}, ${valueTag}) with allow/accept must stage authenticated restore in current session`;
          } else {
            clauses.push("restorePhase' = restorePhase");
            clauses.push(`restorePhase' /= "staging"`);
            desc = `CompletePicker(${lpbkAuth}, ${valueTag}) with reject/cancel must not enter staging`;
          }
          break;
        }
        case "CommitRestore":
          clauses.push("CommitRestore");
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`restorePhase' = "idle"`);
            clauses.push(`lastOutcome' = "restored"`);
            desc = "CommitRestore must atomically commit staged restore";
          } else {
            clauses.push("FALSE");
            desc = `CommitRestore cannot claim negative decision "${ev.decision}"`;
          }
          break;
        case "FailRestore":
          clauses.push("FailRestore");
          if (isPositiveDecision(ev.decision)) {
            clauses.push("FALSE");
            desc = `FailRestore cannot claim positive decision "${ev.decision}"`;
          } else {
            clauses.push(`restorePhase' = "idle"`);
            clauses.push(`lastOutcome' = "failed_write"`);
            desc = "FailRestore must clear staging and preserve diskVault";
          }
          break;
        case "UncertainRestore": {
          const committed = Boolean(params.committed ?? false);
          clauses.push(`UncertainRestore(${tlaBool(committed)})`);
          clauses.push(`restorePhase' = "idle"`);
          clauses.push("vaultUnlocked' = FALSE");
          clauses.push(`lastOutcome' = "uncertain"`);
          desc = `UncertainRestore(committed=${committed}) must lock vault and clear draft`;
          break;
        }
        default:
          throw new Error(`Unknown LocalPassBackup action "${ev.action}".`);
      }

      if (typeof expected.vaultUnlocked === "boolean") {
        clauses.push(`vaultUnlocked' = ${tlaBool(expected.vaultUnlocked)}`);
      }
      if (typeof expected.pickerPending === "boolean") {
        clauses.push(`pickerPending' = ${tlaBool(expected.pickerPending)}`);
      }
      if (typeof expected.restorePhase === "string") {
        clauses.push(`restorePhase' = ${tlaStr(expected.restorePhase)}`);
      }
      if (typeof expected.lastOutcome === "string") {
        clauses.push(`lastOutcome' = ${tlaStr(expected.lastOutcome)}`);
      }
      if (typeof expected.outcome === "string") {
        clauses.push(`lastOutcome' = ${tlaStr(expected.outcome)}`);
      }
      if (typeof expected.diskGen === "number") {
        clauses.push(`diskVault'.gen = ${expected.diskGen}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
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

export const localPassBackupMergeAdapter = {
  model: "LocalPassBackupMerge",
  invariants: [
    "TypeOK",
    "ZeroPcDiskPersistence",
    "LockedClearsPendingMerge",
    "NoSilentOverwriteWithoutConfirmation",
    "KeepLocalPreservesLocalMetadata",
    "OriginChangeClearsNativeBinding",
    "CommitRequiresFreshGenerationAndSession",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "UnlockSession":
          clauses.push("UnlockSession");
          clauses.push("vaultUnlocked' = TRUE");
          desc = "UnlockSession must unlock vault and clear pendingMerge";
          break;
        case "LockSession":
          clauses.push("LockSession");
          clauses.push("vaultUnlocked' = FALSE");
          clauses.push("pendingMerge' = NoPlan");
          desc = "LockSession must lock vault and clear pendingMerge";
          break;
        case "LocalUpdate":
          clauses.push("LocalUpdate");
          desc = "LocalUpdate increments vaultGen and updates localEntry";
          break;
        case "PlanMerge": {
          const kind = params.conflictKind ?? "same_id";
          const backupVer = Number(params.backupVer ?? 1);
          const backupOrigin = params.backupOrigin ?? "origA";
          clauses.push(`PlanMerge(${tlaStr(kind)}, ${backupVer}, ${tlaStr(backupOrigin)})`);
          clauses.push("pendingMerge' /= NoPlan");
          desc = `PlanMerge(${kind}) stages non-committed conflict plan`;
          break;
        }
        case "ChooseResolution": {
          const res = params.resolution ?? "keep_local";
          const conf = Boolean(params.confirmed ?? false);
          const rebindConf = Boolean(params.originRebindConfirmed ?? false);
          clauses.push(`ChooseResolution(${tlaStr(res)}, ${tlaBool(conf)}, ${tlaBool(rebindConf)})`);
          desc = `ChooseResolution(${res}, confirmed=${conf})`;
          break;
        }
        case "CommitMerge":
          if (isPositiveDecision(ev.decision)) {
            clauses.push("CommitMerge");
            clauses.push("pendingMerge' = NoPlan");
            desc = "CommitMerge applies confirmed/default resolution and clears pendingMerge";
          } else {
            clauses.push(
              `~(vaultUnlocked /\\ pendingMerge /= NoPlan /\\ pendingMerge.planEpoch = sessionEpoch /\\ pendingMerge.planGen = vaultGen /\\ (pendingMerge.decision = "replace_local" => (pendingMerge.confirmed /\\ (pendingMerge.conflictKind /= "origin_divergence" \\/ pendingMerge.originRebindConfirmed))))`
            );
            clauses.push("UNCHANGED vars");
            desc = "CommitMerge must be rejected when unconfirmed or stale";
          }
          break;
        case "CancelMerge":
          clauses.push("CancelMerge");
          clauses.push("pendingMerge' = NoPlan");
          desc = "CancelMerge clears pendingMerge";
          break;
        default:
          throw new Error(`Unknown LocalPassBackupMerge action "${ev.action}".`);
      }

      if (typeof expected.vaultUnlocked === "boolean") {
        clauses.push(`vaultUnlocked' = ${tlaBool(expected.vaultUnlocked)}`);
      }
      if (typeof expected.lastAction === "string") {
        clauses.push(`lastAction' = ${tlaStr(expected.lastAction)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });
    return buildSpec({
      model: this.model,
      moduleId,
      constants: ['Fault = "none"'],
      invariants: this.invariants,
      steps,
    });
  },
};

export const localPassTransportAdapter = {
  model: "LocalPassTransport",
  invariants: [
    "TypeOK",
    "NeverSelectRoutableEndpoint",
    "SaveNeverUsesBle",
    "DisconnectedMeansCleanState",
    "BleBufferConsistentWithInProgress",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const expected = ev.expectedState ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "MdnsDiscover": {
          const endpoint = params.endpoint ?? "lan_local";
          clauses.push(`MdnsDiscover(${tlaStr(endpoint)})`);
          clauses.push(`lastTransportEvent' = "mdns_discovered"`);
          desc = `MdnsDiscover(${endpoint}) surfaces candidate endpoint`;
          break;
        }
        case "SelectEndpoint": {
          const endpoint = params.endpoint ?? "lan_local";
          clauses.push(`SelectEndpoint(${tlaStr(endpoint)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`connState' = "connected"`);
            clauses.push(`selectedEndpoint' = ${tlaStr(endpoint)}`);
            clauses.push(`lastTransportEvent' = "endpoint_selected"`);
            desc = `SelectEndpoint(${endpoint}) must select local endpoint and connect`;
          } else {
            clauses.push(`lastTransportEvent' = "endpoint_rejected"`);
            clauses.push("connState' = connState");
            desc = `SelectEndpoint(${endpoint}) must reject non-local/routable endpoint`;
          }
          break;
        }
        case "SendDemux": {
          const kind = params.kind ?? "pairing";
          clauses.push(`SendDemux(${tlaStr(kind)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push(`connState' = "demuxed"`);
            clauses.push(`sessionKind' = ${tlaStr(kind)}`);
            clauses.push(`lastTransportEvent' = "demux_ok"`);
            desc = `SendDemux(${kind}) must succeed only for allowed transport/kind (Save is LAN-only)`;
          } else {
            clauses.push(`connState' = "disconnected"`);
            clauses.push(`lastTransportEvent' = "demux_rejected"`);
            desc = `SendDemux(${kind}) must reject and disconnect on invalid demux or Save-over-BLE`;
          }
          break;
        }
        case "AdmitFrame": {
          const validLen = Boolean(params.validLen ?? true);
          clauses.push(`AdmitFrame(${tlaBool(validLen)})`);
          if (isPositiveDecision(ev.decision)) {
            clauses.push("admittedFrames' = admittedFrames + 1");
            clauses.push(`lastTransportEvent' = "frame_admitted"`);
            desc = `AdmitFrame(validLen=${validLen}) must admit valid-length LAN frame`;
          } else {
            clauses.push(`connState' = "disconnected"`);
            clauses.push(`lastTransportEvent' = "frame_rejected"`);
            desc = `AdmitFrame(validLen=${validLen}) must reject invalid frame and disconnect`;
          }
          break;
        }
        case "BlePushChunk": {
          const isStart = Boolean(params.isStart ?? true);
          const isEnd = Boolean(params.isEnd ?? true);
          const seq = Number(params.seq ?? 0);
          const validHeader = Boolean(params.validHeader ?? true);
          clauses.push(
            `BlePushChunk(${tlaBool(isStart)}, ${tlaBool(isEnd)}, ${seq}, ${tlaBool(validHeader)})`
          );
          if (ev.decision === "complete") {
            clauses.push(`lastTransportEvent' = "ble_frame_complete"`);
            clauses.push("bleCompletedFrames' = bleCompletedFrames + 1");
            desc = `BlePushChunk(start=${isStart}, end=${isEnd}, seq=${seq}) must complete BLE frame`;
          } else if (isPositiveDecision(ev.decision)) {
            clauses.push(`lastTransportEvent' \\in {"ble_chunk_ok", "ble_frame_complete"}`);
            desc = `BlePushChunk(start=${isStart}, end=${isEnd}, seq=${seq}) must accept valid BLE chunk`;
          } else {
            clauses.push(`lastTransportEvent' = "ble_reset"`);
            clauses.push("bleInProgress' = FALSE");
            desc = `BlePushChunk(start=${isStart}, end=${isEnd}, seq=${seq}) must reset BLE reassembly`;
          }
          break;
        }
        case "Disconnect":
          clauses.push("Disconnect");
          clauses.push(`connState' = "disconnected"`);
          clauses.push(`lastTransportEvent' = "disconnected"`);
          desc = "Disconnect must clean up active transport state";
          break;
        default:
          throw new Error(`Unknown LocalPassTransport action "${ev.action}".`);
      }

      if (typeof expected.connState === "string") {
        clauses.push(`connState' = ${tlaStr(expected.connState)}`);
      }
      if (typeof expected.selectedEndpoint === "string") {
        clauses.push(`selectedEndpoint' = ${tlaStr(expected.selectedEndpoint)}`);
      }
      if (typeof expected.sessionKind === "string") {
        clauses.push(`sessionKind' = ${tlaStr(expected.sessionKind)}`);
      }
      if (typeof expected.lastTransportEvent === "string") {
        clauses.push(`lastTransportEvent' = ${tlaStr(expected.lastTransportEvent)}`);
      }
      if (typeof expected.bleInProgress === "boolean") {
        clauses.push(`bleInProgress' = ${tlaBool(expected.bleInProgress)}`);
      }
      if (typeof expected.admittedFrames === "number") {
        clauses.push(`admittedFrames' = ${expected.admittedFrames}`);
      }
      if (typeof expected.bleCompletedFrames === "number") {
        clauses.push(`bleCompletedFrames' = ${expected.bleCompletedFrames}`);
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
        'Endpoints = {"lan_local", "lan_routable", "ble"}',
        'DemuxKinds = {"pairing", "session", "save"}',
        "MaxSeq = 2",
      ],
      invariants: this.invariants,
      steps,
    });
  },
};
