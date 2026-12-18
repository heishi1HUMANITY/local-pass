function tlaStr(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function tlaBool(val) {
  return val ? "TRUE" : "FALSE";
}

function assertAllowed(value, allowed, label) {
  if (!allowed.includes(value)) {
    throw new Error(`Invalid ${label} "${value}"; expected one of ${allowed.join(", ")}.`);
  }
  return value;
}

function isAllowDecision(decision) {
  return decision === "allow" || decision === "accept" || decision === "complete";
}

function buildGenerationWrapperSpec({
  model,
  moduleId,
  stateVar,
  invariants,
  initClauses,
  steps,
  extraCfg = "",
}) {
  const n = steps.length;
  const stepBlocks = steps.map((s) => s.block);
  const stepDescriptions = steps.map((s) => s.desc);
  const nextCases = steps.map((_, idx) => `    \\/ Step_${idx}`).join("\n");

  const tlaContent = `---- MODULE ${moduleId} ----
EXTENDS ${model}, Naturals, Sequences

VARIABLE traceIdx
traceVars == <<${stateVar}, traceIdx>>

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
${extraCfg}CONSTANT Fault = "none"
INVARIANTS
${invariants.map((inv) => `    ${inv}`).join("\n")}
`;

  return { tlaContent, cfgContent, stepDescriptions };
}

function defaultFlowSource(route) {
  if (route === "editor") return "unlockedEditor";
  if (route === "browser") return "qualifiedBrowser";
  return "topForm";
}

function buildFlowActionExpr(action, params, route, prefix = "") {
  const p = params ?? {};
  switch (action) {
    case "Arm": {
      const gesture = p.gesture !== undefined ? Boolean(p.gesture) : true;
      const src = assertAllowed(
        p.source ?? defaultFlowSource(route),
        ["topForm", "unlockedEditor", "qualifiedBrowser", "other"],
        "Arm source"
      );
      const permission = p.permission !== undefined ? Boolean(p.permission) : true;
      const peer = p.peer !== undefined ? Boolean(p.peer) : true;
      const lan = p.lan !== undefined ? Boolean(p.lan) : true;
      const recovery = p.recovery !== undefined ? Boolean(p.recovery) : true;
      return `${prefix}Arm(${tlaBool(gesture)}, ${tlaStr(src)}, ${tlaBool(permission)}, ${tlaBool(peer)}, ${tlaBool(lan)}, ${tlaBool(recovery)})`;
    }
    case "Draw": {
      const policyFloor = p.policyFloor !== undefined ? Boolean(p.policyFloor) : true;
      const csprngOk = p.csprngOk !== undefined ? Boolean(p.csprngOk) : true;
      return `${prefix}Draw(${tlaBool(policyFloor)}, ${tlaBool(csprngOk)})`;
    }
    case "PlaceFirst": {
      const pair = p.pair !== undefined ? Boolean(p.pair) : false;
      return `${prefix}PlaceFirst(${tlaBool(pair)})`;
    }
    case "FinishPlacement": {
      const confirm = p.confirm !== undefined ? Boolean(p.confirm) : false;
      return `${prefix}FinishPlacement(${tlaBool(confirm)})`;
    }
    case "Edit":
      return `${prefix}Edit`;
    case "Capture":
      return `${prefix}Capture`;
    case "Change": {
      const which = assertAllowed(p.which ?? "account", ["account", "navigation", "revoke"], "Change target");
      return `${prefix}Change(${tlaStr(which)})`;
    }
    case "Invalidate":
      return `${prefix}Invalidate`;
    case "ServiceAccepts":
      return `${prefix}ServiceAccepts`;
    case "Close":
      return `${prefix}Close`;
    case "RetryPartial":
      return `${prefix}RetryPartial`;
    default:
      throw new Error(`Unknown LocalPassPasswordGenerationFlow action "${action}".`);
  }
}

export const localPassPasswordGenerationFlowAdapter = {
  model: "LocalPassPasswordGenerationFlow",
  invariants: [
    "ArmedWithConsent",
    "RevocationClearsCustody",
    "StrongOutput",
    "OnePlacement",
    "Custody",
    "CaptureBound",
    "CompletePlacement",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const route = assertAllowed(trace.initialState?.route ?? "pc", ["pc", "editor", "browser"], "Route");
    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Arm": {
          const gesture = params.gesture !== undefined ? Boolean(params.gesture) : true;
          const src = assertAllowed(
            params.source ?? defaultFlowSource(route),
            ["topForm", "unlockedEditor", "qualifiedBrowser", "other"],
            "Arm source"
          );
          const permission = params.permission !== undefined ? Boolean(params.permission) : true;
          const peer = params.peer !== undefined ? Boolean(params.peer) : true;
          const lan = params.lan !== undefined ? Boolean(params.lan) : true;
          const recovery = params.recovery !== undefined ? Boolean(params.recovery) : true;
          if (isAllowDecision(ev.decision)) {
            clauses.push(buildFlowActionExpr("Arm", params, route));
            clauses.push(`s'.phase = "armed"`);
            desc = `Arm(${src}, gesture=${gesture}) must satisfy route admission and consent`;
          } else {
            clauses.push(
              `~(s.phase = "idle" /\\ ${tlaBool(gesture)} /\\ Eligible(${tlaStr(src)}, ${tlaBool(permission)}, ${tlaBool(peer)}, ${tlaBool(lan)}, ${tlaBool(recovery)}))`
            );
            clauses.push("UNCHANGED s");
            desc = `Arm(${src}, gesture=${gesture}) must be rejected when consent or admission fails`;
          }
          break;
        }
        case "Draw": {
          const policyFloor = params.policyFloor !== undefined ? Boolean(params.policyFloor) : true;
          const csprngOk = params.csprngOk !== undefined ? Boolean(params.csprngOk) : true;
          if (isAllowDecision(ev.decision)) {
            clauses.push(buildFlowActionExpr("Draw", params, route));
            clauses.push(`s'.phase = "ready"`);
            desc = `Draw(policyFloor=${policyFloor}, csprngOk=${csprngOk}) requires >= 128-bit floor and healthy CSPRNG`;
          } else {
            clauses.push(`~(s.phase = "armed" /\\ ${tlaBool(policyFloor)} /\\ ${tlaBool(csprngOk)})`);
            clauses.push("UNCHANGED s");
            desc = "Draw must be rejected when policy floor or CSPRNG fails";
          }
          break;
        }
        case "PlaceFirst": {
          const pair = params.pair !== undefined ? Boolean(params.pair) : false;
          if (isAllowDecision(ev.decision)) {
            clauses.push(buildFlowActionExpr("PlaceFirst", params, route));
            clauses.push(`s'.phase = "first"`);
            desc = `PlaceFirst(pair=${pair}) must enforce single-placement and target binding`;
          } else {
            clauses.push(
              `~((Web \\/ ~${tlaBool(pair)}) /\\ s.phase \\in {"ready","filled"} /\\ s.placements = 0 /\\ s.account = "A" /\\ s.routeEpoch = 0)`
            );
            clauses.push("UNCHANGED s");
            desc = `PlaceFirst(pair=${pair}) must be rejected after prior placement or target/route change`;
          }
          break;
        }
        case "FinishPlacement": {
          const confirm = params.confirm !== undefined ? Boolean(params.confirm) : false;
          if (isAllowDecision(ev.decision)) {
            clauses.push(buildFlowActionExpr("FinishPlacement", params, route));
            clauses.push(`s'.phase = "filled"`);
            desc = `FinishPlacement(confirm=${confirm}) must match needSecond on the same target`;
          } else {
            clauses.push(`~(s.phase = "first" /\\ SameTarget /\\ ${tlaBool(confirm)} = s.needSecond)`);
            clauses.push("UNCHANGED s");
            desc = `FinishPlacement(confirm=${confirm}) must be rejected when target changed or confirmation mismatched`;
          }
          break;
        }
        case "Edit":
          clauses.push("Edit");
          clauses.push(`s'.field = "edited"`);
          desc = "Edit must mark filled web field as edited";
          break;
        case "Capture":
          if (isAllowDecision(ev.decision)) {
            clauses.push("Capture");
            clauses.push(`s'.phase = "handoff"`);
            desc = "Capture must hand off current field value only while target matches and phone is active";
          } else {
            clauses.push(`~(s.phase = "filled" /\\ SameTarget /\\ s.phone)`);
            clauses.push("UNCHANGED s");
            desc = "Capture must be rejected after revocation or target change";
          }
          break;
        case "Change": {
          const which = assertAllowed(params.which ?? "account", ["account", "navigation", "revoke"], "Change target");
          clauses.push(`Change(${tlaStr(which)})`);
          desc = `Change(${which}) must reflect environment drift`;
          break;
        }
        case "Invalidate":
          clauses.push("Invalidate");
          clauses.push(`s'.phase = "closed"`);
          desc = "Invalidate must immediately close flow and clear custody";
          break;
        case "ServiceAccepts":
          clauses.push("ServiceAccepts");
          clauses.push("s'.siteAccepted = TRUE");
          desc = "ServiceAccepts records site acceptance after web placement";
          break;
        case "Close":
          clauses.push("Close");
          clauses.push(`s'.phase = "closed"`);
          desc = "Close must transition flow to closed with empty custody";
          break;
        case "RetryPartial":
          if (isAllowDecision(ev.decision)) {
            clauses.push("RetryPartial");
            desc = 'RetryPartial is forbidden under Fault="none" (NoUndoExposure)';
          } else {
            clauses.push(`s.phase = "first" /\\ Fault /= "partialRetry"`);
            clauses.push("UNCHANGED s");
            desc = "RetryPartial must be rejected after partial placement";
          }
          break;
        default:
          throw new Error(`Unknown LocalPassPasswordGenerationFlow action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.phase === "string") {
        clauses.push(`s'.phase = ${tlaStr(ev.expectedState.phase)}`);
      }
      if (typeof ev.expectedState?.placements === "number") {
        clauses.push(`s'.placements = ${ev.expectedState.placements}`);
      }
      if (typeof ev.expectedState?.field === "string") {
        clauses.push(`s'.field = ${tlaStr(ev.expectedState.field)}`);
      }
      if (typeof ev.expectedState?.snapshot === "string") {
        clauses.push(`s'.snapshot = ${tlaStr(ev.expectedState.snapshot)}`);
      }
      if (typeof ev.expectedState?.second === "boolean") {
        clauses.push(`s'.second = ${tlaBool(ev.expectedState.second)}`);
      }
      if (typeof ev.expectedState?.siteAccepted === "boolean") {
        clauses.push(`s'.siteAccepted = ${tlaBool(ev.expectedState.siteAccepted)}`);
      }
      if (typeof ev.expectedState?.partialAbort === "boolean") {
        clauses.push(`s'.partialAbort = ${tlaBool(ev.expectedState.partialAbort)}`);
      }
      if (typeof ev.expectedState?.captureAllowed === "boolean") {
        clauses.push(`s'.captureAllowed = ${tlaBool(ev.expectedState.captureAllowed)}`);
      }
      if (typeof ev.expectedState?.strong === "boolean") {
        clauses.push(`s'.strong = ${tlaBool(ev.expectedState.strong)}`);
      }
      if (typeof ev.expectedState?.signal === "boolean") {
        clauses.push(`s'.signal = ${tlaBool(ev.expectedState.signal)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildGenerationWrapperSpec({
      model: this.model,
      moduleId,
      stateVar: "s",
      invariants: this.invariants,
      initClauses: ["Init"],
      steps,
      extraCfg: `CONSTANT Route = ${tlaStr(route)}\n`,
    });
  },
};

function buildDraftExpr(params, prefix = "") {
  const op = Number.isInteger(params.grantOp) ? params.grantOp : 1;
  const rev = Number.isInteger(params.grantRev) ? params.grantRev : 0;
  const target = assertAllowed(params.grantTarget ?? "A", ["A", "B", "empty"], "grantTarget");
  const mode = assertAllowed(params.grantMode ?? "create", ["create", "replace"], "grantMode");
  const valueTag = assertAllowed(params.grantValueTag ?? "same", ["same", "edited", "empty"], "grantValueTag");
  const meta = Number.isInteger(params.grantMeta) ? params.grantMeta : 0;
  const expectedHead = Number.isInteger(params.grantExpectedHead) ? params.grantExpectedHead : 0;
  return `${prefix}Draft(${op}, ${rev}, ${tlaStr(target)}, ${tlaStr(mode)}, ${tlaStr(valueTag)}, ${meta}, ${expectedHead})`;
}

export const localPassPasswordGenerationWriteAdapter = {
  model: "LocalPassPasswordGenerationWrite",
  invariants: [
    "EveryWriteAuthorized",
    "CompatibleWrites",
    "VaultOnlyAfterCommit",
    "RecoverableReplacement",
  ],
  buildTraceCheckSpec(trace, moduleId) {
    const initClauses = ["Init"];
    if (trace.initialState?.mode !== undefined) {
      const mode = assertAllowed(trace.initialState.mode, ["create", "replace"], "initialState.mode");
      initClauses.push(`s.d.mode = ${tlaStr(mode)}`);
    }
    if (trace.initialState?.layout !== undefined) {
      const layout = assertAllowed(
        trace.initialState.layout,
        ["absent", "prior", "duplicate"],
        "initialState.layout"
      );
      initClauses.push(`s.layout = ${tlaStr(layout)}`);
    }
    if (trace.initialState?.pin !== undefined) {
      initClauses.push(`s.pin = ${tlaBool(Boolean(trace.initialState.pin))}`);
    }

    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "Issue": {
          const ok = params.confirmed !== undefined ? Boolean(params.confirmed) : true;
          if (isAllowDecision(ev.decision)) {
            clauses.push(`Issue(${tlaBool(ok)})`);
            clauses.push(`s'.phase = "prompt"`);
            desc = `Issue(confirmed=${ok}) must require confirmed draft outcome`;
          } else {
            clauses.push(`~(s.phase = "draft" /\\ ${tlaBool(ok)})`);
            clauses.push("UNCHANGED s");
            desc = `Issue(confirmed=${ok}) must be rejected when outcome is unconfirmed`;
          }
          break;
        }
        case "Reply": {
          const hasExplicitGrant = params.grantOp !== undefined;
          const matchCurrent = params.matchCurrent !== undefined ? Boolean(params.matchCurrent) : true;
          if (isAllowDecision(ev.decision)) {
            if (hasExplicitGrant) {
              const draftExpr = buildDraftExpr(params);
              clauses.push(`Reply(${draftExpr})`);
            } else if (matchCurrent) {
              clauses.push(`\\E g \\in s.pending : g = s.d /\\ Reply(g)`);
            } else {
              clauses.push(`\\E g \\in s.pending : g # s.d /\\ Reply(g)`);
            }
            clauses.push(`s'.phase = "authorized"`);
            desc = "Reply must authorize only when pending grant exactly matches current draft";
          } else {
            if (hasExplicitGrant) {
              const draftExpr = buildDraftExpr(params);
              clauses.push(`Reply(${draftExpr})`);
            } else {
              clauses.push(`\\E g \\in s.pending : g # s.d /\\ Reply(g)`);
            }
            clauses.push("s'.phase = s.phase");
            desc = "Reply must reject stale or foreign-twin pending grant without authorizing";
          }
          break;
        }
        case "SpuriousCallback":
          if (isAllowDecision(ev.decision)) {
            clauses.push("SpuriousCallback");
            desc = 'SpuriousCallback is forbidden under Fault="none"';
          } else {
            clauses.push(`s.phase = "prompt" /\\ Fault /= "noBiometric"`);
            clauses.push("UNCHANGED s");
            desc = "SpuriousCallback must be rejected without biometric grant";
          }
          break;
        case "Revise": {
          const what = assertAllowed(params.what ?? "password", ["metadata", "password", "regenerate"], "Revise kind");
          clauses.push(`Revise(${tlaStr(what)})`);
          clauses.push(`s'.phase = "draft"`);
          desc = `Revise(${what}) must bump revision and revoke any prior authorization`;
          break;
        }
        case "StartOther":
          clauses.push("StartOther");
          clauses.push("s'.d.op = 2");
          desc = "StartOther starts op 2 on target B and clears grant";
          break;
        case "OtherWrite":
          clauses.push("OtherWrite");
          clauses.push("s'.head = 1");
          desc = "OtherWrite advances vault head to 1";
          break;
        case "Close":
          clauses.push("Close");
          clauses.push(`s'.phase = "closed"`);
          desc = "Close clears grant and closes draft";
          break;
        case "Reject": {
          const room = params.room !== undefined ? Boolean(params.room) : true;
          clauses.push(`Reject(${tlaBool(room)})`);
          clauses.push(`s'.phase = "closed"`);
          desc = `Reject(room=${room}) must close incompatible, stale, or over-capacity authorized draft`;
          break;
        }
        case "Commit": {
          const room = params.room !== undefined ? Boolean(params.room) : true;
          if (isAllowDecision(ev.decision)) {
            clauses.push(`Commit(${tlaBool(room)})`);
            clauses.push(`s'.phase = "done"`);
            desc = `Commit(room=${room}) requires authorized matching grant, compatibility, history fit, and fresh head`;
          } else {
            clauses.push(
              `~(Compatible /\\ Fits(${tlaBool(room)}) /\\ s.phase = "authorized" /\\ s.grant = s.d /\\ s.confirmed /\\ s.head = s.d.expectedHead)`
            );
            clauses.push("UNCHANGED s");
            desc = `Commit(room=${room}) must be rejected when authorization, compatibility, fit, or head check fails`;
          }
          break;
        }
        case "PrematureWrite":
          if (isAllowDecision(ev.decision)) {
            clauses.push("PrematureWrite");
            desc = 'PrematureWrite is forbidden under Fault="none"';
          } else {
            clauses.push(`s.phase = "draft" /\\ Fault /= "earlyWrite"`);
            clauses.push("UNCHANGED s");
            desc = "PrematureWrite must be rejected before authorization";
          }
          break;
        case "LateWrite":
          if (isAllowDecision(ev.decision)) {
            clauses.push("LateWrite");
            desc = 'LateWrite is forbidden under Fault="none"';
          } else {
            clauses.push(`s.phase = "closed" /\\ Fault /= "afterClose"`);
            clauses.push("UNCHANGED s");
            desc = "LateWrite must be rejected after close";
          }
          break;
        default:
          throw new Error(`Unknown LocalPassPasswordGenerationWrite action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.phase === "string") {
        clauses.push(`s'.phase = ${tlaStr(ev.expectedState.phase)}`);
      }
      if (typeof ev.expectedState?.reason === "string") {
        clauses.push(`s'.reason = ${tlaStr(ev.expectedState.reason)}`);
      }
      if (typeof ev.expectedState?.head === "number") {
        clauses.push(`s'.head = ${ev.expectedState.head}`);
      }
      if (typeof ev.expectedState?.op === "number") {
        clauses.push(`s'.d.op = ${ev.expectedState.op}`);
      }
      if (typeof ev.expectedState?.rev === "number") {
        clauses.push(`s'.d.rev = ${ev.expectedState.rev}`);
      }
      if (typeof ev.expectedState?.confirmed === "boolean") {
        clauses.push(`s'.confirmed = ${tlaBool(ev.expectedState.confirmed)}`);
      }
      if (typeof ev.expectedState?.rejectedTwin === "boolean") {
        clauses.push(`s'.rejectedTwin = ${tlaBool(ev.expectedState.rejectedTwin)}`);
      }
      if (typeof ev.expectedState?.writesLen === "number") {
        clauses.push(`Len(s'.writes) = ${ev.expectedState.writesLen}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildGenerationWrapperSpec({
      model: this.model,
      moduleId,
      stateVar: "s",
      invariants: this.invariants,
      initClauses,
      steps,
    });
  },
};

export const localPassPasswordGenerationSaveAdapter = {
  model: "LocalPassPasswordGenerationSave",
  invariants: ["StoredMatchesHandoff", "VaultAwaitsHandoff"],
  buildTraceCheckSpec(trace, moduleId) {
    const route = assertAllowed(trace.initialState?.route ?? "pc", ["pc", "editor", "browser"], "Route");
    const initClauses = ["Init"];
    if (trace.initialState?.mode !== undefined) {
      const mode = assertAllowed(trace.initialState.mode, ["create", "replace"], "initialState.mode");
      initClauses.push(`w.d.mode = ${tlaStr(mode)}`);
    }
    if (trace.initialState?.layout !== undefined) {
      const layout = assertAllowed(
        trace.initialState.layout,
        ["absent", "prior", "duplicate"],
        "initialState.layout"
      );
      initClauses.push(`w.layout = ${tlaStr(layout)}`);
    }
    if (trace.initialState?.pin !== undefined) {
      initClauses.push(`w.pin = ${tlaBool(Boolean(trace.initialState.pin))}`);
    }

    const steps = trace.events.map((ev, idx) => {
      const params = ev.params ?? {};
      const clauses = [];
      let desc = `${ev.action} (${ev.decision})`;

      switch (ev.action) {
        case "FlowStep": {
          clauses.push("FlowStep");
          if (typeof params.subAction === "string") {
            clauses.push(buildFlowActionExpr(params.subAction, params, route, "F!"));
            desc = `FlowStep(${params.subAction}) must advance flow before handoff`;
          } else {
            desc = "FlowStep must advance flow before handoff";
          }
          break;
        }
        case "WriterStep": {
          clauses.push("WriterStep");
          if (typeof params.subAction === "string") {
            switch (params.subAction) {
              case "Issue":
                clauses.push("W!Issue(TRUE)");
                break;
              case "Reply":
                clauses.push(`\\E g \\in w.pending : g = w.d /\\ W!Reply(g) /\\ w'.phase = "authorized"`);
                break;
              case "OtherWrite":
                clauses.push("W!OtherWrite");
                break;
              case "Close":
                clauses.push("W!Close");
                break;
              case "Commit": {
                const room = params.room !== undefined ? Boolean(params.room) : true;
                clauses.push(`W!Commit(${tlaBool(room)})`);
                break;
              }
              case "Reject": {
                const room = params.room !== undefined ? Boolean(params.room) : true;
                clauses.push(`W!Reject(${tlaBool(room)})`);
                break;
              }
              default:
                throw new Error(
                  `Unknown LocalPassPasswordGenerationSave WriterStep subAction "${params.subAction}".`
                );
            }
            desc = `WriterStep(${params.subAction}) must execute only after handoff`;
          } else {
            desc = "WriterStep must execute only after handoff";
          }
          break;
        }
        case "AbortFlow":
          clauses.push("AbortFlow");
          clauses.push(`f'.phase = "closed"`);
          desc = "AbortFlow must close flow before handoff without mutating vault";
          break;
        case "AbortWrite":
          clauses.push("AbortWrite");
          clauses.push(`w'.phase = "closed"`);
          desc = "AbortWrite must close writer after handoff without mutating vault";
          break;
        case "RaceBeforeCapture":
          clauses.push("RaceBeforeCapture");
          clauses.push("w'.head = 1");
          desc = "RaceBeforeCapture models concurrent vault write while flow is active";
          break;
        default:
          throw new Error(`Unknown LocalPassPasswordGenerationSave action "${ev.action}".`);
      }

      if (typeof ev.expectedState?.flowPhase === "string") {
        clauses.push(`f'.phase = ${tlaStr(ev.expectedState.flowPhase)}`);
      }
      if (typeof ev.expectedState?.writerPhase === "string") {
        clauses.push(`w'.phase = ${tlaStr(ev.expectedState.writerPhase)}`);
      }
      if (typeof ev.expectedState?.staleAtCapture === "boolean") {
        clauses.push(`staleAtCapture' = ${tlaBool(ev.expectedState.staleAtCapture)}`);
      }
      if (typeof ev.expectedState?.writerReason === "string") {
        clauses.push(`w'.reason = ${tlaStr(ev.expectedState.writerReason)}`);
      }
      if (typeof ev.expectedState?.writerHead === "number") {
        clauses.push(`w'.head = ${ev.expectedState.writerHead}`);
      }
      if (typeof ev.expectedState?.handoffValue === "string") {
        clauses.push(`w'.d.value = ${tlaStr(ev.expectedState.handoffValue)}`);
      }
      if (typeof ev.expectedState?.handoffTarget === "string") {
        clauses.push(`w'.d.target = ${tlaStr(ev.expectedState.handoffTarget)}`);
      }

      const body = [`traceIdx = ${idx}`, ...clauses, `traceIdx' = ${idx + 1}`]
        .map((line) => `    /\\ ${line}`)
        .join("\n");
      return { block: `Step_${idx} ==\n${body}`, desc };
    });

    return buildGenerationWrapperSpec({
      model: this.model,
      moduleId,
      stateVar: "vars",
      invariants: this.invariants,
      initClauses,
      steps,
      extraCfg: `CONSTANT Route = ${tlaStr(route)}\n`,
    });
  },
};
