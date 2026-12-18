#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateHygiene } from "./hygiene.mjs";
import { SCHEMA_VERSION, validateSchema } from "./schema.mjs";
import { checkTrace, checkTracesParallel } from "./trace-checker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const SCENARIOS_DIR = path.join(__dirname, "scenarios");

/**
 * Built-in bounded scenario blueprints derived from the TLA+ models.
 * Every scenario is verified against TLC before being exported.
 */
function buildBlueprintScenarios() {
  return [
    {
      model: "LocalPassProtocol",
      feature: "core-protocol",
      scenarios: [
        {
          scenarioId: "proto-success-biometric-fill",
          category: "success",
          description: "Paired peer sends valid fill request, user approves with biometric, credential delivered within 5000ms TTL.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-proto-success-01",
            model: "LocalPassProtocol",
            feature: "core-protocol",
            events: [
              {
                step: 0,
                action: "SendFillRequest",
                decision: "allow",
                logicalTime: 1,
                ids: {
                  peerId: "pc1",
                  reqId: "1",
                  originId: "origin-bank",
                  targetId: "origin-bank",
                },
                expectedState: { pendingReq: "active" },
              },
              {
                step: 1,
                action: "PhoneBiometricApprove",
                decision: "complete",
                logicalTime: 2,
                ids: {
                  peerId: "pc1",
                  reqId: "1",
                  originId: "origin-bank",
                  targetId: "origin-bank",
                },
                params: { biometricApproved: true, ttlMs: 5000 },
                expectedState: { deliveredCount: 1, pendingReq: "none", vaultLocked: true },
              },
            ],
          },
        },
        {
          scenarioId: "proto-refusal-replay-and-deny",
          category: "refusal",
          description: "Paired peer request is denied by user on Phone, and subsequent Dolev-Yao replay is rejected by ReplayGuard.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-proto-refusal-01",
            model: "LocalPassProtocol",
            feature: "core-protocol",
            events: [
              {
                step: 0,
                action: "SendFillRequest",
                decision: "allow",
                logicalTime: 1,
                ids: {
                  peerId: "pc1",
                  reqId: "1",
                  originId: "origin-bank",
                  targetId: "origin-bank",
                },
              },
              {
                step: 1,
                action: "PhoneDeny",
                decision: "deny",
                logicalTime: 2,
                ids: { peerId: "pc1", reqId: "1" },
                expectedState: { deliveredCount: 0, pendingReq: "none", vaultLocked: true },
              },
              {
                step: 2,
                action: "AttackerReplay",
                decision: "reject",
                logicalTime: 3,
                ids: { peerId: "pc1", reqId: "1" },
                expectedState: { deliveredCount: 0, pendingReq: "none" },
              },
            ],
          },
        },
        {
          scenarioId: "proto-target-change-cross-origin",
          category: "target-change",
          description: "Cross-origin iframe / target mismatch request is rejected before reaching pending approval.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-proto-target-01",
            model: "LocalPassProtocol",
            feature: "core-protocol",
            events: [
              {
                step: 0,
                action: "SendFillRequest",
                decision: "reject",
                logicalTime: 1,
                ids: {
                  peerId: "pc1",
                  reqId: "1",
                  originId: "origin-bank",
                  targetId: "origin-phish",
                },
                expectedState: { pendingReq: "none", deliveredCount: 0 },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassPasswordSave",
      feature: "password-save",
      scenarios: [
        {
          scenarioId: "save-success-replace",
          category: "success",
          description: "Verified password save quote, capture, service confirm, biometric grant, commit, and receipt.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-save-success-01",
            model: "LocalPassPasswordSave",
            feature: "password-save",
            initialState: { primaryVaultState: "old" },
            events: [
              {
                step: 0,
                action: "Quote",
                decision: "allow",
                logicalTime: 1,
                ids: { reqId: "1" },
                params: { channel: "pc" },
                expectedState: { phase: "quoted" },
              },
              {
                step: 1,
                action: "Capture",
                decision: "allow",
                logicalTime: 2,
                ids: { reqId: "1", accountId: "primary" },
                params: { mode: "replace", source: "verified", valueTag: "new1" },
                expectedState: { phase: "candidate" },
              },
              {
                step: 2,
                action: "ConfirmServiceSuccess",
                decision: "accept",
                logicalTime: 3,
                ids: { reqId: "1" },
                expectedState: { phase: "review" },
              },
              {
                step: 3,
                action: "Biometric",
                decision: "allow",
                logicalTime: 4,
                ids: { reqId: "1" },
                params: { approvedReqId: "1", biometricApproved: true },
                expectedState: { phase: "ready" },
              },
              {
                step: 4,
                action: "Commit",
                decision: "complete",
                logicalTime: 5,
                ids: { reqId: "1" },
                expectedState: { phase: "awaitingAck", head: 1 },
              },
              {
                step: 5,
                action: "Receipt",
                decision: "complete",
                logicalTime: 6,
                ids: { reqId: "1" },
                params: { nextPhase: "reported" },
                expectedState: { phase: "reported" },
              },
            ],
          },
        },
        {
          scenarioId: "save-cancellation-owner",
          category: "cancellation",
          description: "Owner cancels PC save operation before commit; grant is cleared and phase becomes cancelled.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-save-cancel-01",
            model: "LocalPassPasswordSave",
            feature: "password-save",
            initialState: { primaryVaultState: "old" },
            events: [
              {
                step: 0,
                action: "Quote",
                decision: "allow",
                logicalTime: 1,
                ids: { reqId: "1" },
                params: { channel: "pc" },
              },
              {
                step: 1,
                action: "Capture",
                decision: "allow",
                logicalTime: 2,
                ids: { reqId: "1", accountId: "primary" },
                params: { mode: "replace", source: "verified", valueTag: "new1" },
              },
              {
                step: 2,
                action: "Cancel",
                decision: "cancel",
                logicalTime: 3,
                ids: { reqId: "1" },
                params: { isOwner: true },
                expectedState: { phase: "cancelled" },
              },
            ],
          },
        },
        {
          scenarioId: "save-refusal-use-cached-key",
          category: "refusal",
          description: "Cached-key bypass in review phase is rejected; save completes only after fresh per-operation biometric grant.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-save-cached-key-01",
            model: "LocalPassPasswordSave",
            feature: "password-save",
            initialState: { primaryVaultState: "old" },
            events: [
              {
                step: 0,
                action: "Quote",
                decision: "allow",
                logicalTime: 1,
                ids: { reqId: "1" },
                params: { channel: "pc" },
                expectedState: { phase: "quoted" },
              },
              {
                step: 1,
                action: "Capture",
                decision: "allow",
                logicalTime: 2,
                ids: { reqId: "1", accountId: "primary" },
                params: { mode: "replace", source: "verified", valueTag: "new1" },
                expectedState: { phase: "candidate" },
              },
              {
                step: 2,
                action: "ConfirmServiceSuccess",
                decision: "accept",
                logicalTime: 3,
                ids: { reqId: "1" },
                expectedState: { phase: "review" },
              },
              {
                step: 3,
                action: "UseCachedKey",
                decision: "reject",
                logicalTime: 4,
                ids: { reqId: "1" },
                expectedState: { phase: "review", head: 0 },
              },
              {
                step: 4,
                action: "Biometric",
                decision: "allow",
                logicalTime: 5,
                ids: { reqId: "1" },
                params: { approvedReqId: "1", biometricApproved: true },
                expectedState: { phase: "ready" },
              },
              {
                step: 5,
                action: "Commit",
                decision: "complete",
                logicalTime: 6,
                ids: { reqId: "1" },
                expectedState: { phase: "awaitingAck", head: 1 },
              },
              {
                step: 6,
                action: "Receipt",
                decision: "complete",
                logicalTime: 7,
                ids: { reqId: "1" },
                params: { nextPhase: "reported" },
                expectedState: { phase: "reported" },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassPasswordSaveIngress",
      feature: "password-save-ingress",
      scenarios: [
        {
          scenarioId: "ingress-timeout-ttl-expiry",
          category: "timeout",
          description: "Staged PC save secret expires after 5 logical ticks and subsequent delivery is rejected.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-ingress-timeout-01",
            model: "LocalPassPasswordSaveIngress",
            feature: "password-save-ingress",
            events: [
              { step: 0, action: "Enable", decision: "allow", logicalTime: 1 },
              { step: 1, action: "Arm", decision: "allow", logicalTime: 2, params: { gesture: true } },
              { step: 2, action: "Capture", decision: "allow", logicalTime: 3 },
              { step: 3, action: "Tick", decision: "noop", logicalTime: 4 },
              { step: 4, action: "Tick", decision: "noop", logicalTime: 5 },
              { step: 5, action: "Tick", decision: "noop", logicalTime: 6 },
              { step: 6, action: "Tick", decision: "noop", logicalTime: 7 },
              {
                step: 7,
                action: "Tick",
                decision: "timeout",
                logicalTime: 8,
                expectedState: { phase: "closed" },
              },
              {
                step: 8,
                action: "Deliver",
                decision: "reject",
                logicalTime: 9,
                expectedState: { phase: "closed" },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassAutofill",
      feature: "autofill",
      scenarios: [
        {
          scenarioId: "autofill-success-approval",
          category: "success",
          description: "Browser initiates login fill, Phone approves acc1, response received and delivered within TTL.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-autofill-success-01",
            model: "LocalPassAutofill",
            feature: "autofill",
            events: [
              {
                step: 0,
                action: "StartFillRequest",
                decision: "allow",
                logicalTime: 0,
                ids: { reqId: "1", originId: "origin-bank" },
                params: { credentialKind: "login" },
                expectedState: { phase: "requested", activeReqId: 1 },
              },
              {
                step: 1,
                action: "PhoneApprove",
                decision: "accept",
                logicalTime: 0,
                ids: { accountId: "acc1" },
                expectedState: { phonePendingStatus: "APPROVED" },
              },
              {
                step: 2,
                action: "ReceivePhoneResponse",
                decision: "allow",
                logicalTime: 0,
                expectedState: { phase: "received", hasPcResponse: true },
              },
              {
                step: 3,
                action: "DeliverCredential",
                decision: "complete",
                logicalTime: 1,
                expectedState: { phase: "delivered", deliveredCount: 1, activeReqId: 0, hasPcResponse: false },
              },
            ],
          },
        },
        {
          scenarioId: "autofill-timeout-late-response",
          category: "timeout",
          description: "Request times out after deadline ticks; late Phone approval is discarded on arrival.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-autofill-timeout-01",
            model: "LocalPassAutofill",
            feature: "autofill",
            events: [
              {
                step: 0,
                action: "StartFillRequest",
                decision: "allow",
                logicalTime: 0,
                ids: { reqId: "1", originId: "origin-bank" },
                params: { credentialKind: "login" },
                expectedState: { phase: "requested" },
              },
              { step: 1, action: "Tick", decision: "noop", logicalTime: 1 },
              { step: 2, action: "Tick", decision: "noop", logicalTime: 2 },
              {
                step: 3,
                action: "ExpireRequest",
                decision: "timeout",
                logicalTime: 2,
                expectedState: { phase: "timedOut", activeReqId: 0 },
              },
              {
                step: 4,
                action: "PhoneApprove",
                decision: "accept",
                logicalTime: 2,
                ids: { accountId: "acc1" },
              },
              {
                step: 5,
                action: "ReceivePhoneResponse",
                decision: "reject",
                logicalTime: 2,
                expectedState: { phase: "timedOut", deliveredCount: 0, hasPcResponse: false },
              },
            ],
          },
        },
        {
          scenarioId: "autofill-cancellation",
          category: "cancellation",
          description: "PC cancels active fill request before response arrives; activeReqId is cleared.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-autofill-cancel-01",
            model: "LocalPassAutofill",
            feature: "autofill",
            events: [
              {
                step: 0,
                action: "StartFillRequest",
                decision: "allow",
                logicalTime: 0,
                ids: { reqId: "1", originId: "origin-bank" },
                params: { credentialKind: "login" },
                expectedState: { phase: "requested" },
              },
              {
                step: 1,
                action: "CancelRequest",
                decision: "cancel",
                logicalTime: 0,
                expectedState: { phase: "cancelled", activeReqId: 0, hasPcResponse: false },
              },
            ],
          },
        },
        {
          scenarioId: "autofill-target-change-discard",
          category: "target-change",
          description: "Browser navigates to another origin before DOM injection; transient credential is discarded.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-autofill-target-change-01",
            model: "LocalPassAutofill",
            feature: "autofill",
            events: [
              {
                step: 0,
                action: "StartFillRequest",
                decision: "allow",
                logicalTime: 0,
                ids: { reqId: "1", originId: "origin-bank" },
                params: { credentialKind: "login" },
              },
              {
                step: 1,
                action: "PhoneApprove",
                decision: "accept",
                logicalTime: 0,
                ids: { accountId: "acc1" },
              },
              {
                step: 2,
                action: "ReceivePhoneResponse",
                decision: "allow",
                logicalTime: 0,
                expectedState: { phase: "received", hasPcResponse: true },
              },
              {
                step: 3,
                action: "ChangeOrigin",
                decision: "abort",
                logicalTime: 0,
                ids: { originId: "origin-other" },
              },
              {
                step: 4,
                action: "DiscardCredential",
                decision: "abort",
                logicalTime: 0,
                expectedState: { phase: "discarded", deliveredCount: 0, activeReqId: 0, hasPcResponse: false },
              },
            ],
          },
        },
        {
          scenarioId: "autofill-ttl-expiry-discard",
          category: "timeout",
          description: "Transient credential exceeds CredTtl before DOM injection and is discarded without delivery.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-autofill-ttl-discard-01",
            model: "LocalPassAutofill",
            feature: "autofill",
            events: [
              {
                step: 0,
                action: "StartFillRequest",
                decision: "allow",
                logicalTime: 0,
                ids: { reqId: "1", originId: "origin-bank" },
                params: { credentialKind: "login" },
              },
              {
                step: 1,
                action: "PhoneApprove",
                decision: "accept",
                logicalTime: 0,
                ids: { accountId: "acc1" },
              },
              {
                step: 2,
                action: "ReceivePhoneResponse",
                decision: "allow",
                logicalTime: 0,
                expectedState: { phase: "received", hasPcResponse: true },
              },
              { step: 3, action: "Tick", decision: "noop", logicalTime: 1 },
              { step: 4, action: "Tick", decision: "noop", logicalTime: 2 },
              {
                step: 5,
                action: "DiscardCredential",
                decision: "timeout",
                logicalTime: 2,
                expectedState: { phase: "discarded", deliveredCount: 0, activeReqId: 0, hasPcResponse: false },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassPasswordGenerationFlow",
      feature: "password-generation",
      scenarios: [
        {
          scenarioId: "gen-flow-pc-paired-handoff",
          category: "success",
          description: "PC route arms with explicit gesture, draws >=128-bit password, places paired fields, observes service acceptance, and captures handoff.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-flow-success-01",
            model: "LocalPassPasswordGenerationFlow",
            feature: "password-generation",
            initialState: { route: "pc" },
            events: [
              {
                step: 0,
                action: "Arm",
                decision: "allow",
                logicalTime: 1,
                params: { gesture: true, source: "topForm" },
                expectedState: { phase: "armed" },
              },
              {
                step: 1,
                action: "Draw",
                decision: "allow",
                logicalTime: 2,
                params: { policyFloor: true, csprngOk: true },
                expectedState: { phase: "ready", strong: true },
              },
              {
                step: 2,
                action: "PlaceFirst",
                decision: "allow",
                logicalTime: 3,
                params: { pair: true },
                expectedState: { phase: "first", placements: 1, field: "generated" },
              },
              {
                step: 3,
                action: "FinishPlacement",
                decision: "complete",
                logicalTime: 4,
                params: { confirm: true },
                expectedState: { phase: "filled", second: true },
              },
              {
                step: 4,
                action: "ServiceAccepts",
                decision: "accept",
                logicalTime: 5,
                expectedState: { siteAccepted: true },
              },
              {
                step: 5,
                action: "Capture",
                decision: "complete",
                logicalTime: 6,
                expectedState: { phase: "handoff", captureAllowed: true, snapshot: "generated" },
              },
            ],
          },
        },
        {
          scenarioId: "gen-flow-revocation-blocks-capture",
          category: "refusal",
          description: "Phone revocation during filled state blocks capture and invalidation clears custody.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-flow-revoke-01",
            model: "LocalPassPasswordGenerationFlow",
            feature: "password-generation",
            initialState: { route: "pc" },
            events: [
              {
                step: 0,
                action: "Arm",
                decision: "allow",
                logicalTime: 1,
                params: { gesture: true, source: "topForm" },
                expectedState: { phase: "armed" },
              },
              {
                step: 1,
                action: "Draw",
                decision: "allow",
                logicalTime: 2,
                params: { policyFloor: true, csprngOk: true },
                expectedState: { phase: "ready" },
              },
              {
                step: 2,
                action: "PlaceFirst",
                decision: "allow",
                logicalTime: 3,
                params: { pair: false },
                expectedState: { phase: "first", placements: 1 },
              },
              {
                step: 3,
                action: "FinishPlacement",
                decision: "complete",
                logicalTime: 4,
                params: { confirm: false },
                expectedState: { phase: "filled" },
              },
              {
                step: 4,
                action: "Change",
                decision: "abort",
                logicalTime: 5,
                params: { which: "revoke" },
              },
              {
                step: 5,
                action: "Capture",
                decision: "reject",
                logicalTime: 6,
                expectedState: { phase: "filled" },
              },
              {
                step: 6,
                action: "Invalidate",
                decision: "abort",
                logicalTime: 7,
                expectedState: { phase: "closed", signal: true },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassPasswordGenerationWrite",
      feature: "password-generation",
      scenarios: [
        {
          scenarioId: "gen-write-replace-preserves-history",
          category: "success",
          description: "Confirmed replacement draft receives bound biometric grant and commits with pinned history retained.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-write-success-01",
            model: "LocalPassPasswordGenerationWrite",
            feature: "password-generation",
            initialState: { mode: "replace", layout: "prior", pin: true },
            events: [
              {
                step: 0,
                action: "Issue",
                decision: "allow",
                logicalTime: 1,
                params: { confirmed: true },
                expectedState: { phase: "prompt", confirmed: true },
              },
              {
                step: 1,
                action: "Reply",
                decision: "allow",
                logicalTime: 2,
                params: { matchCurrent: true },
                expectedState: { phase: "authorized" },
              },
              {
                step: 2,
                action: "Commit",
                decision: "complete",
                logicalTime: 3,
                params: { room: true },
                expectedState: { phase: "done", writesLen: 1 },
              },
            ],
          },
        },
        {
          scenarioId: "gen-write-revise-and-stale-reject",
          category: "target-change",
          description: "Draft revision revokes prior authorization, rejects stale grant reply, and rejects commit after concurrent vault write.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-write-stale-01",
            model: "LocalPassPasswordGenerationWrite",
            feature: "password-generation",
            initialState: { mode: "replace", layout: "prior", pin: true },
            events: [
              {
                step: 0,
                action: "Issue",
                decision: "allow",
                logicalTime: 1,
                params: { confirmed: true },
                expectedState: { phase: "prompt" },
              },
              {
                step: 1,
                action: "Revise",
                decision: "reset",
                logicalTime: 2,
                params: { what: "password" },
                expectedState: { phase: "draft", rev: 1, confirmed: false },
              },
              {
                step: 2,
                action: "Issue",
                decision: "allow",
                logicalTime: 3,
                params: { confirmed: true },
                expectedState: { phase: "prompt", rev: 1 },
              },
              {
                step: 3,
                action: "Reply",
                decision: "reject",
                logicalTime: 4,
                params: { matchCurrent: false },
                expectedState: { phase: "prompt" },
              },
              {
                step: 4,
                action: "Reply",
                decision: "allow",
                logicalTime: 5,
                params: { matchCurrent: true },
                expectedState: { phase: "authorized" },
              },
              {
                step: 5,
                action: "OtherWrite",
                decision: "complete",
                logicalTime: 6,
                expectedState: { head: 1 },
              },
              {
                step: 6,
                action: "Reject",
                decision: "reject",
                logicalTime: 7,
                params: { room: true },
                expectedState: { phase: "closed", reason: "stale" },
              },
            ],
          },
        },
      ],
    },
    {
      model: "LocalPassPasswordGenerationSave",
      feature: "password-generation",
      scenarios: [
        {
          scenarioId: "gen-save-edited-handoff-commit",
          category: "success",
          description: "Composed PC generation flow edits field, hands off edited value to writer, and commits after biometric authorization.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-save-success-01",
            model: "LocalPassPasswordGenerationSave",
            feature: "password-generation",
            initialState: { route: "pc", mode: "replace", layout: "prior", pin: true },
            events: [
              {
                step: 0,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 1,
                params: { subAction: "Arm", gesture: true, source: "topForm" },
                expectedState: { flowPhase: "armed", writerPhase: "draft" },
              },
              {
                step: 1,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 2,
                params: { subAction: "Draw", policyFloor: true, csprngOk: true },
                expectedState: { flowPhase: "ready" },
              },
              {
                step: 2,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 3,
                params: { subAction: "PlaceFirst", pair: false },
                expectedState: { flowPhase: "first" },
              },
              {
                step: 3,
                action: "FlowStep",
                decision: "complete",
                logicalTime: 4,
                params: { subAction: "FinishPlacement", confirm: false },
                expectedState: { flowPhase: "filled" },
              },
              {
                step: 4,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 5,
                params: { subAction: "Edit" },
                expectedState: { flowPhase: "filled" },
              },
              {
                step: 5,
                action: "FlowStep",
                decision: "complete",
                logicalTime: 6,
                params: { subAction: "Capture" },
                expectedState: {
                  flowPhase: "handoff",
                  staleAtCapture: false,
                  handoffValue: "edited",
                  handoffTarget: "A",
                },
              },
              {
                step: 6,
                action: "WriterStep",
                decision: "allow",
                logicalTime: 7,
                params: { subAction: "Issue" },
                expectedState: { writerPhase: "prompt" },
              },
              {
                step: 7,
                action: "WriterStep",
                decision: "allow",
                logicalTime: 8,
                params: { subAction: "Reply" },
                expectedState: { writerPhase: "authorized" },
              },
              {
                step: 8,
                action: "WriterStep",
                decision: "complete",
                logicalTime: 9,
                params: { subAction: "Commit", room: true },
                expectedState: { flowPhase: "handoff", writerPhase: "done" },
              },
            ],
          },
        },
        {
          scenarioId: "gen-save-race-before-capture-rejects-stale",
          category: "target-change",
          description: "Concurrent vault write before capture marks handoff stale and writer rejects commit with stale reason.",
          trace: {
            schemaVersion: SCHEMA_VERSION,
            traceId: "scen-gen-save-stale-01",
            model: "LocalPassPasswordGenerationSave",
            feature: "password-generation",
            initialState: { route: "pc", mode: "replace", layout: "prior", pin: true },
            events: [
              {
                step: 0,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 1,
                params: { subAction: "Arm", gesture: true, source: "topForm" },
                expectedState: { flowPhase: "armed" },
              },
              {
                step: 1,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 2,
                params: { subAction: "Draw", policyFloor: true, csprngOk: true },
                expectedState: { flowPhase: "ready" },
              },
              {
                step: 2,
                action: "RaceBeforeCapture",
                decision: "complete",
                logicalTime: 3,
                expectedState: { writerHead: 1 },
              },
              {
                step: 3,
                action: "FlowStep",
                decision: "allow",
                logicalTime: 4,
                params: { subAction: "PlaceFirst", pair: false },
                expectedState: { flowPhase: "first" },
              },
              {
                step: 4,
                action: "FlowStep",
                decision: "complete",
                logicalTime: 5,
                params: { subAction: "FinishPlacement", confirm: false },
                expectedState: { flowPhase: "filled" },
              },
              {
                step: 5,
                action: "FlowStep",
                decision: "complete",
                logicalTime: 6,
                params: { subAction: "Capture" },
                expectedState: { flowPhase: "handoff", staleAtCapture: true },
              },
              {
                step: 6,
                action: "WriterStep",
                decision: "allow",
                logicalTime: 7,
                params: { subAction: "Issue" },
                expectedState: { writerPhase: "prompt" },
              },
              {
                step: 7,
                action: "WriterStep",
                decision: "allow",
                logicalTime: 8,
                params: { subAction: "Reply" },
                expectedState: { writerPhase: "authorized" },
              },
              {
                step: 8,
                action: "WriterStep",
                decision: "reject",
                logicalTime: 9,
                params: { subAction: "Reject", room: true },
                expectedState: { writerPhase: "closed", writerReason: "stale" },
              },
            ],
          },
        },
      ],
    },
  ];
}

/**
 * Derive bounded scenarios, verify each one against TLC v1.7.4, and optionally
 * write canonical bundles under formal/conformance/scenarios/.
 */
export function deriveAndVerifyScenarios(options = {}) {
  const writeFiles = options.writeFiles !== false;
  const outDir = options.outDir ?? SCENARIOS_DIR;
  const formalDir = options.formalDir;
  const blueprints = buildBlueprintScenarios();
  const bundles = [];

  if (writeFiles) {
    fs.mkdirSync(outDir, { recursive: true });
  }

  for (const group of blueprints) {
    const verifiedScenarios = [];
    for (const sc of group.scenarios) {
      const schemaRes = validateSchema(sc.trace);
      if (!schemaRes.ok) {
        throw new Error(
          `Scenario "${sc.scenarioId}" failed schema validation: ${schemaRes.errors[0].message}`
        );
      }
      const hygieneRes = validateHygiene(sc.trace);
      if (!hygieneRes.ok) {
        throw new Error(
          `Scenario "${sc.scenarioId}" failed hygiene validation: ${hygieneRes.violations[0].message}`
        );
      }
      const tlcRes = checkTrace(sc.trace, { formalDir });
      if (!tlcRes.ok) {
        throw new Error(
          `Scenario "${sc.scenarioId}" is not a valid ${group.model} trace: ${tlcRes.summary}`
        );
      }
      verifiedScenarios.push({
        scenarioId: sc.scenarioId,
        category: sc.category,
        description: sc.description,
        tlcStatesGenerated: tlcRes.tlcStats?.statesGenerated ?? null,
        trace: sc.trace,
        expectedOutcomes: sc.trace.events.map((ev, idx) => ({
          step: idx,
          action: ev.action,
          expectedDecision: ev.decision,
          expectedState: ev.expectedState ?? null,
        })),
      });
    }

    const bundle = {
      schemaVersion: SCHEMA_VERSION,
      model: group.model,
      feature: group.feature,
      tlcVerified: true,
      scenarios: verifiedScenarios,
    };
    bundles.push(bundle);

    if (writeFiles) {
      const outPath = path.join(outDir, `${group.model}.scenarios.json`);
      const nextContent = JSON.stringify(bundle, null, 2) + "\n";
      const existingContent = fs.existsSync(outPath)
        ? fs.readFileSync(outPath, "utf8").replace(/\r\n/g, "\n")
        : null;
      if (existingContent !== nextContent) {
        fs.writeFileSync(outPath, nextContent, "utf8");
      }
    }
  }

  return bundles;
}

/**
 * Parallel async variant of deriveAndVerifyScenarios.
 */
export async function deriveAndVerifyScenariosAsync(options = {}) {
  const writeFiles = options.writeFiles !== false;
  const outDir = options.outDir ?? SCENARIOS_DIR;
  const formalDir = options.formalDir;
  const blueprints = buildBlueprintScenarios();

  const flatItems = [];
  for (const group of blueprints) {
    for (const sc of group.scenarios) {
      const schemaRes = validateSchema(sc.trace);
      if (!schemaRes.ok) {
        throw new Error(
          `Scenario "${sc.scenarioId}" failed schema validation: ${schemaRes.errors[0].message}`
        );
      }
      const hygieneRes = validateHygiene(sc.trace);
      if (!hygieneRes.ok) {
        throw new Error(
          `Scenario "${sc.scenarioId}" failed hygiene validation: ${hygieneRes.violations[0].message}`
        );
      }
      flatItems.push({ group, sc });
    }
  }

  const tlcResults = await checkTracesParallel(
    flatItems.map((item) => item.sc.trace),
    { formalDir }
  );

  const byModel = new Map();
  for (let i = 0; i < flatItems.length; i++) {
    const { group, sc } = flatItems[i];
    const tlcRes = tlcResults[i];
    if (!tlcRes.ok) {
      throw new Error(
        `Scenario "${sc.scenarioId}" is not a valid ${group.model} trace: ${tlcRes.summary}`
      );
    }
    if (!byModel.has(group.model)) {
      byModel.set(group.model, []);
    }
    byModel.get(group.model).push({
      scenarioId: sc.scenarioId,
      category: sc.category,
      description: sc.description,
      tlcStatesGenerated: tlcRes.tlcStats?.statesGenerated ?? null,
      trace: sc.trace,
      expectedOutcomes: sc.trace.events.map((ev, idx) => ({
        step: idx,
        action: ev.action,
        expectedDecision: ev.decision,
        expectedState: ev.expectedState ?? null,
      })),
    });
  }

  if (writeFiles) {
    fs.mkdirSync(outDir, { recursive: true });
  }

  const bundles = [];
  for (const group of blueprints) {
    const bundle = {
      schemaVersion: SCHEMA_VERSION,
      model: group.model,
      feature: group.feature,
      tlcVerified: true,
      scenarios: byModel.get(group.model) ?? [],
    };
    bundles.push(bundle);
    if (writeFiles) {
      const outPath = path.join(outDir, `${group.model}.scenarios.json`);
      const nextContent = JSON.stringify(bundle, null, 2) + "\n";
      const existingContent = fs.existsSync(outPath)
        ? fs.readFileSync(outPath, "utf8").replace(/\r\n/g, "\n")
        : null;
      if (existingContent !== nextContent) {
        fs.writeFileSync(outPath, nextContent, "utf8");
      }
    }
  }
  return bundles;
}

/**
 * Load committed scenario bundles under formal/conformance/scenarios/ and verify
 * schema, secret hygiene, and exact structural alignment against buildBlueprintScenarios()
 * without re-spawning 11 TLC JVMs or rewriting tracked files on disk.
 */
export function loadAndVerifyCommittedScenarioBundles(options = {}) {
  const outDir = options.outDir ?? SCENARIOS_DIR;
  const blueprints = buildBlueprintScenarios();
  const bundles = [];

  for (const group of blueprints) {
    const bundlePath = path.join(outDir, `${group.model}.scenarios.json`);
    if (!fs.existsSync(bundlePath)) {
      throw new Error(
        `Committed scenario bundle missing: ${bundlePath}. Run with --regenerate to derive via TLC.`
      );
    }
    const diskBundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
    if (
      diskBundle.schemaVersion !== SCHEMA_VERSION ||
      diskBundle.model !== group.model ||
      diskBundle.feature !== group.feature ||
      diskBundle.tlcVerified !== true ||
      !Array.isArray(diskBundle.scenarios) ||
      diskBundle.scenarios.length !== group.scenarios.length
    ) {
      throw new Error(
        `Scenario bundle header/count drift in ${bundlePath}. Run with --regenerate to sync via TLC.`
      );
    }
    const hygieneBundle = validateHygiene(diskBundle);
    if (!hygieneBundle.ok) {
      throw new Error(
        `Scenario bundle hygiene violation in ${bundlePath}: ${hygieneBundle.violations[0].message}`
      );
    }

    for (let i = 0; i < group.scenarios.length; i++) {
      const bp = group.scenarios[i];
      const diskSc = diskBundle.scenarios[i];
      const schemaRes = validateSchema(diskSc?.trace);
      if (!schemaRes.ok) {
        throw new Error(
          `Scenario "${bp.scenarioId}" failed schema validation in ${bundlePath}: ${schemaRes.errors[0].message}`
        );
      }
      const expectedOutcomes = bp.trace.events.map((ev, idx) => ({
        step: idx,
        action: ev.action,
        expectedDecision: ev.decision,
        expectedState: ev.expectedState ?? null,
      }));
      if (
        diskSc.scenarioId !== bp.scenarioId ||
        diskSc.category !== bp.category ||
        JSON.stringify(diskSc.trace) !== JSON.stringify(bp.trace) ||
        JSON.stringify(diskSc.expectedOutcomes) !== JSON.stringify(expectedOutcomes) ||
        typeof diskSc.tlcStatesGenerated !== "number" ||
        diskSc.tlcStatesGenerated <= 0
      ) {
        throw new Error(
          `Scenario "${bp.scenarioId}" in ${bundlePath} drifted from blueprint. Run with --regenerate to re-verify via TLC.`
        );
      }
    }
    bundles.push(diskBundle);
  }

  return bundles;
}

/**
 * Create a command-based pluggable implementation runner (for Rust, Extension, or Android).
 * The external command receives the scenario JSON via stdin and must output JSON:
 * { steps: [{ step, action, decision, state? }] }.
 */
export function createCommandRunner({ target, command, args = [], cwd }) {
  return {
    target,
    execute(scenario) {
      const res = spawnSync(command, args, {
        cwd,
        input: JSON.stringify(scenario.trace),
        encoding: "utf8",
        timeout: 30000,
      });
      if (res.error || res.status !== 0) {
        throw new Error(
          `Runner "${target}" failed (exit=${res.status}): ${res.error?.message ?? res.stderr}`
        );
      }
      return JSON.parse(res.stdout);
    },
  };
}

/**
 * Built-in deterministic reference runner for self-testing and baseline replay.
 * Optional faultOverride allows testing first-divergence detection.
 */
export function createReferenceRunner({ target = "reference", faultOverride = null } = {}) {
  return {
    target,
    execute(scenario) {
      const steps = scenario.trace.events.map((ev, idx) => {
        let decision = ev.decision;
        let state = ev.expectedState ? { ...ev.expectedState } : {};
        if (faultOverride) {
          const override = faultOverride(scenario, ev, idx);
          if (override) {
            if (override.decision !== undefined) decision = override.decision;
            if (override.state !== undefined) state = { ...state, ...override.state };
          }
        }
        return {
          step: idx,
          action: ev.action,
          decision,
          state,
        };
      });
      return { steps };
    },
  };
}

/**
 * Execute a single TLC-verified scenario against a pluggable implementation runner
 * and report exact first divergence if any step disagrees.
 */
export function runScenario(scenario, runner) {
  let actual;
  try {
    actual = runner.execute(scenario);
  } catch (err) {
    return {
      ok: false,
      scenarioId: scenario.scenarioId,
      target: runner.target,
      divergingStep: 0,
      expectedDecision: scenario.expectedOutcomes[0]?.expectedDecision ?? null,
      actualDecision: null,
      summary: `Runner "${runner.target}" threw an error on "${scenario.scenarioId}": ${err.message}`,
    };
  }

  const actualSteps = Array.isArray(actual?.steps) ? actual.steps : [];
  for (let i = 0; i < scenario.expectedOutcomes.length; i++) {
    const exp = scenario.expectedOutcomes[i];
    const act = actualSteps[i];
    if (!act) {
      return {
        ok: false,
        scenarioId: scenario.scenarioId,
        target: runner.target,
        divergingStep: i,
        expectedDecision: exp.expectedDecision,
        actualDecision: null,
        summary: `Runner "${runner.target}" stopped early at step ${i} (${exp.action}) in "${scenario.scenarioId}".`,
      };
    }
    if (act.action !== exp.action || act.decision !== exp.expectedDecision) {
      return {
        ok: false,
        scenarioId: scenario.scenarioId,
        target: runner.target,
        divergingStep: i,
        expectedDecision: exp.expectedDecision,
        actualDecision: act.decision,
        summary: `Runner "${runner.target}" diverged at step ${i} (${exp.action}) in "${scenario.scenarioId}": expected decision "${exp.expectedDecision}", got "${act.decision}".`,
      };
    }
    if (exp.expectedState) {
      for (const [k, v] of Object.entries(exp.expectedState)) {
        if (act.state?.[k] !== v) {
          return {
            ok: false,
            scenarioId: scenario.scenarioId,
            target: runner.target,
            divergingStep: i,
            expectedDecision: exp.expectedDecision,
            actualDecision: act.decision,
            summary: `Runner "${runner.target}" post-state diverged at step ${i} (${exp.action}) on "${k}": expected ${JSON.stringify(v)}, got ${JSON.stringify(act.state?.[k])}.`,
          };
        }
      }
    }
  }

  return {
    ok: true,
    scenarioId: scenario.scenarioId,
    target: runner.target,
    divergingStep: null,
    expectedDecision: null,
    actualDecision: null,
    summary: `Runner "${runner.target}" passed "${scenario.scenarioId}" (${scenario.expectedOutcomes.length} steps).`,
  };
}

/**
 * Run all scenarios in a bundle against a runner.
 */
export function runScenarioBundle(bundle, runner) {
  const results = bundle.scenarios.map((sc) => runScenario(sc, runner));
  const ok = results.every((r) => r.ok);
  return {
    ok,
    model: bundle.model,
    target: runner.target,
    passed: results.filter((r) => r.ok).length,
    total: results.length,
    results,
  };
}

function isMain() {
  return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMain()) {
  const bundles = deriveAndVerifyScenarios({ writeFiles: true });
  const runner = createReferenceRunner({ target: "reference" });
  const reports = bundles.map((b) => runScenarioBundle(b, runner));
  const allOk = reports.every((r) => r.ok);
  console.log(JSON.stringify({ ok: allOk, bundles: reports }, null, 2));
  process.exit(allOk ? 0 : 1);
}
