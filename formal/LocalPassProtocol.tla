---- MODULE LocalPassProtocol ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Origins,            \* Set of valid canonical origins, e.g. {"https://bank.example", "https://phish.example"}
    VaultOrigins,       \* Subset of Origins actually stored in the Phone Vault
    PairedClients,      \* Subset of client IDs holding valid Noise_KK keys
    AllClients,         \* All possible client IDs (includes unpaired attacker)
    NewTrustedClient,   \* Client able to show the expected SAS on both devices
    MaxRequestId        \* Bounded integer nonce space for model checking (e.g. 2)

VARIABLES
    pcPaired,           \* Set of paired client IDs known by Phone
    phoneVaultLocked,   \* BOOLEAN: Vault DEK is locked behind StrongBox/TEE BiometricPrompt
    seenReqIds,         \* Set of request IDs already recorded by ReplayGuard
    pendingReq,         \* Pending fill request at Phone or "none"
    lastObservedMsg,    \* Last message observed on untrusted network (for Dolev-Yao replay) or "none"
    deliveredCreds,     \* Sequence of [client, origin, vaultOrigin, biometricApproved, ttlMs]
    sas,                \* Pending candidate and each device's independent decision
    confirmedPairs,     \* Trust records with both SAS approvals
    pendingApprovalId,  \* Approval UI binding for the pending request
    pcDiskSecrets       \* Set of secrets persisted on PC disk (must always be empty!)

vars == <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg, deliveredCreds, pcDiskSecrets, sas, confirmedPairs, pendingApprovalId>>

NoRequest == [client |-> "none", reqId |-> 0, origin |-> "none", topOrigin |-> "none"]

TypeOK ==
    /\ pcPaired \subseteq AllClients
    /\ phoneVaultLocked \in BOOLEAN
    /\ seenReqIds \subseteq (1..MaxRequestId)
    /\ pcDiskSecrets = {}

Init ==
    /\ sas = [candidate |-> "none", pc |-> "waiting", phone |-> "waiting"]
    /\ confirmedPairs = {}
    /\ pendingApprovalId = 0
    /\ pcPaired = PairedClients
    /\ phoneVaultLocked = TRUE
    /\ seenReqIds = {}
    /\ pendingReq = NoRequest
    /\ lastObservedMsg = NoRequest
    /\ deliveredCreds = <<>>
    /\ pcDiskSecrets = {}

\* PC or Attacker sends a FillRequest; Noise_KK + Origin check + ReplayGuard filter before pendingReq
SendFillRequest(client, reqId, origin, topOrigin) ==
    /\ pendingReq = NoRequest
    /\ reqId \in 1..MaxRequestId
    /\ Len(deliveredCreds) < 2
    /\ LET msg == [client |-> client, reqId |-> reqId, origin |-> origin, topOrigin |-> topOrigin]
       IN /\ lastObservedMsg' = msg
          /\ IF (client \in pcPaired) /\ (origin = topOrigin) /\ (reqId \notin seenReqIds)
             THEN /\ seenReqIds' = seenReqIds \cup {reqId}
                  /\ pendingReq' = msg
                  /\ pendingApprovalId' = reqId
             ELSE UNCHANGED <<seenReqIds, pendingReq, pendingApprovalId>>
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, deliveredCreds, pcDiskSecrets, sas, confirmedPairs>>

\* Attacker replays last observed message from untrusted network (must be rejected by ReplayGuard if reqId seen)
AttackerReplay ==
    /\ lastObservedMsg /= NoRequest
    /\ pendingReq = NoRequest
    /\ IF (lastObservedMsg.client \in pcPaired)
          /\ (lastObservedMsg.origin = lastObservedMsg.topOrigin)
          /\ (lastObservedMsg.reqId \notin seenReqIds)
       THEN /\ seenReqIds' = seenReqIds \cup {lastObservedMsg.reqId}
            /\ pendingReq' = lastObservedMsg
            /\ pendingApprovalId' = lastObservedMsg.reqId
       ELSE UNCHANGED <<seenReqIds, pendingReq, pendingApprovalId>>
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, lastObservedMsg, deliveredCreds, pcDiskSecrets, sas, confirmedPairs>>

\* User denies request on Phone Approval Gate: vault stays locked, nothing delivered
PhoneDeny ==
    /\ pendingReq /= NoRequest
    /\ pendingReq' = NoRequest
    /\ pendingApprovalId' = 0
    /\ phoneVaultLocked' = TRUE
    /\ UNCHANGED <<pcPaired, seenReqIds, lastObservedMsg, deliveredCreds, pcDiskSecrets, sas, confirmedPairs>>

\* User approves with StrongBox/TEE BiometricPrompt CryptoObject
PhoneBiometricApprove ==
    /\ pendingReq /= NoRequest
    /\ pendingReq.client \in pcPaired
    /\ pendingReq.origin = pendingReq.topOrigin
    /\ IF pendingReq.origin \in VaultOrigins
       THEN deliveredCreds' = Append(deliveredCreds, [
                client |-> pendingReq.client,
                origin |-> pendingReq.origin,
                vaultOrigin |-> pendingReq.origin,
                biometricApproved |-> TRUE,
                ttlMs |-> 5000
            ])
       ELSE UNCHANGED deliveredCreds
    /\ pendingReq' = NoRequest
    /\ pendingApprovalId' = 0
    /\ phoneVaultLocked' = TRUE
    /\ UNCHANGED <<pcPaired, seenReqIds, lastObservedMsg, pcDiskSecrets, sas, confirmedPairs>>

PairStart(client) ==
    /\ sas.candidate = "none"
    /\ client \notin pcPaired
    /\ sas' = [candidate |-> client, pc |-> "waiting", phone |-> "waiting"]
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg,
                   deliveredCreds, pcDiskSecrets, confirmedPairs, pendingApprovalId>>

PairDecision(side, decision) ==
    /\ sas.candidate /= "none"
    /\ sas[side] = "waiting"
    /\ (side = "phone" \/ decision = "reject" \/ sas.candidate = NewTrustedClient)
    /\ sas' = [sas EXCEPT ![side] = decision]
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg,
                   deliveredCreds, pcDiskSecrets, confirmedPairs, pendingApprovalId>>

PairCommit ==
    /\ sas.candidate /= "none"
    /\ sas.pc = "confirm"
    /\ sas.phone = "confirm"
    /\ pcPaired' = pcPaired \cup {sas.candidate}
    /\ confirmedPairs' = confirmedPairs \cup {sas.candidate}
    /\ sas' = [candidate |-> "none", pc |-> "waiting", phone |-> "waiting"]
    /\ UNCHANGED <<phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg,
                   deliveredCreds, pcDiskSecrets, pendingApprovalId>>

PairAbort ==
    /\ sas.candidate /= "none"
    /\ sas' = [candidate |-> "none", pc |-> "waiting", phone |-> "waiting"]
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg,
                   deliveredCreds, pcDiskSecrets, confirmedPairs, pendingApprovalId>>

DenyConcurrentFill(client, reqId, origin, topOrigin) ==
    /\ pendingReq /= NoRequest
    /\ lastObservedMsg' = [client |-> client, reqId |-> reqId, origin |-> origin, topOrigin |-> topOrigin]
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, deliveredCreds,
                   pcDiskSecrets, sas, confirmedPairs, pendingApprovalId>>

Next ==
    \/ \E c \in AllClients, r \in 1..MaxRequestId, o \in Origins, t \in Origins :
           SendFillRequest(c, r, o, t) \/ DenyConcurrentFill(c, r, o, t)
    \/ \E c \in AllClients : PairStart(c)
    \/ \E side \in {"pc", "phone"}, decision \in {"confirm", "reject"} : PairDecision(side, decision)
    \/ PairCommit
    \/ PairAbort
    \/ AttackerReplay
    \/ PhoneDeny
    \/ PhoneBiometricApprove

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Formal Safety Invariants (Verified by TLC & mirrored in Rust state_machine_model.rs)
\* ---------------------------------------------------------------------------

ZeroPcDiskPersistence ==
    pcDiskSecrets = {}

NoSecretWithoutBiometricApproval ==
    \A i \in 1..Len(deliveredCreds) :
        /\ deliveredCreds[i].biometricApproved = TRUE
        /\ deliveredCreds[i].client \in pcPaired

NoPhishingOrCrossOriginRelease ==
    \A i \in 1..Len(deliveredCreds) :
        /\ deliveredCreds[i].origin \in VaultOrigins
        /\ deliveredCreds[i].origin = deliveredCreds[i].vaultOrigin
        /\ deliveredCreds[i].ttlMs <= 5000

NoUnpairedPendingRequest ==
    pendingReq = NoRequest \/ (pendingReq.client \in pcPaired /\ pendingReq.origin = pendingReq.topOrigin)

NoUnconfirmedPairing ==
    /\ pcPaired \subseteq (PairedClients \cup confirmedPairs)
    /\ confirmedPairs \subseteq {NewTrustedClient}

ApprovalRemainsBound ==
    IF pendingReq = NoRequest THEN pendingApprovalId = 0 ELSE pendingApprovalId = pendingReq.reqId

====
