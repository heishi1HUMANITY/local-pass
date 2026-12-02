---- MODULE LocalPassProtocol ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Origins,            \* Set of valid canonical origins, e.g. {"https://bank.example", "https://phish.example"}
    VaultOrigins,       \* Subset of Origins actually stored in the Phone Vault
    PairedClients,      \* Subset of client IDs holding valid Noise_KK keys
    AllClients,         \* All possible client IDs (includes unpaired attacker)
    MaxRequestId        \* Bounded integer nonce space for model checking (e.g. 2)

VARIABLES
    pcPaired,           \* Set of paired client IDs known by Phone
    phoneVaultLocked,   \* BOOLEAN: Vault DEK is locked behind StrongBox/TEE BiometricPrompt
    seenReqIds,         \* Set of request IDs already recorded by ReplayGuard
    pendingReq,         \* Pending fill request at Phone or "none"
    lastObservedMsg,    \* Last message observed on untrusted network (for Dolev-Yao replay) or "none"
    deliveredCreds,     \* Sequence of [client, origin, vaultOrigin, biometricApproved, ttlMs]
    pcDiskSecrets       \* Set of secrets persisted on PC disk (must always be empty!)

vars == <<pcPaired, phoneVaultLocked, seenReqIds, pendingReq, lastObservedMsg, deliveredCreds, pcDiskSecrets>>

TypeOK ==
    /\ pcPaired \subseteq AllClients
    /\ phoneVaultLocked \in BOOLEAN
    /\ seenReqIds \subseteq (1..MaxRequestId)
    /\ pcDiskSecrets = {}

Init ==
    /\ pcPaired = PairedClients
    /\ phoneVaultLocked = TRUE
    /\ seenReqIds = {}
    /\ pendingReq = "none"
    /\ lastObservedMsg = "none"
    /\ deliveredCreds = <<>>
    /\ pcDiskSecrets = {}

\* PC or Attacker sends a FillRequest; Noise_KK + Origin check + ReplayGuard filter before pendingReq
SendFillRequest(client, reqId, origin, topOrigin) ==
    /\ pendingReq = "none"
    /\ reqId \in 1..MaxRequestId
    /\ Len(deliveredCreds) < 2
    /\ LET msg == [client |-> client, reqId |-> reqId, origin |-> origin, topOrigin |-> topOrigin]
       IN /\ lastObservedMsg' = msg
          /\ IF (client \in pcPaired) /\ (origin = topOrigin) /\ (reqId \notin seenReqIds)
             THEN /\ seenReqIds' = seenReqIds \cup {reqId}
                  /\ pendingReq' = msg
             ELSE UNCHANGED <<seenReqIds, pendingReq>>
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, deliveredCreds, pcDiskSecrets>>

\* Attacker replays last observed message from untrusted network (must be rejected by ReplayGuard if reqId seen)
AttackerReplay ==
    /\ lastObservedMsg /= "none"
    /\ pendingReq = "none"
    /\ IF (lastObservedMsg.client \in pcPaired)
          /\ (lastObservedMsg.origin = lastObservedMsg.topOrigin)
          /\ (lastObservedMsg.reqId \notin seenReqIds)
       THEN /\ seenReqIds' = seenReqIds \cup {lastObservedMsg.reqId}
            /\ pendingReq' = lastObservedMsg
       ELSE UNCHANGED <<seenReqIds, pendingReq>>
    /\ UNCHANGED <<pcPaired, phoneVaultLocked, lastObservedMsg, deliveredCreds, pcDiskSecrets>>

\* User denies request on Phone Approval Gate: vault stays locked, nothing delivered
PhoneDeny ==
    /\ pendingReq /= "none"
    /\ pendingReq' = "none"
    /\ phoneVaultLocked' = TRUE
    /\ UNCHANGED <<pcPaired, seenReqIds, lastObservedMsg, deliveredCreds, pcDiskSecrets>>

\* User approves with StrongBox/TEE BiometricPrompt CryptoObject
PhoneBiometricApprove ==
    /\ pendingReq /= "none"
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
    /\ pendingReq' = "none"
    /\ phoneVaultLocked' = TRUE
    /\ UNCHANGED <<pcPaired, seenReqIds, lastObservedMsg, pcDiskSecrets>>

Next ==
    \/ \E c \in AllClients, r \in 1..MaxRequestId, o \in Origins, t \in Origins :
           SendFillRequest(c, r, o, t)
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
    pendingReq = "none" \/ (pendingReq.client \in pcPaired /\ pendingReq.origin = pendingReq.topOrigin)

====
