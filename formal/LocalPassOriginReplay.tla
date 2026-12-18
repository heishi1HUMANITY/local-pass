---- MODULE LocalPassOriginReplay ----
EXTENDS Integers, Sequences, FiniteSets

(*
 * FEAT-03: LocalPass Origin Policy & Android Admission Order Model
 *
 * Models:
 *   1. Origin-policy outcomes:
 *      - exact match (https://bank.example)
 *      - registrable eTLD+1 subdomain match (https://app.bank.example -> bank.example)
 *      - scheme policy (https required; http allowed ONLY for localhost/127.0.0.1 when allowDevLocalhost=TRUE)
 *      - port mismatch (https://bank.example:8443 /= https://bank.example)
 *      - punycode / IDN warning (xn--bcher-kva.example -> idnWarning = TRUE)
 *      - cross-origin iframe rejection (origin /= topOrigin -> ORIGIN_MISMATCH)
 *      - untrusted / malformed / LAN-IP HTTP rejection
 *   2. Android admission order:
 *      paired peer -> Noise_KK/session -> origin policy ->
 *      replay guard (clock skew + logical-clock replay-window expiry) ->
 *      pending-slot exclusivity -> biometric gate
 *)

CONSTANT Fault  \* "none" for normal execution; fault names test invariant sensitivity

MaxTime == 4
MaxSkew == 1
ReplayTtl == 2
ApprovalTimeout == 1
MaxAttempts == 2

Peers == {"paired1", "unpaired"}
PairedPeers == {"paired1"}
ReqIds == 1..2

Origins == {
    "https://bank.example",
    "https://app.bank.example",
    "https://evilbank.example",
    "https://bank.example:8443",
    "https://xn--bcher-kva.example",
    "http://localhost",
    "http://bank.example",
    "http://lan-ip",
    "untrusted"
}

EntryOrigins == {
    "https://bank.example",
    "https://xn--bcher-kva.example",
    "http://localhost"
}

OriginScheme(o) ==
    IF o \in {"http://localhost", "http://bank.example", "http://lan-ip"} THEN "http"
    ELSE IF o = "untrusted" THEN "none"
    ELSE "https"

OriginPort(o) ==
    IF o = "https://bank.example:8443" THEN 8443
    ELSE IF OriginScheme(o) = "https" THEN 443
    ELSE IF OriginScheme(o) = "http" THEN 80
    ELSE 0

OriginRegistrable(o) ==
    IF o \in {"https://bank.example", "https://app.bank.example",
              "https://bank.example:8443", "http://bank.example"} THEN "bank.example"
    ELSE IF o = "https://evilbank.example" THEN "evilbank.example"
    ELSE IF o = "https://xn--bcher-kva.example" THEN "xn--bcher-kva.example"
    ELSE "none"

IsPunycode(o) == o = "https://xn--bcher-kva.example"

OriginPolicyPass(origin, topOrigin, devLocalhost) ==
    /\ origin = topOrigin
    /\ origin /= "untrusted"
    /\ (OriginScheme(origin) = "https" \/ (devLocalhost /\ origin = "http://localhost"))

OriginMatchesEntry(reqOrigin, entryOrigin, allowSubdomains) ==
    \/ reqOrigin = entryOrigin
    \/ /\ allowSubdomains
       /\ OriginScheme(reqOrigin) = OriginScheme(entryOrigin)
       /\ OriginPort(reqOrigin) = OriginPort(entryOrigin)
       /\ OriginRegistrable(reqOrigin) /= "none"
       /\ OriginRegistrable(reqOrigin) = OriginRegistrable(entryOrigin)
       /\ reqOrigin = "https://app.bank.example"
       /\ entryOrigin = "https://bank.example"

ClassifyOriginOutcome(origin, topOrigin, entryOrigin, allowSubdomains, devLocalhost) ==
    IF origin = "untrusted" \/ topOrigin = "untrusted" THEN "UNTRUSTED"
    ELSE IF OriginScheme(origin) = "http" /\ ~(devLocalhost /\ origin = "http://localhost") THEN "SCHEME_REJECTED"
    ELSE IF origin /= topOrigin THEN "CROSS_ORIGIN_IFRAME"
    ELSE IF origin = entryOrigin THEN IF IsPunycode(origin) THEN "EXACT_PUNYCODE" ELSE "EXACT"
    ELSE IF OriginMatchesEntry(origin, entryOrigin, allowSubdomains) THEN "REGISTRABLE_SUBDOMAIN"
    ELSE IF OriginRegistrable(origin) = OriginRegistrable(entryOrigin)
            /\ OriginPort(origin) /= OriginPort(entryOrigin) THEN "PORT_MISMATCH"
    ELSE "NO_MATCH"

AbsDiff(a, b) == IF a >= b THEN a - b ELSE b - a

NoPending == [
    peer |-> "none",
    noiseAuth |-> FALSE,
    reqId |-> 0,
    origin |-> "none",
    topOrigin |-> "none",
    idnWarning |-> FALSE,
    deadline |-> 0
]

VARIABLES
    now,                \* Logical clock in 0..MaxTime
    allowDevLocalhost,  \* Whether dev localhost HTTP is enabled
    replayCache,        \* [ReqIds -> (-1 .. MaxTime)] (-1 means absent or expired)
    pendingSlot,        \* Exclusive pending biometric approval slot
    attempts,           \* Bounded count of admission attempts
    outcomes,           \* Sequence of admission/policy outcomes
    releasedCreds       \* Sequence of released credentials

vars == <<now, allowDevLocalhost, replayCache, pendingSlot, attempts, outcomes, releasedCreds>>

PrunedCache(cache, t) ==
    [r \in ReqIds |-> IF cache[r] /= -1 /\ (t - cache[r] > ReplayTtl) THEN -1 ELSE cache[r]]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ allowDevLocalhost \in BOOLEAN
    /\ \A r \in ReqIds : replayCache[r] \in ({-1} \cup (0..MaxTime))
    /\ attempts \in 0..MaxAttempts
    /\ Len(outcomes) <= MaxAttempts

Init ==
    /\ now = 0
    /\ allowDevLocalhost \in BOOLEAN
    /\ replayCache = [r \in ReqIds |-> -1]
    /\ pendingSlot = NoPending
    /\ attempts = 0
    /\ outcomes = <<>>
    /\ releasedCreds = <<>>

\* Android admission pipeline in strict order:
\*   paired peer -> Noise_KK/session -> origin policy ->
\*   replay guard (clock skew + replay window) -> pending-slot exclusivity -> pendingSlot
AdmitRequest(peer, noiseAuth, reqId, ts, origin, topOrigin) ==
    /\ attempts < MaxAttempts
    /\ now + ApprovalTimeout <= MaxTime
    /\ peer \in Peers
    /\ noiseAuth \in BOOLEAN
    /\ reqId \in ReqIds
    /\ ts \in Int
    /\ origin \in Origins
    /\ topOrigin \in Origins
    /\ attempts' = attempts + 1
    /\ LET cache1 == PrunedCache(replayCache, now)
       IN IF peer \notin PairedPeers
          THEN /\ outcomes' = Append(outcomes, [stage |-> "paired_peer", result |-> "REJECT_UNPAIRED", origin |-> origin])
               /\ replayCache' = cache1
               /\ UNCHANGED <<pendingSlot>>
          ELSE IF ~noiseAuth
          THEN /\ outcomes' = Append(outcomes, [stage |-> "noise_kk", result |-> "REJECT_NOISE_AUTH", origin |-> origin])
               /\ replayCache' = cache1
               /\ UNCHANGED <<pendingSlot>>
          ELSE IF ~(OriginPolicyPass(origin, topOrigin, allowDevLocalhost) \/ Fault = "originBypass")
          THEN /\ outcomes' = Append(outcomes, [stage |-> "origin_policy", result |-> "REJECT_ORIGIN_POLICY", origin |-> origin])
               /\ replayCache' = cache1
               /\ UNCHANGED <<pendingSlot>>
          ELSE IF AbsDiff(now, ts) > MaxSkew
          THEN /\ outcomes' = Append(outcomes, [stage |-> "replay_skew", result |-> "REJECT_EXPIRED", origin |-> origin])
               /\ replayCache' = cache1
               /\ UNCHANGED <<pendingSlot>>
          ELSE IF ~(cache1[reqId] = -1 \/ Fault = "replayBypass")
          THEN /\ outcomes' = Append(outcomes, [stage |-> "replay_dedup", result |-> "REJECT_REPLAY", origin |-> origin])
               /\ replayCache' = cache1
               /\ UNCHANGED <<pendingSlot>>
          ELSE /\ replayCache' = [cache1 EXCEPT ![reqId] = now]
               /\ IF pendingSlot = NoPending \/ Fault = "slotOverwrite"
                  THEN /\ pendingSlot' = [
                              peer |-> peer,
                              noiseAuth |-> noiseAuth,
                              reqId |-> reqId,
                              origin |-> origin,
                              topOrigin |-> topOrigin,
                              idnWarning |-> IsPunycode(origin),
                              deadline |-> now + ApprovalTimeout
                          ]
                       /\ outcomes' = Append(outcomes, [stage |-> "pending_slot", result |-> "ADMITTED", origin |-> origin])
                  ELSE /\ outcomes' = Append(outcomes, [stage |-> "pending_slot", result |-> "REJECT_BUSY", origin |-> origin])
                       /\ UNCHANGED <<pendingSlot>>
    /\ UNCHANGED <<now, allowDevLocalhost, releasedCreds>>

\* Biometric gate approves pending request if an entry matches under exact or registrable subdomain policy.
BiometricApprove(entryOrigin, allowSubdomains) ==
    /\ pendingSlot /= NoPending
    /\ now <= pendingSlot.deadline
    /\ entryOrigin \in EntryOrigins
    /\ allowSubdomains \in BOOLEAN
    /\ IF OriginMatchesEntry(pendingSlot.origin, entryOrigin, allowSubdomains)
       THEN releasedCreds' = Append(releasedCreds, [
                peer |-> pendingSlot.peer,
                reqId |-> pendingSlot.reqId,
                origin |-> pendingSlot.origin,
                entryOrigin |-> entryOrigin,
                allowSubdomains |-> allowSubdomains,
                idnWarning |-> pendingSlot.idnWarning,
                policyOutcome |-> ClassifyOriginOutcome(
                    pendingSlot.origin, pendingSlot.topOrigin, entryOrigin, allowSubdomains, allowDevLocalhost),
                biometricApproved |-> TRUE
            ])
       ELSE UNCHANGED releasedCreds
    /\ pendingSlot' = NoPending
    /\ UNCHANGED <<now, allowDevLocalhost, replayCache, attempts, outcomes>>

\* Biometric gate denies pending request.
BiometricDeny ==
    /\ pendingSlot /= NoPending
    /\ pendingSlot' = NoPending
    /\ UNCHANGED <<now, allowDevLocalhost, replayCache, attempts, outcomes, releasedCreds>>

\* Pending approval expires when logical clock passes ApprovalTimeout.
ExpirePending ==
    /\ pendingSlot /= NoPending
    /\ now >= pendingSlot.deadline
    /\ pendingSlot' = NoPending
    /\ UNCHANGED <<now, allowDevLocalhost, replayCache, attempts, outcomes, releasedCreds>>

\* Logical clock advances (enabling replay-window expiry and pending-approval expiry).
Tick ==
    /\ now < MaxTime
    /\ ~(pendingSlot /= NoPending /\ now >= pendingSlot.deadline)
    /\ (pendingSlot /= NoPending \/ attempts < MaxAttempts)
    /\ now' = now + 1
    /\ replayCache' = PrunedCache(replayCache, now + 1)
    /\ UNCHANGED <<allowDevLocalhost, pendingSlot, attempts, outcomes, releasedCreds>>

\* Terminal stuttering step so TLC can verify termination properties without -deadlock.
TerminalStutter ==
    /\ pendingSlot = NoPending
    /\ (attempts = MaxAttempts \/ now + ApprovalTimeout > MaxTime)
    /\ UNCHANGED vars

\* State-space symmetry/pruning wrapper for TLC model checking (kept outside AdmitRequest so trace checking stays unrestricted).
ModelAdmitRequest ==
    \E p \in Peers, na \in BOOLEAN, r \in ReqIds, ts \in {now, now + MaxSkew + 1},
       o \in Origins :
       \E t \in {o, "https://evilbank.example"} :
       /\ (p = "paired1" \/ (na /\ ts = now /\ o = "https://bank.example" /\ t = o))
       /\ (na \/ (ts = now /\ o = "https://bank.example" /\ t = o))
       /\ (t = o \/ o = "https://bank.example")
       /\ (ts = now \/ (p = "paired1" /\ na /\ o = "https://bank.example" /\ t = o))
       /\ (r = 1 \/ replayCache[1] /= -1)
       /\ AdmitRequest(p, na, r, ts, o, t)

Next ==
    \/ ModelAdmitRequest
    \/ \E eo \in EntryOrigins, sub \in BOOLEAN : BiometricApprove(eo, sub)
    \/ BiometricDeny
    \/ ExpirePending
    \/ Tick
    \/ TerminalStutter

Spec ==
    Init /\ [][Next]_vars
         /\ WF_vars(Tick)
         /\ WF_vars(ExpirePending)

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

PairedAndNoiseRequiredForPending ==
    pendingSlot /= NoPending =>
        /\ pendingSlot.peer \in PairedPeers
        /\ pendingSlot.noiseAuth = TRUE

OriginPolicyEnforcedBeforePending ==
    pendingSlot /= NoPending =>
        OriginPolicyPass(pendingSlot.origin, pendingSlot.topOrigin, allowDevLocalhost)

ReplayGuardRecordedForPending ==
    pendingSlot /= NoPending =>
        replayCache[pendingSlot.reqId] /= -1

PunycodeAlwaysFlagged ==
    /\ (pendingSlot /= NoPending /\ IsPunycode(pendingSlot.origin)) => pendingSlot.idnWarning = TRUE
    /\ \A i \in 1..Len(releasedCreds) :
        IsPunycode(releasedCreds[i].origin) => releasedCreds[i].idnWarning = TRUE

ReleaseRequiresFullAdmissionAndBiometric ==
    \A i \in 1..Len(releasedCreds) :
        LET r == releasedCreds[i] IN
            /\ r.peer \in PairedPeers
            /\ r.biometricApproved = TRUE
            /\ OriginPolicyPass(r.origin, r.origin, allowDevLocalhost)
            /\ OriginMatchesEntry(r.origin, r.entryOrigin, r.allowSubdomains)
            /\ r.policyOutcome \in {"EXACT", "EXACT_PUNYCODE", "REGISTRABLE_SUBDOMAIN"}

\* ---------------------------------------------------------------------------
\* Liveness & Action-Safety Properties (checked without -deadlock)
\* ---------------------------------------------------------------------------

NoReplayAdmission ==
    [][(pendingSlot' /= pendingSlot /\ pendingSlot' /= NoPending) =>
        PrunedCache(replayCache, now)[pendingSlot'.reqId] = -1]_vars

NoPendingSlotOverwrite ==
    [][(pendingSlot /= NoPending /\ pendingSlot' /= NoPending) =>
        pendingSlot' = pendingSlot]_vars

PendingRequestTerminates ==
    (pendingSlot /= NoPending) ~> (pendingSlot = NoPending)

\* ---------------------------------------------------------------------------
\* Reachability / Non-Vacuity Notes
\* ---------------------------------------------------------------------------
\* - Success (exact, subdomain, punycode, dev-localhost): AdmitRequest -> BiometricApprove
\* - Refusal (unpaired, no Noise_KK, cross-origin iframe, http/untrusted, replay, busy): AdmitRequest -> REJECT_*
\* - Replay-window expiry recovery: AdmitRequest(r) -> Tick*(> ReplayTtl) -> AdmitRequest(r) succeeds
\* - Biometric deny / expiry: AdmitRequest -> BiometricDeny or Tick*(> ApprovalTimeout) -> ExpirePending

====
