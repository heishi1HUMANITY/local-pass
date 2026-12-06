---- MODULE LocalPassPairing ----
EXTENDS Naturals, FiniteSets

(*
 * Formal specification of LocalPass QR Pairing (FEAT-01).
 *
 * Models:
 * - QR token generation with logical-clock expiry (expiresAt = clock + PairTtl)
 * - Noise_IK handshake + token validation + key-conflict check
 * - Session-bound SAS decisions (PC and Phone independent confirm/reject)
 * - Each peer's independent trust persistence step (PC commits, then Phone commits)
 * - Interruption & recovery (re-sync or rollback/abort without half-trusted peer
 *   gaining Noise_KK fill privileges)
 * - Trust removal / unpair (PC or Phone unpairs, revoking fill privileges)
 *)

CONSTANTS
    MaxClock,       \* Bounded logical clock horizon (e.g. 4)
    MaxSessions,    \* Bounded number of pairing sessions (e.g. 2)
    PairTtl         \* Logical-clock TTL for a QR pairing token (e.g. 2)

VARIABLES
    clock,              \* Logical clock in 0..MaxClock
    sessionCounter,     \* Number of sessions started so far in 0..MaxSessions
    qr,                 \* Active QR payload record [sessionId, expiresAt, tokenValid]
    pcStage,            \* "idle" | "listening" | "awaiting_sas" | "committing" | "paired" | "rejected" | "expired" | "aborted"
    phoneStage,         \* "idle" | "awaiting_sas" | "awaiting_accept" | "paired" | "rejected" | "expired" | "aborted"
    sasSessionId,       \* Session ID bound to the current SAS exchange (0 if none)
    pcSasDecision,      \* "none" | "confirm" | "reject"
    phoneSasDecision,   \* "none" | "confirm" | "reject"
    pcTrusted,          \* BOOLEAN: PC has persisted Phone's static key
    phoneTrusted,       \* BOOLEAN: Phone has persisted PC's static key
    interrupted,        \* BOOLEAN: Transport/write interruption occurred during commit
    fillGranted,        \* BOOLEAN: Whether a Noise_KK fill session has succeeded
    unpaired            \* BOOLEAN: Whether trust removal/unpair has occurred

vars == <<clock, sessionCounter, qr, pcStage, phoneStage, sasSessionId,
          pcSasDecision, phoneSasDecision, pcTrusted, phoneTrusted,
          interrupted, fillGranted, unpaired>>

NoQr == [sessionId |-> 0, expiresAt |-> 0, tokenValid |-> FALSE]

PcStages == {"idle", "listening", "awaiting_sas", "committing", "paired", "rejected", "expired", "aborted"}
PhoneStages == {"idle", "awaiting_sas", "awaiting_accept", "paired", "rejected", "expired", "aborted"}
SasDecisions == {"none", "confirm", "reject"}

ActivePairing ==
    \/ pcStage \in {"listening", "awaiting_sas", "committing"}
    \/ phoneStage \in {"awaiting_sas", "awaiting_accept"}

TypeOK ==
    /\ clock \in 0..MaxClock
    /\ sessionCounter \in 0..MaxSessions
    /\ qr.sessionId \in 0..MaxSessions
    /\ qr.expiresAt \in 0..MaxClock
    /\ qr.tokenValid \in BOOLEAN
    /\ pcStage \in PcStages
    /\ phoneStage \in PhoneStages
    /\ sasSessionId \in 0..MaxSessions
    /\ pcSasDecision \in SasDecisions
    /\ phoneSasDecision \in SasDecisions
    /\ pcTrusted \in BOOLEAN
    /\ phoneTrusted \in BOOLEAN
    /\ interrupted \in BOOLEAN
    /\ fillGranted \in BOOLEAN
    /\ unpaired \in BOOLEAN

Init ==
    /\ clock = 0
    /\ sessionCounter = 0
    /\ qr = NoQr
    /\ pcStage = "idle"
    /\ phoneStage = "idle"
    /\ sasSessionId = 0
    /\ pcSasDecision = "none"
    /\ phoneSasDecision = "none"
    /\ pcTrusted = FALSE
    /\ phoneTrusted = FALSE
    /\ interrupted = FALSE
    /\ fillGranted = FALSE
    /\ unpaired = FALSE

\* Advance logical clock up to MaxClock
TickClock ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<sessionCounter, qr, pcStage, phoneStage, sasSessionId,
                   pcSasDecision, phoneSasDecision, pcTrusted, phoneTrusted,
                   interrupted, fillGranted, unpaired>>

\* PC starts a new QR pairing session when idle/terminal and not already paired
StartQrPairing(tokenValid) ==
    /\ ~ActivePairing
    /\ ~pcTrusted
    /\ ~phoneTrusted
    /\ sessionCounter < MaxSessions
    /\ clock < MaxClock
    /\ LET sid == sessionCounter + 1
           exp == IF clock + PairTtl <= MaxClock THEN clock + PairTtl ELSE MaxClock
       IN /\ sessionCounter' = sid
          /\ qr' = [sessionId |-> sid, expiresAt |-> exp, tokenValid |-> tokenValid]
          /\ pcStage' = "listening"
          /\ phoneStage' = "idle"
          /\ sasSessionId' = 0
          /\ pcSasDecision' = "none"
          /\ phoneSasDecision' = "none"
          /\ interrupted' = FALSE
    /\ UNCHANGED <<clock, pcTrusted, phoneTrusted, fillGranted, unpaired>>

\* Phone scans QR, connects over Noise_IK, and sends PairingRequest
PhoneConnectAndRequest(keyConflict) ==
    /\ pcStage = "listening"
    /\ phoneStage = "idle"
    /\ qr.sessionId /= 0
    /\ clock < qr.expiresAt
    /\ IF qr.tokenValid /\ ~keyConflict
       THEN /\ pcStage' = "awaiting_sas"
            /\ phoneStage' = "awaiting_sas"
            /\ sasSessionId' = qr.sessionId
       ELSE /\ pcStage' = "rejected"
            /\ phoneStage' = "rejected"
            /\ sasSessionId' = 0
    /\ UNCHANGED <<clock, sessionCounter, qr, pcSasDecision, phoneSasDecision,
                   pcTrusted, phoneTrusted, interrupted, fillGranted, unpaired>>

\* PC independently confirms or rejects the session-bound SAS
PcDecideSas(decision) ==
    /\ decision \in {"confirm", "reject"}
    /\ pcStage = "awaiting_sas"
    /\ clock < qr.expiresAt
    /\ sasSessionId = qr.sessionId
    /\ pcSasDecision = "none"
    /\ pcSasDecision' = decision
    /\ UNCHANGED <<clock, sessionCounter, qr, pcStage, phoneStage, sasSessionId,
                   phoneSasDecision, pcTrusted, phoneTrusted, interrupted, fillGranted, unpaired>>

\* Phone independently confirms or rejects the session-bound SAS
PhoneDecideSas(decision) ==
    /\ decision \in {"confirm", "reject"}
    /\ phoneStage = "awaiting_sas"
    /\ clock < qr.expiresAt
    /\ sasSessionId = qr.sessionId
    /\ phoneSasDecision = "none"
    /\ phoneSasDecision' = decision
    /\ UNCHANGED <<clock, sessionCounter, qr, pcStage, phoneStage, sasSessionId,
                   pcSasDecision, pcTrusted, phoneTrusted, interrupted, fillGranted, unpaired>>

\* Either peer rejected the SAS: abort without persisting trust
RejectPairing ==
    /\ pcStage = "awaiting_sas"
    /\ phoneStage = "awaiting_sas"
    /\ (pcSasDecision = "reject" \/ phoneSasDecision = "reject")
    /\ pcStage' = "rejected"
    /\ phoneStage' = "rejected"
    /\ UNCHANGED <<clock, sessionCounter, qr, sasSessionId, pcSasDecision, phoneSasDecision,
                   pcTrusted, phoneTrusted, interrupted, fillGranted, unpaired>>

\* Both peers confirmed SAS: PC persists Phone key first and sends accept
PcCommitTrust ==
    /\ pcStage = "awaiting_sas"
    /\ phoneStage = "awaiting_sas"
    /\ clock < qr.expiresAt
    /\ sasSessionId = qr.sessionId
    /\ pcSasDecision = "confirm"
    /\ phoneSasDecision = "confirm"
    /\ pcTrusted' = TRUE
    /\ pcStage' = "committing"
    /\ phoneStage' = "awaiting_accept"
    /\ UNCHANGED <<clock, sessionCounter, qr, sasSessionId, pcSasDecision, phoneSasDecision,
                   phoneTrusted, interrupted, fillGranted, unpaired>>

\* Phone receives accept and independently persists PC key
PhoneCommitTrust ==
    /\ pcStage = "committing"
    /\ phoneStage = "awaiting_accept"
    /\ clock < qr.expiresAt
    /\ sasSessionId = qr.sessionId
    /\ pcTrusted = TRUE
    /\ phoneTrusted' = TRUE
    /\ pcStage' = "paired"
    /\ phoneStage' = "paired"
    /\ interrupted' = FALSE
    /\ UNCHANGED <<clock, sessionCounter, qr, sasSessionId, pcSasDecision, phoneSasDecision,
                   pcTrusted, fillGranted, unpaired>>

\* Interruption occurs after PC persisted trust but before Phone persisted trust
InterruptDuringCommit ==
    /\ pcStage = "committing"
    /\ phoneStage = "awaiting_accept"
    /\ ~interrupted
    /\ interrupted' = TRUE
    /\ UNCHANGED <<clock, sessionCounter, qr, pcStage, phoneStage, sasSessionId,
                   pcSasDecision, phoneSasDecision, pcTrusted, phoneTrusted, fillGranted, unpaired>>

\* Recovery option 1: PC rolls back its half-trusted record and aborts cleanly
PcRollbackHalfTrust ==
    /\ pcStage = "committing"
    /\ phoneStage = "awaiting_accept"
    /\ pcTrusted' = FALSE
    /\ pcStage' = "aborted"
    /\ phoneStage' = "aborted"
    /\ UNCHANGED <<clock, sessionCounter, qr, sasSessionId, pcSasDecision, phoneSasDecision,
                   phoneTrusted, interrupted, fillGranted, unpaired>>

\* Active session expires when logical clock reaches qr.expiresAt
ExpireSession ==
    /\ ActivePairing
    /\ qr.sessionId /= 0
    /\ clock >= qr.expiresAt
    /\ pcTrusted' = IF pcStage = "committing" THEN FALSE ELSE pcTrusted
    /\ pcStage' = "expired"
    /\ phoneStage' = "expired"
    /\ UNCHANGED <<clock, sessionCounter, qr, sasSessionId, pcSasDecision, phoneSasDecision,
                   phoneTrusted, interrupted, fillGranted, unpaired>>

\* Noise_KK fill session succeeds ONLY when both peers mutually trust each other
AttemptFillSession ==
    /\ pcTrusted
    /\ phoneTrusted
    /\ pcStage = "paired"
    /\ phoneStage = "paired"
    /\ fillGranted' = TRUE
    /\ UNCHANGED <<clock, sessionCounter, qr, pcStage, phoneStage, sasSessionId,
                   pcSasDecision, phoneSasDecision, pcTrusted, phoneTrusted, interrupted, unpaired>>

\* PC removes trust / unpairs, immediately revoking fill privileges
PcUnpair ==
    /\ pcTrusted
    /\ pcTrusted' = FALSE
    /\ pcStage' = "idle"
    /\ fillGranted' = FALSE
    /\ unpaired' = TRUE
    /\ UNCHANGED <<clock, sessionCounter, qr, phoneStage, sasSessionId,
                   pcSasDecision, phoneSasDecision, phoneTrusted, interrupted>>

\* Phone removes trust / unpairs, immediately revoking fill privileges
PhoneUnpair ==
    /\ phoneTrusted
    /\ phoneTrusted' = FALSE
    /\ phoneStage' = "idle"
    /\ fillGranted' = FALSE
    /\ unpaired' = TRUE
    /\ UNCHANGED <<clock, sessionCounter, qr, pcStage, sasSessionId,
                   pcSasDecision, phoneSasDecision, pcTrusted, interrupted>>

\* Bounded terminal stutter so TLC does not report deadlock at MaxClock / MaxSessions
IdleTerminalStutter ==
    /\ ~ActivePairing
    /\ (clock = MaxClock \/ sessionCounter = MaxSessions)
    /\ UNCHANGED vars

Next ==
    \/ TickClock
    \/ \E valid \in BOOLEAN : StartQrPairing(valid)
    \/ \E conflict \in BOOLEAN : PhoneConnectAndRequest(conflict)
    \/ \E d \in {"confirm", "reject"} : PcDecideSas(d)
    \/ \E d \in {"confirm", "reject"} : PhoneDecideSas(d)
    \/ RejectPairing
    \/ PcCommitTrust
    \/ PhoneCommitTrust
    \/ InterruptDuringCommit
    \/ PcRollbackHalfTrust
    \/ ExpireSession
    \/ AttemptFillSession
    \/ PcUnpair
    \/ PhoneUnpair
    \/ IdleTerminalStutter

\* Progress actions under explicit WF_vars assumptions ensure every active pairing session terminates
ProgressActions ==
    \/ TickClock
    \/ \E conflict \in BOOLEAN : PhoneConnectAndRequest(conflict)
    \/ \E d \in {"confirm", "reject"} : PcDecideSas(d)
    \/ \E d \in {"confirm", "reject"} : PhoneDecideSas(d)
    \/ RejectPairing
    \/ PcCommitTrust
    \/ PhoneCommitTrust
    \/ PcRollbackHalfTrust
    \/ ExpireSession

Fairness == WF_vars(ProgressActions)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* No peer can be committed without both peers having confirmed the current session's SAS
NoTrustWithoutDualSas ==
    (pcTrusted \/ phoneTrusted) =>
        /\ sasSessionId /= 0
        /\ sasSessionId = qr.sessionId
        /\ pcSasDecision = "confirm"
        /\ phoneSasDecision = "confirm"

\* Half-trusted peer (only one side persisted, or unpaired on one side) NEVER gains fill privileges
NoHalfTrustedFillPrivilege ==
    fillGranted => (pcTrusted /\ phoneTrusted)

\* Phone never commits trust before PC has committed its side (unless PC subsequently unpaired)
PhoneNeverCommitsBeforePc ==
    (phoneTrusted /\ pcStage /= "idle") => pcTrusted

\* Terminal paired state requires mutual trust
PairedImpliesMutualTrust ==
    (pcStage = "paired" /\ phoneStage = "paired") => (pcTrusted /\ phoneTrusted)

\* Rejected or expired or aborted sessions leave no half-trusted state
CleanFailureState ==
    (pcStage \in {"rejected", "expired", "aborted"} /\ phoneStage \in {"rejected", "expired", "aborted"}) =>
        (~pcTrusted /\ ~phoneTrusted)

\* ---------------------------------------------------------------------------
\* Liveness / Termination Property
\* ---------------------------------------------------------------------------

PairingTerminates == ActivePairing ~> ~ActivePairing

====
