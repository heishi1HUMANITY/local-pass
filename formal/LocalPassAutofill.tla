---- MODULE LocalPassAutofill ----
EXTENDS Naturals, Sequences, FiniteSets

(*
 * FEAT-02: LocalPass Browser Autofill Protocol & Extension Delivery Model
 *
 * Models:
 *   - Request & response binding (reqId, origin, action, account, browserTarget)
 *   - Account selection and login vs TOTP credential selection
 *   - Approval & cancellation (PC cancel, Phone approve/deny/not_found)
 *   - Request deadline & late results (PC timeout + discarding late phone replies)
 *   - Browser target change before delivery (tab, origin, frame, field)
 *   - Credential delivery vs discard before max_use_ttl_ms expiry
 *   - Logical clock for elapsed time and explicit WF_vars fairness for termination
 *   - Zero PC disk persistence
 *)

CONSTANT Fault  \* "none" for normal execution; fault names test invariant sensitivity

MaxTime == 4
RequestTimeout == 2
CredTtl == 1
MaxReqId == 2

Tabs == {"tab1", "tab2"}
Origins == {"https://bank.example", "https://other.example"}
Frames == {"frame0", "frame1"}
Fields == {"field1", "field2"}
Accounts == {"acc1", "acc2"}
Actions == {"login", "totp"}

Target(tab, origin, frame, field) ==
    [tab |-> tab, origin |-> origin, frame |-> frame, field |-> field]

InitialTarget == Target("tab1", "https://bank.example", "frame0", "field1")

\* Vault entries: acc1 has login + totp on bank.example; acc2 has login only; other.example has none.
VaultHasEntry(origin, account, action) ==
    /\ origin = "https://bank.example"
    /\ \/ (account = "acc1" /\ action \in {"login", "totp"})
       \/ (account = "acc2" /\ action = "login")

NoReq == [
    reqId |-> 0,
    phase |-> "idle",
    origin |-> "none",
    action |-> "none",
    boundTarget |-> InitialTarget,
    sentAt |-> 0,
    deadline |-> 0,
    selectedAccount |-> "none"
]

NoPending == [
    reqId |-> 0,
    origin |-> "none",
    action |-> "none",
    state |-> "none",
    selectedAccount |-> "none",
    status |-> "none",
    deadline |-> 0
]

NoResponse == [
    reqId |-> 0,
    origin |-> "none",
    action |-> "none",
    account |-> "none",
    status |-> "none",
    issuedAt |-> 0
]

VARIABLES
    now,            \* Logical clock in 0..MaxTime
    browserTarget,  \* Current active browser target [tab, origin, frame, field]
    activeReqId,    \* Currently active request ID on PC (0 if none)
    usedReqIds,     \* Bounded set of already-used request IDs
    req,            \* Current PC request record
    phonePending,   \* Pending approval state at Phone
    pcResponse,     \* Transient in-memory credential held by PC extension before DOM injection
    deliveries,     \* Sequence of completed DOM credential deliveries
    pcDiskSecrets   \* Secrets persisted on PC disk (must always be empty!)

vars == <<now, browserTarget, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

TerminalPhases == {"idle", "delivered", "cancelled", "timedOut", "discarded", "rejected"}
ActivePhases == {"requested", "received"}

TypeOK ==
    /\ now \in 0..MaxTime
    /\ browserTarget.tab \in Tabs
    /\ browserTarget.origin \in Origins
    /\ browserTarget.frame \in Frames
    /\ browserTarget.field \in Fields
    /\ activeReqId \in 0..MaxReqId
    /\ usedReqIds \subseteq (1..MaxReqId)
    /\ req.phase \in (TerminalPhases \cup ActivePhases)
    /\ pcDiskSecrets = {}

Init ==
    /\ now = 0
    /\ browserTarget = InitialTarget
    /\ activeReqId = 0
    /\ usedReqIds = {}
    /\ req = NoReq
    /\ phonePending = NoPending
    /\ pcResponse = NoResponse
    /\ deliveries = <<>>
    /\ pcDiskSecrets = {}

\* Start a new autofill request bound to the current browserTarget and logical clock deadline.
StartFillRequest(reqId, origin, action) ==
    /\ req.phase \in TerminalPhases
    /\ phonePending = NoPending
    /\ reqId \in (1..MaxReqId) \ usedReqIds
    /\ origin \in Origins
    /\ action \in Actions
    /\ now + RequestTimeout <= MaxTime
    /\ LET startTarget == Target("tab1", origin, "frame0", "field1")
       IN /\ browserTarget' = startTarget
          /\ activeReqId' = reqId
          /\ usedReqIds' = usedReqIds \cup {reqId}
          /\ req' = [
                 reqId |-> reqId,
                 phase |-> "requested",
                 origin |-> origin,
                 action |-> action,
                 boundTarget |-> startTarget,
                 sentAt |-> now,
                 deadline |-> now + RequestTimeout,
                 selectedAccount |-> "none"
             ]
          /\ phonePending' = [
                 reqId |-> reqId,
                 origin |-> origin,
                 action |-> action,
                 state |-> "awaitingApproval",
                 selectedAccount |-> "none",
                 status |-> "none",
                 deadline |-> now + RequestTimeout
             ]
    /\ UNCHANGED <<now, pcResponse, deliveries, pcDiskSecrets>>

\* Phone user selects an account and approves with biometric authentication.
PhoneApprove(account) ==
    /\ phonePending /= NoPending
    /\ phonePending.state = "awaitingApproval"
    /\ account \in Accounts
    /\ VaultHasEntry(phonePending.origin, account, phonePending.action) \/ Fault = "accountMismatch"
    /\ phonePending' = [phonePending EXCEPT
           !.state = "responded",
           !.selectedAccount = account,
           !.status = "APPROVED"]
    /\ UNCHANGED <<now, browserTarget, activeReqId, usedReqIds, req, pcResponse, deliveries, pcDiskSecrets>>

\* Phone user denies the request.
PhoneDeny ==
    /\ phonePending /= NoPending
    /\ phonePending.state = "awaitingApproval"
    /\ phonePending' = [phonePending EXCEPT
           !.state = "responded",
           !.status = "DENIED"]
    /\ UNCHANGED <<now, browserTarget, activeReqId, usedReqIds, req, pcResponse, deliveries, pcDiskSecrets>>

\* Phone finds no matching vault entry for (origin, action).
PhoneNotFound ==
    /\ phonePending /= NoPending
    /\ phonePending.state = "awaitingApproval"
    /\ ~\E a \in Accounts : VaultHasEntry(phonePending.origin, a, phonePending.action)
    /\ phonePending' = [phonePending EXCEPT
           !.state = "responded",
           !.status = "NOT_FOUND"]
    /\ UNCHANGED <<now, browserTarget, activeReqId, usedReqIds, req, pcResponse, deliveries, pcDiskSecrets>>

\* Phone approval prompt expires when logical clock passes the request deadline.
PhoneExpire ==
    /\ phonePending /= NoPending
    /\ phonePending.state = "awaitingApproval"
    /\ now >= phonePending.deadline
    /\ phonePending' = [phonePending EXCEPT
           !.state = "responded",
           !.status = "EXPIRED"]
    /\ UNCHANGED <<now, browserTarget, activeReqId, usedReqIds, req, pcResponse, deliveries, pcDiskSecrets>>

\* PC/Extension cancels the active request (e.g., user cancels or closes popup).
CancelRequest ==
    /\ req.phase \in ActivePhases
    /\ req' = [req EXCEPT !.phase = "cancelled"]
    /\ activeReqId' = 0
    /\ pcResponse' = NoResponse
    /\ UNCHANGED <<now, browserTarget, usedReqIds, phonePending, deliveries, pcDiskSecrets>>

\* PC/Extension times out the pending request once logical clock exceeds its deadline.
ExpireRequest ==
    /\ req.phase = "requested"
    /\ now >= req.deadline
    /\ req' = [req EXCEPT !.phase = "timedOut"]
    /\ activeReqId' = 0
    /\ UNCHANGED <<now, browserTarget, usedReqIds, phonePending, pcResponse, deliveries, pcDiskSecrets>>

\* PC receives the phone's response; late or mismatched responses are discarded.
ReceivePhoneResponse ==
    /\ phonePending /= NoPending
    /\ phonePending.state = "responded"
    /\ phonePending' = NoPending
    /\ IF (req.phase = "requested"
           /\ activeReqId = req.reqId
           /\ phonePending.reqId = req.reqId
           /\ now < req.deadline)
          \/ Fault = "lateResult"
       THEN IF phonePending.status = "APPROVED"
            THEN /\ req' = [req EXCEPT !.phase = "received", !.selectedAccount = phonePending.selectedAccount]
                 /\ pcResponse' = [
                        reqId |-> phonePending.reqId,
                        origin |-> phonePending.origin,
                        action |-> phonePending.action,
                        account |-> phonePending.selectedAccount,
                        status |-> "APPROVED",
                        issuedAt |-> now
                    ]
                 /\ UNCHANGED activeReqId
            ELSE /\ req' = [req EXCEPT !.phase = "rejected"]
                 /\ activeReqId' = 0
                 /\ pcResponse' = NoResponse
       ELSE UNCHANGED <<activeReqId, req, pcResponse>>
    /\ UNCHANGED <<now, browserTarget, usedReqIds, deliveries, pcDiskSecrets>>

\* Browser target changes (tab switch, origin navigation, iframe focus change, or field change).
\* Browser target changes (tab switch, origin navigation, iframe focus change, or field change).
ChangeTab(t) ==
    /\ req.phase \in ActivePhases
    /\ browserTarget = req.boundTarget
    /\ t \in Tabs /\ t /= browserTarget.tab
    /\ browserTarget' = [browserTarget EXCEPT !.tab = t]
    /\ UNCHANGED <<now, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

ChangeOrigin(o) ==
    /\ req.phase \in ActivePhases
    /\ browserTarget = req.boundTarget
    /\ o \in Origins /\ o /= browserTarget.origin
    /\ browserTarget' = [browserTarget EXCEPT !.origin = o]
    /\ UNCHANGED <<now, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

ChangeFrame(f) ==
    /\ req.phase \in ActivePhases
    /\ browserTarget = req.boundTarget
    /\ f \in Frames /\ f /= browserTarget.frame
    /\ browserTarget' = [browserTarget EXCEPT !.frame = f]
    /\ UNCHANGED <<now, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

ChangeField(fld) ==
    /\ req.phase \in ActivePhases
    /\ browserTarget = req.boundTarget
    /\ fld \in Fields /\ fld /= browserTarget.field
    /\ browserTarget' = [browserTarget EXCEPT !.field = fld]
    /\ UNCHANGED <<now, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

\* Extension delivers credential to DOM only if target is unchanged and TTL is valid.
DeliverCredential ==
    /\ req.phase = "received"
    /\ pcResponse /= NoResponse
    /\ pcResponse.status = "APPROVED"
    /\ activeReqId = req.reqId
    /\ pcResponse.reqId = req.reqId
    /\ pcResponse.origin = req.origin
    /\ pcResponse.action = req.action
    /\ pcResponse.account = req.selectedAccount
    /\ (browserTarget = req.boundTarget \/ Fault = "targetBypass")
    /\ ((now - pcResponse.issuedAt <= CredTtl) \/ Fault = "ttlBypass")
    /\ deliveries' = Append(deliveries, [
           reqId |-> req.reqId,
           origin |-> req.origin,
           action |-> req.action,
           account |-> req.selectedAccount,
           target |-> browserTarget,
           boundTarget |-> req.boundTarget,
           issuedAt |-> pcResponse.issuedAt,
           deliveredAt |-> now
       ])
    /\ req' = [req EXCEPT !.phase = "delivered"]
    /\ activeReqId' = 0
    /\ pcResponse' = NoResponse
    /\ UNCHANGED <<now, browserTarget, usedReqIds, phonePending, pcDiskSecrets>>

\* Extension discards transient credential if browser target changed or max_use_ttl_ms expired.
DiscardCredential ==
    /\ req.phase = "received"
    /\ pcResponse /= NoResponse
    /\ (browserTarget /= req.boundTarget \/ (now - pcResponse.issuedAt > CredTtl))
    /\ req' = [req EXCEPT !.phase = "discarded"]
    /\ activeReqId' = 0
    /\ pcResponse' = NoResponse
    /\ UNCHANGED <<now, browserTarget, usedReqIds, phonePending, deliveries, pcDiskSecrets>>

\* Logical clock advances while work is in flight.
Tick ==
    /\ now < MaxTime
    /\ (req.phase \in ActivePhases \/ phonePending /= NoPending)
    /\ now' = now + 1
    /\ UNCHANGED <<browserTarget, activeReqId, usedReqIds, req, phonePending, pcResponse, deliveries, pcDiskSecrets>>

\* Terminal stuttering step so TLC can verify termination properties without -deadlock.
TerminalStutter ==
    /\ req.phase \in TerminalPhases
    /\ phonePending = NoPending
    /\ UNCHANGED vars

Next ==
    \/ \E r \in 1..MaxReqId, o \in Origins, a \in Actions : StartFillRequest(r, o, a)
    \/ \E acc \in Accounts : PhoneApprove(acc)
    \/ PhoneDeny
    \/ PhoneNotFound
    \/ PhoneExpire
    \/ CancelRequest
    \/ ExpireRequest
    \/ ReceivePhoneResponse
    \/ \E t \in Tabs : ChangeTab(t)
    \/ \E o \in Origins : ChangeOrigin(o)
    \/ \E f \in Frames : ChangeFrame(f)
    \/ \E fld \in Fields : ChangeField(fld)
    \/ DeliverCredential
    \/ DiscardCredential
    \/ Tick
    \/ TerminalStutter

Spec ==
    Init /\ [][Next]_vars
         /\ WF_vars(Tick)
         /\ WF_vars(ExpireRequest)
         /\ WF_vars(PhoneExpire)
         /\ WF_vars(ReceivePhoneResponse)
         /\ WF_vars(DeliverCredential)
         /\ WF_vars(DiscardCredential)

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

ZeroPcDiskPersistence ==
    pcDiskSecrets = {}

BoundDeliveryOnly ==
    \A i \in 1..Len(deliveries) :
        LET d == deliveries[i] IN
            /\ VaultHasEntry(d.origin, d.account, d.action)
            /\ d.target = d.boundTarget
            /\ d.target.origin = d.origin
            /\ d.deliveredAt - d.issuedAt <= CredTtl

NoLateResultAccepted ==
    req.phase = "received" =>
        /\ activeReqId = req.reqId
        /\ pcResponse /= NoResponse
        /\ pcResponse.reqId = req.reqId
        /\ pcResponse.issuedAt <= req.deadline

TransientSecretCleared ==
    (req.phase /= "received") => (pcResponse = NoResponse)

ActiveRequestBinding ==
    (req.phase \in ActivePhases) => (activeReqId = req.reqId /\ req.reqId /= 0)

\* ---------------------------------------------------------------------------
\* Liveness / Termination Properties (checked without -deadlock)
\* ---------------------------------------------------------------------------

ActiveRequestTerminates ==
    (req.phase \in ActivePhases) ~> (req.phase \in TerminalPhases)

ActiveRequestIdCleared ==
    (activeReqId /= 0) ~> (activeReqId = 0)

\* ---------------------------------------------------------------------------
\* Reachability / Non-Vacuity Notes (verified by TLC state exploration)
\* ---------------------------------------------------------------------------
\* - Success path: StartFillRequest -> PhoneApprove -> ReceivePhoneResponse -> DeliverCredential
\* - Refusal path: StartFillRequest -> PhoneDeny / PhoneNotFound -> ReceivePhoneResponse (phase="rejected")
\* - Request expiry & late result: StartFillRequest -> Tick* -> ExpireRequest -> PhoneApprove -> ReceivePhoneResponse (discarded)
\* - Target-change discard: StartFillRequest -> PhoneApprove -> ReceivePhoneResponse -> Change{Tab,Origin,Frame,Field} -> DiscardCredential
\* - TTL expiry discard: StartFillRequest -> PhoneApprove -> ReceivePhoneResponse -> Tick* -> DiscardCredential

====
