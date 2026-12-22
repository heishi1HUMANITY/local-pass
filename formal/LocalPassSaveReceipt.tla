---- MODULE LocalPassSaveReceipt ----
EXTENDS Naturals

CONSTANT Fault

ArmStates == {"idle", "armed", "persisting", "persisted", "handoff", "closed"}
ReceiptValues == {"none", "UNKNOWN", "PENDING", "DONE", "NOT_SAVED"}
PhoneStates == {"none", "quoted", "PENDING", "DONE", "NOT_SAVED", "expired"}

VARIABLES
    armState,
    secretInMem,
    deadlineExpired,
    storageAvail,
    memReceipt,
    memPersistedStatus,
    memConfirmedUnknown,
    storedReceipt,
    phoneState,
    passwordSent,
    sendCount,
    persistedBeforeSend,
    sentAfterDeadline,
    everPersistedPending,
    knownPendingInWorker,
    workerRestarts,
    hydrated

vars == <<
    armState,
    secretInMem,
    deadlineExpired,
    storageAvail,
    memReceipt,
    memPersistedStatus,
    memConfirmedUnknown,
    storedReceipt,
    phoneState,
    passwordSent,
    sendCount,
    persistedBeforeSend,
    sentAfterDeadline,
    everPersistedPending,
    knownPendingInWorker,
    workerRestarts,
    hydrated
>>

Init ==
    /\ armState = "idle"
    /\ secretInMem = FALSE
    /\ deadlineExpired = FALSE
    /\ storageAvail \in BOOLEAN
    /\ memReceipt = "none"
    /\ memPersistedStatus = "none"
    /\ memConfirmedUnknown = FALSE
    /\ storedReceipt = "none"
    /\ phoneState = "none"
    /\ passwordSent = FALSE
    /\ sendCount = 0
    /\ persistedBeforeSend = FALSE
    /\ sentAfterDeadline = FALSE
    /\ everPersistedPending = FALSE
    /\ knownPendingInWorker = FALSE
    /\ workerRestarts = 0
    /\ hydrated = TRUE

Prepare ==
    /\ armState = "idle"
    /\ phoneState = "none"
    /\ hydrated
    /\ memReceipt = "none"
    /\ storedReceipt = "none"
    /\ storageAvail
    /\ armState' = "armed"
    /\ phoneState' = "quoted"
    /\ secretInMem' = TRUE
    /\ deadlineExpired' = FALSE
    /\ UNCHANGED <<
        storageAvail, memReceipt, memPersistedStatus, memConfirmedUnknown,
        storedReceipt, passwordSent, sendCount, persistedBeforeSend,
        sentAfterDeadline, everPersistedPending, knownPendingInWorker,
        workerRestarts, hydrated
        >>

BeginPersist ==
    /\ armState = "armed"
    /\ ~deadlineExpired
    /\ secretInMem
    /\ storageAvail
    /\ armState' = "persisting"
    /\ UNCHANGED <<
        secretInMem, deadlineExpired, storageAvail, memReceipt,
        memPersistedStatus, memConfirmedUnknown, storedReceipt, phoneState,
        passwordSent, sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

DeadlineTick ==
    /\ armState \in {"armed", "persisting", "persisted"}
    /\ ~deadlineExpired
    /\ deadlineExpired' = TRUE
    /\ secretInMem' = FALSE
    /\ UNCHANGED <<
        armState, storageAvail, memReceipt, memPersistedStatus,
        memConfirmedUnknown, storedReceipt, phoneState, passwordSent,
        sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

PersistInitialSuccess ==
    /\ armState = "persisting"
    /\ ~deadlineExpired
    /\ storageAvail
    /\ armState' = "persisted"
    /\ storedReceipt' = "UNKNOWN"
    /\ UNCHANGED <<
        secretInMem, deadlineExpired, storageAvail, memReceipt,
        memPersistedStatus, memConfirmedUnknown, phoneState, passwordSent,
        sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

PersistInitialFail ==
    /\ armState = "persisting"
    /\ armState' = "closed"
    /\ secretInMem' = FALSE
    /\ storedReceipt' = "none"
    /\ memReceipt' = "none"
    /\ memPersistedStatus' = "none"
    /\ memConfirmedUnknown' = FALSE
    /\ phoneState' = "NOT_SAVED"
    /\ UNCHANGED <<
        deadlineExpired, storageAvail, passwordSent, sendCount,
        persistedBeforeSend, sentAfterDeadline, everPersistedPending,
        knownPendingInWorker, workerRestarts, hydrated
        >>

AbortPersistOnDeadline ==
    /\ armState \in {"persisting", "persisted"}
    /\ deadlineExpired
    /\ armState' = "closed"
    /\ secretInMem' = FALSE
    /\ storedReceipt' = "none"
    /\ phoneState' = "NOT_SAVED"
    /\ UNCHANGED <<
        deadlineExpired, storageAvail, memReceipt, memPersistedStatus,
        memConfirmedUnknown, passwordSent, sendCount, persistedBeforeSend,
        sentAfterDeadline, everPersistedPending, knownPendingInWorker,
        workerRestarts, hydrated
        >>

SendPassword ==
    /\ \/ (armState = "persisted" /\ ~deadlineExpired /\ storedReceipt = "UNKNOWN")
       \/ (Fault = "sendWithoutPersist" /\ armState = "armed" /\ ~deadlineExpired)
       \/ (Fault = "sendAfterDeadline" /\ armState = "persisted" /\ deadlineExpired /\ storedReceipt = "UNKNOWN")
    /\ armState' = "handoff"
    /\ secretInMem' = FALSE
    /\ phoneState' = "PENDING"
    /\ passwordSent' = TRUE
    /\ sendCount' = sendCount + 1
    /\ persistedBeforeSend' = (storedReceipt = "UNKNOWN")
    /\ sentAfterDeadline' = deadlineExpired
    /\ memReceipt' = IF storedReceipt = "UNKNOWN" THEN "UNKNOWN" ELSE "none"
    /\ memPersistedStatus' = storedReceipt
    /\ memConfirmedUnknown' = FALSE
    /\ UNCHANGED <<
        deadlineExpired, storageAvail, storedReceipt,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

ReceiveInitialAck(persistOk) ==
    /\ armState = "handoff"
    /\ phoneState = "PENDING"
    /\ hydrated
    /\ armState' = "closed"
    /\ memReceipt' = "PENDING"
    /\ memConfirmedUnknown' = FALSE
    /\ knownPendingInWorker' = TRUE
    /\ IF persistOk
       THEN /\ storedReceipt' = "PENDING"
            /\ memPersistedStatus' = "PENDING"
            /\ everPersistedPending' = TRUE
       ELSE UNCHANGED <<storedReceipt, memPersistedStatus, everPersistedPending>>
    /\ UNCHANGED <<
        secretInMem, deadlineExpired, storageAvail, phoneState,
        passwordSent, sendCount, persistedBeforeSend, sentAfterDeadline,
        workerRestarts, hydrated
        >>

LoseInitialAck ==
    /\ armState = "handoff"
    /\ armState' = "closed"
    /\ memConfirmedUnknown' = FALSE
    /\ UNCHANGED <<
        secretInMem, deadlineExpired, storageAvail, memReceipt,
        memPersistedStatus, storedReceipt, phoneState, passwordSent,
        sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

PhoneResolve(st) ==
    /\ phoneState = "PENDING"
    /\ st \in {"DONE", "NOT_SAVED", "expired"}
    /\ phoneState' = st
    /\ UNCHANGED <<
        armState, secretInMem, deadlineExpired, storageAvail, memReceipt,
        memPersistedStatus, memConfirmedUnknown, storedReceipt, passwordSent,
        sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending, knownPendingInWorker, workerRestarts, hydrated
        >>

QueryStatus(reachable, persistOk) ==
    /\ hydrated
    /\ armState = "closed"
    /\ memReceipt \in {"UNKNOWN", "PENDING"}
    /\ IF reachable
       THEN LET reported ==
                CASE phoneState = "PENDING" -> "PENDING"
                  [] phoneState = "DONE" -> "DONE"
                  [] phoneState = "NOT_SAVED" -> "NOT_SAVED"
                  [] OTHER -> "UNKNOWN"
            IN /\ memReceipt' = reported
               /\ memConfirmedUnknown' = (reported = "UNKNOWN")
               /\ knownPendingInWorker' = (reported = "PENDING")
               /\ IF persistOk /\ memPersistedStatus /= reported
                  THEN /\ storedReceipt' = reported
                       /\ memPersistedStatus' = reported
                       /\ everPersistedPending' = (everPersistedPending \/ reported = "PENDING")
                  ELSE UNCHANGED <<storedReceipt, memPersistedStatus, everPersistedPending>>
               /\ UNCHANGED <<
                    armState, secretInMem, deadlineExpired, storageAvail,
                    phoneState, passwordSent, sendCount, persistedBeforeSend,
                    sentAfterDeadline, workerRestarts, hydrated
                      >>
       ELSE IF Fault = "downgradePendingOnOffline" /\ memReceipt = "PENDING"
            THEN /\ memReceipt' = "UNKNOWN"
                 /\ memConfirmedUnknown' = FALSE
                 /\ UNCHANGED <<
                      armState, secretInMem, deadlineExpired, storageAvail,
                      memPersistedStatus, storedReceipt, phoneState,
                      passwordSent, sendCount, persistedBeforeSend,
                      sentAfterDeadline, everPersistedPending,
                      knownPendingInWorker, workerRestarts, hydrated
                        >>
            ELSE UNCHANGED vars

CancelOperation(reachable, persistOk) ==
    /\ hydrated
    /\ armState = "closed"
    /\ memReceipt \in {"UNKNOWN", "PENDING"}
    /\ reachable
    /\ LET nextPhone == IF phoneState = "PENDING" THEN "NOT_SAVED" ELSE phoneState
           nextSt ==
               CASE phoneState = "DONE" -> "DONE"
                 [] phoneState = "expired" -> "UNKNOWN"
                 [] OTHER -> "NOT_SAVED"
       IN /\ phoneState' = nextPhone
          /\ memReceipt' = nextSt
          /\ memConfirmedUnknown' = (nextSt = "UNKNOWN")
          /\ knownPendingInWorker' = FALSE
          /\ IF persistOk
             THEN /\ storedReceipt' = nextSt
                  /\ memPersistedStatus' = nextSt
             ELSE UNCHANGED <<storedReceipt, memPersistedStatus>>
          /\ UNCHANGED <<
               armState, secretInMem, deadlineExpired, storageAvail,
               passwordSent, sendCount, persistedBeforeSend,
               sentAfterDeadline, everPersistedPending, workerRestarts,
               hydrated
                 >>

DismissReceipt(removeOk) ==
    /\ hydrated
    /\ armState = "closed"
    /\ memReceipt /= "none"
    /\ CASE memReceipt \in {"DONE", "NOT_SAVED"} \/ (memReceipt = "UNKNOWN" /\ memConfirmedUnknown) ->
            IF removeOk
            THEN /\ memReceipt' = "none"
                 /\ memPersistedStatus' = "none"
                 /\ memConfirmedUnknown' = FALSE
                 /\ storedReceipt' = "none"
                 /\ knownPendingInWorker' = FALSE
                 /\ UNCHANGED <<
                      armState, secretInMem, deadlineExpired, storageAvail,
                      phoneState, passwordSent, sendCount, persistedBeforeSend,
                      sentAfterDeadline, everPersistedPending, workerRestarts,
                      hydrated
                        >>
            ELSE IF Fault = "clearMemOnRemoveFail"
                 THEN /\ memReceipt' = "none"
                      /\ memPersistedStatus' = "none"
                      /\ memConfirmedUnknown' = FALSE
                      /\ knownPendingInWorker' = FALSE
                      /\ UNCHANGED <<
                           armState, secretInMem, deadlineExpired,
                           storageAvail, storedReceipt, phoneState,
                           passwordSent, sendCount, persistedBeforeSend,
                           sentAfterDeadline, everPersistedPending,
                           workerRestarts, hydrated
                             >>
                 ELSE UNCHANGED vars
         [] memReceipt = "PENDING" ->
            IF Fault = "dismissPending" /\ removeOk
            THEN /\ memReceipt' = "none"
                 /\ memPersistedStatus' = "none"
                 /\ memConfirmedUnknown' = FALSE
                 /\ storedReceipt' = "none"
                 /\ knownPendingInWorker' = FALSE
                 /\ UNCHANGED <<
                      armState, secretInMem, deadlineExpired, storageAvail,
                      phoneState, passwordSent, sendCount, persistedBeforeSend,
                      sentAfterDeadline, everPersistedPending, workerRestarts,
                      hydrated
                        >>
            ELSE UNCHANGED vars
         [] OTHER ->
            IF Fault = "dismissUnconfirmedUnknown" /\ removeOk
            THEN /\ memReceipt' = "none"
                 /\ memPersistedStatus' = "none"
                 /\ memConfirmedUnknown' = FALSE
                 /\ storedReceipt' = "none"
                 /\ knownPendingInWorker' = FALSE
                 /\ UNCHANGED <<
                      armState, secretInMem, deadlineExpired, storageAvail,
                      phoneState, passwordSent, sendCount, persistedBeforeSend,
                      sentAfterDeadline, everPersistedPending, workerRestarts,
                      hydrated
                        >>
            ELSE UNCHANGED vars

WorkerRestart ==
    /\ workerRestarts < 1
    /\ (armState /= "idle" \/ memReceipt /= "none" \/ storedReceipt /= "none")
    /\ workerRestarts' = workerRestarts + 1
    /\ hydrated' = FALSE
    /\ memReceipt' = "none"
    /\ memPersistedStatus' = "none"
    /\ memConfirmedUnknown' = FALSE
    /\ knownPendingInWorker' = FALSE
    /\ secretInMem' = FALSE
    /\ armState' = IF armState \in {"armed", "persisting", "persisted", "handoff"} THEN "closed" ELSE armState
    /\ phoneState' = IF armState \in {"armed", "persisting", "persisted"} THEN "NOT_SAVED" ELSE phoneState
    /\ UNCHANGED <<
        deadlineExpired, storageAvail, storedReceipt, passwordSent,
        sendCount, persistedBeforeSend, sentAfterDeadline,
        everPersistedPending
        >>

Hydrate ==
    /\ ~hydrated
    /\ hydrated' = TRUE
    /\ memReceipt' = storedReceipt
    /\ memPersistedStatus' = storedReceipt
    /\ memConfirmedUnknown' = FALSE
    /\ knownPendingInWorker' = (storedReceipt = "PENDING")
    /\ UNCHANGED <<
        armState, secretInMem, deadlineExpired, storageAvail, storedReceipt,
        phoneState, passwordSent, sendCount, persistedBeforeSend,
        sentAfterDeadline, everPersistedPending, workerRestarts
        >>

Next ==
    \/ Prepare
    \/ BeginPersist
    \/ DeadlineTick
    \/ PersistInitialSuccess
    \/ PersistInitialFail
    \/ AbortPersistOnDeadline
    \/ SendPassword
    \/ \E ok \in BOOLEAN : ReceiveInitialAck(ok)
    \/ LoseInitialAck
    \/ \E st \in {"DONE", "NOT_SAVED", "expired"} : PhoneResolve(st)
    \/ \E r \in BOOLEAN, ok \in BOOLEAN : QueryStatus(r, ok)
    \/ \E r \in BOOLEAN, ok \in BOOLEAN : CancelOperation(r, ok)
    \/ \E ok \in BOOLEAN : DismissReceipt(ok)
    \/ WorkerRestart
    \/ Hydrate

Spec == Init /\ [][Next]_vars /\ WF_vars(DeadlineTick) /\ WF_vars(AbortPersistOnDeadline)

TypeOK ==
    /\ armState \in ArmStates
    /\ secretInMem \in BOOLEAN
    /\ deadlineExpired \in BOOLEAN
    /\ storageAvail \in BOOLEAN
    /\ memReceipt \in ReceiptValues
    /\ memPersistedStatus \in ReceiptValues
    /\ memConfirmedUnknown \in BOOLEAN
    /\ storedReceipt \in ReceiptValues
    /\ phoneState \in PhoneStates
    /\ passwordSent \in BOOLEAN
    /\ sendCount \in 0..2
    /\ persistedBeforeSend \in BOOLEAN
    /\ sentAfterDeadline \in BOOLEAN
    /\ everPersistedPending \in BOOLEAN
    /\ knownPendingInWorker \in BOOLEAN
    /\ workerRestarts \in 0..1
    /\ hydrated \in BOOLEAN

NoSendWithoutPersistedReceipt ==
    passwordSent => persistedBeforeSend

NoSendAfterDeadline ==
    passwordSent => ~sentAfterDeadline

AtMostOnePasswordTransmission ==
    sendCount <= 1

SecretZeroizedAfterHandoffOrDeadline ==
    (armState \in {"handoff", "closed"} \/ deadlineExpired) => ~secretInMem

PendingPhoneAlwaysRecoverable ==
    /\ phoneState = "PENDING" =>
        /\ storedReceipt \in {"UNKNOWN", "PENDING"}
        /\ hydrated => (memReceipt \in {"UNKNOWN", "PENDING"} /\ ~memConfirmedUnknown)
    /\ (phoneState = "PENDING" /\ everPersistedPending) =>
        /\ storedReceipt = "PENDING"
        /\ hydrated => memReceipt = "PENDING"
    /\ (phoneState = "PENDING" /\ knownPendingInWorker /\ hydrated) =>
        memReceipt = "PENDING"

NoMemoryStorageSplitBrain ==
    (hydrated /\ armState \notin {"persisting", "persisted"}) =>
        /\ ((memReceipt = "none") <=> (storedReceipt = "none"))
        /\ memPersistedStatus = storedReceipt

ActivePersistTerminates ==
    (armState \in {"persisting", "persisted"}) ~> (armState \notin {"persisting", "persisted"})

====
