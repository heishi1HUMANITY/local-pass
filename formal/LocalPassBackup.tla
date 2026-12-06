---- MODULE LocalPassBackup ----
EXTENDS Naturals, FiniteSets

CONSTANTS
    BackupValues,   \* Abstract backup snapshot contents, e.g. {"b1", "b2"}
    MaxEpoch,       \* Bounded unlock session epoch (e.g. 3)
    MaxGen          \* Bounded vault generation counter (e.g. 3)

VARIABLES
    vaultUnlocked,  \* BOOLEAN: whether vault is currently unlocked
    sessionEpoch,   \* Monotonic unlock session epoch (0..MaxEpoch)
    draftEpoch,     \* BackupDraft bound epoch (0 when locked/cleared)
    pickerPending,  \* BOOLEAN: SAF document picker is currently open
    pickerEpoch,    \* Unlock session epoch captured when picker was launched
    restorePhase,   \* "idle" | "staging"
    stagedRestore,  \* Staged replacement vault [data, gen, epoch, auth] or NoStage
    diskVault,      \* Committed vault on disk [data, gen]
    lastOutcome,    \* "none" | "restored" | "failed_write" | "uncertain" | "rejected_stale_session" | "rejected_auth" | "cancelled"
    pcDiskSecrets   \* Secrets persisted on PC disk (must always be {})

vars == <<vaultUnlocked, sessionEpoch, draftEpoch, pickerPending, pickerEpoch,
          restorePhase, stagedRestore, diskVault, lastOutcome, pcDiskSecrets>>

NoStage == [data |-> "none", gen |-> 0, epoch |-> 0, auth |-> "none"]

TypeOK ==
    /\ vaultUnlocked \in BOOLEAN
    /\ sessionEpoch \in 0..MaxEpoch
    /\ draftEpoch \in 0..MaxEpoch
    /\ pickerPending \in BOOLEAN
    /\ pickerEpoch \in 0..MaxEpoch
    /\ restorePhase \in {"idle", "staging"}
    /\ stagedRestore = NoStage \/ (
           /\ stagedRestore.data \in BackupValues
           /\ stagedRestore.gen \in 1..MaxGen
           /\ stagedRestore.epoch \in 1..MaxEpoch
           /\ stagedRestore.auth = "valid")
    /\ diskVault.data \in (BackupValues \cup {"initial"})
    /\ diskVault.gen \in 0..MaxGen
    /\ lastOutcome \in {"none", "restored", "failed_write", "uncertain",
                        "rejected_stale_session", "rejected_auth", "cancelled"}
    /\ pcDiskSecrets = {}

Init ==
    /\ vaultUnlocked = FALSE
    /\ sessionEpoch = 0
    /\ draftEpoch = 0
    /\ pickerPending = FALSE
    /\ pickerEpoch = 0
    /\ restorePhase = "idle"
    /\ stagedRestore = NoStage
    /\ diskVault = [data |-> "initial", gen |-> 0]
    /\ lastOutcome = "none"
    /\ pcDiskSecrets = {}

\* Unlock vault and bind BackupDraft to the new unlock session epoch
UnlockSession ==
    /\ ~vaultUnlocked
    /\ restorePhase = "idle"
    /\ sessionEpoch < MaxEpoch
    /\ vaultUnlocked' = TRUE
    /\ sessionEpoch' = sessionEpoch + 1
    /\ draftEpoch' = sessionEpoch + 1
    /\ UNCHANGED <<pickerPending, pickerEpoch, restorePhase, stagedRestore,
                   diskVault, lastOutcome, pcDiskSecrets>>

\* Lock vault (e.g. idle timer while SAF file picker covers activity); clears draftEpoch
\* Note: pickerPending may remain TRUE with the old pickerEpoch until SAF returns
LockSession ==
    /\ vaultUnlocked
    /\ restorePhase = "idle"
    /\ vaultUnlocked' = FALSE
    /\ draftEpoch' = 0
    /\ UNCHANGED <<sessionEpoch, pickerPending, pickerEpoch, restorePhase,
                   stagedRestore, diskVault, lastOutcome, pcDiskSecrets>>

\* Launch SAF file picker, capturing current unlock session epoch
LaunchPicker ==
    /\ vaultUnlocked
    /\ ~pickerPending
    /\ restorePhase = "idle"
    /\ draftEpoch = sessionEpoch
    /\ pickerPending' = TRUE
    /\ pickerEpoch' = sessionEpoch
    /\ UNCHANGED <<vaultUnlocked, sessionEpoch, draftEpoch, restorePhase,
                   stagedRestore, diskVault, lastOutcome, pcDiskSecrets>>

\* SAF file picker returns; byte-level LPBK AEAD/Argon2id/checksum verification
\* is abstracted as lpbkAuth (covered by Rust/Kotlin test vectors & proptest).
CompletePicker(lpbkAuth, backupVal) ==
    /\ pickerPending
    /\ lpbkAuth \in {"valid", "invalid_auth", "cancelled"}
    /\ backupVal \in BackupValues
    /\ pickerPending' = FALSE
    /\ pickerEpoch' = 0
    /\ IF ~vaultUnlocked \/ pickerEpoch /= sessionEpoch \/ draftEpoch /= sessionEpoch
       THEN \* Reject result from expired or superseded unlock session
            /\ lastOutcome' = "rejected_stale_session"
            /\ UNCHANGED <<restorePhase, stagedRestore>>
       ELSE IF lpbkAuth = "cancelled"
       THEN /\ lastOutcome' = "cancelled"
            /\ UNCHANGED <<restorePhase, stagedRestore>>
       ELSE IF lpbkAuth = "invalid_auth"
       THEN /\ lastOutcome' = "rejected_auth"
            /\ UNCHANGED <<restorePhase, stagedRestore>>
       ELSE IF diskVault.gen < MaxGen
       THEN \* Authenticated LPBK snapshot staged for atomic replacement
            /\ restorePhase' = "staging"
            /\ stagedRestore' = [data |-> backupVal, gen |-> diskVault.gen + 1,
                                 epoch |-> sessionEpoch, auth |-> "valid"]
            /\ UNCHANGED lastOutcome
       ELSE /\ lastOutcome' = "failed_write"
            /\ UNCHANGED <<restorePhase, stagedRestore>>
    /\ UNCHANGED <<vaultUnlocked, sessionEpoch, draftEpoch, diskVault, pcDiskSecrets>>

\* Atomic replacement succeeds
CommitRestore ==
    /\ restorePhase = "staging"
    /\ stagedRestore /= NoStage
    /\ diskVault' = [data |-> stagedRestore.data, gen |-> stagedRestore.gen]
    /\ stagedRestore' = NoStage
    /\ restorePhase' = "idle"
    /\ lastOutcome' = "restored"
    /\ UNCHANGED <<vaultUnlocked, sessionEpoch, draftEpoch, pickerPending,
                   pickerEpoch, pcDiskSecrets>>

\* Atomic write fails before move: previous diskVault remains completely intact
FailRestore ==
    /\ restorePhase = "staging"
    /\ stagedRestore' = NoStage
    /\ restorePhase' = "idle"
    /\ lastOutcome' = "failed_write"
    /\ UNCHANGED <<vaultUnlocked, sessionEpoch, draftEpoch, pickerPending,
                   pickerEpoch, diskVault, pcDiskSecrets>>

\* Uncertain atomic move outcome: locks vault & clears draft immediately
UncertainRestore(committed) ==
    /\ committed \in BOOLEAN
    /\ restorePhase = "staging"
    /\ stagedRestore /= NoStage
    /\ diskVault' = IF committed
                    THEN [data |-> stagedRestore.data, gen |-> stagedRestore.gen]
                    ELSE diskVault
    /\ stagedRestore' = NoStage
    /\ restorePhase' = "idle"
    /\ vaultUnlocked' = FALSE
    /\ draftEpoch' = 0
    /\ lastOutcome' = "uncertain"
    /\ UNCHANGED <<sessionEpoch, pickerPending, pickerEpoch, pcDiskSecrets>>

\* Quiescent stuttering step
Idle ==
    /\ restorePhase = "idle"
    /\ ~pickerPending
    /\ UNCHANGED vars

Next ==
    \/ UnlockSession
    \/ LockSession
    \/ LaunchPicker
    \/ \E a \in {"valid", "invalid_auth", "cancelled"}, v \in BackupValues : CompletePicker(a, v)
    \/ CommitRestore
    \/ FailRestore
    \/ \E c \in BOOLEAN : UncertainRestore(c)
    \/ Idle

Fairness ==
    /\ WF_vars(\E a \in {"valid", "invalid_auth", "cancelled"}, v \in BackupValues : CompletePicker(a, v))
    /\ WF_vars(CommitRestore \/ FailRestore)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

ZeroPcDiskPersistence ==
    pcDiskSecrets = {}

NoPartialOrCorruptedVault ==
    /\ diskVault.data \in (BackupValues \cup {"initial"})
    /\ diskVault.gen \in 0..MaxGen

RestoreRequiresCurrentSessionAndAuth ==
    restorePhase = "staging" =>
        /\ vaultUnlocked
        /\ stagedRestore /= NoStage
        /\ stagedRestore.auth = "valid"
        /\ stagedRestore.epoch = sessionEpoch
        /\ draftEpoch = sessionEpoch

LockedClearsDraft ==
    ~vaultUnlocked => draftEpoch = 0

\* ---------------------------------------------------------------------------
\* Liveness / Termination Properties (under explicit WF_vars)
\* ---------------------------------------------------------------------------

PickerTerminates ==
    pickerPending ~> ~pickerPending

RestoreTerminates ==
    (restorePhase /= "idle") ~> (restorePhase = "idle")

====
