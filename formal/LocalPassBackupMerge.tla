---- MODULE LocalPassBackupMerge ----
EXTENDS Naturals, FiniteSets

CONSTANT Fault

MaxEpoch == 2
MaxGen == 3
Origins == {"origA", "origB"}
ConflictKinds == {"same_id", "origin_divergence", "same_origin_user"}
Resolutions == {"keep_local", "replace_local", "keep_both"}

VARIABLES
    vaultUnlocked,
    sessionEpoch,
    vaultGen,
    localEntry,
    addedBackupEntry,
    pendingMerge,
    lastAction,
    lastCommitConfirmed,
    lastCommitOriginRebindOk,
    lastCommitFreshGen,
    lastCommitFreshEpoch,
    lastCommitKind,
    lastCommitMetaPreserved,
    lastCommitBindingClearedOnOriginChange,
    pcDiskSecrets

vars == <<
    vaultUnlocked, sessionEpoch, vaultGen, localEntry, addedBackupEntry,
    pendingMerge, lastAction, lastCommitConfirmed, lastCommitOriginRebindOk,
    lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
    lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
>>

NoPlan == [
    conflictKind |-> "none",
    backupVer |-> 1,
    backupOrigin |-> "origA",
    planEpoch |-> 0,
    planGen |-> 0,
    decision |-> "keep_local",
    confirmed |-> FALSE,
    originRebindConfirmed |-> FALSE
]

TypeOK ==
    /\ vaultUnlocked \in BOOLEAN
    /\ sessionEpoch \in 0..MaxEpoch
    /\ vaultGen \in 0..MaxGen
    /\ localEntry.ver \in 1..MaxGen
    /\ localEntry.origin \in Origins
    /\ localEntry.hasHistory \in BOOLEAN
    /\ localEntry.hasBinding \in BOOLEAN
    /\ addedBackupEntry \in BOOLEAN
    /\ (pendingMerge = NoPlan \/ (
            /\ pendingMerge.conflictKind \in ConflictKinds
            /\ pendingMerge.backupVer \in 1..MaxGen
            /\ pendingMerge.backupOrigin \in Origins
            /\ pendingMerge.planEpoch \in 1..MaxEpoch
            /\ pendingMerge.planGen \in 0..MaxGen
            /\ pendingMerge.decision \in Resolutions
            /\ pendingMerge.confirmed \in BOOLEAN
            /\ pendingMerge.originRebindConfirmed \in BOOLEAN))
    /\ lastAction \in {
            "init", "unlock", "lock", "local_update", "plan",
            "choose", "commit_keep", "commit_replace", "commit_keep_both", "cancel"
       }
    /\ lastCommitConfirmed \in BOOLEAN
    /\ lastCommitOriginRebindOk \in BOOLEAN
    /\ lastCommitFreshGen \in BOOLEAN
    /\ lastCommitFreshEpoch \in BOOLEAN
    /\ lastCommitKind \in ({"none"} \cup ConflictKinds)
    /\ lastCommitMetaPreserved \in BOOLEAN
    /\ lastCommitBindingClearedOnOriginChange \in BOOLEAN
    /\ pcDiskSecrets = {}

Init ==
    /\ vaultUnlocked = FALSE
    /\ sessionEpoch = 0
    /\ vaultGen = 0
    /\ localEntry = [ver |-> 2, origin |-> "origA", hasHistory |-> TRUE, hasBinding |-> TRUE]
    /\ addedBackupEntry = FALSE
    /\ pendingMerge = NoPlan
    /\ lastAction = "init"
    /\ lastCommitConfirmed = TRUE
    /\ lastCommitOriginRebindOk = TRUE
    /\ lastCommitFreshGen = TRUE
    /\ lastCommitFreshEpoch = TRUE
    /\ lastCommitKind = "none"
    /\ lastCommitMetaPreserved = TRUE
    /\ lastCommitBindingClearedOnOriginChange = TRUE
    /\ pcDiskSecrets = {}

UnlockSession ==
    /\ ~vaultUnlocked
    /\ sessionEpoch < MaxEpoch
    /\ vaultUnlocked' = TRUE
    /\ sessionEpoch' = sessionEpoch + 1
    /\ pendingMerge' = NoPlan
    /\ lastAction' = "unlock"
    /\ UNCHANGED <<
            vaultGen, localEntry, addedBackupEntry,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

LockSession ==
    /\ vaultUnlocked
    /\ vaultUnlocked' = FALSE
    /\ pendingMerge' = IF Fault = "lockedDraftLeak" THEN pendingMerge ELSE NoPlan
    /\ lastAction' = "lock"
    /\ UNCHANGED <<
            sessionEpoch, vaultGen, localEntry, addedBackupEntry,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

LocalUpdate ==
    /\ vaultUnlocked
    /\ vaultGen < MaxGen
    /\ vaultGen' = vaultGen + 1
    /\ localEntry' = [localEntry EXCEPT
            !.ver = IF localEntry.ver < MaxGen THEN localEntry.ver + 1 ELSE MaxGen,
            !.hasHistory = TRUE]
    /\ lastAction' = "local_update"
    /\ UNCHANGED <<
            vaultUnlocked, sessionEpoch, addedBackupEntry, pendingMerge,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

PlanMerge(kind, backupVer, backupOrigin) ==
    /\ vaultUnlocked
    /\ pendingMerge = NoPlan
    /\ kind \in ConflictKinds
    /\ backupVer \in 1..MaxGen
    /\ backupOrigin \in Origins
    /\ IF kind = "origin_divergence"
       THEN backupOrigin /= localEntry.origin
       ELSE backupOrigin = localEntry.origin
    /\ pendingMerge' = [
            conflictKind |-> kind,
            backupVer |-> backupVer,
            backupOrigin |-> backupOrigin,
            planEpoch |-> sessionEpoch,
            planGen |-> vaultGen,
            decision |-> "keep_local",
            confirmed |-> FALSE,
            originRebindConfirmed |-> FALSE
       ]
    /\ lastAction' = "plan"
    /\ UNCHANGED <<
            vaultUnlocked, sessionEpoch, vaultGen, localEntry, addedBackupEntry,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

ChooseResolution(res, conf, rebindConf) ==
    /\ vaultUnlocked
    /\ pendingMerge /= NoPlan
    /\ res \in Resolutions
    /\ conf \in BOOLEAN
    /\ rebindConf \in BOOLEAN
    /\ (res = "keep_both" => pendingMerge.conflictKind = "same_origin_user")
    /\ pendingMerge' = [pendingMerge EXCEPT
            !.decision = res,
            !.confirmed = conf,
            !.originRebindConfirmed = rebindConf]
    /\ lastAction' = "choose"
    /\ UNCHANGED <<
            vaultUnlocked, sessionEpoch, vaultGen, localEntry, addedBackupEntry,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

CommitMerge ==
    /\ vaultUnlocked
    /\ pendingMerge /= NoPlan
    /\ vaultGen < MaxGen
    /\ pendingMerge.planEpoch = sessionEpoch
    /\ (Fault = "staleGenBypass" \/ pendingMerge.planGen = vaultGen)
    /\ LET isFreshGen == (pendingMerge.planGen = vaultGen)
           isFreshEpoch == (pendingMerge.planEpoch = sessionEpoch)
           kind == pendingMerge.conflictKind
           dec == pendingMerge.decision
           confOk == pendingMerge.confirmed
           rebindOk == (kind /= "origin_divergence" \/ pendingMerge.originRebindConfirmed)
       IN /\ (dec = "replace_local" => (Fault = "silentOverwrite" \/ (confOk /\ rebindOk)))
          /\ vaultGen' = vaultGen + 1
          /\ pendingMerge' = NoPlan
          /\ addedBackupEntry' = TRUE
          /\ lastCommitFreshGen' = isFreshGen
          /\ lastCommitFreshEpoch' = isFreshEpoch
          /\ lastCommitKind' = kind
          /\ IF dec = "keep_local" THEN
                LET nextLocal == IF Fault = "stripLocalMeta"
                                 THEN [localEntry EXCEPT !.hasHistory = FALSE, !.hasBinding = FALSE]
                                 ELSE localEntry
                IN /\ localEntry' = nextLocal
                   /\ lastAction' = "commit_keep"
                   /\ lastCommitConfirmed' = TRUE
                   /\ lastCommitOriginRebindOk' = TRUE
                   /\ lastCommitMetaPreserved' = (nextLocal.hasHistory = localEntry.hasHistory /\ nextLocal.hasBinding = localEntry.hasBinding)
                   /\ lastCommitBindingClearedOnOriginChange' = TRUE
             ELSE IF dec = "keep_both" THEN
                /\ kind = "same_origin_user"
                /\ localEntry' = localEntry
                /\ lastAction' = "commit_keep_both"
                /\ lastCommitConfirmed' = TRUE
                /\ lastCommitOriginRebindOk' = TRUE
                /\ lastCommitMetaPreserved' = TRUE
                /\ lastCommitBindingClearedOnOriginChange' = TRUE
             ELSE \* dec = "replace_local"
                LET clearBinding == (kind = "origin_divergence" /\ Fault /= "originRebindBypass")
                    nextLocal == [
                        ver |-> pendingMerge.backupVer,
                        origin |-> pendingMerge.backupOrigin,
                        hasHistory |-> IF kind = "origin_divergence" THEN FALSE ELSE localEntry.hasHistory,
                        hasBinding |-> IF clearBinding THEN FALSE ELSE localEntry.hasBinding
                    ]
                IN /\ localEntry' = nextLocal
                   /\ lastAction' = "commit_replace"
                   /\ lastCommitConfirmed' = confOk
                   /\ lastCommitOriginRebindOk' = rebindOk
                   /\ lastCommitMetaPreserved' = TRUE
                   /\ lastCommitBindingClearedOnOriginChange' = (~(kind = "origin_divergence") \/ ~nextLocal.hasBinding)
    /\ UNCHANGED <<vaultUnlocked, sessionEpoch, pcDiskSecrets>>

CancelMerge ==
    /\ pendingMerge /= NoPlan
    /\ pendingMerge' = NoPlan
    /\ lastAction' = "cancel"
    /\ UNCHANGED <<
            vaultUnlocked, sessionEpoch, vaultGen, localEntry, addedBackupEntry,
            lastCommitConfirmed, lastCommitOriginRebindOk,
            lastCommitFreshGen, lastCommitFreshEpoch, lastCommitKind,
            lastCommitMetaPreserved, lastCommitBindingClearedOnOriginChange, pcDiskSecrets
       >>

Idle ==
    /\ pendingMerge = NoPlan
    /\ UNCHANGED vars

Next ==
    \/ UnlockSession
    \/ LockSession
    \/ LocalUpdate
    \/ \E k \in ConflictKinds, v \in 1..MaxGen, o \in Origins : PlanMerge(k, v, o)
    \/ \E r \in Resolutions, c \in BOOLEAN, rc \in BOOLEAN : ChooseResolution(r, c, rc)
    \/ CommitMerge
    \/ CancelMerge
    \/ Idle

Fairness ==
    WF_vars(CancelMerge)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

ZeroPcDiskPersistence ==
    pcDiskSecrets = {}

LockedClearsPendingMerge ==
    ~vaultUnlocked => pendingMerge = NoPlan

NoSilentOverwriteWithoutConfirmation ==
    lastAction = "commit_replace" => (lastCommitConfirmed /\ lastCommitOriginRebindOk)

KeepLocalPreservesLocalMetadata ==
    lastAction = "commit_keep" => lastCommitMetaPreserved

OriginChangeClearsNativeBinding ==
    (lastAction = "commit_replace" /\ lastCommitKind = "origin_divergence") =>
        lastCommitBindingClearedOnOriginChange

CommitRequiresFreshGenerationAndSession ==
    lastAction \in {"commit_keep", "commit_replace", "commit_keep_both"} =>
        (lastCommitFreshGen /\ lastCommitFreshEpoch)

\* ---------------------------------------------------------------------------
\* Liveness Property
\* ---------------------------------------------------------------------------

MergePlanTerminates ==
    (pendingMerge /= NoPlan) ~> (pendingMerge = NoPlan)

====
