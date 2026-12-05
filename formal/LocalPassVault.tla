---- MODULE LocalPassVault ----
EXTENDS Naturals, FiniteSets

CONSTANTS
    Values,     \* Abstract vault content values, e.g. {"v1", "v2"}
    Keys,       \* Keystore KEK identifiers, e.g. {"k1", "k2"}
    MaxClock,   \* Bounded logical clock for unlock sessions (e.g. 3)
    MaxGen      \* Bounded vault generation / write counter (e.g. 3)

VARIABLES
    vaultState,     \* "locked" | "unlocked"
    diskVault,      \* Committed vault on disk: [content, keyId, gen]
    stagingVault,   \* Staged temp file during atomic write, or "none"
    writePhase,     \* "idle" | "staging" | "recovering"
    keystoreState,  \* "valid" | "invalidated" | "missing"
    activeKeyId,    \* Current Keystore KEK id in Keys
    inMemDek,       \* Unwrapped DEK in memory ("none" when locked)
    clock,          \* Logical clock (0..MaxClock)
    sessionExpiry,  \* Expiry clock for current unlock session (0 when locked)
    sessionEpoch,   \* Monotonic unlock session epoch (0..MaxGen)
    pcDiskSecrets   \* Secrets persisted on PC disk (must always be {})

vars == <<vaultState, diskVault, stagingVault, writePhase, keystoreState,
          activeKeyId, inMemDek, clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

NoStage == [content |-> "none", keyId |-> "none", gen |-> 0]

TypeOK ==
    /\ vaultState \in {"locked", "unlocked"}
    /\ diskVault.content \in (Values \cup {"empty"})
    /\ diskVault.keyId \in Keys
    /\ diskVault.gen \in 0..MaxGen
    /\ stagingVault = NoStage \/ (
           /\ stagingVault.content \in Values
           /\ stagingVault.keyId \in Keys
           /\ stagingVault.gen \in 1..MaxGen)
    /\ writePhase \in {"idle", "staging", "recovering"}
    /\ keystoreState \in {"valid", "invalidated", "missing"}
    /\ activeKeyId \in Keys
    /\ inMemDek \in (Keys \cup {"none"})
    /\ clock \in 0..MaxClock
    /\ sessionExpiry \in 0..MaxClock
    /\ sessionEpoch \in 0..MaxGen
    /\ pcDiskSecrets = {}

Init ==
    /\ vaultState = "locked"
    /\ diskVault = [content |-> "empty", keyId |-> "k1", gen |-> 0]
    /\ stagingVault = NoStage
    /\ writePhase = "idle"
    /\ keystoreState = "valid"
    /\ activeKeyId = "k1"
    /\ inMemDek = "none"
    /\ clock = 0
    /\ sessionExpiry = 0
    /\ sessionEpoch = 0
    /\ pcDiskSecrets = {}

\* Unlock vault using hardware Keystore KEK; opens a bounded logical-clock session
Unlock(key) ==
    /\ vaultState = "locked"
    /\ writePhase = "idle"
    /\ keystoreState = "valid"
    /\ key = activeKeyId
    /\ key = diskVault.keyId
    /\ clock < MaxClock
    /\ sessionEpoch < MaxGen
    /\ vaultState' = "unlocked"
    /\ inMemDek' = key
    /\ sessionExpiry' = clock + 1
    /\ sessionEpoch' = sessionEpoch + 1
    /\ UNCHANGED <<diskVault, stagingVault, writePhase, keystoreState,
                   activeKeyId, clock, pcDiskSecrets>>

\* Explicit user/idle relock zeroizes in-memory DEK
Relock ==
    /\ vaultState = "unlocked"
    /\ writePhase = "idle"
    /\ vaultState' = "locked"
    /\ inMemDek' = "none"
    /\ sessionExpiry' = 0
    /\ UNCHANGED <<diskVault, stagingVault, writePhase, keystoreState,
                   activeKeyId, clock, sessionEpoch, pcDiskSecrets>>

\* Logical clock tick (cannot advance past an expired unlocked session before ExpireSession)
TickClock ==
    /\ clock < MaxClock
    /\ vaultState = "locked" \/ clock < sessionExpiry
    /\ clock' = clock + 1
    /\ UNCHANGED <<vaultState, diskVault, stagingVault, writePhase, keystoreState,
                   activeKeyId, inMemDek, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Session expiry forces relock and DEK zeroization
ExpireSession ==
    /\ vaultState = "unlocked"
    /\ writePhase = "idle"
    /\ clock >= sessionExpiry
    /\ vaultState' = "locked"
    /\ inMemDek' = "none"
    /\ sessionExpiry' = 0
    /\ UNCHANGED <<diskVault, stagingVault, writePhase, keystoreState,
                   activeKeyId, clock, sessionEpoch, pcDiskSecrets>>

\* Hardware Keystore key becomes permanently invalidated or missing
KeystoreInvalidate(reason) ==
    /\ reason \in {"invalidated", "missing"}
    /\ keystoreState = "valid"
    /\ writePhase = "idle"
    /\ keystoreState' = reason
    /\ vaultState' = "locked"
    /\ inMemDek' = "none"
    /\ sessionExpiry' = 0
    /\ UNCHANGED <<diskVault, stagingVault, writePhase, activeKeyId,
                   clock, sessionEpoch, pcDiskSecrets>>

\* Stage an atomic vault write to sibling temp file (diskVault remains untouched)
BeginWrite(newVal) ==
    /\ newVal \in Values
    /\ vaultState = "unlocked"
    /\ writePhase = "idle"
    /\ keystoreState = "valid"
    /\ inMemDek = diskVault.keyId
    /\ clock < sessionExpiry
    /\ diskVault.gen < MaxGen
    /\ stagingVault' = [content |-> newVal, keyId |-> activeKeyId, gen |-> diskVault.gen + 1]
    /\ writePhase' = "staging"
    /\ UNCHANGED <<vaultState, diskVault, keystoreState, activeKeyId,
                   inMemDek, clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Atomic rename succeeds: staged vault becomes active diskVault
CommitWrite ==
    /\ writePhase = "staging"
    /\ stagingVault /= NoStage
    /\ diskVault' = stagingVault
    /\ stagingVault' = NoStage
    /\ writePhase' = "idle"
    /\ UNCHANGED <<vaultState, keystoreState, activeKeyId, inMemDek,
                   clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Write fails before atomic move (e.g. I/O error or expired authorization)
AbortWrite ==
    /\ writePhase = "staging"
    /\ stagingVault' = NoStage
    /\ writePhase' = "idle"
    /\ UNCHANGED <<vaultState, diskVault, keystoreState, activeKeyId,
                   inMemDek, clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Uncertain atomic move outcome: locks vault immediately, diskVault is either old or new (never partial)
UncertainWriteOutcome(committed) ==
    /\ committed \in BOOLEAN
    /\ writePhase = "staging"
    /\ stagingVault /= NoStage
    /\ diskVault' = IF committed THEN stagingVault ELSE diskVault
    /\ stagingVault' = NoStage
    /\ writePhase' = "idle"
    /\ vaultState' = "locked"
    /\ inMemDek' = "none"
    /\ sessionExpiry' = 0
    /\ UNCHANGED <<keystoreState, activeKeyId, clock, sessionEpoch, pcDiskSecrets>>

\* Begin recovery with a fresh Keystore key after key invalidation/loss
BeginRecovery(newKey, recoveredVal) ==
    /\ newKey \in Keys
    /\ recoveredVal \in Values
    /\ writePhase = "idle"
    /\ keystoreState \in {"invalidated", "missing"}
    /\ newKey /= diskVault.keyId
    /\ diskVault.gen < MaxGen
    /\ stagingVault' = [content |-> recoveredVal, keyId |-> newKey, gen |-> diskVault.gen + 1]
    /\ writePhase' = "recovering"
    /\ UNCHANGED <<vaultState, diskVault, keystoreState, activeKeyId,
                   inMemDek, clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Recovery atomic move succeeds: new key becomes active and vault remains locked until user unlocks
CommitRecovery ==
    /\ writePhase = "recovering"
    /\ stagingVault /= NoStage
    /\ diskVault' = stagingVault
    /\ activeKeyId' = stagingVault.keyId
    /\ keystoreState' = "valid"
    /\ stagingVault' = NoStage
    /\ writePhase' = "idle"
    /\ vaultState' = "locked"
    /\ inMemDek' = "none"
    /\ sessionExpiry' = 0
    /\ UNCHANGED <<clock, sessionEpoch, pcDiskSecrets>>

\* Failed recovery preserves previous diskVault and key reference
AbortRecovery ==
    /\ writePhase = "recovering"
    /\ stagingVault' = NoStage
    /\ writePhase' = "idle"
    /\ UNCHANGED <<vaultState, diskVault, keystoreState, activeKeyId,
                   inMemDek, clock, sessionExpiry, sessionEpoch, pcDiskSecrets>>

\* Quiescent stuttering step when vault is locked and no write is in flight
Idle ==
    /\ writePhase = "idle"
    /\ vaultState = "locked"
    /\ UNCHANGED vars

Next ==
    \/ \E k \in Keys : Unlock(k)
    \/ Relock
    \/ TickClock
    \/ ExpireSession
    \/ \E r \in {"invalidated", "missing"} : KeystoreInvalidate(r)
    \/ \E v \in Values : BeginWrite(v)
    \/ CommitWrite
    \/ AbortWrite
    \/ \E c \in BOOLEAN : UncertainWriteOutcome(c)
    \/ \E k \in Keys, v \in Values : BeginRecovery(k, v)
    \/ CommitRecovery
    \/ AbortRecovery
    \/ Idle

Fairness ==
    /\ WF_vars(CommitWrite \/ AbortWrite)
    /\ WF_vars(CommitRecovery \/ AbortRecovery)
    /\ WF_vars(TickClock)
    /\ WF_vars(ExpireSession)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

ZeroPcDiskPersistence ==
    pcDiskSecrets = {}

NoPartialOrCorruptedDiskVault ==
    /\ diskVault.content \in (Values \cup {"empty"})
    /\ diskVault.keyId \in Keys
    /\ diskVault.gen \in 0..MaxGen

LockedMeansZeroizedDek ==
    vaultState = "locked" => (inMemDek = "none" /\ sessionExpiry = 0)

UnlockedRequiresValidKeyAndActiveSession ==
    vaultState = "unlocked" =>
        /\ keystoreState = "valid"
        /\ inMemDek = diskVault.keyId
        /\ inMemDek = activeKeyId
        /\ clock <= sessionExpiry

StagingNeverOverwritesDiskUntilCommit ==
    writePhase \in {"staging", "recovering"} =>
        /\ stagingVault /= NoStage
        /\ stagingVault.gen = diskVault.gen + 1

\* ---------------------------------------------------------------------------
\* Liveness / Termination Properties (under explicit WF_vars)
\* ---------------------------------------------------------------------------

WriteTerminates ==
    (writePhase /= "idle") ~> (writePhase = "idle")

UnlockSessionTerminates ==
    (vaultState = "unlocked") ~> (vaultState = "locked")

====
