---- MODULE LocalPassPasswordSave ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault

Ids == 1..2
Accounts == {"primary", "second"}
Channels == {"pc", "android"}
Live == {"quoted", "candidate", "review", "ready"}
States == Live \cup {"new", "closed", "failed", "cancelled", "awaitingAck", "ackLost", "reported"}
NoGrant == <<>>
TargetModes == {"create", "replace"}
Sources == {"verified", "unverified"}
ActiveReceipts == {"awaitingAck", "ackLost"}
InFlight == Live \cup ActiveReceipts

VARIABLES ops, head, vault, commits, otherWrite, restarted
Entry(password, anchor, recent) == [password |-> password, anchor |-> anchor, recent |-> recent]
SecretValues == {"old", "absent", "duplicate", "manual", "new1", "new2"}
vars == <<ops, head, vault, commits, otherWrite, restarted>>

Init ==
    /\ ops = [i \in Ids |-> [
            phase |-> "new", channel |-> "pc", account |-> "primary",
            mode |-> "replace", source |-> "verified", accepted |-> FALSE, secret |-> "absent",
            base |-> 0, grant |-> NoGrant, cancelledBy |-> "none"]]
    /\ head = 0
    /\ \E p \in {"old", "duplicate"} :
        vault = [k \in Accounts |-> Entry(IF k = "primary" THEN p ELSE "absent", "absent", <<>>)]
    /\ commits = <<>>
    /\ otherWrite = "none"
    /\ restarted = FALSE

Secret(i) == IF i = 1 THEN "new1" ELSE "new2"
Descriptor(i) == [id |-> i, base |-> ops[i].base, channel |-> ops[i].channel,
                  account |-> ops[i].account, mode |-> ops[i].mode,
                  source |-> ops[i].source, secret |-> ops[i].secret]
Compatible(mode, before) ==
    before /= "duplicate" /\ ((mode = "create") = (before = "absent"))

Updated(before, password) ==
    IF before.password = password THEN before
    ELSE IF before.password = "absent" THEN Entry(password, "absent", <<>>)
    ELSE LET anchor == IF before.anchor = "absent" THEN before.password ELSE before.anchor
             recent == IF before.anchor = "absent" \/ before.password = anchor
                       THEN before.recent
                       ELSE Append(IF Len(before.recent) = 2 THEN Tail(before.recent) ELSE before.recent,
                                   before.password)
         IN Entry(password, anchor, recent)

Quote(i, channel) ==
    /\ ops[i].phase = "new"
    /\ ops' = [ops EXCEPT ![i].phase = "quoted",
                          ![i].channel = channel, ![i].base = head]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

Capture(i, account, mode, source, secret) ==
    /\ ops[i].phase = "quoted"
    /\ secret = Secret(i) \/ (i = 1 /\ account = "primary" /\ mode = "replace" /\ secret = "old")
    /\ IF source = "verified" \/ Fault = "provenance"
       THEN ops' = [ops EXCEPT ![i].phase = "candidate",
                               ![i].account = account, ![i].mode = mode, ![i].source = source,
                               ![i].secret = secret]
       ELSE ops' = [ops EXCEPT ![i].phase = "closed"]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

ConfirmServiceSuccess(i) ==
    /\ ops[i].phase = "candidate"
    /\ ops' = [ops EXCEPT ![i].phase = "review", ![i].accepted = TRUE]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

Biometric(i, approvedId) ==
    /\ ops[i].phase = "review"
    /\ ops[approvedId].phase = "review"
    /\ (approvedId = i \/ Fault = "approval")
    /\ ops' = [ops EXCEPT ![i].phase = "ready", ![i].grant = <<Descriptor(approvedId)>>]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

UseCachedKey(i) ==
    /\ Fault = "cachedKey"
    /\ ops[i].phase = "review"
    /\ ops' = [ops EXCEPT ![i].phase = "ready"]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

Commit(i) ==
    /\ (ops[i].phase = "ready" \/
        (Fault = "replay" /\ ops[i].phase \in ActiveReceipts) \/
        (Fault = "earlyCancel" /\ ops[i].phase = "cancelled" /\ ops[i].grant /= NoGrant))
    /\ (ops[i].grant = <<Descriptor(i)>> \/ Fault \in {"approval", "cachedKey"})
    /\ LET k == ops[i].account
           before == vault[k]
           password == ops[i].secret
           changed == before.password /= password
           replay == Fault = "replay" /\ ops[i].phase \in ActiveReceipts
       allowedMode == Compatible(ops[i].mode, before.password) \/
                          (before.password = "duplicate" /\
                           ((Fault = "duplicateCreate" /\ ops[i].mode = "create") \/
                            (Fault = "duplicateReplace" /\ ops[i].mode = "replace")))
       IN IF ((ops[i].base = head \/ Fault = "cas") /\ allowedMode) \/ replay
          THEN /\ vault' = [vault EXCEPT ![k] =
                                    IF Fault = "history" /\ before.anchor /= "absent" /\ changed
                                    THEN Entry(password, before.password, before.recent)
                                    ELSE Updated(before, password)]
               /\ head' = IF Fault = "noOpGeneration" /\ ~changed THEN head ELSE head + 1
               /\ commits' = Append(commits, [
                   id |-> i, expected |-> Descriptor(i), grant |-> ops[i].grant,
                   accepted |-> ops[i].accepted, head |-> head,
                   before |-> before, oldVault |-> vault, newVault |-> vault'])
               /\ ops' = [ops EXCEPT ![i].phase = "awaitingAck"]
          ELSE /\ ops' = [ops EXCEPT ![i].phase = "failed"]
               /\ UNCHANGED <<vault, head, commits>>
    /\ UNCHANGED <<otherWrite, restarted>>
    /\ Len(commits) < 2

FailOrExpire(i) ==
    /\ ops[i].phase \in InFlight
    /\ ops' = [ops EXCEPT ![i].phase = IF ops[i].phase \in Live THEN "failed" ELSE "closed",
                          ![i].grant = NoGrant]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

Cancel(i, isOwner) ==
    /\ ops[i].channel = "pc"
    /\ isOwner \/ Fault = "foreignCancel"
    /\ ops[i].phase \in Live \/ (Fault = "lateCancel" /\ ops[i].phase \in ActiveReceipts)
    /\ ops' = [ops EXCEPT ![i].phase = "cancelled",
                          ![i].cancelledBy = IF isOwner THEN "owner" ELSE "foreign",
                          ![i].grant = IF Fault = "earlyCancel" THEN ops[i].grant ELSE NoGrant]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

Receipt(i, next) ==
    /\ \/ ops[i].phase = "awaitingAck" /\ next \in {"ackLost", "reported"}
       \/ ops[i].phase = "ackLost" /\ next = "reported"
    /\ ops' = [ops EXCEPT ![i].phase = next]
    /\ UNCHANGED <<head, vault, commits, otherWrite, restarted>>

OtherVaultWrite ==
    /\ otherWrite = "none"
    \* Manual UI already holds a draft from generation 0.
    /\ head = 0 \/ Fault = "staleManual"
    /\ otherWrite' = IF head = 0 THEN "manual" ELSE "stale"
    /\ head' = head + 1
    /\ vault' = [vault EXCEPT !["primary"] = Entry("manual", "absent", <<>>)]
    /\ UNCHANGED <<ops, commits, restarted>>

RestorePrevious(k, freshLocalApproval) ==
    /\ otherWrite = "none"
    /\ vault[k].anchor /= "absent" /\ vault[k].anchor /= vault[k].password
    /\ freshLocalApproval \/ Fault = "restore"
    /\ otherWrite' = IF freshLocalApproval THEN "restore" ELSE "unapproved"
    /\ head' = head + 1
    /\ vault' = [vault EXCEPT ![k] = Entry(vault[k].anchor, vault[k].anchor, vault[k].recent)]
    /\ UNCHANGED <<ops, commits, restarted>>

Restart ==
    /\ ~restarted
    /\ restarted' = TRUE
    /\ ops' = [i \in Ids |-> IF ops[i].phase \in InFlight \cup {"failed", "reported", "cancelled"}
                            THEN [ops[i] EXCEPT !.phase = "closed", !.grant = NoGrant]
                            ELSE ops[i]]
    /\ UNCHANGED <<head, vault, commits, otherWrite>>

Next ==
    \/ \E i \in Ids :
        \/ \E c \in Channels : Quote(i, c)
        \/ \E k \in Accounts, m \in TargetModes, p \in Sources, s \in {Secret(i), "old"} :
               Capture(i, k, m, p, s)
        \/ ConfirmServiceSuccess(i)
        \/ \E j \in Ids : Biometric(i, j)
        \/ UseCachedKey(i)
        \/ Commit(i)
        \/ FailOrExpire(i)
        \/ \E owner \in BOOLEAN : Cancel(i, owner)
        \/ \E st \in {"ackLost", "reported"} : Receipt(i, st)
    \/ OtherVaultWrite
    \/ \E k \in Accounts, consent \in BOOLEAN : RestorePrevious(k, consent)
    \/ Restart

Spec == Init /\ [][Next]_vars /\ (\A i \in Ids : WF_vars(FailOrExpire(i)))

PublicStatus(i, isOwner, snapshot) ==
    CASE ~isOwner -> "UNKNOWN"
      [] Fault = "oracle" /\ ops[i].phase \in {"candidate", "review"} ->
            IF snapshot[ops[i].account].password = "absent" THEN "UNKNOWN" ELSE "PENDING"
      [] ops[i].phase \in {"candidate", "review", "ready"} -> "PENDING"
      [] ops[i].phase \in ActiveReceipts \cup {"reported"} -> "DONE"
      [] ops[i].phase \in {"failed", "cancelled"} -> "NOT_SAVED"
      [] OTHER -> "UNKNOWN"

TypeOK ==
    /\ head \in 0..3
    /\ \A k \in Accounts :
        /\ vault[k].password \in SecretValues
        /\ vault[k].anchor \in SecretValues
        /\ Len(vault[k].recent) <= 2
    /\ Len(commits) <= 2
    /\ \A i \in Ids : /\ ops[i].phase \in States /\ ops[i].channel \in Channels

CommitRequiresBoundApproval ==
    \A n \in 1..Len(commits) :
        LET c == commits[n] IN c.accepted /\ c.grant = <<c.expected>>

CommitRequiresVerifiedSource ==
    \A n \in 1..Len(commits) : commits[n].expected.source = "verified"

CommitRequiresFreshVersion ==
    \A n \in 1..Len(commits) : commits[n].expected.base = commits[n].head

CommitPreservesTargetAndHistory ==
    \A n \in 1..Len(commits) :
        LET c == commits[n] IN
            /\ Compatible(c.expected.mode, c.before.password)
            /\ c.newVault = [c.oldVault EXCEPT
                                ![c.expected.account] = Updated(c.before, c.expected.secret)]

AnchorSurvivesAutomaticReplacement ==
    \A n \in 1..Len(commits) :
        LET c == commits[n]
            e == c.newVault[c.expected.account]
        IN IF c.before.anchor /= "absent"
           THEN e.anchor = c.before.anchor
           ELSE IF c.before.password \in {"absent", "duplicate", c.expected.secret}
                THEN e.anchor = "absent"
                ELSE e.anchor = c.before.password

AtMostOneCommit ==
    \A i \in Ids : Cardinality({n \in 1..Len(commits) : commits[n].id = i}) <= 1

DoneRequiresApprovedResolution ==
    \A i \in Ids : PublicStatus(i, TRUE, vault) = "DONE" =>
        \E n \in 1..Len(commits) : commits[n].id = i /\ commits[n].grant = <<commits[n].expected>>

StatusIsOwnerOnlyAndGeneric ==
    \A i \in Ids :
        /\ PublicStatus(i, FALSE, vault) = "UNKNOWN"
        /\ PublicStatus(i, TRUE, vault) \in {"UNKNOWN", "PENDING", "DONE", "NOT_SAVED"}

PreApprovalStatusIsVaultIndependent ==
    \A i \in Ids :
        ops[i].phase \in {"quoted", "candidate", "review"} =>
            \A value \in {"old", "absent"} :
                PublicStatus(i, TRUE, vault) =
                    PublicStatus(i, TRUE, [k \in Accounts |-> Entry(value, "absent", <<>>)])

AcceptedCancellationExcludesCompletion ==
    \A i \in Ids : ops[i].cancelledBy /= "none" =>
        \A n \in 1..Len(commits) : commits[n].id /= i

OnlyOwnerCanCancel == \A i \in Ids : ops[i].cancelledBy /= "foreign"

VersionAccountsForAllResolutions ==
    head = Len(commits) + (IF otherWrite = "none" THEN 0 ELSE 1)

ManualDraftMustBeCurrent == otherWrite /= "stale"

PreviousPasswordRequiresLocalApproval == otherWrite /= "unapproved"

ActiveOperationTerminates ==
    \A i \in Ids : (ops[i].phase \in InFlight) ~> (ops[i].phase \notin InFlight)

====
