---- MODULE LocalPassPasswordGenerationWrite ----
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLE s
Live == {"draft","prompt","authorized"}
\* target represents the (origin, account, entry ID) identity. Mode is independently bound.
Draft(op,rev,target,mode,secret,meta,head) ==
    [op |-> op, mode |-> mode, rev |-> rev, target |-> target, value |-> secret,
     metadata |-> meta, expectedHead |-> head]
None == Draft(0,0,"empty","create","empty",0,0)
Entries == {"A","B"}
InitialValues(layout) == [a \in Entries |-> IF a = "A" THEN layout ELSE "absent"]
EmptyHistory == [anchor |-> "empty", recent |-> <<>>]
InitialHistory(layout,pin) == [t \in Entries |-> IF t = "A" /\ layout = "prior" /\ pin
    THEN [anchor |-> "pinned", recent |-> <<"older">>] ELSE EmptyHistory]
Init == \E mode \in {"create","replace"}, layout \in {"absent","prior","duplicate"}, pin \in BOOLEAN :
        s = [phase |-> "draft", d |-> Draft(1,0,"A",mode,"same",0,0),
             layout |-> layout, pin |-> pin, reason |-> "none",
             head |-> 0, pending |-> {}, grant |-> None, confirmed |-> FALSE,
             active |-> InitialValues(layout), history |-> InitialHistory(layout,pin), vault |-> None, writes |-> <<>>, rejectedTwin |-> FALSE]
Issue(ok) ==
    /\ s.phase = "draft" /\ (ok \/ Fault = "outcome")
    /\ s' = [s EXCEPT !.phase = "prompt", !.confirmed = ok,
              !.pending = @ \cup {s.d}]

Matches(token) == token = s.d \/ (Fault = "sameValue" /\ token.value = s.d.value)
                  \/ (Fault = "foreignTwin" /\ token.op # s.d.op /\ token.target # s.d.target /\ token.value = s.d.value)
Reply(token) ==
    /\ token \in s.pending
    /\ IF s.phase = "prompt" /\ Matches(token)
       THEN s' = [s EXCEPT !.phase = "authorized", !.grant = token,
                  !.pending = @ \ {token}]
       ELSE s' = [s EXCEPT !.pending = @ \ {token},
                  !.rejectedTwin = @ \/ (s.phase = "prompt" /\ token.op # s.d.op
                   /\ token.target # s.d.target /\ token.value = s.d.value)]

SpuriousCallback ==
    /\ Fault = "noBiometric" /\ s.phase = "prompt"
    /\ s' = [s EXCEPT !.phase = "authorized", !.grant = None]

Revise(what) ==
    /\ s.phase \in Live /\ s.d.rev = 0
    /\ LET changed == [s.d EXCEPT !.rev = 1,
             !.metadata = IF what = "metadata" THEN 1 ELSE @,
             !.value = IF what = "password" THEN "edited" ELSE @]
           stale == Fault = "staleEdit" /\ s.phase = "authorized"
       IN s' = [s EXCEPT !.d = changed,
            !.phase = IF stale THEN "authorized" ELSE "draft",
            !.grant = IF stale THEN @ ELSE None, !.confirmed = IF stale THEN @ ELSE FALSE]

StartOther ==
    /\ s.phase \in Live \cup {"closed"} /\ s.d.op = 1
    /\ s' = [s EXCEPT !.reason = "none", !.d = Draft(2,0,"B","create","same",0,s.head),
             !.phase = "draft", !.grant = None, !.confirmed = FALSE]

OtherWrite == /\ s.phase \in Live /\ s.head = 0
              /\ s' = [s EXCEPT !.head = 1]

Close == /\ s.phase \in Live
         /\ s' = [s EXCEPT !.phase = "closed", !.grant = None, !.confirmed = FALSE]

Compatible == IF s.d.mode = "create" THEN s.active[s.d.target] = "absent"
              ELSE s.active[s.d.target] = "prior"
Fits(room) == s.d.mode = "create" \/ room
Retained(h,old) == IF old = "absent" THEN h
                   ELSE IF h.anchor = "empty" THEN [h EXCEPT !.anchor = old]
                   ELSE [h EXCEPT !.recent = <<old>>]
Reject(room) ==
    /\ s.phase = "authorized"
    /\ (~Compatible \/ ~Fits(room) \/ s.head # s.d.expectedHead)
    /\ s' = [s EXCEPT !.phase = "closed", !.grant = None, !.confirmed = FALSE,
         !.reason = IF s.head # s.d.expectedHead THEN "stale"
                    ELSE IF ~Compatible THEN "target" ELSE "capacity"]
RecordWrite(room) == [snapshot |-> s.d, token |-> s.grant, head |-> s.head,
                compatible |-> Compatible, fits |-> Fits(room), confirmed |-> s.confirmed, authorized |-> s.phase = "authorized"]
Commit(room) ==
    /\ (Compatible \/ Fault = "wrongMode") /\ (Fits(room) \/ Fault = "overflowWrite")
    /\ s.phase = "authorized"
    /\ (s.grant = s.d \/ Fault \in {"noBiometric","sameValue","foreignTwin","staleEdit"})
    /\ (s.confirmed \/ Fault = "outcome")
    /\ (s.head = s.d.expectedHead \/ Fault = "version")
    /\ s' = [s EXCEPT !.phase = "done", !.writes = Append(@,RecordWrite(room)),
              !.active[s.d.target] = s.d.value,
              !.history[s.d.target] = CASE Fault = "losePrevious" -> @
                                        [] Fault = "evictAnchor" /\ @.anchor # "empty" -> [anchor |-> "empty", recent |-> <<s.active[s.d.target]>>]
                                        [] OTHER -> Retained(@,s.active[s.d.target]),
              !.vault = s.d, !.grant = None, !.confirmed = FALSE]

PrematureWrite ==
    /\ Fault = "earlyWrite" /\ s.phase = "draft" /\ s.vault = None
    /\ s' = [s EXCEPT !.vault = s.d, !.writes = Append(@,RecordWrite(TRUE))]
LateWrite ==
    /\ Fault = "afterClose" /\ s.phase = "closed" /\ s.vault = None
    /\ s' = [s EXCEPT !.vault = s.d, !.writes = Append(@,RecordWrite(TRUE))]

Next == (\E ok \in BOOLEAN : Issue(ok)) \/ (\E t \in s.pending : Reply(t))
        \/ (\E w \in {"metadata","password","regenerate"} : Revise(w))
        \/ StartOther \/ OtherWrite \/ (\E room \in BOOLEAN : Commit(room) \/ Reject(room)) \/ Close \/ SpuriousCallback
        \/ PrematureWrite \/ LateWrite
Spec == Init /\ [][Next]_s /\ WF_s(Close)

EveryWriteAuthorized ==
    \A i \in 1..Len(s.writes) :
        LET e == s.writes[i] IN
        e.authorized /\ e.confirmed /\ e.token = e.snapshot /\ e.head = e.snapshot.expectedHead
VaultOnlyAfterCommit == IF s.phase = "done"
                        THEN Len(s.writes) = 1 /\ s.vault = s.writes[1].snapshot
                        ELSE Len(s.writes) = 0 /\ s.vault = None
CompatibleWrites == \A i \in 1..Len(s.writes) : s.writes[i].compatible /\ s.writes[i].fits
RecoverableReplacement ==
    IF s.phase = "done" THEN
        LET t == s.vault.target
            before == InitialHistory(s.layout,s.pin)
            initial == InitialValues(s.layout)
            h == s.history[t]
        IN /\ s.active = [initial EXCEPT ![t] = s.vault.value]
           /\ \A other \in Entries \ {t} : s.history[other] = before[other]
           /\ (before[t].anchor # "empty" => h.anchor = before[t].anchor)
           /\ Len(h.recent) <= 2
           /\ (initial[t] = "absent" => h = before[t])
           /\ (initial[t] = "prior" => h.anchor = "prior" \/ \E i \in 1..Len(h.recent) : h.recent[i] = "prior")
    ELSE s.active = InitialValues(s.layout) /\ s.history = InitialHistory(s.layout,s.pin)
NoCreateConflict == ~(s.reason = "target" /\ s.d.mode = "create" /\ s.active[s.d.target] = "prior")
NoReplaceMissing == ~(s.reason = "target" /\ s.d.mode = "replace" /\ s.active[s.d.target] = "absent")
NoDuplicateReject == ~(s.reason = "target" /\ s.d.target = "A" /\ s.layout = "duplicate")
NoOverflowReject == ~(s.reason = "capacity" /\ s.pin /\ s.layout = "prior")
Terminates == <>[](s.phase \in {"done","closed"})
NoRejectedTwinCommit == ~(s.phase = "done" /\ s.rejectedTwin /\ s.d.op = 2)
NoEditedCommit == ~(s.phase = "done" /\ s.d.value = "edited")
====
