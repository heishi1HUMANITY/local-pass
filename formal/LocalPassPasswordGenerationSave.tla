---- MODULE LocalPassPasswordGenerationSave ----
EXTENDS Naturals
CONSTANT Route, Fault
VARIABLES f, w, staleAtCapture
vars == <<f,w,staleAtCapture>>
F == INSTANCE LocalPassPasswordGenerationFlow WITH Route <- Route, Fault <- "none", s <- f
W == INSTANCE LocalPassPasswordGenerationWrite WITH Fault <- "none", s <- w

Init == F!Init /\ W!Init /\ staleAtCapture = FALSE
BeforeHandoff == f.phase # "handoff"
Translate(v) == IF v = "generated" THEN "same" ELSE "edited"
FlowStep ==
    /\ BeforeHandoff /\ F!Next
    /\ staleAtCapture' = (f'.phase = "handoff" /\ w.head # w.d.expectedHead)
    /\ IF f'.phase = "handoff"
       THEN w' = [w EXCEPT !.d.target = IF Fault = "mixTarget" THEN "B" ELSE f'.account,
                           !.d.value = IF Fault = "mixValue" THEN "same" ELSE Translate(f'.snapshot)]
       ELSE UNCHANGED w
WriterStep ==
    /\ ~BeforeHandoff
    /\ (W!Issue(TRUE) \/ (\E t \in w.pending : W!Reply(t))
        \/ W!OtherWrite \/ W!Close \/ (\E room \in BOOLEAN : W!Commit(room) \/ W!Reject(room)))
    /\ UNCHANGED <<f,staleAtCapture>>
AbortFlow == BeforeHandoff /\ F!Close /\ UNCHANGED <<w,staleAtCapture>>
AbortWrite == ~BeforeHandoff /\ W!Close /\ UNCHANGED <<f,staleAtCapture>>
RaceBeforeCapture == /\ f.phase \in {"armed","ready","first","filled"}
                     /\ W!OtherWrite /\ UNCHANGED <<f,staleAtCapture>>
Spec == Init /\ [][FlowStep \/ RaceBeforeCapture \/ WriterStep]_vars /\ WF_vars(AbortFlow) /\ WF_vars(AbortWrite)

StoredMatchesHandoff ==
    w.phase = "done" => f.phase = "handoff" /\ f.captureAllowed
                        /\ w.vault.target = f.account /\ w.vault.value = Translate(f.snapshot)
                        /\ W!EveryWriteAuthorized /\ W!CompatibleWrites /\ W!RecoverableReplacement
VaultAwaitsHandoff == BeforeHandoff => w.vault = W!None
Settles == <>(f.phase = "closed" \/ (f.phase = "handoff" /\ w.phase \in {"closed","done"}))
NoConflictAfterHandoff == ~(f.phase = "handoff" /\ f.siteAccepted /\ w.reason = "target")
NoCapacityAfterHandoff == ~(f.phase = "handoff" /\ w.reason = "capacity")
NoStaleAtHandoff == ~(f.phase = "handoff" /\ w.reason = "stale" /\ staleAtCapture)
NoGeneratedCommit == ~(w.phase = "done" /\ f.snapshot = "generated")
NoEditedCommit == ~(w.phase = "done" /\ f.snapshot = "edited")
====
