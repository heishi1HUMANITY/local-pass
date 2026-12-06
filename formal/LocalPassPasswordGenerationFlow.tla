---- MODULE LocalPassPasswordGenerationFlow ----
EXTENDS Naturals

CONSTANT Route, Fault
ASSUME Route \in {"pc","editor","browser"}
VARIABLE s
SameTarget == s.account = "A" /\ s.routeEpoch = 0
Web == Route # "editor"
Active == {"armed","ready","first","filled"}
Eligible(source,permission,peer,lan,recovery) ==
    CASE Route = "pc" -> source = "topForm" /\ permission /\ peer /\ lan /\ recovery
      [] Route = "editor" -> source = "unlockedEditor"
      [] OTHER -> source = "qualifiedBrowser" /\ permission /\ recovery

Init == s = [phase |-> "idle", consent |-> FALSE, admitted |-> FALSE,
    signal |-> FALSE, strong |-> FALSE, account |-> "A", routeEpoch |-> 0, phone |-> TRUE,
    placements |-> 0, needSecond |-> FALSE, second |-> FALSE, field |-> "empty", snapshot |-> "empty",
    owners |-> {}, siteAccepted |-> FALSE, partialAbort |-> FALSE, captureAllowed |-> FALSE]

Arm(t,src,p,k,l,r) ==
    LET ok == Eligible(src,p,k,l,r) IN
    /\ s.phase = "idle" /\ (t \/ Fault = "gesture") /\ (ok \/ Fault = "admission")
    /\ s' = [s EXCEPT !.phase = "armed", !.consent = t, !.admitted = ok]

Draw(p,r) ==
    /\ s.phase = "armed" /\ (p \/ Fault = "floor") /\ (r \/ Fault = "rng")
    /\ s' = [s EXCEPT !.phase = "ready", !.strong = p /\ r, !.owners = {"generator"}]

PlaceFirst(pair) ==
    /\ (Web \/ ~pair)
    /\ s.phase \in {"ready","filled"} /\ (s.placements = 0 \/ Fault = "replay")
    /\ (s.account = "A" \/ Fault = "account") /\ (s.routeEpoch = 0 \/ Fault = "navigation")
    /\ s' = [s EXCEPT !.phase = "first", !.needSecond = pair, !.placements = @ + 1, !.field = "generated",
             !.owners = IF Fault \in {"vault","disk","clipboard"}
                        THEN {"generator","field",Fault} ELSE {"generator","field"}]

FinishPlacement(confirm) ==
    /\ s.phase = "first" /\ (SameTarget \/ Fault = "secondTarget")
    /\ (confirm = s.needSecond \/ Fault = "skipConfirmation")
    /\ s' = [s EXCEPT !.phase = "filled", !.second = confirm,
             !.owners = IF Fault = "cache" THEN {"field","generator"} ELSE {"field"}]

\* Environment can change before the extension receives its invalidation signal.
Change(which) ==
    /\ s.phase \in Active
    /\ s' = CASE which = "account" -> [s EXCEPT !.account = "B"]
              [] which = "navigation" -> [s EXCEPT !.routeEpoch = 1]
              [] OTHER -> [s EXCEPT !.phone = FALSE]

Invalidate ==
    /\ s.phase \in Active
    /\ IF Fault = "deferRevoke" THEN s' = [s EXCEPT !.signal = TRUE]
       ELSE s' = [s EXCEPT !.signal = TRUE, !.phase = "closed", !.owners = {},
                  !.partialAbort = s.phase = "first"]

Edit == /\ Web /\ s.phase = "filled" /\ s.field = "generated"
        /\ s' = [s EXCEPT !.field = "edited"]

Capture ==
    /\ s.phase = "filled" /\ (SameTarget \/ Fault = "captureTarget")
    /\ (s.phone \/ Fault = "revoked")
    /\ s' = [s EXCEPT !.phase = "handoff", !.owners = {"phone"},
              !.captureAllowed = s.phone /\ SameTarget,
              !.snapshot = IF Fault = "oldValue" THEN "generated" ELSE s.field]

ServiceAccepts == /\ Web /\ s.placements > 0 /\ ~s.siteAccepted
                  /\ s' = [s EXCEPT !.siteAccepted = TRUE]
Close == /\ s.phase \in Active \cup {"idle"}
         /\ s' = [s EXCEPT !.phase = "closed", !.owners = {}, !.partialAbort = s.phase = "first"]
RetryPartial == /\ Fault = "partialRetry" /\ s.phase = "first"
                /\ s' = [s EXCEPT !.phase = "ready", !.placements = 0, !.owners = {"generator"}]

Next == (\E t,p,k,l,r \in BOOLEAN, src \in {"topForm","unlockedEditor","qualifiedBrowser","other"} :
           Arm(t,src,p,k,l,r))
        \/ (\E p,r \in BOOLEAN : Draw(p,r)) \/ (\E b \in BOOLEAN : PlaceFirst(b))
        \/ (\E b \in BOOLEAN : FinishPlacement(b)) \/ Edit \/ Capture \/ Close
        \/ (\E w \in {"account","navigation","revoke"} : Change(w))
        \/ Invalidate \/ ServiceAccepts \/ RetryPartial
Spec == Init /\ [][Next]_s /\ WF_s(Close)

ArmedWithConsent == s.phase \in {"idle","closed"} \/ (s.consent /\ s.admitted)
StrongOutput == s.phase # "ready" \/ s.strong
OnePlacement == s.placements <= 1
NoUndoExposure == [][s'.placements >= s.placements]_s
FirstWriteBound == [][(s.placements' > s.placements) => SameTarget]_s
RevocationClearsCustody == s.signal => s.phase = "closed" /\ s.owners = {}
\* owners tracks LocalPass-managed access. The page may keep an exposed copy.
Custody == s.owners = CASE s.phase = "ready" -> {"generator"}
                        [] s.phase = "first" -> {"generator","field"}
                        [] s.phase = "filled" -> {"field"}
                        [] s.phase = "handoff" -> {"phone"}
                        [] OTHER -> {}
SecondWriteBound == [][(~s.second /\ s'.second) => SameTarget]_s
CompletePlacement == s.phase \in {"filled","handoff"} => s.second = s.needSecond
CaptureBound == s.phase # "handoff" \/ (s.captureAllowed /\ s.snapshot = s.field)
Terminates == <>(s.phase \in {"closed","handoff"})
NoPartialAbort == ~(s.phase = "closed" /\ s.partialAbort)
NoEditedHandoff == ~(s.phase = "handoff" /\ s.snapshot = "edited")
NoConfirmedPair == ~(s.phase = "handoff" /\ s.second)
NoLostHandoff == ~(s.siteAccepted /\ s.phase = "closed" /\ ~s.phone /\ s.snapshot = "empty")
====
