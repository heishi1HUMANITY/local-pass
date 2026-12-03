---- MODULE LocalPassPasswordSaveIngress ----
EXTENDS Naturals

CONSTANT Fault
VARIABLES permission, focused, consent, sourceOK, phase, age
vars == <<permission, focused, consent, sourceOK, phase, age>>

Init ==
    /\ permission = FALSE
    /\ focused = FALSE
    /\ consent = FALSE
    /\ sourceOK = TRUE
    /\ phase = "idle"
    /\ age = 0

Enable == /\ ~permission /\ phase = "idle"
          /\ permission' = TRUE
          /\ UNCHANGED <<focused, consent, sourceOK, phase, age>>

PageFocus == /\ ~focused
             /\ focused' = TRUE
             /\ UNCHANGED <<permission, consent, sourceOK, phase, age>>

Arm(gesture) ==
    /\ phase = "idle"
    /\ permission /\ sourceOK
    /\ gesture \/ (Fault = "focus" /\ focused)
    /\ consent' = gesture
    /\ phase' = "quoted"
    /\ UNCHANGED <<permission, focused, sourceOK, age>>

Capture ==
    /\ phase = "quoted" /\ permission /\ sourceOK
    /\ phase' = "pc"
    /\ UNCHANGED <<permission, focused, consent, sourceOK, age>>

Tick ==
    /\ phase = "pc"
    /\ age < 6
    /\ age' = age + 1
    /\ phase' = IF age' >= 5 /\ Fault /= "ttl" THEN "closed" ELSE "pc"
    /\ UNCHANGED <<permission, focused, consent, sourceOK>>

Deliver ==
    /\ phase = "pc" /\ age < 5 /\ permission /\ consent /\ sourceOK
    /\ phase' = "phone"
    /\ UNCHANGED <<permission, focused, consent, sourceOK, age>>

Invalidate(revoke) ==
    /\ permission \/ sourceOK
    /\ permission' = IF revoke THEN FALSE ELSE permission
    /\ sourceOK' = IF revoke THEN sourceOK ELSE FALSE
    /\ phase' = IF phase \in {"quoted", "pc"} THEN "closed" ELSE phase
    /\ UNCHANGED <<focused, consent, age>>

Next == Enable \/ PageFocus \/ (\E b \in BOOLEAN : Arm(b) \/ Invalidate(b))
        \/ Capture \/ Tick \/ Deliver
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick)

QuoteNeedsConsent == phase \in {"quoted", "pc", "phone"} => consent
PcSecretWithinBudget == phase = "pc" => age < 5 /\ permission /\ sourceOK
PcSecretEventuallyLeaves == (phase = "pc") ~> (phase /= "pc")

====
