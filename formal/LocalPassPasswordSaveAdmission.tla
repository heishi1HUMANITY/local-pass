---- MODULE LocalPassPasswordSaveAdmission ----
EXTENDS Naturals

CONSTANT Fault
Peers == {"allowedCandidate", "otherPaired", "unpaired"}
Paired == Peers \ {"unpaired"}
Transports == {"lan", "ble"}
Ingress == {"verifiedBrowser", "nativeApp", "ambiguousBrowser"}

VARIABLES enabled, allow, pending, localReview
vars == <<enabled, allow, pending, localReview>>

Init ==
    /\ enabled = FALSE
    /\ allow = {}
    /\ pending = {}
    /\ localReview = {}

GrantLocally(gate, peers) ==
    /\ enabled' = gate
    /\ allow' = peers
    /\ pending' = {a \in pending : gate /\ a.peer \in peers}
    /\ UNCHANGED localReview

RemoteOffer(peer, transport) ==
    /\ peer \in Paired
    /\ (enabled /\ peer \in allow) \/ Fault = "optIn"
    /\ transport = "lan" \/ Fault = "ble"
    /\ pending' = pending \cup {[peer |-> peer, transport |-> transport]}
    /\ UNCHANGED <<enabled, allow, localReview>>

LocalAutofillOffer(source) ==
    /\ source = "verifiedBrowser" \/ Fault = "native"
    /\ localReview' = localReview \cup {source}
    /\ UNCHANGED <<enabled, allow, pending>>

Next ==
    \/ \E gate \in BOOLEAN, peers \in SUBSET Paired : GrantLocally(gate, peers)
    \/ \E p \in Peers, t \in Transports : RemoteOffer(p, t)
    \/ \E s \in Ingress : LocalAutofillOffer(s)

Spec == Init /\ [][Next]_vars

PhoneMustOptInByPeer ==
    \A a \in pending : enabled /\ a.peer \in (allow \cap Paired)

SaveIsLanOnly == \A a \in pending : a.transport = "lan"

OnlyVerifiedBrowsersStartLocalSave ==
    localReview \subseteq {"verifiedBrowser"}

====
