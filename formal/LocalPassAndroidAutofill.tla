---- MODULE LocalPassAndroidAutofill ----
EXTENDS Naturals, Sequences, FiniteSets

(*
 * Formal specification of LocalPass Android Native Autofill (FEAT-07).
 *
 * Models:
 * - Android app identity (package + signing certificate SHA-256 binding)
 *   and unambiguous native form field binding (username/password/focus)
 * - One-shot request token (PendingNativeFills) with logical-clock expiry
 * - Request-scoped BiometricPrompt authorization:
 *   AUTH_BIOMETRIC_STRONG, timeout = 0, CryptoObject bound to request
 * - Keystore wrap epoch check (sameWrap)
 * - Rejection upon target app, signing certificate, form fields, or wrap
 *   changing before credential delivery
 *)

CONSTANTS
    AppIds,         \* e.g. {"appA", "appB"}
    Certs,          \* e.g. {"cert1", "cert2"}
    FieldIds,       \* e.g. {"fields1", "fields2"}
    MaxClock,       \* e.g. 3
    MaxRequests,    \* e.g. 2
    RequestTtl,     \* e.g. 1
    MaxWrapEpoch    \* e.g. 2

VARIABLES
    clock,              \* Logical clock in 0..MaxClock
    reqCounter,         \* Number of autofill requests initiated in 0..MaxRequests
    phase,              \* "idle" | "pending_activity" | "awaiting_biometric" | "ready_to_deliver" | "delivered" | "rejected" | "expired"
    currentApp,         \* Current foreground package name
    currentCert,        \* Current foreground signing cert fingerprint
    currentFields,      \* Current foreground parsed NativeForm fields
    wrapEpoch,          \* Current keystore DeviceWrap epoch
    boundTarget,        \* Target [app, cert, fields, wrapEpoch] captured at onFillRequest
    expiresAt,          \* Logical-clock expiry for active request
    tokenTaken,         \* BOOLEAN: one-shot token consumed by NativeFillActivity
    biometricAuth,      \* Record [strength, timeout, cryptoReqId, approved]
    dekPresent,         \* BOOLEAN: unwrapped DEK held in memory (must be zeroized on finish/reject)
    delivered           \* Sequence of delivered credential records

vars == <<clock, reqCounter, phase, currentApp, currentCert, currentFields,
          wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth,
          dekPresent, delivered>>

VaultBinding == [app |-> "appA", cert |-> "cert1"]
NoTarget == [app |-> "none", cert |-> "none", fields |-> "none", wrapEpoch |-> 0]
NoBiometric == [strength |-> "NONE", timeout |-> 0, cryptoReqId |-> 0, approved |-> FALSE]

Phases == {"idle", "pending_activity", "awaiting_biometric", "ready_to_deliver",
           "delivered", "rejected", "expired"}

ActiveRequest == phase \in {"pending_activity", "awaiting_biometric", "ready_to_deliver"}

TargetMatches ==
    /\ currentApp = boundTarget.app
    /\ currentCert = boundTarget.cert
    /\ currentFields = boundTarget.fields
    /\ wrapEpoch = boundTarget.wrapEpoch

TypeOK ==
    /\ clock \in 0..MaxClock
    /\ reqCounter \in 0..MaxRequests
    /\ phase \in Phases
    /\ currentApp \in AppIds
    /\ currentCert \in Certs
    /\ currentFields \in FieldIds
    /\ wrapEpoch \in 1..MaxWrapEpoch
    /\ expiresAt \in 0..MaxClock
    /\ tokenTaken \in BOOLEAN
    /\ biometricAuth.strength \in {"NONE", "BIOMETRIC_STRONG"}
    /\ biometricAuth.timeout = 0
    /\ biometricAuth.cryptoReqId \in 0..MaxRequests
    /\ biometricAuth.approved \in BOOLEAN
    /\ dekPresent \in BOOLEAN
    /\ Len(delivered) <= MaxRequests

Init ==
    /\ clock = 0
    /\ reqCounter = 0
    /\ phase = "idle"
    /\ currentApp = "appA"
    /\ currentCert = "cert1"
    /\ currentFields = "fields1"
    /\ wrapEpoch = 1
    /\ boundTarget = NoTarget
    /\ expiresAt = 0
    /\ tokenTaken = FALSE
    /\ biometricAuth = NoBiometric
    /\ dekPresent = FALSE
    /\ delivered = <<>>

\* Advance logical clock up to MaxClock
TickClock ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<reqCounter, phase, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth,
                   dekPresent, delivered>>

\* Foreground target app, signing certificate, form fields, or keystore wrap changes while request is active
ChangeTargetApp(app) ==
    /\ ActiveRequest
    /\ app \in AppIds
    /\ app /= currentApp
    /\ currentApp' = app
    /\ UNCHANGED <<clock, reqCounter, phase, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth,
                   dekPresent, delivered>>

ChangeTargetCert(cert) ==
    /\ ActiveRequest
    /\ cert \in Certs
    /\ cert /= currentCert
    /\ currentCert' = cert
    /\ UNCHANGED <<clock, reqCounter, phase, currentApp, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth,
                   dekPresent, delivered>>

ChangeTargetFields(fields) ==
    /\ ActiveRequest
    /\ fields \in FieldIds
    /\ fields /= currentFields
    /\ currentFields' = fields
    /\ UNCHANGED <<clock, reqCounter, phase, currentApp, currentCert,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth,
                   dekPresent, delivered>>

RotateWrapEpoch ==
    /\ ActiveRequest
    /\ wrapEpoch < MaxWrapEpoch
    /\ wrapEpoch' = wrapEpoch + 1
    /\ UNCHANGED <<clock, reqCounter, phase, currentApp, currentCert, currentFields,
                   boundTarget, expiresAt, tokenTaken, biometricAuth,
                   dekPresent, delivered>>

\* LocalPassAutofillService.onFillRequest captures target binding and issues one-shot token
ReceiveFillRequest(app, cert, fields) ==
    /\ ~ActiveRequest
    /\ reqCounter < MaxRequests
    /\ clock < MaxClock
    /\ app \in AppIds
    /\ cert \in Certs
    /\ fields \in FieldIds
    /\ LET rid == reqCounter + 1
           exp == IF clock + RequestTtl <= MaxClock THEN clock + RequestTtl ELSE MaxClock
       IN /\ reqCounter' = rid
          /\ currentApp' = app
          /\ currentCert' = cert
          /\ currentFields' = fields
          /\ boundTarget' = [app |-> app, cert |-> cert,
                             fields |-> fields, wrapEpoch |-> wrapEpoch]
          /\ expiresAt' = exp
          /\ tokenTaken' = FALSE
          /\ biometricAuth' = NoBiometric
          /\ dekPresent' = FALSE
          /\ phase' = "pending_activity"
    /\ UNCHANGED <<clock, wrapEpoch, delivered>>

\* NativeFillActivity.onCreate consumes one-shot token, validates target, and launches BiometricPrompt
\* with AUTH_BIOMETRIC_STRONG, timeout = 0, and request-scoped CryptoObject
LaunchFillActivity ==
    /\ phase = "pending_activity"
    /\ ~tokenTaken
    /\ tokenTaken' = TRUE
    /\ IF clock <= expiresAt /\ TargetMatches
       THEN /\ phase' = "awaiting_biometric"
            /\ biometricAuth' = [strength |-> "BIOMETRIC_STRONG",
                                 timeout |-> 0,
                                 cryptoReqId |-> reqCounter,
                                 approved |-> FALSE]
       ELSE /\ phase' = "rejected"
            /\ biometricAuth' = NoBiometric
    /\ dekPresent' = FALSE
    /\ UNCHANGED <<clock, reqCounter, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, delivered>>

\* BiometricPrompt succeeds: unwraps DEK via CryptoObject cipher, checks validity & vault binding
BiometricApprove ==
    /\ phase = "awaiting_biometric"
    /\ biometricAuth.strength = "BIOMETRIC_STRONG"
    /\ biometricAuth.timeout = 0
    /\ biometricAuth.cryptoReqId = reqCounter
    /\ IF clock <= expiresAt
          /\ TargetMatches
          /\ boundTarget.app = VaultBinding.app
          /\ boundTarget.cert = VaultBinding.cert
       THEN /\ biometricAuth' = [biometricAuth EXCEPT !.approved = TRUE]
            /\ dekPresent' = TRUE
            /\ phase' = "ready_to_deliver"
       ELSE /\ biometricAuth' = NoBiometric
            /\ dekPresent' = FALSE
            /\ phase' = "rejected"
    /\ UNCHANGED <<clock, reqCounter, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, delivered>>

\* User cancels or BiometricPrompt fails/errors
BiometricCancelOrError ==
    /\ phase = "awaiting_biometric"
    /\ biometricAuth' = NoBiometric
    /\ dekPresent' = FALSE
    /\ phase' = "rejected"
    /\ UNCHANGED <<clock, reqCounter, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, delivered>>

\* User selects account and NativeFillActivity re-validates target & expiry before delivering Dataset
DeliverCredential ==
    /\ phase = "ready_to_deliver"
    /\ dekPresent = TRUE
    /\ IF clock <= expiresAt
          /\ TargetMatches
          /\ biometricAuth.approved
          /\ biometricAuth.strength = "BIOMETRIC_STRONG"
          /\ biometricAuth.timeout = 0
          /\ biometricAuth.cryptoReqId = reqCounter
          /\ boundTarget.app = VaultBinding.app
          /\ boundTarget.cert = VaultBinding.cert
       THEN /\ delivered' = Append(delivered, [
                    reqId |-> reqCounter,
                    app |-> currentApp,
                    cert |-> currentCert,
                    fields |-> currentFields,
                    wrapEpoch |-> wrapEpoch,
                    boundTarget |-> boundTarget,
                    deliveredAt |-> clock,
                    expiresAt |-> expiresAt,
                    biometricStrength |-> biometricAuth.strength,
                    timeout |-> biometricAuth.timeout,
                    cryptoReqId |-> biometricAuth.cryptoReqId,
                    approved |-> biometricAuth.approved
                ])
            /\ phase' = "delivered"
       ELSE /\ UNCHANGED delivered
            /\ phase' = "rejected"
    /\ dekPresent' = FALSE
    /\ UNCHANGED <<clock, reqCounter, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, biometricAuth>>

\* Active request expires when logical clock advances past expiresAt
ExpireRequest ==
    /\ ActiveRequest
    /\ clock > expiresAt
    /\ phase' = "expired"
    /\ dekPresent' = FALSE
    /\ biometricAuth' = NoBiometric
    /\ UNCHANGED <<clock, reqCounter, currentApp, currentCert, currentFields,
                   wrapEpoch, boundTarget, expiresAt, tokenTaken, delivered>>

\* Bounded terminal stutter so TLC does not report deadlock at MaxClock / MaxRequests
TerminalStutter ==
    /\ ~ActiveRequest
    /\ (clock = MaxClock \/ reqCounter = MaxRequests)
    /\ UNCHANGED vars

Next ==
    \/ TickClock
    \/ \E a \in AppIds : ChangeTargetApp(a)
    \/ \E c \in Certs : ChangeTargetCert(c)
    \/ \E f \in FieldIds : ChangeTargetFields(f)
    \/ RotateWrapEpoch
    \/ \E a \in AppIds, c \in Certs, f \in FieldIds : ReceiveFillRequest(a, c, f)
    \/ LaunchFillActivity
    \/ BiometricApprove
    \/ BiometricCancelOrError
    \/ DeliverCredential
    \/ ExpireRequest
    \/ TerminalStutter

\* Progress actions under explicit WF_vars assumptions ensure every active autofill request terminates
ProgressActions ==
    \/ TickClock
    \/ LaunchFillActivity
    \/ BiometricApprove
    \/ BiometricCancelOrError
    \/ DeliverCredential
    \/ ExpireRequest

Fairness == WF_vars(ProgressActions)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

StrongBiometricAndCryptoObjectRequired ==
    \A i \in 1..Len(delivered) :
        LET d == delivered[i]
        IN /\ d.approved = TRUE
           /\ d.biometricStrength = "BIOMETRIC_STRONG"
           /\ d.timeout = 0
           /\ d.cryptoReqId = d.reqId

AppIdentityAndFieldBindingPreserved ==
    \A i \in 1..Len(delivered) :
        LET d == delivered[i]
        IN /\ d.app = VaultBinding.app
           /\ d.cert = VaultBinding.cert
           /\ d.app = d.boundTarget.app
           /\ d.cert = d.boundTarget.cert
           /\ d.fields = d.boundTarget.fields
           /\ d.wrapEpoch = d.boundTarget.wrapEpoch

NoDeliveryAfterExpiry ==
    \A i \in 1..Len(delivered) :
        delivered[i].deliveredAt <= delivered[i].expiresAt

NoDeliveryAfterTargetChange ==
    \A i \in 1..Len(delivered) :
        LET d == delivered[i]
        IN [app |-> d.app, cert |-> d.cert, fields |-> d.fields, wrapEpoch |-> d.wrapEpoch] = d.boundTarget

NoResidualDekAfterTermination ==
    ~ActiveRequest => ~dekPresent

\* ---------------------------------------------------------------------------
\* Liveness / Termination Property
\* ---------------------------------------------------------------------------

AutofillTerminates == ActiveRequest ~> ~ActiveRequest

====
