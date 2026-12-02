# LocalPass Protocol & Approval Gate State Chart

Verified against `formal/LocalPassProtocol.tla` and exhaustively model-checked in `crates/e2e-tests/tests/state_machine_model.rs`.

## 1. Pairing Flow (`0x01` / `Noise_IK`)

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> WaitingForPhone : PC start_pair (120s token + QR)
    WaitingForPhone --> NoiseIKHandshake : Phone scans QR & connects (0x01)
    NoiseIKHandshake --> SasVerification : Derive 6-digit BLAKE2s SAS
    NoiseIKHandshake --> Rejected : Invalid token / expired QR / MITM key mismatch
    SasVerification --> Paired : User confirms SAS match (both store static pubkey)
    SasVerification --> Rejected : User aborts on SAS mismatch
    Paired --> [*]
    Rejected --> [*]
```

## 2. Biometric-Gated Autofill Flow (`0x02` / `Noise_KK`)

```mermaid
stateDiagram-v2
    [*] --> LockedIdle : Phone Vault DEK locked (StrongBox/TEE)
    LockedIdle --> OriginCheck : PC FillRequest over Noise_KK (0x02)
    LockedIdle --> Dropped : Unrecognized Noise_KK static key

    OriginCheck --> Dropped : Non-HTTPS / Cross-origin iframe / Replay / Skew > 30s
    OriginCheck --> ApprovalGate : Valid frame origin & fresh request_id

    ApprovalGate --> BiometricPrompt : User taps Approve (IDN Punycode banner shown if xn--)
    ApprovalGate --> Denied : User taps Deny or 30s timeout

    BiometricPrompt --> EphemeralUnlock : BiometricPrompt.CryptoObject succeeds
    BiometricPrompt --> Denied : Biometric failed or cancelled

    EphemeralUnlock --> SingleRelease : Exact Vault origin match -> 1 credential (TTL <= 5000ms)
    EphemeralUnlock --> NotFound : No Vault match (e.g. phishing typo domain)

    SingleRelease --> DomDirectFill : Re-verify active tab URL & inject via native value setter
    DomDirectFill --> Zeroized : Clear JS strings & Rust Zeroize buffers (<= 5000ms)
    Zeroized --> LockedIdle : Vault re-locked & zero PC disk persistence

    Denied --> LockedIdle
    NotFound --> LockedIdle
    Dropped --> LockedIdle
```
