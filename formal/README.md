# Formal Verification (TLA+)

`LocalPassProtocol.tla` models the LocalPass credential release protocol under a Dolev-Yao network adversary (message interception, replay, phishing origin swap, cross-origin iframe injection, and unpaired client spoofing).

## Verified Safety Invariants
1. `TypeOK`: State variables remain well-typed and `pcDiskSecrets = {}`.
2. `ZeroPcDiskPersistence`: The PC never persists passwords on disk.
3. `NoSecretWithoutBiometricApproval`: Credentials are only released after `PhoneBiometricApprove` by a paired `Noise_KK` peer.
4. `NoPhishingOrCrossOriginRelease`: Released credentials strictly match an existing Vault origin and enforce `max_use_ttl_ms <= 5000`.
5. `NoUnpairedPendingRequest`: Unpaired peers and cross-origin iframe requests never reach the biometric approval gate.

## Running Locally with TLC
```bash
curl -sSL -o tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar && \
printf '%s  %s\n' '936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88' tla2tools.jar | sha256sum --check && \
java -cp tla2tools.jar tlc2.TLC -deadlock -config formal/LocalPassProtocol.cfg formal/LocalPassProtocol.tla
```

An executable Rust BFS mirror of this exact state-space model also runs on every `cargo test` in `crates/e2e-tests/tests/state_machine_model.rs`.
