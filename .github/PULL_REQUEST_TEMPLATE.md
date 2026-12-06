## Summary
<!-- Reference target feature ID(s) from docs/FEATURE_MAP.md (e.g. FEAT-02) -->
- Feature(s): `FEAT-`
- Summary of change:

## Verification Artifacts (Review First)
- [ ] Updated/inspected `docs/verification/latest-report.md` via `scripts/verify-all.ps1`
- [ ] `node scripts/guardrails.mjs` passed (`LP-ARCH`, `LP-SEC`, `LP-SLOP`, `LP-SPEC`, `LP-DOC`)
- [ ] `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets -- -D warnings` passed
- [ ] Property tests (`property_invariants` & `extension/tests/property.test.ts`) and state-machine model (`state_machine_model`) passed
- [ ] Formal / conformance / state-chart impact checked (`formal/*.tla`, `docs/verification/tla-coverage-report.md`, `docs/verification/state-chart.md`)

## Codebase Gardening Checklist
- [ ] Did a recurring bug get promoted downward into types, a guardrail rule, or a property/formal test rather than a prose rule?
- [ ] Zero raw `setTimeout`/`setInterval` outside `extension/src/shared/timers.ts`, zero clipboard/storage APIs, zero excuse comments (`HACK:`, `FIXME:`, `workaround`).
