# LocalPass Agent Guide

1. **Architecture & Specs**: Read `spec/protocol.md` and `docs/FEATURE_MAP.md` before changing protocol, crypto, extension, or Android code. Read `docs/DEVELOPMENT_FLOW.md` for the Inverted Pyramid rules.
2. **Hard Boundaries**:
   - PC (`crates/pc-helper`, `extension/`) MUST NEVER persist passwords, vault data, or use clipboard/persistent-storage APIs (`chrome.storage.session` is permitted strictly in `extension/src/background-save.ts` for non-secret save receipt metadata).
   - `crates/pc-helper` MUST NOT depend on `localpass-vault`; `crates/localpass-core` MUST NOT depend on async/downstream crates (`tokio`, `mdns-sd`, `localpass-transport`, `localpass-vault`).
   - Extension `content`, `background`, and `popup` contexts MUST NOT cross-import.
   - Android MUST keep `allowBackup="false"`, `AUTH_BIOMETRIC_STRONG`, `timeout = 0`, and `BiometricPrompt.CryptoObject`.
3. **No Slop**:
   - Do NOT add `setTimeout`/`setInterval` outside `extension/src/shared/timers.ts`.
   - Do NOT use `println!`/`print!` in production Rust crates (except dedicated codegen/`phone-sim` CLI binaries; Native Messaging uses stdout).
   - Do NOT add `std::thread::sleep`, `todo!()`, `dbg!()`, `unsafe` (except justified DPAPI FFI), or `HACK:`/`FIXME:`/`workaround` comments.
   - Keep repository Markdown docs in English (except `README.ja.md`) and synchronized with `formal/*.tla` (`LP-DOC-001`/`LP-DOC-002`).
4. **Promote Downward**: When fixing a recurring bug, enforce the fix in types, `scripts/guardrails.mjs`, property tests, or `formal/*.tla` rather than adding prose rules here.
5. **Single Verification Gate**: Run `powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1` (Windows) and inspect `docs/verification/latest-report.md` before finishing.
