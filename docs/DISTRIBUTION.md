# Distribution and installation

Distribution workflow artifacts are preview builds. Download the three named ZIPs from a successful Actions run. GitHub Actions may wrap each named ZIP in an additional artifact ZIP; extract that outer archive first. Releases are prereleases created only for deliberately pushed `vMAJOR.MINOR.PATCH` tags whose commit is on main and has passed all six quality checks. ZIP hashes accompany a release. No release key or production signing process is configured.

## Chromium extension and Windows helper

1. Extract `localpass-chromium-unpacked.zip` to a stable folder. In Chrome or Edge, open the extensions page, enable developer mode and load that folder as an unpacked extension. Copy its displayed 32-character extension ID. The ID may differ across browsers or after moving the folder.
2. Extract `localpass-windows-x64.zip` to a stable folder. In PowerShell, run `powershell -ExecutionPolicy Bypass -File .\install-native-host.ps1 -ExtensionId YOUR_EXTENSION_ID -BinaryPath (Resolve-Path .\localpass-pc-helper.exe)`. Add `-AdditionalExtensionIds ID` for another browser ID, or select `-Browser Chrome` or `-Browser Edge`.
3. Keep the executable at that path; repeat registration if it moves or the extension ID changes. To unregister, run `powershell -ExecutionPolicy Bypass -File .\uninstall-native-host.ps1`. This removes the registration and manifest, not the extracted files.

The helper is an unsigned Windows x64 executable. The installer registers the host for the current Windows user and does not require Rust when `-BinaryPath` is provided. The scripts can also build from a source checkout by omitting `-BinaryPath` (add `-Release` for a release build).

## Android preview

Extract `localpass-android-preview.zip` and install `localpass-android-debug.apk` on an Android 10+ test device. This debug build is debuggable and signed by an ephemeral CI debug key; it is for testing only and must not be used as a production password vault. Builds from different runs may have different signing keys, requiring uninstall before installing another build; uninstalling removes app data. A production release needs a separately managed signing key and release process.

The packages include the project MIT license and the Public Suffix List with its MPL-2.0 notice. Dependencies have their own licenses; consult the source and dependency manifests before redistribution.
