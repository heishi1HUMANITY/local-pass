# LocalPass

![LocalPass のタイポグラフィ](docs/design/localpass-readme-banner.png)

[English](README.md) | 日本語 | [プロジェクトサイト](https://heishi1humanity.github.io/local-pass/)

LocalPass は、スマートフォンを保管庫とするクラウド不要の認証情報管理・自動入力システムです。Android の暗号化された保管庫から、リクエストごとの承認を経て必要な認証情報をブラウザーに渡します。PC のヘルパーと拡張機能はパスワードや保管庫データを永続保存しません。開発時はデスクトップの `localpass-phone-sim` でも動作を確認できます。

PC とスマートフォンの接続には TCP と mDNS を使用します。BLE GATT は実験的な機能で、既定では無効です。Android の保管庫設定から有効にできます。

## 入手とインストール

[配布・インストール手順](docs/DISTRIBUTION.md)では、[GitHub Actions](https://github.com/heishi1HUMANITY/local-pass/actions) のプレビュー成果物や [Releases](https://github.com/heishi1HUMANITY/local-pass/releases) の配布方法を説明しています。Android のプレビュー APK はデバッグ用であり、実運用の保管庫には使用しないでください。ソースから試す場合は以下のクイックスタートを参照してください。

## 主な機能

- QR コードと 6 桁の SAS による PC とスマートフォンのペアリング。
- 承認と生体認証を伴うブラウザーへの自動入力。1 回の応答で渡す認証情報は最大 1 件、有効期間は最大 5 秒です。
- Android 10 以降の対応するネイティブアプリへの自動入力。アプリとの関連付けは端末内に保存され、バックアップには含まれません。曖昧でないログインフォームに対応し、WebView、登録・パスワード変更、ワンタイムコード、パスキーなどには対応しません。Android 10・11 では同一のシステム自動入力セッション内で一度渡した認証情報が再利用されることがあります。
- 対応するブラウザーからのパスワード保存・更新。スマートフォン側の設定、PC ごとの許可、確認が必要で、PC からの保存は LAN TCP を使用します。詳細は[仕様](spec/protocol.md)と[機能マップ](docs/FEATURE_MAP.md)を参照してください。
- 暗号化されたオフラインバックアップ `LPBK` とリカバリーキー。

## 構成

```mermaid
flowchart LR
    Page["Web Page / Login Form"] <-->|DOM value + input/change events| Content["MV3 Content Script"]
    Content <-->|chrome.runtime| Background["Extension Service Worker"]
    Popup["Extension Popup (QR / SAS / Status)"] <-->|chrome.runtime| Background
    Background <-->|"Native Messaging (4B LE JSON stdio)"| PcHelper["localpass-pc-helper (Windows DPAPI Keystore)"]
    PcHelper <-->|"Noise_IK (0x01) / Noise_KK (0x02) over TCP or BLE"| Phone["Android App or localpass-phone-sim"]
    Phone <-->|mDNS _localpass._tcp.local.| PcHelper
    Phone <-->|"StrongBox / TEE BiometricPrompt CryptoObject"| Vault["Zero-Knowledge Encrypted Vault (HKDF + AES-256-GCM)"]
    Phone -->|Offline Export / Restore| Backup["LPBK Encrypted Backup + 256-bit Recovery Key"]
```

### ペアリングと自動入力の流れ

```mermaid
sequenceDiagram
    participant Ext as "Browser Extension (MV3)"
    participant PC as "localpass-pc-helper"
    participant Phone as "Android / phone-sim"

    Ext->>PC: Native Messaging {cmd: "start_pair"}
    PC-->>Ext: QR JSON + SVG QR (120s token, pc_pub, endpoints)
    Phone->>PC: TCP demux 0x01 + Noise_IK_25519_ChaChaPoly_BLAKE2s
    Note over PC,Phone: Both derive identical 6-digit SAS from handshake hash
    Phone->>PC: CBOR pair_req (token, phone_id, phone_name)
    PC-->>Phone: CBOR pair_res (accepted = true)

    Ext->>PC: Native Messaging {cmd: "fill", origin, top_level_origin, action}
    PC->>Phone: TCP demux 0x02 + Noise_KK (mutual static key auth)
    PC->>Phone: CBOR fill_req (16B request_id, timestamp_ms, origin, top_level_origin)
    Phone->>Phone: Replay & skew check (+-30s), HTTPS/iframe/Punycode check
    Note over Phone: BiometricPrompt CryptoObject / Approval Gate UI
    Phone-->>PC: CBOR fill_res (APPROVED, single credential, max_use_ttl_ms <= 5000)
    PC-->>Ext: Native Messaging JSON credential (buffer zeroized)
    Ext->>Ext: Re-verify active tab URL & inject directly into DOM inputs
```

## セキュリティと前提

- **PC での秘密情報の永続保存なし**: パスワードや TOTP シードを PC に保存しません。PC の静的 X25519 鍵とペアリング済み端末の公開メタデータは Windows DPAPI で保護されます。
- **相互認証**: ペアリングは QR の公開鍵とトークン、6 桁の SAS を使う `Noise_IK`、自動入力は既知の静的公開鍵を使う `Noise_KK` を使用します。
- **保管庫**: インデックスと各秘密情報は HKDF-SHA256 で導出した鍵と AES-256-GCM で暗号化されます。Android では StrongBox 優先、TEE フォールバックの Keystore 鍵で DEK を保護し、認証情報の提供には `BiometricPrompt.CryptoObject` による強い生体認証を要求します。シミュレーターはソフトウェア鍵を使用します。
- **フィッシングとリプレイへの対策**: 原則 HTTPS を要求し、異なるオリジンの iframe を拒否します。IDN の Punycode を承認画面で警告し、時刻差とリクエスト ID を検証します。開発用 localhost の HTTP は明示的に有効化した場合のみ許可します。
- **バックアップ**: `LPBK` はリカバリーキーと任意のパスフレーズから鍵を導出し、AES-256-GCM で暗号化・認証します。リカバリーキーは安全な場所に保管してください。

通信の盗聴や改ざん、ロックされた保管庫のオフライン解析などを想定しています。一方、侵害された PC の OS や悪意あるブラウザー拡張は、自動入力時のページ上の値を読み取れる可能性があります。正確な境界と暗号仕様は[プロトコル仕様](spec/protocol.md)を参照してください。

## クイックスタート（Windows、シミュレーター）

Rust、Node.js 22、Chrome または Edge が必要です。デモページの配信には Python 3 を使用します。PowerShell で Cargo の PATH を設定し、実行ポリシーの問題を避けるため `npm.cmd` を使用します。

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
```

### 1. ビルドと拡張機能の読み込み

```powershell
cargo build --workspace
```

`target\debug\localpass-pc-helper.exe` と `localpass-phone-sim.exe` が生成されます。

```powershell
Set-Location extension
npm.cmd ci
npm.cmd run build
```

Chrome の `chrome://extensions` または Edge の `edge://extensions` で開発者モードを有効にし、「パッケージ化されていない拡張機能を読み込む」から `extension\dist\` を選択します。表示された 32 文字の拡張機能 ID を控えてください。以降のコマンドはリポジトリのルートで実行します。

### 2. Native Messaging ホストの登録

```powershell
.\scripts\install-native-host.ps1 -ExtensionId "<YOUR_32_CHAR_EXTENSION_ID>"
```

登録の解除:

```powershell
.\scripts\uninstall-native-host.ps1
```

### 3. シミュレーターとデモ

シミュレーターを初期化し、デモ用の認証情報を追加します。

```powershell
# Initialize phone-sim identity and zero-knowledge vault
cargo run -p localpass-phone-sim -- init --name "Dev-Phone-Sim"

# Add a credential for the local demo page (reads password from stdin/prompt)
"DemoPass!2026" | cargo run -p localpass-phone-sim -- vault add `
  --origin "http://localhost:8080" `
  --username "alice@example.com"
```

拡張機能のポップアップで **Pair New Phone** を選び、QR JSON をファイルに保存するか標準入力 (`-`) 経由で渡します。CLI テストでは `localpass-pc-helper.exe --pair-test` も使用できます。

```powershell
cargo run -p localpass-phone-sim -- pair -
```

シミュレーターとポップアップに表示される 6 桁の SAS が一致することを確認します。次に承認 UI を起動します。

```powershell
cargo run -p localpass-phone-sim -- serve `
  --bind 127.0.0.1:54321 `
  --ui-bind 127.0.0.1:8765 `
  --allow-dev-localhost
```

別のターミナルでデモを配信します。

```powershell
Set-Location demo
python -m http.server 8080
```

1. `http://localhost:8080/login-test.html` を開きます。
2. 拡張機能のポップアップで **Dev Localhost Mode** を有効にし、**Fill Active Tab** またはパスワード欄の LocalPass ボタンを選びます。この設定はメモリー上のみです。
3. `http://127.0.0.1:8765/` の承認 UI で PC 名と対象オリジンを確認し、**Approve** を選びます。
4. 通常フォームと JS 制御フォームへの入力と `input` / `change` イベント、およびクロスオリジン iframe の拒否を確認します。

### 4. オフラインバックアップと復元

```powershell
# Export encrypted LPBK backup (prints 56-char Recovery Key with BLAKE2s checksum; use --with-passphrase to prompt/read passphrase on stdin)
cargo run -p localpass-phone-sim -- backup export --out .\vault-backup.lpbk --with-passphrase

# Restore into a fresh phone-sim data directory (reads Recovery Key, and passphrase when --with-passphrase is set, from stdin)
cargo run -p localpass-phone-sim -- --data-dir .\restored-phone backup restore `
  --in .\vault-backup.lpbk `
  --with-passphrase
```

## Android のビルド

[android/](android/) は Kotlin と Jetpack Compose を使用し、Android 10（API 29）以降に対応します。Android Studio でディレクトリを開いて Gradle を同期するか、Android SDK 35、JDK 17、Gradle 8.9 を設定してください。

JVM テスト:

```bash
gradle -p android testDebugUnitTest
```

デバッグビルド:

```bash
gradle -p android assembleDebug
```

強い生体認証を登録した実機で Keystore と認証を確認してください。Android の自動入力は、保管庫のログインに対象アプリを関連付け、接続設定から LocalPass をシステムの自動入力サービスに選択して使用します。

## リポジトリ

| パス | 内容 |
| :--- | :--- |
| [spec/protocol.md](spec/protocol.md) / [test-vectors.json](spec/test-vectors.json) | 通信・暗号仕様と共通テストベクトル |
| [crates/localpass-core/](crates/localpass-core/) | 純粋同期の Noise IK/KK、CBOR、オリジン検証、リプレイ防止、BLE チャンク、パスワード生成 |
| [crates/localpass-transport/](crates/localpass-transport/) | 非同期 TCP フレーミングおよび mDNS ローカル探索 |
| [crates/vault/](crates/vault/) | 保管庫の暗号化とバックアップ |
| [crates/pc-helper/](crates/pc-helper/) | Windows Native Messaging ホスト |
| [crates/phone-sim/](crates/phone-sim/) | 開発用シミュレーターと承認 UI |
| [crates/e2e-tests/](crates/e2e-tests/) | E2E・セキュリティテスト |
| [extension/](extension/) | Manifest V3 ブラウザー拡張 |
| [android/](android/) | Android アプリ |
| [demo/](demo/) / [scripts/](scripts/) | デモと Windows 用スクリプト |

## 開発と検証

[開発フロー](docs/DEVELOPMENT_FLOW.md)は型と決定的な制約、ガードレール、プロパティテスト、形式検証を優先する Inverted Pyramid を採用しています。[機能マップ](docs/FEATURE_MAP.md)、[ガードレール](scripts/guardrails.mjs)、[形式モデル](formal/LocalPassProtocol.tla)、[状態図](docs/verification/state-chart.md)と[最新の検証レポート](docs/verification/latest-report.md)も参照してください。

Windows で全検証を実行します。

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1
```

個別の Rust と拡張機能のテスト:

```powershell
# All Rust unit, integration, test-vector, and E2E security tests
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test --workspace

# Browser extension typecheck, build, and unit tests
Set-Location extension
npm.cmd run typecheck
npm.cmd run build
npm.cmd test
```

## ライセンス

LocalPass は [MIT License](LICENSE) の下で提供されます。サードパーティのコンポーネントにはそれぞれのライセンスが適用されます。特に [Public Suffix List](spec/public_suffix_list.dat) は同ファイルに記載の Mozilla Public License 2.0 の対象です。

