# LocalPass Android UX Redesign Plan & Full Component Design Specification

本ドキュメントは、LocalPass Android アプリの全画面・全コンポーネントを棚卸しし、**「基本1画面1機能・シンプルさ最優先・全画面デザインシステム統一」** に基づく UX 改善計画とビジュアルデザイン仕様を定義するものです。

---

## 1. 現状の課題監査（全画面・全コンポーネントチェック）

現在の Android 実装（`android/app/src/main/java/com/localpass/app/`）を全ファイル精査した結果、以下の構造的課題が確認されました。

### 1.1 情報設計・動線の課題（1画面に複数機能が混在）
| 画面 / ファイル | 現状の問題点 |
| :--- | :--- |
| **`VaultScreen.kt`** | 1つのタブ内に「① 保留中のパスワード保存キュー」「② Vault ロック解除 / 作成 / 復旧」「③ 接続設定（6項目）」「④ 保存済みログイン一覧（各カード内に Edit / History / App Bind / Delete の4操作が密集）」「⑤ 下部ロックボタン」がすべて詰め込まれている。 |
| **`QrPairingScreen.kt`** | 「QR カメラ起動」「手動 JSON 入力」「6桁 SAS 照合」「ペアリング済み PC 一覧」「PC 別パスワード保存許可スイッチ」「ペアリング解除」が1画面に縦積みされている。 |
| **`BackupRestoreScreen.kt`** | 「エクスポート（鍵生成・コピー・パスフレーズ・SAF 出力）」と「リストア（鍵入力・パスフレーズ・マージ/置換・SAF 選択）」の2つの重いフローが1画面に縦積みされている。また Vault ロック時は「Vault タブに戻って解除して」と案内するだけで直接解除できない。 |

### 1.2 設定周りの課題（二重表示・状態非同期・意味の分かりにくさ）
`VaultScreen.kt` (L97, L195–228) および `MainActivity.kt` / `LocalPassRuntime.kt` に以下の問題が存在します：

1. **Vault と同居しており、ロック／解除で表示形式が激変する**
   - ロック時：`Text("Connection settings")` の下に設定パネルが**常時展開**される（`settingsExpanded = !isUnlocked`）。
   - 解除時：`OutlinedButton("Connection settings")` の**折りたたみアコーディオン（初期閉）**に変形する。
   - 同じ設定画面のはずが、Vault の状態によってUI構造が変わり「二重に存在している」「別の設定に見える」印象を与える。
2. **状態の非同期・編集可否の不整合**
   - `PC password saving` / `Android browser saving` は `PairingStore` に永続化され、変更には **Vault 解除が必須**（ロック中にトグルすると `Unlock the vault to enable password saving.` と失敗する）にもかかわらず、ロック中も通常通り操作可能なスイッチとして表示される。
   - 一方、`Background listening` / `Experimental Bluetooth` / `Localhost development` は `LocalPassRuntime` のメモリ内状態であり、`Localhost development` は Vault ロックまたは 60 秒無操作で暗黙に `false` に戻る。
   - さらに PC 別の「Allow password saving」が `QrPairingScreen` 側に分離しており、グローバル設定との親子関係が画面から読み取れない。
3. **「Connection settings」という分類が曖昧**
   - OS の「Android 自動入力設定（`Set up Android autofill`）」、保存ポリシー、バックグラウンド待受、実験的 BLE、開発用 Localhost が一括りにされており、初見で何が何の設定か分からない。

### 1.3 アプリ UI（`LocalPassTheme`）を継承していない画面・コンポーネント一覧
| 画面 / コンポーネント | 実装箇所 | デザインシステムからの逸脱内容 |
| :--- | :--- | :--- |
| **パスワード保存レビュー画面** | `save/SaveReviewScreen.kt` | `Surface(background)`・`safeDrawingPadding()`・`LocalPassBrandBar`・`widthIn(max=560.dp)` が欠落。`Panel` / `IconTile` / `DetailRow` 未使用。IDN 警告が単なる赤文字で `ApprovalGateScreen` の警告カードと不統一。`RevealPanel` が未スタイリングの標準 Android `TextView` + `android.widget.Button("Hold to reveal")` になっており完全に浮いている。チェックボックス行も縦中央揃え・タップ領域が未整備。 |
| **ブラウザ保存完了/結果画面** | `autofill/BrowserSaveReviewActivity.kt` | `Surface(background)`・`safeDrawingPadding()`・`LocalPassBrandBar`・`Panel` すべて欠落。素の `Column` にテキストとボタンのみ。 |
| **Android ネイティブ自動入力ピッカー** | `autofill/NativeFillActivity.kt` | レガシーな `android.app.AlertDialog.Builder` を使用しており、`LocalPassTheme` を一切継承していない。 |
| **Android アプリ紐付けピッカー** | `MainActivity.kt` (`chooseNativeApp`) | レガシーな `android.app.AlertDialog.Builder` を使用。検索もできず、デザインも OS デフォルトのまま。 |
| **複数アカウント選択ダイアログ** | `MainActivity.kt` (`AccountSelection`) | 素の Material3 `AlertDialog` + `TextButton` 列挙。オリジンやアカウント情報が整理されていない。 |
| **ログイン追加 / 編集ダイアログ** | `ui/VaultScreen.kt` (`AddCredentialDialog` / `EditCredentialDialog`) | 5〜6 入力項目を狭い `AlertDialog` に押し込んでおり入力しにくい。`LocalPassButton` (50dp) と `TextButton` の高さ・形状が不揃い。 |
| **パスワード履歴ダイアログ** | `ui/PasswordHistoryDialog.kt` | 素の `AlertDialog` + デフォルト角丸（ピル型）の `OutlinedButton` を使用。 |
| **Vault 復旧ダイアログ** | `ui/VaultRecoveryDialog.kt` | 素の `AlertDialog` + `TextButton("Continue")` を使用し、`LocalPassButton` と不統一。入力欄に `fillMaxWidth()` もない。 |
| **アイコン・ボタン形状の不統一** | `BackupRestoreScreen.kt`, `VaultScreen.kt`, `SaveReviewScreen.kt` | `BackupRestoreScreen` のみ `Icons.Default.*`（塗りつぶし）を使用し、他画面は `Icons.Outlined.*`。`OutlinedButton` の `shape` が画面ごとに `extraSmall` (8dp) とデフォルト（ピル型）で混在。 |

---

## 2. 改善方針（UX 設計原則）

1. **基本 1 画面 1 機能（One Screen, One Function）**
   - ボトムナビゲーションの各タブと遷移先サブ画面それぞれに「1つの明確な責務」のみを持たせる。
   - 複数項目のフォーム（ログイン追加・編集、バックアップ出力、リストア、復旧）や履歴一覧は、狭い `AlertDialog` を廃止し**専用のフルスクリーン画面**へ昇格させる。
2. **設定の完全分離と単一状態ソース（Single Source of Truth）**
   - `VaultScreen` からすべての設定を削除し、独立した **`Settings` タブ**へ移設する。
   - Vault のロック／解除によって設定画面のレイアウトを変えない（アコーディオン変形・二重表示を完全廃止）。
   - Vault 解除が必要な設定（`PC password saving`, `Android browser saving`）には明確な「Vault ロック中」ステータスと単一のロック解除導線を表示し、状態と操作可否を完全同期する。
   - 設定をユーザー視点の 3 カテゴリに再分類する：**① Autofill & Saving（自動入力と保存）**、**② PC Connection（PC との接続）**、**③ Developer（開発者向け）**。
3. **全画面・全コンポーネントの 100% デザインシステム継承**
   - 既存のモノクローム・デザイン言語（`LocalPassDark` / `LocalPassLight`）を拡張し、すべての Activity・サブ画面・ボトムシート・セキュリティゲートが共通の `LocalPassScreenFrame` と共通コンポーネント群のみを使用する構造に統一する。
   - `AGENTS.md` のハード境界（`allowBackup="false"`, `AUTH_BIOMETRIC_STRONG`, `timeout = 0`, `BiometricPrompt.CryptoObject`, `FLAG_SECURE`, touch-obscure 拒否, 5秒自動再マスク）は一切損なわず維持する。

---

## 3. 新・情報設計（ナビゲーションと画面遷移マップ）

### 3.1 ボトムナビゲーション（4 タブ構成）
| タブ | ラベル | アイコン (`Outlined`) | 単一の責務 |
| :--- | :--- | :--- | :--- |
| **Tab 1** | **Vault** | `Icons.Outlined.Lock` | Vault のロック解除 / 作成、および保存済みログインの閲覧・検索のみ |
| **Tab 2** | **Devices** | `Icons.Outlined.Laptop` | ペアリング済み PC の一覧確認と、新規ペアリングの開始のみ |
| **Tab 3** | **Backup** | `Icons.Outlined.Inventory2` | バックアップ作成（Export）または復元（Restore）の選択ハブ |
| **Tab 4** | **Settings** | `Icons.Outlined.Tune` | 自動入力・保存ポリシー・PC 接続・開発者設定の一元管理 |

### 3.2 画面遷移図（Mermaid）

```mermaid
flowchart TD
    subgraph BottomNav["Bottom Navigation (4 Tabs)"]
        T1["1. Vault Tab"]
        T2["2. Devices Tab"]
        T3["3. Backup Tab"]
        T4["4. Settings Tab"]
    end

    T1 -->|"Tap Login Row"| S1["Login Detail"]
    T1 -->|"Tap + Add Login"| S2["Add / Edit Login"]
    T1 -->|"Tap Pending Save Banner"| G2["Password Save Review"]
    T1 -->|"Tap Recover (Key Unavailable)"| S9["Vault Recovery"]

    S1 -->|"Edit"| S2
    S1 -->|"Password History"| S3["Password History"]
    S1 -->|"Bind Android App"| S4["Android App Picker"]

    T2 -->|"Tap + Pair New PC"| S5["QR Scanner"]
    S5 -->|"Manual JSON"| S5B["Manual JSON Pairing"]
    S5 -->|"QR Decoded"| S6["6-Digit SAS Verification"]
    S5B -->|"JSON Parsed"| S6
    T2 -->|"Tap Paired PC"| S7["Device Detail"]
    S7 -.->|"Global Policy Link"| T4

    T3 -->|"Export Backup"| S8A["Export Backup (.lpbk)"]
    T3 -->|"Restore Backup"| S8B["Restore Backup (.lpbk)"]

    subgraph Gates["System & Security Gate Surfaces (Full Theme Inherited)"]
        G1["Autofill Approval Gate"]
        G1A["Account Selection Sheet"]
        G2["Password Save Review"]
        G2A["Save Outcome Screen"]
        G3["Native Autofill Login Picker"]
    end

    G1 -->|"Multiple Matches"| G1A
    G2 -->|"Browser Save Complete"| G2A
```

---

## 4. 全画面デザイン一覧（書き出し画像）

すべての画面・コンポーネントを LocalPass モノクロームデザイン（Dark / Light）で書き出しています。

### 4.1 コア 4 タブ（Dark / Light）
- **Dark Mode**: [01-navigation-and-core-tabs-dark.jpg](android-ux-redesign/01-navigation-and-core-tabs-dark.jpg)
- **Light Mode**: [02-navigation-and-core-tabs-light.jpg](android-ux-redesign/02-navigation-and-core-tabs-light.jpg)

![Core 4 Tabs - Dark Mode](android-ux-redesign/01-navigation-and-core-tabs-dark.jpg)

![Core 4 Tabs - Light Mode](android-ux-redesign/02-navigation-and-core-tabs-light.jpg)

**改善ポイント:**
- **Vault (Locked)**: 設定パネルを完全に排除し、「ロック解除（生体認証）」の1アクションに集中。
- **Vault (Unlocked)**: 上部バーに `StrongBox` ステータスと `Lock` ボタンを配置。ログイン一覧は「アイコン + オリジン + ユーザー名 + 小バッジ + `>`」の1行タップ構成にし、カード内のボタン密集を解消。
- **Devices**: ペアリング済み PC 一覧と `+ Pair a new PC` CTA のみの明快な構造。
- **Backup**: Export / Restore の2択カードに整理（Vault ロック時はその場で解除可能）。
- **Settings**: 独立タブ化。**Autofill & Saving / PC Connection / Developer** の3セクションに分類し、ロック時は編集不可スイッチに `Unlock vault to change` バッジを同期表示。

---

### 4.2 Vault サブ画面（1画面1機能化）
- **Dark Mode**: [03-vault-subscreens-dark.jpg](android-ux-redesign/03-vault-subscreens-dark.jpg)

![Vault Sub-screens](android-ux-redesign/03-vault-subscreens-dark.jpg)

| 画面 | 置き換え対象 | 主な改善点 |
| :--- | :--- | :--- |
| **Login Detail** | `VaultScreen` 内の密集カード | 1件のログイン詳細を閲覧し、`Edit` / `Password history` / `Bind Android app` / `Delete` へ安全に分岐。 |
| **Add / Edit Login** | `AddCredentialDialog` / `EditCredentialDialog` | 狭い `AlertDialog` を廃止し、フルスクリーンフォーム化。入力欄の幅・余白・キーボード操作性を大幅改善。 |
| **Password History** | `PasswordHistoryDialog` | フルスクリーン化。Pinned original と Recent replaced の区別・日時・生体認証注記・Restore / Reset を整理。 |
| **Android App Picker** | `MainActivity.chooseNativeApp` (`android.app.AlertDialog`) | レガシー OS ダイアログを廃止し、`LocalPassTheme` の検索付き一覧画面に統一。 |

---

### 4.3 Devices・Backup・Recovery サブ画面
- **Dark Mode**: [04-devices-and-backup-subscreens-dark.jpg](android-ux-redesign/04-devices-and-backup-subscreens-dark.jpg)

![Devices and Backup Sub-screens](android-ux-redesign/04-devices-and-backup-subscreens-dark.jpg)

| 画面 | 置き換え対象 | 主な改善点 |
| :--- | :--- | :--- |
| **QR Scanner** | `QrPairingScreen` 内インラインプレビュー | カメラファインダーに集中した専用画面。下部リンクから手動 JSON 入力へ遷移。 |
| **6-Digit SAS Verification** | `QrPairingScreen` 内条件分岐カード | 6桁コード (`482 915`) を大きく明瞭に表示し、誤承認を防ぐ専用確認画面。 |
| **Device Detail** | `QrPairingScreen` 内の PC カード | PC 個別の `Allow password saving` 設定と、グローバル設定との連動状態を明示。 |
| **Export Backup** | `BackupRestoreScreen` 上半分 | Step 1（256-bit Recovery Key 生成・コピー）→ Step 2（任意パスフレーズ）→ Step 3（`.lpbk` 書き出し）の直線フロー。 |
| **Restore / Vault Recovery** | `BackupRestoreScreen` 下半分 / `VaultRecoveryDialog` | Merge / Replace を分かりやすいセグメント選択にし、復旧時の警告バナーを統一。 |

---

### 4.4 セキュリティゲート・パスワード保存画面（完全テーマ継承）
- **Dark Mode**: [05-security-gates-and-password-save-dark.jpg](android-ux-redesign/05-security-gates-and-password-save-dark.jpg)

![Security Gates and Password Save Review](android-ux-redesign/05-security-gates-and-password-save-dark.jpg)

| 画面 | 置き換え対象 | 主な改善点 |
| :--- | :--- | :--- |
| **Autofill Approval Gate** | `ApprovalGateScreen.kt` | 共通 `LocalPassScreenFrame` と統一ステータスバナー（IDN 警告 / Cross-Origin ブロック）に準拠。 |
| **Password Save Review** | `save/SaveReviewScreen.kt` | **`LocalPassTheme` 完全継承**。`LocalPassBrandBar`・`Panel`・`DetailRow`・IDN 警告カードを適用。`RevealPanel` をモノクローム意匠の **`LocalPassSecureRevealCard`** に刷新し、セキュリティ特性（`FLAG_SECURE`, `AndroidView` による非アクセシビリティ化, touch-obscure 拒否, 5秒再マスク）を維持したままネイティブ未スタイリング UI を撤廃。2つの確認チェックボックスを行全体タップ可能な `LocalPassCheckboxRow` に改善。 |
| **Save Outcome Screen** | `BrowserSaveReviewActivity.kt` | `LocalPassScreenFrame` + `Panel` + 状態アイコン（成功 / 未保存 / 不確定）に統一。 |
| **Native Autofill & Account Picker** | `NativeFillActivity.kt` / `MainActivity.AccountSelection` | レガシー `AlertDialog` を廃止し、共通 `LocalPassSelectionSheet` に統一。 |

---

### 4.5 共通コンポーネントライブラリ＆デザイントークン
- **Design System Sheet**: [06-component-library-and-tokens.jpg](android-ux-redesign/06-component-library-and-tokens.jpg)

![Component Library and Tokens](android-ux-redesign/06-component-library-and-tokens.jpg)

---

## 5. 全コンポーネント統一仕様

### 5.1 カラー・タイポグラフィ・シェイプ規約
- **Palette (Dark)**: Background `#111111`, Surface `#1E1E1E`, Border `#3C3C3C`, Primary `#F4F4F4`, Muted `#B8B8B8`, Secondary Accent `#A0ACD0`, Warning `#F5C88D` / `#382B1C`, Error `#FFB4AC` / `#452329`
- **Palette (Light)**: Background `#F0F0F0`, Surface `#FFFFFF`, Border `#D4D4D4`, Primary `#111111`, Muted `#555555`, Secondary Accent `#58668B`, Warning `#795118` / `#FFE8C5`, Error `#9C3038` / `#FFDCD8`
- **Icons**: すべての画面で `Icons.Outlined.*` に統一（`Icons.Default.*` を廃止）。
- **Button Shapes & Heights**:
  - `LocalPassButton` (Primary): 高さ最小 `50.dp`、角丸 `10.dp` (`MaterialTheme.shapes.small`)
  - `LocalPassSecondaryButton` (Outlined): 高さ最小 `50.dp`、角丸 `10.dp`（従来の `extraSmall` / ピル型混在を統一）
  - `LocalPassDangerButton` (Error Outlined): 高さ最小 `50.dp`、角丸 `10.dp`、枠線・文字色 `colorScheme.error`

### 5.2 新規・統一コンポーネント一覧（`com.localpass.app.ui.components`）
| コンポーネント名 | 役割 | 適用先 |
| :--- | :--- | :--- |
| `LocalPassScreenFrame` | `Surface(background)` + `safeDrawingPadding()` + `LocalPassBrandBar` または `LocalPassSubHeader` + `widthIn(max = 560.dp)` | **全画面・全 Activity** |
| `LocalPassSubHeader` | 戻るボタン (`ArrowBack`) + 画面タイトル + 任意の右端アクション | 全サブ画面 |
| `LocalPassPanel` / `LocalPassFeaturePanel` | 統一カードコンテナ（1dp `outlineVariant` 枠線、14dp/18dp 角丸） | 全画面 |
| `LocalPassStatusBanner` | `Info` / `Warning` / `Error` の 3 変種を持つ通知・警告バナー | `StatusNote`, IDN 警告, Cross-Origin ブロック, Dev モード警告 |
| `LocalPassSettingRow` | タイトル・説明・`Switch`・任意ロックバッジ（`Locked`）を統合 | `SettingsScreen`, `DeviceDetailScreen` |
| `LocalPassCheckboxRow` | 縦中央揃え・行全体 `toggleable`・最小高さ `48.dp` の確認行 | `SaveReviewScreen`, `LoginEditorScreen` |
| `LocalPassSecureRevealCard` | `SaveRevealController` + セキュア `TextView` + テーマ準拠の「Hold to reveal」ボタンを内包する保護パネル | `SaveReviewScreen` |
| `LocalPassSelectionSheet` | `FLAG_SECURE` 対応のモノクローム選択シート（検索対応） | `NativeFillActivity`, `AccountSelection`, `AppBindingPicker` |

---

## 6. 段階的実装ロードマップ

実装は以下の 4 フェーズに分けて進め、各フェーズで Android ユニットテストおよび `scripts/guardrails.mjs` を通過させます。

| Phase | 対象範囲 | 主な作業内容 | 検証ポイント |
| :--- | :--- | :--- | :--- |
| **Phase 1** | 共通コンポーネント基盤 | `LocalPassScreenFrame`, `LocalPassSecondaryButton`, `LocalPassDangerButton`, `LocalPassStatusBanner`, `LocalPassSettingRow`, `LocalPassCheckboxRow`, `LocalPassSelectionSheet` を `ui/components/` に追加。`Icons.Default.*` を `Outlined` に統一。 | Compose UI プレビュー・テーマ一貫性チェック |
| **Phase 2** | パスワード保存＆システムオーバーレイ統一 | `SaveReviewScreen`（`LocalPassSecureRevealCard` 含む）、`BrowserSaveReviewActivity` 結果画面、`NativeFillActivity`、`AccountSelection` を完全テーマ継承へ移行。 | `SaveReviewScreenTest`, `SensitiveWindowTest`, `FLAG_SECURE` / touch-obscure / 5s remask テスト維持 |
| **Phase 3** | Settings タブ分離＆状態同期 | 4タブ `LocalPassScaffold` 導入。`SettingsScreen` 新設、`VaultScreen` から全設定を削除。ロック時の保存ポリシー制御と状態表示を `vault.unlocked` / `savePolicy` と完全同期。 | ロック／解除切替時にレイアウト変化・状態不整合が起きないことを検証 |
| **Phase 4** | 1画面1機能のサブ画面化 | `LoginDetailScreen`, `LoginEditorScreen`, `PasswordHistoryScreen`, `AppBindingPickerScreen`, `QrScannerScreen`, `SasVerificationScreen`, `DeviceDetailScreen`, `BackupExportScreen`, `BackupRestoreScreen`, `VaultRecoveryScreen` へ分割。 | 全導線の E2E / ユニットテストおよび `scripts/verify-all.ps1` 通過 |
