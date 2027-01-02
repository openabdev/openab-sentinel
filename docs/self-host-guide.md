# Sentinel 自架指南（Self-Hosting Guide）

> [!NOTE]
> 本文件專為**使用者的 Muse agent** 設計，用於引導本人從零完成 Sentinel 自架、App 建置、配對與鎖屏端對端（E2E）驗證。
> - **語言原則**：操作說明使用繁體中文，所有環境變數、檔案路徑、指令與 Apple/Google/Sentinel 識別字保留英文原名。
> - **狀態追蹤與可續跑機制（Resumable Progress）**：開始前，請 Muse **先複製** [`docs/self-host-checklist.json`](./self-host-checklist.json) 到 repo 外的本機工作檔（例如 `self-host-state.json`，切勿 commit），每完成一步即更新對應 `status`（`pending` / `in_progress` / `done` / `skipped` / `blocked`）。若中途停下，可從最後一個未完成 `id` 續跑。
> - **零中繼承諾**：核准請求、推播註冊、生物辨識簽章與決策回傳皆直接在使用者自架 Gate 與手機之間進行，不經過任何 OpenAB 官方中繼伺服器。
> - **v1 範圍說明**：
>   - 端點暴露模式 v1 僅支援 **`tailnet-private`（`tailscale serve`）**。
>   - iOS 路線 v1 僅涵蓋 **Xcode 直接裝機（Debug）**，TestFlight 發行不在本指南 v1 範圍內。

---

## 0. 架構、前置 PR 狀態與決策（Architecture & Decisions）

`id: arch.choose_route` | `checkpoint: [CHECKPOINT: arch.choose_route]`
- **執行者**：`Muse（閱讀與確認前置 PR）` / `本人（填寫前置決策表）`
- **執行地點**：`對話視窗`

### 0.1 前置 PR 狀態檢查（執行前確認）

本指南依賴以下 3 個前置 PR（目前已確認**全數合併至 `main`**；若你釘選較舊的 release tag，請在 `pre.check_tools` 確認對應檔案存在）：

| PR | 功能 | 目前狀態 | URL |
|---|---|---|---|
| **#568** | iOS 透過 `Local.xcconfig` 參數化簽章與 `SENTINEL_RP_HOST` | **MERGED**（已合入 `main`） | https://github.com/openabdev/openab-sentinel/pull/568 |
| **#569** | Gate 支援 `SENTINEL_APPLE_APP_ID` 覆寫 AASA | **MERGED**（已合入 `main`） | https://github.com/openabdev/openab-sentinel/pull/569 |
| **#571** | Android 透過 `-Psentinel.applicationId` 參數化套件名稱 | **MERGED**（已合入 `main`） | https://github.com/openabdev/openab-sentinel/pull/571 |

### 0.2 無中繼（No-Relay）安全承諾

```mermaid
flowchart LR
    Agent["AI Agent"] -->|"請求核准"| Gate["使用者自架 Gate (tailnet HTTPS)"]
    Gate -->|"直接以使用者憑證發送"| Push["FCM (Android) / APNs (iOS)"]
    Push -->|"喚醒通知卡片"| Phone["使用者手機 Sentinel App"]
    Phone -->|"生物辨識簽章直連回傳"| Gate
```

- **Gate（`auth-proxy` / `sentinel-gate-core`）**：跑在使用者自己的主機上，透過 `tailscale serve` 以 tailnet 私有 HTTPS 暴露。
- **Push Channel（FCM / APNs）**：憑證只存放在使用者自己的 Gate 主機，只負責傳送喚醒通知卡片，**不經手私鑰簽章**。
- **簽章與核准**：決策簽章私鑰只存在手機硬體安全區（Secure Enclave / Android Keystore），每次核准/拒絕都必須經過本機生物辨識。

### 0.3 前置決策表（Pre-flight Decision Table・執行前必須決定）

在啟動任何安裝步驟前，Muse 必須與本人確認以下欄位並寫入本機 `self-host-state.json` 的 `decisions`：

| 決策項目 | 選項 | 建議預設 | 對後續步驟的影響 |
|---|---|---|---|
| **目標平台（`platform`）** | `android` / `ios` / `both` | `android`（最低門檻）或 `both` | 決定 `required_when` 條件；未選平台標記為 `skipped` 並填入 `skip_reason` |
| **Gate 執行位置（`gate_host`）** | `linux-vm` / `macos-host` | `linux-vm`（常駐於 tailnet） | 決定 §2.1 服務管理方式（systemd vs launchd） |
| **建置主機（`build_host`）** | `linux-host` / `macos-host` | Android 可 Linux/macOS；iOS **必須 `macos-host`** | 決定 §3.3 / §4.4 在哪台機器執行 |
| **端點暴露方式（`exposure_mode`）** | **`tailnet-private`**（v1 唯一支援） | `tailnet-private` | 使用 `tailscale serve` 提供私有 HTTPS |
| **信任邊界（`trust_boundary`）** | `require-users` / `require-tags` | `require-users`（單一本人身分） | 決定 `SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS` 與 `SENTINEL_APNS_PUBLISH_IDENTITY` |
| **版本釘選（`version_pin`）** | Git release tag / commit SHA | 包含 PR #568/#569/#571 的 `main` commit 或 release tag | Gate 與 App 建議同步釘選同一版本，升級/回滾見 §8.3 |

> **版本釘選與回滾備註**：在 `self-host-state.json` 記錄當前部署的 commit SHA / tag，並保留上一版 `auth-proxy` binary 與 App 安裝包以便升級失敗時立即回滾。

### 0.4 機密處理規則（Secret Handling Rules）

- **禁止提交到 Git**：`google-services.json`、`apps/ios/Local.xcconfig`、`AuthKey_<YOUR_KEY_ID>.p8`、Firebase Service Account JSON、device store JSON、`self-host-state.json` 一律不得進入版本控制。
- **最小權限**：Gate 主機上的 `.p8` 與 Service Account JSON 必須設定 `chmod 600`。
- **禁止貼上私鑰**：切勿將 `.p8` 或 JSON 私鑰內容貼入聊天視窗、PR、Issue 或公開文件；改用 `scp` 或密碼管理器交付。
- **日誌脫敏**：回報問題時只貼佔位符與錯誤碼，不貼 token、私鑰、真實 tailnet 名稱或 IP。

### 0.5 路線比較：Android 優先 vs iOS 進階

| 項目 | Android 路線（建議首選・最低門檻） | iOS 進階路線（需要 Mac・Xcode 直裝） |
|---|---|---|
| 開發者年費 | **免費**（Firebase Spark 方案） | **USD $99 / 年**（Apple Developer Program） |
| 建置主機需求 | Linux / macOS / Windows 皆可 | **必須有 macOS + Xcode 16+** |
| 推播憑證 | Firebase + `google-services.json` + Service Account JSON | App ID + APNs `.p8` key（**僅能下載一次**） |
| 實機安裝 | ADB 側載 APK | Xcode 直接簽章安裝（Debug；TestFlight 不在 v1 範圍） |
| Tailnet Passkey | Android Credential Manager | Associated Domains（Debug 含 `?mode=developer`） |

### 0.6 `[需本人]` 動作總覽（與 `docs/self-host-checklist.json` 1:1 對齊）

| Step ID | 動作說明 | 執行地點 | 預估時間 | 費用 | 不可逆？ |
|---|---|---|---|---|---|
| `arch.choose_route` | 決定先走 Android、iOS，或雙平台並填寫前置決策表 | 對話視窗 | 2 分鐘 | 免費 | 否 |
| `pre.tailnet_account` | 確認 Tailscale 帳號與 tailnet HTTPS 可用 | 瀏覽器 / Tailscale Admin | 5 分鐘 | 免費方案可用 | 否 |
| `android.firebase_project` | 建立 Firebase 專案、啟用 FCM HTTP v1 API 並下載 `google-services.json` | 瀏覽器（Firebase Console） | 10 分鐘 | 免費（Spark 方案） | 否 |
| `android.service_account` | 建立 Firebase Service Account JSON 並安全交付 Gate 主機 | 瀏覽器（Firebase / GCP Console） | 5 分鐘 | 免費 | 否 |
| `android.install_apk` | 在 Android 手機允許通知權限與背景執行 | Android 手機 | 5 分鐘 | 免費 | 否 |
| `ios.apple_dev_enroll` | 確認/註冊 Apple Developer Program 付費會員（**付費前需本人確認**） | 瀏覽器（Apple Developer） | 15 分鐘 | **USD $99 / 年** | **是（年費）** |
| `ios.app_id_create` | 建立 Explicit App ID 並勾選 Push Notifications + Associated Domains | 瀏覽器（Apple Developer Portal） | 5 分鐘 | 含於年費 | 否 |
| `ios.apns_p8_create` | 建立 APNs `.p8` 金鑰並**立即備份保存**（僅能下載一次） | 瀏覽器（Apple Developer Portal） | 5 分鐘 | 含於年費 | **是（`.p8` 僅下載一次）** |
| `ios.install_app` | 在 iPhone 開啟開發者模式、Xcode 直裝並允許通知與 Face ID | Mac + iPhone | 10 分鐘 | 免費 | 否 |
| `pair.biometric_bind` | 於手機 Sentinel App 輸入 Gate URL 並完成生物辨識綁定 | 手機 Sentinel App | 3 分鐘 | 免費 | 否 |
| `smoke.lockscreen_e2e` | 鎖屏實測：點擊通知卡片並以 Face ID / 指紋核准或拒絕 | 手機 Sentinel App（鎖屏狀態） | 5 分鐘 | 免費 | 否 |

- **卡點清單（Gotchas）**
  - 本人若沒有 Mac 且沒有付費 Apple Developer 帳號，請先走 Android 路線；免費 Personal Team 無法啟用 APNs 與 Associated Domains。
- **驗證點（Verification）**
  - 本機 `self-host-state.json` 的 `decisions` 欄位已完整填寫。

---

## 1. 事前檢查與先決條件（Preflight Check & Prerequisites）

### 1.1 Preflight 自動檢查
`id: pre.check_tools` | `checkpoint: [CHECKPOINT: pre.check_tools]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機 / 建置主機`

```bash
# Shared (Gate 主機)
git --version
cargo --version          # 若需從原始碼建置 auth-proxy
tailscale status
python3 --version
curl --version

# 確認前置 PR #568 / #569 / #571 範本檔已存在於目前 checkout
ls -la apps/ios/Local.xcconfig.example apps/android/gradle.properties.example

# Android 路線（建置主機）
java -version            # 需 JDK 17

# iOS 路線（僅 macOS 建置主機）
xcodebuild -version      # 需 Xcode 16+
xcodegen --version       # 需 XcodeGen
```

### 1.2 帳號與裝置清單
`id: pre.tailnet_account` | `checkpoint: [CHECKPOINT: pre.tailnet_account]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器 / Tailscale Admin`
- **標籤**：**`[需本人]`**

- **共用**：已啟用 MagicDNS 與 HTTPS 憑證的 Tailscale tailnet、一台常駐 Gate 主機、你的 tailnet 身分（例如 `<your-user>@<your-domain>` 或 `tag:<your-tag>`）。
- **Android 額外**：Google 帳號（Firebase Console）、Android 8.0+（`minSdk = 26`）實機 + USB 偵錯、JDK 17 + Android SDK（`compileSdk = 36`）。
- **iOS 額外**：Apple Developer Program 付費會員（`<YOUR_TEAM_ID>`）、macOS（Xcode 16+、XcodeGen）、iOS 17.0+ 實機。

- **卡點清單（Gotchas）**
  - Tailnet HTTPS 若未在 Tailscale Admin Console 開啟，後續手機 App 將無法建立 TLS 連線。
  - 若 checkout 的是較舊 tag 且找不到 `apps/ios/Local.xcconfig.example` 或 `apps/android/gradle.properties.example`，請升級到包含 PR #568/#569/#571 的版本。
- **驗證點（Verification）**
  - `tailscale status` 顯示正常連線，所需工具版本與範本檔皆存在。

---

## 2. Gate 安裝、設定與 HTTPS 入口（Gate Setup）

### 2.1 安裝、建置與啟動 Gate（`auth-proxy`）
`id: gate.install` | `checkpoint: [CHECKPOINT: gate.install]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`（`linux-vm` 或 `macos-host`）

Gate 的實際執行檔名稱為 **`auth-proxy`**（crate：`crates/ap-proxy`），使用 `--config <path-to-policy.toml>` 啟動。

1. **取得並建置（Linux / macOS 通用；arm64 / x86_64 原生編譯）**：
   ```bash
   git clone https://github.com/openabdev/openab-sentinel.git
   cd openab-sentinel
   git checkout <release-tag-or-commit-sha>
   cargo build --release -p ap-proxy
   # 輸出執行檔：target/release/auth-proxy
   ```
   > 若建置主機架構與 Gate 主機不同（例如 arm64 vs x86_64），請在目標架構主機上建置，或使用對應 target cross-compile。

2. **準備 `policy.toml` 與 `SENTINEL_*` 環境變數檔**：
   - 參考 repo 範本：
     - `examples/direct-bind.example.toml`（`[direct_bind]` 設定範例）
     - `deploy/muse/pilot-policy.example.toml`（`[listen]`、`[direct_bind]`、`[passthrough]`、`[[identity]]`、`[[route]]` 完整範例）
     - `deploy/muse/github-pilot-policy.example.toml`（GitHub pilot 範例）
   - 將環境變數集中寫入受保護的 env 檔（權限 `chmod 600`），例如 `<path-to-sentinel.env>`。

3. **常駐執行、重啟與查看日誌**：
   - **Linux（systemd）**：在 unit 檔設定 `EnvironmentFile=<path-to-sentinel.env>` 與 `ExecStart=<path-to-auth-proxy> --config <path-to-policy.toml>`：
     ```bash
     sudo systemctl daemon-reload
     sudo systemctl enable --now sentinel-gate
     sudo systemctl restart sentinel-gate          # 修改 env 後必須重啟
     sudo journalctl -u sentinel-gate -f           # 查看日誌
     ```
   - **macOS（launchd 或前景測試）**：在 plist 的 `EnvironmentVariables` 區塊寫入相同 `SENTINEL_*` 變數，或先用前景測試驗證：
     ```bash
     set -a && source <path-to-sentinel.env> && set +a
     ./target/release/auth-proxy --config <path-to-policy.toml>
     # 若使用 launchd：
     # launchctl kickstart -k gui/$(id -u)/<your-sentinel-label>
     ```

### 2.2 設定靜態允許清單、發佈身分與裝置儲存
`id: gate.configure_allowlist` | `checkpoint: [CHECKPOINT: gate.configure_allowlist]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

寫入 `<path-to-sentinel.env>`：

```bash
# 本機監聽位址（與 policy.toml 的 [listen].proxy 與 tailscale serve 的 <GATE_PORT> 對應）
SENTINEL_APNS_LISTEN="127.0.0.1:<GATE_PORT>"

# 靜態允許清單（至少設定其中一項，否則 Gate 會 fail-closed 拒絕啟動）
SENTINEL_APNS_REQUIRE_USERS="<your-user>@<your-domain>"
# 或：
# SENTINEL_APNS_REQUIRE_TAGS="tag:<your-tag>"

# 選填但建議：明確指定單一正規化 tailnet_identity（trim + Unicode 小寫，不可含控制字元）
# 優先權高於從單一 SENTINEL_APNS_REQUIRE_USERS 自動推斷
SENTINEL_APNS_PUBLISH_IDENTITY="<your-user>@<your-domain>"

# 必填（建議）：裝置配對與 push token 的持久化 JSON 檔案路徑
# 若未設定或為空白，預設為 None（in-memory fallback，重啟後所有配對會遺失！）
SENTINEL_DEVICE_STORE_PATH="<path-to-devices.json>"
```

- **如何移除 / 撤銷舊裝置**：呼叫 `DELETE /api/v1/devices/{device_id}`（詳見 `docs/design/sentinel-gate-api-contract.md` §2.5），回應 `200 OK { "device_id": "...", "revoked": true }` 並立即切斷該裝置 WebSocket。

### 2.3 設定 Tailnet 私有 HTTPS 入口（v1 唯一支援）
`id: gate.configure_https` | `checkpoint: [CHECKPOINT: gate.configure_https]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

將 `tailscale serve` 指向與 `SENTINEL_APNS_LISTEN` / `[listen].proxy` **完全相同的 `<GATE_PORT>`**：

```bash
tailscale serve --bg https / http://127.0.0.1:<GATE_PORT>
tailscale serve status
```

記下你的 Gate HTTPS URL：`https://<your-gate-host>.<your-tailnet>.ts.net`

> [!NOTE]
> **AASA（`/.well-known/apple-app-site-association`）驗證已移至 §4.5**（iOS 路線設定完 `SENTINEL_APPLE_APP_ID` 之後）。Android-only 部署無需驗證 AASA。

- **卡點清單（Gotchas）**
  - `SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS` 是啟動時靜態快照，修改 `<path-to-sentinel.env>` 後**必須重啟 Gate**。
  - APNs listener 不會自動繼承 `[direct_bind].require_tag_nodes`，必須顯式設定環境變數。
  - 忘記設定 `SENTINEL_DEVICE_STORE_PATH` 會退回記憶體模式，Gate 重啟後手機必須重新配對。
- **驗證點（Verification）**
  - `curl -fsS "https://<your-gate-host>.<your-tailnet>.ts.net/healthz"` 回傳 HTTP 200（或確認 `tailscale serve status` 顯示正確指向 `http://127.0.0.1:<GATE_PORT>`）。

---

## 3. Android 路線（FCM・建議首選）

> `required_when`: `platform == 'android' || platform == 'both'`。若只走 iOS，請在 `self-host-state.json` 將 `android.*` 標記為 `skipped`。

### 3.1 建立 Firebase 專案並啟用 FCM API
`id: android.firebase_project` | `checkpoint: [CHECKPOINT: android.firebase_project]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Firebase Console）`
- **標籤**：**`[需本人]`**

1. 前往 Firebase Console 建立新專案（免費 Spark 方案即可）。
2. 在 **Project Settings → Cloud Messaging** 確認 **Firebase Cloud Messaging API (V1)** 為 Enabled（若未啟用，點擊管理連結前往 Google Cloud Console 啟用）。
3. 新增 Android App，填入自訂唯一套件名稱 `<YOUR_ANDROID_APPLICATION_ID>`（例如 `com.<your-org>.sentinel`），此值必須與建置參數 `-Psentinel.applicationId` 完全一致。
4. 下載 `google-services.json` 並放到 `apps/android/app/google-services.json`（勿 commit）。

### 3.2 建立 Firebase Service Account JSON
`id: android.service_account` | `checkpoint: [CHECKPOINT: android.service_account]`
- **執行者**：`本人`（產生與交付） / `Muse`（寫入 env 並重啟 Gate）
- **執行地點**：`瀏覽器（Firebase / GCP Console）→ gate 主機`
- **標籤**：**`[需本人]`**

1. 在 Firebase Console → **Project Settings → Service accounts**，點擊 **Generate new private key**。
   - IAM 角色說明：預設產生的 Firebase Admin SDK service account 已具備 FCM 發送權限；若改用自訂 GCP service account，需賦予 **`Firebase Cloud Messaging API Admin`**（`roles/firebasecloudmessaging.admin`）角色。
2. 透過 `scp` 安全傳至 Gate 主機並設 `chmod 600`。
3. 寫入 Gate 的 `<path-to-sentinel.env>` 並重啟 Gate：
   ```bash
   SENTINEL_FCM_SERVICE_ACCOUNT_PATH="<path-to-service-account.json>"
   # 選填：未設定時會自動讀取 JSON 內的 project_id
   SENTINEL_FCM_PROJECT_ID="<YOUR_FIREBASE_PROJECT_ID>"
   ```

### 3.3 設定 `gradle.properties` 與建置 APK
`id: android.build_app` | `checkpoint: [CHECKPOINT: android.build_app]`
- **執行者**：`Muse`
- **執行地點**：`建置主機`

1. 參考範本檔 `apps/android/gradle.properties.example`（PR #571 提供），可複製為 `apps/android/gradle.properties` 或直接用 `-P` 傳入：
   ```bash
   cd apps/android
   ./gradlew assembleDebug -Psentinel.applicationId=<YOUR_ANDROID_APPLICATION_ID>
   ```
   > `apps/android/gradle.properties.example` 亦提供選填的 `sentinel.allowMissingGoogleServices=false`（保持 `false` 以確保包含 FCM）。
2. 安裝至已連接的 Android 實機：
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```

### 3.4 手機端確認權限
`id: android.install_apk` | `checkpoint: [CHECKPOINT: android.install_apk]`
- **執行者**：`本人`
- **執行地點**：`Android 手機`
- **標籤**：**`[需本人]`**

開啟 Sentinel App，允許通知權限（`POST_NOTIFICATIONS`），並建議允許背景電池最佳化例外。

- **卡點清單（Gotchas）**
  - `google-services.json` 內的 `package_name` 若與 `-Psentinel.applicationId` 不一致，建置會失敗或無法取得 FCM token。
  - 若 `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` 留空，Gate 會靜默停用 FCM dispatcher。
  - Android 13+ 預設關閉通知權限，未手動允許會收不到通知卡片。
- **驗證點（Verification）**
  - `adb shell pm list packages | grep <YOUR_ANDROID_APPLICATION_ID>` 確認已安裝，且 Gate 啟動日誌顯示 FCM dispatcher 已啟用。

---

## 4. iOS 進階路線（APNs・需要 Mac 與付費帳號）

> `required_when`: `platform == 'ios' || platform == 'both'`。若只走 Android，請在 `self-host-state.json` 將 `ios.*` 標記為 `skipped`。
> 本指南 v1 僅涵蓋 **Xcode 直接裝機（Debug）**；TestFlight 發行不在 v1 範圍內。

### 4.1 確認 Apple Developer Program 付費會員
`id: ios.apple_dev_enroll` | `checkpoint: [CHECKPOINT: ios.apple_dev_enroll]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer）`
- **標籤**：**`[需本人]`**（年費 **USD $99 / 年**）

> [!CAUTION]
> **付費確認關卡**：註冊/續約 Apple Developer Program 需支付 **USD $99 / 年**。繼續前請本人確認是否同意付費開通。

確認會員生效並記下 10 碼 Team ID（`<YOUR_TEAM_ID>`）。

### 4.2 建立 App ID 與啟用 Capabilities
`id: ios.app_id_create` | `checkpoint: [CHECKPOINT: ios.app_id_create]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer Portal）`
- **標籤**：**`[需本人]`**

建立 Explicit App ID（Bundle ID 為 `<YOUR_BUNDLE_ID>`），**務必同時勾選**：
- `Push Notifications`
- `Associated Domains`

### 4.3 建立 APNs `.p8` 金鑰（不可逆步驟）
`id: ios.apns_p8_create` | `checkpoint: [CHECKPOINT: ios.apns_p8_create]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer Portal）`
- **標籤**：**`[需本人]`**

> [!CAUTION]
> **強制確認關卡（Irreversible Step Confirmation Gate）**
> Apple APNs `.p8` 私鑰（`AuthKey_<YOUR_KEY_ID>.p8`）**一生只能下載一次**！關閉網頁後無法再下載，遺失只能撤銷（Revoke）並重建。
> - **繼續前本人必須明確確認**：「我已將 `.p8` 檔案與 Key ID `<YOUR_KEY_ID>` 備份到密碼管理器/離線位置，並已安全傳輸至 Gate 主機（`chmod 600`）。」

### 4.4 設定 `Local.xcconfig` 與產生 Xcode 專案
`id: ios.configure_xcconfig` | `checkpoint: [CHECKPOINT: ios.configure_xcconfig]`
- **執行者**：`Muse`
- **執行地點**：`macOS 建置主機`

1. 複製 `apps/ios/Local.xcconfig.example`（PR #568 提供）為 `apps/ios/Local.xcconfig`（已 gitignore）。
2. 填入實際值（`SENTINEL_RP_HOST` **不含 `https://`**）：
   ```text
   DEVELOPMENT_TEAM = <YOUR_TEAM_ID>
   SENTINEL_BUNDLE_ID_PREFIX = <YOUR_BUNDLE_ID_PREFIX>
   SENTINEL_BUNDLE_ID = <YOUR_BUNDLE_ID>
   SENTINEL_RP_HOST = <your-gate-host>.<your-tailnet>.ts.net
   ```
3. 執行 `xcodegen generate`：
   ```bash
   cd apps/ios
   xcodegen generate
   ```
   - **Entitlements 運作方式**：`Sentinel/Sentinel-Debug.entitlements` 與 `Sentinel/Sentinel.entitlements` 維持範本 `$(SENTINEL_RP_HOST)`，**不要直接改寫 `.entitlements`**。`Sentinel.xcconfig` 透過 `#include? "Local.xcconfig"` 讀取本機設定，重跑 `xcodegen generate` 不會覆蓋 `Local.xcconfig`。
   - **Debug vs Release 差異**：
     - `Sentinel-Debug.entitlements`（本指南 v1 Xcode 直裝使用）：`aps-environment = development`，`webcredentials:$(SENTINEL_RP_HOST)?mode=developer`（支援私人 tailnet Passkey）。
     - `Sentinel.entitlements`（Release）：`aps-environment = production`，`webcredentials:$(SENTINEL_RP_HOST)`（裸網域，需 Apple CDN 可抓到 AASA；私人 tailnet 無法直接通過，故 v1 直裝請使用 Debug）。

### 4.5 設定 Gate APNs 環境變數並驗證 AASA
`id: ios.configure_gate_apns` | `checkpoint: [CHECKPOINT: ios.configure_gate_apns]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

寫入 `<path-to-sentinel.env>` 並重啟 Gate：

```bash
SENTINEL_APNS_TEAM_ID="<YOUR_TEAM_ID>"
SENTINEL_APNS_KEY_ID="<YOUR_KEY_ID>"
SENTINEL_APNS_BUNDLE_ID="<YOUR_BUNDLE_ID>"
SENTINEL_APNS_KEY_PATH="<path-to-AuthKey.p8>"
# Debug 裝機設為 sandbox；Release 設為 production（預設）
SENTINEL_APNS_ENV="sandbox"
# AASA 回應使用的 Apple App ID（PR #569 提供；必須為 <TEAM_ID>.<BUNDLE_ID>）
SENTINEL_APPLE_APP_ID="<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>"
```

**在此步驟驗證 AASA**（必須在設定 `SENTINEL_APPLE_APP_ID` 並重啟 Gate 之後）：
```bash
curl -fsS "https://<your-gate-host>.<your-tailnet>.ts.net/.well-known/apple-app-site-association"
# 確認回傳 webcredentials.apps 包含 "<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>"
```

### 4.6 四方 APNs 對齊檢查表（Mandatory 4-Way Alignment）

| # | 對齊項目 | 檢查來源 | 必須完全一致的值（範例佔位符） |
|---|---|---|---|
| 1 | **`.p8` 金鑰身分** | Apple Developer Portal → Keys | Team ID = `<YOUR_TEAM_ID>`、Key ID = `<YOUR_KEY_ID>` |
| 2 | **App Bundle ID** | `apps/ios/Local.xcconfig`（`SENTINEL_BUNDLE_ID`） | `<YOUR_BUNDLE_ID>` |
| 3 | **Gate 環境變數** | `<path-to-sentinel.env>` | `SENTINEL_APNS_TEAM_ID=<YOUR_TEAM_ID>`、`SENTINEL_APNS_KEY_ID=<YOUR_KEY_ID>`、`SENTINEL_APNS_BUNDLE_ID=<YOUR_BUNDLE_ID>`、`SENTINEL_APNS_KEY_PATH=<path-to-AuthKey.p8>`、`SENTINEL_APPLE_APP_ID=<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>` |
| 4 | **APNs 環境（`SENTINEL_APNS_ENV`）** | Entitlements (`aps-environment`) vs Gate (`SENTINEL_APNS_ENV`) | Debug：`development` ↔ **`sandbox`**；Release：`production` ↔ **`production`** |

### 4.7 安裝 App 至 iPhone（Xcode 直裝）
`id: ios.install_app` | `checkpoint: [CHECKPOINT: ios.install_app]`
- **執行者**：`本人`（信任裝置與開發者模式） / `Muse`（或本人透過 Xcode 建置）
- **執行地點**：`Mac + iPhone`
- **標籤**：**`[需本人]`**

1. iPhone 開啟「設定 → 隱私權與安全性 → 開發者模式」及「設定 → 開發者 → Associated Domains Development」。
2. Xcode 開啟專案並以 **Debug** scheme 安裝至 iPhone，首次啟動允許通知與 Face ID。

- **卡點清單（Gotchas）**
  - Debug build 配到預設 `SENTINEL_APNS_ENV=production` 必噴 `BadDeviceToken`。
  - `.p8` 切勿透過聊天貼上，請用 `scp` 傳輸並確認首行為 `-----BEGIN PRIVATE KEY-----`。
- **驗證點（Verification）**
  - §4.6 四方對齊表 4 項全綠；AASA 回傳正確 `<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>`。

---

## 5. 裝置配對與推播註冊（Pairing）

`id: pair.biometric_bind` | `checkpoint: [CHECKPOINT: pair.biometric_bind]`
- **執行者**：`本人`（手機操作與生物辨識） / `Muse`（驗證 Gate 紀錄）
- **執行地點**：`手機 Sentinel App + gate 主機`
- **標籤**：**`[需本人]`**

1. 確認手機連線至同一 Tailscale tailnet。
2. 開啟 Sentinel App，輸入 `https://<your-gate-host>.<your-tailnet>.ts.net`。
3. 完成生物辨識金鑰綁定（Face ID / 指紋），確認推播狀態顯示已啟用。

- **卡點清單（Gotchas）**
  - 若出現 TLS/逾時，確認手機 Tailscale VPN 已開啟。
  - 若 iOS Passkey 綁定失敗，確認 `Associated Domains Development` 已開啟且 `SENTINEL_RP_HOST` 不含 `https://`。
- **驗證點（Verification）**
  - Gate 的 `SENTINEL_DEVICE_STORE_PATH` 檔案中已寫入裝置公鑰與 push token（FCM 或 APNs）。

---

## 6. 端對端冒煙測試（End-to-End Smoke Test）

`id: smoke.lockscreen_e2e` | `checkpoint: [CHECKPOINT: smoke.lockscreen_e2e]`
- **執行者**：`Muse`（觸發測試核准請求） / `本人`（**鎖屏**點擊與生物辨識確認）
- **執行地點**：`gate 主機 + 手機（鎖屏狀態）`
- **標籤**：**`[需本人]`**

> [!IMPORTANT]
> **必須完成鎖屏實測（Lock-Screen E2E）**，不可只測前景！

1. **鎖屏準備**：將 Sentinel App 切至背景並**鎖定螢幕**，等待 10 秒。
2. **觸發測試核准請求**：使用你配置的 `policy.toml` `[[route]]` 寫入路徑，帶入 caller key（`apk_...`，透過 `X-AP-Caller-Key` header，不可同時帶兩種 auth）與 `x-sentinel-reason` header：
   ```bash
   # 將 <your-held-route-path> 換成你在 policy.toml 設定會觸發 hold 的路由
   curl -i -X POST "https://<your-gate-host>.<your-tailnet>.ts.net/<your-held-route-path>" \
     -H "X-AP-Caller-Key: $CALLER_KEY" \
     -H "x-sentinel-reason: self-host lock-screen smoke test" \
     -H "Content-Type: application/json" \
     -d '{}'
   ```
   - 亦可搭配 repo 內建自動化測試腳本：
     ```bash
     # 離線自測（不需實機）
     python3 tests/device/push_e2e.py --self-test
     # 實機鎖屏驗證（提供 SENTINEL_TRIGGER_CMD / SENTINEL_AUDIT_CMD）
     SENTINEL_TRIGGER_CMD="<your-trigger-script>" \
       python3 tests/device/push_e2e.py --platform <android|ios> --scenario locked
     ```
3. **背景喚醒**：確認手機**鎖屏狀態**收到推播通知卡片。
4. **點擊與生物辨識**：點擊卡片 → 解鎖 → 進入待決卡片 → 完成 Face ID / 指紋核准（或拒絕）。
5. **簽章回傳驗證**：App 會透過 `POST /api/v1/decisions` 送回簽章決策，確認 Gate 收到 HTTP 200 且狀態更新。

- **卡點清單（Gotchas）**
  - 前景正常但鎖屏無通知：Android 檢查電池最佳化；iOS 檢查專注模式（Focus Mode）與 `UIBackgroundModes: remote-notification`。
- **驗證點（Verification）**
  - Gate 日誌顯示收到有效簽章決策（HTTP 200），且所選平台皆已完成至少一次鎖屏 E2E。

---

## 7. 常見問題排除（Troubleshooting FAQ）

`id: faq.reference` | `checkpoint: [CHECKPOINT: faq.reference]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機 / 建置主機`

| 錯誤現象 / 訊息 | 常見原因 | 排除方式 |
|---|---|---|
| APNs `BadDeviceToken` | Debug build（`development`）對到預設 `SENTINEL_APNS_ENV=production`；或 token 過期 | 核對 §4.6 四方對齊表；Debug 設 `SENTINEL_APNS_ENV=sandbox` 並重啟 Gate。 |
| APNs `DeviceTokenNotForTopic` | `SENTINEL_APNS_BUNDLE_ID` 與 `Local.xcconfig` 的 `SENTINEL_BUNDLE_ID` 不符 | 兩處統一（區分大小寫）並重啟 Gate。 |
| Android `google-services.json` 缺失或不符 | 放錯路徑，或 `package_name` 與 `-Psentinel.applicationId` 不符 | 放到 `apps/android/app/google-services.json` 並核對套件名稱。 |
| Gate `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` 無效 | 路徑錯誤、權限不足或 JSON 缺 `project_id` | 設 `chmod 600`、確認可讀，必要時設 `SENTINEL_FCM_PROJECT_ID`。 |
| iOS Passkey / AASA 失敗 | 缺 `?mode=developer`、`SENTINEL_RP_HOST` 誤含 `https://`，或 `SENTINEL_APPLE_APP_ID` 錯誤 | 確認 Debug entitlements 與 iPhone 開發者設定，並於 §4.5 重驗 AASA。 |
| Gate 啟動失敗（missing allowlist） | 未設定 `SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS` | 補上允許清單環境變數並重啟 Gate。 |

- **卡點清單（Gotchas）**
  - 修改 `<path-to-sentinel.env>` 後必須重啟 Gate 才會生效。
- **驗證點（Verification）**
  - 排除後重跑 §6 鎖屏 E2E 並通過。

---

## 8. 維護、失敗模式與撤除（Maintenance & Teardown）

`id: maint.overview` | `checkpoint: [CHECKPOINT: maint.overview]`
- **執行者**：`Muse`（升級與檢查） / `本人`（續約、換機、撤銷憑證）
- **執行地點**：`gate 主機 / 瀏覽器 / 手機`

### 8.1 憑證到期與輪替（`maint.apple_renewal`、`maint.rotate_apns_p8`、`maint.rotate_fcm_sa`）
- **`maint.apple_renewal`**：Apple Developer Program 每年到期前續約，避免 Push Notifications 與 Associated Domains 停用。
- **`maint.rotate_apns_p8`**：建立新 `.p8` → 更新 `<path-to-sentinel.env>` → 重啟 Gate 並通過 §6 鎖屏 E2E → **確認成功後再 Revoke 舊金鑰**。
- **`maint.rotate_fcm_sa`**：建立新 Firebase Service Account JSON → 替換檔案（`chmod 600`）→ 重啟 Gate 並通過 §6 → 刪除舊金鑰。

### 8.2 更換手機與解除配對（`maint.replace_device`）
1. 呼叫 `DELETE /api/v1/devices/{device_id}` 撤銷舊裝置（或於舊手機解除配對）。
2. 在新手機重跑 §5（配對）與 §6（鎖屏 E2E）。

### 8.3 版本釘選與升級路徑（`maint.upgrade_pinned_version`）
1. 記錄新舊 commit SHA / tag，保留前版 `auth-proxy` binary 與 App 安裝包作為回滾備份。
2. Gate 端切換版本 → `cargo build --release -p ap-proxy` → 核對 Release Notes 新增環境變數 → 重啟服務。
3. App 端同步切換並重建安裝 → 重跑 §6 鎖屏 E2E 驗證。

### 8.4 失敗模式總表（Failure Mode Table）

| Failure ID | 失敗模式 | 偵測方式 | 復原方式 |
|---|---|---|---|
| `fm.tailnet_tls` | Tailnet / HTTPS 轉發失效 | `curl .../healthz` TLS 失敗 | 檢查 `tailscale status` 與 `tailscale serve status` |
| `fm.allowlist_stale` | 靜態允許清單未重啟生效 | Gate 拒絕連線（403） | 更新 env 檔並重啟 Gate |
| `fm.apns_key_lost` | `.p8` 遺失或外洩 | Apple 端撤銷 / Gate 載入失敗 | 走 `maint.rotate_apns_p8` |
| `fm.fcm_sa_invalid` | Firebase Service Account 失效 | Gate FCM 錯誤日誌 | 走 `maint.rotate_fcm_sa` |
| `fm.token_expired` | Push token 過期 / 重裝 App | APNs `BadDeviceToken` | 走 `maint.replace_device` 重新配對 |
| `fm.aasa_mismatch` | Passkey / AASA 驗證失敗 | iOS 綁定失敗或 AASA 欄位不符 | 核對 `SENTINEL_APPLE_APP_ID` 與 `SENTINEL_RP_HOST` |

### 8.5 完全撤除（`maint.teardown`）
停止 Gate 服務、`tailscale serve` 移除轉發、刪除本機憑證與 device store、撤銷 `.p8` 金鑰或刪除 Firebase 專案。

- **卡點清單（Gotchas）**
  - 輪替 `.p8` 時切勿先撤銷舊金鑰再切換 Gate。
- **驗證點（Verification）**
  - 輪替或升級後重跑 §6 鎖屏 E2E 並通過。
