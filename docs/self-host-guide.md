# Sentinel 自架指南（Self-Hosting Guide）

> [!NOTE]
> 本文件專為**使用者的 Muse agent** 設計，用於引導本人從零完成 Sentinel 自架、App 建置、配對與鎖屏端對端（E2E）驗證。
> - **語言原則**：操作說明使用繁體中文，所有環境變數、檔案路徑、指令與 Apple/Google/Sentinel 識別字保留英文原名。
> - **可續跑機制（Resumable Progress）**：每個步驟都有唯一 `ID`（與 [`docs/self-host-checklist.json`](./self-host-checklist.json) 完全對齊）與完成狀態標記（`[CHECKPOINT: <id>]`）。若執行中斷，Muse 可從最後一個未完成的 `id` 繼續，無需重跑已完成步驟。
> - **零中繼承諾**：所有核准請求、推播註冊、生物辨識簽章與決策回傳皆**直接在使用者自己的 Gate 與手機之間進行**，不經過任何 OpenAB 官方中繼伺服器。

---

## 0. 架構與路線選擇（Architecture & Security Promise）

`id: arch.overview` | `checkpoint: [CHECKPOINT: arch.overview]`
- **執行者**：`Muse（閱讀與規劃）` / `本人（選擇路線）`
- **執行地點**：對話視窗

### 無中繼（No-Relay）安全承諾
Sentinel 採用完全自架模式：
- **Gate（`ap-proxy` / `sentinel-gate-core`）**：跑在使用者自己的主機上，透過 tailnet HTTPS 供手機連線。
- **Push Channel（FCM / APNs）**：推播憑證（Firebase Service Account JSON 或 Apple `.p8` key）**只存放在使用者自己的 Gate 主機**，只傳送喚醒通知卡片，**不經手私鑰簽章**。
- **簽章與核准**：決策簽章私鑰只存在手機硬體安全區（Secure Enclave / Android Keystore），每次核准/拒絕都必須經過本機生物辨識（Face ID / 指紋）。

```mermaid
flowchart LR
    Agent["AI Agent"] -->|"請求核准"| Gate["使用者自架 Gate (tailnet HTTPS)"]
    Gate -->|"直接以使用者憑證發送"| Push["FCM (Android) / APNs (iOS)"]
    Push -->|"喚醒通知卡片"| Phone["使用者手機 Sentinel App"]
    Phone -->|"生物辨識簽章直連回傳"| Gate
```

### 前置決策表（Pre-flight Decision Table・執行前必須決定）

在啟動任何安裝步驟前，Muse 必須先與本人確認以下決策並記錄於 `self-host-checklist.json` 的 `decisions` 欄位：

| 決策項目 | 選項 | 建議預設 | 對後續步驟的影響 |
|---|---|---|---|
| **目標平台（`platform`）** | `android` / `ios` / `both` | `android`（最低門檻）或 `both` | 決定要執行 §3、§4 或兩者；iOS 路線與 Android 享有同級完整檢查點與 `[需本人]` 關卡 |
| **Gate 執行位置（`gate_host`）** | 本機常駐主機（Linux / macOS）/ 私有 VM | 常駐 Linux VM（已加入 tailnet） | 決定 `SENTINEL_*` 服務管理方式（systemd / launchd）與憑證存放位置 |
| **端點暴露方式（`exposure_mode`）** | Tailnet 私有 HTTPS（`tailscale serve`）/ 公開 HTTPS 反向代理 | **Tailnet 私有 HTTPS**（最小攻擊面） | Tailnet 私有模式在 iOS Passkey 需使用 `?mode=developer`；公開 HTTPS 需自行確保 TLS 與嚴格允許清單 |
| **信任邊界（`trust_boundary`）** | 單一本人身分（`SENTINEL_APNS_REQUIRE_USERS`）/ 裝置標籤（`SENTINEL_APNS_REQUIRE_TAGS`） | 單一本人身分 | 決定 Gate 啟動時的靜態允許清單與 `SENTINEL_APNS_PUBLISH_IDENTITY` |
| **版本釘選策略（`version_pin`）** | 釘選 Git release tag / commit SHA | 釘選 release tag（避免漂移） | Gate 與手機 App 建議同步釘選同一版本，升級時走 §8.3 升級路徑 |

### 機密處理規則（Secret Handling Rules）

所有自架機密皆適用以下規則：
- **禁止提交到 Git**：`google-services.json`、`apps/ios/Local.xcconfig`、`AuthKey_<YOUR_KEY_ID>.p8`、Firebase Service Account JSON、device store 檔案一律不得進入版本控制。
- **最小權限**：Gate 主機上的 `.p8` 與 Service Account JSON 必須設定 `chmod 600`，且僅供執行 Gate 的使用者讀取。
- **禁止透過不安全通道貼上私鑰**：切勿將 `.p8` 或 JSON 私鑰內容直接貼入聊天視窗、PR、Issue 或公開文件；改用 `scp` / 加密檔案傳輸或密碼管理器交付。
- **日誌脫敏**：回報問題或檢查狀態時，只貼 Key ID / Team ID 佔位符或錯誤碼，不貼 token、私鑰、真實 tailnet 名稱或 IP。

### 路線比較：Android 優先 vs iOS 進階

| 項目 | Android 路線（建議首選・最低門檻） | iOS 進階路線（需要 Mac） |
|---|---|---|
| 開發者年費 | **免費**（Firebase Spark 方案） | **USD $99 / 年**（Apple Developer Program） |
| 建置主機需求 | Linux / macOS / Windows 皆可 | **必須有 macOS + Xcode 16+** |
| 推播憑證 | Firebase 專案 + `google-services.json` + Service Account JSON | App ID + APNs `.p8` key（**僅能下載一次**） |
| 實機安裝 | ADB 側載 APK | Xcode 直接簽章安裝（或 TestFlight） |
| Tailnet Passkey | Android Credential Manager | Associated Domains（私人 tailnet 需 `?mode=developer`） |

### `[需本人]` 動作總覽（預估時間與費用）

| Step ID | 動作說明 | 執行地點 | 預估時間 | 費用 | 不可逆？ |
|---|---|---|---|---|---|
| `arch.choose_route` | 決定先走 Android、iOS，或雙平台 | 對話視窗 | 1 分鐘 | 免費 | 否 |
| `pre.tailnet_account` | 確認 Tailscale 帳號與 tailnet HTTPS 可用 | 瀏覽器 / Tailscale Admin | 5 分鐘 | 免費方案可 | 否 |
| `android.firebase_project` | 建立 Firebase 專案並啟用 Cloud Messaging | 瀏覽器（Firebase Console） | 10 分鐘 | 免費（Spark） | 否 |
| `android.service_account` | 下載 Firebase Service Account JSON 並安全交付 Gate 主機 | 瀏覽器 + 安全傳輸 | 5 分鐘 | 免費 | 否（可重新產生） |
| `android.install_apk` | 在 Android 手機允許安裝並確認通知權限 | Android 手機 | 5 分鐘 | 免費 | 否 |
| `ios.apple_dev_enroll` | 註冊 / 確認 Apple Developer Program 付費會員 | 瀏覽器（Apple Developer） | 15 分鐘～24h 審核 | **USD $99 / 年** | 是（年費） |
| `ios.app_id_create` | 建立 App ID 並勾選 Push Notifications + Associated Domains | 瀏覽器（Apple Developer Portal） | 5 分鐘 | 含於年費 | 否 |
| `ios.apns_p8_create` | 建立 APNs `.p8` 金鑰並**立即備份保存** | 瀏覽器（Apple Developer Portal） | 5 分鐘 | 含於年費 | **是（`.p8` 僅能下載一次）** |
| `ios.install_app` | 透過 Xcode 信任開發者憑證並安裝至 iPhone | Mac + iPhone | 10 分鐘 | 免費 | 否 |
| `pair.biometric_bind` | 在手機 App 輸入 Gate URL、完成配對與生物辨識綁定 | 手機 Sentinel App | 3 分鐘 | 免費 | 否 |
| `smoke.lockscreen_e2e` | 鎖屏實測：點擊通知卡片 → 生物辨識核准/拒絕 | 手機 Sentinel App（鎖屏狀態） | 5 分鐘 | 免費 | 否 |

- **卡點清單（Gotchas）**
  - 本人若沒有 Mac 且沒有付費 Apple Developer 帳號，**請直接先走 Android 路線**，不要在 iOS 路線卡關。
  - 若使用 iOS 免費個人帳號（Personal Team），無法啟用 APNs Push Notifications 與 Associated Domains。
- **驗證點（Verification）**
  - 已在 `self-host-checklist.json` 記錄所選路線（`android` / `ios` / `both`）。

---

## 1. 事前檢查與先決條件（Preflight Check & Prerequisites）

### 1.1 Preflight 自動檢查
`id: pre.check_tools` | `checkpoint: [CHECKPOINT: pre.check_tools]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`（與建置主機）

在正式開始前，Muse 必須先確認工具版本、環境與帳號狀態，避免做到一半才發現缺工具：

```bash
# Shared (Gate 主機)
git --version
tailscale status
python3 --version
curl --version

# Android 路線（建置主機）
java -version           # 需 JDK 17
ls -la apps/android/gradle.properties.example

# iOS 路線（僅 macOS 建置主機）
xcodebuild -version     # 需 Xcode 16+
xcodegen --version      # 需 XcodeGen
ls -la apps/ios/Local.xcconfig.example
```

> [!TIP]
> 範本檔 `apps/ios/Local.xcconfig.example` 與 `apps/android/gradle.properties.example` 由前置 PR 1–3 提供。若目前工作目錄尚未包含這兩個檔案，請先 `git pull` 或確認分支是否已合入最新 `main`。

### 1.2 帳號與裝置清單（`id: pre.tailnet_account`）
`checkpoint: [CHECKPOINT: pre.tailnet_account]`
- **執行者**：`本人`（確認帳號與裝置）
- **執行地點**：`瀏覽器 / 手機 / 建置主機`
- **標籤**：**`[需本人]`**

- **共用需求**
  - [ ] 一個可運作的 Tailscale tailnet，且已啟用 MagicDNS 與 HTTPS 憑證。
  - [ ] 一台持續開機的 Gate 主機（Linux 或 macOS），已加入 tailnet。
  - [ ] 你的 tailnet 身分（例如 `<your-user>@<your-domain>` 或 tailnet tag `tag:<your-tag>`）。
- **Android 路線額外需求**
  - [ ] Google 帳號（可登入 Firebase Console）。
  - [ ] Android 8.0+（`minSdk = 26`）實機 + USB 傳輸線（已開啟「開發者選項 → USB 偵錯」）。
  - [ ] 建置主機已安裝 JDK 17 與 Android SDK（`compileSdk = 36`）。
- **iOS 路線額外需求**
  - [ ] Apple Developer Program 付費會員（Team ID 格式如 `<YOUR_TEAM_ID>`）。
  - [ ] macOS 建置主機（Xcode 16+、XcodeGen）。
  - [ ] iOS 17.0+ 實機（與 Mac 信任配對，並開啟「開發者模式」）。

- **卡點清單（Gotchas）**
  - Tailnet HTTPS 若未在 Tailscale Admin Console 開啟，後續手機 App 將無法與 Gate 建立 TLS 連線。
  - `openab-sentinel` 預設不會提交真實憑證到 Git；確認 `.gitignore` 已排除 `google-services.json`、`Local.xcconfig`、`*.p8` 與 service account JSON。
- **驗證點（Verification）**
  - Gate 主機執行 `tailscale status` 可見正常連線。
  - 所有路線所需工具版本符合最低要求。

---

## 2. Gate 設定與靜態允許清單（Gate Setup & Static Allowlist）

### 2.1 設定允許清單與監聽位址
`id: gate.configure_allowlist` | `checkpoint: [CHECKPOINT: gate.configure_allowlist]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

Gate 透過環境變數控制推播與核准監聽器的允許清單，**必須至少設定其一，否則啟動時會拒絕啟動（fail-closed）**：

- `SENTINEL_APNS_LISTEN`：監聽位址，例如 `127.0.0.1:8443`（由 tailscale serve 轉發 HTTPS）。
- `SENTINEL_APNS_REQUIRE_USERS`：逗號分隔的允許使用者 tailnet 身分（例如 `<your-user>@<your-domain>`）。
- `SENTINEL_APNS_REQUIRE_TAGS`：逗號分隔的允許裝置標籤（例如 `tag:<your-tag>`）。
- 若使用 `policy.toml` 的 `[direct_bind]` 區塊，請確認其與 `SENTINEL_APNS_REQUIRE_TAGS` 沒有非預期的重疊；若設定靜態環境變數，**每次變更允許清單後都必須重啟 Gate**（啟動日誌會提醒 `static allowlist snapshot`）。
- 建議同時設定 `SENTINEL_APNS_PUBLISH_IDENTITY`（明確指定發佈身分）以通過正式環境的 scoped identity 檢查。

### 2.2 設定 Tailnet HTTPS 入口
`id: gate.configure_https` | `checkpoint: [CHECKPOINT: gate.configure_https]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

使用 Tailscale Serve 將本機 Gate 埠以 HTTPS 暴露在你的私人 tailnet：

```bash
# 以實際監聽埠取代 <GATE_PORT>
tailscale serve --bg https / http://127.0.0.1:<GATE_PORT>
tailscale serve status
```

記下你的 Gate 對外 HTTPS URL，格式如下（請勿寫入公開 repo）：
`https://<your-gate-host>.<your-tailnet>.ts.net`

- **卡點清單（Gotchas）**
  - `SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS` 是**啟動時靜態快照**，改完環境變數忘記重啟 Gate 是最常見的 403 原因。
  - 若 `[direct_bind].require_tag_nodes` 已啟用，APNs listener **不會**自動繼承它；你必須顯式設定 `SENTINEL_APNS_REQUIRE_USERS` 或 `SENTINEL_APNS_REQUIRE_TAGS`。
  - 確認手機也登入在同一個 tailnet，否則無法解析 `https://<your-gate-host>.<your-tailnet>.ts.net`。
- **驗證點（Verification）**
  - 從 Gate 主機與手機瀏覽器（或 `curl`）存取：
    ```bash
    curl -fsS "https://<your-gate-host>.<your-tailnet>.ts.net/.well-known/apple-app-site-association"
    ```
  - 確認回應為 HTTPS 200 且內容包含 JSON（`webcredentials.apps`）。

---

## 3. Android 路線（FCM・建議首選）

> 若你只使用 iOS，可跳過本節並將 `android.*` 標記為 `skipped`。

### 3.1 建立 Firebase 專案與 Android App
`id: android.firebase_project` | `checkpoint: [CHECKPOINT: android.firebase_project]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Firebase Console）`
- **標籤**：**`[需本人]`**

1. 前往 Firebase Console 建立新專案（免費 Spark 方案即可）。
2. 新增 Android App，填寫你自訂的唯一套件名稱（例如 `com.<your-org>.sentinel`），這個值**必須**與後續建置參數 `-Psentinel.applicationId` 完全一致。
3. 確認 Firebase Cloud Messaging（FCM HTTP v1 API）已啟用。
4. 下載 `google-services.json`，放置於建置主機的 `apps/android/app/google-services.json`。

### 3.2 建立 Firebase Service Account 金鑰
`id: android.service_account` | `checkpoint: [CHECKPOINT: android.service_account]`
- **執行者**：`本人`（產生與安全傳輸） / `Muse`（設定環境變數）
- **執行地點**：`瀏覽器（Firebase Console）` → `gate 主機`
- **標籤**：**`[需本人]`**

1. 在 Firebase Console → Project Settings → Service accounts，點擊 **Generate new private key**。
2. 將下載的 JSON 安全傳輸到 Gate 主機的受保護目錄（權限設為 `600`，切勿放入 Git repo）。
3. 在 Gate 主機設定環境變數：
   ```bash
   export SENTINEL_FCM_SERVICE_ACCOUNT_PATH="<path-to-service-account.json>"
   # 選填：若未設定會自動從 JSON 內的 project_id 讀取
   export SENTINEL_FCM_PROJECT_ID="<YOUR_FIREBASE_PROJECT_ID>"
   ```

### 3.3 設定 `gradle.properties` 與建置安裝 APK
`id: android.build_app` | `checkpoint: [CHECKPOINT: android.build_app]`
- **執行者**：`Muse`
- **執行地點**：`建置主機`

1. 複製範本檔 `apps/android/gradle.properties.example` 為 `apps/android/gradle.properties`（或直接透過命令列 `-Psentinel.applicationId` 傳入）。
2. 將 `sentinel.applicationId` 設為你在 Firebase 註冊的相同套件名稱：
   ```bash
   cd apps/android
   ./gradlew assembleDebug -Psentinel.applicationId=<YOUR_ANDROID_APPLICATION_ID>
   ```
3. 透過 ADB 安裝到已連接的 Android 實機：
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```

### 3.4 手機端確認權限
`id: android.install_apk` | `checkpoint: [CHECKPOINT: android.install_apk]`
- **執行者**：`本人`
- **執行地點**：`Android 手機`
- **標籤**：**`[需本人]`**

- 在手機開啟安裝好的 Sentinel App，**允許通知權限（POST_NOTIFICATIONS）**。
- 若系統詢問是否允許背景電池最佳化例外，建議允許以確保鎖屏推播即時到達。

- **卡點清單（Gotchas）**
  - `google-services.json` 內的 `package_name` 若與 `-Psentinel.applicationId` 不一致，Gradle 建置會失敗或執行期收不到 FCM token。
  - 若 `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` 留空或無效，Gate 會靜默停用 FCM dispatcher，不會報錯但 Android 不會收到任何推播。
  - Android 13+ 預設關閉通知權限，若未手動允許，App 會顯示已註冊但完全不會跳出通知卡片。
- **驗證點（Verification）**
  - `ls -la apps/android/app/google-services.json` 確認檔案存在且 `package_name` 正確。
  - `adb shell pm list packages | grep <YOUR_ANDROID_APPLICATION_ID>` 確認已安裝。
  - Gate 啟動日誌顯示 FCM dispatcher 已啟用（無 disabled 提示）。

---

## 4. iOS 進階路線（APNs・需要 Mac 與付費帳號）

> 若你只使用 Android，可跳過本節並將 `ios.*` 標記為 `skipped`。

### 4.1 確認 Apple Developer Program 會員
`id: ios.apple_dev_enroll` | `checkpoint: [CHECKPOINT: ios.apple_dev_enroll]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer）`
- **標籤**：**`[需本人]`**（年費 **USD $99 / 年**）

確認帳號已開通付費 Apple Developer Program，並記下 10 碼 Team ID（格式 `<YOUR_TEAM_ID>`）。

### 4.2 建立 App ID 與啟用 Capabilities
`id: ios.app_id_create` | `checkpoint: [CHECKPOINT: ios.app_id_create]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer Portal）`
- **標籤**：**`[需本人]`**

1. 在 Certificates, Identifiers & Profiles → Identifiers 新增一個 Explicit App ID。
2. Bundle ID 填寫唯一名稱（格式 `<YOUR_BUNDLE_ID>`，例如 `com.<your-org>.sentinel`）。
3. **務必同時勾選**：
   - `Push Notifications`
   - `Associated Domains`（Passkey / WebAuthn 使用）

### 4.3 建立 APNs `.p8` 金鑰（不可逆步驟）
`id: ios.apns_p8_create` | `checkpoint: [CHECKPOINT: ios.apns_p8_create]`
- **執行者**：`本人`
- **執行地點**：`瀏覽器（Apple Developer Portal）`
- **標籤**：**`[需本人]`**

> [!CAUTION]
> **強制確認關卡（Irreversible Step Confirmation Gate）**
> Apple APNs `.p8` 私鑰（`AuthKey_<YOUR_KEY_ID>.p8`）**一生只能下載一次**！關閉網頁後無法再次下載，遺失只能撤銷（Revoke）並重建新金鑰，這會導致舊 Gate 推播立即中斷。
> - **繼續下一步前，本人必須明確確認**：「我已將 `.p8` 檔案與 Key ID `<YOUR_KEY_ID>` 備份到密碼管理器 / 離線安全位置，並已安全傳輸至 Gate 主機。」

1. 在 Keys 頁面點擊 `+` 新增金鑰，勾選 **Apple Push Notifications service (APNs)**。
2. 記下 **Key ID（`<YOUR_KEY_ID>`）** 與 **Team ID（`<YOUR_TEAM_ID>`）**。
3. 下載 `AuthKey_<YOUR_KEY_ID>.p8`，立即備份，並傳輸到 Gate 主機（權限設為 `600`）。

### 4.4 設定 `Local.xcconfig` 與產生 Xcode 專案
`id: ios.configure_xcconfig` | `checkpoint: [CHECKPOINT: ios.configure_xcconfig]`
- **執行者**：`Muse`
- **執行地點**：`macOS 建置主機`

1. 複製範本檔 `apps/ios/Local.xcconfig.example` 為 `apps/ios/Local.xcconfig`（已列入 `.gitignore`）。
2. 填入你的值：
   - `DEVELOPMENT_TEAM = <YOUR_TEAM_ID>`
   - `PRODUCT_BUNDLE_IDENTIFIER = <YOUR_BUNDLE_ID>`
3. 重新產生 Xcode 專案：
   ```bash
   cd apps/ios
   xcodegen generate
   ```
4. **確認 Debug vs Release `aps-environment` 與 Associated Domains**：
   - `Sentinel/Sentinel-Debug.entitlements`（Xcode 直接執行）：
     - `aps-environment` = **`development`**
     - `com.apple.developer.associated-domains` = `webcredentials:<your-gate-host>.<your-tailnet>.ts.net?mode=developer`
   - `Sentinel/Sentinel.entitlements`（Release / TestFlight）：
     - `aps-environment` = **`production`**
     - `com.apple.developer.associated-domains` = `webcredentials:<your-gate-host>.<your-tailnet>.ts.net`（若仍為私人 tailnet 且無公開 AASA，實機測試仍需 `?mode=developer`）

### 4.5 設定 Gate APNs 環境變數
`id: ios.configure_gate_apns` | `checkpoint: [CHECKPOINT: ios.configure_gate_apns]`
- **執行者**：`Muse`
- **執行地點**：`gate 主機`

```bash
export SENTINEL_APNS_TEAM_ID="<YOUR_TEAM_ID>"
export SENTINEL_APNS_KEY_ID="<YOUR_KEY_ID>"
export SENTINEL_APNS_BUNDLE_ID="<YOUR_BUNDLE_ID>"
export SENTINEL_APNS_KEY_PATH="<path-to-AuthKey.p8>"
# Debug 裝機設為 sandbox；Release/TestFlight 設為 production（預設）
export SENTINEL_APNS_ENV="sandbox"
# AASA 回應使用的 Apple App ID（必須為 <TEAM_ID>.<BUNDLE_ID>）
export SENTINEL_APPLE_APP_ID="<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>"
```

### 4.6 四方 APNs 對齊檢查表（Mandatory 4-Way Alignment）

任何一欄不一致，都會導致 `BadDeviceToken`、`DeviceTokenNotForTopic` 或推播完全無聲。**重啟 Gate 前必須逐欄核對**：

| # | 對齊項目 | 檢查來源 | 必須完全一致的值（範例佔位符） |
|---|---|---|---|
| 1 | **`.p8` 金鑰身分** | Apple Developer Portal Keys 頁面 | Team ID = `<YOUR_TEAM_ID>`、Key ID = `<YOUR_KEY_ID>` |
| 2 | **App Bundle ID** | `apps/ios/Local.xcconfig` / Xcode Signing & Capabilities | `<YOUR_BUNDLE_ID>`（與 App ID 相同） |
| 3 | **Gate 環境變數** | Gate 主機 `.env` / systemd / launchd 設定 | `SENTINEL_APNS_TEAM_ID=<YOUR_TEAM_ID>`、`SENTINEL_APNS_KEY_ID=<YOUR_KEY_ID>`、`SENTINEL_APNS_BUNDLE_ID=<YOUR_BUNDLE_ID>`、`SENTINEL_APNS_KEY_PATH=<path-to-AuthKey.p8>`、`SENTINEL_APPLE_APP_ID=<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>` |
| 4 | **APNs 環境** | Xcode Entitlements (`aps-environment`) vs Gate (`SENTINEL_APNS_ENV`) | Debug：`development` ↔ **`sandbox`**；Release/TestFlight：`production` ↔ **`production`** |

### 4.7 安裝 App 至 iPhone
`id: ios.install_app` | `checkpoint: [CHECKPOINT: ios.install_app]`
- **執行者**：`本人`（插線信任 / 開發者模式） / `Muse`（或本人透過 Xcode 建置安裝）
- **執行地點**：`macOS 建置主機 + iPhone`
- **標籤**：**`[需本人]`**

1. 在 iPhone 開啟「設定 → 隱私權與安全性 → 開發者模式」。
2. 若使用 `?mode=developer` 測試私人 tailnet Passkey，額外開啟「設定 → 開發者 → Associated Domains Development」。
3. 透過 Xcode 選擇你的 iPhone 進行建置與安裝，首次啟動時**允許通知權限**與 **Face ID**。

- **卡點清單（Gotchas）**
  - 最常見錯誤：Xcode 裝的是 Debug build（`aps-environment=development`），但 Gate 忘了設 `SENTINEL_APNS_ENV=sandbox`（預設是 `production`）→ 一定會噴 `BadDeviceToken`。
  - `.p8` 檔案若透過聊天工具轉貼可能損壞換行，建議用 `scp` 傳輸並確認首尾為 `-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----`。
- **驗證點（Verification）**
  - 上方四方對齊檢查表 4 項全部打勾。
  - `curl -fsS "https://<your-gate-host>.<your-tailnet>.ts.net/.well-known/apple-app-site-association"` 回傳的 `webcredentials.apps` 包含 `<YOUR_TEAM_ID>.<YOUR_BUNDLE_ID>`。

---

## 5. 裝置配對與推播註冊（Pairing）

`id: pair.biometric_bind` | `checkpoint: [CHECKPOINT: pair.biometric_bind]`
- **執行者**：`本人`（手機操作與生物辨識） / `Muse`（檢查 Gate 註冊狀態）
- **執行地點**：`手機 Sentinel App + gate 主機`
- **標籤**：**`[需本人]`**

1. 確認手機已連線至同一個 Tailscale tailnet。
2. 開啟 Sentinel App，輸入你的自架 Gate URL：
   `https://<your-gate-host>.<your-tailnet>.ts.net`
3. 依照畫面完成 **生物辨識金鑰綁定（Face ID / 指紋）**。
4. 確認 App 顯示已連線且推播通知已啟用。

- **卡點清單（Gotchas）**
  - 若配對時出現 TLS 或連線逾時，先確認手機 Tailscale VPN 已開啟且可 ping 通 `<your-gate-host>.<your-tailnet>.ts.net`。
  - 若使用 iOS Debug build 且 Passkey 失敗，確認 iPhone 已開啟 `Associated Domains Development` 且 AASA 的 `apple_app_id` 正確。
- **驗證點（Verification）**
  - 在 Gate 主機檢查裝置儲存檔（`SENTINEL_DEVICE_STORE_PATH`）或 Gate 日誌，確認：
    - 裝置已註冊且帶有生物辨識公鑰。
    - 推播 token（FCM registration token 或 APNs device token）已成功寫入。

---

## 6. 端對端冒煙測試（End-to-End Smoke Test）

`id: smoke.lockscreen_e2e` | `checkpoint: [CHECKPOINT: smoke.lockscreen_e2e]`
- **執行者**：`Muse`（觸發測試核准請求） / `本人`（**鎖屏**點擊與生物辨識確認）
- **執行地點**：`gate 主機 + 手機（鎖屏狀態）`
- **標籤**：**`[需本人]`**

> [!IMPORTANT]
> **必須完成鎖屏實測（Lock-Screen E2E）**，不可只測試 App 開在前景的狀況！只有鎖屏能證明推播喚醒、背景通道與生物辨識簽章回傳全部正常。

請依序驗證以下 5 個步驟：
1. **鎖屏準備**：將手機 App 切到背景並**鎖定螢幕**（等待 10 秒確保進入背景狀態）。
2. **觸發請求**：由 Muse 在 Gate 端觸發一筆測試核准請求（透過你的受保護端點或測試指令）。
3. **背景喚醒**：確認手機**在鎖屏狀態收到推播通知卡片**（含風險等級標示）。
4. **點擊與生物辨識**：點擊通知卡片 → 解鎖手機 → App 直接跳轉至該筆待決卡片 → 完成 **Face ID / 指紋** 核准（或拒絕）。
5. **簽章回傳驗證**：Gate 確認收到**有效簽章的決策**，狀態由 Pending 轉為 Approved/Rejected。

- **卡點清單（Gotchas）**
  - 若前景收得到但鎖屏收不到：
    - Android：檢查電池最佳化是否把 Sentinel 凍結、通知頻道是否被設為靜音。
    - iOS：確認 `UIBackgroundModes` 包含 `remote-notification` 且沒有開啟會擋掉 Sentinel 的專注模式（Focus Mode）。
  - 若通知點進去顯示「找不到請求」，檢查請求是否已逾時過期。
- **驗證點（Verification）**
  - Gate 日誌顯示該筆請求收到簽章有效的決策（HTTP 200），且測試決策狀態正確更新。
  - 若雙平台皆部署，Android 與 iOS 各完成一次鎖屏 E2E。

---

## 7. 常見問題排除（Troubleshooting FAQ）

`id: faq.reference` | `checkpoint: [CHECKPOINT: faq.reference]`
- **執行者**：`Muse`（診斷與對照）
- **執行地點**：`gate 主機 / 建置主機`

| 錯誤現象 / 訊息 | 常見原因 | 排除方式 |
|---|---|---|
| APNs `BadDeviceToken` | Debug build（`development`）對到 Gate 預設 `SENTINEL_APNS_ENV=production`；或 token 已過期 | 核對 §4.6 四方對齊表。Debug 裝機設 `SENTINEL_APNS_ENV=sandbox`；重裝 App 後重新註冊 token。 |
| APNs `DeviceTokenNotForTopic` | Gate 的 `SENTINEL_APNS_BUNDLE_ID` 與 App 實際的 `PRODUCT_BUNDLE_IDENTIFIER` 不一致 | 確認 `Local.xcconfig` 與 Gate 環境變數完全相同（區分大小寫）。 |
| Android 建置失敗或收不到 FCM token（`google-services.json`） | 檔案缺失、放錯目錄，或檔案內 `package_name` 與 `-Psentinel.applicationId` 不一致 | 確認位於 `apps/android/app/google-services.json` 且 `package_name` 與建置參數相同。 |
| Android `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` 載入失敗 | 路徑錯誤、權限不足或 JSON 缺少 `project_id` | 確認檔案可讀、權限為 `600`，必要時明確指定 `SENTINEL_FCM_PROJECT_ID`。 |
| iOS Passkey / Associated Domains 失敗（`?mode=developer` / AASA） | Apple CDN 無法抓取私人 tailnet 的 `apple-app-site-association`，或 `apple_app_id` 不符合 `<TEAM_ID>.<BUNDLE_ID>` | Debug 確認 entitlements 含 `?mode=developer`、iPhone 已開啟 `Associated Domains Development`，並用 `curl` 驗證 `/.well-known/apple-app-site-association` 回傳正確 `SENTINEL_APPLE_APP_ID`。 |
| Gate 啟動報錯 `APNs listener requires SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS` | 未設定靜態允許清單（fail-closed 防護） | 補上 `SENTINEL_APNS_REQUIRE_USERS` 或 `SENTINEL_APNS_REQUIRE_TAGS` 後重啟 Gate。 |

- **卡點清單（Gotchas）**
  - 每次修改 Gate 環境變數後都必須**重啟 Gate 服務**才能生效。
- **驗證點（Verification）**
  - 排除後重跑 §6 鎖屏 E2E 並通過。

---

## 8. 維護與撤除（Maintenance & Teardown）

`id: maint.overview` | `checkpoint: [CHECKPOINT: maint.overview]`
- **執行者**：`Muse`（升級與狀態檢查） / `本人`（續約、撤銷憑證、換機確認）
- **執行地點**：`gate 主機 / 瀏覽器 / 手機`

### 8.1 憑證到期與輪替
- **Apple Developer Program 年費**：每年續約（若過期，Push Notifications 與 Associated Domains 會停用，需在到期前續約）。
- **APNs `.p8` 金鑰**：本身不會過期；若疑似外洩，在 Apple Developer Portal 建立新金鑰、更新 Gate `SENTINEL_APNS_KEY_ID` / `SENTINEL_APNS_KEY_PATH` 並完成鎖屏 E2E 後，再撤銷（Revoke）舊金鑰。
- **Firebase Service Account JSON**：可定期於 Firebase Console 建立新金鑰、替換 Gate 上的檔案並重啟，再刪除舊金鑰。

### 8.2 更換手機與解除配對（Unpairing）
1. 在舊手機 Sentinel App 解除配對（或直接移除 App）。
2. 在 Gate 主機移除舊裝置紀錄（清除對應 device entry 與舊 push token），避免持續推送至失效裝置。
3. 在新手機重複 §5（配對）與 §6（鎖屏 E2E）。

### 8.3 版本釘選與升級路徑（Version Pinning & Upgrade Path）
1. **釘選基準**：部署時記錄 Gate 與 App 對應的 Git commit SHA 或 release tag 到 `self-host-checklist.json`。
2. **升級步驟**：
   - Gate 主機：切換至目標 tag/SHA、核對 Release Notes 是否有新增必要環境變數或 schema 變更、重啟服務。
   - App 端：同步切換原始碼後重新建置安裝（Android：`./gradlew assembleDebug -Psentinel.applicationId=<YOUR_ANDROID_APPLICATION_ID>`；iOS：`xcodegen generate` 後重新建置）。
   - 回滾方案：保留前一個 Gate binary / container image 與上一版 App 安裝包，若升級後失敗可立即切回。
3. **升級驗證**：升級後必須重跑一次 §6 鎖屏 E2E 確認回歸正常。

### 8.4 失敗模式總表（Failure Mode Table）

| 失敗模式 | 影響範圍 | 偵測方式 | 復原方式 |
|---|---|---|---|
| Tailnet / HTTPS 憑證失效 | 手機無法連線 Gate、無法核准 | `curl` TLS 失敗或 App 顯示離線 | 檢查 `tailscale status` 與 `tailscale serve status`，重建 HTTPS 轉發 |
| Gate 靜態允許清單未更新 | 合法裝置或使用者被 403 拒絕 | Gate 日誌出現 allowlist rejection | 更新 `SENTINEL_APNS_REQUIRE_USERS` / `TAGS` 並**重啟 Gate** |
| `.p8` 金鑰遺失或外洩 | iOS 推播無法簽發或需緊急停用 | Apple 端撤銷或 Gate 啟動載入失敗 | 建立新 `.p8` → 更新 Gate 並通過 §6 測試 → Revoke 舊金鑰 |
| Firebase Service Account 失效 | Android 收不到任何推播 | Gate FCM 錯誤日誌或鎖屏無通知 | 產生新 JSON → 更新 `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` 並重啟 Gate |
| Push Token 過期（重裝/換機） | 舊裝置收不到推播、APNs 回報 `BadDeviceToken` | Gate 推播失敗日誌 | 移除舊裝置紀錄，於手機重新執行 §5 配對並重跑 §6 |
| Passkey / AASA 驗證失敗 | iOS 綁定或簽章流程中斷 | App 報錯或 AASA 欄位不符 | 檢查 `SENTINEL_APPLE_APP_ID`、`?mode=developer` 與 iPhone 開發者設定 |

### 8.5 完全撤除（Teardown）
1. 停止 Gate 服務並移除 `tailscale serve` 轉發設定。
2. 刪除 Gate 主機上的敏感憑證（`.p8`、Firebase service account JSON、device store）。
3. 若不再使用：在 Apple Developer Portal 撤銷 `.p8` 金鑰，或在 Firebase Console 刪除該專案。

- **卡點清單（Gotchas）**
  - 輪替 `.p8` 金鑰時，切勿在 Gate 切換完成並通過測試前就先 Revoke 舊金鑰，否則會造成推播中斷。
- **驗證點（Verification）**
  - 輪替或升級後，重跑 §6 確認新憑證 / 新版本可完成鎖屏 E2E。
