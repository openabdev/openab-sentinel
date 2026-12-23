import XCTest

final class SentinelUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    /// Test 1: Login biometric path does not crash (no TCC missing NSFaceIDUsageDescription abort).
    /// On devices without enrolled biometrics (or simulator), fallback unlocks into the Gate cards view.
    /// On devices with enrolled Face ID / Touch ID, a system biometric prompt may appear and keep the app alive.
    func testLoginBiometricPathDoesNotCrash() throws {
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        // Wait briefly for either fallback navigation or system biometric prompt.
        let cardsNav = app.navigationBars["Gate 卡片"]
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let unlocked = cardsNav.waitForExistence(timeout: 4)
        let appStillAlive = app.state == .runningForeground || app.state == .runningBackground

        if !unlocked {
            // If a real biometric prompt appeared on SpringBoard, verify the app did not crash.
            let hasSystemAlert = springboard.alerts.firstMatch.exists || springboard.buttons["Cancel"].exists || springboard.buttons["取消"].exists
            XCTAssertTrue(appStillAlive || hasSystemAlert, "App must remain alive when biometric prompt is shown")
        } else {
            XCTAssertTrue(cardsNav.exists, "Main Gate cards screen should be visible after fallback unlock")
        }
    }

    /// Test 2: Sign decision biometric path from the Gate cards view does not crash.
    /// If biometrics are unenrolled (fallback), approves the event and checks Decision History tab.
    func testSignDecisionBiometricPathDoesNotCrash() throws {
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsNav = app.navigationBars["Gate 卡片"]
        guard cardsNav.waitForExistence(timeout: 6) else {
            // Real biometric prompt on enrolled device requires physical owner interaction (Face ID / Touch ID).
            let appAlive = app.state == .runningForeground || app.state == .runningBackground
            XCTAssertTrue(appAlive, "App must not crash when biometric prompt blocks login on enrolled device")
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock into Gate cards screen.")
        }

        // Verify official Sentinel Gate (Near Push-style) Style B card layout:
        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Gate cards WKWebView should be visible")

        // 1. Top bar ("Sentinel Gate" + caller username)
        XCTAssertTrue(webView.staticTexts["Sentinel Gate"].firstMatch.waitForExistence(timeout: 5), "Top bar should show 'Sentinel Gate'")
        XCTAssertTrue(webView.staticTexts["ttmuse"].firstMatch.exists, "Caller username should be visible in top bar")

        // 2. Oversized action headline (uppercased, appears once)
        let headline = webView.staticTexts["開 ISSUE"].firstMatch
        XCTAssertTrue(headline.exists, "Oversized action headline '開 ISSUE' should be visible")

        // 3. Target repo + visibility line
        let repoPredicate = NSPredicate(format: "label CONTAINS 'openab' AND label CONTAINS '公開 repo'")
        XCTAssertTrue(webView.staticTexts.matching(repoPredicate).firstMatch.exists, "Target repo + visibility line should be visible")

        // 4. Issue title
        XCTAssertTrue(webView.staticTexts["P1 storage 營運改善計劃"].firstMatch.exists, "Issue title should be visible")

        // 5. Single-line reason
        let reasonPredicate = NSPredicate(format: "label CONTAINS '理由'")
        XCTAssertTrue(webView.staticTexts.matching(reasonPredicate).firstMatch.exists, "Single-line reason should be visible")

        // 6. Pattern scan section with Traditional Chinese labels (NO raw snake_case keys!)
        XCTAssertTrue(webView.staticTexts["Pattern 掃描"].firstMatch.exists, "Pattern 掃描 heading should be visible")
        XCTAssertTrue(webView.staticTexts["節點名稱"].firstMatch.exists, "Translated label '節點名稱' should be visible")
        XCTAssertTrue(webView.staticTexts["內部路徑"].firstMatch.exists, "Translated label '內部路徑' should be visible")
        XCTAssertTrue(webView.staticTexts["具體 IP 位址"].firstMatch.exists, "Translated label '具體 IP 位址' should be visible")

        let rawSnakeCaseKeys = ["node_name", "internal_path", "infra_ip_placeholder"]
        for rawKey in rawSnakeCaseKeys {
            let match = webView.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", rawKey)).firstMatch
            XCTAssertFalse(match.exists, "Style B card face must NOT show raw snake_case key '\(rawKey)'")
        }

        // 7. Bottom risk status sentence (no badge/chip)
        let statusPredicate = NSPredicate(format: "label CONTAINS '偵測到敏感項目' OR label CONTAINS '命中密集'")
        XCTAssertTrue(webView.staticTexts.matching(statusPredicate).firstMatch.exists, "Bottom risk status sentence should be visible")

        // 8. Three action buttons: 准 / 駁 / 看詳情
        XCTAssertTrue(webView.buttons["駁"].firstMatch.exists, "Reject button should be visible")
        XCTAssertTrue(webView.buttons["看詳情"].firstMatch.exists, "Detail button should be visible")

        var approveButton = app.buttons["准"].firstMatch
        if !approveButton.waitForExistence(timeout: 5) {
            webView.swipeUp()
            approveButton = app.buttons["准"].firstMatch
        }
        if !approveButton.waitForExistence(timeout: 3) {
            let simulateButton = app.buttons["模擬事件"]
            if simulateButton.exists {
                simulateButton.tap()
                sleep(1)
            }
            approveButton = app.buttons["准"].firstMatch
        }
        if !approveButton.exists {
            // Fall back to matching inside the webView by label substring
            let predicate = NSPredicate(format: "label == '准' OR label CONTAINS '准'")
            approveButton = webView.descendants(matching: .button).matching(predicate).firstMatch
        }
        XCTAssertTrue(
            approveButton.waitForExistence(timeout: 5),
            "Approve button should be visible in Gate card. WebView hierarchy:\n\(webView.debugDescription)"
        )
        if !approveButton.isHittable {
            webView.swipeUp()
        }
        approveButton.tap()

        // Wait briefly for fallback signing or real biometric prompt.
        sleep(2)
        let appAlive = app.state == .runningForeground || app.state == .runningBackground
        XCTAssertTrue(appAlive, "App must not crash after tapping approve / triggering signDecision")

        // Check Decision History tab if fallback completed without modal biometric alert.
        let historyTab = app.tabBars.buttons["紀錄"]
        if historyTab.exists && historyTab.isHittable {
            historyTab.tap()
            let historyNav = app.navigationBars["決定紀錄"]
            XCTAssertTrue(historyNav.waitForExistence(timeout: 5), "Decision History navigation bar should appear")
            let recordedApprove = app.staticTexts["准 (approve)"].firstMatch
            XCTAssertTrue(recordedApprove.waitForExistence(timeout: 5), "Signed approve decision should appear in Decision History")
        }
    }
}
