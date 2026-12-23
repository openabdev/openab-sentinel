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

        // Ensure an event card is available (sample event is loaded by default, but tap simulate if needed).
        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Gate cards WKWebView should be visible")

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
