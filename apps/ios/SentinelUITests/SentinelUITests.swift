import XCTest

final class SentinelUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments.append("--allow-biometrics-fallback")
        app.launchArguments.append("--use-software-device-key")
        app.launchArguments.append("--uitest-reset-swipe-direction")
    }


    private func openDrawerAndSelect(_ destinationId: String) {
        let menuQuery = app.buttons.matching(identifier: "drawerMenuButton")
        let menuButton = menuQuery.firstMatch
        XCTAssertTrue(menuButton.waitForExistence(timeout: 5), "Hamburger menu button should exist")
        XCTAssertEqual(menuQuery.count, 1, "Exactly one drawerMenuButton must be exposed in accessibility tree")
        menuButton.tap()
        let item = app.buttons[destinationId]
        XCTAssertTrue(item.waitForExistence(timeout: 5), "Drawer item '\(destinationId)' should exist")
        item.tap()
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
        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let unlocked = cardsShell.waitForExistence(timeout: 4)
        let appStillAlive = app.state == .runningForeground || app.state == .runningBackground

        if !unlocked {
            // If a real biometric prompt appeared on SpringBoard, verify the app did not crash.
            let hasSystemAlert = springboard.alerts.firstMatch.exists || springboard.buttons["Cancel"].exists || springboard.buttons["取消"].exists
            XCTAssertTrue(appStillAlive || hasSystemAlert, "App must remain alive when biometric prompt is shown")
        } else {
            XCTAssertTrue(cardsShell.exists, "Main Gate cards screen should be visible after fallback unlock")
            XCTAssertTrue(app.staticTexts["Sentinel"].firstMatch.exists, "Header should display 'Sentinel' after #417")
            XCTAssertFalse(app.tabBars.firstMatch.exists, "Bottom TabView should be removed")
            XCTAssertTrue(app.buttons["drawerMenuButton"].exists, "Hamburger menu button should be visible")
            XCTAssertFalse(app.buttons["simulateEventButton"].exists, "Simulate button must NOT be on card nav bar")
            XCTAssertFalse(app.buttons["Theme"].exists, "Theme button must NOT be on card nav bar")
        }
    }

    /// Test 2: Sign decision biometric path from the Gate cards view does not crash.
    /// If biometrics are unenrolled (fallback), approves the event and checks Decision History tab.
    func testSignDecisionBiometricPathDoesNotCrash() throws {
        app.launchArguments.append("--uitest-seed-cards")
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        guard cardsShell.waitForExistence(timeout: 6) else {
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

        // 2. Oversized action headline (preserves exact case, appears once)
        let headline = webView.staticTexts["開 issue"].firstMatch
        XCTAssertTrue(headline.exists, "Oversized action headline '開 issue' should be visible")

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

        // 8. Three action buttons: ✓ / ✗ / 看詳情 — ALL must fit inside window bounds with ZERO scrolling.
        let windowFrame = app.windows.firstMatch.frame
        let approveButton = webView.buttons["✓"].firstMatch
        let rejectButton = webView.buttons["✗"].firstMatch
        let detailButton = webView.buttons["看詳情"].firstMatch

        XCTAssertTrue(
            approveButton.waitForExistence(timeout: 5),
            "Approve button should be visible in Gate card without scrolling"
        )
        XCTAssertTrue(
            rejectButton.waitForExistence(timeout: 5),
            "Reject button should be visible in Gate card without scrolling"
        )
        XCTAssertTrue(
            detailButton.waitForExistence(timeout: 5),
            "Detail button should be visible in Gate card without scrolling"
        )

        for (name, btn) in [("✓", approveButton), ("✗", rejectButton), ("看詳情", detailButton)] {
            XCTAssertTrue(
                btn.isHittable,
                "Button '\(name)' must be hittable without scrolling (frame=\(btn.frame), window=\(windowFrame))"
            )
            XCTAssertTrue(
                windowFrame.contains(btn.frame),
                "Button '\(name)' frame \(btn.frame) must lie strictly inside window frame \(windowFrame) with ZERO scrolling"
            )
        }

        approveButton.tap()

        // Wait briefly for fallback signing or real biometric prompt.
        sleep(2)
        let appAlive = app.state == .runningForeground || app.state == .runningBackground
        XCTAssertTrue(appAlive, "App must not crash after tapping approve / triggering signDecision")

        // Check Decision History via hamburger drawer if fallback completed without modal biometric alert.
        let menuButton = app.buttons["drawerMenuButton"]
        if menuButton.exists && menuButton.isHittable {
            openDrawerAndSelect("drawerItem_history")
            let historyNav = app.staticTexts["決定紀錄"].firstMatch
            XCTAssertTrue(historyNav.waitForExistence(timeout: 5), "Decision History navigation bar should appear")
            let recordedApprove = app.staticTexts["准 (approve)"].firstMatch
            XCTAssertTrue(recordedApprove.waitForExistence(timeout: 5), "Signed approve decision should appear in Decision History")
        }
    }

    /// Test 3: Default swipe direction (Left = approve / Go, Right = reject / No Go):
    /// Swipe left on Orange card triggers approve through bridge -> Decision History,
    /// and the promoted Red locked card CANNOT be swiped left to approve.
    func testSwipeApproveAndRedCardLocked() throws {
        app.launchArguments.append("--uitest-seed-cards")
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        guard cardsShell.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        // Clear any leftover persisted decision history from prior UI test runs.
        openDrawerAndSelect("drawerItem_history")
        let clearBtn = app.buttons["清除"]
        if clearBtn.waitForExistence(timeout: 2) {
            clearBtn.tap()
        }
        openDrawerAndSelect("drawerItem_cards")

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Gate cards WKWebView should be visible")
        XCTAssertTrue(webView.staticTexts["開 issue"].firstMatch.waitForExistence(timeout: 5), "Orange card should be on top of stack")
        XCTAssertTrue(
            webView.staticTexts.matching(NSPredicate(format: "label CONTAINS '左滑核准'")).firstMatch.exists,
            "Default deck hint should indicate Left = approve"
        )

        // Default: Swipe LEFT on the top Orange card to approve via bridge.
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        // Wait for fly-out animation + bridge signDecision -> Orange card removed and Red locked card promoted.
        let orangeRemoved = expectation(
            for: NSPredicate(format: "exists == false"),
            evaluatedWith: webView.staticTexts["開 issue"].firstMatch
        )
        wait(for: [orangeRemoved], timeout: 6)
        let redTitle = webView.staticTexts["新增測試憑證範例設定（紅色鎖定）"].firstMatch
        XCTAssertTrue(redTitle.waitForExistence(timeout: 6), "Red locked card should promote to top after Orange card left-swipe approve")

        // Attempt to swipe LEFT on the Red locked card: must remain locked and NOT promote the Green card!
        let redStart = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let redEndLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        redStart.press(forDuration: 0.05, thenDragTo: redEndLeft)
        sleep(1)

        XCTAssertTrue(redTitle.exists, "Red locked card must remain on top and resist left-swipe approve")
        let approveButton = webView.buttons["✓"].firstMatch
        XCTAssertFalse(approveButton.isEnabled, "Approve button on Red locked card must stay disabled")

        // Verify the Orange approve decision was recorded via the bridge in Decision History.
        openDrawerAndSelect("drawerItem_history")
        do {
            XCTAssertTrue(app.staticTexts["evt_proto_1730"].firstMatch.waitForExistence(timeout: 5), "Left-swiped Orange event ID should appear in Decision History")
            XCTAssertTrue(app.staticTexts["准 (approve)"].firstMatch.exists, "Left-swipe default must record approve")
            XCTAssertFalse(app.staticTexts["evt_proto_1731"].firstMatch.exists, "Locked Red event must NOT be approved by left swipe")
        }
    }

    /// Test 4: Toggling '交換左右滑動方向' in Settings swaps mapping to Right = approve (Go).
    func testSwappedSwipeDirectionSetting() throws {
        app.launchArguments.append("--uitest-seed-cards")
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        guard cardsShell.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        // Open Settings via hamburger drawer and toggle '交換左右滑動方向' ON.
        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5), "Settings navigation bar should appear")

        let swapSwitch = app.switches["交換左右滑動方向"]
        scrollToElement(swapSwitch)
        XCTAssertTrue(swapSwitch.waitForExistence(timeout: 5), "Swap swipe direction toggle should exist")
        if (swapSwitch.value as? String) != "1" {
            swapSwitch.coordinate(withNormalizedOffset: CGVector(dx: 0.90, dy: 0.5)).tap()
            sleep(1)
        }
        XCTAssertEqual(swapSwitch.value as? String, "1", "Swap swipe direction toggle should be ON")
        let swappedSubtitle = app.staticTexts.matching(NSPredicate(format: "label CONTAINS '右滑 = 准'")).firstMatch
        scrollToElement(swappedSubtitle)
        XCTAssertTrue(
            swappedSubtitle.waitForExistence(timeout: 3),
            "Settings subtitle should confirm Right = approve"
        )

        // Return to Cards via hamburger drawer and verify hint updated to Right = approve.
        openDrawerAndSelect("drawerItem_cards")
        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10))
        XCTAssertTrue(
            webView.staticTexts.matching(NSPredicate(format: "label CONTAINS '右滑核准'")).firstMatch.waitForExistence(timeout: 5),
            "Swapped deck hint should indicate Right = approve"
        )

        // Swipe RIGHT on Orange card to approve in swapped mode.
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.20, dy: 0.35))
        let endRight = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.88, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endRight)

        let redTitle = webView.staticTexts["新增測試憑證範例設定（紅色鎖定）"].firstMatch
        XCTAssertTrue(redTitle.waitForExistence(timeout: 6), "Red locked card should promote after swapped right-swipe approve")

        // Verify approve was recorded in Decision History.
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["evt_proto_1730"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["准 (approve)"].firstMatch.exists, "Swapped right-swipe must record approve")

        // Restore default swipe direction (OFF) so subsequent tests see the default UserDefaults state.
        openDrawerAndSelect("drawerItem_settings")
        let restoreSwitch = app.switches["交換左右滑動方向"]
        scrollToElement(restoreSwitch)
        if restoreSwitch.waitForExistence(timeout: 5), (restoreSwitch.value as? String) == "1" {
            restoreSwitch.coordinate(withNormalizedOffset: CGVector(dx: 0.90, dy: 0.5)).tap()
        }
    }

    /// Test 5: Red locked card keeps Approve disabled on card face,
    /// but tapping '看詳情' exposes Approve ('✓') inside Detail view,
    /// which routes through signDecision, dismisses the sheet, and records evt_proto_1731 as approve.
    func testRedCardApproveInsideDetailView() throws {
        app.launchArguments.append("--uitest-seed-cards")
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        guard cardsShell.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10))
        XCTAssertTrue(webView.staticTexts["開 issue"].firstMatch.waitForExistence(timeout: 5))

        // Dismiss the top Orange card via default left swipe so Red card is on top.
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        let orangeRemoved = expectation(
            for: NSPredicate(format: "exists == false"),
            evaluatedWith: webView.staticTexts["開 issue"].firstMatch
        )
        wait(for: [orangeRemoved], timeout: 6)

        let redTitle = webView.staticTexts["新增測試憑證範例設定（紅色鎖定）"].firstMatch
        XCTAssertTrue(redTitle.waitForExistence(timeout: 6), "Red locked card should be on top")
        XCTAssertTrue(
            webView.staticTexts["開啟詳情檢視後可於詳情內核准"].firstMatch.exists,
            "Red card face hint should direct user to Detail view to approve"
        )
        let redApproveButton = webView.buttons["✓"].firstMatch
        XCTAssertTrue(
            redApproveButton.waitForExistence(timeout: 5),
            "Approve button on Red card face must exist"
        )
        XCTAssertFalse(redApproveButton.isEnabled, "Approve on Red card face must remain disabled")

        // Open Detail view and tap Approve inside Detail sheet.
        let detailButton = webView.buttons["看詳情"].firstMatch
        XCTAssertTrue(detailButton.waitForExistence(timeout: 5))
        detailButton.tap()

        let detailApprove = app.buttons["detailApproveButton"]
        XCTAssertTrue(detailApprove.waitForExistence(timeout: 5), "Approve button must exist inside Detail view")
        detailApprove.tap()

        // Sheet should dismiss and Green card should now be promoted to the top.
        let greenTitle = webView.staticTexts["更新每週例行檢查清單"].firstMatch
        XCTAssertTrue(greenTitle.waitForExistence(timeout: 6), "Green card should promote after approving Red card inside Detail view")

        // Verify evt_proto_1731 was recorded as approve in Decision History.
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["evt_proto_1731"].firstMatch.waitForExistence(timeout: 5), "Red event evt_proto_1731 should appear in Decision History")
        XCTAssertTrue(app.staticTexts["准 (approve)"].firstMatch.exists, "Detail approve must record approve")
    }

    private func scrollToElement(_ element: XCUIElement, maxSwipes: Int = 6) {
        let scrollContainer = app.collectionViews.firstMatch
        for _ in 0..<maxSwipes {
            if element.exists && element.isHittable {
                return
            }
            if scrollContainer.exists {
                let start = scrollContainer.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.72))
                let end = scrollContainer.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.38))
                start.press(forDuration: 0.05, thenDragTo: end)
            } else {
                app.swipeUp()
            }
        }
        // Fallback: if a previous scroll overshot past the target, scroll back up.
        for _ in 0..<maxSwipes {
            if element.exists && element.isHittable {
                return
            }
            if scrollContainer.exists {
                let start = scrollContainer.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.38))
                let end = scrollContainer.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.72))
                start.press(forDuration: 0.05, thenDragTo: end)
            } else {
                app.swipeDown()
            }
        }
    }

    /// Test 6: Settings displays the 4-level Face ID policy picker, defaults to 只有高風險才需要,
    /// persists selection across app relaunch, and restores default afterward.
    func testFaceIDPolicySettingsDefaultAndPersistence() throws {
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        guard cardsShell.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5), "Settings screen should appear")

        let allOpt = app.buttons["faceIDPolicy_all"]
        let noneOpt = app.buttons["faceIDPolicy_none"]
        let medHighOpt = app.buttons["faceIDPolicy_mediumAndHigh"]
        let highOnlyOpt = app.buttons["faceIDPolicy_highOnly"]

        scrollToElement(allOpt)
        XCTAssertTrue(allOpt.waitForExistence(timeout: 5), "Policy option 全部決策都需要 must exist")
        scrollToElement(noneOpt)
        XCTAssertTrue(noneOpt.waitForExistence(timeout: 5), "Policy option 全部都不需要 must exist")
        scrollToElement(medHighOpt)
        XCTAssertTrue(medHighOpt.waitForExistence(timeout: 5), "Policy option 只有中高風險才需要 must exist")
        scrollToElement(highOnlyOpt)
        XCTAssertTrue(highOnlyOpt.waitForExistence(timeout: 5), "Policy option 只有高風險才需要 must exist")
        XCTAssertTrue(highOnlyOpt.isSelected, "Default Face ID policy must be 只有高風險才需要")

        // Select 只有中高風險才需要
        scrollToElement(medHighOpt)
        medHighOpt.tap()
        XCTAssertTrue(medHighOpt.isSelected, "Tapped policy option 只有中高風險才需要 should become selected")

        // Relaunch and verify persistence across launches.
        app.terminate()
        app.launch()

        let unlockButton2 = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton2.waitForExistence(timeout: 10))
        unlockButton2.tap()
        guard app.buttons["drawerMenuButton"].firstMatch.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction after relaunch.")
        }

        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5))
        let medHighAfterRelaunch = app.buttons["faceIDPolicy_mediumAndHigh"]
        scrollToElement(medHighAfterRelaunch)
        XCTAssertTrue(medHighAfterRelaunch.waitForExistence(timeout: 5))
        XCTAssertTrue(medHighAfterRelaunch.isSelected, "Selected Face ID policy must persist across relaunch")

        // Restore default 只有高風險才需要 so subsequent tests see the default UserDefaults state.
        let highOnlyRestore = app.buttons["faceIDPolicy_highOnly"]
        scrollToElement(highOnlyRestore)
        XCTAssertTrue(highOnlyRestore.waitForExistence(timeout: 5))
        highOnlyRestore.tap()
        XCTAssertTrue(highOnlyRestore.isSelected, "Default Face ID policy should be restored")
    }

    /// Test 7: Verifies drawerMenuButton count == 1 across cards/history/settings and that
    /// switching destinations preserves Settings pairingMessage state (always-mounted contract).
    func testUniqueDrawerButtonAndAlwaysMountedState() throws {
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10))
        unlockButton.tap()

        guard app.buttons["drawerMenuButton"].firstMatch.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        let menuQuery = app.buttons.matching(identifier: "drawerMenuButton")
        XCTAssertEqual(menuQuery.count, 1, "Cards screen must expose exactly 1 drawerMenuButton")

        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(menuQuery.count, 1, "Settings screen must expose exactly 1 drawerMenuButton")

        // Trigger @State pairingMessage in SettingsView
        let pairBtn = app.buttons.matching(NSPredicate(format: "label CONTAINS '配對'")).firstMatch
        scrollToElement(pairBtn)
        XCTAssertTrue(pairBtn.waitForExistence(timeout: 5))
        pairBtn.tap()
        let msgPredicate = NSPredicate(format: "label CONTAINS '請先輸入' OR label CONTAINS '[STUB] 配對流程'")
        let pairingMsg = app.staticTexts.matching(msgPredicate).firstMatch
        XCTAssertTrue(pairingMsg.waitForExistence(timeout: 5), "Pairing message state should appear")

        // Switch away to History and back to Settings — @State pairingMessage must persist (always-mounted)
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["決定紀錄"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(menuQuery.count, 1, "History screen must expose exactly 1 drawerMenuButton")

        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(menuQuery.count, 1, "Settings screen must still expose exactly 1 drawerMenuButton")
        XCTAssertTrue(pairingMsg.waitForExistence(timeout: 5), "Settings @State pairingMessage must persist when returning from History")

        openDrawerAndSelect("drawerItem_cards")
        XCTAssertTrue(app.webViews.firstMatch.waitForExistence(timeout: 5), "Cards WKWebView should be visible after switching back from Settings")
        XCTAssertEqual(menuQuery.count, 1, "Cards screen must still expose exactly 1 drawerMenuButton")
    }

    /// Test 8: Guards against returning to conditional mounting of the cards branch.
    /// Triggers ephemeral DOM feedback inside WKWebView (#swipeFeedback), switches
    /// cards -> history -> settings -> cards, and asserts the DOM state survives.
    func testCardsWebViewStateSurvivesDestinationSwitches() throws {
        app.launchArguments.append("--uitest-seed-cards")
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10))
        unlockButton.tap()

        guard app.buttons["drawerMenuButton"].firstMatch.waitForExistence(timeout: 6) else {
            throw XCTSkip("Device has enrolled biometrics requiring physical interaction to unlock.")
        }

        // Clear any leftover persisted decision history so the seeded Orange card starts on top.
        openDrawerAndSelect("drawerItem_history")
        let clearBtn = app.buttons["清除"]
        if clearBtn.waitForExistence(timeout: 2) {
            clearBtn.tap()
        }
        openDrawerAndSelect("drawerItem_cards")

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Gate cards WKWebView should be visible")
        XCTAssertTrue(webView.staticTexts["開 issue"].firstMatch.waitForExistence(timeout: 5), "Orange card should be on top of stack")

        // Swipe LEFT on Orange card to promote the Red locked card.
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        let orangeRemoved = expectation(
            for: NSPredicate(format: "exists == false"),
            evaluatedWith: webView.staticTexts["開 issue"].firstMatch
        )
        wait(for: [orangeRemoved], timeout: 6)

        let redTitle = webView.staticTexts["新增測試憑證範例設定（紅色鎖定）"].firstMatch
        XCTAssertTrue(redTitle.waitForExistence(timeout: 6), "Red locked card should promote to top")

        // Swipe LEFT on Red locked card to populate ephemeral #swipeFeedback DOM text.
        let redStart = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let redEndLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        redStart.press(forDuration: 0.05, thenDragTo: redEndLeft)

        let lockedFeedback = webView.staticTexts["高風險卡片已鎖定，禁止滑動核准，請先點「看詳情」。"].firstMatch
        XCTAssertTrue(lockedFeedback.waitForExistence(timeout: 5), "Locked swipe feedback should appear in WKWebView DOM")

        // Switch away to History and Settings, then return to Cards.
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["決定紀錄"].firstMatch.waitForExistence(timeout: 5))

        openDrawerAndSelect("drawerItem_settings")
        XCTAssertTrue(app.staticTexts["設定"].firstMatch.waitForExistence(timeout: 5))

        openDrawerAndSelect("drawerItem_cards")
        XCTAssertTrue(app.webViews.firstMatch.waitForExistence(timeout: 5), "Cards WKWebView should be visible after switching back from Settings")

        // Ephemeral DOM text is only preserved if WKWebView stayed mounted without reloading/re-rendering.
        XCTAssertTrue(redTitle.exists, "Red locked card should remain on top after switching destinations")
        XCTAssertTrue(lockedFeedback.waitForExistence(timeout: 3), "Ephemeral WKWebView #swipeFeedback DOM state must survive destination switches")
    }

    func testPasskeyAuthGateReadyState() throws {
        app.launchArguments.append("--uitest-passkey-ready")
        app.launch()

        let passkeyButton = app.buttons["passkey-auth-button"]
        XCTAssertTrue(passkeyButton.waitForExistence(timeout: 10))
        XCTAssertTrue(passkeyButton.label.contains("Passkey 登入"))

        let status = app.staticTexts["passkey-status-label"]
        XCTAssertTrue(status.waitForExistence(timeout: 5))
        XCTAssertTrue(status.label.contains("短效 Feed Session"))
    }

    func testPasskeyAuthGateExpiredStateShowsReauthPrompt() throws {
        app.launchArguments.append("--uitest-passkey-expired")
        app.launch()

        let passkeyButton = app.buttons["passkey-auth-button"]
        XCTAssertTrue(passkeyButton.waitForExistence(timeout: 10))
        XCTAssertTrue(passkeyButton.label.contains("重新以 Passkey 驗證"))

        let status = app.staticTexts["passkey-status-label"]
        XCTAssertTrue(status.waitForExistence(timeout: 5))
        XCTAssertTrue(status.label.contains("已過期"))
    }

    func testPasskeyAuthGateCredentialLostPromptsRepairNoSilentRegen() throws {
        app.launchArguments.append("--uitest-passkey-credential-lost")
        app.launch()

        let passkeyButton = app.buttons["passkey-auth-button"]
        XCTAssertTrue(passkeyButton.waitForExistence(timeout: 10))
        XCTAssertTrue(passkeyButton.label.contains("重新配對"))

        let status = app.staticTexts["passkey-status-label"]
        XCTAssertTrue(status.waitForExistence(timeout: 5))
        XCTAssertTrue(status.label.contains("不會自動重建金鑰"))
    }
}
