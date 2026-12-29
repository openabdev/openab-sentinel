import XCTest

final class DemoModeUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments.append("--allow-biometrics-fallback")
        app.launchArguments.append("--use-software-device-key")
    }

    private func openDrawerAndSelect(_ destinationId: String) {
        let menuButton = app.buttons["drawerMenuButton"].firstMatch
        XCTAssertTrue(menuButton.waitForExistence(timeout: 5), "Hamburger menu button should exist")
        menuButton.tap()
        let item = app.buttons[destinationId]
        XCTAssertTrue(item.waitForExistence(timeout: 5), "Drawer item '\(destinationId)' should exist")
        item.tap()
    }

    private func enterDemoAndResetHistory() -> XCUIElement {
        let tryDemoButton = app.buttons["tryDemoButton"]
        XCTAssertTrue(tryDemoButton.waitForExistence(timeout: 10), "Try the demo button should appear on LoginView")
        tryDemoButton.tap()

        let demoBanner = app.otherElements["demoModeBanner"].firstMatch
        XCTAssertTrue(demoBanner.waitForExistence(timeout: 8), "Persistent DEMO banner should be visible")
        XCTAssertTrue(app.buttons["exitDemoModeButton"].firstMatch.exists, "Exit Demo button should be visible on banner")

        openDrawerAndSelect("drawerItem_history")
        let clearBtn = app.buttons["清除"]
        if clearBtn.waitForExistence(timeout: 2) {
            clearBtn.tap()
        }
        openDrawerAndSelect("drawerItem_cards")

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Demo Gate cards WKWebView should be visible")
        return webView
    }

    func testFullDemoModeFlow() throws {
        app.launch()
        let tryDemoButton = app.buttons["tryDemoButton"]
        let webView = enterDemoAndResetHistory()

        // Card 1: clean green merge ("合併 PR #42" / "demo-org/demo-repo")
        XCTAssertTrue(webView.staticTexts["合併 PR #42"].firstMatch.waitForExistence(timeout: 6), "Clean green merge card should appear first")
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        // Card 2: infra orange hit (192.0.2.10, swipe-approvable)
        XCTAssertTrue(webView.staticTexts["改 檔案 config/staging.toml"].firstMatch.waitForExistence(timeout: 6), "Orange infra card should promote to top")
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        // Card 3: credential red hit (locked on card list — deny inside detail)
        XCTAssertTrue(webView.staticTexts["開 PR #42"].firstMatch.waitForExistence(timeout: 6), "Red locked credential card should promote to top")
        start.press(forDuration: 0.05, thenDragTo: endLeft)
        XCTAssertTrue(webView.staticTexts["高風險卡片已鎖定，禁止滑動核准，請先點「看詳情」。"].firstMatch.waitForExistence(timeout: 5), "Red card must remain swipe-locked in Demo Mode")

        let detailBtn = webView.buttons.matching(NSPredicate(format: "label CONTAINS '詳情'")).firstMatch
        XCTAssertTrue(detailBtn.waitForExistence(timeout: 5), "Detail button should be visible on red card")
        detailBtn.tap()

        let detailReject = app.buttons["detailRejectButton"]
        XCTAssertTrue(detailReject.waitForExistence(timeout: 6), "Detail reject button should appear")
        detailReject.tap()

        // Card 4: non-merge action (issue creation)
        XCTAssertTrue(webView.staticTexts["開 issue"].firstMatch.waitForExistence(timeout: 6), "Non-merge issue creation card should appear")

        // Check local Demo decision history
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["Demo · 決定紀錄"].firstMatch.waitForExistence(timeout: 5), "Demo history header should appear")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'DEMO'")).firstMatch.waitForExistence(timeout: 5), "History should contain DEMO-labeled local decisions")

        // Exit Demo Mode cleanly back to LoginView
        let exitBtn = app.buttons["exitDemoModeButton"].firstMatch
        XCTAssertTrue(exitBtn.waitForExistence(timeout: 5))
        exitBtn.tap()
        XCTAssertTrue(tryDemoButton.waitForExistence(timeout: 8), "Exiting Demo Mode should return to LoginView")
    }

    func testRedCardDetailApproveAndNoSimulateEventInDemo() throws {
        app.launch()
        let tryDemoButton = app.buttons["tryDemoButton"]
        let webView = enterDemoAndResetHistory()

        // Drawer must NOT expose simulateEvent in Demo Mode (prevents leaking real repo/caller names)
        let menuButton = app.buttons["drawerMenuButton"].firstMatch
        menuButton.tap()
        XCTAssertTrue(app.buttons["drawerItem_exitDemo"].waitForExistence(timeout: 5), "Exit Demo drawer item should be visible")
        XCTAssertFalse(app.buttons["drawerItem_simulateEvent"].exists, "Simulate Event must be hidden in Demo Mode")
        app.buttons["drawerItem_cards"].tap()

        // Swipe past green & orange cards to reach red locked card
        XCTAssertTrue(webView.staticTexts["合併 PR #42"].firstMatch.waitForExistence(timeout: 6))
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)
        XCTAssertTrue(webView.staticTexts["改 檔案 config/staging.toml"].firstMatch.waitForExistence(timeout: 6))
        start.press(forDuration: 0.05, thenDragTo: endLeft)
        XCTAssertTrue(webView.staticTexts["開 PR #42"].firstMatch.waitForExistence(timeout: 6))

        // Open detail view and APPROVE the red card (the exact App Store reviewer path)
        let detailBtn = webView.buttons.matching(NSPredicate(format: "label CONTAINS '詳情'")).firstMatch
        XCTAssertTrue(detailBtn.waitForExistence(timeout: 5))
        detailBtn.tap()

        let detailApprove = app.buttons["detailApproveButton"]
        XCTAssertTrue(detailApprove.waitForExistence(timeout: 6), "Detail approve button should appear")
        detailApprove.tap()

        // Sheet dismisses and non-merge card appears
        XCTAssertTrue(webView.staticTexts["開 issue"].firstMatch.waitForExistence(timeout: 6), "Non-merge card should appear after approving red card in detail view")

        // Verify History recorded approve for evt_demo_003
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["evt_demo_003"].firstMatch.waitForExistence(timeout: 5), "History must record evt_demo_003 decision")
        XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label CONTAINS '准 (approve)'")).firstMatch.waitForExistence(timeout: 5))

        app.buttons["exitDemoModeButton"].firstMatch.tap()
        XCTAssertTrue(tryDemoButton.waitForExistence(timeout: 8))
    }

    func testColdStartNonDemoStartsWithEmptyDeck539() throws {
        app.launch()

        let unlockButton = app.buttons["使用 Face ID 解鎖（REAL）"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10), "Login unlock button should be visible")
        unlockButton.tap()

        let cardsShell = app.buttons["drawerMenuButton"].firstMatch
        XCTAssertTrue(cardsShell.waitForExistence(timeout: 8), "Main Gate cards screen should appear after unlock")
        XCTAssertFalse(app.otherElements["demoModeBanner"].firstMatch.exists, "Demo banner must NOT appear in normal mode")

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Gate cards WKWebView should be visible")

        // Empty deck placeholder must appear; zero sample/demo cards may be pre-seeded (#539).
        let emptyDeckPredicate = NSPredicate(format: "label CONTAINS '目前沒有待決 Gate 事件'")
        XCTAssertTrue(
            webView.staticTexts.matching(emptyDeckPredicate).firstMatch.waitForExistence(timeout: 6),
            "Cold start in normal non-Demo mode must show empty card deck"
        )
        XCTAssertFalse(webView.staticTexts["P1 storage 營運改善計劃"].firstMatch.exists, "Prototype sample card must NOT appear on cold start")
        XCTAssertFalse(webView.staticTexts["合併 PR #42"].firstMatch.exists, "Demo card must NOT appear on cold start")
    }
}
