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

    func testFullDemoModeFlow() throws {
        app.launch()

        // 1. Entry: "Try the demo" reachable in 1 tap from initial screen
        let tryDemoButton = app.buttons["tryDemoButton"]
        XCTAssertTrue(tryDemoButton.waitForExistence(timeout: 10), "Try the demo button should appear on LoginView")
        tryDemoButton.tap()

        // 2. Persistent unmistakable DEMO banner & cards screen
        let demoBanner = app.otherElements["demoModeBanner"].firstMatch
        XCTAssertTrue(demoBanner.waitForExistence(timeout: 8), "Persistent DEMO banner should be visible")
        XCTAssertTrue(app.buttons["exitDemoModeButton"].firstMatch.exists, "Exit Demo button should be visible on banner")

        // Clear any leftover demo history from a previous run to start deterministically
        openDrawerAndSelect("drawerItem_history")
        let clearBtn = app.buttons["清除"]
        if clearBtn.waitForExistence(timeout: 2) {
            clearBtn.tap()
        }
        openDrawerAndSelect("drawerItem_cards")

        let webView = app.webViews.firstMatch
        XCTAssertTrue(webView.waitForExistence(timeout: 10), "Demo Gate cards WKWebView should be visible")

        // 3. Card 1: clean green merge ("合併 PR" / "demo-org/demo-repo")
        XCTAssertTrue(webView.staticTexts["合併 PR"].firstMatch.waitForExistence(timeout: 6), "Clean green merge card should appear first")

        // Swipe LEFT (default Go/approve) on clean green merge card
        let start = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.80, dy: 0.35))
        let endLeft = webView.coordinate(withNormalizedOffset: CGVector(dx: 0.12, dy: 0.35))
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        // 4. Card 2: infra orange hit (192.0.2.10, swipe-approvable)
        let orangeHeadline = webView.staticTexts["調整設定"].firstMatch
        XCTAssertTrue(orangeHeadline.waitForExistence(timeout: 6), "Orange infra card should promote to top")

        // Swipe LEFT to approve orange card
        start.press(forDuration: 0.05, thenDragTo: endLeft)

        // 5. Card 3: credential red hit (locked on card list — approve/deny only inside detail)
        let redTitle = webView.staticTexts["Rotate placeholder token fixture (locked)"].firstMatch
        XCTAssertTrue(redTitle.waitForExistence(timeout: 6), "Red locked credential card should promote to top")

        // Attempt swipe LEFT on locked red card -> must stay locked
        start.press(forDuration: 0.05, thenDragTo: endLeft)
        let lockedFeedback = webView.staticTexts["高風險卡片已鎖定，禁止滑動核准，請先點「看詳情」。"].firstMatch
        XCTAssertTrue(lockedFeedback.waitForExistence(timeout: 5), "Red card must remain swipe-locked in Demo Mode")

        // Open detail view on red card and deny (reject never requires Face ID)
        let detailBtn = webView.buttons.matching(NSPredicate(format: "label CONTAINS '詳情'")).firstMatch
        XCTAssertTrue(detailBtn.waitForExistence(timeout: 5), "Detail button should be visible on red card")
        detailBtn.tap()

        let detailDeny = app.buttons["detailRejectButton"]
        XCTAssertTrue(detailDeny.waitForExistence(timeout: 6), "Detail deny button should appear")
        detailDeny.tap()

        // 6. Card 4: non-merge action (issue creation)
        XCTAssertTrue(webView.staticTexts["開 ISSUE"].firstMatch.waitForExistence(timeout: 6), "Non-merge issue creation card should appear")

        // 7. Check local Demo decision history
        openDrawerAndSelect("drawerItem_history")
        XCTAssertTrue(app.staticTexts["Demo · 決定紀錄"].firstMatch.waitForExistence(timeout: 5), "Demo history header should appear")
        let demoDecisionLabel = app.staticTexts.matching(NSPredicate(format: "label CONTAINS 'DEMO'")).firstMatch
        XCTAssertTrue(demoDecisionLabel.waitForExistence(timeout: 5), "History should contain DEMO-labeled local decisions")

        // 8. Exit Demo Mode cleanly back to LoginView
        let exitBtn = app.buttons["exitDemoModeButton"].firstMatch
        XCTAssertTrue(exitBtn.waitForExistence(timeout: 5))
        exitBtn.tap()
        XCTAssertTrue(tryDemoButton.waitForExistence(timeout: 8), "Exiting Demo Mode should return to LoginView")
    }
}
