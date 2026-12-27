import XCTest
@testable import Sentinel

final class CardExpansionTests: XCTestCase {
    private func loadPlaceholderHTML() throws -> String {
        let bundle = Bundle(for: SentinelBridge.self)
        guard let url = bundle.url(forResource: "placeholder-card", withExtension: "html") else {
            throw NSError(domain: "CardExpansionTests", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Missing placeholder-card.html in bundle"
            ])
        }
        return try String(contentsOf: url, encoding: .utf8)
    }

    func testPlaceholderHTMLSupportsInPlaceExpansionAndStickyActions() throws {
        let html = try loadPlaceholderHTML()

        // In-place expansion styles & near-full viewport height
        XCTAssertTrue(html.contains(".card-deck .deck-card.is-expanded"))
        XCTAssertTrue(html.contains("height: calc(100vh"))
        XCTAssertTrue(html.contains("overflow-y: auto;"))
        XCTAssertTrue(html.contains(".card-detail-scroll"))

        // Sticky decision bar pinned at bottom
        XCTAssertTrue(html.contains(".card-actions-sticky"))
        XCTAssertTrue(html.contains("position: sticky;"))
        XCTAssertTrue(html.contains("bottom: 0;"))

        // Expansion state & API hooks
        XCTAssertTrue(html.contains("expandedEventId: null"))
        XCTAssertTrue(html.contains("setExpanded(eventId)"))
        XCTAssertTrue(html.contains("collapseCard()"))
        XCTAssertTrue(html.contains("aria-expanded="))
    }

    func testPlaceholderHTMLPreservesBilingualI18NAndExpiredGreyCardContract() throws {
        let html = try loadPlaceholderHTML()

        // #299 bilingual toggle labels (zh-Hant default + en)
        XCTAssertTrue(html.contains("viewDetails: '看詳情'"))
        XCTAssertTrue(html.contains("collapseDetails: '收起'"))
        XCTAssertTrue(html.contains("viewDetails: 'Details'"))
        XCTAssertTrue(html.contains("collapseDetails: 'Collapse'"))

        // #305 expired grey card contract preserved in both states
        XCTAssertTrue(html.contains(".card.is-expired"))
        XCTAssertTrue(html.contains(".card.is-expired .card-actions-sticky"))
        XCTAssertTrue(html.contains("filter: grayscale(1);"))
    }

    func testNativeCollapseAndLockedSwipeStringsExistInBothLocales() {
        XCTAssertEqual(L10n.t("action_collapse", .zhHant), "收起")
        XCTAssertEqual(L10n.t("action_collapse", .en), "Collapse")
        XCTAssertFalse(L10n.t("detail_locked_swipe_feedback", .zhHant).isEmpty)
        XCTAssertFalse(L10n.t("detail_locked_swipe_feedback", .en).isEmpty)
        XCTAssertEqual(L10n.t("risk_red", .zhHant), "紅色鎖定")
        XCTAssertEqual(L10n.t("risk_red", .en), "Locked (Red)")
    }
}
