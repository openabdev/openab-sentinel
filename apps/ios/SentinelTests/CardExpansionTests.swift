import SwiftUI
import UIKit
import XCTest
@testable import Sentinel

final class CardExpansionTests: XCTestCase {
    // MARK: - State-layer tests for InlineExpandedCardState (#329 R1)

    func testFailedOrCancelledSwipeDecisionResetsDragOffset() {
        var state = InlineExpandedCardState(eventId: "evt_a", isExpired: false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = -320
        let gen = state.beginSwipeDecision()

        XCTAssertTrue(state.shouldExecuteDelayedDecision(eventId: "evt_a", generation: gen))

        state.isSigning = true
        state.finishDecision(eventStillPending: true, expiredNow: false)

        XCTAssertFalse(state.isSigning)
        XCTAssertFalse(state.isExpired)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_a", generation: gen))
    }

    func testMidExpandExpiryMarksInertResetsOffsetAndRejectsStaleCallback() {
        var state = InlineExpandedCardState(eventId: "evt_exp", isExpired: false)
        state.dragOffsetX = 280
        let gen = state.beginSwipeDecision()

        // Event expires during the 0.18s swipe-out animation
        state.markExpired()

        XCTAssertTrue(state.isExpired)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_exp", generation: gen))
    }

    func testDirectEventSwitchAToBResetsStateAndIgnoresStaleCallbackForA() {
        var state = InlineExpandedCardState(eventId: "evt_a", isExpired: true)
        state.isSigning = true
        state.dragOffsetX = -240
        state.isDraggingHorizontally = true
        state.swipeFeedback = "Locked"
        let staleGenA = state.beginSwipeDecision()

        // Direct switch A -> B without intervening nil
        state.resetForEvent(id: "evt_b", isExpired: false)

        XCTAssertEqual(state.activeEventId, "evt_b")
        XCTAssertFalse(state.isExpired)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertNil(state.swipeFeedback)
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_a", generation: staleGenA))
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_b", generation: staleGenA))

        let validGenB = state.beginSwipeDecision()
        XCTAssertTrue(state.shouldExecuteDelayedDecision(eventId: "evt_b", generation: validGenB))
    }

    func testFinishDecisionWhenExpiredDuringSigningMarksInertAndResetsOffset() {
        var state = InlineExpandedCardState(eventId: "evt_race", isExpired: false)
        state.dragOffsetX = 310
        state.isSigning = true

        state.finishDecision(eventStillPending: false, expiredNow: true)

        XCTAssertTrue(state.isExpired)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.dragOffsetX, 0)
    }

    func testSameEventRiskEscalationToRedResetsActiveDragAndRejectsStaleCallback() {
        var state = InlineExpandedCardState(eventId: "evt_esc", isExpired: false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = 180
        let gen = state.beginSwipeDecision()

        state.applySameEventUpdate(risk: .red, isExpired: false)

        XCTAssertFalse(state.isExpired)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_esc", generation: gen))
    }

    func testSameEventUpdateWhenExpiredMarksInertAndResetsDrag() {
        var state = InlineExpandedCardState(eventId: "evt_same_exp", isExpired: false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = -150
        let gen = state.beginSwipeDecision()

        state.applySameEventUpdate(risk: .orange, isExpired: true)

        XCTAssertTrue(state.isExpired)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertFalse(state.shouldExecuteDelayedDecision(eventId: "evt_same_exp", generation: gen))
    }

    func testSameEventNonRedUpdatePreservesActiveDrag() {
        var state = InlineExpandedCardState(eventId: "evt_nonred", isExpired: false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = 95

        state.applySameEventUpdate(risk: .orange, isExpired: false)

        XCTAssertFalse(state.isExpired)
        XCTAssertTrue(state.isDraggingHorizontally)
        XCTAssertEqual(state.dragOffsetX, 95)
    }

    // MARK: - Payload collapse/expand default state tests (#480)

    func testPayloadCollapsedByDefaultAndTogglesWithoutMutatingSwipeOrDecisionState() {
        var state = InlineExpandedCardState(eventId: "evt_payload", isExpired: false)
        XCTAssertFalse(state.isPayloadExpanded)

        let initialGen = state.swipeGeneration
        state.togglePayloadExpanded()
        XCTAssertTrue(state.isPayloadExpanded)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.dragOffsetX, 0)
        XCTAssertFalse(state.isDraggingHorizontally)
        XCTAssertNil(state.swipeFeedback)
        XCTAssertEqual(state.swipeGeneration, initialGen)

        state.togglePayloadExpanded()
        XCTAssertFalse(state.isPayloadExpanded)
        XCTAssertFalse(state.isSigning)
        XCTAssertEqual(state.swipeGeneration, initialGen)
    }

    func testDirectEventSwitchResetsPayloadExpandedToCollapsed() {
        var state = InlineExpandedCardState(eventId: "evt_a", isExpired: false)
        state.togglePayloadExpanded()
        XCTAssertTrue(state.isPayloadExpanded)

        state.resetForEvent(id: "evt_b", isExpired: false)
        XCTAssertEqual(state.activeEventId, "evt_b")
        XCTAssertFalse(state.isPayloadExpanded)
    }

    func testSameEventUpdatePreservesPayloadExpandedState() {
        var state = InlineExpandedCardState(eventId: "evt_same", isExpired: false)
        state.togglePayloadExpanded()
        XCTAssertTrue(state.isPayloadExpanded)

        state.applySameEventUpdate(risk: .orange, isExpired: false)
        XCTAssertTrue(state.isPayloadExpanded)

        state.applySameEventUpdate(risk: .red, isExpired: false)
        XCTAssertTrue(state.isPayloadExpanded)
    }

    func testExpandedPayloadFormattingPreservesFullUntruncatedLines() {
        let longLines = (1...25).map { "line-\($0)-sha256-0123456789abcdef0123456789abcdef" }.joined(separator: "\n")
        let rendered = DecodedPayload.quoteLinesForDisplay(longLines)
        XCTAssertTrue(rendered.contains("│ line-1-sha256-0123456789abcdef0123456789abcdef"))
        XCTAssertTrue(rendered.contains("│ line-25-sha256-0123456789abcdef0123456789abcdef"))
        XCTAssertEqual(rendered.components(separatedBy: "\n").count, 25)
    }

    @MainActor
    func testInlineExpandedCardViewHidesPayloadByDefaultAndShowsWhenExpanded() {
        let appState = AppState()
        let longPayloadEvent = GateEvent(
            id: "evt_view_480_long",
            cursor: 1,
            caller: "demo-agent",
            target: "openabdev/openab-sentinel",
            action: "Merge PR #483",
            title: "Collapse detail payload by default",
            reason: "Clean UX",
            bodyRef: "sha256:abc",
            scan: GateEvent.ScanSummary(hits: [:], escalated: false),
            risk: .none,
            expiry: Date().addingTimeInterval(3600),
            status: .pending,
            payload: DecodedPayload(
                kind: "github_pr_merge",
                preview: "head_sha: 133fcfb",
                fields: [
                    PayloadField(
                        label: "Commit body",
                        value: (1...25).map { "line-\($0)-untruncated-payload" }.joined(separator: "\n")
                    )
                ],
                truncated: false
            )
        )
        let emptyPayloadEvent = GateEvent(
            id: "evt_view_480_empty",
            cursor: 2,
            caller: "demo-agent",
            target: "openabdev/openab-sentinel",
            action: "Merge PR #483",
            title: "Collapse detail payload by default",
            reason: "Clean UX",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(hits: [:], escalated: false),
            risk: .none,
            expiry: Date().addingTimeInterval(3600),
            status: .pending,
            payload: nil
        )

        func renderedScrollContentHeight(for event: GateEvent, initialState: InlineExpandedCardState?) -> CGFloat {
            let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
            let window: UIWindow = scene.map { UIWindow(windowScene: $0) } ?? UIWindow(frame: CGRect(x: 0, y: 0, width: 390, height: 844))
            window.frame = CGRect(x: 0, y: 0, width: 390, height: 844)
            let view = InlineExpandedCardView(event: event, appState: appState, initialState: initialState) {}
            let host = UIHostingController(rootView: view)
            window.rootViewController = host
            window.makeKeyAndVisible()
            host.view.setNeedsLayout()
            host.view.layoutIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.2))
            func findScrollContentHeight(_ v: UIView) -> CGFloat {
                if let sv = v as? UIScrollView {
                    return sv.contentSize.height
                }
                for sub in v.subviews {
                    let h = findScrollContentHeight(sub)
                    if h > 0 { return h }
                }
                return 0
            }
            let h = findScrollContentHeight(host.view)
            window.isHidden = true
            return h
        }

        // Default state (initialState: nil -> collapsed): 25-line payload must NOT be rendered,
        // so scroll content height matches an identical event with payload == nil.
        let collapsedLongHeight = renderedScrollContentHeight(for: longPayloadEvent, initialState: nil)
        let collapsedEmptyHeight = renderedScrollContentHeight(for: emptyPayloadEvent, initialState: nil)
        XCTAssertGreaterThan(collapsedLongHeight, 0, "Detail ScrollView should lay out")
        XCTAssertEqual(
            collapsedLongHeight,
            collapsedEmptyHeight,
            accuracy: 2.0,
            "Collapsed detail view must not render the 25-line payload body by default"
        )

        // Expanded state (after togglePayloadExpanded): full 25-line payload renders inside ScrollView.
        var expandedState = InlineExpandedCardState(eventId: longPayloadEvent.id, isExpired: false)
        expandedState.togglePayloadExpanded()
        let expandedLongHeight = renderedScrollContentHeight(for: longPayloadEvent, initialState: expandedState)
        XCTAssertGreaterThan(
            expandedLongHeight,
            collapsedLongHeight + 300,
            "Expanded detail view must render the full untruncated 25-line payload"
        )
    }

    // MARK: - Localization & HTML cleanup checks

    func testNativeExpandedCardStringsExistInBothLocales() {
        XCTAssertEqual(L10n.t("action_collapse", .zhHant), "收起")
        XCTAssertEqual(L10n.t("action_collapse", .en), "Collapse")
        XCTAssertEqual(L10n.t("detail_expired_label", .zhHant), "已過期")
        XCTAssertEqual(L10n.t("detail_expired_label", .en), "Expired")
        XCTAssertTrue(L10n.f("detail_expiry_label", .zhHant, "12:00:00").contains("12:00:00"))
        XCTAssertTrue(L10n.f("detail_expiry_label", .en, "12:00:00").contains("12:00:00"))
        XCTAssertFalse(L10n.t("decision_approve_short", .zhHant).isEmpty)
        XCTAssertFalse(L10n.t("decision_approve_short", .en).isEmpty)
        XCTAssertFalse(L10n.t("decision_deny_short", .zhHant).isEmpty)
        XCTAssertFalse(L10n.t("decision_deny_short", .en).isEmpty)
        XCTAssertFalse(L10n.t("detail_locked_swipe_feedback", .zhHant).isEmpty)
        XCTAssertFalse(L10n.t("detail_locked_swipe_feedback", .en).isEmpty)
        XCTAssertFalse(L10n.t("detail_removed_remotely_banner", .zhHant).isEmpty)
        XCTAssertFalse(L10n.t("detail_removed_remotely_banner", .en).isEmpty)
        XCTAssertEqual(L10n.t("detail_payload_expand", .zhHant), "顯示 payload")
        XCTAssertEqual(L10n.t("detail_payload_expand", .en), "Show payload")
        XCTAssertEqual(L10n.t("detail_payload_collapse", .zhHant), "收合 payload")
        XCTAssertEqual(L10n.t("detail_payload_collapse", .en), "Hide payload")
    }

    func testPlaceholderHTMLHasNoDeadExpansionCodeAndPreservesBilingualAndExpiredContracts() throws {
        let bundle = Bundle(for: SentinelBridge.self)
        guard let url = bundle.url(forResource: "placeholder-card", withExtension: "html") else {
            return XCTFail("Missing placeholder-card.html in bundle")
        }
        let html = try String(contentsOf: url, encoding: .utf8)

        // Dead HTML expansion code removed (#329 R1 item 6)
        XCTAssertFalse(html.contains(".deck-card.is-expanded"))
        XCTAssertFalse(html.contains(".card-detail-scroll"))
        XCTAssertFalse(html.contains(".card-actions-sticky"))
        XCTAssertFalse(html.contains("setExpanded("))
        XCTAssertFalse(html.contains("collapseCard("))

        // #299 bilingual I18N and #305 expired grey card contract preserved
        XCTAssertTrue(html.contains("viewDetails: '看詳情'"))
        XCTAssertTrue(html.contains("viewDetails: 'Details'"))
        XCTAssertTrue(html.contains(".card.is-expired"))
        XCTAssertTrue(html.contains("filter: grayscale(1);"))
    }
}
