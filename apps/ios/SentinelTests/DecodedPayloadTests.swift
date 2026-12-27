import XCTest
@testable import Sentinel

final class DecodedPayloadTests: XCTestCase {
    private func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    func testDecodesEventWithPayloadAndTruncatedFlag() throws {
        let json = """
        {
          "id": "evt_272_ios",
          "cursor": 9,
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "開 issue #42 評論",
          "title": "",
          "reason": "Synthetic comment update",
          "payload_ref": "sha256:abc123",
          "risk": "orange",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": {
            "kind": "comment",
            "preview": "First line of comment",
            "fields": [
              { "label": "Comment", "value": "First line of comment\\n<b>plain text only</b>" }
            ],
            "truncated": true
          }
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        let payload = try XCTUnwrap(event.payload)
        XCTAssertEqual(payload.kind, "comment")
        XCTAssertEqual(payload.preview, "First line of comment")
        XCTAssertEqual(payload.fields.count, 1)
        XCTAssertEqual(payload.fields[0].label, "Comment")
        XCTAssertEqual(payload.fields[0].value, "First line of comment\n<b>plain text only</b>")
        XCTAssertTrue(payload.truncated)
    }

    func testDecodesLegacyEventWithoutPayloadField() throws {
        let json = """
        {
          "id": "evt_legacy_ios",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "開 issue",
          "title": "Legacy title",
          "reason": "Legacy reason",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending"
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        XCTAssertNil(event.payload)
    }

    func testCardPreviewDeduplicatesTitleAndTruncatesSafely() {
        let payload = DecodedPayload(
            kind: "issue_create",
            preview: "Synthetic issue title",
            fields: [PayloadField(label: "Title", value: "Synthetic issue title")]
        )
        XCTAssertNil(payload.cardPreviewLine(existingTitle: "Synthetic issue title"))
        XCTAssertEqual(payload.cardPreviewLine(existingTitle: ""), "Synthetic issue title")

        let longEmoji = String(repeating: "🚀", count: 25)
        let truncated = DecodedPayload.truncatePlainText(longEmoji, maxChars: 10)
        XCTAssertTrue(truncated.hasSuffix("…"))
        XCTAssertEqual(truncated.count, 11)
    }

    func testWebViewSpaJavaScriptStripsPayloadFields() throws {
        let event = GateEvent(
            id: "evt_spa_strip",
            cursor: 1,
            caller: "demo-agent",
            target: "org/demo-repo",
            action: "開 issue #42 評論",
            title: "",
            reason: "Synthetic",
            bodyRef: "sha256:abc",
            scan: GateEvent.ScanSummary(),
            risk: .orange,
            expiry: Date(timeIntervalSince1970: 1_900_000_000),
            status: .pending,
            visibility: "private",
            payload: DecodedPayload(
                kind: "comment",
                preview: "Short preview",
                fields: [PayloadField(label: "Comment", value: "SECRET_FULL_BODY_DO_NOT_ENTER_WEBVIEW")],
                truncated: true
            )
        )

        let js = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [event]))
        XCTAssertTrue(js.contains("\"kind\":\"comment\""))
        XCTAssertTrue(js.contains("\"preview\":\"Short preview\""))
        XCTAssertTrue(js.contains("\"truncated\":true"))
        XCTAssertFalse(js.contains("\"fields\""))
        XCTAssertFalse(js.contains("SECRET_FULL_BODY_DO_NOT_ENTER_WEBVIEW"))
    }

    func testQuotesMultilineSpoofAttemptsWithLinePrefix() {
        XCTAssertEqual(DecodedPayload.untrustedSectionHeading, "請求內容（未信任輸入）")
        let spoof = "Hello\nPattern 掃描\nAPPROVED"
        XCTAssertEqual(
            DecodedPayload.quoteLinesForDisplay(spoof),
            "│ Hello\n│ Pattern 掃描\n│ APPROVED"
        )
    }

    func testPreservesLongBodyUntruncatedForFullScrollDetail() throws {
        let longBody = String(repeating: "a", count: 20_000)
        let json = """
        {
          "id": "evt_long_ios",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "開 issue #272 評論",
          "title": "",
          "reason": "Long synthetic comment",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": {
            "kind": "comment",
            "preview": "\(String(repeating: "a", count: 120))…",
            "fields": [
              { "label": "Comment", "value": "\(longBody)" }
            ]
          }
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        let payload = try XCTUnwrap(event.payload)
        XCTAssertEqual(payload.fields[0].value.count, 20_000)
        XCTAssertFalse(payload.truncated)
    }
}
