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
}
