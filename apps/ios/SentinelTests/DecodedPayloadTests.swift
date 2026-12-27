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

    func testNullPayloadDecodesEventWithNilPayload() throws {
        let json = """
        {
          "id": "evt_null_payload",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "開 issue",
          "title": "Null payload event",
          "reason": "Synthetic",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": null
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        XCTAssertEqual(event.id, "evt_null_payload")
        XCTAssertNil(event.payload)
    }

    func testUnknownExtraKeysInPayloadAndFieldsAreIgnored() throws {
        let json = """
        {
          "id": "evt_extra_keys",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "開 issue #1 評論",
          "title": "",
          "reason": "Synthetic",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": {
            "kind": "comment",
            "preview": "Hello",
            "unknown_top_level": { "nested": true },
            "fields": [
              { "label": "Comment", "value": "Hello world", "extra_field_meta": 42 }
            ]
          }
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        let payload = try XCTUnwrap(event.payload)
        XCTAssertEqual(payload.kind, "comment")
        XCTAssertEqual(payload.preview, "Hello")
        XCTAssertEqual(payload.fields, [PayloadField(label: "Comment", value: "Hello world")])
    }

    func testMalformedPayloadShapesDegradeToNilWithoutFailingEventDecode() throws {
        let malformedPayloads: [String] = [
            "\"not-an-object\"",
            "12345",
            "[\"array-instead-of-object\"]",
            "{}",
            "{ \"kind\": \"   \" }",
            "{ \"kind\": 999 }"
        ]

        for (index, badPayload) in malformedPayloads.enumerated() {
            let json = """
            {
              "id": "evt_bad_\(index)",
              "caller": "demo-agent",
              "target": "org/demo-repo",
              "action": "開 issue",
              "title": "Still decodes",
              "reason": "Synthetic",
              "risk": "orange",
              "expiry": "2030-01-01T00:00:00Z",
              "status": "pending",
              "payload": \(badPayload)
            }
            """.data(using: .utf8)!

            let event = try makeDecoder().decode(GateEvent.self, from: json)
            XCTAssertEqual(event.id, "evt_bad_\(index)")
            XCTAssertEqual(event.title, "Still decodes")
            XCTAssertNil(event.payload, "Expected nil payload for malformed JSON: \(badPayload)")
        }
    }

    func testMixedValidAndMalformedFieldsPreservesValidEntries() throws {
        let json = """
        {
          "id": "evt_mixed_fields",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "改 issue #7",
          "title": "Mixed fields",
          "reason": "Synthetic",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": {
            "kind": "patch_edit",
            "preview": "Mixed fields",
            "fields": [
              { "label": "Title", "value": "Mixed fields" },
              { "label": "", "value": "Empty label skipped" },
              { "label": "Body", "value": "" },
              { "label": "Broken", "value": 123 },
              "not-an-object",
              null,
              { "label": "State", "value": "open" }
            ],
            "truncated": "not-a-bool"
          }
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        let payload = try XCTUnwrap(event.payload)
        XCTAssertEqual(payload.kind, "patch_edit")
        XCTAssertFalse(payload.truncated)
        XCTAssertEqual(
            payload.fields,
            [
                PayloadField(label: "Title", value: "Mixed fields"),
                PayloadField(label: "State", value: "open")
            ]
        )
    }

    func testValidFieldsSurviveBeforeAndAfterEveryMalformedShape() throws {
        // Specifically catches any double-advance bug where a malformed element swallows the immediately following valid field.
        let malformedShapes: [(name: String, json: String)] = [
            ("empty_label", "{ \"label\": \"\", \"value\": \"skipped\" }"),
            ("whitespace_label", "{ \"label\": \"   \", \"value\": \"skipped\" }"),
            ("empty_value", "{ \"label\": \"Body\", \"value\": \"\" }"),
            ("wrong_type_value", "{ \"label\": \"Broken\", \"value\": 123 }"),
            ("wrong_type_label", "{ \"label\": 456, \"value\": \"nope\" }"),
            ("string_element", "\"not-an-object\""),
            ("number_element", "42"),
            ("array_element", "[1, 2, 3]"),
            ("null_element", "null")
        ]

        for (name, bad) in malformedShapes {
            let json = """
            {
              "id": "evt_order_\(name)",
              "caller": "demo-agent",
              "target": "org/demo-repo",
              "action": "改 issue #9",
              "title": "Order check",
              "reason": "Synthetic",
              "risk": "none",
              "expiry": "2030-01-01T00:00:00Z",
              "status": "pending",
              "payload": {
                "kind": "patch_edit",
                "fields": [
                  { "label": "Before", "value": "keep-before" },
                  \(bad),
                  { "label": "After", "value": "keep-after" }
                ]
              }
            }
            """.data(using: .utf8)!

            let event = try makeDecoder().decode(GateEvent.self, from: json)
            let payload = try XCTUnwrap(event.payload, "Expected payload for shape: \(name)")
            XCTAssertEqual(
                payload.fields,
                [
                    PayloadField(label: "Before", value: "keep-before"),
                    PayloadField(label: "After", value: "keep-after")
                ],
                "Valid neighbor fields must survive malformed shape: \(name)"
            )
        }
    }

    func testDeeplyNestedMalformedFieldRetainsSurroundingValidEntries() throws {
        // 55 levels of nested JSON objects and arrays inside `fields`.
        let depth = 55
        let nestedObject = String(repeating: "{\"a\":", count: depth) + "1" + String(repeating: "}", count: depth)
        let nestedArray = String(repeating: "[", count: depth) + "1" + String(repeating: "]", count: depth)
        let json = """
        {
          "id": "evt_deep_nested",
          "caller": "demo-agent",
          "target": "org/demo-repo",
          "action": "改 issue #10",
          "title": "Deep nesting check",
          "reason": "Synthetic",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "payload": {
            "kind": "patch_edit",
            "fields": [
              { "label": "First", "value": "before-deep" },
              \(nestedObject),
              { "label": "Middle", "value": "between-deep" },
              \(nestedArray),
              { "label": "Last", "value": "after-deep" }
            ]
          }
        }
        """.data(using: .utf8)!

        let event = try makeDecoder().decode(GateEvent.self, from: json)
        let payload = try XCTUnwrap(event.payload)
        XCTAssertEqual(
            payload.fields,
            [
                PayloadField(label: "First", value: "before-deep"),
                PayloadField(label: "Middle", value: "between-deep"),
                PayloadField(label: "Last", value: "after-deep")
            ]
        )
    }
}
