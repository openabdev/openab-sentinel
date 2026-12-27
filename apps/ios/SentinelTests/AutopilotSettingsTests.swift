import XCTest
@testable import Sentinel

final class AutopilotSettingsTests: XCTestCase {
    private let sampleJSON = """
    {
      "mode": "green",
      "pending_window_secs": 15,
      "policy_generation": 4,
      "orange_locked": true,
      "active_scope": [
        {
          "grant_id": "grant:0123456789abcdef",
          "identity": "muse",
          "route": "discord",
          "methods": ["POST"],
          "paths": ["/api/v10/channels/*/messages"],
          "tiers": ["green"]
        }
      ]
    }
    """

    func testDecodeAutopilotStatusResponse() throws {
        let data = Data(sampleJSON.utf8)
        let status = try JSONDecoder().decode(AutopilotStatusResponse.self, from: data)
        XCTAssertEqual(status.mode, .green)
        XCTAssertEqual(status.pendingWindowSecs, 15)
        XCTAssertEqual(status.policyGeneration, 4)
        XCTAssertTrue(status.orangeLocked)
        XCTAssertEqual(status.activeScope.count, 1)
        XCTAssertEqual(status.activeScope[0].route, "discord")
        XCTAssertEqual(status.activeScope[0].methods, ["POST"])
    }

    func testCanonicalAutopilotPreimageMatchesContract() throws {
        let preimage = try AutopilotCanonicalPayload.buildPreimage(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev-1",
            keyId: "key-1",
            changeId: "chg-1",
            mode: .green,
            signedAt: "2026-12-27T00:00:00Z"
        )
        let expected = "sentinel-gate-autopilot-v1\nsentinel.example.ts.net\ndev-1\nkey-1\nchg-1\ngreen\n2026-12-27T00:00:00Z\n"
        XCTAssertEqual(String(decoding: preimage, as: UTF8.self), expected)
    }

    func testRejectsNewlineInPreimageField() {
        XCTAssertThrowsError(
            try AutopilotCanonicalPayload.buildPreimage(
                rpId: "sentinel.example.ts.net",
                deviceId: "dev\n1",
                keyId: "key-1",
                changeId: "chg-1",
                mode: .green,
                signedAt: "2026-12-27T00:00:00Z"
            )
        )
    }

    func testToggleRequestEncodesSnakeCaseKeys() throws {
        let req = SignedAutopilotToggleRequest(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev-1",
            keyId: "key-1",
            changeId: "chg-1",
            mode: .off,
            signedAt: "2026-12-27T00:00:00Z",
            signatureDerB64: "AAAA",
            ownerPresenceVerified: true
        )
        let data = try JSONEncoder().encode(req)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["rp_id"] as? String, "sentinel.example.ts.net")
        XCTAssertEqual(obj["device_id"] as? String, "dev-1")
        XCTAssertEqual(obj["key_id"] as? String, "key-1")
        XCTAssertEqual(obj["change_id"] as? String, "chg-1")
        XCTAssertEqual(obj["mode"] as? String, "off")
        XCTAssertEqual(obj["signed_at"] as? String, "2026-12-27T00:00:00Z")
        XCTAssertEqual(obj["signature_der_b64"] as? String, "AAAA")
        XCTAssertEqual(obj["owner_presence_verified"] as? Bool, true)
    }
}
