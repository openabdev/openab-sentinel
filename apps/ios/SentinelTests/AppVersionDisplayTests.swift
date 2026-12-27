import XCTest
@testable import Sentinel

final class AppVersionDisplayTests: XCTestCase {
    func testFormattedWithShortVersionAndBuild() {
        XCTAssertEqual(
            AppVersionDisplay.formatted(shortVersion: "0.1.0", buildNumber: "202612272200"),
            "0.1.0 (202612272200)"
        )
    }

    func testFormattedTrimsWhitespace() {
        XCTAssertEqual(
            AppVersionDisplay.formatted(shortVersion: " 0.1.0 ", buildNumber: " 202612272200 \n"),
            "0.1.0 (202612272200)"
        )
    }

    func testFormattedWithMissingBuildNumber() {
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "0.1.0", buildNumber: nil), "0.1.0")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "0.1.0", buildNumber: ""), "0.1.0")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "0.1.0", buildNumber: "   "), "0.1.0")
    }

    func testFormattedWithMissingShortVersion() {
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: nil, buildNumber: "202612272200"), "202612272200")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "", buildNumber: "202612272200"), "202612272200")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "  \t ", buildNumber: "202612272200"), "202612272200")
    }

    func testFormattedWithBothMissing() {
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: nil, buildNumber: nil), "—")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "", buildNumber: ""), "—")
        XCTAssertEqual(AppVersionDisplay.formatted(shortVersion: "   ", buildNumber: "\n"), "—")
    }

    func testFormattedReadsMainBundle() {
        let value = AppVersionDisplay.formatted(bundle: .main)
        XCTAssertFalse(value.isEmpty)
        XCTAssertNotEqual(value, "—")
    }
}
