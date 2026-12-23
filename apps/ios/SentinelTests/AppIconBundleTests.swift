import XCTest
@testable import Sentinel

final class AppIconBundleTests: XCTestCase {
    func testAppIconDeclaredInInfoPlist() throws {
        let info = try XCTUnwrap(Bundle.main.infoDictionary, "Bundle.main.infoDictionary missing")
        let icons = try XCTUnwrap(info["CFBundleIcons"] as? [String: Any], "CFBundleIcons missing from Info.plist")
        let primary = try XCTUnwrap(icons["CFBundlePrimaryIcon"] as? [String: Any], "CFBundlePrimaryIcon missing")
        let iconName = try XCTUnwrap(primary["CFBundleIconName"] as? String, "CFBundleIconName missing")
        XCTAssertEqual(iconName, "AppIcon")
    }

    func testBundleDisplayNameIsSentinel() throws {
        let info = try XCTUnwrap(Bundle.main.infoDictionary, "Bundle.main.infoDictionary missing")
        let displayName = try XCTUnwrap(info["CFBundleDisplayName"] as? String, "CFBundleDisplayName missing from Info.plist")
        XCTAssertEqual(displayName, "Sentinel")
    }

    func testCompiledAssetsCarExistsInBundle() throws {
        let assetsURL = try XCTUnwrap(
            Bundle.main.url(forResource: "Assets", withExtension: "car"),
            "Compiled Assets.car must exist in Sentinel.app bundle"
        )
        let attrs = try FileManager.default.attributesOfItem(atPath: assetsURL.path)
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        XCTAssertGreaterThan(size, 0, "Assets.car must be non-empty")
    }

    func testAlternateAppIconPushouDeclaredInInfoPlist() throws {
        let info = try XCTUnwrap(Bundle.main.infoDictionary, "Bundle.main.infoDictionary missing")
        let icons = try XCTUnwrap(info["CFBundleIcons"] as? [String: Any], "CFBundleIcons missing from Info.plist")
        let alternates = try XCTUnwrap(
            icons["CFBundleAlternateIcons"] as? [String: Any],
            "CFBundleAlternateIcons missing from Info.plist"
        )
        let pushou = try XCTUnwrap(
            alternates["AppIconPushou"] as? [String: Any],
            "AppIconPushou missing from CFBundleAlternateIcons"
        )
        XCTAssertFalse(pushou.isEmpty, "AppIconPushou dictionary must not be empty")
    }
}
