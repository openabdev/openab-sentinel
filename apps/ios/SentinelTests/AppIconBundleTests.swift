import UIKit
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

        let data = try Data(contentsOf: assetsURL)
        XCTAssertGreaterThan(data.count, 8, "Assets.car must contain a valid compiled header")
        let header = String(data: data.prefix(8), encoding: .ascii)
        XCTAssertEqual(header, "BOMStore", "Assets.car must be a valid compiled asset catalog (BOMStore)")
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
        let pushouIconName = try XCTUnwrap(
            pushou["CFBundleIconName"] as? String,
            "AppIconPushou CFBundleIconName missing"
        )
        XCTAssertEqual(pushouIconName, "AppIconPushou")
    }

    func testPreviewThumbnailImagesLoadFromBundle() throws {
        let shaobing = try XCTUnwrap(
            UIImage(named: "IconPreviewShaobing", in: Bundle.main, compatibleWith: nil),
            "IconPreviewShaobing preview thumbnail must load from Assets.car"
        )
        let pushou = try XCTUnwrap(
            UIImage(named: "IconPreviewPushou", in: Bundle.main, compatibleWith: nil),
            "IconPreviewPushou preview thumbnail must load from Assets.car"
        )
        XCTAssertGreaterThan(shaobing.size.width, 0)
        XCTAssertGreaterThan(shaobing.size.height, 0)
        XCTAssertGreaterThan(pushou.size.width, 0)
        XCTAssertGreaterThan(pushou.size.height, 0)
    }
}
