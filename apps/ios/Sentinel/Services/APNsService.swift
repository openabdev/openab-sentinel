import Foundation

/// Minimal APNs wake-up payload: contains only routing metadata (`eventId`, `action`, `target`).
/// Sensitive body/diff content is NEVER sent through Apple Push Notification service.
struct APNsWakePayload: Codable, Equatable {
    let eventId: String
    let action: String
    let target: String

    enum CodingKeys: String, CodingKey {
        case eventId = "event_id"
        case action
        case target
    }
}

/// Contract for APNs registration and notification tap deep-link routing to `openEvent(id)`.
protocol APNsServiceProtocol: AnyObject {
    var currentTokenHex: String? { get }
    var onOpenEvent: ((String) -> Void)? { get set }

    func registerForRemoteNotifications() async -> String?
    func handleNotificationTap(payload: APNsWakePayload)
}

/// Stub mock APNs service for the skeleton app and unit tests.
final class MockAPNsService: APNsServiceProtocol {
    private(set) var currentTokenHex: String?
    var onOpenEvent: ((String) -> Void)?

    func registerForRemoteNotifications() async -> String? {
        let token = "apns-stub-token-disabled-pilot"
        currentTokenHex = token
        return token
    }

    func handleNotificationTap(payload: APNsWakePayload) {
        onOpenEvent?(payload.eventId)
    }
}
