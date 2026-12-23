import Foundation
import WebKit

/// Strictly typed bridge requests for the 2-method JS↔native action bridge.
struct SignDecisionRequest: Codable, Equatable {
    let eventId: String
    let decision: DecisionKind

    enum CodingKeys: String, CodingKey {
        case eventId
        case decision
    }
}

struct OpenEventRequest: Codable, Equatable {
    let id: String

    enum CodingKeys: String, CodingKey {
        case id
    }
}

enum BridgeMethod: String, CaseIterable {
    case signDecision
    case openEvent
}

enum BridgeError: Error, Equatable {
    case unknownMethod(String)
    case invalidPayload(String)
    case emptyIdentifier(String)
    case unexpectedFields(Set<String>)
}

enum BridgeAction: Equatable {
    case signDecision(SignDecisionRequest)
    case openEvent(OpenEventRequest)
}

protocol SentinelBridgeDelegate: AnyObject {
    func bridgeDidRequestSignDecision(_ request: SignDecisionRequest)
    func bridgeDidRequestOpenEvent(_ request: OpenEventRequest)
    func bridgeDidRejectMessage(_ error: BridgeError, method: String)
}

/// Enforces the hybrid bridge contract:
/// - Strictly exposes ONLY `signDecision(eventId, decision)` and `openEvent(id)`.
/// - Zero key material, APNs tokens, or credentials are ever exposed to JS.
/// - Passes `themeId` (owned by `libnearpush`) into the SPA cleanly.
final class SentinelBridge: NSObject, WKScriptMessageHandler {
    static let allowedMethods: Set<String> = Set(BridgeMethod.allCases.map(\.rawValue))

    private static let allowedSignDecisionKeys: Set<String> = ["eventId", "decision"]
    private static let allowedOpenEventKeys: Set<String> = ["id"]

    weak var delegate: SentinelBridgeDelegate?

    /// Parses and validates a raw bridge invocation against the strict 2-method allowlist.
    static func parse(method: String, body: Any) throws -> BridgeAction {
        guard allowedMethods.contains(method), let parsedMethod = BridgeMethod(rawValue: method) else {
            throw BridgeError.unknownMethod(method)
        }

        guard let dictionary = body as? [String: Any] else {
            throw BridgeError.invalidPayload("Expected JSON object for \(method)")
        }

        switch parsedMethod {
        case .signDecision:
            let extraKeys = Set(dictionary.keys).subtracting(allowedSignDecisionKeys)
            if !extraKeys.isEmpty {
                throw BridgeError.unexpectedFields(extraKeys)
            }
            guard let eventId = dictionary["eventId"] as? String else {
                throw BridgeError.invalidPayload("Missing string field 'eventId'")
            }
            guard !eventId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw BridgeError.emptyIdentifier("eventId")
            }
            guard let rawDecision = dictionary["decision"] as? String,
                  let decision = DecisionKind(rawValue: rawDecision) else {
                throw BridgeError.invalidPayload("Field 'decision' must be 'approve' or 'reject'")
            }
            return .signDecision(SignDecisionRequest(eventId: eventId, decision: decision))

        case .openEvent:
            let extraKeys = Set(dictionary.keys).subtracting(allowedOpenEventKeys)
            if !extraKeys.isEmpty {
                throw BridgeError.unexpectedFields(extraKeys)
            }
            guard let id = dictionary["id"] as? String else {
                throw BridgeError.invalidPayload("Missing string field 'id'")
            }
            guard !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw BridgeError.emptyIdentifier("id")
            }
            return .openEvent(OpenEventRequest(id: id))
        }
    }

    /// Registers strictly the two allowed script message handlers on the user content controller.
    func register(on userContentController: WKUserContentController) {
        for method in Self.allowedMethods.sorted() {
            userContentController.removeScriptMessageHandler(forName: method)
            userContentController.add(self, name: method)
        }
    }

    /// Unregisters handlers to avoid retain cycles when tearing down the WebView.
    func unregister(from userContentController: WKUserContentController) {
        for method in Self.allowedMethods {
            userContentController.removeScriptMessageHandler(forName: method)
        }
    }

    /// Generates the JS snippet used to hand the active `themeId` to the SPA.
    static func applyThemeJavaScript(themeId: ThemeID) -> String {
        let escaped = themeId.rawValue
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "window.SentinelApp && typeof window.SentinelApp.applyTheme === 'function' && window.SentinelApp.applyTheme(\"\(escaped)\");"
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        do {
            let action = try Self.parse(method: message.name, body: message.body)
            switch action {
            case .signDecision(let request):
                delegate?.bridgeDidRequestSignDecision(request)
            case .openEvent(let request):
                delegate?.bridgeDidRequestOpenEvent(request)
            }
        } catch let error as BridgeError {
            delegate?.bridgeDidRejectMessage(error, method: message.name)
        } catch {
            delegate?.bridgeDidRejectMessage(.invalidPayload(error.localizedDescription), method: message.name)
        }
    }
}
