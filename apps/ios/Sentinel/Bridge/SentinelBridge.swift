import Foundation
import WebKit

/// Strictly typed bridge requests for the allowlisted JS↔native action bridge.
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

struct DismissExpiredRequest: Codable, Equatable {
    let id: String

    enum CodingKeys: String, CodingKey {
        case id
    }
}

enum BridgeMethod: String, CaseIterable {
    case signDecision
    case openEvent
    case dismissExpired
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
    case dismissExpired(DismissExpiredRequest)
}

protocol SentinelBridgeDelegate: AnyObject {
    func bridgeDidRequestSignDecision(_ request: SignDecisionRequest)
    func bridgeDidRequestOpenEvent(_ request: OpenEventRequest)
    func bridgeDidRequestDismissExpired(_ request: DismissExpiredRequest)
    func bridgeDidRejectMessage(_ error: BridgeError, method: String)
}

/// Enforces the hybrid bridge contract:
/// - Strictly exposes ONLY `signDecision(eventId, decision)`, `openEvent(id)`, and local-only `dismissExpired(id)`.
/// - Zero key material, APNs tokens, or credentials are ever exposed to JS.
/// - Passes `themeId` (owned by `sentinel-gate-core`) into the SPA cleanly.
final class SentinelBridge: NSObject, WKScriptMessageHandler {
    static let allowedMethods: Set<String> = Set(BridgeMethod.allCases.map(\.rawValue))

    private static let allowedSignDecisionKeys: Set<String> = ["eventId", "decision"]
    private static let allowedOpenEventKeys: Set<String> = ["id"]
    private static let allowedDismissExpiredKeys: Set<String> = ["id"]

    weak var delegate: SentinelBridgeDelegate?

    /// Parses and validates a raw bridge invocation against the strict method allowlist.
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
                throw BridgeError.invalidPayload("Field 'decision' must be 'approve' or 'deny'")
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

        case .dismissExpired:
            let extraKeys = Set(dictionary.keys).subtracting(allowedDismissExpiredKeys)
            if !extraKeys.isEmpty {
                throw BridgeError.unexpectedFields(extraKeys)
            }
            guard let id = dictionary["id"] as? String else {
                throw BridgeError.invalidPayload("Missing string field 'id'")
            }
            guard !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw BridgeError.emptyIdentifier("id")
            }
            return .dismissExpired(DismissExpiredRequest(id: id))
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

    /// Safely encodes any string as a JSON literal safe for inline JavaScript and HTML `<script>` contexts.
    static func jsonStringLiteral(_ value: String) -> String {
        let encoder = JSONEncoder()
        let raw: String
        if let data = try? encoder.encode(value),
           let encoded = String(data: data, encoding: .utf8) {
            raw = encoded
        } else {
            raw = "\"\""
        }
        return sanitizeForScriptContext(raw)
    }

    /// Escapes sequences that could prematurely terminate an HTML `<script>` block or break JS parsing.
    static func sanitizeForScriptContext(_ json: String) -> String {
        json
            .replacingOccurrences(of: "</", with: "<\\/")
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028")
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029")
    }

    /// Generates the JS snippet used to hand the active `themeId` to the SPA.
    static func applyThemeJavaScript(themeId: ThemeID) -> String {
        let literal = jsonStringLiteral(themeId.rawValue)
        return "window.SentinelApp && typeof window.SentinelApp.applyTheme === 'function' && window.SentinelApp.applyTheme(\(literal));"
    }

    /// Generates the JS snippet used to apply the canonical color palette and light/dark mode to the SPA.
    static func applyColorPaletteJavaScript(
        theme: AppTheme,
        appearance: AppearanceMode,
        isDark: Bool
    ) -> String {
        let payload = theme.palette(isDark: isDark).webViewPayload(
            theme: theme,
            appearance: appearance,
            isDark: isDark
        )
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
              let json = String(data: data, encoding: .utf8) else {
            return "window.SentinelApp && typeof window.SentinelApp.applyColorPalette === 'function' && window.SentinelApp.applyColorPalette({});"
        }
        return "window.SentinelApp && typeof window.SentinelApp.applyColorPalette === 'function' && window.SentinelApp.applyColorPalette(\(sanitizeForScriptContext(json)));"
    }

    /// Minimal WebView DTO stripping `payload.fields` so full caller-supplied body never enters JS (`#274` R1 B11 F3).
    private struct SpaGateEvent: Encodable {
        let id: String
        let cursor: Int64
        let caller: String
        let target: String
        let action: String
        let title: String
        let reason: String
        let bodyRef: String?
        let scan: GateEvent.ScanSummary
        let risk: GateEvent.RiskLevel
        let expiry: Date
        let status: EventStatus
        let visibility: String?
        let rawAction: String?
        let payload: DecodedPayload.SpaPreview?
        let autopilotDeadlineAt: Date?
        let tierSource: String?
        let githubLogin: String?

        init(_ event: GateEvent) {
            self.id = event.id
            self.cursor = event.cursor
            self.caller = event.caller
            self.target = event.target
            self.action = event.action
            self.title = event.title
            self.reason = event.reason
            self.bodyRef = event.bodyRef
            self.scan = event.scan
            self.risk = event.risk
            self.expiry = event.expiry
            self.status = event.status
            self.visibility = event.visibility
            self.rawAction = event.rawAction
            self.payload = event.payload?.spaPreview
            self.autopilotDeadlineAt = event.autopilotDeadlineAt
            self.tierSource = event.tierSource
            self.githubLogin = event.githubLogin
        }

        enum CodingKeys: String, CodingKey {
            case id
            case cursor
            case caller
            case target
            case action
            case title
            case reason
            case bodyRef = "payload_ref"
            case scan
            case risk
            case expiry
            case status
            case visibility
            case rawAction = "raw_action"
            case payload
            case autopilotDeadlineAt = "autopilot_deadline_at"
            case tierSource = "tier_source"
            case githubLogin = "github_login"
        }
    }

    /// Generates the JS snippet used to push Gate events to the SPA safely via JSON encoding.
    static func setEventsJavaScript(events: [GateEvent]) -> String? {
        let encoder = JSONEncoder()
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        encoder.dateEncodingStrategy = .custom { date, enc in
            var container = enc.singleValueContainer()
            try container.encode(formatter.string(from: date))
        }
        let spaEvents = events.map(SpaGateEvent.init)
        guard let data = try? encoder.encode(spaEvents),
              let json = String(data: data, encoding: .utf8) else {
            return nil
        }
        let safeJSON = sanitizeForScriptContext(json)
        return "window.SentinelApp && typeof window.SentinelApp.setEvents === 'function' && window.SentinelApp.setEvents(\(safeJSON));"
    }

    /// Generates the JS snippet used to update swipe direction configuration safely via JSON encoding.
    static func setSwipeConfigJavaScript(swapSwipeDirection: Bool) -> String {
        let payload = ["swapSwipeDirection": swapSwipeDirection]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else {
            return "window.SentinelApp && typeof window.SentinelApp.setSwipeConfig === 'function' && window.SentinelApp.setSwipeConfig({\"swapSwipeDirection\":false});"
        }
        return "window.SentinelApp && typeof window.SentinelApp.setSwipeConfig === 'function' && window.SentinelApp.setSwipeConfig(\(sanitizeForScriptContext(json)));"
    }

    /// Generates the JS snippet used to update the card deck UI locale (`zh-Hant` / `en`).
    static func setLocaleJavaScript(language: AppLanguage) -> String {
        let literal = jsonStringLiteral(language.rawValue)
        return "window.SentinelApp && typeof window.SentinelApp.setLocale === 'function' && window.SentinelApp.setLocale(\(literal));"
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
            case .dismissExpired(let request):
                delegate?.bridgeDidRequestDismissExpired(request)
            }
        } catch let error as BridgeError {
            delegate?.bridgeDidRejectMessage(error, method: message.name)
        } catch {
            delegate?.bridgeDidRejectMessage(.invalidPayload(error.localizedDescription), method: message.name)
        }
    }
}
