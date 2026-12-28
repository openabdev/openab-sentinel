import Foundation

enum ConnectionTransportMode: String, Equatable {
    case websocket = "WebSocket"
    case apns = "APNs"
    case demo = "Demo"
}

enum ConnectionIndicatorTone: String, Equatable {
    case green
    case amber
    case red
    case grey

    var colorHex: String {
        switch self {
        case .green: return "#22C55E"
        case .amber: return "#F59E0B"
        case .red: return "#EF4444"
        case .grey: return "#9CA3AF"
        }
    }
}

enum ConnectionPhase: String, Equatable {
    case demo
    case noProfile
    case connecting
    case connected
    case reconnecting
    case disconnected
}

struct ConnectionStatusSnapshot: Equatable {
    let phase: ConnectionPhase
    let transportMode: ConnectionTransportMode
    let endpointURL: String?
    let profileLabel: String?
    let lastConnectedAt: Date?
    let lastError: String?

    init(
        phase: ConnectionPhase,
        transportMode: ConnectionTransportMode,
        endpointURL: String? = nil,
        profileLabel: String? = nil,
        lastConnectedAt: Date? = nil,
        lastError: String? = nil
    ) {
        self.phase = phase
        self.transportMode = transportMode
        self.endpointURL = endpointURL
        self.profileLabel = profileLabel
        self.lastConnectedAt = lastConnectedAt
        self.lastError = lastError
    }
}

struct ConnectionStatusPresentation: Equatable {
    let tone: ConnectionIndicatorTone
    let colorHex: String
    let statusLabel: String
    let endpointShortLabel: String
    let chipText: String
    let transportLabel: String
    let endpointDisplayURL: String
    let lastConnectedText: String
    let lastErrorText: String?
}

enum ConnectionStatusFormatter {
    private static let maxShortLabelLength = 26

    static func shortEndpointLabel(endpointURL: String?, profileLabel: String? = nil) -> String {
        let raw = endpointURL?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let parsedHost = raw.isEmpty ? nil : extractHostLabel(raw)
        let fallback = profileLabel?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let chosen = parsedHost ?? (fallback?.isEmpty == false ? fallback : nil) else {
            return "Not paired"
        }
        return truncate(chosen, maxLength: maxShortLabelLength)
    }

    private static func extractHostLabel(_ raw: String) -> String? {
        let candidate = raw.contains("://") ? raw : "https://\(raw)"
        guard let components = URLComponents(string: candidate),
              let host = components.host?.trimmingCharacters(in: .whitespacesAndNewlines),
              !host.isEmpty else {
            return fallbackHostExtract(raw)
        }
        let scheme = components.scheme?.lowercased() ?? ""
        if let port = components.port {
            let isDefault = (scheme == "https" && port == 443)
                || (scheme == "http" && port == 80)
                || (scheme == "wss" && port == 443)
                || (scheme == "ws" && port == 80)
            if !isDefault {
                return "\(host):\(port)"
            }
        }
        return host
    }

    private static func fallbackHostExtract(_ raw: String) -> String? {
        let noScheme: Substring
        if let range = raw.range(of: "://") {
            noScheme = raw[range.upperBound...]
        } else {
            noScheme = raw[...]
        }
        let hostPart = noScheme
            .split(whereSeparator: { $0 == "/" || $0 == "?" || $0 == "#" })
            .first
            .map(String.init)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return (hostPart?.isEmpty == false) ? hostPart : nil
    }

    private static func truncate(_ value: String, maxLength: Int) -> String {
        guard value.count > maxLength else { return value }
        return String(value.prefix(maxLength - 1)) + "…"
    }

    static func formatTimestamp(_ date: Date?) -> String {
        guard let date else { return "Never" }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter.string(from: date)
    }

    static func resolvePhase(
        isDemoMode: Bool,
        isPaired: Bool,
        keyPresent: Bool = true,
        connectionMode: ConnectionMode,
        transportBoundToActiveEndpoint: Bool = true,
        wsConnected: Bool,
        wsConnecting: Bool,
        wsHasConnectedInSession: Bool,
        wsReconnectExhausted: Bool = false,
        wsDisconnectDetail: String?,
        apnsRegistrationState: APNsRegistrationState,
        apnsTokenSyncState: APNsTokenSyncState,
        apnsSyncMatchesActiveTarget: Bool = true,
        apnsFailureMatchesActiveTarget: Bool = true,
        apnsSyncInFlightMatchesActiveTarget: Bool = false
    ) -> (phase: ConnectionPhase, lastError: String?) {
        if isDemoMode {
            return (.demo, nil)
        }
        guard isPaired else {
            return (.noProfile, nil)
        }
        guard keyPresent else {
            return (.disconnected, "Device key missing — re-pair required")
        }

        let ws = resolveWebSocketPhase(
            transportBoundToActiveEndpoint: transportBoundToActiveEndpoint,
            wsConnected: wsConnected,
            wsConnecting: wsConnecting,
            wsHasConnectedInSession: wsHasConnectedInSession,
            wsReconnectExhausted: wsReconnectExhausted,
            wsDisconnectDetail: wsDisconnectDetail
        )

        switch connectionMode {
        case .websocket:
            return ws

        case .apns:
            let apns = resolveAPNsPhase(
                apnsRegistrationState: apnsRegistrationState,
                apnsTokenSyncState: apnsTokenSyncState,
                apnsSyncMatchesActiveTarget: apnsSyncMatchesActiveTarget,
                apnsFailureMatchesActiveTarget: apnsFailureMatchesActiveTarget,
                apnsSyncInFlightMatchesActiveTarget: apnsSyncInFlightMatchesActiveTarget
            )
            // In .apns mode, foreground live transitions require the foreground WebSocket
            // AND background wakeups require APNs token sync. Never show green .connected
            // unless both are healthy; surface the worst phase (.disconnected > .reconnecting
            // > .connecting > .connected).
            if ws.phase == .disconnected {
                return (.disconnected, ws.lastError ?? apns.lastError ?? "Event stream disconnected")
            }
            if apns.phase == .disconnected {
                return apns
            }
            if ws.phase == .reconnecting || ws.phase == .connecting {
                return ws
            }
            return apns
        }
    }

    private static func resolveWebSocketPhase(
        transportBoundToActiveEndpoint: Bool,
        wsConnected: Bool,
        wsConnecting: Bool,
        wsHasConnectedInSession: Bool,
        wsReconnectExhausted: Bool,
        wsDisconnectDetail: String?
    ) -> (phase: ConnectionPhase, lastError: String?) {
        if wsConnected {
            if transportBoundToActiveEndpoint {
                return (.connected, nil)
            }
            return (.disconnected, "Transport endpoint mismatch")
        }
        let detail = wsDisconnectDetail?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanDetail = (detail?.isEmpty == false) ? detail : nil
        if wsReconnectExhausted {
            let detailText = cleanDetail ?? "Connection failed"
            return (.disconnected, "\(detailText) — Retrying automatically…")
        }
        if wsConnecting && wsHasConnectedInSession {
            return (.reconnecting, cleanDetail)
        }
        if wsConnecting {
            return (cleanDetail != nil ? .reconnecting : .connecting, cleanDetail)
        }
        return (.disconnected, cleanDetail)
    }

    private static func resolveAPNsPhase(
        apnsRegistrationState: APNsRegistrationState,
        apnsTokenSyncState: APNsTokenSyncState,
        apnsSyncMatchesActiveTarget: Bool,
        apnsFailureMatchesActiveTarget: Bool,
        apnsSyncInFlightMatchesActiveTarget: Bool
    ) -> (phase: ConnectionPhase, lastError: String?) {
        let notSyncedMessage = "APNs token not synced for active endpoint"
        switch apnsRegistrationState {
        case .registered(let registeredToken):
            switch apnsTokenSyncState {
            case .synced(let syncedToken):
                if apnsSyncMatchesActiveTarget && syncedToken == registeredToken {
                    return (.connected, nil)
                }
                return apnsSyncInFlightMatchesActiveTarget
                    ? (.connecting, nil)
                    : (.disconnected, notSyncedMessage)
            case .idle:
                return apnsSyncInFlightMatchesActiveTarget
                    ? (.connecting, nil)
                    : (.disconnected, notSyncedMessage)
            case .failed(let message):
                if apnsFailureMatchesActiveTarget {
                    return (.disconnected, message)
                }
                return apnsSyncInFlightMatchesActiveTarget
                    ? (.connecting, nil)
                    : (.disconnected, notSyncedMessage)
            }
        case .idle:
            return apnsSyncInFlightMatchesActiveTarget
                ? (.connecting, nil)
                : (.disconnected, notSyncedMessage)
        case .denied:
            return (.disconnected, "Push notifications denied")
        case .failed(let message):
            return (.disconnected, message)
        }
    }

    static func present(_ snapshot: ConnectionStatusSnapshot) -> ConnectionStatusPresentation {
        let tone: ConnectionIndicatorTone
        let statusLabel: String
        let endpointShortLabel: String
        let endpointDisplayURL: String
        let transportLabel: String
        let trimmedURL = snapshot.endpointURL?.trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyURL = (trimmedURL?.isEmpty == false) ? trimmedURL! : "None"

        switch snapshot.phase {
        case .demo:
            tone = .grey
            statusLabel = "Demo (Offline)"
            endpointShortLabel = "Demo"
            endpointDisplayURL = "Demo (local only)"
            transportLabel = ConnectionTransportMode.demo.rawValue
        case .noProfile:
            tone = .grey
            statusLabel = "No profile"
            endpointShortLabel = "Not paired"
            endpointDisplayURL = "None"
            transportLabel = snapshot.transportMode.rawValue
        case .connecting:
            tone = .amber
            statusLabel = "Connecting…"
            endpointShortLabel = shortEndpointLabel(endpointURL: snapshot.endpointURL, profileLabel: snapshot.profileLabel)
            endpointDisplayURL = nonEmptyURL
            transportLabel = snapshot.transportMode.rawValue
        case .connected:
            tone = .green
            statusLabel = "Connected"
            endpointShortLabel = shortEndpointLabel(endpointURL: snapshot.endpointURL, profileLabel: snapshot.profileLabel)
            endpointDisplayURL = nonEmptyURL
            transportLabel = snapshot.transportMode.rawValue
        case .reconnecting:
            tone = .amber
            statusLabel = "Reconnecting…"
            endpointShortLabel = shortEndpointLabel(endpointURL: snapshot.endpointURL, profileLabel: snapshot.profileLabel)
            endpointDisplayURL = nonEmptyURL
            transportLabel = snapshot.transportMode.rawValue
        case .disconnected:
            tone = .red
            statusLabel = "Disconnected"
            endpointShortLabel = shortEndpointLabel(endpointURL: snapshot.endpointURL, profileLabel: snapshot.profileLabel)
            endpointDisplayURL = nonEmptyURL
            transportLabel = snapshot.transportMode.rawValue
        }

        let chipText: String
        switch snapshot.phase {
        case .demo:
            chipText = "Demo (Offline)"
        case .noProfile:
            chipText = "Not paired"
        default:
            chipText = "\(endpointShortLabel) · \(statusLabel)"
        }

        let cleanError = snapshot.lastError?.trimmingCharacters(in: .whitespacesAndNewlines)
        return ConnectionStatusPresentation(
            tone: tone,
            colorHex: tone.colorHex,
            statusLabel: statusLabel,
            endpointShortLabel: endpointShortLabel,
            chipText: chipText,
            transportLabel: transportLabel,
            endpointDisplayURL: endpointDisplayURL,
            lastConnectedText: formatTimestamp(snapshot.lastConnectedAt),
            lastErrorText: (cleanError?.isEmpty == false) ? cleanError : nil
        )
    }
}
