import XCTest
@testable import Sentinel

final class ConnectionStatusTests: XCTestCase {

    func testPresentMapsAllPhasesToExpectedTonesAndLabels() {
        let connected = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .connected,
                transportMode: .websocket,
                endpointURL: "https://gate-a.example.test",
                lastConnectedAt: Date(timeIntervalSince1970: 1_700_000_000)
            )
        )
        XCTAssertEqual(connected.tone, .green)
        XCTAssertEqual(connected.colorHex, "#22C55E")
        XCTAssertEqual(connected.statusLabel, "Connected")
        XCTAssertEqual(connected.endpointShortLabel, "gate-a.example.test")
        XCTAssertEqual(connected.chipText, "gate-a.example.test · Connected")
        XCTAssertEqual(connected.transportLabel, "WebSocket")
        XCTAssertEqual(connected.endpointDisplayURL, "https://gate-a.example.test")
        XCTAssertNil(connected.lastErrorText)

        let connecting = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .connecting,
                transportMode: .websocket,
                endpointURL: "https://gate-a.example.test"
            )
        )
        XCTAssertEqual(connecting.tone, .amber)
        XCTAssertEqual(connecting.statusLabel, "Connecting…")
        XCTAssertEqual(connecting.lastConnectedText, "Never")

        let reconnecting = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .reconnecting,
                transportMode: .websocket,
                endpointURL: "https://gate-b.example.test",
                lastError: "closed 1006"
            )
        )
        XCTAssertEqual(reconnecting.tone, .amber)
        XCTAssertEqual(reconnecting.statusLabel, "Reconnecting…")
        XCTAssertEqual(reconnecting.endpointShortLabel, "gate-b.example.test")
        XCTAssertEqual(reconnecting.lastErrorText, "closed 1006")

        let disconnected = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .disconnected,
                transportMode: .apns,
                endpointURL: "https://gate-b.example.test",
                lastError: "Push notifications denied"
            )
        )
        XCTAssertEqual(disconnected.tone, .red)
        XCTAssertEqual(disconnected.statusLabel, "Disconnected")
        XCTAssertEqual(disconnected.transportLabel, "APNs")
        XCTAssertEqual(disconnected.lastErrorText, "Push notifications denied")

        let noProfile = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .noProfile,
                transportMode: .websocket
            )
        )
        XCTAssertEqual(noProfile.tone, .grey)
        XCTAssertEqual(noProfile.statusLabel, "No profile")
        XCTAssertEqual(noProfile.chipText, "Not paired")
        XCTAssertEqual(noProfile.endpointDisplayURL, "None")

        let demo = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: .demo,
                transportMode: .demo
            )
        )
        XCTAssertEqual(demo.tone, .grey)
        XCTAssertEqual(demo.statusLabel, "Demo (Offline)")
        XCTAssertEqual(demo.chipText, "Demo (Offline)")
        XCTAssertEqual(demo.transportLabel, "Demo")
        XCTAssertEqual(demo.endpointDisplayURL, "Demo (local only)")
    }

    func testResolvePhaseForWebSocketAndAPNs() {
        let demo = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: true,
            isPaired: true,
            connectionMode: .websocket,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .synced(tokenHex: "abc")
        )
        XCTAssertEqual(demo.phase, .demo)

        let unpaired = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: false,
            connectionMode: .websocket,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(unpaired.phase, .noProfile)

        let wsConnected = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .websocket,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(wsConnected.phase, .connected)
        XCTAssertNil(wsConnected.lastError)

        let wsReconnecting = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .websocket,
            wsConnected: false,
            wsConnecting: true,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: "closed 1006",
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(wsReconnecting.phase, .reconnecting)
        XCTAssertEqual(wsReconnecting.lastError, "closed 1006")

        let wsConnecting = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .websocket,
            wsConnected: false,
            wsConnecting: true,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(wsConnecting.phase, .connecting)

        let apnsSynced = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .synced(tokenHex: "abc")
        )
        XCTAssertEqual(apnsSynced.phase, .connected)
        XCTAssertNil(apnsSynced.lastError)

        let apnsSyncedWsDisconnected = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .synced(tokenHex: "abc")
        )
        XCTAssertEqual(apnsSyncedWsDisconnected.phase, .disconnected)
        XCTAssertEqual(apnsSyncedWsDisconnected.lastError, "Event stream disconnected")

        let apnsSyncedWsReconnecting = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: false,
            wsConnecting: true,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: "closed 1006",
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .synced(tokenHex: "abc")
        )
        XCTAssertEqual(apnsSyncedWsReconnecting.phase, .reconnecting)
        XCTAssertEqual(apnsSyncedWsReconnecting.lastError, "closed 1006")

        let apnsSyncing = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .idle,
            apnsSyncInFlightMatchesActiveTarget: true
        )
        XCTAssertEqual(apnsSyncing.phase, .connecting)

        let apnsIdleNotInFlight = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .idle,
            apnsSyncInFlightMatchesActiveTarget: false
        )
        XCTAssertEqual(apnsIdleNotInFlight.phase, .disconnected)
        XCTAssertEqual(apnsIdleNotInFlight.lastError, "APNs token not synced for active endpoint")

        let apnsSyncFailed = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "abc"),
            apnsTokenSyncState: .failed("HTTP 502")
        )
        XCTAssertEqual(apnsSyncFailed.phase, .disconnected)
        XCTAssertEqual(apnsSyncFailed.lastError, "HTTP 502")

        let apnsDenied = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            connectionMode: .apns,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .denied,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(apnsDenied.phase, .disconnected)
        XCTAssertEqual(apnsDenied.lastError, "Push notifications denied")
    }

    func testShortEndpointLabelFormatsHostsPortsPathsAndFallbacks() {
        XCTAssertEqual(
            ConnectionStatusFormatter.shortEndpointLabel(endpointURL: "https://gate-a.example.test/api/v1?x=1"),
            "gate-a.example.test"
        )
        XCTAssertEqual(
            ConnectionStatusFormatter.shortEndpointLabel(endpointURL: "https://gate-a.example.test:443/"),
            "gate-a.example.test"
        )
        XCTAssertEqual(
            ConnectionStatusFormatter.shortEndpointLabel(endpointURL: "https://gate-b.example.test:8443/events"),
            "gate-b.example.test:8443"
        )
        XCTAssertEqual(
            ConnectionStatusFormatter.shortEndpointLabel(endpointURL: nil, profileLabel: "primary-gate"),
            "primary-gate"
        )
        XCTAssertEqual(
            ConnectionStatusFormatter.shortEndpointLabel(endpointURL: "  ", profileLabel: " "),
            "Not paired"
        )
        let shortened = ConnectionStatusFormatter.shortEndpointLabel(
            endpointURL: "https://very-long-subdomain-name-for-testing.example.test"
        )
        XCTAssertTrue(shortened.hasSuffix("…"))
        XCTAssertLessThanOrEqual(shortened.count, 26)
    }

    func testFormatTimestampReturnsNeverWhenNil() {
        XCTAssertEqual(ConnectionStatusFormatter.formatTimestamp(nil), "Never")
    }

    func testResolvePhaseBlocksGreenWhenKeyMissing() {
        let resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: false,
            connectionMode: .websocket,
            transportBoundToActiveEndpoint: true,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(resolved.phase, .disconnected)
        XCTAssertEqual(resolved.lastError, "Device key missing — re-pair required")
    }

    func testResolvePhaseBlocksGreenWhenTransportEndpointMismatch() {
        let resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .websocket,
            transportBoundToActiveEndpoint: false,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(resolved.phase, .disconnected)
        XCTAssertEqual(resolved.lastError, "Transport endpoint mismatch")
    }

    func testResolvePhaseTerminatesInDisconnectedWhenRetriesExhaustedOrNotRetrying() {
        let exhausted = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .websocket,
            transportBoundToActiveEndpoint: true,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsReconnectExhausted: true,
            wsDisconnectDetail: "HTTP 502 Bad Gateway",
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(exhausted.phase, .disconnected)
        XCTAssertEqual(exhausted.lastError, "HTTP 502 Bad Gateway — Retrying automatically…")

        let exhaustedNoDetail = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .websocket,
            transportBoundToActiveEndpoint: true,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsReconnectExhausted: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(exhaustedNoDetail.phase, .disconnected)
        XCTAssertEqual(exhaustedNoDetail.lastError, "Connection failed — Retrying automatically…")

        let firstFailureStopped = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .websocket,
            transportBoundToActiveEndpoint: true,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsReconnectExhausted: false,
            wsDisconnectDetail: "Connection refused",
            apnsRegistrationState: .idle,
            apnsTokenSyncState: .idle
        )
        XCTAssertEqual(firstFailureStopped.phase, .disconnected)
        XCTAssertEqual(firstFailureStopped.lastError, "Connection refused")
    }

    func testResolvePhaseAPNsRequiresMatchingTargetAndToken() {
        let wrongTarget = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: false,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .synced(tokenHex: "tok-a"),
            apnsSyncMatchesActiveTarget: false
        )
        XCTAssertEqual(wrongTarget.phase, .disconnected)
        XCTAssertEqual(wrongTarget.lastError, "APNs token not synced for active endpoint")

        let wrongToken = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: false,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-new"),
            apnsTokenSyncState: .synced(tokenHex: "tok-old"),
            apnsSyncMatchesActiveTarget: true
        )
        XCTAssertEqual(wrongToken.phase, .disconnected)
        XCTAssertEqual(wrongToken.lastError, "APNs token not synced for active endpoint")

        let foreignFailure = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: false,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .failed("HTTP 502"),
            apnsSyncMatchesActiveTarget: false,
            apnsFailureMatchesActiveTarget: false
        )
        XCTAssertEqual(foreignFailure.phase, .disconnected)
        XCTAssertEqual(foreignFailure.lastError, "APNs token not synced for active endpoint")

        let foreignFailureWhileInFlight = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: true,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .failed("HTTP 502"),
            apnsSyncMatchesActiveTarget: false,
            apnsFailureMatchesActiveTarget: false,
            apnsSyncInFlightMatchesActiveTarget: true
        )
        XCTAssertEqual(foreignFailureWhileInFlight.phase, .connecting)
        XCTAssertNil(foreignFailureWhileInFlight.lastError)
    }

    func testResolvePhaseAPNsNeverShowsGreenWhenForegroundWSIsDown() {
        let wsDeadWithDetail = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: true,
            wsConnected: false,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsReconnectExhausted: true,
            wsDisconnectDetail: "HTTP 502 Bad Gateway",
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .synced(tokenHex: "tok-a"),
            apnsSyncMatchesActiveTarget: true
        )
        XCTAssertEqual(wsDeadWithDetail.phase, .disconnected)
        XCTAssertEqual(wsDeadWithDetail.lastError, "HTTP 502 Bad Gateway — Retrying automatically…")

        let wsConnecting = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: true,
            wsConnected: false,
            wsConnecting: true,
            wsHasConnectedInSession: false,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .synced(tokenHex: "tok-a"),
            apnsSyncMatchesActiveTarget: true
        )
        XCTAssertEqual(wsConnecting.phase, .connecting)
        XCTAssertNil(wsConnecting.lastError)

        let wsEndpointMismatch = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: false,
            isPaired: true,
            keyPresent: true,
            connectionMode: .apns,
            transportBoundToActiveEndpoint: false,
            wsConnected: true,
            wsConnecting: false,
            wsHasConnectedInSession: true,
            wsDisconnectDetail: nil,
            apnsRegistrationState: .registered(tokenHex: "tok-a"),
            apnsTokenSyncState: .synced(tokenHex: "tok-a"),
            apnsSyncMatchesActiveTarget: true
        )
        XCTAssertEqual(wsEndpointMismatch.phase, .disconnected)
        XCTAssertEqual(wsEndpointMismatch.lastError, "Transport endpoint mismatch")
    }

    func testFormatTimestampFormatsPositiveDate() {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let formatted = ConnectionStatusFormatter.formatTimestamp(date)
        XCTAssertNotEqual(formatted, "Never")
        XCTAssertEqual(formatted.count, 19) // yyyy-MM-dd HH:mm:ss
    }
}
