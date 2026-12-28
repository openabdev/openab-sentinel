import Foundation
import os

/// Abstracts an active WebSocket connection so tests can drive callbacks deterministically
/// without opening real network sockets.
protocol EventFeedWebSocketHandle: AnyObject {
    var httpStatusCode: Int? { get }
    var maximumMessageSize: Int { get set }
    func resume()
    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void)
    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void)
    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void)
    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?)
}

extension EventFeedWebSocketHandle {
    var httpStatusCode: Int? { nil }
    var maximumMessageSize: Int {
        get { EventFeedSocket.maxIncomingFrameBytes }
        set {}
    }
    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }
}

/// Callbacks delivered by an `EventFeedTransport` implementation.
struct EventFeedSocketListener {
    let onOpen: (_ protocolName: String?) -> Void
    let onMessage: (_ text: String) -> Void
    let onClosed: (_ code: Int, _ reason: String) -> Void
    let onFailure: (_ error: Error, _ httpStatusCode: Int?) -> Void
}

/// Transport abstraction so Demo Mode and unit tests can enforce zero real egress
/// on the WebSocket event stream path.
protocol EventFeedTransport: AnyObject {
    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener,
        maximumMessageSize: Int
    ) -> EventFeedWebSocketHandle
}

extension EventFeedTransport {
    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener,
        maximumMessageSize: Int
    ) -> EventFeedWebSocketHandle {
        let handle = openWebSocket(request: request, listener: listener)
        handle.maximumMessageSize = max(1, maximumMessageSize)
        return handle
    }
}

private final class URLSessionWebSocketHandle: EventFeedWebSocketHandle {
    private let task: URLSessionWebSocketTask

    init(task: URLSessionWebSocketTask) {
        self.task = task
    }

    var httpStatusCode: Int? {
        (task.response as? HTTPURLResponse)?.statusCode
    }

    var maximumMessageSize: Int {
        get { task.maximumMessageSize }
        set { task.maximumMessageSize = newValue }
    }

    func resume() { task.resume() }

    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void) {
        task.send(message, completionHandler: completionHandler)
    }

    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void) {
        task.sendPing(pongReceiveHandler: pongReceiveHandler)
    }

    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void) {
        task.receive(completionHandler: completionHandler)
    }

    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        task.cancel(with: closeCode, reason: reason)
    }
}

private final class WebSocketDelegateRouter: NSObject, URLSessionWebSocketDelegate, URLSessionTaskDelegate {
    private let lock = NSLock()
    private var listeners: [Int: EventFeedSocketListener] = [:]

    func register(taskIdentifier: Int, listener: EventFeedSocketListener) {
        lock.lock()
        listeners[taskIdentifier] = listener
        lock.unlock()
    }

    func listener(for taskIdentifier: Int) -> EventFeedSocketListener? {
        lock.lock()
        defer { lock.unlock() }
        return listeners[taskIdentifier]
    }

    func removeListener(for taskIdentifier: Int) -> EventFeedSocketListener? {
        lock.lock()
        defer { lock.unlock() }
        return listeners.removeValue(forKey: taskIdentifier)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Refuse all 3xx redirects so bearer tokens never leave the pinned origin.
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didOpenWithProtocol protocol: String?
    ) {
        listener(for: webSocketTask.taskIdentifier)?.onOpen(`protocol`)
    }

    func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didCloseWith closeCode: URLSessionWebSocketTask.CloseCode,
        reason: Data?
    ) {
        let reasonText = reason.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        removeListener(for: webSocketTask.taskIdentifier)?.onClosed(closeCode.rawValue, reasonText)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        guard let error else { return }
        let statusCode = (task.response as? HTTPURLResponse)?.statusCode
        removeListener(for: task.taskIdentifier)?.onFailure(error, statusCode)
    }
}

/// Live `URLSession` WebSocket transport using a dedicated session decoupled from REST timeouts.
final class URLSessionWebSocketTransport: EventFeedTransport {
    let session: URLSession
    let maximumMessageSize: Int
    private let router: WebSocketDelegateRouter

    init(
        session: URLSession? = nil,
        maximumMessageSize: Int = EventFeedSocket.maxIncomingFrameBytes
    ) {
        let router = WebSocketDelegateRouter()
        self.router = router
        self.session = session ?? SentinelTransport.makeWebSocketSession(delegate: router)
        self.maximumMessageSize = max(1, maximumMessageSize)
    }

    /// Creates and configures a `URLSessionWebSocketTask` with `maximumMessageSize` set
    /// prior to `resume()`. Exposed internally so unit tests can verify task configuration
    /// hermetically without opening a live socket.
    internal func makeWebSocketTask(
        request: URLRequest,
        maximumMessageSize: Int
    ) -> URLSessionWebSocketTask {
        let task = session.webSocketTask(with: request)
        task.maximumMessageSize = max(1, maximumMessageSize)
        return task
    }

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle {
        openWebSocket(request: request, listener: listener, maximumMessageSize: maximumMessageSize)
    }

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener,
        maximumMessageSize: Int
    ) -> EventFeedWebSocketHandle {
        let task = makeWebSocketTask(request: request, maximumMessageSize: maximumMessageSize)
        router.register(taskIdentifier: task.taskIdentifier, listener: listener)
        let handle = URLSessionWebSocketHandle(task: task)
        handle.resume()
        return handle
    }
}

/// WebSocket event feed client for `/api/v1/events/stream?since=<cursor>`.
/// Mirrors Android `EventFeedSocket`:
/// - Uses a dedicated `URLSession` (via `URLSessionWebSocketTransport`) decoupled from REST timeouts.
/// - Sends client pings at `pingInterval` (default 15s < server 30s ping / 90s idle timeout).
/// - Attaches `Authorization: Bearer <token>` when a passkey feed session token is present.
/// - Guards all callbacks with `socketGeneration` + lock so stale sockets cannot race.
/// - Advances `lastCursor` only after the delivery path calls `updateCursor(_:)`.
/// - Requests full snapshot resync on reconnect, server `{"type":"resync"}`, or malformed frames.
/// - Supports immediate cursor reset + reconnect when a daemon restart resets event cursors.
final class EventFeedSocket {
    private static let logger = Logger(subsystem: "com.ttmuse.sentinel", category: "SentinelWS")

    private let feedTransport: EventFeedTransport
    private let baseUrl: String
    private let useSyncProtocol: Bool
    private let onEvent: (GateEvent) -> Void
    private let onEventWithGeneration: ((_ event: GateEvent, _ generation: UInt64) -> Void)?
    private let onSyncMessage: ((_ message: ServerSyncMessage, _ generation: UInt64) -> Void)?
    private let helloProvider: () -> ClientSyncMessage
    private let onResyncRequested: (_ lastCursor: Int64) -> Void
    private let onStateChange: (_ connected: Bool) -> Void
    private let onTransportError: (_ error: Error) -> Void
    private let onDisconnectDetail: (_ detail: String) -> Void
    static let defaultMaxReconnectAttempts = 5
    static let defaultMaxSyncResyncAttempts = 5
    /// Pre-decode incoming WebSocket frame byte-size ceiling (8 MiB = `8_388_608` bytes).
    ///
    /// Paired contract with server `MAX_SYNC_SNAPSHOT_FRAME_BYTES = 4 MiB` (`2x` headroom):
    /// - Server worst-case legal pending count is `max_held_total = 1_024` (`ap-core/src/config.rs`).
    /// - Decision-critical envelopes are `1_024 x ~2 KiB ~= 2 MiB`, leaving `~2 MiB` for
    ///   non-critical detail fields before server-side snapshot compaction caps every legal
    ///   `ServerSyncMessage::Snapshot` frame strictly `<= 4 MiB` — safely under this `8 MiB` cap.
    /// - On iOS, this cap is enforced both at the transport layer (`URLSessionWebSocketTask.maximumMessageSize`,
    ///   configured before `resume()`) and pre-decode in `receiveNext`/`handleMessage` (`Refs #455`).
    static let maxIncomingFrameBytes: Int = 8 * 1024 * 1024
    /// Low-frequency retry interval used after the exponential backoff budget is spent
    /// so foregrounded sessions do not permanently stall if no path transition occurs.
    static let defaultLowFrequencyRetryInterval: TimeInterval = 45
    /// Minimum continuous open duration (30s) after which a normal transport close/failure
    /// resets the reconnect backoff budget so healthy long-lived idle legacy connections never
    /// drain into exhausted / 45s low-frequency retry (B2-F1). Immediate post-open failures
    /// (< 30s) and oversized-frame / EMSGSIZE errors NEVER reset backoff.
    static let defaultHealthyConnectionDuration: TimeInterval = 30

    private let onSessionExpired: () -> Void
    private let onPairingRejected: (_ httpStatusCode: Int, _ detail: String) -> Void
    private let onProtocolWarning: (_ warning: String) -> Void
    private let onReconnectExhausted: () -> Void
    private let maxReconnectAttempts: Int
    private let maxSyncResyncAttempts: Int
    let maxIncomingFrameBytes: Int
    private let lowFrequencyRetryInterval: TimeInterval?
    private let pingInterval: TimeInterval
    private let healthyConnectionDuration: TimeInterval
    private let monotonicClock: () -> TimeInterval
    private let reconnectDelay: (_ attempt: Int) -> TimeInterval
    private let decoder: JSONDecoder
    private let encoder = JSONEncoder()
    private let scheduleWork: (_ delay: TimeInterval, _ work: @escaping () -> Void) -> DispatchWorkItem

    private let lock = NSRecursiveLock()
    private var _lastCursor: Int64
    private var _forceSnapshotNextOpen = false
    private var _snapshotCommitRevision: UInt64 = 0
    private var _bearerToken: String?
    private let locale: String?
    private var stopped = false
    private var activeHandle: EventFeedWebSocketHandle?
    private var socketGeneration: UInt64 = 0
    private var reconnectAttempt = 0
    private var consecutiveSyncResyncs = 0
    private var needsResyncOnOpen = false
    private var openedAt: TimeInterval?
    private var reconnectWorkItem: DispatchWorkItem?
    private var pingWorkItem: DispatchWorkItem?

    var lastCursor: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _lastCursor
    }

    var isSyncProtocolEnabled: Bool {
        useSyncProtocol
    }

    var syncResyncAttempts: Int {
        lock.lock()
        defer { lock.unlock() }
        return consecutiveSyncResyncs
    }

    var bearerToken: String? {
        lock.lock()
        defer { lock.unlock() }
        return _bearerToken
    }

    init(
        feedTransport: EventFeedTransport,
        baseUrl: String,
        bearerToken: String? = nil,
        initialCursor: Int64 = 0,
        useSyncProtocol: Bool = false,
        initialForceSnapshot: Bool = false,
        helloProvider: @escaping () -> ClientSyncMessage = { .hello(epoch: nil, lastSeenSeq: 0) },
        locale: String? = nil,
        pingInterval: TimeInterval = SentinelTransport.webSocketPingInterval,
        onEvent: @escaping (GateEvent) -> Void,
        onEventWithGeneration: ((_ event: GateEvent, _ generation: UInt64) -> Void)? = nil,
        onSyncMessage: ((_ message: ServerSyncMessage, _ generation: UInt64) -> Void)? = nil,
        onResyncRequested: @escaping (_ lastCursor: Int64) -> Void,
        onStateChange: @escaping (_ connected: Bool) -> Void = { _ in },
        onTransportError: @escaping (_ error: Error) -> Void = { _ in },
        onDisconnectDetail: @escaping (_ detail: String) -> Void = { _ in },
        onSessionExpired: @escaping () -> Void = {},
        onPairingRejected: @escaping (_ httpStatusCode: Int, _ detail: String) -> Void = { _, _ in },
        onProtocolWarning: @escaping (_ warning: String) -> Void = { _ in },
        maxReconnectAttempts: Int = EventFeedSocket.defaultMaxReconnectAttempts,
        maxSyncResyncAttempts: Int = EventFeedSocket.defaultMaxSyncResyncAttempts,
        maxIncomingFrameBytes: Int = EventFeedSocket.maxIncomingFrameBytes,
        lowFrequencyRetryInterval: TimeInterval? = EventFeedSocket.defaultLowFrequencyRetryInterval,
        onReconnectExhausted: @escaping () -> Void = {},
        reconnectDelay: @escaping (_ attempt: Int) -> TimeInterval = EventFeedSocket.defaultReconnectDelay,
        decoder: JSONDecoder = GateDiscoveryAndDecisionClient.makeDecoder(),
        scheduleWork: @escaping (_ delay: TimeInterval, _ work: @escaping () -> Void) -> DispatchWorkItem = EventFeedSocket.defaultScheduler,
        healthyConnectionDuration: TimeInterval = EventFeedSocket.defaultHealthyConnectionDuration,
        monotonicClock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    ) {
        self.feedTransport = feedTransport
        self.baseUrl = baseUrl
        self.useSyncProtocol = useSyncProtocol
        let trimmedToken = bearerToken?.trimmingCharacters(in: .whitespacesAndNewlines)
        self._bearerToken = (trimmedToken?.isEmpty == false) ? trimmedToken : nil
        let trimmedLocale = locale?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.locale = (trimmedLocale?.isEmpty == false) ? trimmedLocale : nil
        self._lastCursor = max(0, initialCursor)
        self._forceSnapshotNextOpen = initialForceSnapshot
        self.helloProvider = helloProvider
        self.pingInterval = pingInterval
        self.onEvent = onEvent
        self.onEventWithGeneration = onEventWithGeneration
        self.onSyncMessage = onSyncMessage
        self.onResyncRequested = onResyncRequested
        self.onStateChange = onStateChange
        self.onTransportError = onTransportError
        self.onDisconnectDetail = onDisconnectDetail
        self.onSessionExpired = onSessionExpired
        self.onPairingRejected = onPairingRejected
        self.onProtocolWarning = onProtocolWarning
        self.maxReconnectAttempts = max(0, maxReconnectAttempts)
        self.maxSyncResyncAttempts = max(0, maxSyncResyncAttempts)
        self.maxIncomingFrameBytes = max(1, maxIncomingFrameBytes)
        if let interval = lowFrequencyRetryInterval, interval > 0 {
            self.lowFrequencyRetryInterval = interval
        } else {
            self.lowFrequencyRetryInterval = nil
        }
        self.onReconnectExhausted = onReconnectExhausted
        self.reconnectDelay = reconnectDelay
        self.decoder = decoder
        self.scheduleWork = scheduleWork
        self.healthyConnectionDuration = max(0, healthyConnectionDuration)
        self.monotonicClock = monotonicClock
    }

    static func defaultReconnectDelay(attempt: Int) -> TimeInterval {
        let clamped = min(max(attempt, 0), 5)
        return TimeInterval(min(30, 1 << clamped))
    }

    static func defaultScheduler(delay: TimeInterval, work: @escaping () -> Void) -> DispatchWorkItem {
        let item = DispatchWorkItem(block: work)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + max(0, delay), execute: item)
        return item
    }

    static func isSessionExpiredClose(code: Int, reason: String) -> Bool {
        let normalized = reason.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return normalized == "session_expired"
    }

    static func isPairingRejectedStatus(_ statusCode: Int?) -> Bool {
        statusCode == 403
    }

    func isCurrentGeneration(_ generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return !stopped && socketGeneration == generation
    }

    static func formatCloseDetail(code: Int, reason: String) -> String {
        let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "closed \(code)" : "closed \(code): \(trimmed)"
    }

    static func formatFailureDetail(error: Error, httpStatusCode: Int?) -> String {
        let httpPrefix = httpStatusCode.map { "HTTP \($0)" } ?? ""
        let message = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        return [httpPrefix, message].filter { !$0.isEmpty }.joined(separator: " ")
    }

    /// Builds the `wss://.../api/v1/events/stream` request (using `?protocol=sync` when enabled,
    /// or legacy `?since=<cursor>` otherwise).
    static func buildStreamRequest(
        baseUrl: String,
        since: Int64,
        bearerToken: String? = nil,
        locale: String? = nil,
        useSyncProtocol: Bool = false
    ) throws -> URLRequest {
        let validated = try SentinelTransport.validateBaseURL(baseUrl)
        guard var components = URLComponents(url: validated, resolvingAgainstBaseURL: false) else {
            throw PairingError.invalidEndpoint(baseUrl)
        }
        let scheme = components.scheme?.lowercased()
        components.scheme = (scheme == "http") ? "ws" : "wss"
        let basePath = components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path
        components.path = "\(basePath)/api/v1/events/stream"
        var queryItems: [URLQueryItem] = useSyncProtocol
            ? [URLQueryItem(name: "protocol", value: "sync")]
            : [URLQueryItem(name: "since", value: "\(max(0, since))")]
        if let loc = locale?.trimmingCharacters(in: .whitespacesAndNewlines), !loc.isEmpty {
            queryItems.append(URLQueryItem(name: "locale", value: loc))
        }
        components.queryItems = queryItems
        guard let url = components.url else {
            throw PairingError.invalidEndpoint(baseUrl)
        }
        var request = URLRequest(url: url)
        if let token = bearerToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        return request
    }

    func connect(resyncOnOpen: Bool = false) {
        lock.lock()
        stopped = false
        reconnectAttempt = 0
        if resyncOnOpen {
            needsResyncOnOpen = true
        }
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        let previous = openSocketLocked()
        lock.unlock()
        previous?.cancel(with: .normalClosure, reason: nil)
    }

    /// Resets the exponential backoff budget and immediately triggers a reconnect
    /// if the socket is still active (e.g., when `NWPathMonitor` reports `.satisfied`).
    func resetReconnectBudgetAndReconnect() {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        reconnectAttempt = 0
        needsResyncOnOpen = true
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        let previous = openSocketLocked()
        lock.unlock()
        previous?.cancel(with: .normalClosure, reason: nil)
    }

    /// Retires the active WebSocket handle immediately on network path loss
    /// without marking the socket permanently stopped, and arms the low-frequency
    /// reconnect fallback so a missed `.satisfied` transition cannot strand the feed.
    func suspendForNetworkLoss() {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        socketGeneration &+= 1
        let generation = socketGeneration
        pingWorkItem?.cancel()
        pingWorkItem = nil
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        let handle = activeHandle
        activeHandle = nil
        openedAt = nil
        needsResyncOnOpen = true
        reconnectAttempt = maxReconnectAttempts
        scheduleLowFrequencyRetryLocked(generation: generation)
        lock.unlock()
        handle?.cancel(with: .normalClosure, reason: nil)
    }

    func disconnect() {
        lock.lock()
        stopped = true
        socketGeneration &+= 1
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        pingWorkItem?.cancel()
        pingWorkItem = nil
        let handle = activeHandle
        activeHandle = nil
        openedAt = nil
        lock.unlock()
        handle?.cancel(with: .normalClosure, reason: nil)
    }

    /// Updates the bearer token for subsequent connections. If `reconnect` is true and the
    /// socket is active, immediately reconnects so the new session header takes effect.
    func updateBearerToken(_ token: String?, reconnect: Bool = false) {
        let trimmed = token?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = (trimmed?.isEmpty == false) ? trimmed : nil
        lock.lock()
        let changed = _bearerToken != normalized
        _bearerToken = normalized
        let shouldReconnect = reconnect && changed && !stopped
        var previous: EventFeedWebSocketHandle?
        if shouldReconnect {
            reconnectWorkItem?.cancel()
            reconnectWorkItem = nil
            reconnectAttempt = 0
            previous = openSocketLocked()
        }
        lock.unlock()
        previous?.cancel(with: .normalClosure, reason: nil)
    }

    /// Advances `lastCursor` monotonically. Call only AFTER the delivery path accepts an event.
    func updateCursor(_ cursor: Int64) {
        lock.lock()
        if cursor > _lastCursor {
            _lastCursor = cursor
        }
        lock.unlock()
    }

    /// Sets `lastCursor` directly (used by full `status=pending` snapshot reconcile).
    func setCursor(_ cursor: Int64) {
        lock.lock()
        _lastCursor = max(0, cursor)
        lock.unlock()
    }

    /// Sends a `ClientSyncMessage` (`Hello` or `Ack`) on the active socket if connected (`#422`).
    func sendSyncMessage(_ message: ClientSyncMessage) {
        lock.lock()
        guard !stopped, let handle = activeHandle else {
            lock.unlock()
            return
        }
        lock.unlock()
        sendSyncMessage(message, on: handle)
    }

    private func sendSyncMessage(
        _ message: ClientSyncMessage,
        on handle: EventFeedWebSocketHandle,
        onFailure: ((Error) -> Void)? = nil
    ) {
        guard let data = try? encoder.encode(message),
              let text = String(data: data, encoding: .utf8) else {
            return
        }
        handle.send(.string(text)) { error in
            if let error {
                Self.logger.warning("WS sync send failed: \(error.localizedDescription, privacy: .public)")
                onFailure?(error)
            }
        }
    }

    /// Resets the consecutive sync resync backoff counter after valid sync progress
    /// (`Snapshot` or `Event` applied) so future isolated gaps start from the first backoff step.
    func recordSyncProgress() {
        lock.lock()
        consecutiveSyncResyncs = 0
        reconnectAttempt = 0
        lock.unlock()
    }

    /// Confirms an authoritative `Snapshot` was applied, clearing forced-snapshot intent
    /// (`Hello(epoch: nil, last_seen_seq: 0)`), advancing `_snapshotCommitRevision` so late
    /// `Hello` send-error completions cannot resurrect it (B11-F2 / B5-F1), and resetting
    /// consecutive sync resync backoff and transport reconnect backoff.
    func confirmSnapshotReceived() {
        lock.lock()
        _forceSnapshotNextOpen = false
        _snapshotCommitRevision &+= 1
        consecutiveSyncResyncs = 0
        reconnectAttempt = 0
        lock.unlock()
    }

    /// Schedules a reconnect on the `?protocol=sync` path with exponential backoff and a
    /// consecutive-failure circuit breaker (B10-F2) — never a 0ms infinite reconnect loop.
    /// When `forceSnapshot` is true, sends `Hello { epoch: nil, last_seen_seq: 0 }` so the server
    /// replies with an authoritative full `Snapshot`.
    func requestSyncResync(
        forceSnapshot: Bool,
        closeCode: URLSessionWebSocketTask.CloseCode = .normalClosure
    ) {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        let (previous, attempt, exhausted) = scheduleSyncResyncLocked(forceSnapshot: forceSnapshot)
        lock.unlock()
        previous?.cancel(with: closeCode, reason: nil)
        if exhausted {
            Self.logger.warning("Sync resync circuit breaker tripped after \(attempt + 1) consecutive resyncs")
            onReconnectExhausted()
        }
    }

    /// Must be called with `lock` held and `!stopped`.
    /// Retires the active handle, advances `socketGeneration`, cancels ping/reconnect timers,
    /// increments `consecutiveSyncResyncs`, and schedules an exponential-backoff reconnect or
    /// trips the sync resync circuit breaker into low-frequency retry (B10-F2, B2-F1).
    private func scheduleSyncResyncLocked(
        forceSnapshot: Bool
    ) -> (previous: EventFeedWebSocketHandle?, attempt: Int, exhausted: Bool) {
        if forceSnapshot {
            _forceSnapshotNextOpen = true
        }
        pingWorkItem?.cancel()
        pingWorkItem = nil
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        let previous = activeHandle
        activeHandle = nil
        openedAt = nil
        socketGeneration &+= 1
        let generation = socketGeneration
        needsResyncOnOpen = false

        let attempt = consecutiveSyncResyncs
        consecutiveSyncResyncs += 1
        let exhausted: Bool
        if attempt >= maxSyncResyncAttempts {
            // Circuit breaker tripped (B10-F2): fall back to low-frequency retry and surface exhaustion.
            scheduleLowFrequencyRetryLocked(generation: generation)
            exhausted = true
        } else {
            let delay = reconnectDelay(attempt)
            reconnectWorkItem = scheduleWork(delay) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                guard !self.stopped, self.socketGeneration == generation else {
                    self.lock.unlock()
                    return
                }
                let stale = self.openSocketLocked()
                self.lock.unlock()
                stale?.cancel(with: .normalClosure, reason: nil)
            }
            exhausted = false
        }
        return (previous, attempt, exhausted)
    }

    /// Resets `lastCursor` and immediately reconnects with `since=<cursor>` so the server
    /// replays from the new cursor after a daemon restart.
    func resetCursorAndReconnect(_ cursor: Int64) {
        lock.lock()
        _lastCursor = max(0, cursor)
        if useSyncProtocol {
            _forceSnapshotNextOpen = true
        }
        guard !stopped else {
            lock.unlock()
            return
        }
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
        reconnectAttempt = 0
        needsResyncOnOpen = false
        let previous = openSocketLocked()
        lock.unlock()
        previous?.cancel(with: .normalClosure, reason: nil)
    }

    private func openSocketLocked() -> EventFeedWebSocketHandle? {
        socketGeneration &+= 1
        let generation = socketGeneration
        pingWorkItem?.cancel()
        pingWorkItem = nil
        let previous = activeHandle
        activeHandle = nil
        openedAt = nil

        let sinceCursor = max(0, _lastCursor)
        let request: URLRequest
        do {
            request = try Self.buildStreamRequest(
                baseUrl: baseUrl,
                since: sinceCursor,
                bearerToken: _bearerToken,
                locale: locale,
                useSyncProtocol: useSyncProtocol
            )
        } catch {
            needsResyncOnOpen = true
            let detail = Self.formatFailureDetail(error: error, httpStatusCode: nil)
            Self.logger.warning("WS request build failed: \(detail, privacy: .public)")
            lock.unlock()
            onTransportError(error)
            onDisconnectDetail(detail)
            onStateChange(false)
            lock.lock()
            let exhausted = scheduleReconnectLocked(generation: generation)
            if exhausted {
                lock.unlock()
                onReconnectExhausted()
                lock.lock()
            }
            return previous
        }

        let listener = EventFeedSocketListener(
            onOpen: { [weak self] _ in
                self?.handleOpen(generation: generation)
            },
            onMessage: { [weak self] text in
                self?.handleMessage(text: text, generation: generation)
            },
            onClosed: { [weak self] code, reason in
                self?.handleClosed(code: code, reason: reason, generation: generation)
            },
            onFailure: { [weak self] error, httpStatusCode in
                self?.handleFailure(error: error, httpStatusCode: httpStatusCode, generation: generation)
            }
        )

        let handle = feedTransport.openWebSocket(
            request: request,
            listener: listener,
            maximumMessageSize: maxIncomingFrameBytes
        )
        activeHandle = handle
        receiveNext(handle: handle, generation: generation)
        return previous
    }

    private func receiveNext(handle: EventFeedWebSocketHandle, generation: UInt64) {
        handle.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let message):
                guard self.isActive(generation: generation) else { return }
                switch message {
                case .string(let text):
                    self.handleMessage(text: text, generation: generation)
                case .data(let data):
                    if data.count > self.maxIncomingFrameBytes {
                        self.handleOversizedFrame(byteCount: data.count, generation: generation)
                    } else if let text = String(data: data, encoding: .utf8) {
                        self.handleMessage(text: text, generation: generation)
                    } else {
                        self.handleMalformedMessage("non-UTF8 binary frame", generation: generation)
                    }
                @unknown default:
                    break
                }
                if self.isActive(generation: generation) {
                    self.receiveNext(handle: handle, generation: generation)
                }
            case .failure(let error):
                self.handleFailure(error: error, httpStatusCode: handle.httpStatusCode, generation: generation)
            }
        }
    }

    private func isActive(generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return !stopped && socketGeneration == generation
    }

    private func handleOpen(generation: UInt64) {
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        // Do NOT reset reconnectAttempt on transport open alone: only authoritative progress
        // (confirmSnapshotReceived / recordSyncProgress / valid legacy GateEvent) or a healthy
        // long-lived idle connection (>= healthyConnectionDuration) may reset backoff,
        // preventing 1s reconnect storms on transport-level EMSGSIZE failure loops.
        openedAt = monotonicClock()
        let shouldResync = needsResyncOnOpen
        needsResyncOnOpen = false
        let cursor = _lastCursor
        let handle = activeHandle
        let sendHello = useSyncProtocol
        let forceSnapshot = _forceSnapshotNextOpen
        let commitRevision = _snapshotCommitRevision
        schedulePingLocked(generation: generation)
        lock.unlock()

        onStateChange(true)
        if sendHello, let handle {
            let hello: ClientSyncMessage = forceSnapshot
                ? .hello(epoch: nil, lastSeenSeq: 0)
                : helloProvider()
            // Keep forced-snapshot intent (`Hello(epoch: nil, last_seen_seq: 0)`) armed until an
            // authoritative Snapshot commits via confirmSnapshotReceived(). Treat a Hello send error
            // as a transport failure for this generation (B11-F1), fenced by generation and
            // `_snapshotCommitRevision` so late write errors cannot resurrect the flag or tear down
            // an already-synced generation (B11-F2).
            sendSyncMessage(hello, on: handle) { [weak self] error in
                self?.handleHelloSendFailure(
                    error: error,
                    generation: generation,
                    commitRevision: commitRevision,
                    forceSnapshot: forceSnapshot
                )
            }
        }
        // In sync protocol mode, Hello handles catch-up/resync; never trigger legacy REST refresh (B10-F1, B5-F3).
        if shouldResync && !sendHello {
            onResyncRequested(cursor)
        }
    }

    private func handleHelloSendFailure(
        error: Error,
        generation: UInt64,
        commitRevision: UInt64,
        forceSnapshot: Bool
    ) {
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        // B11 R2-F1 + B11-F2: Always retire and reconnect the active handle on a current-generation
        // Hello write error (a concurrent REST snapshot advancing `_snapshotCommitRevision` does not
        // prove WS Hello delivery). Use `_snapshotCommitRevision == commitRevision` solely to decide
        // whether forced-snapshot intent should be re-armed; if an authoritative Snapshot already
        // committed, the retry naturally sends a delta Hello.
        // B2-F1: Route through `scheduleSyncResyncLocked` so repeated Hello write failures advance
        // `consecutiveSyncResyncs` exponential backoff and trip `maxSyncResyncAttempts` (instead of
        // resetting at `reconnectAttempt = 0` on every `handleOpen`).
        let shouldForceSnapshot = forceSnapshot && _snapshotCommitRevision == commitRevision
        let detail = Self.formatFailureDetail(error: error, httpStatusCode: nil)
        let (failedHandle, attempt, exhausted) = scheduleSyncResyncLocked(forceSnapshot: shouldForceSnapshot)
        lock.unlock()

        failedHandle?.cancel(with: .abnormalClosure, reason: nil)
        Self.logger.warning("WS Hello send failed; retiring socket and scheduling sync resync: \(detail, privacy: .public)")
        onTransportError(error)
        onDisconnectDetail(detail)
        onStateChange(false)
        if exhausted {
            Self.logger.warning("Sync resync circuit breaker tripped after \(attempt + 1) consecutive Hello send failures")
            onReconnectExhausted()
        }
    }

    private func schedulePingLocked(generation: UInt64) {
        pingWorkItem?.cancel()
        guard !stopped, socketGeneration == generation, pingInterval > 0 else { return }
        pingWorkItem = scheduleWork(pingInterval) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            guard !self.stopped, self.socketGeneration == generation, let handle = self.activeHandle else {
                self.lock.unlock()
                return
            }
            self.lock.unlock()
            handle.sendPing { [weak self] error in
                guard let self else { return }
                if let error {
                    self.handleFailure(error: error, httpStatusCode: nil, generation: generation)
                    return
                }
                self.lock.lock()
                if !self.stopped, self.socketGeneration == generation {
                    self.schedulePingLocked(generation: generation)
                }
                self.lock.unlock()
            }
        }
    }

    private func handleMessage(text: String, generation: UInt64) {
        let byteCount = text.utf8.count
        if byteCount > maxIncomingFrameBytes {
            handleOversizedFrame(byteCount: byteCount, generation: generation)
            return
        }
        guard let data = text.data(using: .utf8) else {
            handleMalformedMessage("non-UTF8 message", generation: generation)
            return
        }

        if useSyncProtocol {
            // Strict sync-mode ingress (B10-F1): ONLY the four ServerSyncMessage types are accepted.
            // Never fall through to legacy GateEvent decoding / mergeLiveEvents or legacy "resync" REST refresh.
            guard let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let type = envelope["type"] as? String else {
                handleMalformedMessage("Sync mode rejected non-sync frame (missing or invalid type)", generation: generation)
                return
            }
            guard ["snapshot", "event", "replay_complete", "gap"].contains(type) else {
                handleMalformedMessage("Sync mode rejected unsupported frame type: \(type)", generation: generation)
                return
            }
            let syncMessage: ServerSyncMessage
            do {
                syncMessage = try decoder.decode(ServerSyncMessage.self, from: data)
            } catch {
                handleMalformedMessage(error.localizedDescription, generation: generation, triggerSyncResync: true)
                return
            }
            lock.lock()
            guard !stopped, socketGeneration == generation else {
                lock.unlock()
                return
            }
            onSyncMessage?(syncMessage, generation)
            lock.unlock()
            return
        }

        if let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let type = envelope["type"] as? String {
            guard type == "resync" else {
                // Ignore unknown non-event control frames without crashing.
                return
            }
            lock.lock()
            guard !stopped, socketGeneration == generation else {
                lock.unlock()
                return
            }
            let cursor = _lastCursor
            onResyncRequested(cursor)
            lock.unlock()
            return
        }

        let event: GateEvent
        do {
            event = try decoder.decode(GateEvent.self, from: data)
        } catch {
            handleMalformedMessage(error.localizedDescription, generation: generation)
            return
        }

        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        reconnectAttempt = 0
        if let onEventWithGeneration {
            onEventWithGeneration(event, generation)
        } else {
            onEvent(event)
        }
        lock.unlock()
    }

    private func handleOversizedFrame(byteCount: Int, generation: UInt64) {
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        let cursor = _lastCursor
        let isSync = useSyncProtocol
        var handleToClose: EventFeedWebSocketHandle?
        var exhausted = false
        if !isSync {
            pingWorkItem?.cancel()
            pingWorkItem = nil
            handleToClose = activeHandle
            activeHandle = nil
            openedAt = nil
            socketGeneration &+= 1
            let nextGeneration = socketGeneration
            needsResyncOnOpen = true
            exhausted = scheduleReconnectLocked(generation: nextGeneration)
        }
        lock.unlock()

        let warning = "Oversized WS frame rejected pre-decode (\(byteCount) bytes > \(maxIncomingFrameBytes) byte limit)"
        Self.logger.warning("\(warning, privacy: .public)")
        onProtocolWarning(warning)
        if isSync {
            requestSyncResync(forceSnapshot: true, closeCode: .messageTooBig)
        } else {
            handleToClose?.cancel(with: .messageTooBig, reason: nil)
            onStateChange(false)
            onResyncRequested(cursor)
            if exhausted {
                onReconnectExhausted()
            }
        }
    }

    private func handleMalformedMessage(
        _ description: String,
        generation: UInt64,
        triggerSyncResync: Bool = false
    ) {
        let cursor: Int64
        var syncResyncResult: (previous: EventFeedWebSocketHandle?, attempt: Int, exhausted: Bool)? = nil
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        cursor = _lastCursor
        if useSyncProtocol && triggerSyncResync {
            // B11 R2-F1 (#468): In sync mode, malformed sync frames rejected at decode MUST
            // trigger a generation-safe forced-snapshot sync resync atomically under lock so
            // cold-start recovery cannot stall on an open socket, without invoking legacy REST
            // `onResyncRequested`.
            syncResyncResult = scheduleSyncResyncLocked(forceSnapshot: true)
        }
        lock.unlock()

        let warning = "Malformed WS frame: \(description)"
        Self.logger.warning("\(warning, privacy: .public)")
        onProtocolWarning(warning)
        if let result = syncResyncResult {
            result.previous?.cancel(with: .policyViolation, reason: nil)
            onStateChange(false)
            if result.exhausted {
                Self.logger.warning("Sync resync circuit breaker tripped after \(result.attempt + 1) consecutive resyncs")
                onReconnectExhausted()
            }
        } else if !useSyncProtocol {
            onResyncRequested(cursor)
        }
    }

    private func handleClosed(code: Int, reason: String, generation: UInt64) {
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        pingWorkItem?.cancel()
        pingWorkItem = nil
        activeHandle = nil
        let openTime = openedAt
        openedAt = nil
        let detail = Self.formatCloseDetail(code: code, reason: reason)
        let expired = Self.isSessionExpiredClose(code: code, reason: reason)
        var exhausted = false
        if expired {
            stopped = true
            socketGeneration &+= 1
            reconnectWorkItem?.cancel()
            reconnectWorkItem = nil
        } else {
            if code != URLSessionWebSocketTask.CloseCode.messageTooBig.rawValue,
               let openTime,
               (monotonicClock() - openTime) >= healthyConnectionDuration {
                reconnectAttempt = 0
            }
            needsResyncOnOpen = true
            exhausted = scheduleReconnectLocked(generation: generation)
        }
        lock.unlock()

        Self.logger.warning("Event feed disconnected: \(detail, privacy: .public)")
        onDisconnectDetail(detail)
        onStateChange(false)
        if exhausted {
            onReconnectExhausted()
        }
        if expired {
            onSessionExpired()
        }
    }

    private func handleFailure(error: Error, httpStatusCode: Int?, generation: UInt64) {
        lock.lock()
        guard !stopped, socketGeneration == generation else {
            lock.unlock()
            return
        }
        pingWorkItem?.cancel()
        pingWorkItem = nil
        activeHandle = nil
        let openTime = openedAt
        openedAt = nil
        let detail = Self.formatFailureDetail(error: error, httpStatusCode: httpStatusCode)
        let pairingRejected = Self.isPairingRejectedStatus(httpStatusCode)
        let expired = !pairingRejected && (httpStatusCode == 401)
        var exhausted = false
        if pairingRejected || expired {
            stopped = true
            socketGeneration &+= 1
            reconnectWorkItem?.cancel()
            reconnectWorkItem = nil
            needsResyncOnOpen = false
        } else {
            let nsErr = error as NSError
            let isMessageTooLong = nsErr.domain == NSPOSIXErrorDomain && nsErr.code == Int(EMSGSIZE)
            if !isMessageTooLong,
               let openTime,
               (monotonicClock() - openTime) >= healthyConnectionDuration {
                reconnectAttempt = 0
            }
            needsResyncOnOpen = true
            exhausted = scheduleReconnectLocked(generation: generation)
        }
        lock.unlock()

        Self.logger.warning("Event feed failure: \(detail, privacy: .public)")
        onTransportError(error)
        onDisconnectDetail(detail)
        onStateChange(false)
        if exhausted {
            onReconnectExhausted()
        }
        if pairingRejected {
            onPairingRejected(httpStatusCode ?? 403, detail)
        } else if expired {
            onSessionExpired()
        }
    }

    private func scheduleLowFrequencyRetryLocked(generation: UInt64) {
        if let lowFreq = lowFrequencyRetryInterval, lowFreq > 0 {
            reconnectWorkItem = scheduleWork(lowFreq) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                guard !self.stopped, self.socketGeneration == generation else {
                    self.lock.unlock()
                    return
                }
                let previous = self.openSocketLocked()
                self.lock.unlock()
                previous?.cancel(with: .normalClosure, reason: nil)
            }
        } else {
            reconnectWorkItem = nil
        }
    }

    @discardableResult
    private func scheduleReconnectLocked(generation: UInt64) -> Bool {
        guard !stopped, socketGeneration == generation else { return false }
        guard reconnectAttempt < maxReconnectAttempts else {
            reconnectWorkItem?.cancel()
            scheduleLowFrequencyRetryLocked(generation: generation)
            return true
        }
        reconnectWorkItem?.cancel()
        let delay = reconnectDelay(reconnectAttempt)
        reconnectAttempt += 1
        reconnectWorkItem = scheduleWork(delay) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            guard !self.stopped, self.socketGeneration == generation else {
                self.lock.unlock()
                return
            }
            let previous = self.openSocketLocked()
            self.lock.unlock()
            previous?.cancel(with: .normalClosure, reason: nil)
        }
        return false
    }
}
