import Foundation
import Network

/// Minimal abstraction over `NWPathMonitor` so tests can simulate network
/// loss and recovery transitions deterministically without touching system interfaces.
protocol NetworkPathMonitoring: AnyObject {
    func start(
        onPathSatisfied: @escaping () -> Void,
        onPathUnsatisfied: @escaping () -> Void
    )
    func cancel()
}

/// Live `NWPathMonitor` wrapper that reports transitions into `.satisfied`
/// and transitions out of `.satisfied` (`.unsatisfied` / `.requiresConnection`).
/// Ignores duplicate deliveries and the initial callback on startup so
/// connecting while online does not trigger a redundant reconnect.
final class LiveNetworkPathMonitor: NetworkPathMonitoring {
    private let queue = DispatchQueue(label: "com.ttmuse.sentinel.network-path-monitor")
    private let lock = NSLock()
    private var monitor: NWPathMonitor?
    private var lastStatus: NWPath.Status?

    /// Returns `true` only when the network path transitions into `.satisfied`
    /// from a previously observed non-satisfied status.
    /// Suppresses the initial delivery (`previous == nil`) and duplicate `.satisfied` callbacks.
    static func shouldNotifyPathSatisfied(previous: NWPath.Status?, current: NWPath.Status) -> Bool {
        current == .satisfied && previous != nil && previous != .satisfied
    }

    /// Returns `true` only when the network path transitions out of `.satisfied`
    /// into a non-satisfied status (`.unsatisfied` or `.requiresConnection`).
    /// Suppresses the initial delivery (`previous == nil`) and duplicate non-satisfied callbacks.
    static func shouldNotifyPathUnsatisfied(previous: NWPath.Status?, current: NWPath.Status) -> Bool {
        previous == .satisfied && current != .satisfied
    }

    func start(
        onPathSatisfied: @escaping () -> Void,
        onPathUnsatisfied: @escaping () -> Void
    ) {
        cancel()
        let monitor = NWPathMonitor()
        lock.lock()
        self.monitor = monitor
        self.lastStatus = nil
        lock.unlock()

        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.lock.lock()
            guard self.monitor === monitor else {
                self.lock.unlock()
                return
            }
            let previous = self.lastStatus
            self.lastStatus = path.status
            self.lock.unlock()

            if Self.shouldNotifyPathSatisfied(previous: previous, current: path.status) {
                onPathSatisfied()
            } else if Self.shouldNotifyPathUnsatisfied(previous: previous, current: path.status) {
                onPathUnsatisfied()
            }
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        lock.lock()
        let current = monitor
        monitor = nil
        lastStatus = nil
        lock.unlock()
        current?.cancel()
    }

    deinit {
        cancel()
    }
}
