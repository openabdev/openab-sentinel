import Foundation
import Network

/// Minimal abstraction over `NWPathMonitor` so tests can simulate network
/// recovery transitions deterministically without touching system interfaces.
protocol NetworkPathMonitoring: AnyObject {
    func start(onPathSatisfied: @escaping () -> Void)
    func cancel()
}

/// Live `NWPathMonitor` wrapper that reports transitions into `.satisfied`.
/// Ignores duplicate `.satisfied` deliveries and the initial already-satisfied
/// callback on startup so connecting while online does not trigger a redundant reconnect.
final class LiveNetworkPathMonitor: NetworkPathMonitoring {
    private let queue = DispatchQueue(label: "com.ttmuse.sentinel.network-path-monitor")
    private let lock = NSLock()
    private var monitor: NWPathMonitor?
    private var lastStatus: NWPath.Status?

    func start(onPathSatisfied: @escaping () -> Void) {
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

            if path.status == .satisfied, let previous, previous != .satisfied {
                onPathSatisfied()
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
