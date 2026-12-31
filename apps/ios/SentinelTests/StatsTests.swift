import XCTest
@testable import Sentinel

private final class StatsStubURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static var handlers: [String: Handler] = [:]
    static let stubIDHeader = "X-Sentinel-Stats-Stub-ID"

    static func register(_ handler: @escaping Handler) -> String {
        let id = UUID().uuidString
        lock.lock()
        handlers[id] = handler
        lock.unlock()
        return id
    }

    static func unregister(_ id: String) {
        lock.lock()
        handlers.removeValue(forKey: id)
        lock.unlock()
    }

    private static func handler(for request: URLRequest) -> Handler? {
        guard let id = request.value(forHTTPHeaderField: stubIDHeader) else {
            return nil
        }
        lock.lock()
        defer { lock.unlock() }
        return handlers[id]
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.value(forHTTPHeaderField: stubIDHeader) != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler(for: request) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (resp, data) = try handler(request)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class StatsTests: XCTestCase {
    private let sampleSevenDayJSON = """
    {
      "range": "7d",
      "tz_offset_minutes": 480,
      "generated_at": "2026-12-31T04:15:00Z",
      "window_start": "2026-12-25",
      "window_end": "2026-12-31",
      "totals": { "processed": 4, "approved": 1, "denied": 1, "expired": 1, "auto": 1 },
      "by_tier": {
        "green": { "processed": 1, "approved": 0, "denied": 0, "expired": 0, "auto": 1 },
        "orange": { "processed": 2, "approved": 1, "denied": 0, "expired": 1, "auto": 0 },
        "red": { "processed": 1, "approved": 0, "denied": 1, "expired": 0, "auto": 0 }
      },
      "daily": [
        { "date": "2026-12-25", "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
        { "date": "2026-12-31", "processed": 4, "approved": 1, "denied": 1, "expired": 1, "auto": 1 }
      ]
    }
    """

    private let sampleEmptyAllJSON = """
    {
      "range": "all",
      "tz_offset_minutes": 0,
      "generated_at": "2026-12-31T04:15:00Z",
      "window_start": null,
      "window_end": null,
      "totals": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
      "by_tier": {
        "green": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
        "orange": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
        "red": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 }
      },
      "daily": []
    }
    """

    func testDecodeSevenDayStatsResponse() throws {
        let data = Data(sampleSevenDayJSON.utf8)
        let decoded = try JSONDecoder().decode(StatsResponse.self, from: data)

        XCTAssertEqual(decoded.range, .sevenDays)
        XCTAssertEqual(decoded.tzOffsetMinutes, 480)
        XCTAssertEqual(decoded.windowStart, "2026-12-25")
        XCTAssertEqual(decoded.windowEnd, "2026-12-31")
        XCTAssertFalse(decoded.isEmpty)

        XCTAssertEqual(decoded.totals.processed, 4)
        XCTAssertEqual(decoded.totals.approved, 1)
        XCTAssertEqual(decoded.totals.denied, 1)
        XCTAssertEqual(decoded.totals.expired, 1)
        XCTAssertEqual(decoded.totals.auto, 1)

        XCTAssertEqual(decoded.byTier.green.auto, 1)
        XCTAssertEqual(decoded.byTier.green.approved, 0)
        XCTAssertEqual(decoded.byTier.orange.expired, 1)
        XCTAssertEqual(decoded.byTier.orange.denied, 0)
        XCTAssertEqual(decoded.byTier.red.denied, 1)
        XCTAssertEqual(decoded.byTier.red.expired, 0)

        XCTAssertEqual(decoded.daily.count, 2)
        XCTAssertEqual(decoded.daily[0].shortDateLabel, "12/25")
        XCTAssertEqual(decoded.daily[1].processed, 4)
    }

    func testDecodeEmptyAllRangeResponse() throws {
        let data = Data(sampleEmptyAllJSON.utf8)
        let decoded = try JSONDecoder().decode(StatsResponse.self, from: data)

        XCTAssertEqual(decoded.range, .all)
        XCTAssertNil(decoded.windowStart)
        XCTAssertNil(decoded.windowEnd)
        XCTAssertTrue(decoded.daily.isEmpty)
        XCTAssertTrue(decoded.isEmpty)
        XCTAssertEqual(decoded.totals, .zero)
    }

    func testTimezoneOffsetClamping() {
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: -1000), -720)
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: -720), -720)
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: 0), 0)
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: 480), 480)
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: 840), 840)
        XCTAssertEqual(StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: 1200), 840)
    }

    func testGetStatsBuildsExpectedRequestAndAuthHeader() async throws {
        var capturedRequest: URLRequest?
        let stubID = StatsStubURLProtocol.register { request in
            capturedRequest = request
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (response, Data(self.sampleSevenDayJSON.utf8))
        }
        defer { StatsStubURLProtocol.unregister(stubID) }

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StatsStubURLProtocol.self]
        config.httpAdditionalHeaders = [StatsStubURLProtocol.stubIDHeader: stubID]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        let resp = try await client.getStats(
            endpointRaw: "https://example.test",
            bearerToken: "tok_test_123",
            range: .thirtyDays,
            tzOffsetMinutes: 999
        )

        XCTAssertEqual(resp.totals.processed, 4)
        let req = try XCTUnwrap(capturedRequest)
        XCTAssertEqual(req.httpMethod, "GET")
        XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer tok_test_123")
        XCTAssertEqual(req.value(forHTTPHeaderField: "Accept"), "application/json")

        let components = try XCTUnwrap(URLComponents(url: try XCTUnwrap(req.url), resolvingAgainstBaseURL: false))
        XCTAssertEqual(components.path, "/api/v1/stats")
        let queryMap = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(queryMap["range"], "30d")
        XCTAssertEqual(queryMap["tz_offset_minutes"], "840")
    }

    @MainActor
    func testViewModelRangeSwitchingAndDistinctOutcomes() async throws {
        var requests: [(StatsRange, Int)] = []
        let vm = StatsViewModel(
            initialRange: .today,
            timezoneOffsetProvider: { 480 },
            fetchHandler: { range, tzOffset in
                requests.append((range, tzOffset))
                if range == .all {
                    return try JSONDecoder().decode(StatsResponse.self, from: Data(self.sampleEmptyAllJSON.utf8))
                }
                let raw = self.sampleSevenDayJSON.replacingOccurrences(of: "\"range\": \"7d\"", with: "\"range\": \"\(range.rawValue)\"")
                return try JSONDecoder().decode(StatsResponse.self, from: Data(raw.utf8))
            }
        )

        await vm.load()
        XCTAssertEqual(vm.selectedRange, .today)
        XCTAssertFalse(vm.isEmpty)
        XCTAssertEqual(vm.outcomeShares.count, 4)

        let byOutcome = Dictionary(uniqueKeysWithValues: vm.outcomeShares.map { ($0.outcome, $0) })
        XCTAssertEqual(byOutcome[.approved]?.count, 1)
        XCTAssertEqual(byOutcome[.denied]?.count, 1)
        XCTAssertEqual(byOutcome[.expired]?.count, 1)
        XCTAssertEqual(byOutcome[.auto]?.count, 1)
        XCTAssertEqual(byOutcome[.expired]?.percentageText, "25%")
        XCTAssertEqual(byOutcome[.auto]?.percentageText, "25%")

        // Distinct tier breakdown
        XCTAssertEqual(vm.tierBreakdownRows.count, 3)
        let green = try XCTUnwrap(vm.tierBreakdownRows.first { $0.tier == .green })
        let orange = try XCTUnwrap(vm.tierBreakdownRows.first { $0.tier == .orange })
        let red = try XCTUnwrap(vm.tierBreakdownRows.first { $0.tier == .red })
        XCTAssertEqual(green.counts.auto, 1)
        XCTAssertEqual(green.counts.approved, 0)
        XCTAssertEqual(orange.counts.expired, 1)
        XCTAssertEqual(orange.counts.denied, 0)
        XCTAssertEqual(red.counts.denied, 1)
        XCTAssertEqual(red.counts.expired, 0)

        await vm.selectRange(.sevenDays)
        await vm.selectRange(.thirtyDays)
        await vm.selectRange(.all)
        XCTAssertTrue(vm.isEmpty)
        XCTAssertEqual(vm.stats?.windowStart, nil)
        XCTAssertEqual(vm.stats?.daily.count, 0)

        XCTAssertEqual(requests.map(\.0), [.today, .sevenDays, .thirtyDays, .all])
        XCTAssertEqual(requests.map(\.1), [480, 480, 480, 480])
    }

    @MainActor
    func testViewModelErrorAndRetry() async {
        struct Boom: LocalizedError {
            var errorDescription: String? { "network unavailable" }
        }
        var shouldFail = true
        let vm = StatsViewModel(
            initialRange: .sevenDays,
            timezoneOffsetProvider: { 0 },
            fetchHandler: { _, _ in
                if shouldFail { throw Boom() }
                return try JSONDecoder().decode(StatsResponse.self, from: Data(self.sampleSevenDayJSON.utf8))
            }
        )

        await vm.load()
        XCTAssertEqual(vm.errorMessage, "network unavailable")
        XCTAssertNil(vm.stats)
        XCTAssertFalse(vm.isLoading)

        shouldFail = false
        await vm.load()
        XCTAssertNil(vm.errorMessage)
        XCTAssertEqual(vm.stats?.totals.processed, 4)
        XCTAssertFalse(vm.isLoading)
    }

    func testStatsLocalizationKeysExistInBothLanguages() {
        let keys = [
            "nav_stats",
            "nav_title_stats",
            "nav_title_stats_demo",
            "stats_range_today",
            "stats_range_7d",
            "stats_range_30d",
            "stats_range_all",
            "stats_outcome_approved",
            "stats_outcome_denied",
            "stats_outcome_expired",
            "stats_outcome_auto",
            "stats_empty_title",
            "stats_retry"
        ]
        for key in keys {
            XCTAssertNotEqual(L10n.t(key, .zhHant), key, "Missing zh-Hant localization for \(key)")
            XCTAssertNotEqual(L10n.t(key, .en), key, "Missing en localization for \(key)")
        }
    }

    // MARK: - B5 F2 Negative Decoding Tests

    func testDecodeRejectsMissingTotals() {
        let json = """
        {
          "range": "7d",
          "tz_offset_minutes": 0,
          "generated_at": "2026-12-31T04:15:00Z",
          "window_start": "2026-12-25",
          "window_end": "2026-12-31",
          "by_tier": {
            "green": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
            "orange": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
            "red": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 }
          },
          "daily": []
        }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsResponse.self, from: Data(json.utf8)))
    }

    func testDecodeRejectsMissingOrangeTier() {
        let json = """
        {
          "range": "7d",
          "tz_offset_minutes": 0,
          "generated_at": "2026-12-31T04:15:00Z",
          "window_start": "2026-12-25",
          "window_end": "2026-12-31",
          "totals": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
          "by_tier": {
            "green": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
            "red": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 }
          },
          "daily": []
        }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsResponse.self, from: Data(json.utf8)))
    }

    func testDecodeRejectsMissingDailyExpired() {
        let json = """
        {
          "range": "7d",
          "tz_offset_minutes": 0,
          "generated_at": "2026-12-31T04:15:00Z",
          "window_start": "2026-12-25",
          "window_end": "2026-12-31",
          "totals": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
          "by_tier": {
            "green": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
            "orange": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 },
            "red": { "processed": 0, "approved": 0, "denied": 0, "expired": 0, "auto": 0 }
          },
          "daily": [
            { "date": "2026-12-31", "processed": 0, "approved": 0, "denied": 0, "auto": 0 }
          ]
        }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsResponse.self, from: Data(json.utf8)))
    }

    func testDecodeRejectsWrongTypes() {
        let json = """
        {
          "processed": "4",
          "approved": 1,
          "denied": 1,
          "expired": 1,
          "auto": 1
        }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsCounts.self, from: Data(json.utf8)))
    }

    func testDecodeRejectsNegativeCounts() {
        let totalsJSON = """
        { "processed": 0, "approved": 1, "denied": -1, "expired": 0, "auto": 0 }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsCounts.self, from: Data(totalsJSON.utf8)))

        let dailyJSON = """
        { "date": "2026-12-31", "processed": 0, "approved": 0, "denied": 0, "expired": -1, "auto": 1 }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsDailyBucket.self, from: Data(dailyJSON.utf8)))
    }

    func testDecodeRejectsProcessedSumMismatch() {
        let totalsJSON = """
        { "processed": 5, "approved": 1, "denied": 1, "expired": 1, "auto": 1 }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsCounts.self, from: Data(totalsJSON.utf8)))

        let dailyJSON = """
        { "date": "2026-12-31", "processed": 2, "approved": 1, "denied": 1, "expired": 1, "auto": 0 }
        """
        XCTAssertThrowsError(try JSONDecoder().decode(StatsDailyBucket.self, from: Data(dailyJSON.utf8)))
    }

    // MARK: - B4 F1 / F3 Stale-Response Guard & Clear-on-Switch

    @MainActor
    func testViewModelDiscardsStaleResponseAndClearsStatsOnRangeSwitch() async throws {
        var continuations: [StatsRange: CheckedContinuation<StatsResponse, Error>] = [:]
        let vm = StatsViewModel(
            initialRange: .today,
            timezoneOffsetProvider: { 0 },
            fetchHandler: { range, _ in
                try await withCheckedThrowingContinuation { cont in
                    continuations[range] = cont
                }
            }
        )

        let task1 = Task { await vm.selectRange(.sevenDays) }
        while continuations[.sevenDays] == nil {
            await Task.yield()
        }
        XCTAssertNil(vm.stats)
        XCTAssertTrue(vm.isLoading)

        let task2 = Task { await vm.selectRange(.thirtyDays) }
        while continuations[.thirtyDays] == nil {
            await Task.yield()
        }
        XCTAssertEqual(vm.selectedRange, .thirtyDays)
        XCTAssertNil(vm.stats)

        let thirtyDayResponse = StatsResponse(
            range: .thirtyDays,
            tzOffsetMinutes: 0,
            generatedAt: "2026-12-31T04:15:00Z",
            windowStart: "2026-12-02",
            windowEnd: "2026-12-31",
            totals: StatsCounts(processed: 30, approved: 10, denied: 5, expired: 5, auto: 10),
            byTier: StatsByTier(green: .zero, orange: .zero, red: .zero),
            daily: []
        )
        continuations[.thirtyDays]?.resume(returning: thirtyDayResponse)
        await task2.value

        XCTAssertEqual(vm.stats?.range, .thirtyDays)
        XCTAssertEqual(vm.stats?.totals.processed, 30)
        XCTAssertFalse(vm.isLoading)

        // Slow/stale response from task1 resolves after task2 and must be discarded.
        let staleSevenDayResponse = StatsResponse(
            range: .sevenDays,
            tzOffsetMinutes: 0,
            generatedAt: "2026-12-31T04:15:00Z",
            windowStart: "2026-12-25",
            windowEnd: "2026-12-31",
            totals: StatsCounts(processed: 7, approved: 1, denied: 2, expired: 2, auto: 2),
            byTier: StatsByTier(green: .zero, orange: .zero, red: .zero),
            daily: []
        )
        continuations[.sevenDays]?.resume(returning: staleSevenDayResponse)
        await task1.value

        XCTAssertEqual(vm.selectedRange, .thirtyDays)
        XCTAssertEqual(vm.stats?.range, .thirtyDays)
        XCTAssertEqual(vm.stats?.totals.processed, 30)

        // Switching range again clears previous stats immediately while loading.
        let task3 = Task { await vm.selectRange(.all) }
        while continuations[.all] == nil {
            await Task.yield()
        }
        XCTAssertNil(vm.stats)
        XCTAssertTrue(vm.isLoading)

        let emptyAll = try JSONDecoder().decode(StatsResponse.self, from: Data(self.sampleEmptyAllJSON.utf8))
        continuations[.all]?.resume(returning: emptyAll)
        await task3.value
        XCTAssertTrue(vm.isEmpty)
        XCTAssertFalse(vm.isLoading)
    }
}

