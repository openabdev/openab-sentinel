package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.StatsCounts
import com.ttmuse.sentinel.model.StatsDailyBucket
import com.ttmuse.sentinel.model.StatsOutcome
import com.ttmuse.sentinel.model.StatsRange
import com.ttmuse.sentinel.model.StatsResponse
import com.ttmuse.sentinel.model.StatsUiState
import com.ttmuse.sentinel.model.StatsViewState
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StatsModelsAndStateTest {

    private class RecordingTransport(
        private val responseBody: String,
        private val statusCode: Int = 200
    ) : HttpTransport {
        val requestedUrls = mutableListOf<String>()

        override fun get(url: String, headers: Map<String, String>): HttpResponse {
            requestedUrls += url
            return HttpResponse(code = statusCode, body = responseBody)
        }

        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            error("Unexpected POST to $url")
        }

        override fun delete(url: String, headers: Map<String, String>): HttpResponse {
            error("Unexpected DELETE to $url")
        }
    }

    private fun sample7dJson(): String = """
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
    """.trimIndent()

    @Test
    fun parses7dResponseAndKeepsExpiredAndAutoDistinct() {
        val resp = StatsResponse.fromJson(JSONObject(sample7dJson()))

        assertEquals(StatsRange.SEVEN_DAYS, resp.range)
        assertEquals(480, resp.tzOffsetMinutes)
        assertEquals("2026-12-31T04:15:00Z", resp.generatedAt)
        assertEquals("2026-12-25", resp.windowStart)
        assertEquals("2026-12-31", resp.windowEnd)
        assertFalse(resp.isEmpty)

        // Totals keep expired distinct from denied, and auto distinct from approved.
        assertEquals(4, resp.totals.processed)
        assertEquals(1, resp.totals.approved)
        assertEquals(1, resp.totals.denied)
        assertEquals(1, resp.totals.expired)
        assertEquals(1, resp.totals.auto)

        val segmentList = resp.totals.outcomeSegments()
        assertEquals(StatsOutcome.canonicalOrder, segmentList.map { it.outcome })
        val segments = segmentList.associateBy { it.outcome }
        assertEquals(0.25f, segments[StatsOutcome.APPROVED]!!.fraction, 0.0001f)
        assertEquals(0.25f, segments[StatsOutcome.DENIED]!!.fraction, 0.0001f)
        assertEquals(0.25f, segments[StatsOutcome.EXPIRED]!!.fraction, 0.0001f)
        assertEquals(0.25f, segments[StatsOutcome.AUTO]!!.fraction, 0.0001f)

        // Per-tier breakdown
        assertEquals(1, resp.byTier.countsFor(RiskLevel.NONE).auto)
        assertEquals(0, resp.byTier.countsFor(RiskLevel.NONE).approved)
        assertEquals(1, resp.byTier.countsFor(RiskLevel.ORANGE).approved)
        assertEquals(1, resp.byTier.countsFor(RiskLevel.ORANGE).expired)
        assertEquals(0, resp.byTier.countsFor(RiskLevel.ORANGE).denied)
        assertEquals(1, resp.byTier.countsFor(RiskLevel.RED).denied)
        assertEquals(0, resp.byTier.countsFor(RiskLevel.RED).expired)

        // Daily buckets
        assertEquals(2, resp.daily.size)
        assertEquals("2026-12-25", resp.daily[0].date)
        assertEquals(0, resp.daily[0].processed)
        assertEquals("2026-12-31", resp.daily[1].date)
        assertEquals(4, resp.daily[1].processed)
        assertEquals(1, resp.daily[1].expired)
        assertEquals(1, resp.daily[1].auto)
    }

    @Test
    fun parsesAllRangeEmptyStateWithNullWindowAndEmptyDaily() {
        val json = """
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
        """.trimIndent()

        val resp = StatsResponse.fromJson(JSONObject(json))
        assertEquals(StatsRange.ALL, resp.range)
        assertNull(resp.windowStart)
        assertNull(resp.windowEnd)
        assertTrue(resp.isEmpty)
        assertTrue(resp.daily.isEmpty())
        assertTrue(resp.totals.outcomeSegments().all { it.fraction == 0f && it.count == 0 })
    }

    @Test
    fun strictParsingRejectsMissingInvalidOrWrongTypedFields() {
        val invalidPayloads = listOf(
            // Missing range
            sample7dJson().replace("\"range\": \"7d\",", ""),
            // Invalid range
            sample7dJson().replace("\"range\": \"7d\"", "\"range\": \"90d\""),
            // Missing totals
            JSONObject(sample7dJson()).apply { remove("totals") }.toString(),
            // Missing by_tier
            JSONObject(sample7dJson()).apply { remove("by_tier") }.toString(),
            // Missing by_tier.red
            JSONObject(sample7dJson()).apply { getJSONObject("by_tier").remove("red") }.toString(),
            // Missing daily
            JSONObject(sample7dJson()).apply { remove("daily") }.toString(),
            // Non-object entry in daily
            JSONObject(sample7dJson()).apply { getJSONArray("daily").put(0, "bad") }.toString(),
            // Missing outcome field
            JSONObject(sample7dJson()).apply { getJSONObject("totals").remove("expired") }.toString(),
            // Null outcome field
            JSONObject(sample7dJson()).apply { getJSONObject("totals").put("auto", JSONObject.NULL) }.toString(),
            // Wrong-typed outcome field (string instead of int)
            JSONObject(sample7dJson()).apply { getJSONObject("totals").put("approved", "1") }.toString(),
            // Negative outcome field
            JSONObject(sample7dJson()).apply { getJSONObject("totals").put("denied", -1) }.toString(),
            // Fractional outcome field
            JSONObject(sample7dJson()).apply { getJSONObject("totals").put("approved", 1.5) }.toString()
        )

        for ((idx, payload) in invalidPayloads.withIndex()) {
            val failed = runCatching { StatsResponse.fromJson(JSONObject(payload)) }.isFailure
            assertTrue("Expected strict parse failure for case #$idx", failed)
        }
    }

    @Test
    fun enforcesProcessedEqualsSumOfOutcomesInvariant() {
        val badCounts = runCatching {
            StatsCounts(processed = 5, approved = 1, denied = 1, expired = 1, auto = 1)
        }.isFailure
        assertTrue("Expected StatsCounts invariant violation to throw", badCounts)

        val badDaily = runCatching {
            StatsDailyBucket(date = "2026-12-31", processed = 2, approved = 1, denied = 1, expired = 1, auto = 0)
        }.isFailure
        assertTrue("Expected StatsDailyBucket invariant violation to throw", badDaily)

        val mismatchedJson = JSONObject(sample7dJson()).apply {
            getJSONObject("totals").put("processed", 99)
        }.toString()
        val parseFailed = runCatching { StatsResponse.fromJson(JSONObject(mismatchedJson)) }.isFailure
        assertTrue("Expected JSON with mismatched processed total to throw", parseFailed)
    }

    @Test
    fun rangeWireValuesAndFallback() {
        assertEquals(StatsRange.TODAY, StatsRange.fromWire("today"))
        assertEquals(StatsRange.SEVEN_DAYS, StatsRange.fromWire("7d"))
        assertEquals(StatsRange.THIRTY_DAYS, StatsRange.fromWire("30d"))
        assertEquals(StatsRange.ALL, StatsRange.fromWire("all"))
        assertEquals(StatsRange.DEFAULT, StatsRange.fromWire("invalid"))
        assertEquals(StatsRange.DEFAULT, StatsRange.fromWire(null))
        assertTrue(runCatching { StatsRange.fromWireStrict("invalid") }.isFailure)
        assertTrue(runCatching { StatsRange.fromWireStrict(null) }.isFailure)
    }

    @Test
    fun clampsTzOffsetMinutesToServerBounds() {
        assertEquals(-720, StatsResponse.clampTzOffsetMinutes(-999))
        assertEquals(-720, StatsResponse.clampTzOffsetMinutes(-720))
        assertEquals(480, StatsResponse.clampTzOffsetMinutes(480))
        assertEquals(840, StatsResponse.clampTzOffsetMinutes(840))
        assertEquals(840, StatsResponse.clampTzOffsetMinutes(1200))
    }

    @Test
    fun gateClientRequestsCorrectStatsUrlAndClampsOffset() {
        val transport = RecordingTransport(sample7dJson())
        val client = GateClient(transport)

        val resp = client.getStats(
            endpointRaw = "https://gate.example.com",
            range = StatsRange.THIRTY_DAYS,
            tzOffsetMinutes = 999
        )

        assertEquals(
            listOf("https://gate.example.com/api/v1/stats?range=30d&tz_offset_minutes=840"),
            transport.requestedUrls
        )
        assertEquals(4, resp.totals.processed)
    }

    @Test
    fun statsViewStateTransitionsPreservesUnpairedRangeAndRejectsStaleResponses() {
        val state = StatsViewState()
        assertEquals(StatsRange.SEVEN_DAYS, state.selectedRange)
        assertEquals(StatsUiState.Loading(StatsRange.SEVEN_DAYS), state.uiState)

        val epoch1 = state.beginLoading(StatsRange.TODAY)
        assertEquals(StatsRange.TODAY, state.selectedRange)

        val epoch2 = state.selectRange(StatsRange.ALL)
        assertEquals(StatsRange.ALL, state.selectedRange)

        // Stale response for TODAY must be ignored.
        val todayResp = StatsResponse.empty(StatsRange.TODAY)
        assertFalse(state.onSuccess(epoch1, StatsRange.TODAY, todayResp))
        assertEquals(StatsUiState.Loading(StatsRange.ALL), state.uiState)

        // Current response for ALL succeeds with empty state.
        val allEmpty = StatsResponse.empty(StatsRange.ALL)
        assertTrue(state.onSuccess(epoch2, StatsRange.ALL, allEmpty))
        val loaded = state.uiState as StatsUiState.Loaded
        assertTrue(loaded.isEmpty)
        assertFalse(loaded.isDemoOffline)

        // Error for current epoch transitions cleanly.
        val epoch3 = state.selectRange(StatsRange.THIRTY_DAYS)
        assertTrue(state.onError(epoch3, StatsRange.THIRTY_DAYS, "timeout"))
        assertEquals(StatsUiState.Error(StatsRange.THIRTY_DAYS, "timeout"), state.uiState)

        // Stale error is ignored.
        assertFalse(state.onError(epoch1, StatsRange.TODAY, "old"))
        assertEquals(StatsUiState.Error(StatsRange.THIRTY_DAYS, "timeout"), state.uiState)

        // Demo offline sets zero-network empty loaded state.
        state.onDemoOffline(StatsRange.SEVEN_DAYS, tzOffsetMinutes = 480)
        val demoLoaded = state.uiState as StatsUiState.Loaded
        assertTrue(demoLoaded.isDemoOffline)
        assertTrue(demoLoaded.isEmpty)

        // Unpaired state preserves selectedRange.
        state.onUnpaired(StatsRange.THIRTY_DAYS)
        assertEquals(StatsRange.THIRTY_DAYS, state.selectedRange)
        assertEquals(StatsUiState.Unpaired(StatsRange.THIRTY_DAYS), state.uiState)
    }
}
