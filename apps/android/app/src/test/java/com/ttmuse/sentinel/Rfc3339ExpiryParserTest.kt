package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.parseRfc3339EpochMs
import com.ttmuse.sentinel.push.ApprovalNotifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Instant

class Rfc3339ExpiryParserTest {

    private fun eventWithExpiry(expiry: String) = GateEvent(
        id = "evt-test",
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "open PR",
        title = "Expiry test",
        reason = "test",
        expiry = expiry
    )

    @Test
    fun parsesValidFormatsIdenticallyAcrossBothCallSites() {
        val cases = listOf(
            "2026-12-27T00:01:00Z" to Instant.parse("2026-12-27T00:01:00Z").toEpochMilli(),
            "2026-12-27T00:01:00.123Z" to Instant.parse("2026-12-27T00:01:00.123Z").toEpochMilli(),
            "2026-12-27T00:01:00+00:00" to Instant.parse("2026-12-27T00:01:00Z").toEpochMilli(),
            "2026-12-26T19:02:00-05:00" to Instant.parse("2026-12-27T00:02:00Z").toEpochMilli(),
            "2026-12-27T08:03:00+08:00" to Instant.parse("2026-12-27T00:03:00Z").toEpochMilli(),
            "2026-12-27t00:01:00z" to Instant.parse("2026-12-27T00:01:00Z").toEpochMilli(),
            "2026-12-27T00:01:30+0000" to Instant.parse("2026-12-27T00:01:30Z").toEpochMilli(),
            "2026-12-26T19:02:00-0500" to Instant.parse("2026-12-27T00:02:00Z").toEpochMilli(),
            "  2026-12-27t00:01:00z  " to Instant.parse("2026-12-27T00:01:00Z").toEpochMilli()
        )

        for ((raw, expectedMs) in cases) {
            assertEquals("parseRfc3339EpochMs($raw)", expectedMs, parseRfc3339EpochMs(raw))
            assertEquals(
                "GateEvent.parseExpiryEpochMs($raw)",
                expectedMs,
                eventWithExpiry(raw).parseExpiryEpochMs()
            )
            assertEquals(
                "ApprovalNotifier.parseExpiryEpochMs($raw)",
                expectedMs,
                ApprovalNotifier.parseExpiryEpochMs(raw)
            )
        }
    }

    @Test
    fun rejectsBlankAndMalformedValuesIdenticallyAcrossBothCallSites() {
        val badCases = listOf(
            "",
            "   ",
            "not-a-timestamp",
            "2026-99-99T00:00:00Z",
            "2026-12-27"
        )

        for (raw in badCases) {
            assertNull("parseRfc3339EpochMs($raw)", parseRfc3339EpochMs(raw))
            assertNull(
                "GateEvent.parseExpiryEpochMs($raw)",
                eventWithExpiry(raw).parseExpiryEpochMs()
            )
            assertNull(
                "ApprovalNotifier.parseExpiryEpochMs($raw)",
                ApprovalNotifier.parseExpiryEpochMs(raw)
            )
        }
    }
}
