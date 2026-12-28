package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

class AutopilotDeadlineTest {

    private fun baseJson(autopilotDeadline: Any? = null): JSONObject = JSONObject().apply {
        put("id", "evt-ap-1")
        put("cursor", 42L)
        put("caller", "agent")
        put("target", "owner/repo")
        put("action", "留下留言")
        put("title", "Comment on #1")
        put("reason", "Automated note")
        put("risk", "none")
        put("expiry", "2030-01-01T00:10:00Z")
        put("status", "pending")
        if (autopilotDeadline != null) {
            put("autopilot_deadline_at", autopilotDeadline)
        }
    }

    @Test
    fun decodesAndExportsAutopilotDeadlineWhenPresent() {
        val deadline = "2030-01-01T00:00:15Z"
        val ev = GateEvent.fromJson(baseJson(deadline))
        assertEquals(deadline, ev.autopilotDeadlineAt)
        assertEquals(deadline, ev.toSpaJson().optString("autopilot_deadline_at"))
    }

    @Test
    fun omitsAutopilotDeadlineWhenAbsentOrNullOrBlank() {
        val absent = GateEvent.fromJson(baseJson(null))
        assertNull(absent.autopilotDeadlineAt)
        assertFalse(absent.toSpaJson().has("autopilot_deadline_at"))

        val explicitNull = GateEvent.fromJson(baseJson(JSONObject.NULL))
        assertNull(explicitNull.autopilotDeadlineAt)
        assertFalse(explicitNull.toSpaJson().has("autopilot_deadline_at"))

        val blank = GateEvent.fromJson(baseJson("   "))
        assertNull(blank.autopilotDeadlineAt)
        assertFalse(blank.toSpaJson().has("autopilot_deadline_at"))
    }

    @Test
    fun remainingSecondsAnchoredToServerDeadlineAndNeverNegative() {
        val deadline = Instant.parse("2030-01-01T00:00:15Z")
        val ev = GateEvent.fromJson(baseJson("2030-01-01T00:00:15Z"))

        // Delivered immediately: full 15s left.
        assertEquals(15, ev.autopilotRemainingSeconds(deadline.minusSeconds(15).toEpochMilli()))
        // Delivered 6.2s late: rounds up to 9s left (never resets to 15s).
        assertEquals(9, ev.autopilotRemainingSeconds(deadline.minusMillis(8_800).toEpochMilli()))
        // At deadline or past deadline: clamps to 0 (never negative).
        assertEquals(0, ev.autopilotRemainingSeconds(deadline.toEpochMilli()))
        assertEquals(0, ev.autopilotRemainingSeconds(deadline.plusSeconds(5).toEpochMilli()))
    }

    @Test
    fun remainingSecondsIsNullWhenNotPendingOrInvalid() {
        val base = GateEvent.fromJson(baseJson("2030-01-01T00:00:15Z"))
        val now = Instant.parse("2030-01-01T00:00:05Z").toEpochMilli()

        assertNull(base.copy(status = EventStatus.APPROVED).autopilotRemainingSeconds(now))
        assertNull(base.copy(status = EventStatus.DENIED).autopilotRemainingSeconds(now))
        assertNull(base.copy(status = EventStatus.EXPIRED).autopilotRemainingSeconds(now))
        assertNull(base.copy(autopilotDeadlineAt = null).autopilotRemainingSeconds(now))
        assertNull(base.copy(autopilotDeadlineAt = "not-a-timestamp").autopilotRemainingSeconds(now))
    }

    @Test
    fun placeholderCardHtmlRendersAndClearsAutopilotBadge() {
        val htmlFile = File("src/main/assets/placeholder-card.html").let {
            if (it.exists()) it else File("apps/android/app/src/main/assets/placeholder-card.html")
        }
        val html = htmlFile.readText()
        assertTrue(html.contains("<span class=\"autopilot-badge\">Autopilot "))
        assertTrue(html.contains("後自動放行 · 按拒絕可取消"))
        assertTrue(html.contains("autopilotRemainingSeconds"))
        assertTrue(html.contains("data-autopilot-countdown"))
        assertTrue(html.contains("clearAutopilotBanner(eventId)"))
        assertTrue(html.contains("remaining <= 0"))
        assertTrue(html.contains("suppressedAutopilotIds"))
        assertTrue(html.contains("status !== 'pending'"))
    }

    @Test
    fun remainingSecondsTracksNonDefaultServerDeadlines() {
        val base = Instant.parse("2030-01-01T00:00:00Z")
        val ev47 = GateEvent.fromJson(baseJson(base.plusSeconds(47).toString()))
        assertEquals(47, ev47.autopilotRemainingSeconds(base.toEpochMilli()))
        assertEquals(46, ev47.autopilotRemainingSeconds(base.plusMillis(1_100).toEpochMilli()))

        val ev75 = GateEvent.fromJson(baseJson(base.plusSeconds(75).toString()))
        assertEquals(75, ev75.autopilotRemainingSeconds(base.toEpochMilli()))
        assertEquals(12, ev75.autopilotRemainingSeconds(base.plusSeconds(63).toEpochMilli()))
    }

    @Test
    fun orangeAndRedCardsHaveNoAutopilotCountdownOrReservedSlot() {
        val base = Instant.parse("2030-01-01T00:00:00Z")
        val orange = GateEvent.fromJson(baseJson(base.plusSeconds(47).toString()).put("risk", "orange"))
        val red = GateEvent.fromJson(baseJson(base.plusSeconds(75).toString()).put("risk", "red"))
        assertNull(orange.autopilotRemainingSeconds(base.toEpochMilli()))
        assertNull(red.autopilotRemainingSeconds(base.toEpochMilli()))

        val htmlFile = File("src/main/assets/placeholder-card.html").let {
            if (it.exists()) it else File("apps/android/app/src/main/assets/placeholder-card.html")
        }
        val html = htmlFile.readText()
        assertTrue(html.contains("String(event.risk ?? '').toLowerCase() !== 'none'"))
        assertTrue(html.contains("if (remaining === null || remaining <= 0) return '';"))
    }
}
