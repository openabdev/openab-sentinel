package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.PayloadField
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * Regression test pinning the #339 / #396 wire-format invariant:
 * [GateEvent.source] is an internal-only ownership marker that never crosses the wire.
 */
class GateEventSourceWireTest {

    private fun sampleEvent(source: EventSource): GateEvent = GateEvent(
        id = "evt_source_pin_${source.name.lowercase()}",
        cursor = 42L,
        caller = "ci-bot",
        target = "org/repo",
        action = "merge",
        title = "Merge PR #42",
        reason = "All checks passed",
        payloadRef = "sha256:deadbeef",
        scan = ScanSummary(),
        risk = RiskLevel.ORANGE,
        expiry = "2099-01-01T00:00:00Z",
        status = EventStatus.PENDING,
        visibility = "public",
        rawAction = "pull_request.merge",
        githubLogin = "octocat",
        payload = DecodedPayload(
            kind = "pr",
            preview = "Summary line",
            fields = listOf(PayloadField(label = "Body", value = "Details")),
            truncated = false
        ),
        source = source
    )

    private fun JSONObject.keySet(): Set<String> = keys().asSequence().toSet()

    @Test
    fun toSpaJsonExcludesSourceForBothLiveAndLocalSimulatedEvents() {
        val live = sampleEvent(EventSource.LIVE)
        val simulated = sampleEvent(EventSource.LOCAL_SIMULATED)

        val liveKeys = live.toSpaJson().keySet()
        val simulatedKeys = simulated.toSpaJson().keySet()

        assertFalse("LIVE toSpaJson must not emit source key", "source" in liveKeys)
        assertFalse("LOCAL_SIMULATED toSpaJson must not emit source key", "source" in simulatedKeys)

        val listJson = GateEvent.listToSpaJson(listOf(live, simulated))
        assertEquals(2, listJson.length())
        for (i in 0 until listJson.length()) {
            val keys = listJson.getJSONObject(i).keySet()
            assertFalse("listToSpaJson[$i] must not emit source key", "source" in keys)
        }
    }

    @Test
    fun fromJsonIgnoresWireSourceFieldAndAlwaysDecodesAsLive() {
        val wireValues = listOf("LOCAL_SIMULATED", "local_simulated", "simulated", "LIVE")

        for (wireSource in wireValues) {
            val raw = JSONObject(
                """
                {
                  "id": "evt_wire_source_$wireSource",
                  "cursor": 99,
                  "caller": "untrusted-caller",
                  "target": "org/repo",
                  "action": "deploy",
                  "title": "Deploy prod",
                  "reason": "Wire spoof test",
                  "payload_ref": null,
                  "risk": "orange",
                  "expiry": "2099-01-01T00:00:00Z",
                  "status": "pending",
                  "source": "$wireSource"
                }
                """.trimIndent()
            )

            val event = GateEvent.fromJson(raw)
            assertEquals(
                "Wire source= must still decode as LIVE",
                EventSource.LIVE,
                event.source
            )
            assertFalse(
                "Wire source= must not decode as local simulated",
                event.isLocalSimulated
            )
            assertFalse(
                "Re-serialized toSpaJson for wire source= must not emit source",
                "source" in event.toSpaJson().keySet()
            )
        }
    }
}
