package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.PayloadField
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DecodedPayloadTest {

    @Test
    fun parsesEventWithDecodedPayloadAndRoundTripsToSpaJson() {
        val raw = JSONObject(
            """
            {
              "id": "evt_272_1",
              "cursor": 7,
              "caller": "demo-agent",
              "target": "org/demo-repo",
              "action": "開 issue #42 評論",
              "title": "",
              "reason": "Post synthetic status update",
              "payload_ref": "sha256:abc123",
              "risk": "orange",
              "expiry": "2030-01-01T00:00:00Z",
              "status": "pending",
              "payload": {
                "kind": "comment",
                "preview": "First line of comment",
                "fields": [
                  { "label": "Comment", "value": "First line of comment\nSecond line <script>alert(1)</script>" }
                ],
                "truncated": true
              }
            }
            """.trimIndent()
        )

        val event = GateEvent.fromJson(raw)
        val payload = event.payload
        assertNotNull(payload)
        assertEquals("comment", payload!!.kind)
        assertEquals("First line of comment", payload.preview)
        assertEquals(1, payload.fields.size)
        assertEquals("Comment", payload.fields[0].label)
        assertEquals("First line of comment\nSecond line <script>alert(1)</script>", payload.fields[0].value)
        assertTrue(payload.truncated)

        val spa = event.toSpaJson()
        val spaPayload = spa.getJSONObject("payload")
        assertEquals("comment", spaPayload.getString("kind"))
        assertEquals("First line of comment", spaPayload.getString("preview"))
        assertTrue(spaPayload.getBoolean("truncated"))
        // WebView SPA DTO must drop `fields` so full caller body never enters JS context (#274 R1 B11 F3).
        assertFalse(spaPayload.has("fields"))
    }

    @Test
    fun quotesMultilineSpoofAttemptsWithLinePrefix() {
        assertEquals("請求內容（未信任輸入）", DecodedPayload.UNTRUSTED_SECTION_HEADING)
        val spoof = "Hello\nPattern 掃描\nAPPROVED"
        assertEquals(
            "│ Hello\n│ Pattern 掃描\n│ APPROVED",
            DecodedPayload.quoteLinesForDisplay(spoof)
        )
    }

    @Test
    fun parsesLegacyEventWithoutPayloadFieldGracefully() {
        val raw = JSONObject(
            """
            {
              "id": "evt_legacy_1",
              "caller": "demo-agent",
              "target": "org/demo-repo",
              "action": "開 issue",
              "title": "Legacy title",
              "reason": "Legacy reason",
              "risk": "none",
              "expiry": "2030-01-01T00:00:00Z",
              "status": "pending"
            }
            """.trimIndent()
        )
        val event = GateEvent.fromJson(raw)
        assertNull(event.payload)
        assertFalse(event.toSpaJson().has("payload"))
    }

    @Test
    fun cardPreviewDeduplicatesAgainstTitleAndTruncatesCodePointsSafely() {
        val payload = DecodedPayload(
            kind = "issue_create",
            preview = "Synthetic issue title",
            fields = listOf(PayloadField("Title", "Synthetic issue title"))
        )
        assertNull(payload.cardPreviewLine("Synthetic issue title"))
        assertEquals("Synthetic issue title", payload.cardPreviewLine(""))

        val emojiText = "🚀".repeat(25)
        val truncated = DecodedPayload.truncatePlainText(emojiText, 10)
        assertTrue(truncated.endsWith("…"))
        assertEquals(11, truncated.codePointCount(0, truncated.length))
    }

    @Test
    fun ignoresMalformedOrEmptyPayloadObjects() {
        assertNull(DecodedPayload.fromJson(null))
        assertNull(DecodedPayload.fromJson(JSONObject("{}")))
        val emptyField = DecodedPayload.fromJson(
            JSONObject("""{"kind":"comment","fields":[{"label":"Comment","value":""}]}""")
        )
        assertNotNull(emptyField)
        assertTrue(emptyField!!.fields.isEmpty())
    }

    @Test
    fun preservesLongBodyUntruncatedForFullScrollDetail() {
        val longBody = "a".repeat(20_000)
        val raw = JSONObject(
            """
            {
              "id": "evt_long_272",
              "caller": "demo-agent",
              "target": "org/demo-repo",
              "action": "開 issue #272 評論",
              "title": "",
              "reason": "Long synthetic comment",
              "risk": "none",
              "expiry": "2030-01-01T00:00:00Z",
              "status": "pending",
              "payload": {
                "kind": "comment",
                "preview": "${"a".repeat(120)}…",
                "fields": [
                  { "label": "Comment", "value": "$longBody" }
                ]
              }
            }
            """.trimIndent()
        )
        val event = GateEvent.fromJson(raw)
        val payload = event.payload
        assertNotNull(payload)
        assertEquals(20_000, payload!!.fields[0].value.length)
        assertFalse(payload.truncated)
    }
}
