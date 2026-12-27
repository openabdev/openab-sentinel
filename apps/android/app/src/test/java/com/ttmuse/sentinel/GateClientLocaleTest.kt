package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.UrlNormalizer
import org.junit.Assert.assertEquals
import org.junit.Test

class GateClientLocaleTest {

    private class RecordingTransport(private val responseBody: String) : HttpTransport {
        val requestedUrls = mutableListOf<String>()

        override fun get(url: String, headers: Map<String, String>): HttpResponse {
            requestedUrls += url
            return HttpResponse(code = 200, body = responseBody)
        }

        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            error("Unexpected POST to $url")
        }

        override fun delete(url: String, headers: Map<String, String>): HttpResponse {
            error("Unexpected DELETE to $url")
        }
    }

    @Test
    fun encodesLocaleQueryValueInListEventsSnapshot() {
        val transport = RecordingTransport("[]")
        val client = GateClient(transport)

        client.listEventsSnapshot(
            endpointRaw = "https://gate.example.com",
            since = 7L,
            status = EventStatus.PENDING,
            locale = "zh-Hant&evil=1 +x"
        )

        assertEquals(
            listOf("https://gate.example.com/api/v1/events?since=7&status=pending&locale=zh-Hant%26evil%3D1%20%2Bx"),
            transport.requestedUrls
        )
    }

    @Test
    fun encodesLocaleQueryValueInGetEvent() {
        val sampleEvent = """
            {
              "id": "evt_1",
              "cursor": 1,
              "caller": "tester",
              "target": "owner/repo",
              "action": "test",
              "title": "Sample event",
              "reason": "unit test",
              "risk": "none",
              "expiry": "2026-12-27T00:05:00Z",
              "status": "pending"
            }
        """.trimIndent()
        val transport = RecordingTransport(sampleEvent)
        val client = GateClient(transport)

        client.getEvent(
            endpointRaw = "https://gate.example.com",
            eventId = "evt_1",
            locale = "en/GB?foo=bar"
        )

        assertEquals(
            listOf("https://gate.example.com/api/v1/events/evt_1?locale=en%2FGB%3Ffoo%3Dbar"),
            transport.requestedUrls
        )
    }

    @Test
    fun leavesClosedEnumLocalesReadableAndEncodesWsLocale() {
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream?since=42&locale=zh-Hant",
            UrlNormalizer.buildEventsStreamUrl("https://gate.example.com", 42L, "zh-Hant")
        )
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream?locale=en%20US%26x%3D1",
            UrlNormalizer.buildEventsStreamUrl("https://gate.example.com", null, "en US&x=1")
        )
    }
}
