package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.SignedAutopilotToggleRequest
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.ui.AutopilotUiState
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class AutopilotSettingsTest {
    private class FakeTransport(
        private val getHandler: (String) -> HttpResponse,
        private val postHandler: (String, String) -> HttpResponse
    ) : HttpTransport {
        var lastPostUrl: String? = null
        var lastPostBody: String? = null

        override fun get(url: String, headers: Map<String, String>): HttpResponse = getHandler(url)

        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            lastPostUrl = url
            lastPostBody = jsonBody
            return postHandler(url, jsonBody)
        }

        override fun patchJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse =
            error("unused")

        override fun delete(url: String, headers: Map<String, String>): HttpResponse = error("unused")
    }

    private val sampleStatusJson = """
        {
          "mode": "green",
          "disk_mode": "off",
          "overridden": true,
          "pending_window_secs": 15,
          "policy_generation": 4,
          "orange_locked": true,
          "active_scope": [
            {
              "grant_id": "grant:0123456789abcdef",
              "identity": "muse",
              "route": "discord",
              "methods": ["POST"],
              "paths": ["/api/v10/channels/*/messages"],
              "tiers": ["green"]
            }
          ]
        }
    """.trimIndent()

    @Test
    fun parsesStatusAndFormatsUiState() {
        val status = AutopilotStatusResponse.fromJson(JSONObject(sampleStatusJson))
        assertEquals(AutopilotMode.GREEN, status.mode)
        assertEquals(AutopilotMode.OFF, status.diskMode)
        assertTrue(status.overridden)
        assertEquals(15L, status.pendingWindowSecs)
        assertEquals(4L, status.policyGeneration)
        assertTrue(status.orangeLocked)
        assertEquals(1, status.activeScope.size)
        assertEquals("discord", status.activeScope[0].route)

        val ui = AutopilotUiState(status = status)
        assertTrue(ui.isGreen)
        assertEquals("Green (gen 4 · in-memory override; disk: Off)", ui.formatModeSummary())
        assertTrue(ui.formatScopeSummary().contains("muse → discord [POST]"))
    }

    @Test
    fun canonicalAutopilotPreimageMatchesContract() {
        val preimage = CanonicalPayloads.buildAutopilotPreimage(
            rpId = "sentinel.example.ts.net",
            deviceId = "dev-1",
            keyId = "key-1",
            changeId = "chg-1",
            mode = AutopilotMode.GREEN,
            signedAt = "2026-12-27T00:00:00Z"
        )
        val expected = "sentinel-gate-autopilot-v1\nsentinel.example.ts.net\ndev-1\nkey-1\nchg-1\ngreen\n2026-12-27T00:00:00Z\n"
        assertEquals(expected, String(preimage, Charsets.UTF_8))
    }

    @Test
    fun gateClientFetchesStatusAndSubmitsToggleAndHandlesErrors() {
        val transport = FakeTransport(
            getHandler = { HttpResponse(200, sampleStatusJson) },
            postHandler = { _, _ ->
                HttpResponse(
                    400,
                    """{"error":{"code":"autopilot_tier_locked","message":"orange autopilot mode is locked off (MVP lock)"}}"""
                )
            }
        )
        val client = GateClient(transport)
        val fetched = client.getAutopilotStatus("https://sentinel.example.ts.net")
        assertEquals(AutopilotMode.GREEN, fetched.mode)
        assertFalse(AutopilotUiState(status = fetched.copy(mode = AutopilotMode.OFF)).isGreen)

        val req = SignedAutopilotToggleRequest(
            rpId = "sentinel.example.ts.net",
            deviceId = "dev-1",
            keyId = "key-1",
            changeId = "chg-orange",
            mode = AutopilotMode.ORANGE,
            signedAt = "2026-12-27T00:00:00Z",
            signatureDerB64 = "AAAA",
            ownerPresenceVerified = true
        )
        try {
            client.setAutopilotMode("https://sentinel.example.ts.net", req)
            fail("expected orange rejection")
        } catch (err: Exception) {
            assertTrue(err.message.orEmpty().contains("locked"))
            assertEquals("https://sentinel.example.ts.net/api/v1/autopilot", transport.lastPostUrl)
        }
    }
}
