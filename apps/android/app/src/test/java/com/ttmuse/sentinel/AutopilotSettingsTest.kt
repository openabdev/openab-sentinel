package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.SignedAutopilotToggleRequest
import com.ttmuse.sentinel.model.UpdateAutopilotPreferencesRequest
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.ui.AutopilotErrorClass
import com.ttmuse.sentinel.ui.AutopilotUiState
import java.io.IOException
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

    @Test
    fun errorClassMapsFailuresAndFormatsDistinctSummaries() {
        assertEquals(
            AutopilotErrorClass.UNAUTHORIZED,
            AutopilotErrorClass.fromThrowable(GateHttpException(401, "unauthorized", "unauth"))
        )
        assertEquals(
            AutopilotErrorClass.UNAUTHORIZED,
            AutopilotErrorClass.fromThrowable(GateHttpException(403, "forbidden", "forbidden"))
        )
        assertEquals(
            AutopilotErrorClass.NOT_CONFIGURED,
            AutopilotErrorClass.fromThrowable(GateHttpException(503, "service_unavailable", "not configured"))
        )
        assertEquals(
            AutopilotErrorClass.NETWORK_OR_OTHER,
            AutopilotErrorClass.fromThrowable(GateHttpException(500, "internal", "boom"))
        )
        assertEquals(
            AutopilotErrorClass.NETWORK_OR_OTHER,
            AutopilotErrorClass.fromThrowable(IOException("timeout"))
        )
        assertEquals(
            AutopilotErrorClass.NETWORK_OR_OTHER,
            AutopilotErrorClass.fromThrowable(null)
        )

        val enTable = mapOf(
            R.string.autopilot_mode_prefix to "Mode: %1\$s",
            R.string.autopilot_status_loading to "Loading…",
            R.string.autopilot_status_unavailable to "Unavailable",
            R.string.autopilot_status_unauthorized to "Unauthorized (HTTP 401/403)",
            R.string.autopilot_status_not_configured to "Control not configured (HTTP 503)",
            R.string.autopilot_status_network_error to "Network or server error"
        )
        val zhTable = mapOf(
            R.string.autopilot_mode_prefix to "模式：%1\$s",
            R.string.autopilot_status_loading to "載入中…",
            R.string.autopilot_status_unavailable to "無法使用",
            R.string.autopilot_status_unauthorized to "未授權（HTTP 401/403）",
            R.string.autopilot_status_not_configured to "控制端未設定（HTTP 503）",
            R.string.autopilot_status_network_error to "網路或伺服器錯誤"
        )

        val states = listOf(
            AutopilotUiState(),
            AutopilotUiState(errorClass = AutopilotErrorClass.UNAUTHORIZED),
            AutopilotUiState(errorClass = AutopilotErrorClass.NOT_CONFIGURED),
            AutopilotUiState(errorClass = AutopilotErrorClass.NETWORK_OR_OTHER)
        )

        val enSummaries = states.map { it.formatModeSummary { id -> enTable.getValue(id) } }
        val zhSummaries = states.map { it.formatModeSummary { id -> zhTable.getValue(id) } }
        assertEquals(4, enSummaries.toSet().size)
        assertEquals(4, zhSummaries.toSet().size)
        assertEquals("Unavailable", enSummaries[0])
        assertEquals("Unauthorized (HTTP 401/403)", enSummaries[1])
        assertEquals("Control not configured (HTTP 503)", enSummaries[2])
        assertEquals("Network or server error", enSummaries[3])
        assertEquals("無法使用", zhSummaries[0])
        assertEquals("未授權（HTTP 401/403）", zhSummaries[1])
        assertEquals("控制端未設定（HTTP 503）", zhSummaries[2])
        assertEquals("網路或伺服器錯誤", zhSummaries[3])

        // Zero-arg fallback also distinguishes all error classes.
        assertEquals("Unauthorized (HTTP 401/403)", states[1].formatModeSummary())
        assertEquals("Control not configured (HTTP 503)", states[2].formatModeSummary())
        assertEquals("Network or server error", states[3].formatModeSummary())

        // Mode prefix is localized in both locales (no hardcoded English "Mode:" in zh-Hant).
        assertEquals("Mode: Unauthorized (HTTP 401/403)", states[1].formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：未授權（HTTP 401/403）", states[1].formatModeLine { id -> zhTable.getValue(id) })
        assertEquals("Mode: Control not configured (HTTP 503)", states[2].formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：控制端未設定（HTTP 503）", states[2].formatModeLine { id -> zhTable.getValue(id) })
        assertEquals("Mode: Network or server error", states[3].formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：網路或伺服器錯誤", states[3].formatModeLine { id -> zhTable.getValue(id) })
        assertEquals("Mode: Unauthorized (HTTP 401/403)", states[1].formatModeLine())
    }

    @Test
    fun refreshFailureAfterSuccessSurfacesErrorClassInBothLocales() {
        val loaded = AutopilotStatusResponse(
            mode = AutopilotMode.GREEN,
            diskMode = AutopilotMode.GREEN,
            overridden = false,
            pendingWindowSecs = 60,
            policyGeneration = 3,
            orangeLocked = true,
            activeScope = emptyList()
        )
        val enTable = mapOf(
            R.string.autopilot_mode_prefix to "Mode: %1\$s",
            R.string.autopilot_status_loading to "Loading…",
            R.string.autopilot_status_unavailable to "Unavailable",
            R.string.autopilot_status_unauthorized to "Unauthorized (HTTP 401/403)",
            R.string.autopilot_status_not_configured to "Control not configured (HTTP 503)",
            R.string.autopilot_status_network_error to "Network or server error"
        )
        val zhTable = mapOf(
            R.string.autopilot_mode_prefix to "模式：%1\$s",
            R.string.autopilot_status_loading to "載入中…",
            R.string.autopilot_status_unavailable to "無法使用",
            R.string.autopilot_status_unauthorized to "未授權（HTTP 401/403）",
            R.string.autopilot_status_not_configured to "控制端未設定（HTTP 503）",
            R.string.autopilot_status_network_error to "網路或伺服器錯誤"
        )

        val okState = AutopilotUiState(status = loaded)
        assertEquals("Mode: Green (gen 3)", okState.formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：Green (gen 3)", okState.formatModeLine { id -> zhTable.getValue(id) })

        val failed401 = okState.copy(errorClass = AutopilotErrorClass.UNAUTHORIZED, errorMessage = "401")
        assertEquals("Unauthorized (HTTP 401/403)", failed401.formatModeSummary { id -> enTable.getValue(id) })
        assertEquals("未授權（HTTP 401/403）", failed401.formatModeSummary { id -> zhTable.getValue(id) })
        assertEquals("Mode: Unauthorized (HTTP 401/403)", failed401.formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：未授權（HTTP 401/403）", failed401.formatModeLine { id -> zhTable.getValue(id) })

        val failed503 = okState.copy(errorClass = AutopilotErrorClass.NOT_CONFIGURED, errorMessage = "503")
        assertEquals("Mode: Control not configured (HTTP 503)", failed503.formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：控制端未設定（HTTP 503）", failed503.formatModeLine { id -> zhTable.getValue(id) })

        val failedNet = okState.copy(errorClass = AutopilotErrorClass.NETWORK_OR_OTHER, errorMessage = "timeout")
        assertEquals("Mode: Network or server error", failedNet.formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：網路或伺服器錯誤", failedNet.formatModeLine { id -> zhTable.getValue(id) })
        assertEquals("Network or server error", failedNet.formatModeSummary())

        // Clearing errorClass on a subsequent refresh/success restores the live status summary.
        val recovered = failed401.copy(errorClass = null, errorMessage = null)
        assertEquals("Mode: Green (gen 3)", recovered.formatModeLine { id -> enTable.getValue(id) })
        assertEquals("模式：Green (gen 3)", recovered.formatModeLine { id -> zhTable.getValue(id) })
    }

    @Test
    fun ignoreGreenNotificationsDecodesDefaultsAndPutUpdates() {
        // Legacy server omitting `ignore_green_notifications` defaults to false.
        val legacyJson = JSONObject(
            """
            {
              "mode": "green",
              "disk_mode": "off",
              "overridden": true,
              "pending_window_secs": 15,
              "policy_generation": 4,
              "orange_locked": true,
              "active_scope": []
            }
            """.trimIndent()
        )
        val legacyStatus = AutopilotStatusResponse.fromJson(legacyJson)
        assertFalse(legacyStatus.ignoreGreenNotifications)
        assertFalse(AutopilotUiState(status = legacyStatus).ignoreGreenNotifications)

        // Request JSON encodes snake_case key.
        val reqJson = UpdateAutopilotPreferencesRequest(ignoreGreenNotifications = true).toJson()
        assertEquals(true, reqJson.getBoolean("ignore_green_notifications"))

        // GateClient.updateAutopilotPreferences sends PUT /api/v1/autopilot and decodes response.
        val responseBody = """
            {
              "mode": "green",
              "disk_mode": "off",
              "overridden": true,
              "pending_window_secs": 15,
              "policy_generation": 4,
              "orange_locked": true,
              "active_scope": [],
              "ignore_green_notifications": true
            }
        """.trimIndent()
        var capturedMethod = ""
        var capturedUrl = ""
        var capturedBody = ""
        var capturedAuth: String? = null
        val fakeTransport = object : HttpTransport {
            override fun get(url: String, headers: Map<String, String>): HttpResponse =
                HttpResponse(404, "{}")
            override fun postJson(url: String, body: String, headers: Map<String, String>): HttpResponse =
                HttpResponse(404, "{}")
            override fun putJson(url: String, body: String, headers: Map<String, String>): HttpResponse {
                capturedMethod = "PUT"
                capturedUrl = url
                capturedBody = body
                capturedAuth = headers["Authorization"]
                return HttpResponse(200, responseBody)
            }
            override fun patchJson(url: String, body: String, headers: Map<String, String>): HttpResponse =
                HttpResponse(404, "{}")
            override fun delete(url: String, headers: Map<String, String>): HttpResponse =
                HttpResponse(404, "{}")
        }
        val client = GateClient(fakeTransport)
        val updated = client.updateAutopilotPreferences(
            endpointRaw = "https://sentinel.example.ts.net",
            request = UpdateAutopilotPreferencesRequest(ignoreGreenNotifications = true),
            bearerToken = "tok_513"
        )
        assertEquals("PUT", capturedMethod)
        assertEquals("https://sentinel.example.ts.net/api/v1/autopilot", capturedUrl)
        assertEquals("Bearer tok_513", capturedAuth)
        assertEquals(true, JSONObject(capturedBody).getBoolean("ignore_green_notifications"))
        assertEquals(true, updated.ignoreGreenNotifications)
        assertEquals(true, AutopilotUiState(status = updated).ignoreGreenNotifications)
    }
}
