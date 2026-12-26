package com.ttmuse.sentinel

import android.media.AudioManager
import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.net.PairingResult
import com.ttmuse.sentinel.push.AppVisibility
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.NewCardTracker
import com.ttmuse.sentinel.push.SentinelMessagingService
import com.ttmuse.sentinel.push.VibrationPolicy
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult
import com.ttmuse.sentinel.store.unpairSafely
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private class RecordingFcmTransport(
    var patchStatus: Int = 200,
    var deleteStatus: Int = 204
) : HttpTransport {
    var lastMethod: String? = null
    var lastUrl: String? = null
    var lastBody: String? = null

    override fun get(url: String, headers: Map<String, String>): HttpResponse {
        lastMethod = "GET"
        lastUrl = url
        return HttpResponse(404, "{}")
    }

    override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        lastMethod = "POST"
        lastUrl = url
        lastBody = jsonBody
        return HttpResponse(404, "{}")
    }

    override fun patchJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        lastMethod = "PATCH"
        lastUrl = url
        lastBody = jsonBody
        return HttpResponse(patchStatus, "{}")
    }

    override fun delete(url: String, headers: Map<String, String>): HttpResponse {
        lastMethod = "DELETE"
        lastUrl = url
        lastBody = null
        return HttpResponse(deleteStatus, "{}")
    }
}

class FcmAndHapticsTest {

    private fun sampleEvent(
        id: String,
        status: EventStatus = EventStatus.PENDING,
        cursor: Long = 1L,
        action: String = "merge_pr",
        target: String = "example-org/example-repo"
    ) = GateEvent(
        id = id,
        cursor = cursor,
        caller = "ci-bot",
        target = target,
        action = action,
        title = "Sensitive title for $id",
        reason = "Sensitive reason for $id",
        risk = RiskLevel.ORANGE,
        expiry = "2026-12-31T00:00:00Z",
        status = status
    )

    @Test
    fun initialSnapshotSeedsWithoutTriggeringVibration() {
        val tracker = NewCardTracker()
        assertFalse(tracker.isSeeded)

        tracker.seedFromSnapshot(listOf(sampleEvent("evt-1"), sampleEvent("evt-2")))

        assertTrue(tracker.isSeeded)
        assertTrue(tracker.hasSeen("evt-1"))
        assertTrue(tracker.hasSeen("evt-2"))
        // Replay of already-seeded snapshot items over WS must NOT vibrate.
        val replayed = tracker.onLiveEvents(listOf(sampleEvent("evt-1"), sampleEvent("evt-2")))
        assertTrue(replayed.isEmpty())
    }

    @Test
    fun genuinelyNewPendingEventVibratesExactlyOnce() {
        val tracker = NewCardTracker()
        tracker.seedFromSnapshot(listOf(sampleEvent("evt-1")))

        val first = tracker.onLiveEvents(listOf(sampleEvent("evt-2", cursor = 2L)))
        assertEquals(listOf("evt-2"), first.map { it.id })

        // Duplicate frame, list refresh, and status update must NOT re-vibrate.
        assertTrue(tracker.onLiveEvents(listOf(sampleEvent("evt-2", cursor = 2L))).isEmpty())
        assertTrue(
            tracker.onLiveEvents(
                listOf(sampleEvent("evt-2", status = EventStatus.APPROVED, cursor = 3L))
            ).isEmpty()
        )
        tracker.seedFromSnapshot(listOf(sampleEvent("evt-1"), sampleEvent("evt-2")))
        assertTrue(tracker.onLiveEvents(listOf(sampleEvent("evt-2", cursor = 2L))).isEmpty())
    }

    @Test
    fun wakeupResyncPulsesOnceForNewCardWhenSeeded() {
        val tracker = NewCardTracker()
        // Before first seed, wake-up resync seeds quietly without spamming.
        val beforeSeed = tracker.reconcileWakeupSnapshot(listOf(sampleEvent("evt-1")))
        assertTrue(beforeSeed.isEmpty())
        assertTrue(tracker.isSeeded)

        // After seed, a genuinely new card arriving via wake-up resync pulses once.
        val afterSeed = tracker.reconcileWakeupSnapshot(
            listOf(sampleEvent("evt-1"), sampleEvent("evt-2", cursor = 2L))
        )
        assertEquals(listOf("evt-2"), afterSeed.map { it.id })

        // Subsequent wake-up resync or WS frame for evt-2 does NOT re-vibrate.
        assertTrue(tracker.reconcileWakeupSnapshot(listOf(sampleEvent("evt-2"))).isEmpty())
        assertTrue(tracker.onLiveEvents(listOf(sampleEvent("evt-2"))).isEmpty())
    }

    @Test
    fun markSeededIfUnseededUnlocksLivePulseAfterFailedCatchUp() {
        val tracker = NewCardTracker()
        assertFalse(tracker.isSeeded)

        tracker.markSeededIfUnseeded()
        assertTrue(tracker.isSeeded)

        val arrived = tracker.onLiveEvents(listOf(sampleEvent("evt-after-ws-open")))
        assertEquals(listOf("evt-after-ws-open"), arrived.map { it.id })
    }

    @Test
    fun nonPendingIncomingEventDoesNotVibrate() {
        val tracker = NewCardTracker()
        tracker.seedFromSnapshot(emptyList())

        val result = tracker.onLiveEvents(
            listOf(sampleEvent("evt-expired", status = EventStatus.EXPIRED))
        )
        assertTrue(result.isEmpty())
        assertTrue(tracker.hasSeen("evt-expired"))
    }

    @Test
    fun liveEventBeforeSeedDoesNotSpamOrRevibrateAfterSeed() {
        val tracker = NewCardTracker()
        val early = tracker.onLiveEvents(listOf(sampleEvent("evt-early")))
        assertTrue(early.isEmpty())
        assertTrue(tracker.hasSeen("evt-early"))

        tracker.seedFromSnapshot(listOf(sampleEvent("evt-early")))
        assertTrue(tracker.onLiveEvents(listOf(sampleEvent("evt-early"))).isEmpty())

        val afterSeed = tracker.onLiveEvents(listOf(sampleEvent("evt-new")))
        assertEquals(listOf("evt-new"), afterSeed.map { it.id })
    }

    @Test
    fun resetClearsSeenState() {
        val tracker = NewCardTracker()
        tracker.seedFromSnapshot(listOf(sampleEvent("evt-1")))
        tracker.reset()
        assertFalse(tracker.isSeeded)
        assertFalse(tracker.hasSeen("evt-1"))
    }

    @Test
    fun wakeupClassifierFailsClosed() {
        assertTrue(SentinelMessagingService.isWakeupMessage("approval_wakeup"))
        assertFalse(SentinelMessagingService.isWakeupMessage(null))
        assertFalse(SentinelMessagingService.isWakeupMessage(""))
        assertFalse(SentinelMessagingService.isWakeupMessage("other"))
        assertFalse(SentinelMessagingService.isWakeupMessage("APPROVAL_WAKEUP"))
    }

    @Test
    fun appVisibilityUsesOwnerTokenForOverlappingTransitions() {
        AppVisibility.reset()
        val ownerA = Any()
        val ownerB = Any()
        var calledB = false

        AppVisibility.enterForeground(ownerA) {}
        assertTrue(AppVisibility.isInForeground)

        // Activity B starts before Activity A stops.
        AppVisibility.enterForeground(ownerB) { calledB = true }
        AppVisibility.exitForeground(ownerA)

        assertTrue(AppVisibility.isInForeground)
        AppVisibility.onForegroundWakeup?.invoke()
        assertTrue(calledB)

        AppVisibility.exitForeground(ownerB)
        assertFalse(AppVisibility.isInForeground)
        assertEquals(null, AppVisibility.onForegroundWakeup)
    }

    @Test
    fun notificationContentIsStrictlyGeneric() {
        val content = ApprovalNotifier.buildGenericContent()
        assertEquals("sentinel_approval_requests", ApprovalNotifier.CHANNEL_ID)
        assertEquals("Sentinel", content.title)
        assertEquals("New approval request", content.text)

        val sensitive = listOf("merge_pr", "example-org/example-repo", "secret", "token", "deploy")
        for (needle in sensitive) {
            assertFalse(content.title.contains(needle, ignoreCase = true))
            assertFalse(content.text.contains(needle, ignoreCase = true))
        }
    }

    @Test
    fun vibrationPolicyRespectsRingerModeAndCalls() {
        assertTrue(VibrationPolicy.shouldVibrate(AudioManager.RINGER_MODE_NORMAL, AudioManager.MODE_NORMAL))
        assertTrue(VibrationPolicy.shouldVibrate(AudioManager.RINGER_MODE_VIBRATE, AudioManager.MODE_NORMAL))
        assertFalse(VibrationPolicy.shouldVibrate(AudioManager.RINGER_MODE_SILENT, AudioManager.MODE_NORMAL))
        assertFalse(VibrationPolicy.shouldVibrate(AudioManager.RINGER_MODE_NORMAL, AudioManager.MODE_IN_CALL))
        assertFalse(VibrationPolicy.shouldVibrate(AudioManager.RINGER_MODE_VIBRATE, AudioManager.MODE_IN_COMMUNICATION))
    }

    @Test
    fun updateFcmTokenSendsPatchWithExpectedPathAndBody() {
        val transport = RecordingFcmTransport(patchStatus = 200)
        val client = PairingClient(transport, InMemoryKeyStoreProvider())

        client.updateFcmToken("https://gate.example.com", "android-test-1", "fcm-token-test-123")

        assertEquals("PATCH", transport.lastMethod)
        assertEquals("https://gate.example.com/api/v1/devices/android-test-1/fcm", transport.lastUrl)
        val parsed = JSONObject(transport.lastBody!!)
        assertEquals("fcm-token-test-123", parsed.getString("fcm_token"))
    }

    @Test
    fun updateFcmTokenAccepts204AndRejects500() {
        val ok204 = RecordingFcmTransport(patchStatus = 204)
        PairingClient(ok204, InMemoryKeyStoreProvider())
            .updateFcmToken("https://gate.example.com", "android-test-1", "fcm-token-test-123")

        val err500 = RecordingFcmTransport(patchStatus = 500)
        try {
            PairingClient(err500, InMemoryKeyStoreProvider())
                .updateFcmToken("https://gate.example.com", "android-test-1", "fcm-token-test-123")
            fail("Expected GateHttpException on HTTP 500")
        } catch (e: GateHttpException) {
            assertEquals(500, e.statusCode)
        }
    }

    @Test
    fun clearFcmTokenSendsDeleteAndAccepts200_204_404() {
        for (code in listOf(200, 204, 404)) {
            val transport = RecordingFcmTransport(deleteStatus = code)
            PairingClient(transport, InMemoryKeyStoreProvider())
                .clearFcmToken("https://gate.example.com", "android-test-1")
            assertEquals("DELETE", transport.lastMethod)
            assertEquals("https://gate.example.com/api/v1/devices/android-test-1/fcm", transport.lastUrl)
        }
    }

    @Test
    fun unpairClearsFcmTokenOnlyAfterRevokeSucceeds() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val profile = EndpointProfile(
            endpoint = "https://gate.example.com",
            rpId = "gate.example.com",
            rpName = "Example Gate",
            deviceId = "android-test-1",
            keyId = "key-1",
            keyAlias = "alias-1",
            tailnetIdentity = "owner.example.test"
        )
        store.saveProfile(profile)
        store.activeEndpoint = profile.endpoint

        // 1. If revoke fails, clearFcmToken MUST NOT be called.
        var clearCalledOnFailure = false
        val failingClient = object : PairingClientProtocol {
            override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult {
                throw UnsupportedOperationException()
            }

            override fun revokeDevice(endpointRaw: String, deviceId: String) {
                throw RuntimeException("Revoke HTTP 500")
            }

            override fun clearFcmToken(endpointRaw: String, deviceId: String) {
                clearCalledOnFailure = true
            }
        }
        val failedResult = unpairSafely(profile.endpoint, store, failingClient, InMemoryKeyStoreProvider())
        assertTrue(failedResult is UnpairResult.Failed)
        assertFalse(clearCalledOnFailure)

        // 2. When revoke succeeds, clearFcmToken IS called afterward (best-effort).
        val order = mutableListOf<String>()
        val okClient = object : PairingClientProtocol {
            override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult {
                throw UnsupportedOperationException()
            }

            override fun revokeDevice(endpointRaw: String, deviceId: String) {
                order.add("revoke")
            }

            override fun clearFcmToken(endpointRaw: String, deviceId: String) {
                order.add("clear")
                throw RuntimeException("Endpoint FCM endpoint not yet deployed")
            }
        }
        val okResult = unpairSafely(profile.endpoint, store, okClient, InMemoryKeyStoreProvider())
        assertTrue(okResult is UnpairResult.Success)
        assertEquals(listOf("revoke", "clear"), order)
    }
}
