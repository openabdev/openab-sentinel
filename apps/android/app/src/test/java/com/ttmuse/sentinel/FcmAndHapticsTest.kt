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
import com.ttmuse.sentinel.push.BackgroundWsNotificationPolicy
import com.ttmuse.sentinel.push.FcmTokenSyncCoordinator
import com.ttmuse.sentinel.push.NewCardTracker
import com.ttmuse.sentinel.push.NotificationDedupTracker
import com.ttmuse.sentinel.push.SentinelMessagingService
import com.ttmuse.sentinel.push.VibrationPolicy
import kotlinx.coroutines.test.runTest
import java.time.Instant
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

    @Test
    fun backgroundWsSelectsPendingUnexpiredEventsAndSuppressesInForeground() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val dedup = NotificationDedupTracker()
        val liveEvent = sampleEvent("evt-bg-1").copy(expiry = "2026-12-28T10:05:00Z")
        val expiredEvent = sampleEvent("evt-bg-expired").copy(expiry = "2026-12-28T09:59:00Z")
        val approvedEvent = sampleEvent("evt-bg-approved", status = EventStatus.APPROVED)
            .copy(expiry = "2026-12-28T10:05:00Z")

        // Foreground suppresses local WS notifications completely (and does not consume dedup slots).
        val fgResult = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(liveEvent),
            isForeground = true,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertTrue(fgResult.isEmpty())
        assertFalse(dedup.hasClaimed("evt-bg-1"))

        // Background selects only live pending event with remaining timeout.
        val bgResult = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(liveEvent, expiredEvent, approvedEvent),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertEquals(1, bgResult.size)
        assertEquals("evt-bg-1", bgResult[0].eventId)
        assertEquals(300_000L, bgResult[0].timeoutAfterMs)
    }

    @Test
    fun dedupPreventsDoubleNotificationAcrossWsAndFcmInEitherOrder() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val dedup = NotificationDedupTracker()

        // Order A: WS arrives first in background, then FCM arrives for the same event_id.
        val wsEvt = sampleEvent("evt-race-a").copy(expiry = "2026-12-28T10:05:00Z")
        val wsSelected = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(wsEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertEquals(1, wsSelected.size)

        var fcmNotifyCountA = 0
        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-race-a",
                "expires_at" to "2026-12-28T10:05:00Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup,
            onNotify = { _, _ -> fcmNotifyCountA += 1 },
            onForegroundRefresh = {}
        )
        assertEquals("FCM must be suppressed after WS already notified evt-race-a", 0, fcmNotifyCountA)

        // Order B: FCM arrives first in background, then WS arrives for the same event_id.
        var fcmNotifyCountB = 0
        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-race-b",
                "expires_at" to "2026-12-28T10:05:00Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup,
            onNotify = { _, _ -> fcmNotifyCountB += 1 },
            onForegroundRefresh = {}
        )
        assertEquals(1, fcmNotifyCountB)

        val wsEvtB = sampleEvent("evt-race-b").copy(expiry = "2026-12-28T10:05:00Z")
        val wsSelectedB = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(wsEvtB),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertTrue("WS local notify must be suppressed after FCM already notified evt-race-b", wsSelectedB.isEmpty())
    }

    @Test
    fun foregroundFcmSuppressesRedundantRefreshWhenEventAlreadyVisible() {
        var notifyCount = 0
        var refreshCount = 0

        // Event already visible in foreground -> neither notify nor redundant refresh.
        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-already-shown"
            ),
            isForeground = true,
            isEventAlreadyVisible = { it == "evt-already-shown" },
            onNotify = { _, _ -> notifyCount += 1 },
            onForegroundRefresh = { refreshCount += 1 }
        )
        assertEquals(0, notifyCount)
        assertEquals(0, refreshCount)

        // Event NOT yet visible in foreground -> still no notification, but triggers foreground refresh.
        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-not-yet-shown"
            ),
            isForeground = true,
            isEventAlreadyVisible = { it == "evt-already-shown" },
            onNotify = { _, _ -> notifyCount += 1 },
            onForegroundRefresh = { refreshCount += 1 }
        )
        assertEquals(0, notifyCount)
        assertEquals(1, refreshCount)
    }

    @Test
    fun fcmTokenSyncCoordinatorRetriesTransientFailuresAndSkipsAlreadySynced() = runTest {
        val coordinator = FcmTokenSyncCoordinator()
        var attempts = 0
        val delays = mutableListOf<Long>()

        // Fails twice with transient error, succeeds on 3rd attempt.
        val ok = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-1",
            maxAttempts = 3,
            initialDelayMs = 100L,
            delayFn = { delays.add(it) }
        ) { _, _, _ ->
            attempts += 1
            if (attempts < 3) throw RuntimeException("transient network error")
        }
        assertTrue(ok)
        assertEquals(3, attempts)
        assertEquals(listOf(100L, 200L), delays)
        assertTrue(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-1"))

        // Subsequent call with same (endpoint, deviceId, token) is a no-op.
        val deduped = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-1"
        ) { _, _, _ ->
            attempts += 1
        }
        assertTrue(deduped)
        assertEquals(3, attempts)

        // Rotated token triggers a new upload.
        val rotated = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-2"
        ) { _, _, _ ->
            attempts += 1
        }
        assertTrue(rotated)
        assertEquals(4, attempts)

        // Permanent 4xx does not retry and does not mark synced.
        coordinator.clearSynced()
        var permAttempts = 0
        val permOk = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-3",
            maxAttempts = 3,
            initialDelayMs = 100L,
            delayFn = { delays.add(it) }
        ) { _, _, _ ->
            permAttempts += 1
            throw GateHttpException(403, "forbidden", "forbidden")
        }
        assertFalse(permOk)
        assertEquals(1, permAttempts)
        assertFalse(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-3"))
    }
}
