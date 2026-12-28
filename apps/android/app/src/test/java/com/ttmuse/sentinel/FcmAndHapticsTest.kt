package com.ttmuse.sentinel

import android.media.AudioManager
import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.R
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
import com.ttmuse.sentinel.push.FcmPushStatus
import com.ttmuse.sentinel.push.FcmRegistration
import com.ttmuse.sentinel.push.FcmTokenSyncCoordinator
import com.ttmuse.sentinel.push.InMemoryNotificationDedupStore
import com.ttmuse.sentinel.push.NewCardTracker
import com.ttmuse.sentinel.push.NotificationDedupTracker
import com.ttmuse.sentinel.push.SentinelMessagingService
import com.ttmuse.sentinel.push.VibrationPolicy
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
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

        // Order A: WS arrives first in background and posts successfully, then FCM arrives for the same event_id.
        val wsEvt = sampleEvent("evt-race-a").copy(expiry = "2026-12-28T10:05:00Z")
        val wsSelected = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(wsEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertEquals(1, wsSelected.size)
        // Selection itself must NOT pre-consume the dedup claim before posting (B1).
        assertFalse(dedup.hasClaimed("evt-race-a", nowMs))
        val wsPosted = ApprovalNotifier.postWithDedup(
            eventId = wsSelected[0].eventId,
            dedupTracker = dedup,
            nowEpochMs = nowMs,
            hasPermission = { true },
            postAction = { true }
        )
        assertTrue(wsPosted)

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

    @Test
    fun missingPermissionDoesNotConsumeDedupClaim() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val dedup = NotificationDedupTracker()
        var postCalls = 0

        val firstAttempt = ApprovalNotifier.postWithDedup(
            eventId = "evt-perm-1",
            dedupTracker = dedup,
            nowEpochMs = nowMs,
            hasPermission = { false },
            postAction = {
                postCalls += 1
                true
            }
        )
        assertFalse(firstAttempt)
        assertEquals(0, postCalls)
        assertFalse("Missing permission must NOT consume dedup claim", dedup.hasClaimed("evt-perm-1", nowMs))

        // Once permission is granted (or another channel retries), notification posts cleanly.
        val secondAttempt = ApprovalNotifier.postWithDedup(
            eventId = "evt-perm-1",
            dedupTracker = dedup,
            nowEpochMs = nowMs,
            hasPermission = { true },
            postAction = {
                postCalls += 1
                true
            }
        )
        assertTrue(secondAttempt)
        assertEquals(1, postCalls)
        assertTrue(dedup.hasClaimed("evt-perm-1", nowMs))
    }

    @Test
    fun notifyExceptionRollsBackDedupClaim() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val dedup = NotificationDedupTracker()
        var loggedFailure = false

        val failed = ApprovalNotifier.postWithDedup(
            eventId = "evt-throw-1",
            dedupTracker = dedup,
            nowEpochMs = nowMs,
            hasPermission = { true },
            onPostFailure = { loggedFailure = true },
            postAction = { throw SecurityException("POST_NOTIFICATIONS revoked mid-flight") }
        )
        assertFalse(failed)
        assertTrue(loggedFailure)
        assertFalse("Exception during notify() must roll back dedup claim", dedup.hasClaimed("evt-throw-1", nowMs))

        // Subsequent FCM delivery can still notify because claim was rolled back.
        var fcmPosted = 0
        val retryOk = SentinelMessagingService.handleWakeupDataWithResult(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-throw-1",
                "expires_at" to "2026-12-28T10:05:00Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup,
            onNotify = { _, _, _ ->
                fcmPosted += 1
                true
            },
            onForegroundRefresh = {}
        )
        assertTrue(retryOk)
        assertEquals(1, fcmPosted)
        assertTrue(dedup.hasClaimed("evt-throw-1", nowMs))
    }

    @Test
    fun dedupSurvivesProcessRestartViaPersistentStore() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val sharedStore = InMemoryNotificationDedupStore()

        val trackerBeforeRestart = NotificationDedupTracker(store = sharedStore, nowEpochMs = nowMs)
        assertTrue(trackerBeforeRestart.tryClaim("evt-persist-1", nowMs))

        // Simulate process restart by instantiating a brand-new tracker over the same persistent store.
        val trackerAfterRestart = NotificationDedupTracker(store = sharedStore, nowEpochMs = nowMs + 5_000L)
        assertTrue(trackerAfterRestart.hasClaimed("evt-persist-1", nowMs + 5_000L))
        assertFalse(trackerAfterRestart.tryClaim("evt-persist-1", nowMs + 5_000L))
    }

    @Test
    fun dedupPrunesExpiredEntriesAndRespectsMaxEntries() {
        val t0 = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val store = InMemoryNotificationDedupStore()
        val tracker = NotificationDedupTracker(
            maxEntries = 3,
            ttlMs = 60_000L,
            store = store,
            nowEpochMs = t0
        )

        assertTrue(tracker.tryClaim("evt-1", t0))
        assertTrue(tracker.tryClaim("evt-2", t0 + 1_000L))
        assertTrue(tracker.tryClaim("evt-3", t0 + 2_000L))
        assertTrue(tracker.tryClaim("evt-4", t0 + 3_000L))
        // Bounded cap evicts oldest ("evt-1").
        assertEquals(3, tracker.size(t0 + 3_000L))
        assertFalse(tracker.hasClaimed("evt-1", t0 + 3_000L))
        assertTrue(tracker.hasClaimed("evt-2", t0 + 3_000L))

        // After TTL expires, remaining entries are pruned.
        val afterTtl = t0 + 65_000L
        assertEquals(0, tracker.size(afterTtl))
        assertFalse(tracker.hasClaimed("evt-4", afterTtl))
        assertTrue(tracker.tryClaim("evt-4", afterTtl))
    }

    @Test
    fun foregroundDisplayedCardClaimSuppressesSubsequentBackgroundFcm() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val sharedStore = InMemoryNotificationDedupStore()
        val dedup = NotificationDedupTracker(store = sharedStore, nowEpochMs = nowMs)

        // Card is displayed in foreground UI -> claimed persistently.
        dedup.claimDisplayed(listOf("evt-fg-displayed-1"), nowMs)

        // Later, app goes to background and delayed FCM arrives for the same event.
        var fcmNotifyCount = 0
        val posted = SentinelMessagingService.handleWakeupDataWithResult(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-fg-displayed-1",
                "expires_at" to "2026-12-28T10:05:00Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs + 10_000L,
            dedupTracker = dedup,
            onNotify = { _, _, _ ->
                fcmNotifyCount += 1
                true
            },
            onForegroundRefresh = {}
        )
        assertFalse(posted)
        assertEquals(0, fcmNotifyCount)
    }

    @Test
    fun blankEventIdFailsClosedOrUsesDeterministicExpiryFallback() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val dedup = NotificationDedupTracker()

        // Blank/null event_id with no fallback fails closed so dedup cannot be silently bypassed.
        assertFalse(dedup.tryClaim(null, nowMs))
        assertFalse(dedup.tryClaim("   ", nowMs))

        // Legacy FCM missing event_id with expires_at uses deterministic fallback key: notifies once, suppresses duplicate.
        var notifyCount = 0
        val legacyData = mapOf(
            "type" to SentinelMessagingService.WAKEUP_TYPE,
            "event_id" to "   ",
            "expires_at" to "2026-12-28T10:05:00Z"
        )
        assertTrue(
            SentinelMessagingService.handleWakeupDataWithResult(
                data = legacyData,
                isForeground = false,
                nowEpochMs = nowMs,
                dedupTracker = dedup,
                onNotify = { _, _, _ ->
                    notifyCount += 1
                    true
                },
                onForegroundRefresh = {}
            )
        )
        assertFalse(
            SentinelMessagingService.handleWakeupDataWithResult(
                data = legacyData,
                isForeground = false,
                nowEpochMs = nowMs + 1_000L,
                dedupTracker = dedup,
                onNotify = { _, _, _ ->
                    notifyCount += 1
                    true
                },
                onForegroundRefresh = {}
            )
        )
        assertEquals(1, notifyCount)
    }

    @Test
    fun onNewTokenRoutesThroughCoordinatorWithRetry() = runTest {
        val coordinator = FcmTokenSyncCoordinator()
        var attempts = 0
        val client = object : PairingClientProtocol {
            override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult {
                throw UnsupportedOperationException()
            }

            override fun revokeDevice(endpointRaw: String, deviceId: String) {
                throw UnsupportedOperationException()
            }

            override fun updateFcmToken(endpointRaw: String, deviceId: String, fcmToken: String) {
                attempts += 1
                if (attempts == 1) throw RuntimeException("transient disconnect")
            }
        }

        val ok = SentinelMessagingService.handleNewToken(
            endpoint = "https://gate.example.com",
            deviceId = "android-rot-1",
            token = "fcm-rotated-tok",
            pairingClient = client,
            coordinator = coordinator,
            maxAttempts = 3,
            initialDelayMs = 10L,
            delayFn = {}
        )
        assertTrue(ok)
        assertEquals(2, attempts)
        assertTrue(coordinator.isSynced("https://gate.example.com", "android-rot-1", "fcm-rotated-tok"))
    }

    @Test
    fun coordinatorSingleFlightAndGenerationGuardSuppressesStaleUpload() = runTest {
        val coordinator = FcmTokenSyncCoordinator()
        val oldUploadStarted = CompletableDeferred<Unit>()
        val allowOldUploadFinish = CompletableDeferred<Unit>()

        val oldJob = async {
            coordinator.uploadWithRetry(
                endpoint = "https://gate.example.com",
                deviceId = "android-1",
                token = "fcm-tok-old",
                maxAttempts = 2,
                initialDelayMs = 0L
            ) { _, _, _ ->
                oldUploadStarted.complete(Unit)
                allowOldUploadFinish.await()
            }
        }

        oldUploadStarted.await()

        // Concurrent duplicate for same key is single-flight suppressed.
        var dupCalls = 0
        val dupResult = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-old"
        ) { _, _, _ -> dupCalls += 1 }
        assertFalse(dupResult)
        assertEquals(0, dupCalls)

        // Newer token supersedes old generation and succeeds.
        val newOk = coordinator.uploadWithRetry(
            endpoint = "https://gate.example.com",
            deviceId = "android-1",
            token = "fcm-tok-new",
            force = true
        ) { _, _, _ -> }
        assertTrue(newOk)
        assertTrue(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-new"))

        // Now let old upload finish; generation guard must prevent it from clobbering lastSynced.
        allowOldUploadFinish.complete(Unit)
        assertFalse(oldJob.await())
        assertTrue(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-new"))
        assertFalse(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-old"))

        // Explicit invalidation clears synced state.
        coordinator.clearSynced()
        assertFalse(coordinator.isSynced("https://gate.example.com", "android-1", "fcm-tok-new"))
    }

    @Test
    fun fcmPushStatusReportsMissingConfigSyncedAndPending() {
        val coordinator = FcmTokenSyncCoordinator()
        assertEquals(
            FcmPushStatus.MISSING_FIREBASE_CONFIG,
            FcmRegistration.pushStatus(
                firebaseConfigured = false,
                endpoint = "https://gate.example.com",
                deviceId = "android-1",
                coordinator = coordinator
            )
        )
        assertEquals(
            FcmPushStatus.CONFIGURED_PENDING,
            FcmRegistration.pushStatus(
                firebaseConfigured = true,
                endpoint = "https://gate.example.com",
                deviceId = "android-1",
                coordinator = coordinator
            )
        )
        coordinator.markSynced("https://gate.example.com", "android-1", "tok-1")
        assertEquals(
            FcmPushStatus.CONFIGURED_SYNCED,
            FcmRegistration.pushStatus(
                firebaseConfigured = true,
                endpoint = "https://gate.example.com",
                deviceId = "android-1",
                coordinator = coordinator
            )
        )
    }

    @Test
    fun backgroundReconnectSnapshotRoutesNewPendingThroughLocalNotificationDedup() {
        val nowMs = Instant.parse("2026-12-28T10:00:00Z").toEpochMilli()
        val tracker = NewCardTracker()
        val dedup = NotificationDedupTracker()

        // Initial seed while connected.
        val existing = sampleEvent("evt-snap-old").copy(expiry = "2026-12-28T10:05:00Z")
        tracker.seedFromSnapshot(listOf(existing))

        // Background reconnect snapshot brings both existing + a newly created pending event.
        val arrived = sampleEvent("evt-snap-new", cursor = 2L).copy(expiry = "2026-12-28T10:05:00Z")
        val newPending = tracker.reconcileWakeupSnapshot(listOf(existing, arrived))
        assertEquals(listOf("evt-snap-new"), newPending.map { it.id })

        val toNotify = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = newPending,
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )
        assertEquals(1, toNotify.size)
        assertEquals("evt-snap-new", toNotify[0].eventId)

        val posted = ApprovalNotifier.postWithDedup(
            eventId = toNotify[0].eventId,
            dedupTracker = dedup,
            nowEpochMs = nowMs,
            hasPermission = { true },
            postAction = { true }
        )
        assertTrue(posted)

        // Subsequent FCM for evt-snap-new is suppressed by shared dedup.
        var fcmNotifyCount = 0
        SentinelMessagingService.handleWakeupDataWithResult(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-snap-new",
                "expires_at" to "2026-12-28T10:05:00Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs + 1_000L,
            dedupTracker = dedup,
            onNotify = { _, _, _ ->
                fcmNotifyCount += 1
                true
            },
            onForegroundRefresh = {}
        )
        assertEquals(0, fcmNotifyCount)
    }

    @Test
    fun notificationStyleResolvesTitleColorAndSmallIconForAllTiersAndFallback() {
        val green = ApprovalNotifier.resolveNotificationStyle("green")
        assertEquals(ApprovalNotifier.GENERIC_TITLE_GREEN, green.title)
        assertEquals(ApprovalNotifier.GENERIC_TEXT, green.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_GREEN, green.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_green, green.smallIconRes)

        val orange = ApprovalNotifier.resolveNotificationStyle("ORANGE")
        assertEquals(ApprovalNotifier.GENERIC_TITLE_ORANGE, orange.title)
        assertEquals(ApprovalNotifier.GENERIC_TEXT, orange.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_ORANGE, orange.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_orange, orange.smallIconRes)

        val red = ApprovalNotifier.resolveNotificationStyle(" red ")
        assertEquals(ApprovalNotifier.GENERIC_TITLE_RED, red.title)
        assertEquals(ApprovalNotifier.GENERIC_TEXT, red.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_RED, red.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_red, red.smallIconRes)

        // Missing or unknown final_tier falls back gracefully to neutral default without crashing
        for (unknown in listOf(null, "", "   ", "purple", "critical")) {
            val fallback = ApprovalNotifier.resolveNotificationStyle(unknown)
            assertEquals(ApprovalNotifier.GENERIC_TITLE, fallback.title)
            assertEquals(ApprovalNotifier.GENERIC_TEXT, fallback.text)
            assertEquals(null, fallback.accentColor)
            assertEquals(R.drawable.ic_stat_sentinel, fallback.smallIconRes)
        }
    }

    @Test
    fun backgroundWsNotificationPolicyPropagatesFinalTierForGreenOrangeRed() {
        val nowMs = 1_798_452_000_000L
        val dedup = NotificationDedupTracker(nowEpochMs = nowMs)
        val events = listOf(
            sampleEvent("evt-ws-green").copy(risk = RiskLevel.NONE, expiry = "2026-12-28T10:05:00Z"),
            sampleEvent("evt-ws-orange").copy(risk = RiskLevel.ORANGE, expiry = "2026-12-28T10:05:00Z"),
            sampleEvent("evt-ws-red").copy(risk = RiskLevel.RED, expiry = "2026-12-28T10:05:00Z")
        )

        val selected = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = events,
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = dedup
        )

        assertEquals(3, selected.size)
        assertEquals("green", selected[0].finalTier)
        assertEquals("orange", selected[1].finalTier)
        assertEquals("red", selected[2].finalTier)
    }

    @Test
    fun localizedNotificationStyleMatchesEnAndZhTwStringResources() {
        fun parseStringsXml(relativePath: String): Map<String, String> {
            val file = java.io.File(relativePath).takeIf { it.exists() }
                ?: java.io.File("app/$relativePath")
            assertTrue("Missing strings.xml at $relativePath", file.exists())
            val doc = javax.xml.parsers.DocumentBuilderFactory.newInstance()
                .newDocumentBuilder()
                .parse(file)
            val nodes = doc.getElementsByTagName("string")
            val result = mutableMapOf<String, String>()
            for (i in 0 until nodes.length) {
                val elem = nodes.item(i) as org.w3c.dom.Element
                result[elem.getAttribute("name")] = elem.textContent
            }
            return result
        }

        val idToName = mapOf(
            R.string.notif_wakeup_title to "notif_wakeup_title",
            R.string.notif_wakeup_title_green to "notif_wakeup_title_green",
            R.string.notif_wakeup_title_orange to "notif_wakeup_title_orange",
            R.string.notif_wakeup_title_red to "notif_wakeup_title_red",
            R.string.notif_wakeup_body to "notif_wakeup_body"
        )

        val enStrings = parseStringsXml("src/main/res/values/strings.xml")
        val enResolver: (Int) -> String = { resId -> enStrings.getValue(idToName.getValue(resId)) }

        assertEquals("🟢 Sentinel · Green", ApprovalNotifier.resolveNotificationStyle("green", enResolver).title)
        assertEquals("🟠 Sentinel · Orange", ApprovalNotifier.resolveNotificationStyle("orange", enResolver).title)
        assertEquals("🔴 Sentinel · Red", ApprovalNotifier.resolveNotificationStyle("red", enResolver).title)
        assertEquals("Sentinel", ApprovalNotifier.resolveNotificationStyle(null, enResolver).title)
        assertEquals("New approval request", ApprovalNotifier.resolveNotificationStyle("red", enResolver).text)

        val zhStrings = parseStringsXml("src/main/res/values-zh-rTW/strings.xml")
        val zhResolver: (Int) -> String = { resId -> zhStrings.getValue(idToName.getValue(resId)) }

        val zhGreen = ApprovalNotifier.resolveNotificationStyle("green", zhResolver)
        assertEquals("🟢 Sentinel · 綠卡", zhGreen.title)
        assertEquals("新的核准請求", zhGreen.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_GREEN, zhGreen.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_green, zhGreen.smallIconRes)

        val zhOrange = ApprovalNotifier.resolveNotificationStyle("orange", zhResolver)
        assertEquals("🟠 Sentinel · 橘卡", zhOrange.title)
        assertEquals("新的核准請求", zhOrange.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_ORANGE, zhOrange.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_orange, zhOrange.smallIconRes)

        val zhRed = ApprovalNotifier.resolveNotificationStyle("red", zhResolver)
        assertEquals("🔴 Sentinel · 紅卡", zhRed.title)
        assertEquals("新的核准請求", zhRed.text)
        assertEquals(ApprovalNotifier.ACCENT_COLOR_RED, zhRed.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel_red, zhRed.smallIconRes)

        val zhFallback = ApprovalNotifier.resolveNotificationStyle("unknown", zhResolver)
        assertEquals("Sentinel", zhFallback.title)
        assertEquals("新的核准請求", zhFallback.text)
        assertEquals(null, zhFallback.accentColor)
        assertEquals(R.drawable.ic_stat_sentinel, zhFallback.smallIconRes)
    }
}
