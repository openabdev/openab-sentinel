package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.BackgroundWsNotificationPolicy
import com.ttmuse.sentinel.push.CachedAutopilotSnapshot
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import com.ttmuse.sentinel.push.InMemoryNotificationDedupStore
import com.ttmuse.sentinel.push.NotificationDedupTracker
import com.ttmuse.sentinel.push.WakeupExpiryDecision
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PerEventNotificationTest {

    @Test
    fun distinctEventIdsProduceDistinctTagsAndRequestCodes() {
        val ids = listOf("evt-alpha-001", "evt-beta-002", "evt-gamma-003", "evt-delta-004")
        val tags = ids.map { ApprovalNotifier.notificationTagForEvent(it) }
        val requestCodes = ids.map { ApprovalNotifier.pendingIntentRequestCodeForEvent(it) }

        assertEquals(ids.size, tags.toSet().size)
        assertEquals(ids.size, requestCodes.toSet().size)
        assertTrue(requestCodes.all { it >= 0 && it != ApprovalNotifier.NOTIFICATION_ID })
        assertTrue(tags.none { it == ApprovalNotifier.FALLBACK_NOTIFICATION_TAG })
    }

    @Test
    fun sameEventIdProducesDeterministicTagAndRequestCode() {
        val id = "evt-stable-42"
        assertEquals(
            ApprovalNotifier.notificationTagForEvent(id),
            ApprovalNotifier.notificationTagForEvent(id)
        )
        assertEquals(
            ApprovalNotifier.notificationTagForEvent(id),
            ApprovalNotifier.notificationTagForEvent("  $id  ")
        )
        assertEquals(
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id),
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id)
        )
        assertEquals(
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id),
            ApprovalNotifier.pendingIntentRequestCodeForEvent("  $id  ")
        )
    }

    @Test
    fun punctuationVariantsAndLongSharedPrefixesDoNotCollide() {
        val colonTag = ApprovalNotifier.notificationTagForEvent("evt:a")
        val slashTag = ApprovalNotifier.notificationTagForEvent("evt/a")
        assertNotEquals(colonTag, slashTag)

        val prefix = "a".repeat(80)
        val longTag1 = ApprovalNotifier.notificationTagForEvent("${prefix}-1")
        val longTag2 = ApprovalNotifier.notificationTagForEvent("${prefix}-2")
        assertNotEquals(longTag1, longTag2)
    }

    @Test
    fun nullAndBlankEventIdsUseFallbackTagAndDefaultRequestCode() {
        for (value in listOf(null, "", "   ")) {
            assertEquals(
                ApprovalNotifier.FALLBACK_NOTIFICATION_TAG,
                ApprovalNotifier.notificationTagForEvent(value)
            )
            assertEquals(
                ApprovalNotifier.NOTIFICATION_ID,
                ApprovalNotifier.pendingIntentRequestCodeForEvent(value)
            )
        }
    }

    @Test
    fun genericNotificationContentNeverLeaksEventIdOrPayload() {
        val sensitive = "evt-secret-repo-delete-label-999"
        // Computing tag for sensitive event ID must not affect visible notification content.
        val tag = ApprovalNotifier.notificationTagForEvent(sensitive)
        assertTrue(tag.isNotBlank())

        val content = ApprovalNotifier.buildGenericContent()
        assertEquals(ApprovalNotifier.GENERIC_TITLE, content.title)
        assertEquals(ApprovalNotifier.GENERIC_TEXT, content.text)
        assertFalse(content.title.contains(sensitive))
        assertFalse(content.text.contains(sensitive))
        assertFalse(content.title.contains("delete", ignoreCase = true))
        assertFalse(content.text.contains("delete", ignoreCase = true))
    }

    @Test
    fun removedEventIdsIdentifiesDecidedExpiredAndSupersededEvents() {
        val previous = listOf("evt-keep", "evt-decided", "evt-expired", "evt-superseded")
        val reconciled = listOf("evt-keep", "evt-new")

        val removed = ApprovalNotifier.removedEventIds(previous, reconciled)
        assertEquals(setOf("evt-decided", "evt-expired", "evt-superseded"), removed)

        assertTrue(ApprovalNotifier.removedEventIds(emptyList(), reconciled).isEmpty())
        assertTrue(ApprovalNotifier.removedEventIds(previous, previous).isEmpty())
    }

    @Test
    fun staleNotificationTagsReconcilesZombiesAfterProcessDeath() {
        val activePendingTag = ApprovalNotifier.notificationTagForEvent("evt-still-pending")
        val zombieTag = ApprovalNotifier.notificationTagForEvent("evt-decided-while-dead")
        val activeTagsFromOs = listOf(
            activePendingTag,
            zombieTag,
            ApprovalNotifier.FALLBACK_NOTIFICATION_TAG,
            "other_channel_notification",
            null
        )
        // Simulate process recreation: no in-memory previousPendingIds, only OS active tags
        // vs authoritative snapshot containing evt-still-pending.
        val stale = ApprovalNotifier.staleNotificationTags(
            activeTags = activeTagsFromOs,
            activePendingIds = listOf("evt-still-pending")
        )
        assertEquals(
            setOf(zombieTag, ApprovalNotifier.FALLBACK_NOTIFICATION_TAG),
            stale
        )
        assertFalse(stale.contains(activePendingTag))
        assertFalse(stale.contains("other_channel_notification"))
    }

    @Test
    fun staleNotificationTagsCancelsAllSentinelTagsWhenSnapshotEmpty() {
        val tagA = ApprovalNotifier.notificationTagForEvent("evt-a")
        val tagB = ApprovalNotifier.notificationTagForEvent("evt-b")
        val stale = ApprovalNotifier.staleNotificationTags(
            activeTags = listOf(tagA, tagB, "unrelated_tag"),
            activePendingIds = emptyList()
        )
        assertEquals(setOf(tagA, tagB), stale)
    }

    @Test
    fun resolveWakeupExpiryDropsAlreadyExpired() {
        val nowMs = 1_750_000_000_000L
        val past = Instant.ofEpochMilli(nowMs - 5_000L).toString()
        val exact = Instant.ofEpochMilli(nowMs).toString()

        assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(past, nowMs))
        assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(exact, nowMs))
    }

    @Test
    fun resolveWakeupExpiryPostsLiveWithRemainingTimeout() {
        val nowMs = 1_750_000_000_000L
        val future = Instant.ofEpochMilli(nowMs + 123_456L).toString()

        val decision = ApprovalNotifier.resolveWakeupExpiry(future, nowMs)
        assertEquals(WakeupExpiryDecision.Post(timeoutAfterMs = 123_456L), decision)
    }

    @Test
    fun resolveWakeupExpiryFallsBackForLegacyAbsentField() {
        val nowMs = 1_750_000_000_000L
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = null),
            ApprovalNotifier.resolveWakeupExpiry(null, nowMs)
        )
    }

    @Test
    fun resolveWakeupExpiryFailsSafeOnMalformedOrBlankValues() {
        val nowMs = 1_750_000_000_000L
        for (bad in listOf("", "   ", "not-a-timestamp", "2026-99-99T00:00:00Z")) {
            assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(bad, nowMs))
        }
    }

    @Test
    fun resolveWakeupExpirySupportsLowercaseAndColonlessOffsets() {
        val nowMs = Instant.parse("2026-12-27T00:00:00Z").toEpochMilli()
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 60_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-27t00:01:00z", nowMs)
        )
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 90_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-27T00:01:30+0000", nowMs)
        )
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 120_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-26T19:02:00-0500", nowMs)
        )
    }

    @Test
    fun resolveWakeupExpiryDropsExtremePastWithoutUnderflowAndMatchesGateEvent() {
        val extremePast = Instant.ofEpochMilli(Long.MIN_VALUE).toString()
        val sampleNowValues = listOf(1_000L, 1_750_000_000_000L, Long.MAX_VALUE)

        for (nowMs in sampleNowValues) {
            val event = GateEvent(
                id = "evt-extreme-past",
                caller = "caller",
                target = "target",
                action = "action",
                title = "title",
                reason = "reason",
                expiry = extremePast
            )
            assertEquals(
                "Expected Drop for expiry=$extremePast at nowMs=$nowMs",
                WakeupExpiryDecision.Drop,
                ApprovalNotifier.resolveWakeupExpiry(extremePast, nowMs)
            )
            assertTrue(
                "Expected GateEvent.isExpired == true for expiry=$extremePast at nowMs=$nowMs",
                event.isExpired(nowMs)
            )
        }
    }

    @Test
    fun resolveWakeupExpirySaturatesPositiveOverflowAndMatchesGateEvent() {
        val epochZero = Instant.ofEpochMilli(0L).toString()
        val extremeFuture = Instant.ofEpochMilli(Long.MAX_VALUE).toString()

        val overflowCases = listOf(
            epochZero to Long.MIN_VALUE,
            extremeFuture to Long.MIN_VALUE,
            extremeFuture to -1_000L
        )

        for ((expiry, nowMs) in overflowCases) {
            val event = GateEvent(
                id = "evt-extreme-future",
                caller = "caller",
                target = "target",
                action = "action",
                title = "title",
                reason = "reason",
                expiry = expiry
            )
            assertEquals(
                "Expected saturated Post(Long.MAX_VALUE) for expiry=$expiry at nowMs=$nowMs",
                WakeupExpiryDecision.Post(timeoutAfterMs = Long.MAX_VALUE),
                ApprovalNotifier.resolveWakeupExpiry(expiry, nowMs)
            )
            assertFalse(
                "Expected GateEvent.isExpired == false for expiry=$expiry at nowMs=$nowMs",
                event.isExpired(nowMs)
            )
        }
    }

    @Test
    fun backgroundWsNotificationPolicySuppressesGreenOnlyWhenAutopilotAndIgnoreGreenActive541() {
        val nowMs = 1_750_000_000_000L
        val futureExpiry = "2099-01-01T00:00:00Z"
        val greenEvt = GateEvent(
            id = "evt-green-541",
            caller = "agent",
            target = "openabdev/openab-sentinel",
            action = "留言",
            title = "Green comment",
            reason = "status",
            risk = RiskLevel.NONE,
            expiry = futureExpiry,
            status = EventStatus.PENDING
        )
        val orangeEvt = greenEvt.copy(id = "evt-orange-541", risk = RiskLevel.ORANGE)
        val redEvt = greenEvt.copy(id = "evt-red-541", risk = RiskLevel.RED)

        // (a) Background Green card + suppress ON -> empty result
        val suppressOn = BackgroundWsNotificationPolicy.shouldSuppressGreenNotifications(
            autopilotEnabled = true,
            ignoreGreenNotifications = true
        )
        assertTrue(suppressOn)
        val suppressedGreen = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(greenEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            suppressGreenNotifications = suppressOn
        )
        assertTrue("Green card must be suppressed when autopilotEnabled && ignoreGreenNotifications", suppressedGreen.isEmpty())

        // (b) Background Green card + suppress OFF -> notified as normal (control group)
        val suppressOff = BackgroundWsNotificationPolicy.shouldSuppressGreenNotifications(
            autopilotEnabled = true,
            ignoreGreenNotifications = false
        )
        assertFalse(suppressOff)
        val notifiedGreen = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(greenEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            suppressGreenNotifications = suppressOff
        )
        assertEquals(listOf("evt-green-541"), notifiedGreen.map { it.eventId })

        // (c) Background Orange/Red cards + suppress ON -> notified as normal
        val notifiedNonGreen = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(greenEvt, orangeEvt, redEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            suppressGreenNotifications = suppressOn
        )
        assertEquals(listOf("evt-orange-541", "evt-red-541"), notifiedNonGreen.map { it.eventId })

        // (d) autopilotEnabled = false, ignoreGreenNotifications = true -> Green card still notified (aligned with server)
        val suppressDisabledAutopilot = BackgroundWsNotificationPolicy.shouldSuppressGreenNotifications(
            autopilotEnabled = false,
            ignoreGreenNotifications = true
        )
        assertFalse("Must NOT suppress Green when autopilotEnabled is false", suppressDisabledAutopilot)
        val notifiedWhenAutopilotOff = BackgroundWsNotificationPolicy.selectEventsToNotify(
            newPending = listOf(greenEvt),
            isForeground = false,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            suppressGreenNotifications = suppressDisabledAutopilot
        )
        assertEquals(listOf("evt-green-541"), notifiedWhenAutopilotOff.map { it.eventId })
    }

    private fun makeAutopilotStatus(
        mode: AutopilotMode,
        ignoreGreenNotifications: Boolean
    ): AutopilotStatusResponse = AutopilotStatusResponse(
        mode = mode,
        diskMode = mode,
        overridden = false,
        pendingWindowSecs = 10L,
        policyGeneration = 1L,
        orangeLocked = true,
        activeScope = emptyList(),
        ignoreGreenNotifications = ignoreGreenNotifications
    )

    @Test
    fun backgroundDispatchAwaitsBoundedFetchWhenCacheNullOrEndpointMismatchedAndSuppressesGreen541R2() = runBlocking {
        val nowMs = 1_750_000_000_000L
        val greenEvt = GateEvent(
            id = "evt-green-cold-541r2",
            caller = "agent",
            target = "openabdev/openab-sentinel",
            action = "comment",
            title = "Green comment",
            reason = "status",
            risk = RiskLevel.NONE,
            expiry = "2099-01-01T00:00:00Z",
            status = EventStatus.PENDING
        )

        // (a) Null cache (cold start race) -> awaits bounded fetch -> suppresses Green (0 notifications)
        var fetchCount = 0
        val postedNullCache = mutableListOf<String>()
        BackgroundWsNotificationPolicy.dispatchBackgroundNotifications(
            newPending = listOf(greenEvt),
            isForeground = false,
            activeEndpoint = "https://sentinel.example.test",
            cachedStatus = null,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            fetchAutopilotStatus = {
                fetchCount += 1
                delay(20L)
                makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = true)
            },
            onNotify = { postedNullCache.add(it.eventId) }
        )
        assertEquals(1, fetchCount)
        assertTrue("Cold-start null cache must NOT fail-open before bounded fetch resolves", postedNullCache.isEmpty())

        // (b) Endpoint-mismatched cache (old endpoint had ignoreGreen=false) -> treated as unknown -> fetches -> suppresses Green
        var mismatchFetchCount = 0
        val postedMismatch = mutableListOf<String>()
        val mismatchedCache = CachedAutopilotSnapshot(
            endpoint = "https://other.example.test",
            status = makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = false),
            fetchedAtEpochMs = nowMs
        )
        BackgroundWsNotificationPolicy.dispatchBackgroundNotifications(
            newPending = listOf(greenEvt.copy(id = "evt-green-mismatch-541r2")),
            isForeground = false,
            activeEndpoint = "https://sentinel.example.test",
            cachedStatus = mismatchedCache,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            fetchAutopilotStatus = {
                mismatchFetchCount += 1
                makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = true)
            },
            onNotify = { postedMismatch.add(it.eventId) }
        )
        assertEquals(1, mismatchFetchCount)
        assertTrue("Endpoint-mismatched cache must be treated as unknown and re-fetched", postedMismatch.isEmpty())
    }

    @Test
    fun backgroundDispatchNotifiesGreenWhenBoundedFetchReturnsIgnoreFalse541R2() = runBlocking {
        val nowMs = 1_750_000_000_000L
        val greenEvt = GateEvent(
            id = "evt-green-notify-541r2",
            caller = "agent",
            target = "openabdev/openab-sentinel",
            action = "comment",
            title = "Green comment",
            reason = "status",
            risk = RiskLevel.NONE,
            expiry = "2099-01-01T00:00:00Z",
            status = EventStatus.PENDING
        )
        val posted = mutableListOf<String>()
        var fetchCount = 0
        BackgroundWsNotificationPolicy.dispatchBackgroundNotifications(
            newPending = listOf(greenEvt),
            isForeground = false,
            activeEndpoint = "https://sentinel.example.test",
            cachedStatus = null,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            fetchAutopilotStatus = {
                fetchCount += 1
                makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = false)
            },
            onNotify = { posted.add(it.eventId) }
        )
        assertEquals(1, fetchCount)
        assertEquals(listOf("evt-green-notify-541r2"), posted)
    }

    @Test
    fun backgroundDispatchRefreshesStaleCacheToSuppressGreenWhileNotifyingOrangeRedImmediately541R2() = runBlocking {
        val nowMs = 1_750_000_000_000L
        val greenEvt = GateEvent(
            id = "evt-green-stale-541r2",
            caller = "agent",
            target = "openabdev/openab-sentinel",
            action = "comment",
            title = "Green comment",
            reason = "status",
            risk = RiskLevel.NONE,
            expiry = "2099-01-01T00:00:00Z",
            status = EventStatus.PENDING
        )
        val orangeEvt = greenEvt.copy(id = "evt-orange-stale-541r2", risk = RiskLevel.ORANGE)
        val redEvt = greenEvt.copy(id = "evt-red-stale-541r2", risk = RiskLevel.RED)

        val staleCache = CachedAutopilotSnapshot(
            endpoint = "https://sentinel.example.test",
            status = makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = false),
            fetchedAtEpochMs = nowMs - (BackgroundWsNotificationPolicy.AUTOPILOT_STATUS_CACHE_TTL_MS + 10_000L)
        )
        val posted = mutableListOf<String>()
        var postedBeforeFetchCompleted: List<String> = emptyList()
        var fetchCount = 0

        BackgroundWsNotificationPolicy.dispatchBackgroundNotifications(
            newPending = listOf(greenEvt, orangeEvt, redEvt),
            isForeground = false,
            activeEndpoint = "https://sentinel.example.test",
            cachedStatus = staleCache,
            nowEpochMs = nowMs,
            dedupTracker = NotificationDedupTracker(store = InMemoryNotificationDedupStore()),
            fetchAutopilotStatus = {
                fetchCount += 1
                postedBeforeFetchCompleted = posted.toList()
                delay(20L)
                makeAutopilotStatus(mode = AutopilotMode.GREEN, ignoreGreenNotifications = true)
            },
            onNotify = { posted.add(it.eventId) }
        )

        assertEquals(1, fetchCount)
        assertEquals(
            "Orange and Red must be notified immediately before autopilot status fetch completes",
            listOf("evt-orange-stale-541r2", "evt-red-stale-541r2"),
            postedBeforeFetchCompleted
        )
        assertEquals(
            "Stale cache refreshed to ignoreGreen=true must suppress Green while preserving Orange/Red",
            listOf("evt-orange-stale-541r2", "evt-red-stale-541r2"),
            posted
        )
    }
}
