package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.net.PairingResult
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult
import com.ttmuse.sentinel.store.unpairSafely
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class FlakyRevokePairingClient(
    var revokeError: Throwable? = null
) : PairingClientProtocol {
    var revokeCalls = 0
    override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult =
        throw UnsupportedOperationException()

    override fun revokeDevice(endpointRaw: String, deviceId: String) {
        revokeCalls += 1
        revokeError?.let { throw it }
    }
}

class LiveFeedAndUnpairTest {

    private fun event(id: String, cursor: Long, title: String) = GateEvent(
        id = id,
        cursor = cursor,
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "approve",
        title = title,
        reason = "test",
        risk = RiskLevel.NONE,
        expiry = "2099-01-01T00:00:00Z",
        status = EventStatus.PENDING
    )

    @Test
    fun switchingProfilesDropsLateEventsFromPreviousEndpoint() {
        val state = LiveFeedState()
        val endpointA = "https://gate-a.example.com"
        val endpointB = "https://gate-b.example.com"

        // Start catch-up on A.
        val epochA = state.resetFor(endpointA)
        // Before A's catch-up returns, user switches to B.
        val epochB = state.resetFor(endpointB)

        // Late catch-up response from A arrives after switching to B -> MUST be dropped.
        val acceptedA = state.mergeIfActive(
            endpoint = endpointA,
            epoch = epochA,
            isDemoMode = false,
            incoming = listOf(event("evt_a_1", 10L, "From A"))
        )
        assertFalse("Late events from A must be rejected after switch to B", acceptedA)
        assertTrue(state.currentEvents.isEmpty())

        // Even a call with epochB but endpointA MUST be dropped.
        val wrongEndpoint = state.mergeIfActive(
            endpoint = endpointA,
            epoch = epochB,
            isDemoMode = false,
            incoming = listOf(event("evt_a_2", 11L, "Wrong endpoint"))
        )
        assertFalse(wrongEndpoint)
        assertTrue(state.currentEvents.isEmpty())

        // Events for B with epochB are accepted.
        val acceptedB = state.mergeIfActive(
            endpoint = endpointB,
            epoch = epochB,
            isDemoMode = false,
            incoming = listOf(event("evt_b_1", 20L, "From B"))
        )
        assertTrue(acceptedB)
        assertEquals(listOf("evt_b_1"), state.currentEvents.map { it.id })

        // Demo Mode active MUST drop any live merge attempt.
        val droppedInDemo = state.mergeIfActive(
            endpoint = endpointB,
            epoch = epochB,
            isDemoMode = true,
            incoming = listOf(event("evt_b_2", 21L, "Should drop in demo"))
        )
        assertFalse(droppedInDemo)
        assertEquals(listOf("evt_b_1"), state.currentEvents.map { it.id })
    }

    @Test
    fun unpairKeepsLocalProfileAndKeyOnRevokeFailureThenDeletesOnRetrySuccess() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val endpoint = "https://gate.example.com"
        val alias = "com.ttmuse.sentinel.device-signing-key.v2.test.pending.unpair01"
        val keyInfo = provider.forAlias(alias).enrollNewKey()

        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = keyInfo.keyId,
                keyAlias = alias
            )
        )

        // First attempt: server returns HTTP 500 -> profile & key MUST remain intact.
        val pairing = FlakyRevokePairingClient(
            revokeError = GateHttpException(500, "internal_error", "Revocation failed")
        )
        val first = unpairSafely(endpoint, store, pairing, provider)
        assertTrue(first is UnpairResult.Failed)
        assertEquals(1, pairing.revokeCalls)
        assertNotNull("Profile must remain after failed revoke", store.getProfile(endpoint))
        assertNotNull("Key alias must remain after failed revoke", provider.forAlias(alias).peekExistingKeyInfo())

        // Retry: server returns 200 -> profile & key alias are deleted.
        pairing.revokeError = null
        val second = unpairSafely(endpoint, store, pairing, provider)
        assertTrue(second is UnpairResult.Success)
        assertEquals(2, pairing.revokeCalls)
        assertNull("Profile must be removed after confirmed revoke", store.getProfile(endpoint))
        assertNull("Key alias must be deleted after confirmed revoke", provider.forAlias(alias).peekExistingKeyInfo())
    }

    @Test
    fun reconcileSnapshotPrunesGhostsPreventsE13ResurrectionAndHandlesCursorReset() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 42L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // Start with two pending cards: evt_decided (cursor 41) and evt_ghost (cursor 42).
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(
                event("evt_decided", 41L, "Decided locally"),
                event("evt_ghost", 42L, "Ghost card")
            )
        )
        assertEquals(listOf("evt_decided", "evt_ghost"), state.currentEvents.map { it.id })

        // User decides evt_decided locally before a lagging snapshot arrives.
        state.removeEvent("evt_decided")
        assertEquals(listOf("evt_ghost"), state.currentEvents.map { it.id })

        // Daemon restarts (cursor resets to 1) and returns a full status=pending snapshot
        // that still includes evt_decided (race, E13), omits evt_ghost, and adds evt_new (cursor 1).
        var resetCursor: Long? = null
        val accepted = state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(
                event("evt_decided", 41L, "Should NOT resurrect"),
                event("evt_new", 1L, "Post-restart event")
            ),
            onCursorReset = { cursor ->
                resetCursor = cursor
                store.setCursor(endpoint, cursor)
            }
        )

        assertTrue(accepted)
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })
        assertEquals(41L, resetCursor)
        assertEquals(41L, store.getProfile(endpoint)?.lastCursor)

        // Even a subsequent merge with evt_decided must not resurrect it.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(event("evt_decided", 41L, "Late WS frame"))
        )
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })

        // Full empty-to-fresh restart snapshot with only lower cursor resets store cursor down to 1.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_new", 1L, "Post-restart event")),
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) }
        )
        assertEquals(1L, store.getProfile(endpoint)?.lastCursor)
    }

    @Test
    fun slowSnapshotPreservesPostStartLiveEventsAndNeverRollsBackCursor() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 9L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // Pre-snapshot ghost card E_ghost (cursor 9) already buffered.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(event("evt_ghost", 9L, "Ghost card"))
        )

        // Capture snapshot-start marker right BEFORE REST snapshot [E1 (cursor 10)] starts.
        val snapshotStartSeq = state.markSnapshotStart()

        // While the snapshot is in-flight, live WS delivers E2 (cursor 11).
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(event("evt_2", 11L, "Live event during snapshot"))
        )

        // Now the slow snapshot [E1 (cursor 10)] arrives (omits E_ghost and E2).
        var regressedCalled = false
        val accepted = state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_1", 10L, "Snapshot event")),
            snapshotStartSeq = snapshotStartSeq,
            previousCursor = 11L,
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { regressedCalled = true }
        )

        assertTrue(accepted)
        assertFalse("Cursor must NOT be flagged regressed when live WS event is newer", regressedCalled)
        assertEquals(setOf("evt_1", "evt_2"), state.currentEvents.map { it.id }.toSet())
        assertEquals(11L, store.getProfile(endpoint)?.lastCursor)
    }

    @Test
    fun daemonRestartCursorRegressionTriggersCallbackWithResetCursor() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 50L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val snapshotStartSeq = state.markSnapshotStart()

        var regressedTo: Long? = null
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_after_restart", 1L, "Restarted")),
            snapshotStartSeq = snapshotStartSeq,
            previousCursor = 50L,
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { cursor -> regressedTo = cursor }
        )

        assertEquals(1L, regressedTo)
        assertEquals(1L, store.getProfile(endpoint)?.lastCursor)
        assertEquals(listOf("evt_after_restart"), state.currentEvents.map { it.id })
    }

    @Test
    fun sameInstanceEmptyPendingSnapshotDoesNotTriggerCursorResetReconnect() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 40L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // Initial snapshot establishes instanceId and cursor 40.
        var regressedCalls = 0
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_40", 40L, "Latest pending")),
            previousCursor = 40L,
            latestCursor = 40L,
            instanceId = "boot-aaa",
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { regressedCalls += 1 }
        )
        assertEquals(0, regressedCalls)

        // Event resolved -> empty pending snapshot with same instanceId & latestCursor=40.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            previousCursor = 40L,
            latestCursor = 40L,
            instanceId = "boot-aaa",
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { regressedCalls += 1 }
        )

        assertEquals(0, regressedCalls)
        assertEquals(40L, store.getProfile(endpoint)?.lastCursor)
        assertTrue(state.currentEvents.isEmpty())
    }

    @Test
    fun sameInstanceOlderPendingEventDoesNotRegressCursorOrReconnect() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 55L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        var regressedCalls = 0
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_older", 12L, "Older pending")),
            previousCursor = 55L,
            latestCursor = 55L,
            instanceId = "boot-bbb",
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { regressedCalls += 1 }
        )

        assertEquals(0, regressedCalls)
        assertEquals(55L, store.getProfile(endpoint)?.lastCursor)
        assertEquals(listOf("evt_older"), state.currentEvents.map { it.id })
    }

    @Test
    fun differentInstanceIdTriggersCursorResetReconnectAndClearsDecidedIds() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 42L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // First boot sees evt_1 decided locally.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_1", 42L, "Old boot")),
            previousCursor = 42L,
            latestCursor = 42L,
            instanceId = "boot-1",
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) }
        )
        state.removeEvent("evt_1")

        // Daemon restarted with new instanceId and reset latestCursor=1.
        var regressedTo: Long? = null
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_1", 1L, "New boot event")),
            previousCursor = 42L,
            latestCursor = 1L,
            instanceId = "boot-2",
            onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
            onCursorRegressed = { cursor -> regressedTo = cursor }
        )

        assertEquals(1L, regressedTo)
        assertEquals(1L, store.getProfile(endpoint)?.lastCursor)
        assertEquals(listOf("evt_1"), state.currentEvents.map { it.id })

        // Explicit proof: previously decided evt_1 is no longer suppressed after instance_id change.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(event("evt_1", 2L, "New boot live frame"))
        )
        assertEquals(listOf("evt_1"), state.currentEvents.map { it.id })
        assertEquals(2L, state.currentEvents.single().cursor)
    }

    @Test
    fun coldStartFirstSnapshotWithLowerLatestCursorTriggersRegression() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 50L
            )
        )

        // Fresh LiveFeedState with no prior in-memory instanceId (cold start).
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        var regressedTo: Long? = null
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event("evt_boot2", 1L, "After restart")),
            previousCursor = 50L,
            latestCursor = 1L,
            instanceId = "boot-new",
            onCursorReset = { cursor -> store.setCursorAndInstanceId(endpoint, cursor, "boot-new") },
            onCursorRegressed = { cursor -> regressedTo = cursor }
        )

        assertEquals(1L, regressedTo)
        assertEquals(1L, store.getProfile(endpoint)?.lastCursor)
        assertEquals("boot-new", store.getProfile(endpoint)?.lastInstanceId)
    }

    @Test
    fun profileStorePersistsCursorAndInstanceIdAtomicallyAndSeedsLiveFeedState() {
        val prefs = InMemoryPreferencesStore()
        val endpoint = "https://gate.example.com"
        val store1 = ProfileStore(prefs)
        store1.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 0L
            )
        )
        store1.setCursorAndInstanceId(endpoint, 42L, "boot-persisted-1")

        // Simulate full app restart with a fresh ProfileStore backed by the same preferences.
        val store2 = ProfileStore(prefs)
        val reloaded = store2.getProfile(endpoint)!!
        assertEquals(42L, reloaded.lastCursor)
        assertEquals("boot-persisted-1", reloaded.lastInstanceId)

        // Seed LiveFeedState from persisted instanceId: empty pending snapshot on SAME boot does not regress.
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint, reloaded.lastInstanceId)
        var regressed: Long? = null
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            previousCursor = reloaded.lastCursor,
            latestCursor = 42L,
            instanceId = "boot-persisted-1",
            onCursorReset = { cursor -> store2.setCursorAndInstanceId(endpoint, cursor, "boot-persisted-1") },
            onCursorRegressed = { cursor -> regressed = cursor }
        )
        assertNull(regressed)
        assertEquals(42L, store2.getProfile(endpoint)?.lastCursor)

        // New persisted instanceId with empty snapshot (cursor=0) DOES regress cleanly.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            previousCursor = 42L,
            latestCursor = 0L,
            instanceId = "boot-persisted-2",
            onCursorReset = { cursor -> store2.setCursorAndInstanceId(endpoint, cursor, "boot-persisted-2") },
            onCursorRegressed = { cursor -> regressed = cursor }
        )
        assertEquals(0L, regressed)
        assertEquals(0L, store2.getProfile(endpoint)?.lastCursor)
        assertEquals("boot-persisted-2", store2.getProfile(endpoint)?.lastInstanceId)
    }

    @Test
    fun malformedSnapshotHeadersAreIgnoredSafelyWithoutFalsePinOrCrash() {
        val badCursors = listOf("abc", "-5", "99999999999999999999999", "  ")
        for (bad in badCursors) {
            val transport = object : HttpTransport {
                override fun get(url: String, headers: Map<String, String>) = HttpResponse(
                    code = 200,
                    body = "[]",
                    headers = mapOf(
                        "X-Sentinel-Latest-Cursor" to bad,
                        "X-Sentinel-Instance-Id" to "valid-boot-1"
                    )
                )
                override fun postJson(url: String, jsonBody: String, headers: Map<String, String>) = HttpResponse(404, "{}")
                override fun delete(url: String, headers: Map<String, String>) = HttpResponse(404, "{}")
            }
            val snap = GateClient(transport).listEventsSnapshot("https://gate.example.com")
            assertNull("Expected null latestCursor for input '$bad'", snap.latestCursor)
            assertEquals("valid-boot-1", snap.instanceId)

            // Reconciling valid instanceId + null latestCursor must not crash or falsely reconnect.
            val state = LiveFeedState()
            val epoch = state.resetFor("https://gate.example.com", "valid-boot-1")
            var regressedCalls = 0
            state.reconcileSnapshotIfActive(
                endpoint = "https://gate.example.com",
                epoch = epoch,
                isDemoMode = false,
                snapshot = snap.events,
                previousCursor = 25L,
                latestCursor = snap.latestCursor,
                instanceId = snap.instanceId,
                onCursorRegressed = { regressedCalls += 1 }
            )
            assertEquals(0, regressedCalls)
        }

        val blankInstanceTransport = object : HttpTransport {
            override fun get(url: String, headers: Map<String, String>) = HttpResponse(
                code = 200,
                body = "[]",
                headers = mapOf(
                    "X-Sentinel-Latest-Cursor" to "77",
                    "X-Sentinel-Instance-Id" to "   "
                )
            )
            override fun postJson(url: String, jsonBody: String, headers: Map<String, String>) = HttpResponse(404, "{}")
            override fun delete(url: String, headers: Map<String, String>) = HttpResponse(404, "{}")
        }
        val blankSnap = GateClient(blankInstanceTransport).listEventsSnapshot("https://gate.example.com")
        assertEquals(77L, blankSnap.latestCursor)
        assertNull(blankSnap.instanceId)
    }

    @Test
    fun gateClientParsesOptionalSnapshotHeadersAndFallsBackForOlderServer() {
        val fakeWithHeaders = object : HttpTransport {
            override fun get(url: String, headers: Map<String, String>) = HttpResponse(
                code = 200,
                body = "[]",
                headers = mapOf(
                    "X-Sentinel-Latest-Cursor" to "99",
                    "X-Sentinel-Instance-Id" to "deadbeef01234567"
                )
            )
            override fun postJson(url: String, jsonBody: String, headers: Map<String, String>) = HttpResponse(404, "{}")
            override fun delete(url: String, headers: Map<String, String>) = HttpResponse(404, "{}")
        }
        val snap = GateClient(fakeWithHeaders).listEventsSnapshot("https://gate.example.com")
        assertTrue(snap.events.isEmpty())
        assertEquals(99L, snap.latestCursor)
        assertEquals("deadbeef01234567", snap.instanceId)

        val fakeOlderServer = object : HttpTransport {
            override fun get(url: String, headers: Map<String, String>) = HttpResponse(code = 200, body = "[]")
            override fun postJson(url: String, jsonBody: String, headers: Map<String, String>) = HttpResponse(404, "{}")
            override fun delete(url: String, headers: Map<String, String>) = HttpResponse(404, "{}")
        }
        val legacySnap = GateClient(fakeOlderServer).listEventsSnapshot("https://gate.example.com")
        assertTrue(legacySnap.events.isEmpty())
        assertNull(legacySnap.latestCursor)
        assertNull(legacySnap.instanceId)
    }

    @Test
    fun offlineReconnectClearsStalePendingCardOnEmptySnapshotAndStatusTransition() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val endpoint = "https://gate.example.com"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate.example.com",
                deviceId = "android-test-1",
                keyId = "key-1",
                lastCursor = 42L
            )
        )

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint, initialInstanceId = "boot-aaa")

        // Device holds pending card 42 before going offline.
        val pending42 = event("evt_42", 42L, "Pending before offline")
        assertTrue(
            state.mergeIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                incoming = listOf(pending42),
                onCursorAdvanced = { store.updateCursor(endpoint, it) }
            )
        )
        assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })

        // Device goes offline while evt_42 is approved elsewhere, then reconnects and
        // onOpen resync fetches an empty pending snapshot [] with latestCursor=42.
        val resyncStartSeq = state.markSnapshotStart()
        var regressedCalls = 0
        assertTrue(
            state.reconcileSnapshotIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshot = emptyList(),
                snapshotStartSeq = resyncStartSeq,
                previousCursor = store.getProfile(endpoint)?.lastCursor ?: 0L,
                latestCursor = 42L,
                instanceId = "boot-aaa",
                onCursorReset = { cursor -> store.setCursor(endpoint, cursor) },
                onCursorRegressed = { regressedCalls += 1 }
            )
        )
        assertEquals(0, regressedCalls)
        assertTrue("Stale pending card must be cleared after empty reconnect snapshot", state.currentEvents.isEmpty())
        assertEquals(42L, store.getProfile(endpoint)?.lastCursor)

        // Variant: device holding pending card 43 receives a non-pending status transition over WS.
        val pending43 = event("evt_43", 43L, "Pending before WS transition")
        assertTrue(
            state.mergeIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                incoming = listOf(pending43)
            )
        )
        assertEquals(listOf("evt_43"), state.currentEvents.map { it.id })

        val approved43 = pending43.copy(status = EventStatus.APPROVED)
        assertTrue(
            state.mergeIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                incoming = listOf(approved43)
            )
        )
        assertTrue("Non-pending status transition must clear card cleanly", state.currentEvents.isEmpty())
    }
}
