package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.DeviceKeyStoring
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.net.PairingResult
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult
import com.ttmuse.sentinel.store.isServerUnreachable
import com.ttmuse.sentinel.store.removeLocalProfileOnly
import com.ttmuse.sentinel.store.unpairSafely
import androidx.core.view.WindowInsetsCompat
import com.ttmuse.sentinel.ui.ProfileMenuAction
import com.ttmuse.sentinel.ui.SettingsDialog
import com.ttmuse.sentinel.ui.SettingsProfileUiState
import com.ttmuse.sentinel.ui.UnpairCoordinator
import com.ttmuse.sentinel.ui.UnpairSessionRegistry
import com.ttmuse.sentinel.ui.formatAppVersion
import com.ttmuse.sentinel.ui.maskIdentifier
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

private class BlockingRevokePairingClient(
    private val gate: CompletableDeferred<Unit>,
    private val entered: CompletableDeferred<Unit>,
    var revokeError: Throwable? = null
) : PairingClientProtocol {
    val revokeCalls = AtomicInteger(0)

    override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult =
        throw UnsupportedOperationException()

    override fun revokeDevice(endpointRaw: String, deviceId: String) {
        revokeCalls.incrementAndGet()
        entered.complete(Unit)
        runBlocking { gate.await() }
        revokeError?.let { throw it }
    }
}

class SettingsProfileUiStateTest {

    private val profileA = EndpointProfile(
        endpoint = "https://gate-a.example.com",
        rpId = "gate-a.example.com",
        deviceId = "android-a",
        keyId = "pk_a"
    )
    private val profileB = EndpointProfile(
        endpoint = "https://gate-b.example.com",
        rpId = "gate-b.example.com",
        deviceId = "android-b",
        keyId = "pk_b"
    )
    private val keyInfoA = DeviceKeyInfo(
        keyId = "pk_a",
        publicKeyX963B64 = "B64_A",
        keySource = DeviceKeySource.STRONGBOX,
        insideSecureHardware = true,
        securityLevelLabel = "StrongBox"
    )
    private val keyInfoB = DeviceKeyInfo(
        keyId = "pk_b",
        publicKeyX963B64 = "B64_B",
        keySource = DeviceKeySource.TEE,
        insideSecureHardware = true,
        securityLevelLabel = "TEE"
    )

    @Test
    fun unpairSuccessClearsActiveRowAndKeyDiagnosticsImmediately() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val inFlight = initial.withUnpairStarted(profileA.endpoint)
        assertTrue(inFlight.isUnpairing(profileA.endpoint))
        assertNull(inFlight.errorFor(profileA.endpoint))

        val done = inFlight.withUnpairSucceeded(
            remainingProfiles = emptyList(),
            newActiveEndpoint = null,
            newKeyInfo = null,
            unpairedEndpoint = profileA.endpoint
        )
        assertTrue(done.isEmpty)
        assertNull(done.activeEndpoint)
        assertNull(done.keyInfo)
        assertFalse(done.isUnpairing(profileA.endpoint))
        assertNull(done.errorFor(profileA.endpoint))
        assertEquals("No hardware device key enrolled yet.", done.formatKeyDiagnostics())
    }

    @Test
    fun unpairSuccessWithRemainingProfileUpdatesActiveEndpointAndKeyInfo() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA, profileB),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val done = initial
            .withUnpairStarted(profileA.endpoint)
            .withUnpairSucceeded(
                remainingProfiles = listOf(profileB),
                newActiveEndpoint = profileB.endpoint,
                newKeyInfo = keyInfoB,
                unpairedEndpoint = profileA.endpoint
            )

        assertEquals(listOf(profileB), done.profiles)
        assertEquals(profileB.endpoint, done.activeEndpoint)
        assertEquals("pk_b", done.keyInfo?.keyId)
        assertTrue(done.formatKeyDiagnostics().contains("Key ID: pk_b"))
        assertFalse(done.isUnpairing(profileA.endpoint))
    }

    @Test
    fun unpairFailureKeepsActiveRowReenablesButtonAndSurfacesRetryableError() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val inFlight = initial.withUnpairStarted(profileA.endpoint)
        assertTrue(inFlight.isUnpairing(profileA.endpoint))

        val errorMsg = "Unpair failed — server did not revoke device (HTTP 500). Local key kept; please retry."
        val failed = inFlight.withUnpairFailed(profileA.endpoint, errorMsg)

        assertEquals(listOf(profileA), failed.profiles)
        assertEquals(profileA.endpoint, failed.activeEndpoint)
        assertEquals(keyInfoA, failed.keyInfo)
        assertFalse("Button must be re-enabled after failure", failed.isUnpairing(profileA.endpoint))
        assertEquals(errorMsg, failed.errorFor(profileA.endpoint))
    }

    @Test
    fun unpairErrorsAreScopedPerEndpointAndNotClearedByOtherEndpointSuccess() {
        val errorA = "Unpair failed for A"
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA, profileB),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val afterAFailed = initial
            .withUnpairStarted(profileA.endpoint)
            .withUnpairFailed(profileA.endpoint, errorA)
        val afterBStarted = afterAFailed.withUnpairStarted(profileB.endpoint)
        assertEquals(errorA, afterBStarted.errorFor(profileA.endpoint))
        assertNull(afterBStarted.errorFor(profileB.endpoint))

        val afterBSucceeded = afterBStarted.withUnpairSucceeded(
            remainingProfiles = listOf(profileA),
            newActiveEndpoint = profileA.endpoint,
            newKeyInfo = keyInfoA,
            unpairedEndpoint = profileB.endpoint
        )
        assertEquals(errorA, afterBSucceeded.errorFor(profileA.endpoint))
        assertNull(afterBSucceeded.errorFor(profileB.endpoint))
        assertFalse(afterBSucceeded.isUnpairing(profileB.endpoint))
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun dismissAndReopenWhileInFlightCallsRevokeDeviceExactlyOnce() = runBlocking {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val aliasA = "com.ttmuse.sentinel.device-signing-key.v2.test.pending.coord01"
        val keyA = provider.forAlias(aliasA).enrollNewKey()
        val storedProfileA = EndpointProfile(
            endpoint = profileA.endpoint,
            rpId = profileA.rpId,
            deviceId = profileA.deviceId,
            keyId = keyA.keyId,
            keyAlias = aliasA
        )
        store.saveProfile(storedProfileA)

        val gate = CompletableDeferred<Unit>()
        val entered = CompletableDeferred<Unit>()
        val pairing = BlockingRevokePairingClient(gate = gate, entered = entered)
        val coordinator = UnpairCoordinator()

        // Simulate Settings dialog handle #1 open.
        var activeHandleState: SettingsProfileUiState? = coordinator.buildState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = provider.forAlias(aliasA).peekExistingKeyInfo()
        )
        val refreshOpenDialog = {
            activeHandleState = activeHandleState?.let {
                coordinator.buildState(
                    profiles = store.listProfiles(),
                    activeEndpoint = store.activeEndpoint,
                    keyInfo = store.getActiveProfile()?.let { p ->
                        provider.forAlias(p.keyAlias ?: aliasA).peekExistingKeyInfo()
                    }
                )
            }
        }

        // First tap starts revoke and blocks in flight inside revokeDevice.
        val firstJob = async {
            coordinator.unpair(
                endpoint = storedProfileA.endpoint,
                isDemoMode = false,
                onStarted = { refreshOpenDialog() },
                runUnpair = {
                    withContext(Dispatchers.IO) {
                        unpairSafely(storedProfileA.endpoint, store, pairing, provider)
                    }
                },
                onFinished = { _, _ -> refreshOpenDialog() }
            )
        }
        entered.await()
        assertEquals(1, pairing.revokeCalls.get())
        assertTrue(coordinator.isUnpairing(storedProfileA.endpoint))
        assertTrue(activeHandleState!!.isUnpairing(storedProfileA.endpoint))

        // Dismiss Settings mid-revocation.
        activeHandleState = null

        // Reopen Settings while first revoke is still in flight -> must inherit in-flight set.
        activeHandleState = coordinator.buildState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = provider.forAlias(aliasA).peekExistingKeyInfo()
        )
        assertTrue(
            "Reopened dialog must be seeded with the in-flight endpoint",
            activeHandleState!!.isUnpairing(storedProfileA.endpoint)
        )

        // Tap Unpair again on the reopened dialog -> guard MUST early-return without calling revokeDevice.
        val secondStarted = coordinator.unpair(
            endpoint = storedProfileA.endpoint,
            isDemoMode = false,
            onStarted = { refreshOpenDialog() },
            runUnpair = {
                withContext(Dispatchers.IO) {
                    unpairSafely(storedProfileA.endpoint, store, pairing, provider)
                }
            },
            onFinished = { _, _ -> refreshOpenDialog() }
        )
        assertFalse("Duplicate unpair while in flight must be rejected", secondStarted)
        assertEquals(1, pairing.revokeCalls.get())

        // Release first in-flight call and await completion.
        gate.complete(Unit)
        assertTrue(firstJob.await())

        assertEquals("revokeDevice must be called exactly once", 1, pairing.revokeCalls.get())
        assertFalse(coordinator.isUnpairing(storedProfileA.endpoint))
        assertTrue(store.listProfiles().isEmpty())
        assertNull(provider.forAlias(aliasA).peekExistingKeyInfo())

        val finalState = activeHandleState!!
        assertTrue(finalState.isEmpty)
        assertNull(finalState.activeEndpoint)
        assertNull(finalState.keyInfo)
        assertFalse(finalState.isUnpairing(storedProfileA.endpoint))
        assertNull(finalState.errorFor(storedProfileA.endpoint))
    }

    @Test
    fun coordinatorFailureRetainsProfileAndKeyAndRecordsPerEndpointError() = runBlocking {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val aliasA = "com.ttmuse.sentinel.device-signing-key.v2.test.pending.coordfail"
        val keyA = provider.forAlias(aliasA).enrollNewKey()
        val storedProfileA = EndpointProfile(
            endpoint = profileA.endpoint,
            rpId = profileA.rpId,
            deviceId = profileA.deviceId,
            keyId = keyA.keyId,
            keyAlias = aliasA
        )
        store.saveProfile(storedProfileA)

        val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
        val entered = CompletableDeferred<Unit>()
        val pairing = BlockingRevokePairingClient(
            gate = gate,
            entered = entered,
            revokeError = GateHttpException(500, "internal_error", "HTTP 500")
        )
        val coordinator = UnpairCoordinator()
        var recordedResult: UnpairResult? = null
        var recordedError: String? = null

        val started = coordinator.unpair(
            endpoint = storedProfileA.endpoint,
            isDemoMode = false,
            runUnpair = { unpairSafely(storedProfileA.endpoint, store, pairing, provider) },
            onFinished = { result, err ->
                recordedResult = result
                recordedError = err
            }
        )

        assertTrue(started)
        assertTrue(recordedResult is UnpairResult.Failed)
        assertNotNull(recordedError)
        assertFalse(coordinator.isUnpairing(storedProfileA.endpoint))
        assertEquals(recordedError, coordinator.errorsByEndpoint[storedProfileA.endpoint])
        assertNotNull("Profile must remain after failed revoke", store.getProfile(storedProfileA.endpoint))
        assertNotNull("Key must remain after failed revoke", provider.forAlias(aliasA).peekExistingKeyInfo())
    }

    @Test
    fun coordinatorDemoModeBlocksOnceWithoutStartingRevoke() = runBlocking {
        val coordinator = UnpairCoordinator()
        var blockedCalls = 0
        var startedCalls = 0
        var runCalls = 0

        val started = coordinator.unpair(
            endpoint = profileA.endpoint,
            isDemoMode = true,
            onStarted = { startedCalls += 1 },
            onDemoBlocked = { blockedCalls += 1 },
            runUnpair = {
                runCalls += 1
                UnpairResult.Success(profileA.endpoint)
            }
        )

        assertFalse(started)
        assertEquals(1, blockedCalls)
        assertEquals(0, startedCalls)
        assertEquals(0, runCalls)
        assertFalse(coordinator.isUnpairing(profileA.endpoint))
        assertEquals(
            UnpairCoordinator.DEMO_MODE_UNPAIR_MESSAGE,
            coordinator.errorsByEndpoint[profileA.endpoint]
        )
    }

    @Test
    fun recreatedCoordinatorSharingRegistryBlocksDuplicateRevokeAndReleasesOnce() = runBlocking {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val aliasA = "com.ttmuse.sentinel.device-signing-key.v2.test.pending.rotate01"
        val keyA = provider.forAlias(aliasA).enrollNewKey()
        val storedProfileA = EndpointProfile(
            endpoint = profileA.endpoint,
            rpId = profileA.rpId,
            deviceId = profileA.deviceId,
            keyId = keyA.keyId,
            keyAlias = aliasA
        )
        store.saveProfile(storedProfileA)

        val sharedRegistry = UnpairSessionRegistry()
        val coordinatorBeforeRotation = UnpairCoordinator(sharedRegistry)
        val gate = CompletableDeferred<Unit>()
        val entered = CompletableDeferred<Unit>()
        val pairing = BlockingRevokePairingClient(gate = gate, entered = entered)

        val firstJob = async {
            coordinatorBeforeRotation.unpair(
                endpoint = storedProfileA.endpoint,
                isDemoMode = false,
                runUnpair = {
                    withContext(Dispatchers.IO) {
                        unpairSafely(storedProfileA.endpoint, store, pairing, provider)
                    }
                }
            )
        }
        entered.await()
        assertEquals(1, pairing.revokeCalls.get())

        // Simulate Activity recreation: new coordinator instance bound to the same session registry.
        val coordinatorAfterRotation = UnpairCoordinator(sharedRegistry)
        assertTrue(coordinatorAfterRotation.isUnpairing(storedProfileA.endpoint))
        val recreatedState = coordinatorAfterRotation.buildState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = keyA
        )
        assertTrue(recreatedState.isUnpairing(storedProfileA.endpoint))

        val duplicateStarted = coordinatorAfterRotation.unpair(
            endpoint = storedProfileA.endpoint,
            isDemoMode = false,
            runUnpair = {
                withContext(Dispatchers.IO) {
                    unpairSafely(storedProfileA.endpoint, store, pairing, provider)
                }
            }
        )
        assertFalse("Recreated coordinator must reject duplicate in-flight unpair", duplicateStarted)
        assertEquals(1, pairing.revokeCalls.get())

        gate.complete(Unit)
        assertTrue(firstJob.await())
        assertEquals("revokeDevice must be called exactly once", 1, pairing.revokeCalls.get())
        assertFalse(coordinatorAfterRotation.isUnpairing(storedProfileA.endpoint))
        assertFalse(sharedRegistry.isUnpairing(storedProfileA.endpoint))
        assertTrue(store.listProfiles().isEmpty())
    }

    @Test
    fun cancelledUnpairClearsInFlightEntrySoSubsequentCallsProceed() = runBlocking {
        val registry = UnpairSessionRegistry()
        val coordinator = UnpairCoordinator(registry)
        val entered = CompletableDeferred<Unit>()
        val suspendedForever = CompletableDeferred<Unit>()

        val job = launch {
            coordinator.unpair(
                endpoint = profileA.endpoint,
                isDemoMode = false,
                runUnpair = {
                    entered.complete(Unit)
                    suspendedForever.await()
                    UnpairResult.Success(profileA.endpoint)
                }
            )
        }
        entered.await()
        assertTrue(coordinator.isUnpairing(profileA.endpoint))

        // Cancel coroutine while unpair is suspended -> try/finally must release the slot.
        job.cancel()
        job.join()
        assertFalse("Cancelled unpair must clear in-flight entry", coordinator.isUnpairing(profileA.endpoint))
        assertFalse(registry.isUnpairing(profileA.endpoint))

        // A subsequent unpair must now be allowed to run.
        var retryRan = false
        val started = coordinator.unpair(
            endpoint = profileA.endpoint,
            isDemoMode = false,
            runUnpair = {
                retryRan = true
                UnpairResult.Success(profileA.endpoint)
            }
        )
        assertTrue("Subsequent unpair after cancellation must proceed", started)
        assertTrue(retryRan)
        assertFalse(coordinator.isUnpairing(profileA.endpoint))
    }

    @Test
    fun settingsContentInsetTypesIncludeSystemBarsDisplayCutoutAndIme() {
        val types = SettingsDialog.contentInsetTypes()
        assertTrue(
            "Settings scroll insets must include systemBars",
            (types and WindowInsetsCompat.Type.systemBars()) == WindowInsetsCompat.Type.systemBars()
        )
        assertTrue(
            "Settings scroll insets must include displayCutout",
            (types and WindowInsetsCompat.Type.displayCutout()) == WindowInsetsCompat.Type.displayCutout()
        )
        assertTrue(
            "Settings scroll insets must include IME so soft keyboard does not cover Pair Endpoint",
            (types and WindowInsetsCompat.Type.ime()) == WindowInsetsCompat.Type.ime()
        )
    }

    @Test
    fun shouldRevealPairButtonOnlyWhenImeIsVisibleAndEndpointFocused() {
        assertTrue(SettingsDialog.shouldRevealPairButton(imeBottom = 800, endpointInputFocused = true))
        assertFalse(SettingsDialog.shouldRevealPairButton(imeBottom = 0, endpointInputFocused = true))
        assertFalse(SettingsDialog.shouldRevealPairButton(imeBottom = 800, endpointInputFocused = false))
        assertFalse(SettingsDialog.shouldRevealPairButton(imeBottom = 0, endpointInputFocused = false))
    }

    @Test
    fun computeOverlapPaddingAvoidsDoubleShrinkWhenDialogAlreadyResizedAboveIme() {
        // Pixel 10a metrics (1080x2424): IME occupies bottom 965px (top at y=1459).
        // When ADJUST_RESIZE shrinks the dialog window so ScrollView ends at y=1311,
        // overlap is 0 so ScrollView must NOT receive an extra 965px bottom padding.
        assertEquals(
            0,
            SettingsDialog.computeOverlapPaddingBottom(
                viewBottomOnScreen = 1311,
                windowHeight = 2424,
                systemBottomInset = 63,
                imeBottomInset = 965
            )
        )
        // When the dialog is NOT resized and ScrollView extends to y=2171 behind the IME,
        // padding equals the exact occluded overlap (2171 - 1459 = 712px).
        assertEquals(
            712,
            SettingsDialog.computeOverlapPaddingBottom(
                viewBottomOnScreen = 2171,
                windowHeight = 2424,
                systemBottomInset = 63,
                imeBottomInset = 965
            )
        )
        // When ScrollView already starts at y=302 (below the 152px status bar), top padding is 0.
        assertEquals(
            0,
            SettingsDialog.computeOverlapPaddingTop(viewTopOnScreen = 302, systemTopInset = 152)
        )
        // When ScrollView starts at y=0 behind the 152px status bar, top padding is 152px.
        assertEquals(
            152,
            SettingsDialog.computeOverlapPaddingTop(viewTopOnScreen = 0, systemTopInset = 152)
        )
    }

    @Test
    fun canSelectDisablesActiveAndUnpairingProfilesOnly() {
        val state = SettingsProfileUiState(
            profiles = listOf(profileA, profileB),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA,
            unpairingEndpoints = emptySet()
        )
        assertFalse("Active profile's Use button must be disabled", state.canSelect(profileA.endpoint))
        assertTrue("Non-active idle profile's Use button must be enabled", state.canSelect(profileB.endpoint))

        val unpairingB = state.withUnpairStarted(profileB.endpoint)
        assertFalse("Unpairing profile's Use button must be disabled", unpairingB.canSelect(profileB.endpoint))
    }

    @Test
    fun unreachableEndpointMarksFailureUnreachableAndAllowsLocalOnlyRemovalWithoutRevoke() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val aliasA = "com.ttmuse.sentinel.device-signing-key.v2.test.dead01"
        val keyInfo = provider.forAlias(aliasA).enrollNewKey()
        val deadProfile = profileA.copy(keyId = keyInfo.keyId, keyAlias = aliasA)
        store.saveProfile(deadProfile)
        store.activeEndpoint = deadProfile.endpoint

        // Reachable server HTTP 500 is NOT unreachable.
        val httpError = GateHttpException(500, "internal_error", "Revocation failed")
        assertFalse(isServerUnreachable(httpError))

        // Network IOException (e.g. ConnectException / UnknownHostException) IS unreachable.
        val connectError = java.net.ConnectException("Failed to connect to gate-a.example.com")
        assertTrue(isServerUnreachable(connectError))
        assertTrue(isServerUnreachable(RuntimeException("wrapped", java.net.UnknownHostException("gate-a.example.com"))))

        val coordinator = UnpairCoordinator()
        val pairing = object : PairingClientProtocol {
            var revokeCalls = 0
            override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult =
                throw UnsupportedOperationException()
            override fun revokeDevice(endpointRaw: String, deviceId: String) {
                revokeCalls += 1
                throw connectError
            }
        }

        // First: normal unpair fails with unreachable -> keeps local profile & key, result.isUnreachable is true.
        var firstResult: UnpairResult? = null
        runBlocking {
            val started = coordinator.unpair(
                endpoint = deadProfile.endpoint,
                isDemoMode = false,
                runUnpair = { unpairSafely(deadProfile.endpoint, store, pairing, provider) },
                onFinished = { result, _ -> firstResult = result }
            )
            assertTrue(started)
        }
        assertEquals(1, pairing.revokeCalls)
        assertTrue((firstResult as UnpairResult.Failed).isUnreachable)
        assertNotNull("Dead profile must stay until user confirms local-only removal", store.getProfile(deadProfile.endpoint))
        assertNotNull("Local key must stay until user confirms local-only removal", provider.forAlias(aliasA).peekExistingKeyInfo())

        // Second: user confirms local-only removal -> deletes profile & local key without calling server.
        runBlocking {
            val started = coordinator.removeLocalOnly(
                endpoint = deadProfile.endpoint,
                isDemoMode = false,
                runRemoveLocal = { removeLocalProfileOnly(deadProfile.endpoint, store, provider) }
            )
            assertTrue(started)
        }
        assertEquals("Local-only removal must not call revokeDevice", 1, pairing.revokeCalls)
        assertFalse(coordinator.isUnpairing(deadProfile.endpoint))
        assertNull(coordinator.errorsByEndpoint[deadProfile.endpoint])
        assertNull("Dead profile must be removed locally", store.getProfile(deadProfile.endpoint))
        assertNull("Dead profile's local key must be deleted", provider.forAlias(aliasA).peekExistingKeyInfo())
    }

    @Test
    fun reachableHttpFailureDoesNotMarkEndpointUnreachable() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val aliasA = "com.ttmuse.sentinel.device-signing-key.v2.test.http500"
        val keyInfo = provider.forAlias(aliasA).enrollNewKey()
        val liveProfile = profileA.copy(keyId = keyInfo.keyId, keyAlias = aliasA)
        store.saveProfile(liveProfile)

        val coordinator = UnpairCoordinator()
        val pairing = object : PairingClientProtocol {
            var revokeCalls = 0
            override fun pair(endpointRaw: String, deviceName: String?, simulated: Boolean): PairingResult =
                throw UnsupportedOperationException()
            override fun revokeDevice(endpointRaw: String, deviceId: String) {
                revokeCalls += 1
                throw GateHttpException(500, "internal_error", "Revocation failed")
            }
        }

        var result: UnpairResult? = null
        runBlocking {
            coordinator.unpair(
                endpoint = liveProfile.endpoint,
                isDemoMode = false,
                runUnpair = { unpairSafely(liveProfile.endpoint, store, pairing, provider) },
                onFinished = { r, _ -> result = r }
            )
        }
        assertEquals(1, pairing.revokeCalls)
        assertFalse("HTTP 500 must not mark failure unreachable", (result as UnpairResult.Failed).isUnreachable)
        assertNotNull(store.getProfile(liveProfile.endpoint))
        assertNotNull(provider.forAlias(aliasA).peekExistingKeyInfo())
    }

    @Test
    fun localOnlyDeleteWorksUnconditionally() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(keySource = DeviceKeySource.STRONGBOX, simulatedInsideHardware = true)
        }
        val alias = "com.ttmuse.sentinel.device-signing-key.v2.test.directdel"
        val keyInfo = provider.forAlias(alias).enrollNewKey()
        val profile = profileB.copy(keyId = keyInfo.keyId, keyAlias = alias)
        store.saveProfile(profile)

        val coordinator = UnpairCoordinator()
        runBlocking {
            val started = coordinator.removeLocalOnly(
                endpoint = profile.endpoint,
                isDemoMode = false,
                runRemoveLocal = { removeLocalProfileOnly(profile.endpoint, store, provider) }
            )
            assertTrue(started)
        }
        assertNull("Profile must be deleted unconditionally via local-only delete", store.getProfile(profile.endpoint))
        assertNull("Local key must be deleted unconditionally via local-only delete", provider.forAlias(alias).peekExistingKeyInfo())
    }

    @Test
    fun localOnlyDeleteFailureKeepsProfileAndKeyAndAllowsRetry() {
        val store = ProfileStore(InMemoryPreferencesStore())
        val backingKeyStore = EphemeralSoftwareKeyStore(
            keySource = DeviceKeySource.STRONGBOX,
            simulatedInsideHardware = true
        )
        var deleteError: Throwable? = RuntimeException("keystore locked")
        val throwingKeyStore = object : DeviceKeyStoring by backingKeyStore {
            override fun deleteKey() {
                deleteError?.let { throw it }
                backingKeyStore.deleteKey()
            }
        }
        val provider = object : KeyStoreProvider {
            override fun forAlias(alias: String): DeviceKeyStoring = throwingKeyStore
        }

        val alias = "com.ttmuse.sentinel.device-signing-key.v2.test.throwdel"
        val keyInfo = throwingKeyStore.enrollNewKey()
        val profile = profileA.copy(keyId = keyInfo.keyId, keyAlias = alias)
        store.saveProfile(profile)

        val coordinator = UnpairCoordinator()
        var firstResult: UnpairResult? = null
        var firstErrorMsg: String? = null
        runBlocking {
            val started = coordinator.removeLocalOnly(
                endpoint = profile.endpoint,
                isDemoMode = false,
                runRemoveLocal = { removeLocalProfileOnly(profile.endpoint, store, provider) },
                onFinished = { r, msg ->
                    firstResult = r
                    firstErrorMsg = msg
                }
            )
            assertTrue(started)
        }

        assertTrue("Keystore delete failure must return Failed", firstResult is UnpairResult.Failed)
        assertEquals(
            UnpairCoordinator.formatLocalDeleteFailureMessage((firstResult as UnpairResult.Failed).error),
            firstErrorMsg
        )
        assertEquals(firstErrorMsg, coordinator.errorsByEndpoint[profile.endpoint])
        assertFalse(coordinator.isUnpairing(profile.endpoint))
        assertNotNull("Profile must remain when key deletion fails", store.getProfile(profile.endpoint))
        assertNotNull("Key must remain when key deletion fails", throwingKeyStore.peekExistingKeyInfo())

        // Retry after keystore recovers must succeed and remove both profile and key.
        deleteError = null
        var secondResult: UnpairResult? = null
        runBlocking {
            val started = coordinator.removeLocalOnly(
                endpoint = profile.endpoint,
                isDemoMode = false,
                runRemoveLocal = { removeLocalProfileOnly(profile.endpoint, store, provider) },
                onFinished = { r, _ -> secondResult = r }
            )
            assertTrue(started)
        }
        assertTrue(secondResult is UnpairResult.Success)
        assertNull(coordinator.errorsByEndpoint[profile.endpoint])
        assertNull(store.getProfile(profile.endpoint))
        assertNull(throwingKeyStore.peekExistingKeyInfo())
    }

    @Test
    fun removeLocalOnlyDemoModeBlocksWithoutRunning() = runBlocking {
        val coordinator = UnpairCoordinator()
        var blockedCalls = 0
        var startedCalls = 0
        var runCalls = 0

        val started = coordinator.removeLocalOnly(
            endpoint = profileA.endpoint,
            isDemoMode = true,
            onStarted = { startedCalls += 1 },
            onDemoBlocked = { blockedCalls += 1 },
            runRemoveLocal = {
                runCalls += 1
                UnpairResult.Success(profileA.endpoint)
            }
        )

        assertFalse(started)
        assertEquals(1, blockedCalls)
        assertEquals(0, startedCalls)
        assertEquals(0, runCalls)
        assertFalse(coordinator.isUnpairing(profileA.endpoint))
        assertEquals(
            UnpairCoordinator.DEMO_MODE_UNPAIR_MESSAGE,
            coordinator.errorsByEndpoint[profileA.endpoint]
        )
    }

    @Test
    fun removeLocalOnlyRejectsConcurrentInFlightOnSameEndpoint() = runBlocking {
        val coordinator = UnpairCoordinator()
        val entered = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        val calls = AtomicInteger(0)

        val firstJob = async {
            coordinator.removeLocalOnly(
                endpoint = profileA.endpoint,
                isDemoMode = false,
                runRemoveLocal = {
                    calls.incrementAndGet()
                    entered.complete(Unit)
                    gate.await()
                    UnpairResult.Success(profileA.endpoint)
                }
            )
        }
        entered.await()
        assertTrue(coordinator.isUnpairing(profileA.endpoint))

        var duplicateRan = false
        val duplicateStarted = coordinator.removeLocalOnly(
            endpoint = profileA.endpoint,
            isDemoMode = false,
            runRemoveLocal = {
                duplicateRan = true
                UnpairResult.Success(profileA.endpoint)
            }
        )
        assertFalse("Duplicate removeLocalOnly while in flight must be rejected", duplicateStarted)
        assertFalse(duplicateRan)
        assertEquals(1, calls.get())

        // Cross-operation guard: unpair on the same endpoint must also be rejected while delete is in flight.
        val unpairStarted = coordinator.unpair(
            endpoint = profileA.endpoint,
            isDemoMode = false,
            runUnpair = {
                calls.incrementAndGet()
                UnpairResult.Success(profileA.endpoint)
            }
        )
        assertFalse("unpair while removeLocalOnly is in flight must be rejected", unpairStarted)
        assertEquals(1, calls.get())

        gate.complete(Unit)
        assertTrue(firstJob.await())
        assertFalse(coordinator.isUnpairing(profileA.endpoint))
    }

    @Test
    fun maskIdentifierHandlesNullEmptyShortAndLongValues() {
        assertEquals("none", maskIdentifier(null))
        assertEquals("無", maskIdentifier(null, noneLabel = "無"))
        assertEquals("none", maskIdentifier(""))
        assertEquals("none", maskIdentifier("   "))

        // Very short IDs (<= 4 chars) remain intact instead of growing with ellipsis.
        assertEquals("a", maskIdentifier("a"))
        assertEquals("pk_b", maskIdentifier("pk_b"))

        // Medium IDs (5..10 chars) mask the middle cleanly.
        assertEquals("ab…de", maskIdentifier("abcde"))
        assertEquals("an…-a", maskIdentifier("android-a"))

        // Long key/device IDs (> 10 chars) show first 4 + ellipsis + last 4.
        assertEquals("pk_0…cdef", maskIdentifier("pk_0123456789abcdef"))
        assertEquals("dev_…0000", maskIdentifier("dev_550e8400-e29b-41d4-a716-446655440000"))
        assertEquals("pk_0…cdef", maskIdentifier("  pk_0123456789abcdef  "))
    }

    @Test
    fun formatKeyDiagnosticsMasksLongKeyIds() {
        val longKeyId = "pk_0123456789abcdef9876543210"
        val state = SettingsProfileUiState(
            profiles = listOf(profileA.copy(keyId = longKeyId)),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA.copy(keyId = longKeyId)
        )
        val diag = state.formatKeyDiagnostics()
        assertTrue(diag.contains("Key ID: pk_0…3210"))
        assertFalse("Full key ID must not appear on main surface", diag.contains(longKeyId))
    }

    @Test
    fun splitMenuItemsContainUnpairDetailsAndDeleteWithCorrectEnabledState() {
        val state = SettingsProfileUiState(
            profiles = listOf(profileA, profileB),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val idleItems = state.splitMenuItems(profileA.endpoint)
        assertEquals(
            listOf(ProfileMenuAction.UNPAIR, ProfileMenuAction.DETAILS, ProfileMenuAction.DELETE),
            idleItems.map { it.action }
        )
        assertTrue(idleItems.all { it.enabled })

        val unpairingItems = state.withUnpairStarted(profileA.endpoint).splitMenuItems(profileA.endpoint)
        assertEquals(
            listOf(ProfileMenuAction.UNPAIR, ProfileMenuAction.DETAILS, ProfileMenuAction.DELETE),
            unpairingItems.map { it.action }
        )
        assertFalse(unpairingItems.first { it.action == ProfileMenuAction.UNPAIR }.enabled)
        assertTrue(unpairingItems.first { it.action == ProfileMenuAction.DETAILS }.enabled)
        assertFalse(unpairingItems.first { it.action == ProfileMenuAction.DELETE }.enabled)
    }

    @Test
    fun endpointInfoSnapshotShowsUnmaskedEndpointDeviceIdAndRpIdWithPlaceholderWhenUnpaired() {
        val longDeviceId = "dev_550e8400-e29b-41d4-a716-446655440000"
        val longKeyId = "pk_0123456789abcdef9876543210"
        val pairedProfile = profileA.copy(
            deviceId = longDeviceId,
            keyId = longKeyId
        )
        val pairedState = SettingsProfileUiState(
            profiles = listOf(pairedProfile),
            activeEndpoint = pairedProfile.endpoint,
            keyInfo = keyInfoA.copy(keyId = longKeyId)
        )
        val info = pairedState.endpointInfoSnapshot()
        assertTrue(info.isPaired)
        assertEquals(pairedProfile.endpoint, info.endpoint)
        assertEquals(longDeviceId, info.deviceId)
        assertEquals(pairedProfile.rpId, info.rpId)

        // Key material stays masked while Device ID is displayed unmasked.
        val (maskedKey, visibleDeviceId) = pairedState.formatProfileMetaValues(pairedProfile)
        assertEquals("pk_0…3210", maskedKey)
        assertEquals(longDeviceId, visibleDeviceId)

        // Unpaired state uses clean placeholder, never blank.
        val unpairedState = SettingsProfileUiState(
            profiles = emptyList(),
            activeEndpoint = null,
            keyInfo = null
        )
        val unpairedInfo = unpairedState.endpointInfoSnapshot(placeholder = "—")
        assertFalse(unpairedInfo.isPaired)
        assertEquals("—", unpairedInfo.endpoint)
        assertEquals("—", unpairedInfo.deviceId)
        assertEquals("—", unpairedInfo.rpId)
    }

    @Test
    fun formatAppVersionFormatsNameAndCodeWithPlaceholderFallback() {
        assertEquals("0.1.0 (1)", formatAppVersion("0.1.0", 1))
        assertEquals("0.1.0", formatAppVersion("0.1.0", null))
        assertEquals("0.1.0", formatAppVersion("0.1.0", 0))
        assertEquals("—", formatAppVersion(null, 1))
        assertEquals("—", formatAppVersion("   ", 1))
    }

    @Test
    fun singleEndpointActionsShowsRepairUnpairAndLocalDeleteWhenPaired() {
        val state = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )
        val actions = state.singleEndpointActions(profileA)
        assertTrue("Re-pair must be enabled when paired and idle", actions.repairEnabled)
        assertTrue("Unpair entry must be reachable when paired", actions.showUnpair)
        assertTrue("Unpair must be enabled when paired and idle", actions.unpairEnabled)
        assertTrue("Local-delete expander must be reachable", actions.showLocalDeleteExpander)
        assertTrue("Local-delete expander must be enabled when idle", actions.localDeleteEnabled)
    }

    @Test
    fun singleEndpointActionsDisablesControlsWhileUnpairing() {
        val state = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        ).withUnpairStarted(profileA.endpoint)
        val actions = state.singleEndpointActions(profileA)
        assertFalse(actions.repairEnabled)
        assertTrue(actions.showUnpair)
        assertFalse(actions.unpairEnabled)
        assertTrue(actions.showLocalDeleteExpander)
        assertFalse(actions.localDeleteEnabled)
    }

    @Test
    fun singleEndpointActionsHidesUnpairWhenUnpairedAfter403() {
        val unpaired = profileA.copy(deviceId = null, keyId = null, keyAlias = null)
        val state = SettingsProfileUiState(
            profiles = listOf(unpaired),
            activeEndpoint = unpaired.endpoint,
            keyInfo = null
        )
        val actions = state.singleEndpointActions(unpaired)
        assertTrue("Re-pair must stay enabled after 403", actions.repairEnabled)
        assertFalse("Unpair should be hidden once already unpaired", actions.showUnpair)
        assertFalse(actions.unpairEnabled)
        assertTrue("Local-delete expander remains reachable for retired endpoint", actions.showLocalDeleteExpander)
        assertTrue(actions.localDeleteEnabled)
    }
}
