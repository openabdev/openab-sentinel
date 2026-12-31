package com.ttmuse.sentinel.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Bitmap
import android.os.Build
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ttmuse.sentinel.BuildConfig
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.auth.AndroidBiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.bridge.BridgeError
import com.ttmuse.sentinel.bridge.DismissExpiredBridgeRequest
import com.ttmuse.sentinel.bridge.OpenEventBridgeRequest
import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.bridge.SentinelBridgeDelegate
import com.ttmuse.sentinel.bridge.SignDecisionBridgeRequest
import com.ttmuse.sentinel.bridge.WebViewNavigationDecision
import com.ttmuse.sentinel.bridge.WebViewOriginAllowlist
import com.ttmuse.sentinel.crypto.AndroidKeyStoreProvider
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeyStoring
import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreError
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.demo.DemoEventGenerator
import com.ttmuse.sentinel.demo.DemoNotifier
import com.ttmuse.sentinel.demo.DemoSession
import com.ttmuse.sentinel.demo.SentinelSessionRouter
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.AppearanceMode
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.ConnectionPhase
import com.ttmuse.sentinel.model.ConnectionStatusFormatter
import com.ttmuse.sentinel.model.ConnectionStatusSnapshot
import com.ttmuse.sentinel.model.ConnectionTransportMode
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.GitHubTargetLink
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.model.SignedAutopilotToggleRequest
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.UpdateAutopilotPreferencesRequest
import com.ttmuse.sentinel.model.UpdateTierOverrideRequest
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.model.StatsRange
import com.ttmuse.sentinel.model.StatsResponse
import com.ttmuse.sentinel.model.StatsViewState
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.ServerSyncMessage
import com.ttmuse.sentinel.store.SyncTransitionOutcome
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.NetworkRecoveryGate
import com.ttmuse.sentinel.net.NetworkRecoveryMonitor
import com.ttmuse.sentinel.net.OkHttpFeedTransport
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.push.AppVisibility
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.BackgroundWsNotificationPolicy
import com.ttmuse.sentinel.push.CachedAutopilotSnapshot
import com.ttmuse.sentinel.push.FcmRegistration
import com.ttmuse.sentinel.push.NewCardHaptics
import com.ttmuse.sentinel.push.NewCardTracker
import com.ttmuse.sentinel.store.DecisionSubmitErrorAction
import com.ttmuse.sentinel.store.ExpiryPolicy
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.store.applyDecisionSubmitErrorToFeed
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult
import com.ttmuse.sentinel.store.cleanupPendingKeyAliases
import com.ttmuse.sentinel.store.removeLocalProfileOnly
import com.ttmuse.sentinel.store.unpairSafely
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Base64
import java.util.UUID

class MainActivity : AppCompatActivity(), SentinelBridgeDelegate, SettingsDialog.Listener {
    private lateinit var store: ProfileStore
    private lateinit var keyStoreProvider: KeyStoreProvider
    private lateinit var biometricGate: BiometricPolicyGate
    private lateinit var bridge: SentinelBridge
    private lateinit var sessionRouter: SentinelSessionRouter

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var demoSession = DemoSession()
    private val demoEventGenerator = DemoEventGenerator()
    private var demoGeneratorJob: Job? = null
    private var isForeground: Boolean = false
    private val liveFeedState = LiveFeedState()
    private val newCardTracker = NewCardTracker()
    @Volatile
    private var initialCatchUpFailed = false
    @Volatile
    private var catchUpJob: Job? = null
    private var resyncJob: Job? = null
    private var restRefreshGeneration: Long = 0L
    private var expiryTickerJob: Job? = null
    private var eventSocket: EventFeedSocket? = null
    private var networkMonitor: NetworkRecoveryMonitor? = null
    private val networkRecoveryGate = NetworkRecoveryGate()
    private var isSessionAuthBlocked: Boolean = false
    private val unpairCoordinator = UnpairCoordinator(UnpairSessionRegistry.shared)
    private var settingsDialogHandle: SettingsDialog.Handle? = null
    private var autopilotToggleInFlight: Boolean = false
    @Volatile
    private var cachedAutopilotStatus: AutopilotStatusResponse? = null
    @Volatile
    private var cachedAutopilotStatusEndpoint: String? = null
    @Volatile
    private var cachedAutopilotFetchedAtMs: Long = 0L
    private var autopilotFetchInFlight: Pair<String, Deferred<AutopilotStatusResponse?>>? = null
    private var webViewReady = false
    private var pendingOpenEventId: String? = null

    @Volatile
    private var currentWebViewUrl: String? = null

    private lateinit var rootLayout: LinearLayout
    private lateinit var topBarLayout: LinearLayout
    private lateinit var demoBanner: TextView
    private lateinit var keyLostBanner: TextView
    private lateinit var statusDot: View
    private lateinit var repairContainer: LinearLayout
    private lateinit var repairEndpointLabel: TextView
    private lateinit var repairButton: Button
    private lateinit var statusLabel: TextView
    private lateinit var statusChip: LinearLayout
    private lateinit var topBarTitle: TextView
    private lateinit var hamburgerButton: ImageButton
    private lateinit var clearHistoryButton: Button
    private lateinit var webView: WebView
    private lateinit var historyContainer: ScrollView
    private lateinit var statsView: StatsView
    private val statsViewState = StatsViewState()
    private lateinit var historyList: LinearLayout
    private lateinit var expandedCardView: InlineExpandedCardView
    private lateinit var drawerBackdrop: View
    private lateinit var drawerPanel: LinearLayout
    private lateinit var drawerHeaderTitle: TextView
    private lateinit var drawerHeaderSubtitle: TextView
    private lateinit var drawerExitDemoDivider: View
    private lateinit var drawerExitDemoRow: LinearLayout
    private val drawerRowViews = mutableMapOf<DrawerMenuEntry, LinearLayout>()
    private val drawerRowIcons = mutableMapOf<DrawerMenuEntry, ImageView>()
    private val drawerRowLabels = mutableMapOf<DrawerMenuEntry, TextView>()
    private val drawerRowIndicators = mutableMapOf<DrawerMenuEntry, View>()
    private val drawerState = DrawerNavigationState()
    private val liveDecisionHistory = mutableListOf<SignedDecisionRequest>()
    private val liveSimulatedEvents = mutableListOf<GateEvent>()

    private fun currentIsDark(): Boolean =
        store.appearanceMode.isDark(AppearanceMode.isSystemDark(this))

    private fun currentPalette(): CanonicalPalette =
        store.appTheme.palette(currentIsDark())

    private var activeProfileKeyPresent: Boolean = false
    private var activeTransportEndpoint: String? = null
    @Volatile
    private var wsConnected: Boolean = false
    private var wsConnecting: Boolean = false
    private var wsHasConnectedInSession: Boolean = false
    private var wsReconnectExhausted: Boolean = false
    private var wsLastConnectedAtMillis: Long? = null
    private var wsLastError: String? = null

    private fun lctx() = AppLocalizer.contextFor(this, store.appLanguage)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = ProfileStore.fromContext(this)
        AppLocalizer.applyAppLocale(store.appLanguage)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        keyStoreProvider = AndroidKeyStoreProvider()
        biometricGate = BiometricPolicyGate(AndroidBiometricAuthenticator(this))
        bridge = SentinelBridge(
            delegate = this,
            isOriginAllowed = {
                WebViewOriginAllowlist.isAllowedUrl(currentWebViewUrl, activePairedOrigin())
            }
        )
        val liveTransport = OkHttpTransport()
        val liveWsClient = EventFeedSocket.defaultWebSocketClient(liveTransport.client)
        sessionRouter = SentinelSessionRouter(
            store = store,
            liveHttpTransport = liveTransport,
            liveFeedTransport = OkHttpFeedTransport(liveWsClient),
            keyStoreProvider = keyStoreProvider,
            demoTransport = demoSession.transport,
            allowSimulatedKey = BuildConfig.DEBUG
        )

        // First launch with no paired profiles opens cleanly into Demo Mode (#149/#177).
        if (store.listProfiles().isEmpty() && !store.demoModeEnabled) {
            store.demoModeEnabled = true
        }

        ApprovalNotifier.ensureChannel(this)
        requestNotificationPermissionIfNeeded()
        buildLayout()
        applyActiveTheme()
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
                    expandedCardView.clearAndHide()
                    return
                }
                val previousDestination = drawerState.selectedDestination
                if (drawerState.handleBackPress()) {
                    applyDrawerUiState(animate = true)
                    if (drawerState.selectedDestination != previousDestination) {
                        applyDestinationUiState()
                    }
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                    isEnabled = true
                }
            }
        })
        configureWebView()
        capturePendingNotificationEvent(intent)
        refreshMode()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        capturePendingNotificationEvent(intent)
        tryOpenPendingNotificationEvent()
    }

    private fun capturePendingNotificationEvent(intent: Intent?) {
        val eventId = intent?.getStringExtra(ApprovalNotifier.EXTRA_EVENT_ID)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: return
        pendingOpenEventId = eventId
        intent.removeExtra(ApprovalNotifier.EXTRA_EVENT_ID)
    }

    private fun tryOpenPendingNotificationEvent() {
        val eventId = pendingOpenEventId ?: return
        if (openEventById(eventId)) {
            pendingOpenEventId = null
        }
    }

    private fun openEventById(eventId: String): Boolean {
        val activeEvent = currentEvents().firstOrNull { it.id == eventId }
        val retainedExpired = if (activeEvent == null && !store.demoModeEnabled) {
            liveFeedState.retainedExpiredEvents.firstOrNull { it.id == eventId }
        } else {
            null
        }
        val event = activeEvent ?: retainedExpired ?: return false
        expandedCardView.showEvent(
            event = event,
            isDemo = store.demoModeEnabled || isLocalSimulatedEvent(event),
            language = store.appLanguage,
            palette = currentPalette(),
            isDark = currentIsDark(),
            swapSwipeDirection = store.swapSwipeDirection,
            forceExpired = retainedExpired != null
        )
        return true
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        if (store.appearanceMode == AppearanceMode.SYSTEM) {
            applyActiveTheme()
            pushStateToWebView()
            settingsDialogHandle?.refreshTheme()
        }
    }

    private fun applyActiveTheme() {
        val density = resources.displayMetrics.density
        val isDark = currentIsDark()
        val palette = currentPalette()
        rootLayout.setBackgroundColor(palette.appBackground)
        topBarLayout.setBackgroundColor(palette.surfaceBackground)
        topBarTitle.setTextColor(palette.titleText)
        hamburgerButton.setColorFilter(palette.titleText)
        statusLabel.setTextColor(palette.textPrimary)
        statusChip.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 999f * density
            setColor(palette.appBackground)
            setStroke((1 * density).toInt().coerceAtLeast(1), palette.surfaceBorder)
        }
        clearHistoryButton.setTextColor(palette.primary)
        clearHistoryButton.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 10f * density
            setColor(palette.selectedSurface)
            setStroke((1 * density).toInt().coerceAtLeast(1), palette.surfaceBorder)
        }
        webView.setBackgroundColor(palette.appBackground)
        window.statusBarColor = palette.surfaceBackground
        window.navigationBarColor = palette.appBackground
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = !isDark
            isAppearanceLightNavigationBars = !isDark
        }
        updateConnectionIndicator()
        if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
            expandedCardView.refreshAppearance(
                language = store.appLanguage,
                palette = palette,
                isDark = isDark,
                swapSwipeDirection = store.swapSwipeDirection
            )
        }
        if (::statsView.isInitialized && drawerState.selectedDestination == DrawerDestination.STATS) {
            statsView.refreshAppearance(
                palette = palette,
                isDark = isDark,
                language = store.appLanguage
            )
        }
    }

    override fun onStart() {
        super.onStart()
        isForeground = true
        ApprovalNotifier.ensurePersistentDedup(this)
        ApprovalNotifier.dedupTracker.claimDisplayed(
            currentEvents().filter { it.status == EventStatus.PENDING }.map { it.id }
        )
        AppVisibility.enterForeground(
            owner = this,
            onWakeup = { runOnUiThread { requestGentleRefresh() } },
            isEventVisible = { eventId -> currentEvents().any { it.id == eventId } }
        )
        FcmRegistration.syncTokenIfAvailable(this, store, sessionRouter.activePairingClient(), scope)
        if (!store.demoModeEnabled) {
            store.getActiveProfile()?.takeIf { it.isPaired }?.let { refreshAutopilotStatusSilently(it) }
        }
        pruneExpiredEventsIfNeeded()
        ensureExpiryTicker()
        startNetworkMonitorIfNeeded()
        tryOpenPendingNotificationEvent()
    }

    override fun onResume() {
        super.onResume()
        FcmRegistration.syncTokenIfAvailable(this, store, sessionRouter.activePairingClient(), scope)
        tryOpenPendingNotificationEvent()
    }

    override fun onStop() {
        isForeground = false
        stopNetworkMonitor()
        AppVisibility.exitForeground(this)
        expiryTickerJob?.cancel()
        expiryTickerJob = null
        super.onStop()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                ActivityCompat.requestPermissions(
                    this,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQ_POST_NOTIFICATIONS
                )
            }
        }
    }

    private fun requestGentleRefresh() {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile() ?: return
        if (!profile.isPaired) return
        refreshAutopilotStatusSilently(profile)
        // If WS is disconnected, kick reconnect promptly while also issuing a converged REST
        // snapshot routed through LiveFeedState.applyRestSnapshot (monotonic (epoch, seq)).
        val socket = eventSocket
        if (socket != null && !wsConnected) {
            socket.resetReconnectBudgetAndReconnect()
        }
        val sessionEpoch = liveFeedState.currentEpoch
        val snapshotStartSeq = liveFeedState.markSnapshotStart()
        val capturedSyncEpochGeneration = liveFeedState.syncEpochGeneration
        val refreshGeneration = ++restRefreshGeneration
        resyncJob?.cancel()
        resyncJob = scope.launch(Dispatchers.IO) {
            runCatching {
                sessionRouter.activeGateClient()
                    .listEventsSnapshot(
                        profile.endpoint,
                        since = null,
                        status = EventStatus.PENDING,
                        locale = store.appLanguage.wireValue
                    )
            }.onSuccess { snap ->
                withContext(Dispatchers.Main) {
                    if (refreshGeneration != restRefreshGeneration) return@withContext
                    reconcileSnapshot(
                        snapshot = snap.events,
                        endpoint = profile.endpoint,
                        sessionEpoch = sessionEpoch,
                        snapshotStartSeq = snapshotStartSeq,
                        latestCursor = snap.latestCursor,
                        instanceId = snap.instanceId,
                        syncEpoch = snap.syncEpoch,
                        syncSeq = snap.syncSeq,
                        expectedSyncEpochGeneration = capturedSyncEpochGeneration,
                        isWakeupResync = true
                    )
                }
            }.onFailure { err ->
                val detail = if (err is GateHttpException) " (HTTP ${err.statusCode})" else ""
                Log.w("SentinelFCM", "Foreground wake-up refresh failed$detail")
            }
        }
    }

    override fun onDestroy() {
        settingsDialogHandle?.dismiss()
        settingsDialogHandle = null
        catchUpJob?.cancel()
        catchUpJob = null
        restRefreshGeneration += 1L
        resyncJob?.cancel()
        resyncJob = null
        expiryTickerJob?.cancel()
        expiryTickerJob = null
        demoGeneratorJob?.cancel()
        demoGeneratorJob = null
        stopNetworkMonitor()
        eventSocket?.shutdown()
        eventSocket = null
        scope.cancel()
        webView.removeJavascriptInterface(SentinelBridge.JS_OBJECT_NAME)
        webView.destroy()
        super.onDestroy()
    }

    private fun disconnectEventFeed() {
        stopNetworkMonitor()
        eventSocket?.shutdown()
        eventSocket = null
        activeTransportEndpoint = null
        wsConnected = false
        wsConnecting = false
        wsHasConnectedInSession = false
        wsReconnectExhausted = false
        wsLastConnectedAtMillis = null
        wsLastError = null
    }

    private fun isFeedAuthBlocked(): Boolean =
        !activeProfileKeyPresent || isSessionAuthBlocked

    private fun startNetworkMonitorIfNeeded() {
        if (!isForeground || store.demoModeEnabled || isFeedAuthBlocked()) {
            stopNetworkMonitor()
            return
        }
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            stopNetworkMonitor()
            return
        }
        val monitorGen = networkRecoveryGate.beginSession()
        networkMonitor?.stop()
        networkMonitor = NetworkRecoveryMonitor(this) {
            runOnUiThread {
                handleNetworkRecovered(monitorGen)
            }
        }.also { it.start() }
    }

    private fun stopNetworkMonitor() {
        networkRecoveryGate.endSession()
        networkMonitor?.stop()
        networkMonitor = null
    }

    private fun handleNetworkRecovered(monitorGeneration: Long) {
        val profile = store.getActiveProfile()
        val isPaired = profile != null && profile.isPaired
        if (!networkRecoveryGate.canRecover(
                callbackGeneration = monitorGeneration,
                isForeground = isForeground,
                isDemoMode = store.demoModeEnabled,
                isAuthBlocked = isFeedAuthBlocked(),
                isPaired = isPaired
            )
        ) {
            return
        }
        val activeProfile = profile ?: return
        FcmRegistration.syncTokenIfAvailable(this, store, sessionRouter.activePairingClient(), scope)
        if (wsConnected) return

        val endpoint = activeProfile.endpoint.trim()
        val existing = eventSocket
        if (existing != null && activeTransportEndpoint == endpoint) {
            wsReconnectExhausted = false
            wsConnecting = true
            updateConnectionIndicator()
            refreshAutopilotStatusSilently(activeProfile)
            existing.resetReconnectBudgetAndReconnect()
        } else {
            startLiveFeed(activeProfile, liveFeedState.currentEpoch)
        }
    }

    private fun applyPairingRejectedState(endpoint: String, detail: String) {
        activeTransportEndpoint = null
        wsConnected = false
        wsConnecting = false
        wsHasConnectedInSession = false
        wsReconnectExhausted = false
        wsLastError = detail.take(64).ifBlank { "HTTP 403 Forbidden" }
        store.clearPairingKeepEndpoint(endpoint)
        updateConnectionIndicator()
    }

    private fun currentConnectionPresentation(): com.ttmuse.sentinel.model.ConnectionStatusPresentation {
        val profile = if (store.demoModeEnabled) null else store.getActiveProfile()
        val isPaired = profile != null && profile.isPaired
        val activeEndpoint = profile?.endpoint?.trim()?.takeIf { it.isNotEmpty() }
        val transportBound = activeEndpoint != null && activeTransportEndpoint == activeEndpoint
        val transportMode = if (store.demoModeEnabled) {
            ConnectionTransportMode.DEMO
        } else {
            ConnectionTransportMode.WEBSOCKET
        }
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = store.demoModeEnabled,
            isPaired = isPaired,
            keyPresent = activeProfileKeyPresent,
            transportMode = transportMode,
            transportBoundToActiveEndpoint = transportBound,
            wsConnected = wsConnected,
            wsConnecting = wsConnecting,
            wsHasConnectedInSession = wsHasConnectedInSession,
            wsReconnectExhausted = wsReconnectExhausted,
            wsAuthFailed = isSessionAuthBlocked,
            wsDisconnectDetail = wsLastError
        )
        return ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = resolved.phase,
                transportMode = transportMode,
                endpointUrl = activeEndpoint,
                profileLabel = profile?.rpName,
                lastConnectedAtMillis = wsLastConnectedAtMillis,
                lastError = resolved.lastError
            )
        )
    }

    private fun updateConnectionIndicator() {
        val presentation = currentConnectionPresentation()
        val chipText = if (store.demoModeEnabled) {
            "${presentation.chipText} · ${store.demoRatePerHour}/hr"
        } else {
            presentation.chipText
        }
        (statusDot.background as? GradientDrawable)?.setColor(
            Color.parseColor(SemanticColors.connectionToneHex(presentation.tone, currentIsDark()))
        )
        statusLabel.text = chipText
        statusChip.contentDescription = "Connection status: $chipText"
    }

    private fun activePairedOrigin(): String? =
        if (store.demoModeEnabled) null else store.getActiveProfile()?.endpoint

    private fun keyStoreForProfile(profile: EndpointProfile): DeviceKeyStoring {
        val alias = profile.keyAlias ?: KeyAliasPolicy.aliasForEndpoint(profile.endpoint)
        return keyStoreProvider.forAlias(alias)
    }

    private fun buildLayout() {
        val density = resources.displayMetrics.density
        val pad = (12 * density).toInt()
        val touchSize = (44 * density).toInt()
        val drawerWidth = (260 * density).toInt()

        val outerRoot = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0F1115"))
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(currentPalette().appBackground)
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        rootLayout = root

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(currentPalette().surfaceBackground)
            setPadding((4 * density).toInt(), pad / 2, pad, pad / 2)
        }
        topBarLayout = topBar

        hamburgerButton = ImageButton(this).apply {
            setImageResource(R.drawable.ic_drawer_menu)
            setColorFilter(Color.WHITE)
            background = null
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            val iconPad = (10 * density).toInt()
            setPadding(iconPad, iconPad, iconPad, iconPad)
            contentDescription = lctx().getString(R.string.action_menu)
            layoutParams = LinearLayout.LayoutParams(touchSize, touchSize).apply {
                marginEnd = (4 * density).toInt()
            }
            setOnClickListener {
                drawerState.openDrawer()
                applyDrawerUiState(animate = true)
            }
        }
        topBar.addView(hamburgerButton)

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        topBarTitle = TextView(this).apply {
            text = lctx().getString(R.string.app_name)
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(currentPalette().titleText)
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        titleCol.addView(topBarTitle)
        val dotSize = (8 * density).toInt()
        statusChip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding((8 * density).toInt(), (3 * density).toInt(), (8 * density).toInt(), (3 * density).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f * density
                setColor(currentPalette().appBackground)
                setStroke((1 * density).toInt().coerceAtLeast(1), currentPalette().surfaceBorder)
            }
            isClickable = true
            isFocusable = true
            setOnClickListener {
                ConnectionStatusDialog.show(
                    this@MainActivity,
                    currentConnectionPresentation(),
                    currentPalette(),
                    currentIsDark()
                )
            }
        }
        statusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dotSize, dotSize).apply {
                marginEnd = (6 * density).toInt()
            }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor("#9CA3AF"))
            }
        }
        statusLabel = TextView(this).apply {
            text = ""
            textSize = 11f
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
            setTextColor(currentPalette().textPrimary)
        }
        statusChip.addView(statusDot)
        statusChip.addView(statusLabel)
        val chipParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = (2 * density).toInt()
        }
        titleCol.addView(statusChip, chipParams)
        topBar.addView(titleCol)

        clearHistoryButton = Button(this).apply {
            text = lctx().getString(R.string.action_clear)
            textSize = 12f
            isAllCaps = false
            setPadding((14 * density).toInt(), (6 * density).toInt(), (14 * density).toInt(), (6 * density).toInt())
            visibility = View.GONE
            setOnClickListener { clearDecisionHistory() }
        }
        topBar.addView(clearHistoryButton)
        root.addView(topBar)

        demoBanner = TextView(this).apply {
            text = lctx().getString(R.string.demo_banner)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#111827"))
            setBackgroundColor(Color.parseColor("#FBBF24"))
            gravity = Gravity.CENTER
            setPadding(pad, pad / 2, pad, pad / 2)
            visibility = View.GONE
        }
        root.addView(demoBanner)

        keyLostBanner = TextView(this).apply {
            text = lctx().getString(R.string.key_lost_banner)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#B91C1C"))
            gravity = Gravity.CENTER
            setPadding(pad, pad / 2, pad, pad / 2)
            visibility = View.GONE
        }
        root.addView(keyLostBanner)

        repairEndpointLabel = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
            gravity = Gravity.CENTER
        }
        repairButton = Button(this).apply {
            text = "重新配對"
            setOnClickListener {
                val savedEndpoint = store.getActiveProfile()?.endpoint ?: return@setOnClickListener
                onPairEndpoint(savedEndpoint)
            }
        }
        repairContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(pad, pad, pad, pad)
            visibility = View.GONE
            addView(repairEndpointLabel)
            addView(repairButton)
        }
        root.addView(repairContainer)

        val contentContainer = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.parseColor("#0F1115"))
        }
        contentContainer.addView(webView)

        historyList = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad * 2)
        }
        historyContainer = ScrollView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.parseColor("#0F1115"))
            visibility = View.GONE
            addView(historyList)
        }
        contentContainer.addView(historyContainer)

        statsView = StatsView(
            context = this,
            onSelectRange = { range -> loadStats(range) },
            onRetry = { loadStats(statsViewState.selectedRange) }
        ).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            visibility = View.GONE
        }
        contentContainer.addView(statsView)

        expandedCardView = InlineExpandedCardView(
            context = this,
            onDecision = { event, decision -> handleDecision(event, decision) },
            onCollapse = { expandedCardView.clearAndHide() },
            onExpired = { event -> discardExpiredLocally(event.id, fallbackEvent = event, showToast = false) },
            onOpenExternalUrl = { url -> openExternalGitHubUrl(url) },
            onOpenMarkdownUrl = { url -> openExternalMarkdownUrl(url) }
        ).apply {
            visibility = View.GONE
        }
        contentContainer.addView(expandedCardView)

        root.addView(contentContainer)
        outerRoot.addView(root)

        // Slide-over drawer backdrop & panel matching iOS RootView.swift (#326).
        drawerBackdrop = View(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.argb(115, 0, 0, 0))
            visibility = View.GONE
            alpha = 0f
            isClickable = true
            isFocusable = true
            contentDescription = lctx().getString(R.string.action_close_menu)
            setOnClickListener {
                drawerState.closeDrawer()
                applyDrawerUiState(animate = true)
            }
        }
        outerRoot.addView(drawerBackdrop)

        drawerPanel = buildDrawerPanel(drawerWidth, density)
        outerRoot.addView(drawerPanel)

        ViewCompat.setOnApplyWindowInsetsListener(outerRoot) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            windowInsets
        }
        setContentView(outerRoot)
        ViewCompat.requestApplyInsets(outerRoot)
        refreshDrawerLabels()
        applyDestinationUiState()
        applyDrawerUiState(animate = false)
    }

    private fun buildDrawerPanel(drawerWidth: Int, density: Float): LinearLayout {
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(
                drawerWidth,
                FrameLayout.LayoutParams.MATCH_PARENT,
                Gravity.START
            )
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#161922"))
            }
            elevation = 16f * density
            visibility = View.GONE
            translationX = -drawerWidth.toFloat()
            isClickable = true
            isFocusable = true
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(
                (20 * density).toInt(),
                (20 * density).toInt(),
                (20 * density).toInt(),
                (16 * density).toInt()
            )
        }
        drawerHeaderTitle = TextView(this).apply {
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
        }
        drawerHeaderSubtitle = TextView(this).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
            setPadding(0, (4 * density).toInt(), 0, 0)
        }
        header.addView(drawerHeaderTitle)
        header.addView(drawerHeaderSubtitle)
        panel.addView(header)

        panel.addView(makeDrawerDivider(density, horizontalMarginDp = 0))

        // Group 1: Cards / History / Settings (exact iOS order)
        val navGroup = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val groupPad = (12 * density).toInt()
            setPadding(groupPad, groupPad, groupPad, groupPad)
        }
        navGroup.addView(buildDrawerRow(DrawerMenuEntry.CARDS, R.drawable.ic_drawer_cards, density))
        navGroup.addView(buildDrawerRow(DrawerMenuEntry.HISTORY, R.drawable.ic_drawer_history, density))
        navGroup.addView(buildDrawerRow(DrawerMenuEntry.STATS, R.drawable.ic_drawer_stats, density))
        navGroup.addView(buildDrawerRow(DrawerMenuEntry.SETTINGS, R.drawable.ic_drawer_settings, density))
        panel.addView(navGroup)

        panel.addView(makeDrawerDivider(density, horizontalMarginDp = 12))

        // Group 2: Simulate Event (exact iOS order)
        val actionGroup = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val groupPad = (12 * density).toInt()
            setPadding(groupPad, groupPad, groupPad, groupPad)
        }
        actionGroup.addView(buildDrawerRow(DrawerMenuEntry.SIMULATE_EVENT, R.drawable.ic_drawer_simulate, density))

        drawerExitDemoDivider = makeDrawerDivider(density, horizontalMarginDp = 0).apply {
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (1 * density).toInt().coerceAtLeast(1)
            ).apply {
                topMargin = (8 * density).toInt()
                bottomMargin = (8 * density).toInt()
            }
            layoutParams = lp
        }
        actionGroup.addView(drawerExitDemoDivider)

        drawerExitDemoRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            val hPad = (14 * density).toInt()
            val vPad = (12 * density).toInt()
            setPadding(hPad, vPad, hPad, vPad)
            isClickable = true
            isFocusable = true
            contentDescription = "drawerItem_exitDemo"
            addView(ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_drawer_exit)
                setColorFilter(Color.parseColor("#F59E0B"))
                layoutParams = LinearLayout.LayoutParams((22 * density).toInt(), (22 * density).toInt()).apply {
                    marginEnd = (12 * density).toInt()
                }
            })
            val label = TextView(this@MainActivity).apply {
                tag = "drawer_exit_label"
                textSize = 15f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#F59E0B"))
            }
            addView(label)
            setOnClickListener {
                drawerState.closeDrawer()
                applyDrawerUiState(animate = true)
                store.demoModeEnabled = false
                refreshMode()
            }
        }
        actionGroup.addView(drawerExitDemoRow)

        panel.addView(actionGroup)
        return panel
    }

    private fun makeDrawerDivider(density: Float, horizontalMarginDp: Int): View = View(this).apply {
        setBackgroundColor(Color.parseColor("#2A3140"))
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            (1 * density).toInt().coerceAtLeast(1)
        ).apply {
            val h = (horizontalMarginDp * density).toInt()
            marginStart = h
            marginEnd = h
        }
    }

    private fun buildDrawerRow(
        entry: DrawerMenuEntry,
        iconRes: Int,
        density: Float
    ): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            val hPad = (14 * density).toInt()
            val vPad = (12 * density).toInt()
            setPadding(hPad, vPad, hPad, vPad)
            isClickable = true
            isFocusable = true
            contentDescription = entry.accessibilityId
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = (4 * density).toInt()
            }
            setOnClickListener { onDrawerEntrySelected(entry) }
        }

        val icon = ImageView(this).apply {
            setImageResource(iconRes)
            setColorFilter(Color.parseColor("#E5E7EB"))
            layoutParams = LinearLayout.LayoutParams((22 * density).toInt(), (22 * density).toInt()).apply {
                marginEnd = (12 * density).toInt()
            }
        }
        row.addView(icon)

        val textCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val label = TextView(this).apply {
            textSize = 15f
            setTextColor(Color.parseColor("#F3F4F6"))
        }
        textCol.addView(label)
        row.addView(textCol)

        if (entry == DrawerMenuEntry.CARDS || entry == DrawerMenuEntry.HISTORY || entry == DrawerMenuEntry.STATS) {
            val indicator = View(this).apply {
                val dot = (6 * density).toInt()
                layoutParams = LinearLayout.LayoutParams(dot, dot)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor("#3B82F6"))
                }
                visibility = View.INVISIBLE
            }
            row.addView(indicator)
            drawerRowIndicators[entry] = indicator
        }

        drawerRowViews[entry] = row
        drawerRowIcons[entry] = icon
        drawerRowLabels[entry] = label
        return row
    }

    private fun onDrawerEntrySelected(entry: DrawerMenuEntry) {
        val action = drawerState.select(entry)
        applyDrawerUiState(animate = true)
        when (action) {
            DrawerAction.SHOW_CARDS -> applyDestinationUiState()
            DrawerAction.SHOW_HISTORY -> applyDestinationUiState()
            DrawerAction.SHOW_STATS -> applyDestinationUiState()
            DrawerAction.OPEN_SETTINGS -> openSettings()
            DrawerAction.SIMULATE_EVENT -> {
                applyDestinationUiState()
                simulateEventFromDrawer()
            }
        }
    }

    private fun simulateEventFromDrawer() {
        val event = demoEventGenerator.nextEvent()
        if (store.demoModeEnabled) {
            demoSession.addEvent(event)
            DemoNotifier.vibrate(this, event.risk)
        } else {
            liveSimulatedEvents.add(0, event)
        }
        pushStateToWebView()
        Toast.makeText(
            this,
            lctx().getString(R.string.toast_simulated_event, event.id),
            Toast.LENGTH_SHORT
        ).show()
    }

    private fun applyDrawerUiState(animate: Boolean) {
        refreshDrawerSelectionStyles()
        val width = drawerPanel.layoutParams.width.toFloat().takeIf { it > 0f } ?: (260f * resources.displayMetrics.density)
        if (drawerState.isDrawerOpen) {
            drawerBackdrop.visibility = View.VISIBLE
            drawerPanel.visibility = View.VISIBLE
            if (animate) {
                drawerBackdrop.animate().alpha(1f).setDuration(180L).start()
                drawerPanel.animate().translationX(0f).setDuration(200L).start()
            } else {
                drawerBackdrop.alpha = 1f
                drawerPanel.translationX = 0f
            }
        } else {
            if (animate) {
                drawerBackdrop.animate().alpha(0f).setDuration(160L).withEndAction {
                    if (!drawerState.isDrawerOpen) drawerBackdrop.visibility = View.GONE
                }.start()
                drawerPanel.animate().translationX(-width).setDuration(180L).withEndAction {
                    if (!drawerState.isDrawerOpen) drawerPanel.visibility = View.GONE
                }.start()
            } else {
                drawerBackdrop.alpha = 0f
                drawerBackdrop.visibility = View.GONE
                drawerPanel.translationX = -width
                drawerPanel.visibility = View.GONE
            }
        }
    }

    private fun refreshDrawerSelectionStyles() {
        val density = resources.displayMetrics.density
        val activeColor = Color.parseColor("#60A5FA")
        val inactiveText = Color.parseColor("#F3F4F6")
        val inactiveIcon = Color.parseColor("#D1D5DB")
        for (entry in DrawerMenuEntry.orderedEntries) {
            val isSelected = when (entry) {
                DrawerMenuEntry.CARDS -> drawerState.selectedDestination == DrawerDestination.CARDS
                DrawerMenuEntry.HISTORY -> drawerState.selectedDestination == DrawerDestination.HISTORY
                DrawerMenuEntry.STATS -> drawerState.selectedDestination == DrawerDestination.STATS
                else -> false
            }
            drawerRowViews[entry]?.background = if (isSelected) {
                GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 10f * density
                    setColor(Color.argb(36, 59, 130, 246))
                }
            } else {
                null
            }
            drawerRowLabels[entry]?.apply {
                setTextColor(if (isSelected) activeColor else inactiveText)
                typeface = if (isSelected) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
            drawerRowIcons[entry]?.setColorFilter(if (isSelected) activeColor else inactiveIcon)
            drawerRowIndicators[entry]?.visibility = if (isSelected) View.VISIBLE else View.INVISIBLE
        }
    }

    private fun refreshDrawerLabels() {
        val ctx = lctx()
        hamburgerButton.contentDescription = ctx.getString(R.string.action_menu)
        drawerBackdrop.contentDescription = ctx.getString(R.string.action_close_menu)
        clearHistoryButton.text = ctx.getString(R.string.action_clear)

        val isDemo = store.demoModeEnabled
        drawerHeaderTitle.text = if (isDemo) "Demo" else ctx.getString(R.string.app_name)
        drawerHeaderTitle.setTextColor(if (isDemo) Color.parseColor("#F59E0B") else Color.WHITE)
        drawerHeaderSubtitle.text = ctx.getString(if (isDemo) R.string.drawer_subtitle_demo else R.string.drawer_subtitle_live)
        drawerHeaderSubtitle.setTextColor(if (isDemo) Color.parseColor("#FBBF24") else Color.parseColor("#9CA3AF"))

        drawerRowLabels[DrawerMenuEntry.CARDS]?.text = ctx.getString(R.string.nav_cards)
        drawerRowLabels[DrawerMenuEntry.HISTORY]?.text = ctx.getString(R.string.nav_history)
        drawerRowLabels[DrawerMenuEntry.STATS]?.text = ctx.getString(R.string.nav_stats)
        drawerRowLabels[DrawerMenuEntry.SETTINGS]?.text = ctx.getString(R.string.nav_settings)
        drawerRowLabels[DrawerMenuEntry.SIMULATE_EVENT]?.text = ctx.getString(R.string.drawer_simulate_event)

        drawerExitDemoDivider.visibility = if (isDemo) View.VISIBLE else View.GONE
        drawerExitDemoRow.visibility = if (isDemo) View.VISIBLE else View.GONE
        drawerExitDemoRow.findViewWithTag<TextView>("drawer_exit_label")?.text = ctx.getString(R.string.drawer_exit_demo)

        refreshDrawerSelectionStyles()
    }

    private fun applyDestinationUiState(reloadStatsIfNeeded: Boolean = true) {
        val ctx = lctx()
        val isHistory = drawerState.selectedDestination == DrawerDestination.HISTORY
        val isStats = drawerState.selectedDestination == DrawerDestination.STATS
        webView.visibility = if (isHistory || isStats) View.GONE else View.VISIBLE
        historyContainer.visibility = if (isHistory) View.VISIBLE else View.GONE
        if (::statsView.isInitialized) {
            statsView.visibility = if (isStats) View.VISIBLE else View.GONE
        }
        topBarTitle.text = when {
            isHistory -> ctx.getString(if (store.demoModeEnabled) R.string.nav_title_history_demo else R.string.nav_title_history)
            isStats -> ctx.getString(if (store.demoModeEnabled) R.string.nav_title_stats_demo else R.string.nav_title_stats)
            else -> ctx.getString(R.string.app_name)
        }
        if (isHistory) {
            if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
                expandedCardView.clearAndHide()
            }
            renderDecisionHistory()
        } else {
            clearHistoryButton.visibility = View.GONE
        }
        if (isStats) {
            if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
                expandedCardView.clearAndHide()
            }
            if (reloadStatsIfNeeded) {
                loadStats(statsViewState.selectedRange)
            } else {
                renderStatsState()
            }
        }
        refreshDrawerSelectionStyles()
    }

    private fun renderStatsState() {
        if (!::statsView.isInitialized) return
        statsView.render(
            state = statsViewState.uiState,
            palette = currentPalette(),
            isDark = currentIsDark(),
            language = store.appLanguage
        )
    }

    private fun loadStats(range: StatsRange) {
        val tzOffset = StatsResponse.deviceTzOffsetMinutes()
        if (store.demoModeEnabled) {
            statsViewState.onDemoOffline(range = range, tzOffsetMinutes = tzOffset)
            renderStatsState()
            return
        }
        val profile = store.getActiveProfile()
        if (profile == null) {
            statsViewState.onUnpaired(range)
            renderStatsState()
            return
        }
        val epoch = statsViewState.beginLoading(range)
        renderStatsState()
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    sessionRouter.activeGateClient().getStats(
                        endpointRaw = profile.endpoint,
                        range = range,
                        tzOffsetMinutes = tzOffset
                    )
                }
            }
            result.onSuccess { response ->
                if (statsViewState.onSuccess(epoch, range, response)) {
                    renderStatsState()
                }
            }.onFailure { err ->
                val message = err.message?.takeIf { it.isNotBlank() } ?: err.javaClass.simpleName
                if (statsViewState.onError(epoch, range, message)) {
                    renderStatsState()
                }
            }
        }
    }

    private fun currentHistoryItems(): List<SignedDecisionRequest> =
        if (store.demoModeEnabled) demoSession.recordedDecisions.reversed() else liveDecisionHistory.toList()

    private fun clearDecisionHistory() {
        val ctx = lctx()
        if (store.demoModeEnabled) {
            demoSession.clearHistory()
            Toast.makeText(this, ctx.getString(R.string.history_cleared_demo), Toast.LENGTH_SHORT).show()
        } else {
            liveDecisionHistory.clear()
            Toast.makeText(this, ctx.getString(R.string.history_cleared_live), Toast.LENGTH_SHORT).show()
        }
        renderDecisionHistory()
    }

    private fun renderDecisionHistory() {
        val ctx = lctx()
        val density = resources.displayMetrics.density
        val items = currentHistoryItems()
        clearHistoryButton.visibility = if (items.isNotEmpty()) View.VISIBLE else View.GONE
        historyList.removeAllViews()

        if (items.isEmpty()) {
            val emptyBox = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding((24 * density).toInt(), (48 * density).toInt(), (24 * density).toInt(), (48 * density).toInt())
                addView(TextView(this@MainActivity).apply {
                    text = ctx.getString(R.string.history_empty_title)
                    textSize = 18f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.WHITE)
                    gravity = Gravity.CENTER
                })
                addView(TextView(this@MainActivity).apply {
                    text = ctx.getString(R.string.history_empty_desc)
                    textSize = 13f
                    setTextColor(Color.parseColor("#9CA3AF"))
                    gravity = Gravity.CENTER
                    setPadding(0, (8 * density).toInt(), 0, 0)
                })
            }
            historyList.addView(emptyBox)
            return
        }

        historyList.addView(TextView(this).apply {
            text = ctx.getString(if (store.demoModeEnabled) R.string.history_section_demo else R.string.history_section_live)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (store.demoModeEnabled) Color.parseColor("#F59E0B") else Color.parseColor("#9CA3AF"))
            setPadding((4 * density).toInt(), 0, 0, (10 * density).toInt())
        })

        for (item in items) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                val p = (14 * density).toInt()
                setPadding(p, p, p, p)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 12f * density
                    setColor(Color.parseColor("#161922"))
                    setStroke((1 * density).toInt().coerceAtLeast(1), Color.parseColor("#2A3140"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = (10 * density).toInt()
                }
            }
            val topRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val isApprove = item.decision == DecisionKind.APPROVE
            topRow.addView(TextView(this).apply {
                text = ctx.getString(if (isApprove) R.string.history_approve else R.string.history_deny)
                textSize = 15f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(if (isApprove) "#22C55E" else "#EF4444"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            topRow.addView(TextView(this).apply {
                text = item.eventId
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(Color.parseColor("#9CA3AF"))
            })
            card.addView(topRow)

            val authLabel = ctx.getString(
                if (item.ownerPresenceVerified) R.string.history_auth_biometric else R.string.history_auth_direct
            )
            card.addView(TextView(this).apply {
                text = ctx.getString(R.string.history_auth_method, authLabel)
                textSize = 12f
                setTextColor(Color.parseColor("#D1D5DB"))
                setPadding(0, (6 * density).toInt(), 0, 0)
            })
            card.addView(TextView(this).apply {
                text = ctx.getString(R.string.history_time, item.signedAt)
                textSize = 12f
                setTextColor(Color.parseColor("#9CA3AF"))
                setPadding(0, (2 * density).toInt(), 0, 0)
            })
            card.addView(TextView(this).apply {
                text = ctx.getString(R.string.history_signature, item.signatureDerB64.take(48))
                textSize = 11f
                typeface = Typeface.MONOSPACE
                setTextColor(Color.parseColor("#F59E0B"))
                maxLines = 2
                ellipsize = android.text.TextUtils.TruncateAt.END
                setPadding(0, (4 * density).toInt(), 0, 0)
            })
            historyList.addView(card)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = false
            allowFileAccess = false
            allowContentAccess = false
        }
        webView.webChromeClient = WebChromeClient()
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                return handleWebViewNavigation(
                    url = request?.url?.toString(),
                    hasUserGesture = request?.hasGesture() == true
                )
            }

            @Suppress("OVERRIDE_DEPRECATION")
            override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean {
                // Fail closed: deprecated String overload lacks user-gesture verification.
                return handleWebViewNavigation(url = url, hasUserGesture = false)
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                currentWebViewUrl = url
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                currentWebViewUrl = url
                webViewReady = true
                if (WebViewOriginAllowlist.isAllowedUrl(url, activePairedOrigin())) {
                    webView.evaluateJavascript(SentinelBridge.webkitBridgeShimJavaScript(), null)
                    pushStateToWebView()
                }
            }
        }
        webView.addJavascriptInterface(bridge.jsInterface, SentinelBridge.JS_OBJECT_NAME)
    }

    private fun handleWebViewNavigation(url: String?, hasUserGesture: Boolean): Boolean {
        return when (
            val decision = WebViewOriginAllowlist.decideNavigation(
                url = url,
                allowedPairedOrigin = activePairedOrigin(),
                hasUserGesture = hasUserGesture
            )
        ) {
            is WebViewNavigationDecision.OpenExternalGitHub -> {
                openExternalGitHubUrl(decision.canonicalUrl)
                true
            }
            WebViewNavigationDecision.AllowInWebView -> false
            WebViewNavigationDecision.Block -> true
        }
    }

    private fun openExternalGitHubUrl(rawUrl: String): Boolean {
        val intent = GitHubTargetLink.buildExternalBrowserIntent(rawUrl) ?: return false
        return try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun openExternalMarkdownUrl(rawUrl: String): Boolean {
        val intent = SafeMarkdownRenderer.buildExternalBrowserIntent(rawUrl) ?: return false
        return try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun refreshMode() {
        catchUpJob?.cancel()
        catchUpJob = null
        restRefreshGeneration += 1L
        resyncJob?.cancel()
        resyncJob = null
        disconnectEventFeed()
        if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
            expandedCardView.clearAndHide()
        }
        webViewReady = false
        currentWebViewUrl = WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL

        refreshDrawerLabels()
        applyDestinationUiState()
        if (store.demoModeEnabled) {
            liveFeedState.resetFor(null)
            liveSimulatedEvents.clear()
            if (demoSession.pendingEvents.isEmpty()) {
                demoSession.reset()
            }
            activeProfileKeyPresent = false
            demoBanner.visibility = View.VISIBLE
            keyLostBanner.visibility = View.GONE
            repairContainer.visibility = View.GONE
            updateConnectionIndicator()
            webView.loadUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL)
            startDemoGenerator()
            return
        }

        stopDemoGeneratorAndClear()
        demoBanner.visibility = View.GONE
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            liveFeedState.resetFor(null)
            activeProfileKeyPresent = false
            keyLostBanner.visibility = View.GONE
            if (profile != null) {
                repairEndpointLabel.text = profile.endpoint
                repairContainer.visibility = View.VISIBLE
            } else {
                repairContainer.visibility = View.GONE
            }
            updateConnectionIndicator()
            webView.loadUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL)
            return
        }
        repairContainer.visibility = View.GONE

        newCardTracker.reset()
        initialCatchUpFailed = false
        isSessionAuthBlocked = false
        wsConnected = false
        val sessionEpoch = liveFeedState.resetFor(
            endpoint = profile.endpoint,
            initialInstanceId = profile.lastInstanceId,
            initialSyncEpoch = profile.syncEpoch,
            initialLastSeenSeq = profile.lastSeenSeq
        )
        val existingKey = keyStoreForProfile(profile).peekExistingKeyInfo()
        val keyMissing = existingKey == null || existingKey.keyId != profile.keyId
        activeProfileKeyPresent = !keyMissing
        keyLostBanner.visibility = if (keyMissing) View.VISIBLE else View.GONE
        webView.loadUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL)
        if (keyMissing) {
            updateConnectionIndicator()
            return
        }
        updateConnectionIndicator()

        // Load card UI shell and start WebSocket + catch-up REST sync.
        startLiveFeed(profile, sessionEpoch)
        startNetworkMonitorIfNeeded()
    }

    private fun startLiveFeed(profile: EndpointProfile, sessionEpoch: Long) {
        if (store.demoModeEnabled || isFeedAuthBlocked()) return
        val activeFeed = sessionRouter.activeFeedTransport()

        // B5-F1: Under ?protocol=sync, the WebSocket Hello handshake is the single authoritative
        // source of truth for snapshots and replays. Do not launch a competing REST catch-up job
        // that could overwrite sync state out of order.
        catchUpJob?.cancel()
        catchUpJob = null

        activeTransportEndpoint = profile.endpoint.trim()
        if (cachedAutopilotStatusEndpoint != activeTransportEndpoint) {
            cachedAutopilotStatus = null
            cachedAutopilotStatusEndpoint = activeTransportEndpoint
            cachedAutopilotFetchedAtMs = 0L
        }
        refreshAutopilotStatusSilently(profile)
        wsConnected = false
        wsConnecting = true
        wsHasConnectedInSession = false
        wsReconnectExhausted = false
        wsLastError = null
        updateConnectionIndicator()

        val shouldForceInitialSnapshot = liveFeedState.needsColdStartSnapshot && liveFeedState.currentEvents.isEmpty()
        eventSocket = EventFeedSocket(
            feedTransport = activeFeed,
            baseUrl = profile.endpoint,
            initialCursor = profile.lastCursor,
            initialForceSnapshot = shouldForceInitialSnapshot,
            helloProvider = { liveFeedState.syncCursorSnapshot.toHelloMessage() },
            locale = store.appLanguage.wireValue,
            onSyncMessage = { message, generation ->
                runOnUiThread { handleSyncMessage(message, generation, profile.endpoint, sessionEpoch) }
            },
            onEvent = { evt ->
                runOnUiThread { mergeEvents(listOf(evt), profile.endpoint, sessionEpoch) }
            },
            onResyncRequested = { _, generation ->
                eventSocket?.requestResync(forceSnapshot = true, expectedGeneration = generation)
            },
            onStateChange = { connected ->
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        if (connected) {
                            if (initialCatchUpFailed) {
                                newCardTracker.markSeededIfUnseeded()
                            }
                            wsConnected = true
                            wsConnecting = false
                            val wasAlreadyConnectedOnce = wsHasConnectedInSession
                            wsHasConnectedInSession = true
                            wsReconnectExhausted = false
                            wsLastConnectedAtMillis = System.currentTimeMillis()
                            wsLastError = null
                            if (wasAlreadyConnectedOnce) {
                                refreshAutopilotStatusSilently(profile)
                            }
                        } else {
                            wsConnected = false
                            wsConnecting = !wsReconnectExhausted
                        }
                        updateConnectionIndicator()
                    }
                }
            },
            onTransportError = { err ->
                Log.w("SentinelWS", "Event feed transport error", err)
            },
            onDisconnectDetail = { detail ->
                Log.w("SentinelWS", "Event feed disconnected: $detail")
                val brief = detail.take(64)
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        wsLastError = brief.ifBlank { null }
                        updateConnectionIndicator()
                    }
                }
            },
            onReconnectExhausted = {
                Log.w("SentinelWS", "Event feed reconnect attempts exhausted; continuing low-frequency retry")
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        wsConnected = false
                        wsConnecting = false
                        wsReconnectExhausted = true
                        updateConnectionIndicator()
                    }
                }
            },
            onAuthFailure = {
                Log.w("SentinelWS", "Event feed authentication rejected (HTTP 401); stopping retries")
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        isSessionAuthBlocked = true
                        wsConnected = false
                        wsConnecting = false
                        wsReconnectExhausted = true
                        stopNetworkMonitor()
                        updateConnectionIndicator()
                    }
                }
            },
            onPairingRejected = { _, detail ->
                Log.w("SentinelWS", "Event feed pairing rejected: $detail")
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        // Invalidate the live-feed epoch FIRST so any in-flight catch-up or
                        // snapshot callback captured under `sessionEpoch` cannot overwrite UI.
                        liveFeedState.resetFor(null)
                        restRefreshGeneration += 1L
                        resyncJob?.cancel()
                        catchUpJob?.cancel()
                        eventSocket?.disconnect()
                        eventSocket = null
                        applyPairingRejectedState(profile.endpoint, detail)
                        keyLostBanner.text = "配對已失效（HTTP 403），請點擊「重新配對」。"
                        keyLostBanner.visibility = View.VISIBLE
                        repairEndpointLabel.text = profile.endpoint
                        repairContainer.visibility = View.VISIBLE
                    }
                }
            },
            onProtocolWarning = { warning ->
                Log.w("SentinelWS", "Event feed warning: $warning")
            }
        ).also { it.connect() }
    }

    private fun handleSyncMessage(
        message: ServerSyncMessage,
        generation: Long,
        endpoint: String,
        sessionEpoch: Long
    ) {
        val activeProfile = store.getActiveProfile()
        if (store.demoModeEnabled || activeProfile?.endpoint != endpoint) {
            return
        }
        // B11-F3: Fence WS ingress by active socket generation BEFORE mutating LiveFeedState so
        // queued frames from a superseded generation cannot overwrite newer state or bypass checks.
        val socket = eventSocket
        if (socket == null || !socket.isCurrentGeneration(generation)) {
            return
        }
        val previousPendingIds = if (message is ServerSyncMessage.Snapshot) {
            liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
        } else {
            emptySet()
        }
        when (
            val outcome = liveFeedState.applySyncMessage(
                endpoint = endpoint,
                epoch = sessionEpoch,
                isDemoMode = store.demoModeEnabled,
                message = message
            )
        ) {
            is SyncTransitionOutcome.Applied -> {
                outcome.warning?.let { Log.w("SentinelWS", it) }
                // Persist-before-Ack: commit cursor to ProfileStore before acknowledging to server.
                outcome.persistCursor?.let { cursor ->
                    store.setSyncState(endpoint, cursor.epoch, cursor.lastSeenSeq)
                }
                outcome.ackSeq?.let { seq ->
                    socket.sendAck(seq, expectedGeneration = generation)
                }
                if (outcome.deckReplaced && message is ServerSyncMessage.Snapshot) {
                    // B11-F2 + B11-F1: Clear forced-snapshot intent and sync resync backoff ONLY
                    // after authoritative Main-thread LiveFeedState commit.
                    socket.confirmSnapshotReceived(expectedGeneration = generation)
                    val reconciledPendingIds = liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
                    ApprovalNotifier.removedEventIds(previousPendingIds, reconciledPendingIds).forEach { dismissedId ->
                        ApprovalNotifier.cancelNotification(this, dismissedId)
                    }
                    ApprovalNotifier.reconcileActiveNotifications(this, reconciledPendingIds)
                    initialCatchUpFailed = false
                    if (AppVisibility.isInForeground) {
                        newCardTracker.seedFromSnapshot(message.pending)
                        ApprovalNotifier.ensurePersistentDedup(this)
                        ApprovalNotifier.dedupTracker.claimDisplayed(
                            liveFeedState.currentEvents
                                .filter { it.status == EventStatus.PENDING }
                                .map { it.id }
                        )
                    } else {
                        val newPending = newCardTracker.reconcileWakeupSnapshot(message.pending)
                        handleNewlyArrivedLiveEvents(newPending)
                    }
                    pushStateToWebView()
                    ensureExpiryTicker()
                    tryOpenPendingNotificationEvent()
                } else if (message is ServerSyncMessage.Event) {
                    socket.recordSyncProgress(expectedGeneration = generation)
                    if (message.payload.status != EventStatus.PENDING || message.payload.isExpired()) {
                        ApprovalNotifier.cancelNotification(this, message.eventId)
                    }
                    val newPending = newCardTracker.onLiveEvents(listOf(message.payload))
                    handleNewlyArrivedLiveEvents(newPending)
                    pushStateToWebView()
                    ensureExpiryTicker()
                    tryOpenPendingNotificationEvent()
                } else {
                    socket.recordSyncProgress(expectedGeneration = generation)
                }
            }
            is SyncTransitionOutcome.RequestResync -> {
                Log.w("SentinelWS", outcome.reason)
                eventSocket?.requestResync(forceSnapshot = outcome.forceSnapshot, expectedGeneration = generation)
            }
            is SyncTransitionOutcome.Ignored, is SyncTransitionOutcome.Inactive -> Unit
        }
    }

    private fun mergeEvents(incoming: List<GateEvent>, endpoint: String, sessionEpoch: Long) {
        val activeEndpoint = store.getActiveProfile()?.endpoint
        if (store.demoModeEnabled || activeEndpoint != endpoint) {
            return
        }
        val accepted = liveFeedState.mergeIfActive(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = store.demoModeEnabled,
            incoming = incoming
        ) { cursor ->
            store.updateCursor(endpoint, cursor)
            eventSocket?.updateCursor(cursor)
        }
        if (accepted) {
            incoming.forEach { evt ->
                if (evt.status != EventStatus.PENDING || evt.isExpired()) {
                    ApprovalNotifier.cancelNotification(this, evt.id)
                }
            }
            val newPending = newCardTracker.onLiveEvents(incoming)
            handleNewlyArrivedLiveEvents(newPending)
            pushStateToWebView()
            ensureExpiryTicker()
            tryOpenPendingNotificationEvent()
        }
    }

    private fun handleNewlyArrivedLiveEvents(newPending: List<GateEvent>) {
        if (newPending.isEmpty()) return
        ApprovalNotifier.ensurePersistentDedup(this)
        if (AppVisibility.isInForeground) {
            ApprovalNotifier.dedupTracker.claimDisplayed(
                newPending.filter { it.status == EventStatus.PENDING }.map { it.id }
            )
            NewCardHaptics.pulseNewCard(this)
        } else {
            val profile = store.getActiveProfile()
            val activeEndpointTrimmed = profile?.endpoint?.trim()
            val cachedSnapshot = snapshotCachedAutopilotStatus()
            scope.launch {
                BackgroundWsNotificationPolicy.dispatchBackgroundNotifications(
                    newPending = newPending,
                    isForeground = false,
                    activeEndpoint = activeEndpointTrimmed,
                    cachedStatus = cachedSnapshot,
                    isStillBackground = {
                        !AppVisibility.isInForeground &&
                            !store.demoModeEnabled &&
                            store.getActiveProfile()?.endpoint?.trim() == activeEndpointTrimmed
                    },
                    fetchAutopilotStatus = {
                        if (
                            profile != null &&
                            profile.isPaired &&
                            !store.demoModeEnabled &&
                            store.getActiveProfile()?.endpoint?.trim() == activeEndpointTrimmed
                        ) {
                            fetchAndCacheAutopilotStatus(profile)
                        } else {
                            null
                        }
                    },
                    onNotify = { item ->
                        val posted = ApprovalNotifier.showWakeupNotification(
                            context = this@MainActivity,
                            eventId = item.eventId,
                            timeoutAfterMs = item.timeoutAfterMs,
                            finalTier = item.finalTier
                        )
                        if (!posted) {
                            Log.w("SentinelNotify", "Background WS local notification was not posted")
                        }
                    }
                )
            }
        }
    }

    private fun reconcileSnapshot(
        snapshot: List<GateEvent>,
        endpoint: String,
        sessionEpoch: Long,
        snapshotStartSeq: Long,
        latestCursor: Long? = null,
        instanceId: String? = null,
        syncEpoch: String? = null,
        syncSeq: Long? = null,
        expectedSyncEpochGeneration: Long? = null,
        isWakeupResync: Boolean = false
    ) {
        val activeProfile = store.getActiveProfile()
        if (store.demoModeEnabled || activeProfile?.endpoint != endpoint) {
            return
        }
        val previousPendingIds = liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
        val outcome = liveFeedState.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = store.demoModeEnabled,
            syncEpoch = syncEpoch,
            syncSeq = syncSeq,
            pending = snapshot,
            expectedSyncEpochGeneration = expectedSyncEpochGeneration,
            snapshotStartSeq = snapshotStartSeq,
            previousCursor = activeProfile.lastCursor,
            latestCursor = latestCursor,
            instanceId = instanceId,
            onCursorReset = { cursor ->
                store.setCursorAndInstanceId(endpoint, cursor, instanceId)
            },
            onCursorRegressed = { resetCursor ->
                Log.w("SentinelWS", "Cursor regression detected (new=$resetCursor); resetting WS cursor")
                eventSocket?.setCursor(resetCursor)
            }
        )
        if (outcome is SyncTransitionOutcome.Applied) {
            outcome.warning?.let { Log.w("SentinelWS", it) }
            outcome.persistCursor?.let { cursor ->
                store.setSyncState(endpoint, cursor.epoch, cursor.lastSeenSeq)
            }
            if (outcome.persistCursor?.epoch != null) {
                // B11-F3 single contract: an authoritative sync-header REST snapshot commits the
                // same snapshot state as WS Snapshot, so clear the active socket's forced
                // Hello(epoch: null, last_seen_seq: 0) intent to keep same-socket and recreated-socket
                // reconnects identical.
                eventSocket?.confirmSnapshotReceived()
            }
            val reconciledPendingIds = liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
            ApprovalNotifier.removedEventIds(previousPendingIds, reconciledPendingIds).forEach { dismissedId ->
                ApprovalNotifier.cancelNotification(this, dismissedId)
            }
            ApprovalNotifier.reconcileActiveNotifications(this, reconciledPendingIds)
            initialCatchUpFailed = false
            if (isWakeupResync || !AppVisibility.isInForeground) {
                val newPending = newCardTracker.reconcileWakeupSnapshot(snapshot)
                handleNewlyArrivedLiveEvents(newPending)
            } else {
                newCardTracker.seedFromSnapshot(snapshot)
                ApprovalNotifier.ensurePersistentDedup(this)
                ApprovalNotifier.dedupTracker.claimDisplayed(
                    liveFeedState.currentEvents
                        .filter { it.status == EventStatus.PENDING }
                        .map { it.id }
                )
            }
            pushStateToWebView()
            ensureExpiryTicker()
            tryOpenPendingNotificationEvent()
        }
    }

    private fun currentEvents(): List<GateEvent> =
        if (store.demoModeEnabled) demoSession.pendingEvents else (liveSimulatedEvents + liveFeedState.currentEvents)

    private fun currentDisplayEvents(): List<GateEvent> =
        if (store.demoModeEnabled) demoSession.pendingEvents else (liveSimulatedEvents + liveFeedState.displayEvents)

    private fun pruneExpiredEventsIfNeeded(): Boolean {
        if (store.demoModeEnabled) return false
        val pruned = liveFeedState.pruneExpired()
        val evictedRetained = liveFeedState.pruneRetainedExpired()
        if (pruned.isNotEmpty() || evictedRetained > 0) {
            pruned.forEach { expired ->
                ApprovalNotifier.cancelNotification(this, expired.id)
                if (::expandedCardView.isInitialized) {
                    expandedCardView.markActiveEventExpiredIfMatches(expired.id)
                }
            }
            pushStateToWebView()
            return true
        }
        return false
    }

    private fun ensureExpiryTicker() {
        val hasTrackedEvents = liveFeedState.currentEvents.isNotEmpty() || liveFeedState.retainedExpiredEvents.isNotEmpty()
        if (store.demoModeEnabled || !hasTrackedEvents) {
            expiryTickerJob?.cancel()
            expiryTickerJob = null
            return
        }
        if (expiryTickerJob?.isActive == true) return
        expiryTickerJob = scope.launch {
            while (
                isActive &&
                !store.demoModeEnabled &&
                (liveFeedState.currentEvents.isNotEmpty() || liveFeedState.retainedExpiredEvents.isNotEmpty())
            ) {
                delay(1000L)
                pruneExpiredEventsIfNeeded()
            }
            expiryTickerJob = null
        }
    }

    private fun isLocalSimulatedEvent(event: GateEvent): Boolean =
        !store.demoModeEnabled && event.isLocalSimulated

    private fun discardExpiredLocally(
        eventId: String,
        fallbackEvent: GateEvent? = null,
        showToast: Boolean = true,
        refreshHistory: Boolean = false
    ) {
        val target = DrawerNavigationState.discardExpiredEvent(
            eventId = eventId,
            isDemoMode = store.demoModeEnabled,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = fallbackEvent
        )
        if (target == ExpiredDiscardTarget.LIVE) {
            ApprovalNotifier.cancelNotification(this, eventId)
        }
        if (refreshHistory) {
            renderDecisionHistory()
        }
        if (::expandedCardView.isInitialized) {
            expandedCardView.markActiveEventExpiredIfMatches(eventId)
        }
        pushStateToWebView()
        ensureExpiryTicker()
        if (showToast) {
            Toast.makeText(this, lctx().getString(R.string.detail_expired_banner), Toast.LENGTH_SHORT).show()
        }
    }

    private fun pushStateToWebView() {
        if (!webViewReady) return
        webView.evaluateJavascript(SentinelBridge.setLocaleJavaScript(store.appLanguage), null)
        webView.evaluateJavascript(
            SentinelBridge.applyColorPaletteJavaScript(
                theme = store.appTheme,
                appearance = store.appearanceMode,
                isDark = currentIsDark()
            ),
            null
        )
        webView.evaluateJavascript(SentinelBridge.applyThemeJavaScript(store.themeId), null)
        webView.evaluateJavascript(SentinelBridge.setSwipeConfigJavaScript(store.swapSwipeDirection), null)
        webView.evaluateJavascript(SentinelBridge.setEventsJavaScript(currentDisplayEvents()), null)
    }

    private fun currentActiveKeyInfo() =
        if (store.demoModeEnabled) {
            null
        } else {
            store.getActiveProfile()?.let { keyStoreForProfile(it).peekExistingKeyInfo() }
        }

    private fun refreshOpenSettingsDialog() {
        settingsDialogHandle?.updateProfileState(
            unpairCoordinator.buildState(
                profiles = store.listProfiles(),
                activeEndpoint = store.activeEndpoint,
                keyInfo = currentActiveKeyInfo()
            )
        )
    }

    private fun openSettings() {
        settingsDialogHandle = SettingsDialog.show(
            context = this,
            store = store,
            keyInfo = currentActiveKeyInfo(),
            listener = this,
            initialUnpairingEndpoints = unpairCoordinator.inFlightEndpoints,
            initialUnpairErrors = unpairCoordinator.errorsByEndpoint,
            initialAutopilotState = AutopilotUiState(isLoading = !store.demoModeEnabled && store.getActiveProfile()?.isPaired == true),
            initialTierOverridesState = TierOverridesUiState(isLoading = !store.demoModeEnabled && store.getActiveProfile()?.isPaired == true),
            onDismiss = { dismissed ->
                if (settingsDialogHandle === dismissed) {
                    settingsDialogHandle = null
                }
            }
        )
        if (!store.demoModeEnabled && store.getActiveProfile()?.isPaired == true) {
            onRefreshAutopilot()
            onRefreshTierOverrides()
        }
    }

    private fun snapshotCachedAutopilotStatus(): CachedAutopilotSnapshot =
        CachedAutopilotSnapshot(
            endpoint = cachedAutopilotStatusEndpoint,
            status = cachedAutopilotStatus,
            fetchedAtEpochMs = cachedAutopilotFetchedAtMs
        )

    private fun updateCachedAutopilotStatusIfConsistent(
        endpointTrimmed: String,
        status: AutopilotStatusResponse
    ): Boolean {
        if (store.demoModeEnabled) return false
        val activeEndpoint = store.getActiveProfile()?.endpoint?.trim()
        if (activeEndpoint != endpointTrimmed) return false
        cachedAutopilotStatus = status
        cachedAutopilotStatusEndpoint = endpointTrimmed
        cachedAutopilotFetchedAtMs = System.currentTimeMillis()
        return true
    }

    private suspend fun fetchAndCacheAutopilotStatus(profile: EndpointProfile): AutopilotStatusResponse? {
        if (store.demoModeEnabled || !profile.isPaired) return null
        val endpointTrimmed = profile.endpoint.trim()
        if (endpointTrimmed.isEmpty()) return null
        val existing = autopilotFetchInFlight
        val deferred = if (existing != null && existing.first == endpointTrimmed && existing.second.isActive) {
            existing.second
        } else {
            scope.async(Dispatchers.IO) {
                runCatching { sessionRouter.activeGateClient().getAutopilotStatus(endpointTrimmed) }.getOrNull()
            }.also { created ->
                autopilotFetchInFlight = endpointTrimmed to created
            }
        }
        val status = try {
            deferred.await()
        } finally {
            if (autopilotFetchInFlight?.second === deferred) {
                autopilotFetchInFlight = null
            }
        }
        if (status != null && updateCachedAutopilotStatusIfConsistent(endpointTrimmed, status)) {
            settingsDialogHandle?.updateAutopilotState(
                AutopilotUiState(status = status, isLoading = false, isUpdating = false)
            )
            return status
        }
        return null
    }

    private fun refreshAutopilotStatusSilently(profile: EndpointProfile) {
        if (store.demoModeEnabled || !profile.isPaired) return
        val endpointTrimmed = profile.endpoint.trim()
        if (endpointTrimmed.isEmpty()) return
        scope.launch {
            fetchAndCacheAutopilotStatus(profile)
        }
    }

    override fun onRefreshAutopilot() {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            settingsDialogHandle?.updateAutopilotState(
                AutopilotUiState(errorMessage = "Pair an endpoint first to inspect Autopilot status.")
            )
            return
        }
        val prev = settingsDialogHandle?.autopilotState ?: AutopilotUiState()
        settingsDialogHandle?.updateAutopilotState(prev.copy(isLoading = true, errorMessage = null, errorClass = null))
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { sessionRouter.activeGateClient().getAutopilotStatus(profile.endpoint) }
            }
            result.onSuccess { status ->
                if (updateCachedAutopilotStatusIfConsistent(profile.endpoint.trim(), status)) {
                    settingsDialogHandle?.updateAutopilotState(
                        AutopilotUiState(status = status, isLoading = false, isUpdating = false)
                    )
                }
            }.onFailure { err ->
                settingsDialogHandle?.updateAutopilotState(
                    prev.copy(
                        isLoading = false,
                        isUpdating = false,
                        errorMessage = "Failed to load Autopilot status: ${err.message}",
                        errorClass = com.ttmuse.sentinel.ui.AutopilotErrorClass.fromThrowable(err)
                    )
                )
            }
        }
    }

    override fun onToggleAutopilot(targetMode: AutopilotMode) {
        if (store.demoModeEnabled || autopilotToggleInFlight) return
        if (targetMode == AutopilotMode.ORANGE) {
            settingsDialogHandle?.updateAutopilotState(
                (settingsDialogHandle?.autopilotState ?: AutopilotUiState())
                    .copy(errorMessage = "Orange mode is locked off (MVP lock).")
            )
            return
        }
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired || profile.rpId == null || profile.deviceId == null || profile.keyId == null) {
            settingsDialogHandle?.updateAutopilotState(
                AutopilotUiState(errorMessage = "Pair an endpoint first to change Autopilot mode.")
            )
            return
        }
        val prev = settingsDialogHandle?.autopilotState ?: AutopilotUiState()
        autopilotToggleInFlight = true
        settingsDialogHandle?.updateAutopilotState(prev.copy(isUpdating = true, errorMessage = null))
        scope.launch {
            try {
                val auth = biometricGate.authorizeAutopilot(targetMode.displayLabel)
                if (auth !is BiometricGateResult.Allowed || !auth.verified) {
                    val msg = when {
                        auth is BiometricGateResult.Denied -> auth.reason
                        else -> "Biometric verification required to switch Autopilot."
                    }
                    settingsDialogHandle?.updateAutopilotState(
                        prev.copy(isUpdating = false, errorMessage = msg)
                    )
                    return@launch
                }
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        val changeId = UUID.randomUUID().toString().lowercase()
                        val signedAt = CanonicalPayloads.formatRfc3339UtcSeconds()
                        val preimage = CanonicalPayloads.buildAutopilotPreimage(
                            rpId = profile.rpId,
                            deviceId = profile.deviceId,
                            keyId = profile.keyId,
                            changeId = changeId,
                            mode = targetMode,
                            signedAt = signedAt
                        )
                        val sigB64 = Base64.getEncoder().encodeToString(keyStoreForProfile(profile).sign(preimage))
                        val req = SignedAutopilotToggleRequest(
                            rpId = profile.rpId,
                            deviceId = profile.deviceId,
                            keyId = profile.keyId,
                            changeId = changeId,
                            mode = targetMode,
                            signedAt = signedAt,
                            signatureDerB64 = sigB64,
                            ownerPresenceVerified = auth.verified
                        )
                        val activeGate = sessionRouter.activeGateClient()
                        activeGate.setAutopilotMode(profile.endpoint, req)
                        activeGate.getAutopilotStatus(profile.endpoint)
                    }
                }
                result.onSuccess { refreshed ->
                    if (updateCachedAutopilotStatusIfConsistent(profile.endpoint.trim(), refreshed)) {
                        settingsDialogHandle?.updateAutopilotState(
                            AutopilotUiState(status = refreshed, isLoading = false, isUpdating = false)
                        )
                    }
                }.onFailure { err ->
                    settingsDialogHandle?.updateAutopilotState(
                        prev.copy(
                            isLoading = false,
                            isUpdating = false,
                            errorMessage = "Autopilot switch failed: ${err.message}"
                        )
                    )
                }
            } finally {
                autopilotToggleInFlight = false
            }
        }
    }

    override fun onSetIgnoreGreenNotifications(enabled: Boolean) {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            settingsDialogHandle?.updateAutopilotState(
                AutopilotUiState(errorMessage = "Pair an endpoint first to update Green notification preferences.")
            )
            return
        }
        val prev = settingsDialogHandle?.autopilotState ?: AutopilotUiState()
        settingsDialogHandle?.updateAutopilotState(prev.copy(isUpdating = true, errorMessage = null))
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    sessionRouter.activeGateClient().updateAutopilotPreferences(
                        endpointRaw = profile.endpoint,
                        request = UpdateAutopilotPreferencesRequest(ignoreGreenNotifications = enabled)
                    )
                }
            }
            result.onSuccess { updated ->
                if (updateCachedAutopilotStatusIfConsistent(profile.endpoint.trim(), updated)) {
                    settingsDialogHandle?.updateAutopilotState(
                        AutopilotUiState(status = updated, isLoading = false, isUpdating = false)
                    )
                }
            }.onFailure { err ->
                settingsDialogHandle?.updateAutopilotState(
                    prev.copy(
                        isLoading = false,
                        isUpdating = false,
                        errorMessage = "Failed to update Green notification setting: ${err.message}"
                    )
                )
            }
        }
    }

    override fun onRefreshTierOverrides() {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            settingsDialogHandle?.updateTierOverridesState(
                TierOverridesUiState(errorMessage = "Pair an endpoint first to manage action tier overrides.")
            )
            return
        }
        val prev = settingsDialogHandle?.tierOverridesState ?: TierOverridesUiState()
        settingsDialogHandle?.updateTierOverridesState(prev.copy(isLoading = true, errorMessage = null))
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { sessionRouter.activeGateClient().getTierOverrides(profile.endpoint) }
            }
            result.onSuccess { resp ->
                settingsDialogHandle?.updateTierOverridesState(
                    TierOverridesUiState(response = resp, isLoading = false, updatingCategory = null)
                )
            }.onFailure { err ->
                settingsDialogHandle?.updateTierOverridesState(
                    prev.copy(
                        isLoading = false,
                        updatingCategory = null,
                        errorMessage = "Failed to load tier overrides: ${err.message}"
                    )
                )
            }
        }
    }

    override fun onUpdateTierOverride(
        category: String,
        targetTier: TierOverrideLevel,
        resetToDefault: Boolean
    ) {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired || profile.rpId == null || profile.deviceId == null || profile.keyId == null) {
            settingsDialogHandle?.updateTierOverridesState(
                TierOverridesUiState(errorMessage = "Pair an endpoint first to update action tier overrides.")
            )
            return
        }
        val prev = settingsDialogHandle?.tierOverridesState ?: TierOverridesUiState()
        if (prev.updatingCategory != null) return
        val currentTier = prev.currentTierFor(category) ?: targetTier
        settingsDialogHandle?.updateTierOverridesState(
            prev.copy(updatingCategory = category, errorMessage = null)
        )
        scope.launch {
            val coordinator = com.ttmuse.sentinel.auth.TierOverrideMutationCoordinator(
                biometricGate = biometricGate
            )
            val result = runCatching {
                val changeId = UUID.randomUUID().toString().lowercase()
                val signedAt = CanonicalPayloads.formatRfc3339UtcSeconds()
                withContext(Dispatchers.IO) {
                    coordinator.submit(
                        gateClient = sessionRouter.activeGateClient(),
                        endpointRaw = profile.endpoint,
                        rpId = profile.rpId,
                        deviceId = profile.deviceId,
                        keyId = profile.keyId,
                        category = category,
                        currentTier = currentTier,
                        targetTier = targetTier,
                        resetToDefault = resetToDefault,
                        changeId = changeId,
                        signedAt = signedAt,
                        signPreimage = { preimage ->
                            Base64.getEncoder().encodeToString(keyStoreForProfile(profile).sign(preimage))
                        }
                    )
                }
            }
            result.onSuccess { updated ->
                settingsDialogHandle?.updateTierOverridesState(
                    TierOverridesUiState(response = updated, isLoading = false, updatingCategory = null)
                )
            }.onFailure { err ->
                settingsDialogHandle?.updateTierOverridesState(
                    prev.copy(
                        updatingCategory = null,
                        errorMessage = "Tier override update failed: ${err.message}"
                    )
                )
            }
        }
    }

    // MARK: - SentinelBridgeDelegate

    override fun onSignDecision(request: SignDecisionBridgeRequest) {
        runOnUiThread {
            val event = currentEvents().firstOrNull { it.id == request.eventId } ?: run {
                pushStateToWebView()
                return@runOnUiThread
            }
            // Expired / retired cards are void and inert: discard locally with zero network effect (#220, #304).
            if (ExpiryPolicy.checkAuthoritativePending(
                    eventId = event.id,
                    pendingEvents = currentEvents(),
                    isKnownExpired = !store.demoModeEnabled && !isLocalSimulatedEvent(event) && liveFeedState.isKnownExpired(event.id)
                ) == ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
            ) {
                discardExpiredLocally(event.id, fallbackEvent = event)
                return@runOnUiThread
            }
            // Red-card rule: credential-hit cards cannot be swipe-approved from the deck.
            if (request.decision == DecisionKind.APPROVE && event.risk == RiskLevel.RED) {
                pushStateToWebView()
                Toast.makeText(this, lctx().getString(R.string.toast_red_card_locked), Toast.LENGTH_SHORT).show()
                return@runOnUiThread
            }
            handleDecision(event, request.decision)
        }
    }

    override fun onOpenEvent(request: OpenEventBridgeRequest) {
        runOnUiThread {
            openEventById(request.id)
        }
    }

    override fun onDismissExpired(request: DismissExpiredBridgeRequest) {
        runOnUiThread {
            if (store.demoModeEnabled) return@runOnUiThread
            if (liveFeedState.dismissExpiredEvent(request.eventId)) {
                ApprovalNotifier.cancelNotification(this, request.eventId)
                pushStateToWebView()
                ensureExpiryTicker()
            }
        }
    }

    override fun onRejected(error: BridgeError, method: String) {
        runOnUiThread {
            Toast.makeText(this, lctx().getString(R.string.toast_bridge_rejected, method, error.message ?: ""), Toast.LENGTH_SHORT).show()
        }
    }

    private fun handleDecision(event: GateEvent, decision: DecisionKind) {
        scope.launch(Dispatchers.Main.immediate) {
            executeDecisionFlow(
                event = event,
                decision = decision,
                isDemoMode = { store.demoModeEnabled },
                pendingEvents = { currentEvents() },
                isKnownExpired = { id -> !isLocalSimulatedEvent(event) && liveFeedState.isKnownExpired(id) },
                discardExpiredLocally = { id, fallback -> discardExpiredLocally(id, fallbackEvent = fallback) },
                authorize = {
                    biometricGate.authorize(
                        policy = store.biometricPolicy,
                        decision = decision,
                        risk = event.risk,
                        eventId = event.id
                    )
                },
                onBiometricDenied = { reason ->
                    // Restore swiped card on biometric cancel / unavailable / fail-closed (B5 F1).
                    if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                        expandedCardView.finishDecision(eventStillPending = true, expiredNow = event.isExpired())
                    }
                    pushStateToWebView()
                    Toast.makeText(this@MainActivity, reason, Toast.LENGTH_LONG).show()
                },
                onDemoDecision = { ownerPresenceVerified ->
                    demoSession.recordDecision(
                        eventId = event.id,
                        decision = decision,
                        ownerPresenceVerified = ownerPresenceVerified
                    )
                    if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                        expandedCardView.finishDecision(eventStillPending = false, expiredNow = false)
                        expandedCardView.clearAndHide()
                    }
                    if (drawerState.selectedDestination == DrawerDestination.HISTORY) {
                        renderDecisionHistory()
                    }
                    pushStateToWebView()
                    val msgRes = if (decision == DecisionKind.APPROVE) R.string.toast_demo_approved else R.string.toast_demo_denied
                    Toast.makeText(this@MainActivity, lctx().getString(msgRes), Toast.LENGTH_SHORT).show()
                },
                submitLiveDecision = { ownerPresenceVerified ->
                    submitSignedDecision(event, decision, ownerPresenceVerified)
                }
            )
        }
    }

    private suspend fun submitSignedDecision(
        event: GateEvent,
        decision: DecisionKind,
        ownerPresenceVerified: Boolean
    ) {
        if (isLocalSimulatedEvent(event)) {
            liveSimulatedEvents.removeAll { it.id == event.id && it.isLocalSimulated }
            if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                expandedCardView.finishDecision(eventStillPending = false, expiredNow = false)
                expandedCardView.clearAndHide()
            }
            if (drawerState.selectedDestination == DrawerDestination.HISTORY) {
                renderDecisionHistory()
            }
            pushStateToWebView()
            val msgRes = if (decision == DecisionKind.APPROVE) R.string.toast_demo_approved else R.string.toast_demo_denied
            Toast.makeText(this@MainActivity, lctx().getString(msgRes), Toast.LENGTH_SHORT).show()
            return
        }
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
            if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                expandedCardView.finishDecision(eventStillPending = true, expiredNow = false)
            }
            pushStateToWebView()
            Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_not_paired), Toast.LENGTH_SHORT).show()
            return
        }

        val profileKeyStore = keyStoreForProfile(profile)
        try {
            val keyInfo = profileKeyStore.loadExistingKeyInfo()
            if (keyInfo.keyId != profile.keyId) {
                throw KeyStoreError.KeyIdMismatch(profile.keyId.orEmpty(), keyInfo.keyId)
            }
            val decisionId = UUID.randomUUID().toString().lowercase()
            val signedAt = CanonicalPayloads.formatRfc3339UtcSeconds()
            val preimage = CanonicalPayloads.buildDecisionPreimage(
                rpId = profile.rpId!!,
                deviceId = profile.deviceId!!,
                keyId = keyInfo.keyId,
                decisionId = decisionId,
                eventId = event.id,
                decision = decision,
                signedAt = signedAt
            )
            val sigB64 = Base64.getEncoder().encodeToString(profileKeyStore.sign(preimage))
            val req = SignedDecisionRequest(
                rpId = profile.rpId,
                deviceId = profile.deviceId,
                keyId = keyInfo.keyId,
                decisionId = decisionId,
                eventId = event.id,
                decision = decision,
                signedAt = signedAt,
                signatureDerB64 = sigB64,
                ownerPresenceVerified = ownerPresenceVerified,
                simulated = false
            )
            val activeGate = sessionRouter.activeGateClient()
            withContext(Dispatchers.IO) {
                activeGate.submitDecision(profile.endpoint, req)
            }
            liveDecisionHistory.add(0, req)
            liveFeedState.removeEvent(event.id)
            ApprovalNotifier.cancelNotification(this@MainActivity, event.id)
            if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                expandedCardView.finishDecision(eventStillPending = false, expiredNow = false)
                expandedCardView.clearAndHide()
            }
            if (drawerState.selectedDestination == DrawerDestination.HISTORY) {
                renderDecisionHistory()
            }
            pushStateToWebView()
            val decisionLabel = lctx().getString(
                if (decision == DecisionKind.APPROVE) {
                    R.string.toast_decision_approve
                } else {
                    R.string.toast_decision_deny
                }
            )
            Toast.makeText(
                this@MainActivity,
                lctx().getString(R.string.toast_decision_submitted, decisionLabel),
                Toast.LENGTH_SHORT
            ).show()
        } catch (e: KeyStoreError) {
            keyLostBanner.visibility = View.VISIBLE
            activeProfileKeyPresent = false
            disconnectEventFeed()
            updateConnectionIndicator()
            if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                expandedCardView.finishDecision(eventStillPending = true, expiredNow = false)
            }
            pushStateToWebView()
            Toast.makeText(this@MainActivity, e.message, Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            when (applyDecisionSubmitErrorToFeed(liveFeedState, event.id, e)) {
                DecisionSubmitErrorAction.DISCARD_EXPIRED -> {
                    discardExpiredLocally(
                        eventId = event.id,
                        fallbackEvent = event,
                        showToast = false,
                        refreshHistory = drawerState.selectedDestination == DrawerDestination.HISTORY
                    )
                    if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                        expandedCardView.finishDecision(eventStillPending = false, expiredNow = true)
                    }
                    Toast.makeText(this@MainActivity, lctx().getString(R.string.detail_expired_banner), Toast.LENGTH_LONG).show()
                }
                DecisionSubmitErrorAction.DISCARD_ALREADY_GONE -> {
                    ApprovalNotifier.cancelNotification(this@MainActivity, event.id)
                    if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                        expandedCardView.finishDecision(eventStillPending = false, expiredNow = false)
                        expandedCardView.clearAndHide()
                    }
                    pushStateToWebView()
                }
                DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR -> {
                    if (::expandedCardView.isInitialized && expandedCardView.activeEventId() == event.id) {
                        expandedCardView.finishDecision(eventStillPending = true, expiredNow = false)
                    }
                    pushStateToWebView()
                    Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_submit_failed, e.message ?: ""), Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    // MARK: - SettingsDialog.Listener

    private fun startDemoGenerator() {
        demoGeneratorJob?.cancel()
        val rate = store.demoRatePerHour
        demoGeneratorJob = scope.launch {
            while (isActive && store.demoModeEnabled) {
                val delaySeconds = demoEventGenerator.nextDelaySeconds(rate)
                delay(delaySeconds * 1000L)
                if (!isActive || !store.demoModeEnabled) break
                val event = demoEventGenerator.nextEvent()
                demoSession.addEvent(event)
                pushStateToWebView()
                DemoNotifier.vibrate(this@MainActivity, event.risk)
                if (!isForeground) {
                    DemoNotifier.postGenericNotification(this@MainActivity)
                }
            }
        }
    }

    private fun stopDemoGeneratorAndClear() {
        demoGeneratorJob?.cancel()
        demoGeneratorJob = null
        demoSession.clear()
    }

    override fun onDemoModeChanged(enabled: Boolean) {
        refreshMode()
    }

    override fun onDemoRateChanged(ratePerHour: Int) {
        if (store.demoModeEnabled) {
            updateConnectionIndicator()
            startDemoGenerator()
        }
    }

    override fun onThemeChanged(theme: ThemeID) {
        refreshDrawerLabels()
        pushStateToWebView()
    }

    override fun onAppThemeChanged(theme: AppTheme) {
        applyActiveTheme()
        pushStateToWebView()
    }

    override fun onAppearanceModeChanged(mode: AppearanceMode) {
        applyActiveTheme()
        pushStateToWebView()
    }

    override fun onSwapSwipeChanged(swapped: Boolean) {
        if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
            expandedCardView.refreshAppearance(
                language = store.appLanguage,
                palette = currentPalette(),
                isDark = currentIsDark(),
                swapSwipeDirection = swapped
            )
        }
        pushStateToWebView()
    }

    override fun onBiometricPolicyChanged(policy: BiometricPolicy) {
        Toast.makeText(
            this,
            lctx().getString(R.string.toast_biometric_updated, AppLocalizer.biometricName(lctx(), policy)),
            Toast.LENGTH_SHORT
        ).show()
    }

    override fun onAppIconChanged(choice: AppIconChoice) {
        AppIconSwitcher.apply(this, choice)
        Toast.makeText(
            this,
            lctx().getString(R.string.toast_icon_updated, AppLocalizer.appIconName(lctx(), choice)),
            Toast.LENGTH_SHORT
        ).show()
    }

    override fun onLanguageChanged(language: AppLanguage) {
        val ctx = AppLocalizer.contextFor(this, language)
        refreshDrawerLabels()
        applyDestinationUiState(reloadStatsIfNeeded = false)
        demoBanner.text = ctx.getString(R.string.demo_banner)
        keyLostBanner.text = ctx.getString(R.string.key_lost_banner)
        if (store.demoModeEnabled) {
            statusLabel.text = ctx.getString(R.string.status_demo, store.demoRatePerHour)
        } else {
            val profile = store.getActiveProfile()
            statusLabel.text = when {
                profile == null || !profile.isPaired -> ctx.getString(R.string.status_not_paired)
                wsConnected -> ctx.getString(R.string.status_connected_ws)
                else -> ctx.getString(R.string.status_connecting)
            }
        }
        AppLocalizer.applyAppLocale(language)
        if (::expandedCardView.isInitialized && expandedCardView.isShowingEvent()) {
            expandedCardView.refreshAppearance(
                language = language,
                palette = currentPalette(),
                isDark = currentIsDark(),
                swapSwipeDirection = store.swapSwipeDirection
            )
        }
        pushStateToWebView()
        Toast.makeText(this, ctx.getString(R.string.toast_language_updated), Toast.LENGTH_SHORT).show()
        // Re-render the open Settings dialog immediately in the new language.
        settingsDialogHandle?.dismiss()
        settingsDialogHandle = null
        openSettings()
    }

    override fun onPairEndpoint(endpoint: String) {
        if (store.demoModeEnabled) {
            Toast.makeText(this, lctx().getString(R.string.toast_demo_pair_blocked), Toast.LENGTH_SHORT).show()
            return
        }
        val activeGate = sessionRouter.activeGateClient()
        val activePairing = sessionRouter.activePairingClient()
        scope.launch(Dispatchers.IO) {
            try {
                val wellKnown = activeGate.discoverGate(endpoint)
                val result = activePairing.pair(endpoint, deviceName = android.os.Build.MODEL)
                val previousAlias = store.getProfile(result.normalizedEndpoint)?.keyAlias
                val profile = EndpointProfile(
                    endpoint = result.normalizedEndpoint,
                    rpId = result.rpId,
                    rpName = result.rpName,
                    deviceId = result.profile.deviceId,
                    keyId = result.keyInfo.keyId,
                    keyAlias = result.keyAlias,
                    tailnetIdentity = result.profile.tailnetIdentity,
                    wellKnown = wellKnown
                )
                withContext(Dispatchers.Main) {
                    store.saveProfile(profile)
                    store.activeEndpoint = profile.endpoint
                    store.demoModeEnabled = false
                    // Delete previous working key + any pending orphaned aliases ONLY after
                    // the new enrollment is durably saved.
                    cleanupPendingKeyAliases(
                        endpoint = profile.endpoint,
                        activeAlias = result.keyAlias,
                        previousAlias = previousAlias,
                        store = store,
                        keyStoreProvider = keyStoreProvider
                    )
                    Toast.makeText(
                        this@MainActivity,
                        lctx().getString(R.string.toast_paired, result.keyInfo.securityLevelLabel),
                        Toast.LENGTH_LONG
                    ).show()
                    refreshMode()
                    FcmRegistration.syncTokenIfAvailable(this@MainActivity, store, activePairing, scope)
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_pairing_failed, e.message ?: ""), Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    override fun onSelectProfile(endpoint: String) {
        store.activeEndpoint = endpoint
        store.demoModeEnabled = false
        refreshMode()
    }

    override fun onUnpairProfile(endpoint: String) {
        val activePairing = sessionRouter.activePairingClient()
        scope.launch(Dispatchers.Main.immediate) {
            unpairCoordinator.unpair(
                endpoint = endpoint,
                isDemoMode = store.demoModeEnabled,
                onDemoBlocked = { _ ->
                    refreshOpenSettingsDialog()
                    Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_demo_unpair_blocked), Toast.LENGTH_SHORT).show()
                },
                onStarted = {
                    refreshOpenSettingsDialog()
                },
                runUnpair = {
                    withContext(Dispatchers.IO) {
                        unpairSafely(
                            endpoint = endpoint,
                            store = store,
                            pairingClient = activePairing,
                            keyStoreProvider = keyStoreProvider
                        )
                    }
                },
                onFinished = { result, errorMessage ->
                    // Refresh the open Settings dialog immediately so the [Active] row
                    // and Keystore Diagnostics update without closing/reopening Settings (#185).
                    refreshOpenSettingsDialog()
                    when (result) {
                        is UnpairResult.Success -> {
                            FcmRegistration.clearSyncedState()
                            ApprovalNotifier.cancelAllNotifications(this@MainActivity)
                            Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_unpaired), Toast.LENGTH_SHORT).show()
                            refreshMode()
                        }
                        is UnpairResult.Failed -> {
                            val resId = if (result.isUnreachable) {
                                R.string.toast_unpair_unreachable
                            } else {
                                R.string.toast_unpair_failed
                            }
                            Toast.makeText(
                                this@MainActivity,
                                lctx().getString(resId, result.error.message ?: ""),
                                Toast.LENGTH_LONG
                            ).show()
                        }
                    }
                }
            )
        }
    }

    override fun onRemoveLocalProfileOnly(endpoint: String) {
        scope.launch(Dispatchers.Main.immediate) {
            unpairCoordinator.removeLocalOnly(
                endpoint = endpoint,
                isDemoMode = store.demoModeEnabled,
                onDemoBlocked = { _ ->
                    refreshOpenSettingsDialog()
                    Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_demo_unpair_blocked), Toast.LENGTH_SHORT).show()
                },
                onStarted = {
                    refreshOpenSettingsDialog()
                },
                runRemoveLocal = {
                    withContext(Dispatchers.IO) {
                        removeLocalProfileOnly(
                            endpoint = endpoint,
                            store = store,
                            keyStoreProvider = keyStoreProvider
                        )
                    }
                },
                onFinished = { result, _ ->
                    refreshOpenSettingsDialog()
                    when (result) {
                        is UnpairResult.Success -> {
                            FcmRegistration.clearSyncedState()
                            ApprovalNotifier.cancelAllNotifications(this@MainActivity)
                            Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_removed_local_only), Toast.LENGTH_SHORT).show()
                            refreshMode()
                        }
                        is UnpairResult.Failed -> {
                            Toast.makeText(
                                this@MainActivity,
                                lctx().getString(R.string.toast_remove_local_failed, result.error.message ?: ""),
                                Toast.LENGTH_LONG
                            ).show()
                        }
                    }
                }
            )
        }
    }

    override fun onResetDemo() {
        demoSession.reset()
        pushStateToWebView()
        Toast.makeText(this, lctx().getString(R.string.toast_demo_reset), Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val REQ_POST_NOTIFICATIONS = 2240
    }
}

internal enum class DecisionExecutionOutcome {
    DISCARDED_PRE_BIOMETRIC,
    BIOMETRIC_DENIED,
    DISCARDED_POST_BIOMETRIC,
    DEMO_RECORDED,
    SUBMITTED
}

internal suspend fun executeDecisionFlow(
    event: GateEvent,
    decision: DecisionKind,
    isDemoMode: () -> Boolean,
    pendingEvents: () -> List<GateEvent>,
    isKnownExpired: (String) -> Boolean,
    discardExpiredLocally: (String, GateEvent) -> Unit,
    authorize: suspend () -> BiometricGateResult,
    onBiometricDenied: (String) -> Unit,
    onDemoDecision: (ownerPresenceVerified: Boolean) -> Unit,
    submitLiveDecision: suspend (ownerPresenceVerified: Boolean) -> Unit
): DecisionExecutionOutcome {
    // Authoritative pre-biometric pending-only check (mirrors iOS B11 F1).
    if (ExpiryPolicy.checkAuthoritativePending(
            eventId = event.id,
            pendingEvents = pendingEvents(),
            isKnownExpired = !isDemoMode() && isKnownExpired(event.id)
        ) == ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
    ) {
        discardExpiredLocally(event.id, event)
        return DecisionExecutionOutcome.DISCARDED_PRE_BIOMETRIC
    }
    val allowed = when (val authResult = authorize()) {
        is BiometricGateResult.Allowed -> authResult
        is BiometricGateResult.Denied -> {
            onBiometricDenied(authResult.reason)
            return DecisionExecutionOutcome.BIOMETRIC_DENIED
        }
    }
    // Re-check pending membership & expiry after biometric prompt completes so an expired
    // or snapshot-omitted hold is never submitted (#220, #304 B11 F1).
    if (ExpiryPolicy.checkAuthoritativePending(
            eventId = event.id,
            pendingEvents = pendingEvents(),
            isKnownExpired = !isDemoMode() && isKnownExpired(event.id)
        ) == ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
    ) {
        discardExpiredLocally(event.id, event)
        return DecisionExecutionOutcome.DISCARDED_POST_BIOMETRIC
    }

    if (isDemoMode()) {
        onDemoDecision(allowed.verified)
        return DecisionExecutionOutcome.DEMO_RECORDED
    }

    submitLiveDecision(allowed.verified)
    return DecisionExecutionOutcome.SUBMITTED
}
