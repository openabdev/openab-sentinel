package com.ttmuse.sentinel.ui

import android.Manifest
import android.annotation.SuppressLint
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
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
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
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.model.SignedAutopilotToggleRequest
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.OkHttpFeedTransport
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.push.AppVisibility
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.FcmRegistration
import com.ttmuse.sentinel.push.NewCardHaptics
import com.ttmuse.sentinel.push.NewCardTracker
import com.ttmuse.sentinel.store.ExpiryPolicy
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult
import com.ttmuse.sentinel.store.removeLocalProfileOnly
import com.ttmuse.sentinel.store.unpairSafely
import kotlinx.coroutines.Job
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
    private var expiryTickerJob: Job? = null
    private var eventSocket: EventFeedSocket? = null
    private val unpairCoordinator = UnpairCoordinator(UnpairSessionRegistry.shared)
    private var settingsDialogHandle: SettingsDialog.Handle? = null
    private var autopilotToggleInFlight: Boolean = false
    private var webViewReady = false

    @Volatile
    private var currentWebViewUrl: String? = null

    private lateinit var rootLayout: LinearLayout
    private lateinit var topBarLayout: LinearLayout
    private lateinit var titleText: TextView
    private lateinit var settingsButton: Button
    private lateinit var demoBanner: TextView
    private lateinit var keyLostBanner: TextView
    private lateinit var statusDot: View
    private lateinit var statusLabel: TextView
    private lateinit var statusChip: LinearLayout
    private lateinit var settingsButton: Button
    private lateinit var webView: WebView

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
        configureWebView()
        refreshMode()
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
        titleText.setTextColor(palette.titleText)
        statusLabel.setTextColor(palette.textPrimary)
        statusChip.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 999f * density
            setColor(palette.appBackground)
            setStroke((1 * density).toInt().coerceAtLeast(1), palette.surfaceBorder)
        }
        settingsButton.setTextColor(palette.primary)
        settingsButton.background = GradientDrawable().apply {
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
    }

    override fun onStart() {
        super.onStart()
        isForeground = true
        AppVisibility.enterForeground(this) { runOnUiThread { requestGentleRefresh() } }
        FcmRegistration.syncTokenIfAvailable(this, store, sessionRouter.activePairingClient(), scope)
        pruneExpiredEventsIfNeeded()
        ensureExpiryTicker()
    }

    override fun onStop() {
        isForeground = false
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
        val sessionEpoch = liveFeedState.currentEpoch
        val snapshotStartSeq = liveFeedState.markSnapshotStart()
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
                    reconcileSnapshot(
                        snapshot = snap.events,
                        endpoint = profile.endpoint,
                        sessionEpoch = sessionEpoch,
                        snapshotStartSeq = snapshotStartSeq,
                        latestCursor = snap.latestCursor,
                        instanceId = snap.instanceId,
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
        resyncJob?.cancel()
        resyncJob = null
        expiryTickerJob?.cancel()
        expiryTickerJob = null
        demoGeneratorJob?.cancel()
        demoGeneratorJob = null
        eventSocket?.shutdown()
        eventSocket = null
        scope.cancel()
        webView.removeJavascriptInterface(SentinelBridge.JS_OBJECT_NAME)
        webView.destroy()
        super.onDestroy()
    }

    private fun disconnectEventFeed() {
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

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(currentPalette().appBackground)
        }
        rootLayout = root

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(currentPalette().surfaceBackground)
            setPadding(pad, pad / 2, pad, pad / 2)
        }
        topBarLayout = topBar

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        titleText = TextView(this).apply {
            text = getString(R.string.app_name)
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(currentPalette().titleText)
        }
        titleCol.addView(titleText)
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

        settingsButton = Button(this).apply {
            text = lctx().getString(R.string.settings_title)
            textSize = 12f
            isAllCaps = false
            setPadding((14 * density).toInt(), (6 * density).toInt(), (14 * density).toInt(), (6 * density).toInt())
            setOnClickListener { openSettings() }
        }
        topBar.addView(settingsButton)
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

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            setBackgroundColor(Color.parseColor("#0F1115"))
        }
        root.addView(webView)

        ViewCompat.setOnApplyWindowInsetsListener(root) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            windowInsets
        }
        setContentView(root)
        ViewCompat.requestApplyInsets(root)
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
                val target = request?.url?.toString()
                return !WebViewOriginAllowlist.isAllowedUrl(target, activePairedOrigin())
            }

            @Suppress("OVERRIDE_DEPRECATION")
            override fun shouldOverrideUrlLoading(view: WebView?, url: String?): Boolean {
                return !WebViewOriginAllowlist.isAllowedUrl(url, activePairedOrigin())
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

    private fun refreshMode() {
        catchUpJob?.cancel()
        catchUpJob = null
        resyncJob?.cancel()
        resyncJob = null
        disconnectEventFeed()
        webViewReady = false
        currentWebViewUrl = WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL

        if (store.demoModeEnabled) {
            liveFeedState.resetFor(null)
            if (demoSession.pendingEvents.isEmpty()) {
                demoSession.reset()
            }
            activeProfileKeyPresent = false
            demoBanner.visibility = View.VISIBLE
            keyLostBanner.visibility = View.GONE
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
            updateConnectionIndicator()
            webView.loadUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL)
            return
        }

        newCardTracker.reset()
        initialCatchUpFailed = false
        wsConnected = false
        val sessionEpoch = liveFeedState.resetFor(profile.endpoint, profile.lastInstanceId)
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
    }

    private fun startLiveFeed(profile: EndpointProfile, sessionEpoch: Long) {
        if (store.demoModeEnabled) return
        val activeGate = sessionRouter.activeGateClient()
        val activeFeed = sessionRouter.activeFeedTransport()

        val initialSnapshotStartSeq = liveFeedState.markSnapshotStart()
        catchUpJob = scope.launch(Dispatchers.IO) {
            try {
                val caughtUp = activeGate.listEventsSnapshot(
                    endpointRaw = profile.endpoint,
                    since = null,
                    status = EventStatus.PENDING,
                    locale = store.appLanguage.wireValue
                )
                withContext(Dispatchers.Main) {
                    reconcileSnapshot(
                        snapshot = caughtUp.events,
                        endpoint = profile.endpoint,
                        sessionEpoch = sessionEpoch,
                        snapshotStartSeq = initialSnapshotStartSeq,
                        latestCursor = caughtUp.latestCursor,
                        instanceId = caughtUp.instanceId
                    )
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w("SentinelWS", "Initial catch-up failed", e)
                withContext(Dispatchers.Main) {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        initialCatchUpFailed = true
                        if (wsConnected) {
                            newCardTracker.markSeededIfUnseeded()
                        }
                        wsLastError = lctx().getString(R.string.status_catchup_error, e.message ?: "")
                        updateConnectionIndicator()
                    }
                }
            }
        }

        activeTransportEndpoint = profile.endpoint.trim()
        wsConnected = false
        wsConnecting = true
        wsHasConnectedInSession = false
        wsReconnectExhausted = false
        wsLastError = null
        updateConnectionIndicator()

        eventSocket = EventFeedSocket(
            feedTransport = activeFeed,
            baseUrl = profile.endpoint,
            initialCursor = profile.lastCursor,
            locale = store.appLanguage.wireValue,
            onEvent = { evt ->
                runOnUiThread { mergeEvents(listOf(evt), profile.endpoint, sessionEpoch) }
            },
            onResyncRequested = { _ ->
                val resyncSnapshotStartSeq = liveFeedState.markSnapshotStart()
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
                            reconcileSnapshot(
                                snapshot = snap.events,
                                endpoint = profile.endpoint,
                                sessionEpoch = sessionEpoch,
                                snapshotStartSeq = resyncSnapshotStartSeq,
                                latestCursor = snap.latestCursor,
                                instanceId = snap.instanceId
                            )
                        }
                    }.onFailure { err ->
                        Log.w("SentinelWS", "REST resync failed", err)
                    }
                }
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
                            wsHasConnectedInSession = true
                            wsReconnectExhausted = false
                            wsLastConnectedAtMillis = System.currentTimeMillis()
                            wsLastError = null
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
                Log.w("SentinelWS", "Event feed reconnect attempts exhausted")
                runOnUiThread {
                    if (!store.demoModeEnabled && liveFeedState.currentEpoch == sessionEpoch) {
                        wsConnected = false
                        wsConnecting = false
                        wsReconnectExhausted = true
                        updateConnectionIndicator()
                    }
                }
            },
            onProtocolWarning = { warning ->
                Log.w("SentinelWS", "Event feed warning: $warning")
            }
        ).also { it.connect() }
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
            if (newPending.isNotEmpty() && AppVisibility.isInForeground) {
                NewCardHaptics.pulseNewCard(this)
            }
            pushStateToWebView()
            ensureExpiryTicker()
        }
    }

    private fun reconcileSnapshot(
        snapshot: List<GateEvent>,
        endpoint: String,
        sessionEpoch: Long,
        snapshotStartSeq: Long,
        latestCursor: Long? = null,
        instanceId: String? = null,
        isWakeupResync: Boolean = false
    ) {
        val activeProfile = store.getActiveProfile()
        if (store.demoModeEnabled || activeProfile?.endpoint != endpoint) {
            return
        }
        val previousPendingIds = liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
        val accepted = liveFeedState.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = store.demoModeEnabled,
            snapshot = snapshot,
            snapshotStartSeq = snapshotStartSeq,
            previousCursor = activeProfile.lastCursor,
            latestCursor = latestCursor,
            instanceId = instanceId,
            onCursorReset = { cursor ->
                store.setCursorAndInstanceId(endpoint, cursor, instanceId)
                eventSocket?.setCursor(cursor)
            },
            onCursorRegressed = { resetCursor ->
                Log.w("SentinelWS", "Cursor regression detected (new=$resetCursor); reconnecting WS")
                eventSocket?.resetCursorAndReconnect(resetCursor)
            }
        )
        if (accepted) {
            val reconciledPendingIds = liveFeedState.currentEvents.mapTo(mutableSetOf()) { it.id }
            ApprovalNotifier.removedEventIds(previousPendingIds, reconciledPendingIds).forEach { dismissedId ->
                ApprovalNotifier.cancelNotification(this, dismissedId)
            }
            ApprovalNotifier.reconcileActiveNotifications(this, reconciledPendingIds)
            initialCatchUpFailed = false
            if (isWakeupResync) {
                val newPending = newCardTracker.reconcileWakeupSnapshot(snapshot)
                if (newPending.isNotEmpty() && AppVisibility.isInForeground) {
                    NewCardHaptics.pulseNewCard(this)
                }
            } else {
                newCardTracker.seedFromSnapshot(snapshot)
            }
            pushStateToWebView()
            ensureExpiryTicker()
        }
    }

    private fun currentEvents(): List<GateEvent> =
        if (store.demoModeEnabled) demoSession.pendingEvents else liveFeedState.currentEvents

    private fun currentDisplayEvents(): List<GateEvent> =
        if (store.demoModeEnabled) demoSession.pendingEvents else liveFeedState.displayEvents

    private fun pruneExpiredEventsIfNeeded(): Boolean {
        if (store.demoModeEnabled) return false
        val pruned = liveFeedState.pruneExpired()
        val evictedRetained = liveFeedState.pruneRetainedExpired()
        if (pruned.isNotEmpty() || evictedRetained > 0) {
            pruned.forEach { expired ->
                ApprovalNotifier.cancelNotification(this, expired.id)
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

    private fun discardExpiredLocally(eventId: String, fallbackEvent: GateEvent? = null, showToast: Boolean = true) {
        if (!store.demoModeEnabled) {
            liveFeedState.discardExpiredEvent(eventId, fallbackEvent = fallbackEvent)
            ApprovalNotifier.cancelNotification(this, eventId)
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
            onDismiss = { dismissed ->
                if (settingsDialogHandle === dismissed) {
                    settingsDialogHandle = null
                }
            }
        )
        if (!store.demoModeEnabled && store.getActiveProfile()?.isPaired == true) {
            onRefreshAutopilot()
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
                settingsDialogHandle?.updateAutopilotState(
                    AutopilotUiState(status = status, isLoading = false, isUpdating = false)
                )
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
                    settingsDialogHandle?.updateAutopilotState(
                        AutopilotUiState(status = refreshed, isLoading = false, isUpdating = false)
                    )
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
                    isKnownExpired = !store.demoModeEnabled && liveFeedState.isKnownExpired(event.id)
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
            val event = currentEvents().firstOrNull { it.id == request.id }
                ?: (if (!store.demoModeEnabled) liveFeedState.retainedExpiredEvents.firstOrNull { it.id == request.id } else null)
                ?: return@runOnUiThread
            EventDetailDialog.show(
                context = this,
                event = event,
                isDemo = store.demoModeEnabled,
                language = store.appLanguage,
                palette = currentPalette(),
                isDark = currentIsDark(),
                onDecision = { decision -> handleDecision(event, decision) },
                onExpired = { discardExpiredLocally(event.id, fallbackEvent = event, showToast = false) }
            )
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
                isKnownExpired = { id -> liveFeedState.isKnownExpired(id) },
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
                    pushStateToWebView()
                    Toast.makeText(this@MainActivity, reason, Toast.LENGTH_LONG).show()
                },
                onDemoDecision = { ownerPresenceVerified ->
                    demoSession.recordDecision(
                        eventId = event.id,
                        decision = decision,
                        ownerPresenceVerified = ownerPresenceVerified
                    )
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
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired) {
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
            liveFeedState.removeEvent(event.id)
            ApprovalNotifier.cancelNotification(this@MainActivity, event.id)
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
            pushStateToWebView()
            Toast.makeText(this@MainActivity, e.message, Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            if (ExpiryPolicy.isExpiredHttpError(e)) {
                liveFeedState.discardExpiredEvent(event.id, fallbackEvent = event)
                ApprovalNotifier.cancelNotification(this@MainActivity, event.id)
                pushStateToWebView()
                ensureExpiryTicker()
                Toast.makeText(this@MainActivity, lctx().getString(R.string.detail_expired_banner), Toast.LENGTH_LONG).show()
            } else {
                pushStateToWebView()
                Toast.makeText(this@MainActivity, lctx().getString(R.string.toast_submit_failed, e.message ?: ""), Toast.LENGTH_LONG).show()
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
        settingsButton.text = ctx.getString(R.string.settings_title)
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
                    // Delete previous working key ONLY after the new enrollment is saved.
                    if (!previousAlias.isNullOrBlank() && previousAlias != result.keyAlias) {
                        runCatching { keyStoreProvider.forAlias(previousAlias).deleteKey() }
                    }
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
