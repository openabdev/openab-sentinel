package com.ttmuse.sentinel.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.text.LineBreaker
import android.text.Layout
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.text.SpannableString
import android.text.Spanned
import android.text.TextPaint
import android.text.TextUtils
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TableLayout
import android.widget.TableRow
import android.widget.TextView
import androidx.core.view.ViewCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.GitHubTargetLink
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs

/**
 * In-place expanding card overlay matching iOS `InlineExpandedCardView` (`#328` / `#331`).
 *
 * Security invariant (`#274` R1 B11 F3): full caller-supplied `payload.fields` renders
 * natively here and never enters the WebView JS context.
 *
 * Layout:
 * - Near-full available height inside the main cards container (WebView stays mounted underneath).
 * - Full payload scrolls inside the expanded body.
 * - `✓` / `✗` / Collapse action bar stays pinned at the bottom throughout the scroll.
 * - Horizontal swipe acts on the whole expanded card, honoring `swapSwipeDirection`,
 *   red-card approve lock, and expired-card inertness.
 */
class InlineExpandedCardView(
    context: Context,
    private val onDecision: (GateEvent, DecisionKind) -> Unit,
    private val onCollapse: () -> Unit,
    private val onExpired: (GateEvent) -> Unit,
    private val onOpenExternalUrl: (String) -> Unit = {},
    private val onOpenMarkdownUrl: (String) -> Unit = {}
) : FrameLayout(context) {

    private val density = context.resources.displayMetrics.density
    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop.toFloat()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val viewScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var payloadPrepJob: Job? = null

    private var currentEvent: GateEvent? = null
    private var cardState: InlineExpandedCardState? = null
    private var isDemoEvent: Boolean = false
    private var language: AppLanguage = AppLanguage.DEFAULT
    private var palette: CanonicalPalette? = null
    private var isDark: Boolean = true
    private var swapSwipeDirection: Boolean = false

    private val cardContainer: FrameLayout
    private val cardInner: LinearLayout
    private val accentBar: View
    private val headerBadge: TextView
    private val headerCaller: TextView
    private val headerBrand: TextView
    private val expiredBanner: TextView
    private val bodyScroll: ScrollView
    private val bodyContent: LinearLayout
    private val actionBar: LinearLayout
    private val swipeFeedbackText: TextView
    private val approveBtn: Button
    private val denyBtn: Button
    private val collapseBtn: Button
    private val stampView: TextView

    private var downRawX = 0f
    private var downRawY = 0f
    private var pendingSwipeRunnable: Runnable? = null

    private val expiryTicker = object : Runnable {
        override fun run() {
            val evt = currentEvent ?: return
            val state = cardState ?: return
            if (state.isExpired) return
            if (evt.isExpired()) {
                markExpiredInert(notifyCallback = true)
            } else {
                mainHandler.postDelayed(this, 1000L)
            }
        }
    }

    init {
        layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT)
        isClickable = true
        isFocusable = true

        val cardMarginH = (12 * density).toInt()
        val cardMarginV = (10 * density).toInt()

        cardContainer = FrameLayout(context).apply {
            layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT).apply {
                setMargins(cardMarginH, cardMarginV, cardMarginH, cardMarginV)
            }
            elevation = 8f * density
            clipToOutline = true
        }

        val horizontalRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT)
        }

        accentBar = View(context).apply {
            layoutParams = LinearLayout.LayoutParams(
                (4 * density).toInt().coerceAtLeast(3),
                LinearLayout.LayoutParams.MATCH_PARENT
            )
        }
        horizontalRow.addView(accentBar)

        cardInner = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
        }

        // Header bar
        val header = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(
                (14 * density).toInt(),
                (12 * density).toInt(),
                (14 * density).toInt(),
                (8 * density).toInt()
            )
        }
        headerBrand = TextView(context).apply {
            text = "Sentinel Gate"
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
        }
        header.addView(headerBrand)

        headerBadge = TextView(context).apply {
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setPadding((7 * density).toInt(), (2 * density).toInt(), (7 * density).toInt(), (2 * density).toInt())
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginStart = (8 * density).toInt()
            }
            visibility = View.GONE
        }
        header.addView(headerBadge)

        val headerSpacer = View(context).apply {
            layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
        }
        header.addView(headerSpacer)

        headerCaller = TextView(context).apply {
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            maxLines = 1
        }
        header.addView(headerCaller)
        cardInner.addView(header)

        // Expired banner (shown when expired)
        expiredBanner = TextView(context).apply {
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding((14 * density).toInt(), (8 * density).toInt(), (14 * density).toInt(), (8 * density).toInt())
            visibility = View.GONE
            contentDescription = "detailExpiredBanner"
        }
        cardInner.addView(expiredBanner)

        // Scrollable detail body
        bodyContent = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(
                (14 * density).toInt(),
                (6 * density).toInt(),
                (14 * density).toInt(),
                (14 * density).toInt()
            )
        }
        bodyScroll = ScrollView(context).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            isFillViewport = false
            contentDescription = "expandedCardScrollView"
            addView(bodyContent)
        }
        cardInner.addView(bodyScroll)

        // Pinned sticky bottom action bar
        actionBar = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(
                (14 * density).toInt(),
                (10 * density).toInt(),
                (14 * density).toInt(),
                (12 * density).toInt()
            )
        }

        swipeFeedbackText = TextView(context).apply {
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding((4 * density).toInt(), 0, (4 * density).toInt(), (6 * density).toInt())
            visibility = View.GONE
        }
        actionBar.addView(swipeFeedbackText)

        val btnRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val btnHeight = (44 * density).toInt()
        val btnGap = (8 * density).toInt()

        approveBtn = Button(context).apply {
            text = "✓"
            textSize = 18f
            isAllCaps = false
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, btnHeight, 1f).apply {
                marginEnd = btnGap / 2
            }
            setOnClickListener { triggerDecision(DecisionKind.APPROVE) }
        }
        btnRow.addView(approveBtn)

        denyBtn = Button(context).apply {
            text = "✗"
            textSize = 18f
            isAllCaps = false
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, btnHeight, 1f).apply {
                marginStart = btnGap / 2
                marginEnd = btnGap
            }
            setOnClickListener { triggerDecision(DecisionKind.DENY) }
        }
        btnRow.addView(denyBtn)

        collapseBtn = Button(context).apply {
            textSize = 14f
            isAllCaps = false
            typeface = Typeface.DEFAULT_BOLD
            setPadding((16 * density).toInt(), 0, (16 * density).toInt(), 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                btnHeight
            )
            setOnClickListener {
                cancelPendingSwipe()
                onCollapse()
            }
        }
        btnRow.addView(collapseBtn)

        actionBar.addView(btnRow)
        cardInner.addView(actionBar)
        horizontalRow.addView(cardInner)
        cardContainer.addView(horizontalRow)

        // Swipe stamp overlay
        stampView = TextView(context).apply {
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setPadding((12 * density).toInt(), (6 * density).toInt(), (12 * density).toInt(), (6 * density).toInt())
            visibility = View.GONE
            alpha = 0f
            layoutParams = LayoutParams(
                LayoutParams.WRAP_CONTENT,
                LayoutParams.WRAP_CONTENT,
                Gravity.TOP or Gravity.START
            ).apply {
                topMargin = (20 * density).toInt()
                marginStart = (18 * density).toInt()
                marginEnd = (18 * density).toInt()
            }
        }
        cardContainer.addView(stampView)

        addView(cardContainer)
    }

    fun isShowingEvent(): Boolean = currentEvent != null

    fun activeEventId(): String? = currentEvent?.id

    fun showEvent(
        event: GateEvent,
        isDemo: Boolean,
        language: AppLanguage,
        palette: CanonicalPalette,
        isDark: Boolean,
        swapSwipeDirection: Boolean,
        forceExpired: Boolean = false
    ) {
        cancelPendingSwipe()
        val prev = cardState
        val expiredNow = InlineExpandedCardPolicy.initialExpiredState(
            eventIsExpired = event.isExpired(),
            forceExpired = forceExpired
        )
        if (prev == null || prev.activeEventId != event.id) {
            cardState = InlineExpandedCardState(activeEventId = event.id, isExpired = expiredNow)
            bodyScroll.scrollTo(0, 0)
        } else {
            prev.applySameEventUpdate(risk = event.risk, isExpired = expiredNow)
        }
        currentEvent = event
        this.isDemoEvent = isDemo
        this.language = language
        this.palette = palette
        this.isDark = isDark
        this.swapSwipeDirection = swapSwipeDirection
        cardContainer.translationX = cardState?.dragOffsetX ?: 0f
        cardContainer.rotation = 0f
        stampView.visibility = View.GONE
        visibility = View.VISIBLE
        render()
        restartExpiryTicker()
    }

    fun refreshAppearance(
        language: AppLanguage,
        palette: CanonicalPalette,
        isDark: Boolean,
        swapSwipeDirection: Boolean
    ) {
        this.language = language
        this.palette = palette
        this.isDark = isDark
        this.swapSwipeDirection = swapSwipeDirection
        if (currentEvent != null) {
            render()
        }
    }

    fun finishDecision(eventStillPending: Boolean, expiredNow: Boolean) {
        val state = cardState ?: return
        state.finishDecision(eventStillPending = eventStillPending, expiredNow = expiredNow)
        if (expiredNow) {
            animateSnapBack()
            render()
        } else if (eventStillPending) {
            animateSnapBack()
            render()
        }
    }

    fun markActiveEventExpiredIfMatches(eventId: String) {
        if (currentEvent?.id == eventId) {
            markExpiredInert(notifyCallback = false)
        }
    }

    fun clearAndHide() {
        cancelPendingSwipe()
        cancelPayloadPrep()
        mainHandler.removeCallbacks(expiryTicker)
        currentEvent = null
        cardState = null
        cardContainer.animate().cancel()
        cardContainer.translationX = 0f
        cardContainer.rotation = 0f
        stampView.visibility = View.GONE
        visibility = View.GONE
    }

    override fun onDetachedFromWindow() {
        cancelPendingSwipe()
        cancelPayloadPrep()
        mainHandler.removeCallbacks(expiryTicker)
        super.onDetachedFromWindow()
    }

    private fun cancelPayloadPrep() {
        payloadPrepJob?.cancel()
        payloadPrepJob = null
    }

    private fun cancelPendingSwipe() {
        pendingSwipeRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingSwipeRunnable = null
    }

    private fun restartExpiryTicker() {
        mainHandler.removeCallbacks(expiryTicker)
        val evt = currentEvent ?: return
        val state = cardState ?: return
        if (state.isExpired) return
        if (evt.parseExpiryEpochMs() != null) {
            mainHandler.postDelayed(expiryTicker, 1000L)
        }
    }

    private fun markExpiredInert(notifyCallback: Boolean) {
        val evt = currentEvent ?: return
        val state = cardState ?: return
        if (state.isExpired) return
        cancelPendingSwipe()
        state.markExpired()
        mainHandler.removeCallbacks(expiryTicker)
        animateSnapBack()
        render()
        if (notifyCallback) {
            onExpired(evt)
        }
    }

    private fun triggerDecision(decision: DecisionKind) {
        val evt = currentEvent ?: return
        val state = cardState ?: return
        if (state.isExpired || evt.isExpired()) {
            markExpiredInert(notifyCallback = true)
            return
        }
        if (state.isSigning) return
        state.isSigning = true
        updateActionButtons()
        onDecision(evt, decision)
    }

    private fun render() {
        cancelPayloadPrep()
        val evt = currentEvent ?: return
        val state = cardState ?: return
        val pal = palette ?: return
        val lctx = AppLocalizer.contextFor(context, language)
        val expired = state.isExpired

        val backdropColor = Color.argb(
            235,
            Color.red(pal.appBackground),
            Color.green(pal.appBackground),
            Color.blue(pal.appBackground)
        )
        setBackgroundColor(backdropColor)

        val surfaceColor = if (expired) {
            if (isDark) Color.parseColor("#1A1D23") else Color.parseColor("#E5E7EB")
        } else {
            pal.surfaceBackground
        }
        val borderColor = if (expired) {
            if (isDark) Color.parseColor("#374151") else Color.parseColor("#9CA3AF")
        } else {
            pal.surfaceBorder
        }
        val accentColor = if (expired) {
            Color.parseColor("#6B7280")
        } else {
            Color.parseColor(SemanticColors.riskColorHex(evt.risk, isDark))
        }
        val primaryText = if (expired) {
            if (isDark) Color.parseColor("#D1D5DB") else Color.parseColor("#4B5563")
        } else {
            pal.textPrimary
        }
        val secondaryText = if (expired) {
            if (isDark) Color.parseColor("#9CA3AF") else Color.parseColor("#6B7280")
        } else {
            pal.textSecondary
        }

        cardContainer.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 16f * density
            setColor(surfaceColor)
            setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
        }
        accentBar.setBackgroundColor(accentColor)
        cardInner.setBackgroundColor(surfaceColor)

        headerBrand.setTextColor(secondaryText)
        headerCaller.text = evt.caller
        headerCaller.setTextColor(if (expired) secondaryText else pal.primary)

        if (expired) {
            headerBadge.visibility = View.VISIBLE
            headerBadge.text = lctx.getString(R.string.detail_expired_label)
            headerBadge.setTextColor(if (isDark) Color.parseColor("#E5E7EB") else Color.parseColor("#374151"))
            headerBadge.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f * density
                setColor(if (isDark) Color.argb(72, 156, 163, 175) else Color.argb(72, 107, 114, 128))
            }
        } else if (isDemoEvent) {
            headerBadge.visibility = View.VISIBLE
            headerBadge.text = lctx.getString(R.string.detail_demo_badge)
            headerBadge.setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
            headerBadge.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f * density
                setColor(Color.argb(40, 245, 158, 11))
            }
        } else {
            headerBadge.visibility = View.GONE
        }

        expiredBanner.text = lctx.getString(R.string.detail_expired_banner)
        expiredBanner.setTextColor(Color.parseColor(SemanticColors.errorTextHex(isDark)))
        expiredBanner.setBackgroundColor(Color.parseColor(SemanticColors.expiredBannerBgHex(isDark)))
        expiredBanner.visibility = if (expired) View.VISIBLE else View.GONE

        // Rebuild scrollable detail body
        bodyContent.removeAllViews()
        val smallPad = (8 * density).toInt()
        val medPad = (12 * density).toInt()

        val githubTarget = evt.githubTargetLink
        val linkColor = if (expired) secondaryText else pal.primary

        // Primary action headline (#537): largest, boldest, top of card
        bodyContent.addView(TextView(context).apply {
            tag = "detailActionHeadline"
            applyGitHubLinkSpans(this, evt.action, githubTarget, linkColor)
            textSize = 24f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(primaryText)
            setPadding(0, 0, 0, (4 * density).toInt())
        })

        // Context-aware tier/warning badge (#537): never shows infra warning on zero-hit scans
        val badgeTextColor = if (expired) {
            secondaryText
        } else {
            Color.parseColor(SemanticColors.riskTextHex(evt.risk, isDark))
        }
        val badgeBgColor = if (expired) {
            Color.argb(36, 156, 163, 175)
        } else {
            val base = Color.parseColor(SemanticColors.riskColorHex(evt.risk, isDark))
            Color.argb(if (isDark) 46 else 32, Color.red(base), Color.green(base), Color.blue(base))
        }
        bodyContent.addView(TextView(context).apply {
            tag = "detailRiskBadge"
            text = AppLocalizer.tierBadgeLabel(lctx, evt)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(badgeTextColor)
            setPadding((9 * density).toInt(), (3 * density).toInt(), (9 * density).toInt(), (3 * density).toInt())
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 999f * density
                setColor(badgeBgColor)
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = (6 * density).toInt()
            }
        })

        val visibilityLabel = when (evt.visibility?.trim()?.lowercase()) {
            "private", "私人 repo" -> lctx.getString(R.string.detail_visibility_private)
            "public", "公開 repo" -> lctx.getString(R.string.detail_visibility_public)
            else -> null
        }
        val targetLine = if (visibilityLabel != null) "${evt.target} · $visibilityLabel" else evt.target
        bodyContent.addView(TextView(context).apply {
            text = targetLine
            textSize = 13f
            setTextColor(secondaryText)
            setPadding(0, 0, 0, smallPad / 2)
        })

        // Subordinate PR/commit title (#537): smaller, secondary color, clamped lines
        if (evt.title.isNotBlank()) {
            bodyContent.addView(TextView(context).apply {
                tag = "detailTitleSubordinate"
                applyGitHubLinkSpans(this, evt.title.trim(), githubTarget, linkColor)
                textSize = 14.5f
                typeface = Typeface.DEFAULT
                setTextColor(secondaryText)
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                setPadding(0, 0, 0, smallPad)
            })
        }

        // Reason section
        val trimmedReason = evt.reason.trim()
        if (trimmedReason.isEmpty() || trimmedReason == "未提供理由") {
            bodyContent.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_reason_missing)
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
                setBackgroundColor(Color.argb(30, 245, 158, 11))
                setPadding(smallPad, smallPad, smallPad, smallPad)
            })
        } else {
            bodyContent.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_reason_label, trimmedReason)
                textSize = 14f
                setTextColor(primaryText)
                setBackgroundColor(if (isDark) Color.argb(24, 148, 163, 184) else Color.argb(14, 15, 23, 42))
                setPadding(smallPad, smallPad, smallPad, smallPad)
            })
        }

        // Scan section (always rendered, mirroring iOS scanSection)
        bodyContent.addView(makeDivider(borderColor, medPad))
        bodyContent.addView(TextView(context).apply {
            text = lctx.getString(R.string.detail_section_scan)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(secondaryText)
            setPadding(0, smallPad, 0, smallPad / 2)
        })
        val tierSourceVal = evt.tierSource?.trim().orEmpty()
        if (tierSourceVal.isNotEmpty()) {
            val sourceRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                tag = "detailTierSourceRow"
                contentDescription = "tier-source"
                setPadding(0, (2 * density).toInt(), 0, (4 * density).toInt())
            }
            sourceRow.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_tier_source_label)
                textSize = 13f
                setTextColor(secondaryText)
                setPadding(0, 0, smallPad, 0)
            })
            sourceRow.addView(TextView(context).apply {
                tag = "detailTierSourceText"
                text = tierSourceVal
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                setTextColor(primaryText)
                gravity = Gravity.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            bodyContent.addView(sourceRow)
        }
        if (evt.scan.hits.isEmpty()) {
            val noneRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                contentDescription = "scan-none"
                setPadding(0, (2 * density).toInt(), 0, (2 * density).toInt())
            }
            noneRow.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_scan_none)
                textSize = 13f
                setTextColor(primaryText)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            noneRow.addView(TextView(context).apply {
                text = "×0"
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setTextColor(secondaryText)
            })
            bodyContent.addView(noneRow)
        } else {
            evt.scan.hits.toSortedMap().forEach { (category, count) ->
                val hitRow = LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, (2 * density).toInt(), 0, (2 * density).toInt())
                }
                hitRow.addView(TextView(context).apply {
                    text = category.replace('_', ' ')
                    textSize = 13f
                    setTextColor(primaryText)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
                hitRow.addView(TextView(context).apply {
                    text = "×$count"
                    textSize = 13f
                    typeface = Typeface.MONOSPACE
                    setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                    setTextColor(if (expired) secondaryText else Color.parseColor(SemanticColors.errorTextHex(isDark)))
                })
                bodyContent.addView(hitRow)
            }
        }
        if (evt.scan.escalated) {
            bodyContent.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_scan_escalated).trim()
                textSize = 12f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (expired) secondaryText else Color.parseColor(SemanticColors.errorTextHex(isDark)))
                setPadding(0, (4 * density).toInt(), 0, 0)
            })
        }

        // Decoded request payload (collapsed by default, #480; plain text only, quote-isolated, #272)
        bodyContent.addView(makeDivider(borderColor, medPad))
        val toggleLabelView = TextView(context).apply {
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (expired) secondaryText else primaryText)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val toggleChevronView = TextView(context).apply {
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(secondaryText)
            setPadding(smallPad, 0, 0, 0)
        }
        val payloadContentContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            tag = "detailPayloadContent"
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val payloadToggleRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            tag = "detailPayloadToggleButton"
            background = GradientDrawable().apply {
                setColor(if (expired) surfaceColor else pal.appBackground)
                setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
                cornerRadius = 8f * density
            }
            setPadding(medPad, (10 * density).toInt(), medPad, (10 * density).toInt())
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = smallPad
                bottomMargin = smallPad
            }
            addView(toggleLabelView)
            addView(toggleChevronView)
        }
        data class PreparedPayloadField(
            val field: com.ttmuse.sentinel.model.PayloadField,
            val isJson: Boolean,
            val isMarkdown: Boolean,
            val parsedMarkdown: SafeMarkdownDocument?,
            val quotedChunks: List<String>
        )

        var payloadPopulated = false
        var payloadLoadingInFlight = false
        val expectedEventId = evt.id

        fun prepareFields(
            payload: DecodedPayload,
            showRaw: Boolean
        ): List<PreparedPayloadField> = payload.fields.map { field ->
            val isJson = payload.kind == "json_fallback"
            val isMarkdown = SafeMarkdownRenderer.supportsMarkdown(field.label, payload.kind)
            if (isMarkdown && !showRaw) {
                PreparedPayloadField(
                    field = field,
                    isJson = isJson,
                    isMarkdown = true,
                    parsedMarkdown = SafeMarkdownRenderer.parseCached(field.value),
                    quotedChunks = emptyList()
                )
            } else {
                PreparedPayloadField(
                    field = field,
                    isJson = isJson,
                    isMarkdown = isMarkdown,
                    parsedMarkdown = null,
                    quotedChunks = PayloadTextChunker.chunkQuotedForDisplay(field.value)
                )
            }
        }

        fun bindPreparedPayload(
            payload: DecodedPayload?,
            preparedFields: List<PreparedPayloadField>
        ) {
            payloadContentContainer.removeAllViews()
            payloadContentContainer.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_payload_heading)
                textSize = 12f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (expired) secondaryText else pal.titleText)
                setPadding(0, (2 * density).toInt(), 0, smallPad / 2)
            })

            if (payload != null && preparedFields.isNotEmpty()) {
                val codeBgColor = if (isDark) Color.argb(24, 255, 255, 255) else Color.argb(16, 0, 0, 0)
                val quoteAccentColor = if (expired) secondaryText else Color.argb(
                    153,
                    Color.red(pal.primary),
                    Color.green(pal.primary),
                    Color.blue(pal.primary)
                )
                preparedFields.forEach { prepared ->
                    val field = prepared.field
                    val isJson = prepared.isJson
                    val isMarkdown = prepared.isMarkdown
                    val box = LinearLayout(context).apply {
                        orientation = LinearLayout.VERTICAL
                        background = GradientDrawable().apply {
                            setColor(if (expired) surfaceColor else pal.appBackground)
                            setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
                            cornerRadius = 8f * density
                        }
                        setPadding(smallPad, smallPad, smallPad, smallPad)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { bottomMargin = smallPad }
                    }

                    // Field header row: label on left, Copy Full Text button + optional Markdown toggle on right (#487, #545)
                    val headerRow = LinearLayout(context).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(0, 0, 0, (6 * density).toInt())
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        )
                    }
                    headerRow.addView(TextView(context).apply {
                        text = field.label
                        textSize = 11f
                        typeface = Typeface.DEFAULT_BOLD
                        setTextColor(secondaryText)
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    })

                    // 1-tap full untruncated Copy button (#545)
                    val copyBtn = TextView(context).apply {
                        text = lctx.getString(R.string.detail_payload_copy)
                        textSize = 10f
                        typeface = Typeface.DEFAULT_BOLD
                        setTextColor(secondaryText)
                        val padH = (8 * density).toInt()
                        val padV = (3 * density).toInt()
                        setPadding(padH, padV, padH, padV)
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = 999f * density
                            setColor(surfaceColor)
                            setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
                        }
                        contentDescription = lctx.getString(R.string.detail_payload_copy_a11y)
                        tag = "detailPayloadCopyButton"
                        isClickable = true
                        isFocusable = true
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply {
                            if (isMarkdown) marginEnd = (6 * density).toInt()
                        }
                        setOnClickListener { btn ->
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText(field.label, field.value))
                            (btn as? TextView)?.text = lctx.getString(R.string.detail_payload_copied)
                            mainHandler.postDelayed({
                                if (currentEvent?.id == expectedEventId) {
                                    (btn as? TextView)?.text = lctx.getString(R.string.detail_payload_copy)
                                }
                            }, 1500L)
                        }
                    }
                    headerRow.addView(copyBtn)

                    if (isMarkdown) {
                        val togglePill = LinearLayout(context).apply {
                            orientation = LinearLayout.HORIZONTAL
                            gravity = Gravity.CENTER_VERTICAL
                            val pillPad = (2 * density).toInt().coerceAtLeast(2)
                            setPadding(pillPad, pillPad, pillPad, pillPad)
                            background = GradientDrawable().apply {
                                shape = GradientDrawable.RECTANGLE
                                cornerRadius = 999f * density
                                setColor(surfaceColor)
                                setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
                            }
                            contentDescription = lctx.getString(R.string.detail_payload_toggle_a11y)
                            isClickable = true
                            isFocusable = true
                            setOnClickListener {
                                state.toggleRawPayload()
                                render()
                            }
                        }
                        val renderedActive = !state.showRawPayload
                        val segPadH = (7 * density).toInt()
                        val segPadV = (3 * density).toInt()
                        togglePill.addView(TextView(context).apply {
                            text = lctx.getString(R.string.detail_payload_mode_rendered)
                            textSize = 10f
                            typeface = if (renderedActive) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                            setTextColor(if (renderedActive) Color.WHITE else secondaryText)
                            setPadding(segPadH, segPadV, segPadH, segPadV)
                            if (renderedActive) {
                                background = GradientDrawable().apply {
                                    shape = GradientDrawable.RECTANGLE
                                    cornerRadius = 999f * density
                                    setColor(if (expired) secondaryText else pal.primary)
                                }
                            }
                        })
                        togglePill.addView(TextView(context).apply {
                            text = lctx.getString(R.string.detail_payload_mode_raw)
                            textSize = 10f
                            typeface = if (!renderedActive) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                            setTextColor(if (!renderedActive) Color.WHITE else secondaryText)
                            setPadding(segPadH, segPadV, segPadH, segPadV)
                            if (!renderedActive) {
                                background = GradientDrawable().apply {
                                    shape = GradientDrawable.RECTANGLE
                                    cornerRadius = 999f * density
                                    setColor(if (expired) secondaryText else pal.primary)
                                }
                            }
                        })
                        headerRow.addView(togglePill)
                    }
                    box.addView(headerRow)

                    if (isMarkdown && !state.showRawPayload && prepared.parsedMarkdown != null) {
                        val mdStyle = SafeMarkdownStyle(
                            primaryTextColor = primaryText,
                            secondaryTextColor = secondaryText,
                            linkColor = linkColor,
                            codeBackgroundColor = codeBgColor,
                            quoteAccentColor = quoteAccentColor,
                            density = density
                        )
                        val contentRow = LinearLayout(context).apply {
                            orientation = LinearLayout.HORIZONTAL
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            )
                        }
                        contentRow.addView(View(context).apply {
                            background = GradientDrawable().apply {
                                shape = GradientDrawable.RECTANGLE
                                cornerRadius = 2f * density
                                setColor(borderColor)
                            }
                            layoutParams = LinearLayout.LayoutParams(
                                (3 * density).toInt().coerceAtLeast(2),
                                LinearLayout.LayoutParams.MATCH_PARENT
                            ).apply {
                                marginEnd = (8 * density).toInt()
                            }
                        })
                        val parsedDoc = prepared.parsedMarkdown
                        val hasTable = parsedDoc.blocks.any { it is SafeMarkdownBlock.Table }
                        if (!hasTable) {
                            contentRow.addView(TextView(context).apply {
                                breakStrategy = LineBreaker.BREAK_STRATEGY_SIMPLE
                                hyphenationFrequency = Layout.HYPHENATION_FREQUENCY_NONE
                                SafeMarkdownRenderer.configureRenderedMarkdownTextView(
                                    textView = this,
                                    renderedText = SafeMarkdownRenderer.renderBlocksToSpannable(
                                        blocks = parsedDoc.blocks,
                                        style = mdStyle,
                                        onLinkClick = { url -> onOpenMarkdownUrl(url) }
                                    ),
                                    primaryTextColor = primaryText
                                )
                                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            })
                        } else {
                            val blocksColumn = LinearLayout(context).apply {
                                orientation = LinearLayout.VERTICAL
                                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            }
                            val proseSegment = mutableListOf<SafeMarkdownBlock>()
                            fun flushProseSegment() {
                                if (proseSegment.isEmpty()) return
                                blocksColumn.addView(TextView(context).apply {
                                    breakStrategy = LineBreaker.BREAK_STRATEGY_SIMPLE
                                    hyphenationFrequency = Layout.HYPHENATION_FREQUENCY_NONE
                                    SafeMarkdownRenderer.configureRenderedMarkdownTextView(
                                        textView = this,
                                        renderedText = SafeMarkdownRenderer.renderBlocksToSpannable(
                                            blocks = proseSegment.toList(),
                                            style = mdStyle,
                                            onLinkClick = { url -> onOpenMarkdownUrl(url) }
                                        ),
                                        primaryTextColor = primaryText
                                    )
                                    layoutParams = LinearLayout.LayoutParams(
                                        LinearLayout.LayoutParams.MATCH_PARENT,
                                        LinearLayout.LayoutParams.WRAP_CONTENT
                                    ).apply { bottomMargin = (6 * density).toInt() }
                                })
                                proseSegment.clear()
                            }
                            for (block in parsedDoc.blocks) {
                                if (block is SafeMarkdownBlock.Table) {
                                    flushProseSegment()
                                    blocksColumn.addView(
                                        buildNativeMarkdownTableView(
                                            table = block,
                                            style = mdStyle,
                                            primaryTextColor = primaryText,
                                            borderColor = borderColor,
                                            headerBgColor = codeBgColor,
                                            zebraBgColor = if (isDark) Color.argb(12, 255, 255, 255) else Color.argb(8, 0, 0, 0),
                                            density = density
                                        )
                                    )
                                } else {
                                    proseSegment.add(block)
                                }
                            }
                            flushProseSegment()
                            contentRow.addView(blocksColumn)
                        }
                        box.addView(contentRow)
                    } else {
                        val chunks = prepared.quotedChunks
                        val allowInlineSelect = chunks.size == 1 &&
                            field.value.length <= PayloadTextChunker.DEFAULT_CHUNK_MAX_CHARS
                        chunks.forEach { chunkText ->
                            box.addView(TextView(context).apply {
                                text = chunkText
                                textSize = if (isJson) 12f else 13f
                                typeface = Typeface.MONOSPACE
                                setTextColor(primaryText)
                                breakStrategy = LineBreaker.BREAK_STRATEGY_SIMPLE
                                hyphenationFrequency = Layout.HYPHENATION_FREQUENCY_NONE
                                tag = "detailPayloadChunkText"
                                if (allowInlineSelect) {
                                    setTextIsSelectable(true)
                                }
                            })
                        }
                    }
                    payloadContentContainer.addView(box)
                }
                if (payload.truncated) {
                    payloadContentContainer.addView(TextView(context).apply {
                        text = lctx.getString(R.string.detail_payload_truncated)
                        textSize = 11f
                        setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
                        setPadding(0, 0, 0, smallPad)
                    })
                }
            } else {
                payloadContentContainer.addView(TextView(context).apply {
                    text = lctx.getString(R.string.detail_payload_empty)
                    textSize = 12f
                    setTextColor(secondaryText)
                    setPadding(0, 0, 0, smallPad)
                })
            }
        }

        fun ensurePayloadPopulated() {
            if (payloadPopulated) return
            payloadPopulated = true
            cancelPayloadPrep()
            val payload = evt.payload
            if (payload == null || payload.fields.isEmpty()) {
                bindPreparedPayload(payload, emptyList())
                return
            }
            val showRaw = state.showRawPayload
            if (!PayloadTextChunker.needsAsyncPrep(payload.fields)) {
                bindPreparedPayload(payload, prepareFields(payload, showRaw))
                return
            }
            // Off-main-thread prep for large payloads (> 8,192 chars) (#545)
            payloadLoadingInFlight = true
            payloadContentContainer.removeAllViews()
            payloadContentContainer.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_payload_loading)
                textSize = 12f
                setTextColor(secondaryText)
                tag = "detailPayloadLoadingText"
                setPadding(0, (4 * density).toInt(), 0, smallPad)
            })
            payloadPrepJob = viewScope.launch {
                val prepared = withContext(Dispatchers.Default) {
                    prepareFields(payload, showRaw)
                }
                if (currentEvent?.id != expectedEventId || cardState?.isPayloadExpanded != true) {
                    return@launch
                }
                payloadLoadingInFlight = false
                bindPreparedPayload(payload, prepared)
            }
        }

        fun applyPayloadExpandedUi(expanded: Boolean) {
            val label = lctx.getString(
                if (expanded) R.string.detail_payload_collapse else R.string.detail_payload_expand
            )
            val stateDesc = lctx.getString(
                if (expanded) R.string.detail_payload_state_expanded else R.string.detail_payload_state_collapsed
            )
            toggleLabelView.text = label
            toggleChevronView.text = if (expanded) "▴" else "▾"
            payloadToggleRow.contentDescription = label
            payloadToggleRow.isSelected = expanded
            ViewCompat.setStateDescription(payloadToggleRow, stateDesc)
            payloadContentContainer.visibility = if (expanded) View.VISIBLE else View.GONE
            if (expanded) {
                ensurePayloadPopulated()
            } else if (payloadLoadingInFlight) {
                cancelPayloadPrep()
                payloadLoadingInFlight = false
                payloadPopulated = false
                payloadContentContainer.removeAllViews()
            }
        }
        payloadToggleRow.setOnClickListener {
            val expanded = state.togglePayloadExpanded()
            applyPayloadExpandedUi(expanded)
        }
        bodyContent.addView(payloadToggleRow)
        applyPayloadExpandedUi(state.isPayloadExpanded)
        bodyContent.addView(payloadContentContainer)

        // Metadata section
        bodyContent.addView(makeDivider(borderColor, medPad))
        val ghIdentity = evt.githubLogin?.trim()?.takeIf { it.isNotEmpty() }
        bodyContent.addView(metaLine(lctx.getString(R.string.detail_label_caller), evt.caller, secondaryText))
        if (ghIdentity != null) {
            bodyContent.addView(metaLine(lctx.getString(R.string.detail_label_github), ghIdentity, secondaryText))
        }
        if (!evt.rawAction.isNullOrBlank()) {
            bodyContent.addView(metaLine(lctx.getString(R.string.detail_label_request), evt.rawAction, secondaryText))
        }
        bodyContent.addView(metaLine(lctx.getString(R.string.detail_label_event_id), evt.id, secondaryText))
        val expiryText = if (expired) lctx.getString(R.string.detail_expired_label) else evt.expiry
        bodyContent.addView(metaLine(lctx.getString(R.string.detail_label_expires), expiryText, secondaryText))

        // Action bar theme
        actionBar.background = GradientDrawable().apply {
            setColor(surfaceColor)
        }
        actionBar.setPadding(
            (14 * density).toInt(),
            (10 * density).toInt(),
            (14 * density).toInt(),
            (12 * density).toInt()
        )
        // Top border divider via foreground padding line
        swipeFeedbackText.text = state.swipeFeedback.orEmpty()
        swipeFeedbackText.setTextColor(Color.parseColor(SemanticColors.errorTextHex(isDark)))
        swipeFeedbackText.visibility = if (state.swipeFeedback.isNullOrBlank()) View.GONE else View.VISIBLE

        collapseBtn.text = lctx.getString(R.string.action_collapse)
        collapseBtn.setTextColor(primaryText)
        collapseBtn.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 10f * density
            setColor(if (isDark) Color.parseColor("#1F2430") else Color.parseColor("#F3F4F6"))
            setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
        }
        updateActionButtons()
    }

    private fun updateActionButtons() {
        val state = cardState ?: return
        val lctx = AppLocalizer.contextFor(context, language)
        val disabled = state.isExpired || state.isSigning
        val disabledBg = if (isDark) Color.parseColor("#374151") else Color.parseColor("#D1D5DB")
        val disabledFg = if (isDark) Color.parseColor("#9CA3AF") else Color.parseColor("#6B7280")

        approveBtn.text = if (state.isSigning) lctx.getString(R.string.detail_verifying) else "✓"
        approveBtn.contentDescription = lctx.getString(R.string.detail_cd_approve)
        approveBtn.isEnabled = !disabled
        approveBtn.setTextColor(if (disabled) disabledFg else Color.WHITE)
        approveBtn.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 10f * density
            setColor(if (disabled) disabledBg else Color.parseColor(SemanticColors.APPROVE_BUTTON_HEX))
        }

        denyBtn.text = "✗"
        denyBtn.contentDescription = lctx.getString(R.string.detail_cd_deny)
        denyBtn.isEnabled = !disabled
        denyBtn.setTextColor(if (disabled) disabledFg else Color.WHITE)
        denyBtn.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 10f * density
            setColor(if (disabled) disabledBg else Color.parseColor(SemanticColors.DENY_BUTTON_HEX))
        }
    }

    private fun makeDivider(color: Int, topMarginPx: Int): View = View(context).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            (1 * density).toInt().coerceAtLeast(1)
        ).apply {
            topMargin = topMarginPx
            bottomMargin = (4 * density).toInt()
        }
    }

    private fun applyGitHubLinkSpans(
        textView: TextView,
        rawText: String,
        target: GitHubTargetLink?,
        linkColor: Int
    ) {
        val ranges = target?.let { GitHubTargetLink.findReferenceRanges(rawText, it) }.orEmpty()
        if (target == null || ranges.isEmpty()) {
            textView.text = rawText
            return
        }
        val spannable = SpannableString(rawText)
        for (range in ranges) {
            spannable.setSpan(
                object : ClickableSpan() {
                    override fun onClick(widget: View) {
                        val validUrl = GitHubTargetLink.validatedWebUrl(target.url) ?: return
                        onOpenExternalUrl(validUrl)
                    }

                    override fun updateDrawState(ds: TextPaint) {
                        super.updateDrawState(ds)
                        ds.color = linkColor
                        ds.isUnderlineText = true
                    }
                },
                range.first,
                range.last + 1,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            )
        }
        textView.text = spannable
        textView.movementMethod = LinkMovementMethod.getInstance()
        textView.highlightColor = Color.TRANSPARENT
    }

    private fun metaLine(label: String, value: String, color: Int): TextView = TextView(context).apply {
        text = "$label: $value"
        textSize = 12f
        setTextColor(color)
        setPadding(0, (2 * density).toInt(), 0, (2 * density).toInt())
    }

    // Whole-card horizontal swipe handling (does not interfere with vertical payload scrolling)

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        val state = cardState ?: return super.onInterceptTouchEvent(ev)
        if (state.isExpired || state.isSigning) return super.onInterceptTouchEvent(ev)
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downRawX = ev.rawX
                downRawY = ev.rawY
                state.isDraggingHorizontally = false
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = ev.rawX - downRawX
                val dy = ev.rawY - downRawY
                if (InlineExpandedCardPolicy.isHorizontalSwipeStart(dx, dy, touchSlop)) {
                    state.isDraggingHorizontally = true
                    state.swipeFeedback = null
                    swipeFeedbackText.visibility = View.GONE
                    parent?.requestDisallowInterceptTouchEvent(true)
                    return true
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                state.isDraggingHorizontally = false
            }
        }
        return super.onInterceptTouchEvent(ev)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val evt = currentEvent ?: return true
        val state = cardState ?: return true
        if (state.isExpired || state.isSigning) return true

        val lctx = AppLocalizer.contextFor(context, language)
        val isLocked = evt.risk == RiskLevel.RED

        when (event.actionMasked) {
            MotionEvent.ACTION_MOVE -> {
                val dx = event.rawX - downRawX
                val dy = event.rawY - downRawY
                if (!state.isDraggingHorizontally) {
                    if (!InlineExpandedCardPolicy.isHorizontalSwipeStart(dx, dy, touchSlop)) {
                        return true
                    }
                    state.isDraggingHorizontally = true
                    state.swipeFeedback = null
                    swipeFeedbackText.visibility = View.GONE
                    parent?.requestDisallowInterceptTouchEvent(true)
                }
                val intendedDecision = if (dx > 0f) {
                    InlineExpandedCardPolicy.rightSwipeDecision(swapSwipeDirection)
                } else {
                    InlineExpandedCardPolicy.leftSwipeDecision(swapSwipeDirection)
                }
                val offset = InlineExpandedCardPolicy.clampedDragOffset(dx, isLocked, intendedDecision, density)
                state.dragOffsetX = offset
                cardContainer.translationX = offset
                cardContainer.rotation = (offset / cardContainer.width.coerceAtLeast(1)) * 4f
                updateSwipeStamp(offset, isLocked, intendedDecision, lctx)
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (!state.isDraggingHorizontally) {
                    animateSnapBack()
                    return true
                }
                val dx = event.rawX - downRawX
                val intendedDecision = if (dx > 0f) {
                    InlineExpandedCardPolicy.rightSwipeDecision(swapSwipeDirection)
                } else {
                    InlineExpandedCardPolicy.leftSwipeDecision(swapSwipeDirection)
                }
                if (isLocked && intendedDecision == DecisionKind.APPROVE) {
                    state.resetDrag()
                    state.swipeFeedback = lctx.getString(R.string.detail_locked_swipe_feedback)
                    swipeFeedbackText.text = state.swipeFeedback
                    swipeFeedbackText.visibility = View.VISIBLE
                    animateSnapBack()
                    return true
                }
                val cardWidth = cardContainer.width.toFloat().coerceAtLeast(1f)
                val threshold = InlineExpandedCardPolicy.swipeThresholdPx(cardWidth, density)
                if (abs(dx) >= threshold && !state.isExpired && !evt.isExpired()) {
                    val targetId = evt.id
                    val generation = state.beginSwipeDecision()
                    val exitX = (if (dx > 0f) 1f else -1f) * cardWidth * 1.25f
                    cardContainer.animate()
                        .translationX(exitX)
                        .setDuration(180L)
                        .setInterpolator(DecelerateInterpolator())
                        .start()
                    val runnable = Runnable {
                        pendingSwipeRunnable = null
                        val current = currentEvent
                        val st = cardState
                        if (current == null || st == null || !st.shouldExecuteDelayedDecision(targetId, generation)) {
                            animateSnapBack()
                            return@Runnable
                        }
                        if (current.isExpired()) {
                            markExpiredInert(notifyCallback = true)
                            return@Runnable
                        }
                        triggerDecision(intendedDecision)
                    }
                    pendingSwipeRunnable = runnable
                    mainHandler.postDelayed(runnable, 180L)
                } else {
                    state.resetDrag()
                    animateSnapBack()
                }
                return true
            }
        }
        return true
    }

    private fun updateSwipeStamp(
        dragOffsetX: Float,
        isLocked: Boolean,
        intendedDecision: DecisionKind,
        lctx: Context
    ) {
        if (!InlineExpandedCardPolicy.shouldShowSwipeStamp(dragOffsetX, cardState?.isExpired == true, density)) {
            stampView.visibility = View.GONE
            return
        }
        val isRight = dragOffsetX > 0f
        val lockedAttempt = isLocked && intendedDecision == DecisionKind.APPROVE
        val accentHex = when {
            lockedAttempt -> SemanticColors.riskColorHex(RiskLevel.ORANGE, isDark)
            intendedDecision == DecisionKind.APPROVE -> SemanticColors.APPROVE_BUTTON_HEX
            else -> SemanticColors.DENY_BUTTON_HEX
        }
        val accentColor = Color.parseColor(accentHex)
        stampView.text = when {
            lockedAttempt -> lctx.getString(R.string.risk_red)
            intendedDecision == DecisionKind.APPROVE -> "✓"
            else -> "✗"
        }
        stampView.setTextColor(accentColor)
        stampView.background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 8f * density
            setColor(Color.argb(56, Color.red(accentColor), Color.green(accentColor), Color.blue(accentColor)))
            setStroke((2 * density).toInt().coerceAtLeast(2), accentColor)
        }
        stampView.layoutParams = (stampView.layoutParams as LayoutParams).apply {
            gravity = Gravity.TOP or (if (isRight) Gravity.END else Gravity.START)
        }
        stampView.rotation = if (isRight) 8f else -8f
        stampView.alpha = InlineExpandedCardPolicy.swipeStampAlpha(dragOffsetX, density)
        stampView.visibility = View.VISIBLE
    }

    private fun animateSnapBack() {
        stampView.visibility = View.GONE
        cardContainer.animate()
            .translationX(0f)
            .rotation(0f)
            .setDuration(220L)
            .setInterpolator(DecelerateInterpolator())
            .start()
    }

    private fun buildNativeMarkdownTableView(
        table: SafeMarkdownBlock.Table,
        style: SafeMarkdownStyle,
        primaryTextColor: Int,
        borderColor: Int,
        headerBgColor: Int,
        zebraBgColor: Int,
        density: Float
    ): View {
        val scrollView = MarkdownTableHorizontalScrollView(context).apply {
            isHorizontalScrollBarEnabled = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (4 * density).toInt()
                bottomMargin = (6 * density).toInt()
            }
        }
        val tableLayout = TableLayout(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT)
                setStroke((1 * density).toInt().coerceAtLeast(1), borderColor)
                cornerRadius = 6f * density
            }
            val padPx = (1 * density).toInt().coerceAtLeast(1)
            setPadding(padPx, padPx, padPx, padPx)
        }

        val cellPadH = (8 * density).toInt()
        val cellPadV = (5 * density).toInt()
        val cellMaxWidth = (220 * density).toInt()
        val cellMinWidth = (56 * density).toInt()

        fun gravityFor(colIndex: Int): Int {
            val align = if (colIndex < table.alignments.size) {
                table.alignments[colIndex]
            } else {
                SafeMarkdownTableAlignment.LEFT
            }
            return when (align) {
                SafeMarkdownTableAlignment.LEFT -> Gravity.START or Gravity.TOP
                SafeMarkdownTableAlignment.CENTER -> Gravity.CENTER_HORIZONTAL or Gravity.TOP
                SafeMarkdownTableAlignment.RIGHT -> Gravity.END or Gravity.TOP
            }
        }

        fun buildRow(
            cells: List<List<SafeMarkdownInline>>,
            isHeader: Boolean,
            rowBgColor: Int
        ): TableRow {
            return TableRow(context).apply {
                setBackgroundColor(rowBgColor)
                for (colIndex in table.headers.indices) {
                    val cellInlines = if (colIndex < cells.size) cells[colIndex] else emptyList()
                    val cellView = TextView(context).apply {
                        SafeMarkdownRenderer.configureRenderedMarkdownTextView(
                            textView = this,
                            renderedText = SafeMarkdownRenderer.renderInlinesToSpannable(
                                inlines = cellInlines,
                                style = style,
                                bold = isHeader,
                                onLinkClick = { url -> onOpenMarkdownUrl(url) }
                            ),
                            primaryTextColor = primaryTextColor
                        )
                        textSize = 12f
                        gravity = gravityFor(colIndex)
                        minWidth = cellMinWidth
                        maxWidth = cellMaxWidth
                        setPadding(cellPadH, cellPadV, cellPadH, cellPadV)
                    }
                    addView(cellView)
                }
            }
        }

        tableLayout.addView(buildRow(table.headers, isHeader = true, rowBgColor = headerBgColor))
        table.rows.forEachIndexed { rowIdx, rowCells ->
            tableLayout.addView(View(context).apply {
                setBackgroundColor(borderColor)
                layoutParams = TableLayout.LayoutParams(
                    TableLayout.LayoutParams.MATCH_PARENT,
                    (1 * density).toInt().coerceAtLeast(1)
                )
            })
            val rowBg = if (rowIdx % 2 == 1) zebraBgColor else Color.TRANSPARENT
            tableLayout.addView(buildRow(rowCells, isHeader = false, rowBgColor = rowBg))
        }

        scrollView.addView(tableLayout)
        return scrollView
    }
}

/**
 * HorizontalScrollView for wide GFM Markdown tables (`#489` B5 F1).
 * Claims horizontal touch gestures from ancestor card swipe handlers whenever
 * the table can actually scroll horizontally, preventing accidental approve/reject
 * swipes while panning wide tables.
 */
internal class MarkdownTableHorizontalScrollView(context: Context) : HorizontalScrollView(context) {
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val canScroll = canScrollHorizontally(-1) || canScrollHorizontally(1)
        val disallow = decideDisallowParentIntercept(ev.actionMasked, canScroll)
        if (disallow != null) {
            parent?.requestDisallowInterceptTouchEvent(disallow)
        }
        return super.dispatchTouchEvent(ev)
    }

    companion object {
        internal fun decideDisallowParentIntercept(
            actionMasked: Int,
            canScrollHorizontally: Boolean
        ): Boolean? = when (actionMasked) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> if (canScrollHorizontally) true else null
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> false
            else -> null
        }

        internal fun applyTouchInterceptPolicy(
            actionMasked: Int,
            canScrollHorizontally: Boolean,
            requestDisallowIntercept: (Boolean) -> Unit
        ) {
            val decision = decideDisallowParentIntercept(actionMasked, canScrollHorizontally)
            if (decision != null) {
                requestDisallowIntercept(decision)
            }
        }
    }
}
