package com.ttmuse.sentinel.ui

import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.RiskLevel
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Pure, JVM-unit-testable state for [InlineExpandedCardView] mirroring iOS
 * `InlineExpandedCardState` (`#328` / `#331`).
 *
 * Guarantees `dragOffsetX` resets on every non-completion outcome, guards delayed
 * swipe callbacks against stale event/generation, and resets cleanly on A→B switches.
 */
data class InlineExpandedCardState(
    var activeEventId: String,
    var isExpired: Boolean,
    var isSigning: Boolean = false,
    var dragOffsetX: Float = 0f,
    var isDraggingHorizontally: Boolean = false,
    var swipeFeedback: String? = null,
    var swipeGeneration: Int = 0,
    var showRawPayload: Boolean = false,
    var isPayloadExpanded: Boolean = false
) {
    fun resetDrag() {
        dragOffsetX = 0f
        isDraggingHorizontally = false
        swipeGeneration += 1
    }

    fun markExpired() {
        isExpired = true
        isSigning = false
        resetDrag()
    }

    fun resetForEvent(id: String, isExpired: Boolean) {
        activeEventId = id
        this.isExpired = isExpired
        isSigning = false
        swipeFeedback = null
        showRawPayload = false
        isPayloadExpanded = false
        resetDrag()
    }

    fun togglePayloadExpanded(): Boolean {
        isPayloadExpanded = !isPayloadExpanded
        return isPayloadExpanded
    }

    fun applySameEventUpdate(risk: RiskLevel, isExpired: Boolean) {
        if (isExpired) {
            markExpired()
            return
        }
        if (risk == RiskLevel.RED && (isDraggingHorizontally || dragOffsetX != 0f)) {
            resetDrag()
        }
    }

    fun beginSwipeDecision(): Int {
        isDraggingHorizontally = false
        swipeGeneration += 1
        return swipeGeneration
    }

    fun shouldExecuteDelayedDecision(eventId: String, generation: Int): Boolean =
        activeEventId == eventId && swipeGeneration == generation && !isExpired

    fun finishDecision(eventStillPending: Boolean, expiredNow: Boolean) {
        isSigning = false
        if (expiredNow) {
            markExpired()
        } else if (eventStillPending) {
            resetDrag()
        }
    }

    fun toggleRawPayload() {
        showRawPayload = !showRawPayload
    }
}

/**
 * Pure gesture and display policy helpers for [InlineExpandedCardView].
 */
object InlineExpandedCardPolicy {
    fun leftSwipeDecision(swapSwipeDirection: Boolean): DecisionKind =
        if (swapSwipeDirection) DecisionKind.DENY else DecisionKind.APPROVE

    fun rightSwipeDecision(swapSwipeDirection: Boolean): DecisionKind =
        if (swapSwipeDirection) DecisionKind.APPROVE else DecisionKind.DENY

    fun isHorizontalSwipeStart(dx: Float, dy: Float, touchSlopPx: Float): Boolean =
        abs(dx) > touchSlopPx && abs(dx) > abs(dy) * 1.2f

    fun swipeThresholdPx(cardWidthPx: Float, density: Float): Float =
        max(85f * density, cardWidthPx * 0.26f)

    fun clampedDragOffset(
        dx: Float,
        isLocked: Boolean,
        intendedDecision: DecisionKind,
        density: Float
    ): Float {
        if (isLocked && intendedDecision == DecisionKind.APPROVE) {
            val sign = if (dx < 0f) -1f else 1f
            return sign * min(abs(dx) * 0.22f, 36f * density)
        }
        return dx
    }

    fun swipeStampAlpha(dragOffsetX: Float, density: Float): Float {
        val absDx = abs(dragOffsetX)
        val start = 16f * density
        val span = 70f * density
        return min(1f, max(0f, (absDx - start) / span))
    }

    fun shouldShowSwipeStamp(dragOffsetX: Float, isExpired: Boolean, density: Float): Boolean =
        !isExpired && abs(dragOffsetX) > 16f * density

    fun initialExpiredState(eventIsExpired: Boolean, forceExpired: Boolean): Boolean =
        forceExpired || eventIsExpired
}
