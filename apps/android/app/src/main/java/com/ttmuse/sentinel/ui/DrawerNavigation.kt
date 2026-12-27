package com.ttmuse.sentinel.ui

import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.store.LiveFeedState

/**
 * Main screen destinations switched inside the primary shell (#326).
 * Matches iOS `AppDestination` (`RootView.swift`).
 */
enum class DrawerDestination(val accessibilityId: String) {
    CARDS("drawerItem_cards"),
    HISTORY("drawerItem_history")
}

/**
 * Ordered entries in the hamburger side drawer (#326).
 * Order mirrors iOS 1-to-1:
 *   1. Cards (卡片)
 *   2. History (紀錄)
 *   3. Settings (設定)
 *   4. Simulate Event (模擬事件)
 *   5. Theme (主題)
 */
enum class DrawerMenuEntry(val accessibilityId: String) {
    CARDS("drawerItem_cards"),
    HISTORY("drawerItem_history"),
    SETTINGS("drawerItem_settings"),
    SIMULATE_EVENT("drawerItem_simulateEvent"),
    THEME("drawerItem_theme");

    companion object {
        val orderedEntries: List<DrawerMenuEntry> = listOf(
            CARDS,
            HISTORY,
            SETTINGS,
            SIMULATE_EVENT,
            THEME
        )
    }
}

/**
 * Action produced when the user taps a drawer entry.
 */
enum class DrawerAction {
    SHOW_CARDS,
    SHOW_HISTORY,
    OPEN_SETTINGS,
    SIMULATE_EVENT,
    TOGGLE_THEME
}

/**
 * Pure-Kotlin state model for the Android hamburger side drawer (#326),
 * enabling deterministic JVM unit testing without Android framework dependencies.
 */
class DrawerNavigationState(
    initialDestination: DrawerDestination = DrawerDestination.CARDS
) {
    var selectedDestination: DrawerDestination = initialDestination
        private set

    var isDrawerOpen: Boolean = false
        private set

    val entries: List<DrawerMenuEntry>
        get() = DrawerMenuEntry.orderedEntries

    fun openDrawer() {
        isDrawerOpen = true
    }

    fun closeDrawer() {
        isDrawerOpen = false
    }

    fun toggleDrawer() {
        isDrawerOpen = !isDrawerOpen
    }

    fun select(entry: DrawerMenuEntry): DrawerAction {
        val action = when (entry) {
            DrawerMenuEntry.CARDS -> {
                selectedDestination = DrawerDestination.CARDS
                DrawerAction.SHOW_CARDS
            }
            DrawerMenuEntry.HISTORY -> {
                selectedDestination = DrawerDestination.HISTORY
                DrawerAction.SHOW_HISTORY
            }
            DrawerMenuEntry.SETTINGS -> DrawerAction.OPEN_SETTINGS
            DrawerMenuEntry.SIMULATE_EVENT -> {
                selectedDestination = DrawerDestination.CARDS
                DrawerAction.SIMULATE_EVENT
            }
            DrawerMenuEntry.THEME -> DrawerAction.TOGGLE_THEME
        }
        isDrawerOpen = false
        return action
    }

    /**
     * Handles system back press: closes the drawer if open, otherwise returns
     * from History to Cards, otherwise reports unhandled so the Activity finishes.
     */
    fun handleBackPress(): Boolean {
        if (isDrawerOpen) {
            isDrawerOpen = false
            return true
        }
        if (selectedDestination != DrawerDestination.CARDS) {
            selectedDestination = DrawerDestination.CARDS
            return true
        }
        return false
    }

    companion object {
        /**
         * Matches iOS drawer quick toggle: `styleB` <-> `styleA`.
         * Any other layout theme (`styleC` / `styleD`) toggles back to `styleB` (default).
         */
        fun nextDrawerTheme(current: ThemeID): ThemeID =
            if (current == ThemeID.STYLE_B) ThemeID.STYLE_A else ThemeID.STYLE_B

        /**
         * Single entry point for expired-event discard routing (#327 R1 B5, #339).
         * Ownership of locally simulated events is decided by the explicit
         * [GateEvent.isLocalSimulated] source marker rather than ID membership alone,
         * preventing simulated events from ever leaking into [LiveFeedState]
         * (`decidedIds` / `expiredEventIds` / `retainedExpired`).
         */
        fun discardExpiredEvent(
            eventId: String,
            isDemoMode: Boolean,
            liveSimulatedEvents: MutableList<GateEvent>,
            liveFeedState: LiveFeedState,
            fallbackEvent: GateEvent? = null,
            nowEpochMs: Long = System.currentTimeMillis()
        ): ExpiredDiscardTarget {
            if (isDemoMode) return ExpiredDiscardTarget.DEMO
            val isMarkedSimulated = fallbackEvent?.isLocalSimulated == true ||
                liveSimulatedEvents.any { it.id == eventId && it.isLocalSimulated }
            if (isMarkedSimulated) {
                liveSimulatedEvents.removeAll { it.id == eventId && it.isLocalSimulated }
                return ExpiredDiscardTarget.LOCAL_SIMULATED
            }
            liveFeedState.discardExpiredEvent(
                eventId = eventId,
                fallbackEvent = fallbackEvent,
                nowEpochMs = nowEpochMs
            )
            return ExpiredDiscardTarget.LIVE
        }
    }
}

enum class ExpiredDiscardTarget {
    DEMO,
    LOCAL_SIMULATED,
    LIVE
}
