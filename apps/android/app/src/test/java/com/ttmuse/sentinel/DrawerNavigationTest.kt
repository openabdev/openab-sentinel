package com.ttmuse.sentinel

import com.ttmuse.sentinel.demo.DemoEventGenerator
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.ui.ExpiredDiscardTarget
import com.ttmuse.sentinel.ui.DrawerAction
import com.ttmuse.sentinel.ui.DrawerDestination
import com.ttmuse.sentinel.ui.DrawerMenuEntry
import com.ttmuse.sentinel.ui.DrawerNavigationState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DrawerNavigationTest {

    @Test
    fun entriesMatchIosOrderAndAccessibilityIds() {
        val state = DrawerNavigationState()
        assertEquals(
            listOf(
                DrawerMenuEntry.CARDS,
                DrawerMenuEntry.HISTORY,
                DrawerMenuEntry.SETTINGS,
                DrawerMenuEntry.SIMULATE_EVENT,
                DrawerMenuEntry.THEME
            ),
            state.entries
        )
        assertEquals("drawerItem_cards", DrawerMenuEntry.CARDS.accessibilityId)
        assertEquals("drawerItem_history", DrawerMenuEntry.HISTORY.accessibilityId)
        assertEquals("drawerItem_settings", DrawerMenuEntry.SETTINGS.accessibilityId)
        assertEquals("drawerItem_simulateEvent", DrawerMenuEntry.SIMULATE_EVENT.accessibilityId)
        assertEquals("drawerItem_theme", DrawerMenuEntry.THEME.accessibilityId)
    }

    @Test
    fun drawerOpenCloseAndSelectionTransitions() {
        val state = DrawerNavigationState()
        assertEquals(DrawerDestination.CARDS, state.selectedDestination)
        assertFalse(state.isDrawerOpen)

        state.openDrawer()
        assertTrue(state.isDrawerOpen)

        val historyAction = state.select(DrawerMenuEntry.HISTORY)
        assertEquals(DrawerAction.SHOW_HISTORY, historyAction)
        assertEquals(DrawerDestination.HISTORY, state.selectedDestination)
        assertFalse(state.isDrawerOpen)

        state.openDrawer()
        val settingsAction = state.select(DrawerMenuEntry.SETTINGS)
        assertEquals(DrawerAction.OPEN_SETTINGS, settingsAction)
        assertEquals(DrawerDestination.HISTORY, state.selectedDestination)
        assertFalse(state.isDrawerOpen)

        state.openDrawer()
        val simAction = state.select(DrawerMenuEntry.SIMULATE_EVENT)
        assertEquals(DrawerAction.SIMULATE_EVENT, simAction)
        assertEquals(DrawerDestination.CARDS, state.selectedDestination)
        assertFalse(state.isDrawerOpen)

        state.openDrawer()
        val themeAction = state.select(DrawerMenuEntry.THEME)
        assertEquals(DrawerAction.TOGGLE_THEME, themeAction)
        assertFalse(state.isDrawerOpen)
    }

    @Test
    fun backPressClosesDrawerThenReturnsToCards() {
        val state = DrawerNavigationState()
        assertFalse(state.handleBackPress())

        state.openDrawer()
        state.select(DrawerMenuEntry.HISTORY)
        state.openDrawer()
        assertTrue(state.isDrawerOpen)

        assertTrue(state.handleBackPress())
        assertFalse(state.isDrawerOpen)
        assertEquals(DrawerDestination.HISTORY, state.selectedDestination)

        assertTrue(state.handleBackPress())
        assertEquals(DrawerDestination.CARDS, state.selectedDestination)

        assertFalse(state.handleBackPress())
    }

    @Test
    fun nextDrawerThemeMatchesIosStyleToggle() {
        assertEquals(ThemeID.STYLE_A, DrawerNavigationState.nextDrawerTheme(ThemeID.STYLE_B))
        assertEquals(ThemeID.STYLE_B, DrawerNavigationState.nextDrawerTheme(ThemeID.STYLE_A))
        assertEquals(ThemeID.STYLE_B, DrawerNavigationState.nextDrawerTheme(ThemeID.STYLE_C))
        assertEquals(ThemeID.STYLE_B, DrawerNavigationState.nextDrawerTheme(ThemeID.STYLE_D))
    }

    @Test
    fun liveSimulatedEventExpiryDoesNotPolluteLiveFeedStateOrDuplicate() {
        val liveFeedState = LiveFeedState()
        val realEvent = GateEvent(
            id = "evt_real_001",
            cursor = 1L,
            caller = "ci-bot",
            target = "org/repo",
            action = "merge",
            title = "Merge PR #1",
            reason = "Approved",
            payloadRef = "ref://1",
            scan = ScanSummary(),
            risk = RiskLevel.NONE,
            expiry = "2099-01-01T00:00:00Z",
            status = EventStatus.PENDING
        )
        val epoch = liveFeedState.resetFor("https://gate.example.com", initialInstanceId = "inst-1")
        liveFeedState.reconcileSnapshotIfActive(
            endpoint = "https://gate.example.com",
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(realEvent),
            latestCursor = 1L,
            instanceId = "inst-1"
        )

        val simEvent = GateEvent(
            id = "evt_demo_gen_101",
            cursor = 101L,
            caller = "demo-ci",
            target = "acme-widgets/checkout-api",
            action = "open",
            title = "Simulated event",
            reason = "Local simulation",
            payloadRef = "demo://events/101/body",
            scan = ScanSummary(),
            risk = RiskLevel.ORANGE,
            expiry = "2020-01-01T00:00:00Z",
            status = EventStatus.PENDING,
            source = EventSource.LOCAL_SIMULATED
        )
        val liveSimulatedEvents = mutableListOf(simEvent)

        val simResult = DrawerNavigationState.discardExpiredEvent(
            eventId = simEvent.id,
            isDemoMode = false,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = simEvent,
            nowEpochMs = 1_800_000_000_000L
        )

        assertEquals(ExpiredDiscardTarget.LOCAL_SIMULATED, simResult)
        assertTrue("Simulated event must be removed from liveSimulatedEvents", liveSimulatedEvents.isEmpty())
        assertFalse("Simulated event must never be marked expired in LiveFeedState", liveFeedState.isKnownExpired(simEvent.id))
        assertTrue("LiveFeedState retainedExpiredEvents must remain empty", liveFeedState.retainedExpiredEvents.isEmpty())
        assertEquals(listOf(realEvent.id), liveFeedState.currentEvents.map { it.id })
        assertEquals(listOf(realEvent.id), liveFeedState.displayEvents.map { it.id })

        // Verify real live events still route through LiveFeedState.discardExpiredEvent.
        val liveResult = DrawerNavigationState.discardExpiredEvent(
            eventId = realEvent.id,
            isDemoMode = false,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = realEvent,
            nowEpochMs = 1_800_000_000_000L
        )
        assertEquals(ExpiredDiscardTarget.LIVE, liveResult)
        assertTrue(liveFeedState.isKnownExpired(realEvent.id))
        assertEquals(listOf(realEvent.id), liveFeedState.retainedExpiredEvents.map { it.id })
    }

    @Test
    fun simulatedSourceMarkerIsolatesEvenWhenAbsentFromSimulatedList() {
        val liveFeedState = LiveFeedState()
        val epoch = liveFeedState.resetFor("https://gate.example.com", initialInstanceId = "inst-1")
        liveFeedState.reconcileSnapshotIfActive(
            endpoint = "https://gate.example.com",
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            latestCursor = 1L,
            instanceId = "inst-1"
        )

        val detachedSimEvent = GateEvent(
            id = "evt_detached_sim",
            cursor = 202L,
            caller = "demo-ci",
            target = "acme-widgets/checkout-api",
            action = "open",
            title = "Detached simulated event",
            reason = "Local simulation",
            payloadRef = "demo://events/202/body",
            scan = ScanSummary(),
            risk = RiskLevel.ORANGE,
            expiry = "2020-01-01T00:00:00Z",
            status = EventStatus.PENDING,
            source = EventSource.LOCAL_SIMULATED
        )
        val liveSimulatedEvents = mutableListOf<GateEvent>()

        val result = DrawerNavigationState.discardExpiredEvent(
            eventId = detachedSimEvent.id,
            isDemoMode = false,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = detachedSimEvent,
            nowEpochMs = 1_800_000_000_000L
        )

        assertEquals(ExpiredDiscardTarget.LOCAL_SIMULATED, result)
        assertFalse(liveFeedState.isKnownExpired(detachedSimEvent.id))
        assertTrue(liveFeedState.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun simulatedDiscardWithNullFallbackStillMatchesMarkedEventInList() {
        val liveFeedState = LiveFeedState()
        val simEvent = GateEvent(
            id = "evt_sim_no_fallback",
            cursor = 303L,
            caller = "demo-ci",
            target = "acme-widgets/checkout-api",
            action = "open",
            title = "Simulated without fallback",
            reason = "Local simulation",
            payloadRef = "demo://events/303/body",
            scan = ScanSummary(),
            risk = RiskLevel.NONE,
            expiry = "2020-01-01T00:00:00Z",
            status = EventStatus.PENDING,
            source = EventSource.LOCAL_SIMULATED
        )
        val liveSimulatedEvents = mutableListOf(simEvent)

        val result = DrawerNavigationState.discardExpiredEvent(
            eventId = simEvent.id,
            isDemoMode = false,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = null,
            nowEpochMs = 1_800_000_000_000L
        )

        assertEquals(ExpiredDiscardTarget.LOCAL_SIMULATED, result)
        assertTrue(liveSimulatedEvents.isEmpty())
        assertFalse(liveFeedState.isKnownExpired(simEvent.id))
        assertTrue(liveFeedState.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun liveEventWithoutSimulatedMarkerAlwaysRoutesToLiveFeedState() {
        val liveFeedState = LiveFeedState()
        val realEvent = GateEvent(
            id = "evt_real_unmarked",
            cursor = 404L,
            caller = "ci-bot",
            target = "org/repo",
            action = "merge",
            title = "Merge PR #404",
            reason = "Approved",
            payloadRef = "ref://404",
            scan = ScanSummary(),
            risk = RiskLevel.NONE,
            expiry = "2099-01-01T00:00:00Z",
            status = EventStatus.PENDING
        )
        val epoch = liveFeedState.resetFor("https://gate.example.com", initialInstanceId = "inst-1")
        liveFeedState.reconcileSnapshotIfActive(
            endpoint = "https://gate.example.com",
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(realEvent),
            latestCursor = 404L,
            instanceId = "inst-1"
        )
        assertEquals(EventSource.LIVE, realEvent.source)
        assertFalse(realEvent.isLocalSimulated)

        // Even if accidentally present in liveSimulatedEvents without LOCAL_SIMULATED marker,
        // routing must follow the explicit source marker and treat it as LIVE.
        val liveSimulatedEvents = mutableListOf(realEvent)

        val result = DrawerNavigationState.discardExpiredEvent(
            eventId = realEvent.id,
            isDemoMode = false,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = realEvent,
            nowEpochMs = 1_800_000_000_000L
        )

        assertEquals(ExpiredDiscardTarget.LIVE, result)
        assertTrue(liveFeedState.isKnownExpired(realEvent.id))
        assertEquals(listOf(realEvent.id), liveFeedState.retainedExpiredEvents.map { it.id })
        assertEquals(listOf(realEvent.id), liveSimulatedEvents.map { it.id })
    }

    @Test
    fun demoModeDiscardReturnsDemoWithoutTouchingLiveFeedStateOrSimulatedList() {
        val liveFeedState = LiveFeedState()
        val event = DemoEventGenerator().nextEvent()
        val liveSimulatedEvents = mutableListOf(event)

        val result = DrawerNavigationState.discardExpiredEvent(
            eventId = event.id,
            isDemoMode = true,
            liveSimulatedEvents = liveSimulatedEvents,
            liveFeedState = liveFeedState,
            fallbackEvent = event,
            nowEpochMs = 1_800_000_000_000L
        )

        assertEquals(ExpiredDiscardTarget.DEMO, result)
        assertFalse(liveFeedState.isKnownExpired(event.id))
        assertTrue(liveFeedState.retainedExpiredEvents.isEmpty())
        assertEquals(1, liveSimulatedEvents.size)
    }

    @Test
    fun demoEventGeneratorMarksEventsAsLocalSimulated() {
        val generator = DemoEventGenerator()
        val event = generator.nextEvent()
        assertEquals(EventSource.LOCAL_SIMULATED, event.source)
        assertTrue(event.isLocalSimulated)
    }
}
