package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.ThemeID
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
}
