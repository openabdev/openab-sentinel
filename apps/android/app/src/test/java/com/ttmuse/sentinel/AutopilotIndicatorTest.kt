package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.AutopilotIndicatorFormatter
import com.ttmuse.sentinel.model.AutopilotIndicatorState
import com.ttmuse.sentinel.model.AutopilotIndicatorStrings
import com.ttmuse.sentinel.model.AutopilotIndicatorTone
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.SemanticColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutopilotIndicatorTest {

    private fun status(
        mode: AutopilotMode,
        pendingWindowSecs: Long = 0L,
        orangeLocked: Boolean = true,
        policyGeneration: Long = 1L
    ) = AutopilotStatusResponse(
        mode = mode,
        diskMode = mode,
        overridden = false,
        pendingWindowSecs = pendingWindowSecs,
        policyGeneration = policyGeneration,
        orangeLocked = orangeLocked,
        activeScope = emptyList()
    )

    @Test
    fun greenModeUsesServerReportedWindowSecondsWithoutHardcodedDefaults() {
        val presentation = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.GREEN, pendingWindowSecs = 47L, orangeLocked = true),
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.ON_GREEN, presentation.state)
        assertEquals(AutopilotIndicatorTone.GREEN, presentation.tone)
        assertTrue(presentation.isActive)
        assertEquals(AutopilotMode.GREEN, presentation.mode)
        assertEquals(47L, presentation.pendingWindowSecs)
        assertEquals("Green · 47 s", presentation.labelText)
        assertEquals("Autopilot status: Green, 47 seconds pending window", presentation.contentDescription)
    }

    @Test
    fun greenModeWithZeroWindowOmitsDurationInsteadOfInventingDefault() {
        val presentation = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.GREEN, pendingWindowSecs = 0L),
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.ON_GREEN, presentation.state)
        assertTrue(presentation.isActive)
        assertNull(presentation.pendingWindowSecs)
        assertEquals("Green", presentation.labelText)
        assertFalse(presentation.labelText.contains("15"))
        assertFalse(presentation.labelText.contains("30"))
        assertEquals("Autopilot status: Green", presentation.contentDescription)
    }

    @Test
    fun offModeIsDistinctAndNotActive() {
        val presentation = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.OFF, pendingWindowSecs = 47L, orangeLocked = true),
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.OFF, presentation.state)
        assertEquals(AutopilotIndicatorTone.GREY, presentation.tone)
        assertFalse(presentation.isActive)
        assertEquals(AutopilotMode.OFF, presentation.mode)
        assertEquals("Autopilot Off", presentation.labelText)
        assertEquals("Autopilot status: Off", presentation.contentDescription)
    }

    @Test
    fun orangeLockedIsDistinctFromOnAndOff() {
        val locked = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.ORANGE, pendingWindowSecs = 47L, orangeLocked = true),
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.LOCKED, locked.state)
        assertEquals(AutopilotIndicatorTone.AMBER, locked.tone)
        assertFalse(locked.isActive)
        assertTrue(locked.orangeLocked)
        assertEquals("Orange Locked", locked.labelText)
        assertEquals("Autopilot status: Orange, locked off", locked.contentDescription)

        val unlocked = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.ORANGE, pendingWindowSecs = 47L, orangeLocked = false),
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.LOCKED, unlocked.state)
        assertEquals(AutopilotIndicatorTone.AMBER, unlocked.tone)
        assertFalse(unlocked.isActive)
        assertFalse(unlocked.orangeLocked)
        assertEquals("Orange", unlocked.labelText)
        assertEquals("Autopilot status: Orange", unlocked.contentDescription)
    }

    @Test
    fun unavailableWhenDisconnectedUnpairedOrDemoMode() {
        val unpaired = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.GREEN, pendingWindowSecs = 47L),
            isPaired = false,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.UNAVAILABLE, unpaired.state)
        assertEquals(AutopilotIndicatorTone.GREY, unpaired.tone)
        assertFalse(unpaired.isActive)
        assertNull(unpaired.mode)
        assertNull(unpaired.pendingWindowSecs)
        assertEquals("Autopilot —", unpaired.labelText)

        val demo = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.GREEN, pendingWindowSecs = 47L),
            isPaired = true,
            isDemoMode = true
        )
        assertEquals(AutopilotIndicatorState.UNAVAILABLE, demo.state)
        assertFalse(demo.isActive)

        val missingStatus = AutopilotIndicatorFormatter.present(
            status = null,
            isPaired = true,
            isDemoMode = false
        )
        assertEquals(AutopilotIndicatorState.UNAVAILABLE, missingStatus.state)
        assertFalse(missingStatus.isActive)
    }

    @Test
    fun customLocalizedStringsAreRespected() {
        val zhStrings = AutopilotIndicatorStrings(
            greenLabel = "綠燈",
            greenWindowFormat = { secs -> "綠燈 · $secs 秒" },
            offLabel = "自動允許已關",
            orangeLockedLabel = "橘燈鎖定",
            orangeLabel = "橘燈",
            unavailableLabel = "自動允許 —",
            a11yGreen = "自動允許狀態：綠燈",
            a11yGreenWindowFormat = { secs -> "自動允許狀態：綠燈，待審視窗 $secs 秒" },
            a11yOff = "自動允許狀態：已關閉",
            a11yOrangeLocked = "自動允許狀態：橘燈已鎖定關閉",
            a11yOrange = "自動允許狀態：橘燈",
            a11yUnavailable = "自動允許狀態：無法取得"
        )
        val on = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.GREEN, pendingWindowSecs = 73L),
            isPaired = true,
            isDemoMode = false,
            strings = zhStrings
        )
        assertEquals("綠燈 · 73 秒", on.labelText)
        assertEquals("自動允許狀態：綠燈，待審視窗 73 秒", on.contentDescription)

        val off = AutopilotIndicatorFormatter.present(
            status = status(mode = AutopilotMode.OFF),
            isPaired = true,
            isDemoMode = false,
            strings = zhStrings
        )
        assertEquals("自動允許已關", off.labelText)
    }

    @Test
    fun semanticTonesAreVisuallyDistinctInLightAndDarkModes() {
        for (isDark in listOf(false, true)) {
            val greenDot = SemanticColors.autopilotDotHex(AutopilotIndicatorTone.GREEN, isDark)
            val amberDot = SemanticColors.autopilotDotHex(AutopilotIndicatorTone.AMBER, isDark)
            val greyDot = SemanticColors.autopilotDotHex(AutopilotIndicatorTone.GREY, isDark)
            assertTrue(greenDot != amberDot)
            assertTrue(greenDot != greyDot)
            assertTrue(amberDot != greyDot)

            val greenBg = SemanticColors.autopilotBgHex(AutopilotIndicatorTone.GREEN, isDark)
            val amberBg = SemanticColors.autopilotBgHex(AutopilotIndicatorTone.AMBER, isDark)
            val greyBg = SemanticColors.autopilotBgHex(AutopilotIndicatorTone.GREY, isDark)
            assertTrue(greenBg != amberBg)
            assertTrue(greenBg != greyBg)
        }
    }
}
