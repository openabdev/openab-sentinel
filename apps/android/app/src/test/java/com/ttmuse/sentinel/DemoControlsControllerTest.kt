package com.ttmuse.sentinel

import com.ttmuse.sentinel.ui.DemoControlsController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DemoControlsControllerTest {

    @Test
    fun seekBarDebouncesCommitsUntilStopTrackingTouch() {
        val previews = mutableListOf<Int>()
        val commits = mutableListOf<Int>()
        val controller = DemoControlsController(
            initialEnabled = true,
            initialRatePerHour = 6,
            onModeChanged = {},
            onRatePreview = { previews.add(it) },
            onRateCommitted = { commits.add(it) }
        )

        controller.onStartTrackingTouch()
        controller.onProgressChanged(progress = 7, fromUser = true)
        controller.onProgressChanged(progress = 11, fromUser = true)
        controller.onProgressChanged(progress = 14, fromUser = true)

        assertEquals(listOf(8, 12, 15), previews)
        assertTrue("onDemoRateChanged must not fire while dragging", commits.isEmpty())
        assertEquals(15, controller.previewRatePerHour)
        assertEquals(6, controller.committedRatePerHour)

        controller.onStopTrackingTouch(progress = 14)

        assertEquals(listOf(15), commits)
        assertEquals(15, controller.committedRatePerHour)
    }

    @Test
    fun programmaticProgressChangeUpdatesPreviewWithoutCommitting() {
        val previews = mutableListOf<Int>()
        val commits = mutableListOf<Int>()
        val controller = DemoControlsController(
            initialEnabled = true,
            initialRatePerHour = 6,
            onModeChanged = {},
            onRatePreview = { previews.add(it) },
            onRateCommitted = { commits.add(it) }
        )

        controller.onProgressChanged(progress = 9, fromUser = false)
        controller.onStopTrackingTouch(progress = 9)

        assertEquals(listOf(10), previews)
        assertTrue(commits.isEmpty())
        assertEquals(6, controller.committedRatePerHour)
    }

    @Test
    fun nonTouchUserInputCommitsImmediatelyWithoutTrackingSequence() {
        val previews = mutableListOf<Int>()
        val commits = mutableListOf<Int>()
        val controller = DemoControlsController(
            initialEnabled = true,
            initialRatePerHour = 6,
            onModeChanged = {},
            onRatePreview = { previews.add(it) },
            onRateCommitted = { commits.add(it) }
        )

        // Keyboard / DPAD / accessibility change with no start/stop touch sequence.
        controller.onProgressChanged(progress = 9, fromUser = true)
        assertEquals(listOf(10), previews)
        assertEquals(listOf(10), commits)
        assertEquals(10, controller.committedRatePerHour)

        // Must not leave stale tracking state that causes an unrelated stop to commit.
        controller.onStopTrackingTouch(progress = 14)
        assertEquals(listOf(10), commits)
        assertEquals(10, controller.committedRatePerHour)
    }

    @Test
    fun releasingAtSameRateDoesNotRecommit() {
        val commits = mutableListOf<Int>()
        val controller = DemoControlsController(
            initialEnabled = true,
            initialRatePerHour = 6,
            onModeChanged = {},
            onRatePreview = {},
            onRateCommitted = { commits.add(it) }
        )

        controller.onStartTrackingTouch()
        controller.onStopTrackingTouch(progress = 5)

        assertTrue(commits.isEmpty())
        assertEquals(6, controller.committedRatePerHour)
    }

    @Test
    fun toggleImmediatelyShowsAndHidesControlsAndNotifiesListener() {
        val modeEvents = mutableListOf<Boolean>()
        val controller = DemoControlsController(
            initialEnabled = false,
            initialRatePerHour = 6,
            onModeChanged = { modeEvents.add(it) },
            onRatePreview = {},
            onRateCommitted = {}
        )

        assertFalse(controller.controlsVisible)

        controller.onToggleChanged(true)
        assertTrue(controller.controlsVisible)

        controller.onToggleChanged(false)
        assertFalse(controller.controlsVisible)

        assertEquals(listOf(true, false), modeEvents)
    }
}
