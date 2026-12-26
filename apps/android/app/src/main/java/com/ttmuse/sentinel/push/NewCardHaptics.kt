package com.ttmuse.sentinel.push

import android.content.Context
import android.media.AudioManager
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent

/**
 * Pure policy helper checking whether the device state allows vibration feedback.
 */
object VibrationPolicy {
    fun shouldVibrate(ringerMode: Int, audioMode: Int): Boolean {
        val ringerAllows = ringerMode == AudioManager.RINGER_MODE_NORMAL ||
            ringerMode == AudioManager.RINGER_MODE_VIBRATE
        val notInCall = audioMode != AudioManager.MODE_IN_CALL &&
            audioMode != AudioManager.MODE_IN_COMMUNICATION
        return ringerAllows && notInCall
    }
}

/**
 * Tracks seen event IDs for the current active session so initial snapshots,
 * reconnect replays, list refreshes, duplicate frames, and state updates to
 * already-seen cards NEVER trigger spurious vibrations.
 */
class NewCardTracker {
    private val seenIds = mutableSetOf<String>()
    private var seeded = false

    val isSeeded: Boolean
        get() = seeded

    @Synchronized
    fun reset() {
        seenIds.clear()
        seeded = false
    }

    /**
     * Marks every event from an initial or reconnect snapshot as already seen.
     * Never returns events to vibrate for.
     */
    @Synchronized
    fun seedFromSnapshot(snapshot: List<GateEvent>) {
        snapshot.forEach { seenIds.add(it.id) }
        seeded = true
    }

    /**
     * Processes live WebSocket events and returns ONLY genuinely new PENDING events
     * that arrived after the session was seeded.
     */
    @Synchronized
    fun onLiveEvents(incoming: List<GateEvent>): List<GateEvent> {
        val newlyArrived = mutableListOf<GateEvent>()
        incoming.forEach { evt ->
            val isNew = seenIds.add(evt.id)
            if (seeded && isNew && evt.status == EventStatus.PENDING) {
                newlyArrived.add(evt)
            }
        }
        return newlyArrived
    }

    @Synchronized
    fun hasSeen(eventId: String): Boolean = eventId in seenIds
}

object NewCardHaptics {
    const val PULSE_DURATION_MS = 120L

    fun shouldVibrate(context: Context): Boolean {
        val audio = context.getSystemService(AudioManager::class.java) ?: return false
        return VibrationPolicy.shouldVibrate(audio.ringerMode, audio.mode)
    }

    fun pulseNewCard(context: Context) {
        if (!shouldVibrate(context)) return
        val vibrator = resolveVibrator(context) ?: return
        if (!vibrator.hasVibrator()) return
        val effect = VibrationEffect.createOneShot(
            PULSE_DURATION_MS,
            VibrationEffect.DEFAULT_AMPLITUDE
        )
        runCatching { vibrator.vibrate(effect) }
    }

    private fun resolveVibrator(context: Context): Vibrator? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.getSystemService(VibratorManager::class.java)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
    }
}
