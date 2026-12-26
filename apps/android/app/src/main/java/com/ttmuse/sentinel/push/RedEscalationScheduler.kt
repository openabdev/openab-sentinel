package com.ttmuse.sentinel.push

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Pure, testable scheduler for unacknowledged critical (`RED`) hold escalation reminders (#245).
 *
 * Policy:
 * - Only schedules for `PENDING` + `RED` events with remaining TTL > 0.
 * - Fires **once** after [delayMs] (default `90_000L`) if and only if the event is still
 *   `PENDING`, `RED`, unexpired, and within [DEFAULT_MAX_TTL_MS] (`600_000L`).
 * - Immediately cancelled on any terminal state: approve, deny, expire, superseded/downgraded,
 *   pruned, omitted from snapshot, or unpair/reset.
 */
class RedEscalationScheduler(
    private val scope: CoroutineScope,
    private val delayMs: Long = ESCALATION_DELAY_MS,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val isEventStillEligible: (eventId: String, nowEpochMs: Long) -> Boolean,
    private val onEscalate: (eventId: String) -> Unit
) {
    private val lock = Any()
    private val scheduledJobs = mutableMapOf<String, Job>()
    private val escalatedIds = mutableSetOf<String>()

    fun onEventObserved(event: GateEvent) {
        val now = clockMs()
        if (!shouldScheduleEscalation(event, now)) {
            cancel(event.id)
            return
        }
        val effectiveDelay = computeEscalationDelayMs(event, now, delayMs) ?: run {
            cancel(event.id)
            return
        }

        synchronized(lock) {
            if (event.id in escalatedIds || scheduledJobs.containsKey(event.id)) {
                return
            }
            lateinit var job: Job
            job = scope.launch {
                delay(effectiveDelay)
                val shouldFire = synchronized(lock) {
                    if (scheduledJobs[event.id] !== job) {
                        false
                    } else {
                        scheduledJobs.remove(event.id)
                        val nowAtFire = clockMs()
                        val withinMaxTtl = (nowAtFire - now) <= DEFAULT_MAX_TTL_MS
                        if (withinMaxTtl && isEventStillEligible(event.id, nowAtFire)) {
                            escalatedIds.add(event.id)
                            true
                        } else {
                            false
                        }
                    }
                }
                if (shouldFire) {
                    onEscalate(event.id)
                }
            }
            scheduledJobs[event.id] = job
        }
    }

    fun onEventsMerged(events: List<GateEvent>) {
        events.forEach { onEventObserved(it) }
    }

    fun reconcileSnapshot(events: List<GateEvent>) {
        val now = clockMs()
        val eligibleIds = events
            .filter { shouldScheduleEscalation(it, now) }
            .mapTo(mutableSetOf()) { it.id }

        synchronized(lock) {
            val staleIds = scheduledJobs.keys.filter { it !in eligibleIds }
            staleIds.forEach { id ->
                scheduledJobs.remove(id)?.cancel()
            }
        }
        events.forEach { onEventObserved(it) }
    }

    fun cancel(eventId: String) {
        synchronized(lock) {
            scheduledJobs.remove(eventId)?.cancel()
        }
    }

    fun cancelAll() {
        synchronized(lock) {
            scheduledJobs.values.forEach { it.cancel() }
            scheduledJobs.clear()
        }
    }

    fun reset() {
        synchronized(lock) {
            scheduledJobs.values.forEach { it.cancel() }
            scheduledJobs.clear()
            escalatedIds.clear()
        }
    }

    fun isScheduled(eventId: String): Boolean = synchronized(lock) {
        scheduledJobs.containsKey(eventId)
    }

    fun scheduledCount(): Int = synchronized(lock) {
        scheduledJobs.size
    }

    companion object {
        const val ESCALATION_DELAY_MS: Long = 90_000L
        const val DEFAULT_MAX_TTL_MS: Long = 600_000L

        fun shouldScheduleEscalation(event: GateEvent, nowEpochMs: Long): Boolean {
            if (event.status != EventStatus.PENDING) return false
            if (event.risk != RiskLevel.RED) return false
            val expiryMs = event.parseExpiryEpochMs() ?: return false
            return (expiryMs - nowEpochMs) > 0L
        }

        fun computeEscalationDelayMs(
            event: GateEvent,
            nowEpochMs: Long,
            delayMs: Long = ESCALATION_DELAY_MS
        ): Long? {
            if (delayMs <= 0L) return null
            if (!shouldScheduleEscalation(event, nowEpochMs)) return null
            val expiryMs = event.parseExpiryEpochMs() ?: return null
            val remainingMs = expiryMs - nowEpochMs
            if (remainingMs <= 0L || remainingMs <= delayMs) return null
            return delayMs.coerceAtMost(DEFAULT_MAX_TTL_MS)
        }
    }
}
