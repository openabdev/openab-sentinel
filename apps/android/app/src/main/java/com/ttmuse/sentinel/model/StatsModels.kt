package com.ttmuse.sentinel.model

import org.json.JSONArray
import org.json.JSONObject
import java.util.TimeZone

enum class StatsRange(val wireValue: String) {
    TODAY("today"),
    SEVEN_DAYS("7d"),
    THIRTY_DAYS("30d"),
    ALL("all");

    companion object {
        val DEFAULT: StatsRange = SEVEN_DAYS

        val ordered: List<StatsRange> = listOf(TODAY, SEVEN_DAYS, THIRTY_DAYS, ALL)

        fun fromWire(value: String?): StatsRange =
            entries.firstOrNull { it.wireValue == value?.trim()?.lowercase() } ?: DEFAULT
    }
}

enum class StatsOutcome {
    APPROVED,
    DENIED,
    EXPIRED,
    AUTO
}

data class StatsOutcomeSegment(
    val outcome: StatsOutcome,
    val count: Int,
    val fraction: Float
)

data class StatsCounts(
    val processed: Int,
    val approved: Int,
    val denied: Int,
    val expired: Int,
    val auto: Int
) {
    val isEmpty: Boolean get() = processed == 0

    /**
     * Distinct outcome shares for charts. `expired` is distinct from `denied`,
     * and `auto` is distinct from `approved`.
     */
    fun outcomeSegments(): List<StatsOutcomeSegment> {
        val total = (approved + denied + expired + auto).coerceAtLeast(0)
        val denom = total.toFloat()
        fun share(count: Int): Float = if (total > 0) count.coerceAtLeast(0) / denom else 0f
        return listOf(
            StatsOutcomeSegment(StatsOutcome.APPROVED, approved.coerceAtLeast(0), share(approved)),
            StatsOutcomeSegment(StatsOutcome.DENIED, denied.coerceAtLeast(0), share(denied)),
            StatsOutcomeSegment(StatsOutcome.EXPIRED, expired.coerceAtLeast(0), share(expired)),
            StatsOutcomeSegment(StatsOutcome.AUTO, auto.coerceAtLeast(0), share(auto))
        )
    }

    companion object {
        val ZERO = StatsCounts(processed = 0, approved = 0, denied = 0, expired = 0, auto = 0)

        fun fromJson(obj: JSONObject?): StatsCounts {
            if (obj == null) return ZERO
            return StatsCounts(
                processed = obj.optInt("processed", 0).coerceAtLeast(0),
                approved = obj.optInt("approved", 0).coerceAtLeast(0),
                denied = obj.optInt("denied", 0).coerceAtLeast(0),
                expired = obj.optInt("expired", 0).coerceAtLeast(0),
                auto = obj.optInt("auto", 0).coerceAtLeast(0)
            )
        }
    }
}

data class StatsTierBreakdown(
    val green: StatsCounts,
    val orange: StatsCounts,
    val red: StatsCounts
) {
    fun countsFor(tier: RiskLevel): StatsCounts = when (tier) {
        RiskLevel.NONE -> green
        RiskLevel.ORANGE -> orange
        RiskLevel.RED -> red
    }

    companion object {
        val ZERO = StatsTierBreakdown(
            green = StatsCounts.ZERO,
            orange = StatsCounts.ZERO,
            red = StatsCounts.ZERO
        )

        fun fromJson(obj: JSONObject?): StatsTierBreakdown {
            if (obj == null) return ZERO
            return StatsTierBreakdown(
                green = StatsCounts.fromJson(obj.optJSONObject("green")),
                orange = StatsCounts.fromJson(obj.optJSONObject("orange")),
                red = StatsCounts.fromJson(obj.optJSONObject("red"))
            )
        }
    }
}

data class StatsDailyBucket(
    val date: String,
    val processed: Int,
    val approved: Int,
    val denied: Int,
    val expired: Int,
    val auto: Int
) {
    val counts: StatsCounts
        get() = StatsCounts(
            processed = processed,
            approved = approved,
            denied = denied,
            expired = expired,
            auto = auto
        )

    companion object {
        fun fromJson(obj: JSONObject): StatsDailyBucket = StatsDailyBucket(
            date = obj.optString("date", ""),
            processed = obj.optInt("processed", 0).coerceAtLeast(0),
            approved = obj.optInt("approved", 0).coerceAtLeast(0),
            denied = obj.optInt("denied", 0).coerceAtLeast(0),
            expired = obj.optInt("expired", 0).coerceAtLeast(0),
            auto = obj.optInt("auto", 0).coerceAtLeast(0)
        )
    }
}

data class StatsResponse(
    val range: StatsRange,
    val tzOffsetMinutes: Int,
    val generatedAt: String,
    val windowStart: String?,
    val windowEnd: String?,
    val totals: StatsCounts,
    val byTier: StatsTierBreakdown,
    val daily: List<StatsDailyBucket>
) {
    val isEmpty: Boolean get() = totals.processed == 0

    companion object {
        const val MIN_TZ_OFFSET_MINUTES = -720
        const val MAX_TZ_OFFSET_MINUTES = 840

        fun clampTzOffsetMinutes(minutes: Int): Int =
            minutes.coerceIn(MIN_TZ_OFFSET_MINUTES, MAX_TZ_OFFSET_MINUTES)

        fun deviceTzOffsetMinutes(
            timeZone: TimeZone = TimeZone.getDefault(),
            nowEpochMs: Long = System.currentTimeMillis()
        ): Int {
            val offsetMs = timeZone.getOffset(nowEpochMs)
            return clampTzOffsetMinutes(offsetMs / 60_000)
        }

        fun empty(
            range: StatsRange,
            tzOffsetMinutes: Int = 0,
            generatedAt: String = ""
        ): StatsResponse = StatsResponse(
            range = range,
            tzOffsetMinutes = clampTzOffsetMinutes(tzOffsetMinutes),
            generatedAt = generatedAt,
            windowStart = null,
            windowEnd = null,
            totals = StatsCounts.ZERO,
            byTier = StatsTierBreakdown.ZERO,
            daily = emptyList()
        )

        fun fromJson(obj: JSONObject): StatsResponse {
            val dailyArr: JSONArray? = obj.optJSONArray("daily")
            val dailyList = if (dailyArr != null) {
                buildList(dailyArr.length()) {
                    for (i in 0 until dailyArr.length()) {
                        dailyArr.optJSONObject(i)?.let { add(StatsDailyBucket.fromJson(it)) }
                    }
                }
            } else {
                emptyList()
            }
            return StatsResponse(
                range = StatsRange.fromWire(obj.optString("range", StatsRange.DEFAULT.wireValue)),
                tzOffsetMinutes = clampTzOffsetMinutes(obj.optInt("tz_offset_minutes", 0)),
                generatedAt = obj.optString("generated_at", ""),
                windowStart = obj.optNullableString("window_start"),
                windowEnd = obj.optNullableString("window_end"),
                totals = StatsCounts.fromJson(obj.optJSONObject("totals")),
                byTier = StatsTierBreakdown.fromJson(obj.optJSONObject("by_tier")),
                daily = dailyList
            )
        }

        private fun JSONObject.optNullableString(key: String): String? {
            if (!has(key) || isNull(key)) return null
            val raw = optString(key, "").trim()
            return raw.takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
        }
    }
}

/**
 * Pure-Kotlin UI state for the Stats screen (#557).
 */
sealed class StatsUiState {
    data class Loading(val range: StatsRange) : StatsUiState()
    data class Loaded(
        val range: StatsRange,
        val data: StatsResponse,
        val isDemoOffline: Boolean = false
    ) : StatsUiState() {
        val isEmpty: Boolean get() = data.isEmpty
    }
    data class Error(val range: StatsRange, val message: String) : StatsUiState()
    data object Unpaired : StatsUiState()
}

/**
 * Deterministic state holder with request-epoch guard so superseded
 * range requests never overwrite the currently selected range.
 */
class StatsViewState(
    initialRange: StatsRange = StatsRange.DEFAULT
) {
    var selectedRange: StatsRange = initialRange
        private set

    var uiState: StatsUiState = StatsUiState.Loading(initialRange)
        private set

    private var requestEpoch: Long = 0L

    fun beginLoading(range: StatsRange = selectedRange): Long {
        selectedRange = range
        requestEpoch += 1L
        uiState = StatsUiState.Loading(range)
        return requestEpoch
    }

    fun selectRange(range: StatsRange): Long = beginLoading(range)

    fun onSuccess(epoch: Long, range: StatsRange, response: StatsResponse): Boolean {
        if (epoch != requestEpoch || range != selectedRange) return false
        uiState = StatsUiState.Loaded(range = range, data = response, isDemoOffline = false)
        return true
    }

    fun onDemoOffline(range: StatsRange = selectedRange, tzOffsetMinutes: Int = 0): Long {
        selectedRange = range
        requestEpoch += 1L
        uiState = StatsUiState.Loaded(
            range = range,
            data = StatsResponse.empty(range = range, tzOffsetMinutes = tzOffsetMinutes),
            isDemoOffline = true
        )
        return requestEpoch
    }

    fun onError(epoch: Long, range: StatsRange, message: String): Boolean {
        if (epoch != requestEpoch || range != selectedRange) return false
        uiState = StatsUiState.Error(range = range, message = message)
        return true
    }

    fun onUnpaired() {
        requestEpoch += 1L
        uiState = StatsUiState.Unpaired
    }
}
