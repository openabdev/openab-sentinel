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

        fun fromWireStrict(value: String?): StatsRange {
            val normalized = value?.trim()?.lowercase()
                ?: throw IllegalArgumentException("Missing or null stats range")
            return entries.firstOrNull { it.wireValue == normalized }
                ?: throw IllegalArgumentException("Invalid stats range: $value")
        }
    }
}

/**
 * Canonical outcome order shared across outcome share bar, tier breakdown,
 * daily trend stack, and legends.
 */
enum class StatsOutcome {
    APPROVED,
    DENIED,
    EXPIRED,
    AUTO;

    companion object {
        val canonicalOrder: List<StatsOutcome> = listOf(APPROVED, DENIED, EXPIRED, AUTO)
    }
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
    init {
        require(processed >= 0 && approved >= 0 && denied >= 0 && expired >= 0 && auto >= 0) {
            "StatsCounts values must be non-negative: $this"
        }
        val sum = approved.toLong() + denied.toLong() + expired.toLong() + auto.toLong()
        require(processed.toLong() == sum) {
            "StatsCounts invariant violated: processed ($processed) != approved ($approved) + denied ($denied) + expired ($expired) + auto ($auto)"
        }
    }

    val isEmpty: Boolean get() = processed == 0

    /**
     * Distinct outcome shares in [StatsOutcome.canonicalOrder].
     * `expired` is distinct from `denied`, and `auto` is distinct from `approved`.
     */
    fun outcomeSegments(): List<StatsOutcomeSegment> {
        val denom = processed.toFloat()
        fun share(count: Int): Float = if (processed > 0) count / denom else 0f
        return listOf(
            StatsOutcomeSegment(StatsOutcome.APPROVED, approved, share(approved)),
            StatsOutcomeSegment(StatsOutcome.DENIED, denied, share(denied)),
            StatsOutcomeSegment(StatsOutcome.EXPIRED, expired, share(expired)),
            StatsOutcomeSegment(StatsOutcome.AUTO, auto, share(auto))
        )
    }

    companion object {
        val ZERO = StatsCounts(processed = 0, approved = 0, denied = 0, expired = 0, auto = 0)

        fun fromJsonStrict(obj: JSONObject, context: String): StatsCounts {
            return StatsCounts(
                processed = requireNonNegativeInt(obj, "processed", context),
                approved = requireNonNegativeInt(obj, "approved", context),
                denied = requireNonNegativeInt(obj, "denied", context),
                expired = requireNonNegativeInt(obj, "expired", context),
                auto = requireNonNegativeInt(obj, "auto", context)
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

        fun fromJsonStrict(obj: JSONObject): StatsTierBreakdown = StatsTierBreakdown(
            green = StatsCounts.fromJsonStrict(requireJsonObject(obj, "green", "by_tier"), "by_tier.green"),
            orange = StatsCounts.fromJsonStrict(requireJsonObject(obj, "orange", "by_tier"), "by_tier.orange"),
            red = StatsCounts.fromJsonStrict(requireJsonObject(obj, "red", "by_tier"), "by_tier.red")
        )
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
    init {
        require(date.isNotBlank()) { "StatsDailyBucket.date must not be blank" }
        require(processed >= 0 && approved >= 0 && denied >= 0 && expired >= 0 && auto >= 0) {
            "StatsDailyBucket values must be non-negative: $this"
        }
        val sum = approved.toLong() + denied.toLong() + expired.toLong() + auto.toLong()
        require(processed.toLong() == sum) {
            "StatsDailyBucket invariant violated for $date: processed ($processed) != approved ($approved) + denied ($denied) + expired ($expired) + auto ($auto)"
        }
    }

    val counts: StatsCounts
        get() = StatsCounts(
            processed = processed,
            approved = approved,
            denied = denied,
            expired = expired,
            auto = auto
        )

    fun countFor(outcome: StatsOutcome): Int = when (outcome) {
        StatsOutcome.APPROVED -> approved
        StatsOutcome.DENIED -> denied
        StatsOutcome.EXPIRED -> expired
        StatsOutcome.AUTO -> auto
    }

    companion object {
        fun fromJsonStrict(obj: JSONObject, index: Int): StatsDailyBucket {
            val ctx = "daily[$index]"
            val date = requireNonBlankString(obj, "date", ctx)
            return StatsDailyBucket(
                date = date,
                processed = requireNonNegativeInt(obj, "processed", ctx),
                approved = requireNonNegativeInt(obj, "approved", ctx),
                denied = requireNonNegativeInt(obj, "denied", ctx),
                expired = requireNonNegativeInt(obj, "expired", ctx),
                auto = requireNonNegativeInt(obj, "auto", ctx)
            )
        }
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
            val rangeRaw = requireNonBlankString(obj, "range", "root")
            val range = StatsRange.fromWireStrict(rangeRaw)
            val tzOffset = obj.optInt("tz_offset_minutes", 0)
            val generatedAt = if (obj.has("generated_at") && !obj.isNull("generated_at")) {
                val raw = obj.get("generated_at")
                raw as? String ?: throw IllegalArgumentException("Expected string for root.generated_at")
            } else {
                ""
            }
            val totalsObj = requireJsonObject(obj, "totals", "root")
            val byTierObj = requireJsonObject(obj, "by_tier", "root")
            val dailyArr = requireJsonArray(obj, "daily", "root")
            val dailyList = buildList(dailyArr.length()) {
                for (i in 0 until dailyArr.length()) {
                    val elem = dailyArr.get(i)
                    if (elem !is JSONObject) {
                        throw IllegalArgumentException("Expected object at daily[$i]")
                    }
                    add(StatsDailyBucket.fromJsonStrict(elem, i))
                }
            }
            return StatsResponse(
                range = range,
                tzOffsetMinutes = clampTzOffsetMinutes(tzOffset),
                generatedAt = generatedAt,
                windowStart = optNullableString(obj, "window_start", "root"),
                windowEnd = optNullableString(obj, "window_end", "root"),
                totals = StatsCounts.fromJsonStrict(totalsObj, "totals"),
                byTier = StatsTierBreakdown.fromJsonStrict(byTierObj),
                daily = dailyList
            )
        }
    }
}

private fun requireJsonObject(obj: JSONObject, key: String, context: String): JSONObject {
    if (!obj.has(key) || obj.isNull(key)) {
        throw IllegalArgumentException("Missing or null object field: $context.$key")
    }
    val value = obj.get(key)
    if (value !is JSONObject) {
        throw IllegalArgumentException("Expected object for $context.$key")
    }
    return value
}

private fun requireJsonArray(obj: JSONObject, key: String, context: String): JSONArray {
    if (!obj.has(key) || obj.isNull(key)) {
        throw IllegalArgumentException("Missing or null array field: $context.$key")
    }
    val value = obj.get(key)
    if (value !is JSONArray) {
        throw IllegalArgumentException("Expected array for $context.$key")
    }
    return value
}

private fun requireNonBlankString(obj: JSONObject, key: String, context: String): String {
    if (!obj.has(key) || obj.isNull(key)) {
        throw IllegalArgumentException("Missing or null string field: $context.$key")
    }
    val value = obj.get(key)
    if (value !is String || value.isBlank()) {
        throw IllegalArgumentException("Expected non-blank string for $context.$key")
    }
    return value.trim()
}

private fun optNullableString(obj: JSONObject, key: String, context: String): String? {
    if (!obj.has(key) || obj.isNull(key)) return null
    val value = obj.get(key)
    if (value !is String) {
        throw IllegalArgumentException("Expected string or null for $context.$key")
    }
    val trimmed = value.trim()
    return trimmed.takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
}

private fun requireNonNegativeInt(obj: JSONObject, key: String, context: String): Int {
    if (!obj.has(key) || obj.isNull(key)) {
        throw IllegalArgumentException("Missing or null integer field: $context.$key")
    }
    val value = obj.get(key)
    val longVal: Long = when (value) {
        is Int -> value.toLong()
        is Long -> value
        is Short -> value.toLong()
        is Byte -> value.toLong()
        is Double -> {
            if (!value.isFinite() || value % 1.0 != 0.0) {
                throw IllegalArgumentException("Expected integer for $context.$key, got $value")
            }
            value.toLong()
        }
        is Float -> {
            if (!value.isFinite() || value % 1.0f != 0.0f) {
                throw IllegalArgumentException("Expected integer for $context.$key, got $value")
            }
            value.toLong()
        }
        else -> throw IllegalArgumentException("Expected integer for $context.$key, got ${value::class.simpleName}")
    }
    if (longVal < 0L || longVal > Int.MAX_VALUE.toLong()) {
        throw IllegalArgumentException("Out-of-range integer for $context.$key: $longVal")
    }
    return longVal.toInt()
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
    data class Unpaired(val range: StatsRange = StatsRange.DEFAULT) : StatsUiState()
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

    fun onUnpaired(range: StatsRange = selectedRange) {
        selectedRange = range
        requestEpoch += 1L
        uiState = StatsUiState.Unpaired(range)
    }
}
