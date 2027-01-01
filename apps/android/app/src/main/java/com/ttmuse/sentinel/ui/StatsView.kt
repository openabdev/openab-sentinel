package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.model.StatsCounts
import com.ttmuse.sentinel.model.StatsDailyBucket
import com.ttmuse.sentinel.model.StatsOutcome
import com.ttmuse.sentinel.model.StatsRange
import com.ttmuse.sentinel.model.StatsResponse
import com.ttmuse.sentinel.model.StatsUiState
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Dedicated Stats screen (#557) rendering totals summary cards, outcome share bar,
 * per-tier breakdown, and daily trend chart with zero external chart dependencies.
 */
class StatsView(
    context: Context,
    private val onSelectRange: (StatsRange) -> Unit,
    private val onRetry: () -> Unit
) : ScrollView(context) {

    private val density = resources.displayMetrics.density
    private val container = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        val pad = dp(16)
        setPadding(pad, pad, pad, pad * 2)
    }

    private var currentPalette: CanonicalPalette? = null
    private var currentIsDark: Boolean = true
    private var currentLanguage: AppLanguage = AppLanguage.ZH_HANT
    private var lastState: StatsUiState = StatsUiState.Loading(StatsRange.DEFAULT)

    init {
        isFillViewport = true
        addView(container)
    }

    fun render(
        state: StatsUiState,
        palette: CanonicalPalette,
        isDark: Boolean,
        language: AppLanguage
    ) {
        lastState = state
        currentPalette = palette
        currentIsDark = isDark
        currentLanguage = language

        val ctx = AppLocalizer.contextFor(context, language)
        setBackgroundColor(palette.appBackground)
        container.removeAllViews()

        val selectedRange = when (state) {
            is StatsUiState.Loading -> state.range
            is StatsUiState.Loaded -> state.range
            is StatsUiState.Error -> state.range
            is StatsUiState.Unpaired -> state.range
        }

        // 1. Range switcher pill bar
        container.addView(buildRangeSwitcher(ctx, selectedRange, palette))

        when (state) {
            is StatsUiState.Loading -> container.addView(buildLoadingView(ctx, palette))
            is StatsUiState.Error -> container.addView(buildErrorView(ctx, state.message, palette, isDark))
            is StatsUiState.Unpaired -> container.addView(buildUnpairedView(ctx, palette))
            is StatsUiState.Loaded -> {
                if (state.isDemoOffline) {
                    container.addView(buildDemoNotice(ctx, palette, isDark))
                } else {
                    container.addView(buildWindowHeader(ctx, state.data, palette))
                }
                if (state.isEmpty) {
                    container.addView(buildEmptyView(ctx, palette))
                } else {
                    container.addView(buildTotalsSection(ctx, state.data.totals, palette, isDark))
                    container.addView(buildOutcomeShareSection(ctx, state.data.totals, palette, isDark))
                    container.addView(buildTierBreakdownSection(ctx, state.data, palette, isDark))
                    container.addView(buildDailyTrendSection(ctx, state.data.daily, palette, isDark))
                }
            }
        }
    }

    fun refreshAppearance(
        palette: CanonicalPalette,
        isDark: Boolean,
        language: AppLanguage
    ) {
        render(lastState, palette, isDark, language)
    }

    private fun buildRangeSwitcher(
        ctx: Context,
        selected: StatsRange,
        palette: CanonicalPalette
    ): LinearLayout {
        val bar = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            val p = dp(4)
            setPadding(p, p, p, p)
            background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }

        for (range in StatsRange.ordered) {
            val isSelected = range == selected
            val btn = TextView(context).apply {
                text = rangeLabel(ctx, range)
                textSize = 13f
                gravity = Gravity.CENTER
                typeface = if (isSelected) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                setTextColor(if (isSelected) palette.onPrimary else palette.textSecondary)
                setPadding(dp(8), dp(8), dp(8), dp(8))
                isClickable = true
                isFocusable = true
                contentDescription = "statsRange_${range.wireValue}"
                background = if (isSelected) {
                    roundedBg(palette.primary, palette.primary, 9f)
                } else {
                    null
                }
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    if (range != selected || lastState is StatsUiState.Error) {
                        onSelectRange(range)
                    }
                }
            }
            bar.addView(btn)
        }
        return bar
    }

    private fun buildWindowHeader(
        ctx: Context,
        data: StatsResponse,
        palette: CanonicalPalette
    ): LinearLayout {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }

        val windowText = if (data.windowStart != null && data.windowEnd != null) {
            if (data.windowStart == data.windowEnd) {
                data.windowStart
            } else {
                "${data.windowStart} ~ ${data.windowEnd}"
            }
        } else {
            ctx.getString(R.string.stats_window_all_empty)
        }

        row.addView(TextView(context).apply {
            text = ctx.getString(R.string.stats_window_label, windowText)
            textSize = 12f
            setTextColor(palette.textMuted)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })

        row.addView(TextView(context).apply {
            text = ctx.getString(R.string.stats_refresh)
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.primary)
            setPadding(dp(10), dp(4), dp(10), dp(4))
            background = roundedBg(palette.selectedSurface, palette.surfaceBorder, 8f)
            isClickable = true
            isFocusable = true
            contentDescription = "statsRefreshButton"
            setOnClickListener { onRetry() }
        })

        return row
    }

    private fun buildDemoNotice(
        ctx: Context,
        palette: CanonicalPalette,
        isDark: Boolean
    ): TextView = TextView(context).apply {
        text = ctx.getString(R.string.stats_demo_notice)
        textSize = 12f
        setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
        setPadding(dp(12), dp(8), dp(12), dp(8))
        background = roundedBg(
            palette.surfaceBackground,
            Color.parseColor(if (isDark) "#B45309" else "#F59E0B"),
            10f
        )
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = dp(10)
        }
    }

    private fun buildTotalsSection(
        ctx: Context,
        totals: StatsCounts,
        palette: CanonicalPalette,
        isDark: Boolean
    ): LinearLayout {
        val wrapper = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(14)
            }
        }

        // Primary hero card: total processed
        wrapper.addView(buildSummaryCard(
            label = ctx.getString(R.string.stats_label_processed),
            value = totals.processed,
            accentColor = palette.primary,
            palette = palette,
            isHero = true
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        })

        // 2x2 grid for the 4 distinct outcomes
        val row1 = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }
        row1.addView(buildSummaryCard(
            label = ctx.getString(R.string.stats_label_approved),
            value = totals.approved,
            accentColor = outcomeColor(StatsOutcome.APPROVED, isDark),
            palette = palette
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        })
        row1.addView(buildSummaryCard(
            label = ctx.getString(R.string.stats_label_denied),
            value = totals.denied,
            accentColor = outcomeColor(StatsOutcome.DENIED, isDark),
            palette = palette
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
            }
        })
        wrapper.addView(row1)

        val row2 = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        row2.addView(buildSummaryCard(
            label = ctx.getString(R.string.stats_label_expired),
            value = totals.expired,
            accentColor = outcomeColor(StatsOutcome.EXPIRED, isDark),
            palette = palette
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        })
        row2.addView(buildSummaryCard(
            label = ctx.getString(R.string.stats_label_auto),
            value = totals.auto,
            accentColor = outcomeColor(StatsOutcome.AUTO, isDark),
            palette = palette
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(4)
            }
        })
        wrapper.addView(row2)

        return wrapper
    }

    private fun buildSummaryCard(
        label: String,
        value: Int,
        accentColor: Int,
        palette: CanonicalPalette,
        isHero: Boolean = false
    ): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(if (isHero) 14 else 12), dp(14), dp(if (isHero) 14 else 12))
        background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)

        val header = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(View(context).apply {
            val dot = dp(8)
            layoutParams = LinearLayout.LayoutParams(dot, dot).apply {
                marginEnd = dp(6)
            }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(accentColor)
            }
        })
        header.addView(TextView(context).apply {
            text = label
            textSize = 12f
            setTextColor(palette.textSecondary)
        })
        addView(header)

        addView(TextView(context).apply {
            text = value.toString()
            textSize = if (isHero) 28f else 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.textPrimary)
            setPadding(0, dp(4), 0, 0)
        })
    }

    private fun buildOutcomeShareSection(
        ctx: Context,
        totals: StatsCounts,
        palette: CanonicalPalette,
        isDark: Boolean
    ): LinearLayout {
        val card = buildSectionCard(ctx.getString(R.string.stats_section_outcome_share), palette)
        val segments = totals.outcomeSegments()

        card.addView(StackedShareBarView(
            context = context,
            segments = segments.map { it.fraction to outcomeColor(it.outcome, isDark) },
            trackColor = palette.selectedSurface
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(22)
            ).apply {
                bottomMargin = dp(12)
            }
        })

        for (seg in segments) {
            val pct = (seg.fraction * 100f).roundToInt()
            val row = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(3), 0, dp(3))
            }
            row.addView(View(context).apply {
                val dot = dp(10)
                layoutParams = LinearLayout.LayoutParams(dot, dot).apply {
                    marginEnd = dp(8)
                }
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 3f * density
                    setColor(outcomeColor(seg.outcome, isDark))
                }
            })
            row.addView(TextView(context).apply {
                text = outcomeLabel(ctx, seg.outcome)
                textSize = 13f
                setTextColor(palette.textPrimary)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            row.addView(TextView(context).apply {
                text = "${seg.count}  (${pct}%)"
                textSize = 13f
                typeface = Typeface.MONOSPACE
                setTextColor(palette.textSecondary)
            })
            card.addView(row)
        }
        return card
    }

    private fun buildTierBreakdownSection(
        ctx: Context,
        data: StatsResponse,
        palette: CanonicalPalette,
        isDark: Boolean
    ): LinearLayout {
        val card = buildSectionCard(ctx.getString(R.string.stats_section_by_tier), palette)
        val tiers = listOf(RiskLevel.NONE, RiskLevel.ORANGE, RiskLevel.RED)

        for ((index, tier) in tiers.withIndex()) {
            val counts = data.byTier.countsFor(tier)
            val rowContainer = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(if (index == 0) 0 else 10), 0, dp(if (index == tiers.lastIndex) 0 else 10))
            }

            val topRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = dp(6)
                }
            }
            topRow.addView(View(context).apply {
                val dot = dp(10)
                layoutParams = LinearLayout.LayoutParams(dot, dot).apply {
                    marginEnd = dp(8)
                }
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(tierColor(tier, isDark))
                }
            })
            topRow.addView(TextView(context).apply {
                text = tierLabel(ctx, tier)
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(SemanticColors.riskTextHex(tier, isDark)))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            topRow.addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_tier_total_format, counts.processed)
                textSize = 12f
                typeface = Typeface.MONOSPACE
                setTextColor(palette.textSecondary)
            })
            rowContainer.addView(topRow)

            rowContainer.addView(StackedShareBarView(
                context = context,
                segments = counts.outcomeSegments().map { it.fraction to outcomeColor(it.outcome, isDark) },
                trackColor = palette.selectedSurface
            ).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    dp(10)
                ).apply {
                    bottomMargin = dp(6)
                }
            })

            val detailRow = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val pairs = listOf(
                StatsOutcome.APPROVED to counts.approved,
                StatsOutcome.DENIED to counts.denied,
                StatsOutcome.EXPIRED to counts.expired,
                StatsOutcome.AUTO to counts.auto
            )
            for ((outcome, value) in pairs) {
                detailRow.addView(TextView(context).apply {
                    text = "${outcomeShortLabel(ctx, outcome)} $value"
                    textSize = 11f
                    typeface = Typeface.MONOSPACE
                    setTextColor(outcomeColor(outcome, isDark))
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
            }
            rowContainer.addView(detailRow)
            card.addView(rowContainer)

            if (index != tiers.lastIndex) {
                card.addView(View(context).apply {
                    setBackgroundColor(palette.divider)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        dp(1).coerceAtLeast(1)
                    )
                })
            }
        }
        return card
    }

    private fun buildDailyTrendSection(
        ctx: Context,
        daily: List<StatsDailyBucket>,
        palette: CanonicalPalette,
        isDark: Boolean
    ): LinearLayout {
        val card = buildSectionCard(ctx.getString(R.string.stats_section_daily_trend), palette)
        if (daily.isEmpty()) {
            card.addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_daily_empty)
                textSize = 13f
                setTextColor(palette.textMuted)
                gravity = Gravity.CENTER
                setPadding(0, dp(16), 0, dp(16))
            })
            return card
        }

        val maxTotal = max(1, daily.maxOf { it.approved + it.denied + it.expired + it.auto })
        card.addView(DailyTrendChartView(
            context = context,
            buckets = daily,
            maxTotal = maxTotal,
            palette = palette,
            isDark = isDark
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(168)
            ).apply {
                bottomMargin = dp(10)
            }
        })

        // Compact legend row
        val legend = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        for (outcome in listOf(
            StatsOutcome.APPROVED,
            StatsOutcome.DENIED,
            StatsOutcome.EXPIRED,
            StatsOutcome.AUTO
        )) {
            val item = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            item.addView(View(context).apply {
                val dot = dp(8)
                layoutParams = LinearLayout.LayoutParams(dot, dot).apply {
                    marginEnd = dp(4)
                }
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 2f * density
                    setColor(outcomeColor(outcome, isDark))
                }
            })
            item.addView(TextView(context).apply {
                text = outcomeShortLabel(ctx, outcome)
                textSize = 11f
                setTextColor(palette.textSecondary)
            })
            legend.addView(item)
        }
        card.addView(legend)
        return card
    }

    private fun buildSectionCard(title: String, palette: CanonicalPalette): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(14), dp(14), dp(14))
            background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(14)
            }
            addView(TextView(context).apply {
                text = title
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.titleText)
                setPadding(0, 0, 0, dp(10))
            })
        }

    private fun buildLoadingView(ctx: Context, palette: CanonicalPalette): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(64), dp(24), dp(64))
            addView(ProgressBar(context).apply {
                layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply {
                    bottomMargin = dp(12)
                }
            })
            addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_loading)
                textSize = 14f
                setTextColor(palette.textSecondary)
                gravity = Gravity.CENTER
            })
        }

    private fun buildEmptyView(ctx: Context, palette: CanonicalPalette): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(48), dp(24), dp(48))
            background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)
            addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_empty_title)
                textSize = 17f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.titleText)
                gravity = Gravity.CENTER
            })
            addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_empty_desc)
                textSize = 13f
                setTextColor(palette.textSecondary)
                gravity = Gravity.CENTER
                setPadding(0, dp(8), 0, 0)
            })
        }

    private fun buildErrorView(
        ctx: Context,
        message: String,
        palette: CanonicalPalette,
        isDark: Boolean
    ): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(dp(24), dp(40), dp(24), dp(40))
        background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)
        addView(TextView(context).apply {
            text = ctx.getString(R.string.stats_error_title)
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor(SemanticColors.errorTextHex(isDark)))
            gravity = Gravity.CENTER
        })
        addView(TextView(context).apply {
            text = message
            textSize = 13f
            setTextColor(palette.textSecondary)
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, dp(16))
        })
        addView(Button(context).apply {
            text = ctx.getString(R.string.stats_retry)
            isAllCaps = false
            setTextColor(palette.onPrimary)
            background = roundedBg(palette.primary, palette.primary, 10f)
            setPadding(dp(20), dp(8), dp(20), dp(8))
            setOnClickListener { onRetry() }
        })
    }

    private fun buildUnpairedView(ctx: Context, palette: CanonicalPalette): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(48), dp(24), dp(48))
            background = roundedBg(palette.surfaceBackground, palette.surfaceBorder, 12f)
            addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_unpaired_title)
                textSize = 17f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.titleText)
                gravity = Gravity.CENTER
            })
            addView(TextView(context).apply {
                text = ctx.getString(R.string.stats_unpaired_desc)
                textSize = 13f
                setTextColor(palette.textSecondary)
                gravity = Gravity.CENTER
                setPadding(0, dp(8), 0, 0)
            })
        }

    private fun rangeLabel(ctx: Context, range: StatsRange): String = when (range) {
        StatsRange.TODAY -> ctx.getString(R.string.stats_range_today)
        StatsRange.SEVEN_DAYS -> ctx.getString(R.string.stats_range_7d)
        StatsRange.THIRTY_DAYS -> ctx.getString(R.string.stats_range_30d)
        StatsRange.ALL -> ctx.getString(R.string.stats_range_all)
    }

    private fun outcomeLabel(ctx: Context, outcome: StatsOutcome): String = when (outcome) {
        StatsOutcome.APPROVED -> ctx.getString(R.string.stats_label_approved)
        StatsOutcome.DENIED -> ctx.getString(R.string.stats_label_denied)
        StatsOutcome.EXPIRED -> ctx.getString(R.string.stats_label_expired)
        StatsOutcome.AUTO -> ctx.getString(R.string.stats_label_auto)
    }

    private fun outcomeShortLabel(ctx: Context, outcome: StatsOutcome): String = when (outcome) {
        StatsOutcome.APPROVED -> ctx.getString(R.string.stats_short_approved)
        StatsOutcome.DENIED -> ctx.getString(R.string.stats_short_denied)
        StatsOutcome.EXPIRED -> ctx.getString(R.string.stats_short_expired)
        StatsOutcome.AUTO -> ctx.getString(R.string.stats_short_auto)
    }

    private fun tierLabel(ctx: Context, tier: RiskLevel): String = when (tier) {
        RiskLevel.NONE -> ctx.getString(R.string.stats_tier_green)
        RiskLevel.ORANGE -> ctx.getString(R.string.stats_tier_orange)
        RiskLevel.RED -> ctx.getString(R.string.stats_tier_red)
    }

    private fun roundedBg(fillColor: Int, strokeColor: Int, cornerDp: Float): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = cornerDp * density
            setColor(fillColor)
            setStroke(dp(1).coerceAtLeast(1), strokeColor)
        }

    private fun dp(value: Int): Int = (value * density).roundToInt()

    private class StackedShareBarView(
        context: Context,
        private val segments: List<Pair<Float, Int>>,
        private val trackColor: Int
    ) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        private val rect = RectF()

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            if (w <= 0f || h <= 0f) return
            val radius = h / 2f

            // Clip rounded track
            val path = android.graphics.Path().apply {
                addRoundRect(0f, 0f, w, h, radius, radius, android.graphics.Path.Direction.CW)
            }
            canvas.save()
            canvas.clipPath(path)

            paint.color = trackColor
            rect.set(0f, 0f, w, h)
            canvas.drawRect(rect, paint)

            var x = 0f
            for ((fraction, color) in segments) {
                if (fraction <= 0f) continue
                val segW = (w * fraction).coerceAtLeast(0f)
                paint.color = color
                rect.set(x, 0f, (x + segW).coerceAtMost(w), h)
                canvas.drawRect(rect, paint)
                x += segW
            }
            canvas.restore()
        }
    }

    private class DailyTrendChartView(
        context: Context,
        private val buckets: List<StatsDailyBucket>,
        private val maxTotal: Int,
        private val palette: CanonicalPalette,
        private val isDark: Boolean
    ) : View(context) {
        private val density = resources.displayMetrics.density
        private val barPaint = Paint(Paint.ANTI_ALIAS_FLAG)
        private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = palette.divider
            strokeWidth = 1f * density
        }
        private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = palette.textMuted
            textSize = 10f * density
        }
        private val rect = RectF()

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            if (buckets.isEmpty()) return
            val w = width.toFloat()
            val h = height.toFloat()
            val topPad = 14f * density
            val bottomPad = 24f * density
            val leftPad = 28f * density
            val chartH = (h - topPad - bottomPad).coerceAtLeast(10f)
            val chartW = (w - leftPad).coerceAtLeast(10f)

            // Y-axis baseline, max gridline, and exact midpoint only when maxTotal is even
            val baselineY = topPad + chartH
            val hasExactMidpoint = maxTotal >= 2 && maxTotal % 2 == 0
            val midY = topPad + chartH / 2f
            canvas.drawLine(leftPad, topPad, w, topPad, gridPaint)
            if (hasExactMidpoint) {
                canvas.drawLine(leftPad, midY, w, midY, gridPaint)
            }
            canvas.drawLine(leftPad, baselineY, w, baselineY, gridPaint)

            labelPaint.textAlign = Paint.Align.RIGHT
            val labelOffset = 4f * density
            canvas.drawText(maxTotal.toString(), leftPad - labelOffset, topPad + 4f * density, labelPaint)
            if (hasExactMidpoint) {
                canvas.drawText((maxTotal / 2).toString(), leftPad - labelOffset, midY + 4f * density, labelPaint)
            }
            canvas.drawText("0", leftPad - labelOffset, baselineY + 4f * density, labelPaint)

            val slotW = chartW / buckets.size.toFloat()
            val barW = (slotW * 0.66f).coerceIn(2f * density, 24f * density)

            for ((idx, bucket) in buckets.withIndex()) {
                val centerX = leftPad + slotW * (idx + 0.5f)
                val barLeft = centerX - barW / 2f
                val barRight = centerX + barW / 2f
                var currentBottom = baselineY

                for (outcome in StatsOutcome.canonicalOrder) {
                    val count = bucket.countFor(outcome)
                    val color = outcomeColor(outcome, isDark)
                    if (count <= 0) continue
                    val segH = (count.toFloat() / maxTotal.toFloat()) * chartH
                    val segTop = (currentBottom - segH).coerceAtLeast(topPad)
                    barPaint.color = color
                    rect.set(barLeft, segTop, barRight, currentBottom)
                    canvas.drawRect(rect, barPaint)
                    currentBottom = segTop
                }
            }

            // X-axis date labels (start, mid, end to avoid crowding)
            labelPaint.textAlign = Paint.Align.CENTER
            val labelY = h - 4f * density
            val labelIndices = when {
                buckets.size == 1 -> listOf(0)
                buckets.size == 2 -> listOf(0, 1)
                else -> listOf(0, buckets.size / 2, buckets.lastIndex)
            }
            for (idx in labelIndices) {
                val dateLabel = shortDate(buckets[idx].date)
                val rawX = leftPad + slotW * (idx + 0.5f)
                val clampedX = rawX.coerceIn(leftPad + 16f * density, w - 16f * density)
                canvas.drawText(dateLabel, clampedX, labelY, labelPaint)
            }
        }

        private fun shortDate(date: String): String =
            if (date.length >= 10) date.substring(5, 10) else date
    }

    companion object {
        /**
         * Distinct outcome colors with strong contrast in both light and dark modes.
         * `expired` (slate/grey) is distinct from `denied` (red).
         * `auto` (blue) is distinct from `approved` (green).
         */
        fun outcomeColor(outcome: StatsOutcome, isDark: Boolean): Int = when (outcome) {
            StatsOutcome.APPROVED -> Color.parseColor(if (isDark) "#5FA37D" else "#4A8564")
            StatsOutcome.DENIED -> Color.parseColor(if (isDark) "#C46B6B" else "#A85252")
            StatsOutcome.EXPIRED -> Color.parseColor(if (isDark) "#8E949E" else "#6E7580")
            StatsOutcome.AUTO -> Color.parseColor(if (isDark) "#6B93B5" else "#4F7594")
        }

        fun tierColor(tier: RiskLevel, isDark: Boolean): Int = when (tier) {
            RiskLevel.NONE -> Color.parseColor(if (isDark) "#5FA37D" else "#4A8564")
            RiskLevel.ORANGE -> Color.parseColor(if (isDark) "#C99A5B" else "#A87B3F")
            RiskLevel.RED -> Color.parseColor(if (isDark) "#C46B6B" else "#A85252")
        }
    }
}
