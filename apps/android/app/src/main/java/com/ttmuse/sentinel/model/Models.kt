package com.ttmuse.sentinel.model

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.time.OffsetDateTime

private val COLONLESS_OFFSET_REGEX = Regex("([+-]\\d{2})(\\d{2})$")

/**
 * Parses an RFC 3339 / ISO-8601 timestamp string into epoch milliseconds, or null if
 * blank/invalid. Supports lowercase `t`/`z` and colonless offsets (e.g. `+0000`, `-0500`).
 */
fun parseRfc3339EpochMs(raw: String): Long? {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return null
    val normalized = trimmed
        .replace('t', 'T')
        .replace('z', 'Z')
        .replace(COLONLESS_OFFSET_REGEX, "$1:$2")
    return runCatching { Instant.parse(normalized).toEpochMilli() }.getOrNull()
        ?: runCatching { OffsetDateTime.parse(normalized).toInstant().toEpochMilli() }.getOrNull()
}

enum class RiskLevel(val wireValue: String, val displayLabel: String) {
    NONE("none", "Low risk"),
    ORANGE("orange", "Medium risk"),
    RED("red", "Locked (Red)");

    companion object {
        fun fromWire(value: String): RiskLevel =
            entries.firstOrNull { it.wireValue == value.lowercase() }
                ?: throw IllegalArgumentException("Unknown risk level: $value")
    }
}

enum class DecisionKind(val wireValue: String) {
    APPROVE("approve"),
    DENY("deny");

    companion object {
        fun fromWire(value: String): DecisionKind =
            entries.firstOrNull { it.wireValue == value }
                ?: throw IllegalArgumentException("Decision must be 'approve' or 'deny'")
    }
}

enum class EventStatus(val wireValue: String) {
    PENDING("pending"),
    APPROVED("approved"),
    DENIED("denied"),
    EXPIRED("expired"),
    SUPERSEDED("superseded"),
    UNKNOWN("unknown");

    companion object {
        /**
         * Strictly parses a wire event status. Unrecognized values map to [UNKNOWN]
         * (never failing open to [PENDING]) so future terminal statuses can never
         * render as actionable pending cards.
         */
        fun fromWire(value: String): EventStatus =
            entries.firstOrNull { it != UNKNOWN && it.wireValue == value.trim().lowercase() } ?: UNKNOWN
    }
}

data class ScanSummary(
    val hits: Map<String, Long> = emptyMap(),
    val escalated: Boolean = false
) {
    fun toJson(): JSONObject {
        val hitsObj = JSONObject()
        hits.toSortedMap().forEach { (k, v) -> hitsObj.put(k, v) }
        return JSONObject()
            .put("hits", hitsObj)
            .put("escalated", escalated)
    }

    companion object {
        fun fromJson(obj: JSONObject?): ScanSummary {
            if (obj == null) return ScanSummary()
            val hits = mutableMapOf<String, Long>()
            val hitsObj = obj.optJSONObject("hits")
            if (hitsObj != null) {
                val keys = hitsObj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    hits[key] = hitsObj.optLong(key, 0L)
                }
            }
            return ScanSummary(hits = hits, escalated = obj.optBoolean("escalated", false))
        }
    }

    /** Returns true only when at least one actual infrastructure pattern category matched (#537). */
    val hasInfraHit: Boolean
        get() = hits.any { (category, count) ->
            if (count <= 0L) return@any false
            val c = category.trim().lowercase()
            c == "infra" ||
                c.startsWith("infra_") ||
                c == "node_name" ||
                c == "internal_path" ||
                c == "ip" ||
                c == "storage_config"
        }
}

data class PayloadField(
    val label: String,
    val value: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("label", label)
        .put("value", value)

    companion object {
        fun fromJson(obj: JSONObject?): PayloadField? {
            if (obj == null) return null
            val label = obj.optString("label", "").trim()
            val value = obj.optString("value", "")
            if (label.isEmpty() || value.isEmpty()) return null
            return PayloadField(label = label, value = value)
        }
    }
}

data class DecodedPayload(
    val kind: String,
    val preview: String? = null,
    val fields: List<PayloadField> = emptyList(),
    val truncated: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject()
        .put("kind", kind)
        .apply {
            if (!preview.isNullOrBlank()) put("preview", preview)
            val arr = JSONArray()
            fields.forEach { arr.put(it.toJson()) }
            if (arr.length() > 0) put("fields", arr)
            if (truncated) put("truncated", true)
        }

    /**
     * Minimal payload DTO sent to the card-face WebView SPA (`#274` R1 B11 F3).
     * Intentionally omits `fields` so full caller-supplied body never enters the JS context.
     */
    fun toSpaPreviewJson(): JSONObject = JSONObject()
        .put("kind", kind)
        .apply {
            if (!preview.isNullOrBlank()) put("preview", preview)
            if (truncated) put("truncated", true)
        }

    /** Returns the single-line preview for the card face when distinct from [existingTitle]. */
    fun cardPreviewLine(existingTitle: String): String? {
        val p = preview?.replace(Regex("\\s+"), " ")?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (p == existingTitle.trim()) return null
        return truncatePlainText(p, MAX_PREVIEW_CHARS)
    }

    companion object {
        const val UNTRUSTED_SECTION_HEADING = "請求內容（未信任輸入）"
        const val MAX_PREVIEW_CHARS = 120

        /**
         * Prefixes every line with a quote bar (`│ `) so untrusted caller text cannot visually
         * spoof system headings, scan rows, truncation notices, or status labels.
         */
        fun quoteLinesForDisplay(value: String): String =
            value.replace("\r\n", "\n")
                .replace('\r', '\n')
                .split('\n')
                .joinToString("\n") { "│ $it" }

        /** UTF-16-safe code-point truncation helper for single-line card-face preview rendering. */
        fun truncatePlainText(value: String, maxChars: Int): String {
            val cpCount = value.codePointCount(0, value.length)
            if (cpCount <= maxChars) return value
            val endIndex = value.offsetByCodePoints(0, maxChars)
            return value.substring(0, endIndex).trimEnd() + "…"
        }

        fun fromJson(obj: JSONObject?): DecodedPayload? {
            if (obj == null) return null
            val kind = obj.optString("kind", "").trim()
            if (kind.isEmpty()) return null
            val preview = if (obj.isNull("preview")) null else obj.optString("preview").takeIf { it.isNotBlank() }
            val fields = mutableListOf<PayloadField>()
            obj.optJSONArray("fields")?.let { arr ->
                for (i in 0 until arr.length()) {
                    PayloadField.fromJson(arr.optJSONObject(i))?.let { fields.add(it) }
                }
            }
            return DecodedPayload(
                kind = kind,
                preview = preview,
                fields = fields,
                truncated = obj.optBoolean("truncated", false)
            )
        }
    }
}

/**
 * Explicit origin marker for a [GateEvent] so ownership checks are structural
 * rather than inferred from ID membership or naming conventions (#339).
 */
enum class EventSource {
    /** Real event received from the Gate server feed. */
    LIVE,

    /** Locally synthesized demo / simulated event (never persisted in LiveFeedState). */
    LOCAL_SIMULATED
}

data class GateEvent(
    val id: String,
    val cursor: Long = 0L,
    val caller: String,
    val target: String,
    val action: String,
    val title: String,
    val reason: String,
    val payloadRef: String? = null,
    val scan: ScanSummary = ScanSummary(),
    val risk: RiskLevel = RiskLevel.NONE,
    val expiry: String,
    val status: EventStatus = EventStatus.PENDING,
    val visibility: String? = null,
    val rawAction: String? = null,
    val githubLogin: String? = null,
    val payload: DecodedPayload? = null,
    val source: EventSource = EventSource.LIVE,
    val autopilotDeadlineAt: String? = null,
    val tierSource: String? = null
) {
    val isLocalSimulated: Boolean
        get() = source == EventSource.LOCAL_SIMULATED

    val canSwipeApprove: Boolean
        get() = risk != RiskLevel.RED

    val githubTargetLink: GitHubTargetLink?
        get() = GitHubTargetLink.fromRawAction(rawAction)

    /**
     * Parses RFC 3339 / ISO-8601 [expiry] string into epoch milliseconds, or null if absent/invalid.
     * Supports lowercase `t`/`z` and colonless timezone offsets (e.g. `+0000`, `-0500`).
     */
    fun parseExpiryEpochMs(): Long? = parseRfc3339EpochMs(expiry)

    /**
     * Parses optional server-provided RFC 3339 [autopilotDeadlineAt] into epoch milliseconds,
     * or null if absent/blank/invalid.
     */
    fun parseAutopilotDeadlineEpochMs(): Long? =
        autopilotDeadlineAt?.takeIf { it.isNotBlank() }?.let { parseRfc3339EpochMs(it) }

    /**
     * Returns remaining Autopilot pending-window seconds anchored strictly to the server-provided
     * [autopilotDeadlineAt] deadline (never negative), or null when the event is not `PENDING`
     * or lacks a valid deadline.
     */
    fun autopilotRemainingSeconds(nowEpochMs: Long = System.currentTimeMillis()): Int? {
        if (status != EventStatus.PENDING || risk != RiskLevel.NONE) return null
        val deadlineMs = parseAutopilotDeadlineEpochMs() ?: return null
        val diffMs = deadlineMs - nowEpochMs
        if (diffMs <= 0L) return 0
        return kotlin.math.ceil(diffMs / 1000.0).toInt()
    }

    /**
     * Returns true when this hold card is expired by explicit status, missing/unparseable [expiry],
     * or elapsed [expiry] TTL.
     * Fail-closed: blank or unparseable expiry strings fail toward expired (void / default deny).
     */
    fun isExpired(nowEpochMs: Long = System.currentTimeMillis()): Boolean {
        if (status == EventStatus.EXPIRED) return true
        val expiryMs = parseExpiryEpochMs() ?: return true
        return expiryMs <= nowEpochMs
    }

    fun toSpaJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("cursor", cursor)
        .put("caller", caller)
        .put("target", target)
        .put("action", action)
        .put("title", title)
        .put("reason", reason)
        .put("payload_ref", payloadRef ?: JSONObject.NULL)
        .put("scan", scan.toJson())
        .put("risk", risk.wireValue)
        .put("expiry", expiry)
        .put("status", status.wireValue)
        .apply {
            if (!visibility.isNullOrBlank()) put("visibility", visibility)
            if (!rawAction.isNullOrBlank()) put("raw_action", rawAction)
            if (!githubLogin.isNullOrBlank()) put("github_login", githubLogin)
            if (payload != null) put("payload", payload.toSpaPreviewJson())
            if (!autopilotDeadlineAt.isNullOrBlank()) put("autopilot_deadline_at", autopilotDeadlineAt)
            if (!tierSource.isNullOrBlank()) put("tier_source", tierSource)
        }

    companion object {
        fun fromJson(obj: JSONObject): GateEvent = GateEvent(
            id = obj.getString("id"),
            cursor = obj.optLong("cursor", 0L),
            caller = obj.optString("caller", ""),
            target = obj.optString("target", ""),
            action = obj.optString("action", ""),
            title = obj.optString("title", ""),
            reason = obj.optString("reason", ""),
            payloadRef = if (obj.isNull("payload_ref")) null else obj.optString("payload_ref"),
            scan = ScanSummary.fromJson(obj.optJSONObject("scan")),
            risk = RiskLevel.fromWire(obj.optString("risk", "none")),
            expiry = obj.optString("expiry", ""),
            status = EventStatus.fromWire(obj.optString("status", "pending")),
            visibility = if (obj.isNull("visibility")) null else obj.optString("visibility").takeIf { it.isNotBlank() },
            rawAction = if (obj.isNull("raw_action")) null else obj.optString("raw_action").takeIf { it.isNotBlank() },
            githubLogin = if (obj.isNull("github_login")) null else obj.optString("github_login").takeIf { it.isNotBlank() },
            payload = if (obj.isNull("payload")) null else DecodedPayload.fromJson(obj.optJSONObject("payload")),
            autopilotDeadlineAt = if (obj.isNull("autopilot_deadline_at")) null else obj.optString("autopilot_deadline_at").takeIf { it.isNotBlank() },
            tierSource = if (obj.isNull("tier_source")) null else obj.optString("tier_source").trim().takeIf { it.isNotBlank() }
        )

        fun listToSpaJson(events: List<GateEvent>): JSONArray {
            val arr = JSONArray()
            events.forEach { arr.put(it.toSpaJson()) }
            return arr
        }
    }
}

enum class ThemeID(val wireValue: String, val displayName: String) {
    STYLE_A("style-a", "Style A — Title-first"),
    STYLE_B("style-b", "Style B — Action-first (Default)"),
    STYLE_C("style-c", "Style C — Context-first"),
    STYLE_D("style-d", "Style D — Compact");

    companion object {
        val DEFAULT = STYLE_B
        fun fromWire(value: String?): ThemeID =
            entries.firstOrNull { it.wireValue == value } ?: DEFAULT
    }
}

/**
 * 4-tier owner-presence biometric policy matching openabdev/openab-sentinel#130.
 * Applies strictly to `approve` decisions. `deny` NEVER requires biometrics at any tier.
 */
enum class BiometricPolicy(val wireValue: String, val displayName: String, val description: String) {
    ALL(
        "all",
        "All approvals",
        "Require biometrics for every approve; deny never prompts."
    ),
    NONE(
        "none",
        "No approvals",
        "Skip biometrics on approve (red-card detail lock still applies); deny never prompts."
    ),
    MEDIUM_AND_HIGH(
        "mediumAndHigh",
        "Medium & high risk",
        "Require biometrics for orange/red approves; low-risk approves sign directly; deny never prompts."
    ),
    HIGH_ONLY(
        "highOnly",
        "High risk only (Default)",
        "Require biometrics for red approves only; orange/low approve directly; deny never prompts."
    );

    fun requiresBiometric(decision: DecisionKind, risk: RiskLevel): Boolean {
        if (decision == DecisionKind.DENY) return false
        return when (this) {
            ALL -> true
            NONE -> false
            MEDIUM_AND_HIGH -> risk == RiskLevel.ORANGE || risk == RiskLevel.RED
            HIGH_ONLY -> risk == RiskLevel.RED
        }
    }

    companion object {
        val DEFAULT = HIGH_ONLY
        fun fromWire(value: String?): BiometricPolicy =
            entries.firstOrNull { it.wireValue == value } ?: DEFAULT
    }
}

/**
 * Bilingual UI language preference (`#297`).
 * Fresh installs default to Traditional Chinese ([ZH_HANT]).
 */
enum class AppLanguage(val wireValue: String, val displayName: String) {
    ZH_HANT("zh-Hant", "繁體中文"),
    EN("en", "English");

    companion object {
        val DEFAULT = ZH_HANT

        fun fromWire(value: String?): AppLanguage = when (value?.trim()?.lowercase()) {
            "en", "en-us", "en-gb" -> EN
            "zh-hant", "zh-tw", "zh-hk", "zh-mo" -> ZH_HANT
            else -> DEFAULT
        }
    }
}

/**
 * Dual launcher icon choice matching iOS #141.
 */
enum class AppIconChoice(val wireValue: String, val aliasClassName: String) {
    PUSHOU("pushou", "com.ttmuse.sentinel.LauncherPushou"),
    SHAOBING("shaobing", "com.ttmuse.sentinel.LauncherShaobing");

    companion object {
        val DEFAULT = PUSHOU
        fun fromWire(value: String?): AppIconChoice =
            entries.firstOrNull { it.wireValue == value } ?: DEFAULT
    }
}

data class WellKnownConfig(
    val protocolVersion: String,
    val rpId: String,
    val rpName: String,
    val serverPublicKeyB64: String?,
    val supportedModes: List<String>,
    val defaultTheme: String,
    val authExtensions: List<String>
) {
    fun toJson(): JSONObject {
        val modes = JSONArray()
        supportedModes.forEach { modes.put(it) }
        val exts = JSONArray()
        authExtensions.forEach { exts.put(it) }
        return JSONObject()
            .put("protocol_version", protocolVersion)
            .put("rp_id", rpId)
            .put("rp_name", rpName)
            .put("server_public_key_b64", serverPublicKeyB64 ?: JSONObject.NULL)
            .put("supported_modes", modes)
            .put("default_theme", defaultTheme)
            .put("auth_extensions", exts)
    }

    companion object {
        fun fromJson(obj: JSONObject): WellKnownConfig {
            val modes = mutableListOf<String>()
            obj.optJSONArray("supported_modes")?.let { arr ->
                for (i in 0 until arr.length()) modes.add(arr.getString(i))
            }
            val exts = mutableListOf<String>()
            obj.optJSONArray("auth_extensions")?.let { arr ->
                for (i in 0 until arr.length()) exts.add(arr.getString(i))
            }
            return WellKnownConfig(
                protocolVersion = obj.getString("protocol_version"),
                rpId = obj.getString("rp_id"),
                rpName = obj.getString("rp_name"),
                serverPublicKeyB64 = if (obj.isNull("server_public_key_b64")) null else obj.optString("server_public_key_b64"),
                supportedModes = modes,
                defaultTheme = obj.optString("default_theme", ThemeID.DEFAULT.wireValue),
                authExtensions = exts
            )
        }
    }
}

data class PairingOptionsResponse(
    val rpId: String,
    val rpName: String,
    val challenge: String,
    val tailnetIdentity: String,
    val expiresAt: String
) {
    companion object {
        fun fromJson(obj: JSONObject): PairingOptionsResponse = PairingOptionsResponse(
            rpId = obj.getString("rp_id"),
            rpName = obj.getString("rp_name"),
            challenge = obj.getString("challenge"),
            tailnetIdentity = obj.getString("tailnet_identity"),
            expiresAt = obj.getString("expires_at")
        )
    }
}

data class EnrolledDeviceProfile(
    val deviceId: String,
    val tailnetIdentity: String,
    val keyId: String,
    val publicKeyX963B64: String,
    val enrolledAt: String,
    val revoked: Boolean
) {
    companion object {
        fun fromJson(obj: JSONObject): EnrolledDeviceProfile = EnrolledDeviceProfile(
            deviceId = obj.getString("device_id"),
            tailnetIdentity = obj.getString("tailnet_identity"),
            keyId = obj.getString("key_id"),
            publicKeyX963B64 = obj.getString("public_key_x963_b64"),
            enrolledAt = obj.optString("enrolled_at", ""),
            revoked = obj.optBoolean("revoked", false)
        )
    }
}

data class SignedDecisionRequest(
    val rpId: String,
    val deviceId: String,
    val keyId: String,
    val decisionId: String,
    val eventId: String,
    val decision: DecisionKind,
    val signedAt: String,
    val signatureDerB64: String,
    val ownerPresenceVerified: Boolean,
    val simulated: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject()
        .put("rp_id", rpId)
        .put("device_id", deviceId)
        .put("key_id", keyId)
        .put("decision_id", decisionId)
        .put("event_id", eventId)
        .put("decision", decision.wireValue)
        .put("signed_at", signedAt)
        .put("signature_der_b64", signatureDerB64)
        .put("owner_presence_verified", ownerPresenceVerified)
        .put("simulated", simulated)
}

data class DecisionOutcomeResponse(
    val decisionId: String,
    val eventId: String,
    val decision: DecisionKind,
    val status: EventStatus,
    val idempotentReplay: Boolean,
    val ownerPresenceVerified: Boolean,
    val resolvedAt: String
) {
    companion object {
        fun fromJson(obj: JSONObject): DecisionOutcomeResponse = DecisionOutcomeResponse(
            decisionId = obj.getString("decision_id"),
            eventId = obj.getString("event_id"),
            decision = DecisionKind.fromWire(obj.getString("decision")),
            status = EventStatus.fromWire(obj.optString("status", "pending")),
            idempotentReplay = obj.optBoolean("idempotent_replay", false),
            ownerPresenceVerified = obj.optBoolean("owner_presence_verified", false),
            resolvedAt = obj.optString("resolved_at", "")
        )
    }
}

data class EndpointProfile(
    val endpoint: String,
    val rpId: String? = null,
    val rpName: String? = null,
    val deviceId: String? = null,
    val keyId: String? = null,
    val keyAlias: String? = null,
    val tailnetIdentity: String? = null,
    val lastCursor: Long = 0L,
    val lastInstanceId: String? = null,
    val syncEpoch: String? = null,
    val lastSeenSeq: Long = 0L,
    val wellKnown: WellKnownConfig? = null
) {
    val isPaired: Boolean
        get() = !deviceId.isNullOrBlank() && !keyId.isNullOrBlank() && !rpId.isNullOrBlank()

    fun toJson(): JSONObject = JSONObject()
        .put("endpoint", endpoint)
        .put("rp_id", rpId ?: JSONObject.NULL)
        .put("rp_name", rpName ?: JSONObject.NULL)
        .put("device_id", deviceId ?: JSONObject.NULL)
        .put("key_id", keyId ?: JSONObject.NULL)
        .put("key_alias", keyAlias ?: JSONObject.NULL)
        .put("tailnet_identity", tailnetIdentity ?: JSONObject.NULL)
        .put("last_cursor", lastCursor)
        .put("last_instance_id", lastInstanceId ?: JSONObject.NULL)
        .put("sync_epoch", syncEpoch ?: JSONObject.NULL)
        .put("last_seen_seq", lastSeenSeq.coerceAtLeast(0L))
        .put("well_known", wellKnown?.toJson() ?: JSONObject.NULL)

    companion object {
        fun fromJson(obj: JSONObject): EndpointProfile = EndpointProfile(
            endpoint = obj.getString("endpoint"),
            rpId = if (obj.isNull("rp_id")) null else obj.optString("rp_id"),
            rpName = if (obj.isNull("rp_name")) null else obj.optString("rp_name"),
            deviceId = if (obj.isNull("device_id")) null else obj.optString("device_id"),
            keyId = if (obj.isNull("key_id")) null else obj.optString("key_id"),
            keyAlias = if (!obj.has("key_alias") || obj.isNull("key_alias")) null else obj.optString("key_alias").takeIf { it.isNotBlank() },
            tailnetIdentity = if (obj.isNull("tailnet_identity")) null else obj.optString("tailnet_identity"),
            lastCursor = obj.optLong("last_cursor", 0L),
            lastInstanceId = if (!obj.has("last_instance_id") || obj.isNull("last_instance_id")) null else obj.optString("last_instance_id").takeIf { it.isNotBlank() },
            syncEpoch = if (!obj.has("sync_epoch") || obj.isNull("sync_epoch")) null else obj.optString("sync_epoch").takeIf { it.isNotBlank() },
            lastSeenSeq = obj.optLong("last_seen_seq", 0L).coerceAtLeast(0L),
            wellKnown = obj.optJSONObject("well_known")?.let { WellKnownConfig.fromJson(it) }
        )
    }
}

enum class AutopilotMode(val wireValue: String, val displayLabel: String) {
    OFF("off", "Off"),
    GREEN("green", "Green"),
    ORANGE("orange", "Orange (Locked)");

    companion object {
        fun fromWire(value: String): AutopilotMode =
            entries.firstOrNull { it.wireValue == value.trim().lowercase() } ?: OFF
    }
}

data class AutopilotGrantScope(
    val grantId: String,
    val identity: String,
    val route: String,
    val methods: List<String>,
    val paths: List<String>,
    val tiers: List<String>
) {
    companion object {
        fun fromJson(obj: JSONObject): AutopilotGrantScope = AutopilotGrantScope(
            grantId = obj.getString("grant_id"),
            identity = obj.getString("identity"),
            route = obj.getString("route"),
            methods = jsonStringList(obj.optJSONArray("methods")),
            paths = jsonStringList(obj.optJSONArray("paths")),
            tiers = jsonStringList(obj.optJSONArray("tiers"))
        )

        private fun jsonStringList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            return buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val v = arr.optString(i, "").trim()
                    if (v.isNotEmpty()) add(v)
                }
            }
        }
    }
}

data class AutopilotStatusResponse(
    val mode: AutopilotMode,
    val diskMode: AutopilotMode = mode,
    val overridden: Boolean = false,
    val pendingWindowSecs: Long,
    val policyGeneration: Long,
    val orangeLocked: Boolean,
    val activeScope: List<AutopilotGrantScope>,
    val ignoreGreenNotifications: Boolean = false
) {
    companion object {
        fun fromJson(obj: JSONObject): AutopilotStatusResponse {
            val mode = AutopilotMode.fromWire(obj.getString("mode"))
            val diskMode = if (obj.has("disk_mode") && !obj.isNull("disk_mode")) {
                AutopilotMode.fromWire(obj.getString("disk_mode"))
            } else {
                mode
            }
            val scopeArr = obj.optJSONArray("active_scope")
            val scope = if (scopeArr == null) {
                emptyList()
            } else {
                buildList(scopeArr.length()) {
                    for (i in 0 until scopeArr.length()) {
                        scopeArr.optJSONObject(i)?.let { add(AutopilotGrantScope.fromJson(it)) }
                    }
                }
            }
            return AutopilotStatusResponse(
                mode = mode,
                diskMode = diskMode,
                overridden = obj.optBoolean("overridden", mode != diskMode),
                pendingWindowSecs = obj.optLong("pending_window_secs", 15L),
                policyGeneration = obj.optLong("policy_generation", 0L),
                orangeLocked = obj.optBoolean("orange_locked", true),
                activeScope = scope,
                ignoreGreenNotifications = obj.optBoolean("ignore_green_notifications", false)
            )
        }
    }
}

data class UpdateAutopilotPreferencesRequest(
    val ignoreGreenNotifications: Boolean
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("ignore_green_notifications", ignoreGreenNotifications)
    }
}

data class SignedAutopilotToggleRequest(
    val rpId: String,
    val deviceId: String,
    val keyId: String,
    val changeId: String,
    val mode: AutopilotMode,
    val signedAt: String,
    val signatureDerB64: String,
    val ownerPresenceVerified: Boolean
) {
    fun toJson(): JSONObject = JSONObject()
        .put("rp_id", rpId)
        .put("device_id", deviceId)
        .put("key_id", keyId)
        .put("change_id", changeId)
        .put("mode", mode.wireValue)
        .put("signed_at", signedAt)
        .put("signature_der_b64", signatureDerB64)
        .put("owner_presence_verified", ownerPresenceVerified)
}


/**
 * Layer 2 action tier override level (`openabdev/openab-sentinel#460`).
 * Strictly ordered: GREEN < ORANGE < RED.
 */
enum class TierOverrideLevel(val wireValue: String, val displayLabel: String, val severity: Int) {
    GREEN("green", "Green", 0),
    ORANGE("orange", "Orange", 1),
    RED("red", "Red", 2);

    fun isDowngradeTo(target: TierOverrideLevel): Boolean = target.severity < this.severity
    fun isUpgradeTo(target: TierOverrideLevel): Boolean = target.severity > this.severity

    companion object {
        fun fromWire(raw: String): TierOverrideLevel? = when (raw.lowercase()) {
            "green" -> GREEN
            "orange" -> ORANGE
            "red" -> RED
            else -> null
        }
    }
}

data class BroadcastResult(
    val attemptedDevices: Int = 0,
    val sentDevices: Int = 0,
    val skipped: Int = 0,
    val failed: Int = 0,
    val unconfigured: Boolean = false,
    val auditFailed: Boolean = false
) {
    companion object {
        fun fromJson(obj: JSONObject?): BroadcastResult {
            if (obj == null) return BroadcastResult()
            return BroadcastResult(
                attemptedDevices = obj.optInt("attempted_devices", 0),
                sentDevices = obj.optInt("sent_devices", 0),
                skipped = obj.optInt("skipped", 0),
                failed = obj.optInt("failed", 0),
                unconfigured = obj.optBoolean("unconfigured", false),
                auditFailed = obj.optBoolean("audit_failed", false)
            )
        }
    }
}

data class TierOverrideActionBinding(
    val changeId: String,
    val category: String,
    val target: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("change_id", changeId)
        .put("category", category)
        .put("target", target)
}

data class PasskeyAuthOptionsResponse(
    val rpId: String,
    val deviceId: String,
    val challenge: String,
    val allowCredentials: List<String>,
    val expiresAt: String
) {
    companion object {
        fun fromJson(obj: JSONObject): PasskeyAuthOptionsResponse {
            val arr = obj.optJSONArray("allow_credentials")
            val creds = if (arr == null) emptyList() else buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    add(arr.getString(i))
                }
            }
            return PasskeyAuthOptionsResponse(
                rpId = obj.getString("rp_id"),
                deviceId = obj.getString("device_id"),
                challenge = obj.getString("challenge"),
                allowCredentials = creds,
                expiresAt = obj.getString("expires_at")
            )
        }
    }
}

data class TierOverrideEntry(
    val category: String,
    val effectiveTier: TierOverrideLevel,
    val seededDefault: TierOverrideLevel,
    val overridden: Boolean
) {
    companion object {
        fun fromJson(obj: JSONObject): TierOverrideEntry {
            // B4-F2: Fail closed if effective_tier or seeded_default is missing or invalid.
            val rawEffective = obj.optString("effective_tier", "")
            val effective = TierOverrideLevel.fromWire(rawEffective)
                ?: throw IllegalArgumentException("Missing or invalid effective_tier: '$rawEffective'")
            val rawSeeded = obj.optString("seeded_default", "")
            val seeded = TierOverrideLevel.fromWire(rawSeeded)
                ?: throw IllegalArgumentException("Missing or invalid seeded_default: '$rawSeeded'")
            return TierOverrideEntry(
                category = obj.getString("category"),
                effectiveTier = effective,
                seededDefault = seeded,
                overridden = obj.optBoolean("overridden", effective != seeded)
            )
        }
    }
}

data class TierOverridesResponse(
    val schemaVersion: String,
    val policyGeneration: Long,
    val categories: List<TierOverrideEntry>,
    val effective: Map<String, TierOverrideLevel>,
    val seededDefaults: Map<String, TierOverrideLevel>,
    val broadcast: BroadcastResult = BroadcastResult()
) {
    companion object {
        const val EXPECTED_SCHEMA_VERSION = "tier_overrides_v1"

        fun fromJson(obj: JSONObject): TierOverridesResponse {
            // B2-F3: Validate schema_version fail-closed.
            val schemaVersion = obj.optString("schema_version", "")
            if (schemaVersion != EXPECTED_SCHEMA_VERSION) {
                throw IllegalArgumentException(
                    "Unsupported tier_overrides schema_version: '$schemaVersion'"
                )
            }
            val catsArr = obj.optJSONArray("categories")
            val categories = if (catsArr == null) {
                emptyList()
            } else {
                buildList(catsArr.length()) {
                    for (i in 0 until catsArr.length()) {
                        catsArr.optJSONObject(i)?.let { add(TierOverrideEntry.fromJson(it)) }
                    }
                }
            }
            val effective = linkedMapOf<String, TierOverrideLevel>()
            val effObj = obj.optJSONObject("effective")
            if (effObj != null) {
                val keys = effObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = TierOverrideLevel.fromWire(effObj.optString(k, ""))
                        ?: throw IllegalArgumentException("Invalid effective tier for category '$k'")
                    effective[k] = v
                }
            }
            val seeded = linkedMapOf<String, TierOverrideLevel>()
            val seededObj = obj.optJSONObject("seeded_defaults")
            if (seededObj != null) {
                val keys = seededObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = TierOverrideLevel.fromWire(seededObj.optString(k, ""))
                        ?: throw IllegalArgumentException("Invalid seeded_default tier for category '$k'")
                    seeded[k] = v
                }
            }
            return TierOverridesResponse(
                schemaVersion = schemaVersion,
                policyGeneration = obj.optLong("policy_generation", 0L),
                categories = categories,
                effective = effective,
                seededDefaults = seeded,
                broadcast = BroadcastResult.fromJson(obj.optJSONObject("broadcast"))
            )
        }
    }
}

data class TierOverridePasskeyAssertion(
    val challenge: String,
    val credentialId: String,
    val clientDataJsonB64: String,
    val authenticatorDataB64: String,
    val signatureB64: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("challenge", challenge)
        .put("credential_id", credentialId)
        .put("client_data_json_b64", clientDataJsonB64)
        .put("authenticator_data_b64", authenticatorDataB64)
        .put("signature_b64", signatureB64)
}

enum class StepUpKeyRotationReason(val wireValue: String) {
    INITIAL("initial"),
    VOLUNTARY("voluntary"),
    INVALIDATION_RECOVERY("invalidation_recovery");

    companion object {
        fun fromWire(value: String): StepUpKeyRotationReason? =
            entries.firstOrNull { it.wireValue == value }
    }
}

data class StepUpKeyChallengeResponse(
    val rpId: String,
    val deviceId: String,
    val challenge: String,
    val expiresAt: String
) {
    companion object {
        fun fromJson(obj: JSONObject): StepUpKeyChallengeResponse = StepUpKeyChallengeResponse(
            rpId = obj.getString("rp_id"),
            deviceId = obj.getString("device_id"),
            challenge = obj.getString("challenge"),
            expiresAt = obj.getString("expires_at")
        )
    }
}

data class RegisterStepUpKeyRequest(
    val rpId: String,
    val deviceId: String,
    val keyId: String,
    val stepUpKeyId: String,
    val stepUpPublicKeyX963B64: String,
    val challenge: String,
    val rotationReason: StepUpKeyRotationReason? = null,
    val signedAt: String,
    val deviceSignatureDerB64: String,
    val stepUpPopSignatureDerB64: String,
    val previousStepUpSignatureDerB64: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("rp_id", rpId)
        put("device_id", deviceId)
        put("key_id", keyId)
        put("step_up_key_id", stepUpKeyId)
        put("step_up_public_key_x963_b64", stepUpPublicKeyX963B64)
        put("challenge", challenge)
        if (rotationReason != null) {
            put("rotation_reason", rotationReason.wireValue)
        }
        put("signed_at", signedAt)
        put("device_signature_der_b64", deviceSignatureDerB64)
        put("step_up_pop_signature_der_b64", stepUpPopSignatureDerB64)
        if (previousStepUpSignatureDerB64 != null) {
            put("previous_step_up_signature_der_b64", previousStepUpSignatureDerB64)
        }
    }
}

data class RegisterStepUpKeyResponse(
    val rpId: String,
    val deviceId: String,
    val stepUpKeyId: String,
    val registeredAt: String,
    val rotated: Boolean,
    val rotationReason: StepUpKeyRotationReason,
    val broadcast: BroadcastResult = BroadcastResult()
) {
    companion object {
        fun fromJson(obj: JSONObject): RegisterStepUpKeyResponse {
            val rawReason = obj.optString("rotation_reason", "")
            val reason = StepUpKeyRotationReason.fromWire(rawReason)
                ?: throw IllegalArgumentException("Invalid step-up rotation_reason: '$rawReason'")
            return RegisterStepUpKeyResponse(
                rpId = obj.getString("rp_id"),
                deviceId = obj.getString("device_id"),
                stepUpKeyId = obj.getString("step_up_key_id"),
                registeredAt = obj.getString("registered_at"),
                rotated = obj.optBoolean("rotated", false),
                rotationReason = reason,
                broadcast = BroadcastResult.fromJson(obj.optJSONObject("broadcast"))
            )
        }
    }
}

data class TierOverrideStepUpChallengeResponse(
    val rpId: String,
    val deviceId: String,
    val stepUpKeyId: String,
    val challenge: String,
    val actionBinding: TierOverrideActionBinding,
    val expiresAt: String
) {
    companion object {
        fun fromJson(obj: JSONObject): TierOverrideStepUpChallengeResponse {
            val bindingObj = obj.getJSONObject("action_binding")
            return TierOverrideStepUpChallengeResponse(
                rpId = obj.getString("rp_id"),
                deviceId = obj.getString("device_id"),
                stepUpKeyId = obj.getString("step_up_key_id"),
                challenge = obj.getString("challenge"),
                actionBinding = TierOverrideActionBinding(
                    changeId = bindingObj.getString("change_id"),
                    category = bindingObj.getString("category"),
                    target = bindingObj.getString("target")
                ),
                expiresAt = obj.getString("expires_at")
            )
        }
    }
}

data class TierOverrideDeviceKeyStepUp(
    val challenge: String,
    val signatureDerB64: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("challenge", challenge)
        .put("signature_der_b64", signatureDerB64)
}

data class UpdateTierOverrideRequest(
    val rpId: String,
    val deviceId: String,
    val keyId: String,
    val changeId: String,
    val category: String,
    val tier: TierOverrideLevel? = null,
    val resetToDefault: Boolean = false,
    val signedAt: String,
    val signatureDerB64: String,
    val passkeyAssertion: TierOverridePasskeyAssertion? = null,
    val deviceKeyStepUp: TierOverrideDeviceKeyStepUp? = null
) {
    init {
        require(passkeyAssertion == null || deviceKeyStepUp == null) {
            "passkey_assertion and device_key_step_up are mutually exclusive"
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("rp_id", rpId)
        put("device_id", deviceId)
        put("key_id", keyId)
        put("change_id", changeId)
        put("category", category)
        if (tier != null) {
            put("tier", tier.wireValue)
        }
        put("reset_to_default", resetToDefault)
        put("signed_at", signedAt)
        put("signature_der_b64", signatureDerB64)
        if (passkeyAssertion != null) {
            put("passkey_assertion", passkeyAssertion.toJson())
        }
        if (deviceKeyStepUp != null) {
            put("device_key_step_up", deviceKeyStepUp.toJson())
        }
    }
}
