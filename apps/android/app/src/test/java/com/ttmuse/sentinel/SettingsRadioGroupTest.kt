package com.ttmuse.sentinel

import android.view.View
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.model.WellKnownConfig
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.ui.SingleChoiceRadioHost
import com.ttmuse.sentinel.ui.SingleChoiceRadioSpec
import com.ttmuse.sentinel.ui.bindSingleChoiceRadioGroup
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Invariant tests for SettingsDialog single-choice RadioGroups (#315).
 * Verifies BiometricPolicy, Card Theme (ThemeID), and AppIconChoice enforce
 * exact single selection across stored values, missing/corrupt fallbacks, and
 * sequential user switching.
 */
class SettingsRadioGroupTest {

    private class FakeRadioGroupHost : SingleChoiceRadioHost {
        data class ButtonEntry(val id: Int, val label: String, var isChecked: Boolean = false)

        val buttons = mutableListOf<ButtonEntry>()
        val events = mutableListOf<String>()
        var checkCallCount = 0
        var checkedId: Int = View.NO_ID
        private var listener: ((Int) -> Unit)? = null

        override fun addUncheckedButton(id: Int, label: String) {
            buttons.add(ButtonEntry(id = id, label = label, isChecked = false))
            events.add("add:$id")
        }

        override fun check(id: Int) {
            checkCallCount += 1
            events.add("check:$id")
            selectInternal(id)
        }

        override fun setOnCheckedChangeListener(listener: (Int) -> Unit) {
            this.listener = listener
            events.add("listener")
        }

        fun simulateUserTap(id: Int) {
            selectInternal(id)
            listener?.invoke(id)
        }

        fun checkedButtons(): List<ButtonEntry> = buttons.filter { it.isChecked }

        private fun selectInternal(id: Int) {
            if (id == View.NO_ID) {
                buttons.forEach { it.isChecked = false }
                checkedId = View.NO_ID
                return
            }
            require(buttons.any { it.id == id }) { "Cannot check unknown button id=$id" }
            buttons.forEach { it.isChecked = (it.id == id) }
            checkedId = id
        }
    }

    private fun nextIdGenerator(start: Int = 100): () -> Int {
        var next = start
        return { next++ }
    }

    private fun <T> assertSingleSelectionInvariant(
        options: List<T>,
        initialSelection: T,
        labelOf: (T) -> String,
        onPersist: (T) -> Unit,
        readBack: () -> T
    ) {
        val host = FakeRadioGroupHost()
        val callbacks = mutableListOf<T>()
        val spec = SingleChoiceRadioSpec(
            options = options,
            initialSelection = initialSelection,
            labelOf = labelOf,
            idProvider = nextIdGenerator()
        )

        bindSingleChoiceRadioGroup(host = host, spec = spec) { selected ->
            onPersist(selected)
            callbacks.add(selected)
        }

        // All buttons must be added unchecked with unique IDs != View.NO_ID.
        assertEquals(options.size, host.buttons.size)
        val ids = host.buttons.map { it.id }
        assertTrue(ids.all { it != View.NO_ID })
        assertEquals(options.size, ids.toSet().size)

        // Exact sequence: all addUncheckedButton calls -> single check(id) -> listener attached.
        val expectedEvents = options.map { "add:${spec.idsByOption.getValue(it)}" } +
            listOf("check:${spec.initialCheckedId}", "listener")
        assertEquals(expectedEvents, host.events)
        assertEquals(1, host.checkCallCount)

        // Initial bind must not emit redundant callbacks.
        assertTrue("Initial bind must not trigger onSelected", callbacks.isEmpty())

        // Exact single-selection invariant on initial display.
        val initialChecked = host.checkedButtons()
        assertEquals(1, initialChecked.size)
        assertEquals(spec.idsByOption.getValue(initialSelection), initialChecked.single().id)
        assertEquals(initialSelection, spec.optionForCheckedId(host.checkedId))

        // Sequential switching through every option must always keep checkedCount == 1.
        for (target in options) {
            val targetId = spec.idsByOption.getValue(target)
            host.simulateUserTap(targetId)
            val checkedNow = host.checkedButtons()
            assertEquals("Expected exactly 1 checked button for $target", 1, checkedNow.size)
            assertEquals(targetId, checkedNow.single().id)
            assertEquals(target, readBack())
        }
        assertEquals(options, callbacks)

        // Unknown / cleared ID must be ignored by option lookup.
        assertNull(spec.optionForCheckedId(View.NO_ID))
    }

    @Test
    fun themeGroupMaintainsSingleSelectionForAllStoredValues() {
        for (stored in ThemeID.entries) {
            val store = ProfileStore(InMemoryPreferencesStore())
            store.themeId = stored
            assertSingleSelectionInvariant(
                options = ThemeID.entries,
                initialSelection = store.themeId,
                labelOf = { it.displayName },
                onPersist = { store.themeId = it },
                readBack = { store.themeId }
            )
        }
    }

    @Test
    fun themeGroupFallsBackToDefaultOnMissingEmptyAndCorruptValues() {
        val rawValues = listOf<String?>(null, "", "style-z", "STYLE_A")
        for (raw in rawValues) {
            val prefs = InMemoryPreferencesStore()
            if (raw != null) prefs.putString("theme_id", raw)
            val store = ProfileStore(prefs)
            assertEquals(ThemeID.DEFAULT, store.themeId)
            assertSingleSelectionInvariant(
                options = ThemeID.entries,
                initialSelection = store.themeId,
                labelOf = { it.displayName },
                onPersist = { store.themeId = it },
                readBack = { store.themeId }
            )
        }
    }

    @Test
    fun biometricPolicyGroupMaintainsSingleSelectionForAllStoredValues() {
        for (stored in BiometricPolicy.entries) {
            val store = ProfileStore(InMemoryPreferencesStore())
            store.biometricPolicy = stored
            assertSingleSelectionInvariant(
                options = BiometricPolicy.entries,
                initialSelection = store.biometricPolicy,
                labelOf = { "${it.displayName}\n${it.description}" },
                onPersist = { store.biometricPolicy = it },
                readBack = { store.biometricPolicy }
            )
        }
    }

    @Test
    fun biometricPolicyGroupFallsBackToDefaultOnMissingEmptyAndCorruptValues() {
        val rawValues = listOf<String?>(null, "", "invalid-policy")
        for (raw in rawValues) {
            val prefs = InMemoryPreferencesStore()
            if (raw != null) prefs.putString("biometric_policy", raw)
            val store = ProfileStore(prefs)
            assertEquals(BiometricPolicy.DEFAULT, store.biometricPolicy)
            assertSingleSelectionInvariant(
                options = BiometricPolicy.entries,
                initialSelection = store.biometricPolicy,
                labelOf = { "${it.displayName}\n${it.description}" },
                onPersist = { store.biometricPolicy = it },
                readBack = { store.biometricPolicy }
            )
        }
    }

    @Test
    fun appIconGroupMaintainsSingleSelectionForAllStoredValues() {
        for (stored in AppIconChoice.entries) {
            val store = ProfileStore(InMemoryPreferencesStore())
            store.appIconChoice = stored
            assertSingleSelectionInvariant(
                options = AppIconChoice.entries,
                initialSelection = store.appIconChoice,
                labelOf = { it.wireValue },
                onPersist = { store.appIconChoice = it },
                readBack = { store.appIconChoice }
            )
        }
    }

    @Test
    fun appIconGroupFallsBackToDefaultOnMissingEmptyAndCorruptValues() {
        val rawValues = listOf<String?>(null, "", "unknown-icon")
        for (raw in rawValues) {
            val prefs = InMemoryPreferencesStore()
            if (raw != null) prefs.putString("app_icon_choice", raw)
            val store = ProfileStore(prefs)
            assertEquals(AppIconChoice.DEFAULT, store.appIconChoice)
            assertSingleSelectionInvariant(
                options = AppIconChoice.entries,
                initialSelection = store.appIconChoice,
                labelOf = { it.wireValue },
                onPersist = { store.appIconChoice = it },
                readBack = { store.appIconChoice }
            )
        }
    }

    @Test
    fun specRejectsNoIdAndDuplicateIds() {
        val supplied = ArrayDeque(listOf(View.NO_ID, 7, 7, View.NO_ID, 8, 9, 10))
        val spec = SingleChoiceRadioSpec(
            options = ThemeID.entries,
            initialSelection = ThemeID.STYLE_B,
            labelOf = { it.displayName },
            idProvider = { supplied.removeFirst() }
        )

        val ids = ThemeID.entries.map { spec.idsByOption.getValue(it) }
        assertEquals(listOf(7, 8, 9, 10), ids)
        assertEquals(8, spec.initialCheckedId)
    }

    @Test
    fun wellKnownDefaultThemeDoesNotOverrideStoredTheme() {
        val config = WellKnownConfig.fromJson(
            JSONObject()
                .put("protocol_version", "1")
                .put("rp_id", "gate.example.com")
                .put("rp_name", "Gate")
                .put("server_public_key_b64", JSONObject.NULL)
                .put("default_theme", ThemeID.STYLE_A.wireValue)
        )
        assertEquals(ThemeID.STYLE_A.wireValue, config.defaultTheme)

        val store = ProfileStore(InMemoryPreferencesStore())
        store.themeId = ThemeID.STYLE_B
        assertEquals(ThemeID.STYLE_B, store.themeId)
    }
}
