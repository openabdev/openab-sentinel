import SwiftUI

enum AppVersionDisplay {
    static func formatted(bundle: Bundle = .main) -> String {
        formatted(
            shortVersion: bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
            buildNumber: bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        )
    }

    static func formatted(shortVersion: String?, buildNumber: String?) -> String {
        let short = shortVersion?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = buildNumber?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch (!short.isEmpty, !build.isEmpty) {
        case (true, true):
            return "\(short) (\(build))"
        case (true, false):
            return short
        case (false, true):
            return build
        case (false, false):
            return "—"
        }
    }
}

struct SettingsView: View {
    @ObservedObject var appState: AppState
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true
    var onShowConnectionDetail: () -> Void = {}
    @State private var pairingMessage: String?
    @State private var isEditingEndpoint = false
    @State private var activeAlternateIconName: String? = UIApplication.shared.alternateIconName

    var body: some View {
        ZStack {
            palette.appBackground
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if appState.isDemoMode {
                    DemoModeBanner(language: appState.appLanguage) {
                        appState.exitDemoMode()
                    }
                }

                if isTopBarActive {
                    ShellTopBar(
                        title: L10n.t("app_name", appState.appLanguage),
                        onOpenDrawer: onOpenDrawer,
                        menuAccessibilityLabel: L10n.t("action_menu", appState.appLanguage),
                        subhead: {
                            ConnectionStatusPill(
                                presentation: appState.connectionStatusPresentation,
                                onTap: onShowConnectionDetail
                            )
                        }
                    )
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                HStack {
                    Text(L10n.t(appState.isDemoMode ? "nav_title_settings_demo" : "nav_title_settings", appState.appLanguage))
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(palette.titleText)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 4)

                Form {
            Section(L10n.t("settings_section_language", appState.appLanguage)) {
                Picker(L10n.t("settings_section_language", appState.appLanguage), selection: $appState.appLanguage) {
                    ForEach(AppLanguage.allCases) { lang in
                        Text(lang.displayName).tag(lang)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("settingsLanguagePicker")
                Text(L10n.t("settings_language_hint", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }
            .listRowBackground(palette.surfaceBackground)

                        Section("外觀與主題") {
                VStack(alignment: .leading, spacing: 10) {
                    Text("主題配色")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(palette.textSecondary)

                    LazyVGrid(
                        columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 3),
                        spacing: 8
                    ) {
                        ForEach(AppTheme.allCases) { theme in
                            let selected = appState.appTheme == theme
                            Button {
                                appState.appTheme = theme
                            } label: {
                                Text(theme.displayName)
                                    .font(.subheadline.weight(selected ? .semibold : .regular))
                                    .foregroundStyle(selected ? palette.onPrimary : palette.textPrimary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 10)
                                    .background(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(selected ? palette.primary : palette.appBackground)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .stroke(selected ? palette.primary : palette.surfaceBorder, lineWidth: selected ? 1.5 : 1)
                                    )
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("appThemeChip_\(theme.rawValue)")
                            .accessibilityLabel(theme.displayName)
                            .accessibilityAddTraits(selected ? .isSelected : [])
                        }
                    }

                    Text("明暗模式")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(palette.textSecondary)
                        .padding(.top, 4)

                    HStack(spacing: 6) {
                        ForEach(AppearanceMode.allCases) { mode in
                            let selected = appState.appearanceMode == mode
                            Button {
                                appState.appearanceMode = mode
                            } label: {
                                Text(mode.displayName)
                                    .font(.subheadline.weight(selected ? .semibold : .regular))
                                    .foregroundStyle(selected ? palette.onPrimary : palette.textPrimary)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 9)
                                    .background(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .fill(selected ? palette.primary : palette.appBackground)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .stroke(selected ? palette.primary : palette.surfaceBorder, lineWidth: selected ? 1.5 : 1)
                                    )
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("appearanceMode_\(mode.rawValue)")
                            .accessibilityLabel(mode.displayName)
                            .accessibilityAddTraits(selected ? .isSelected : [])
                        }
                    }

                    Text(L10n.t("settings_theme_picker", appState.appLanguage))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(palette.textSecondary)
                        .padding(.top, 4)

                    VStack(spacing: 6) {
                        ForEach([ThemeID.styleB, ThemeID.styleA]) { theme in
                            let selected = appState.themeID == theme
                            Button {
                                appState.themeID = theme
                            } label: {
                                HStack {
                                    Text(L10n.themeName(theme, appState.appLanguage))
                                        .font(.subheadline.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? palette.onPrimary : palette.textPrimary)
                                    Spacer()
                                    if selected {
                                        Image(systemName: "checkmark")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(palette.onPrimary)
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .background(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .fill(selected ? palette.primary : palette.appBackground)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        .stroke(selected ? palette.primary : palette.surfaceBorder, lineWidth: selected ? 1.5 : 1)
                                )
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("displayStyle_\(theme.rawValue)")
                            .accessibilityLabel(L10n.themeName(theme, appState.appLanguage))
                            .accessibilityAddTraits(selected ? .isSelected : [])
                        }
                    }

                    Text(L10n.t("settings_theme_hint", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(palette.textSecondary)
                }
                .padding(.vertical, 4)
            }
            .listRowBackground(palette.surfaceBackground)

                        Section(L10n.t("settings_section_demo", appState.appLanguage)) {
                if appState.isDemoMode {
                    LabeledContent(L10n.t("settings_demo_current_profile", appState.appLanguage), value: DemoFixtures.profileName)
                    Stepper(
                        value: $appState.demoRequestsPerHour,
                        in: DemoEventGenerator.minRatePerHour...DemoEventGenerator.maxRatePerHour
                    ) {
                        let avgMin = max(1, Int((60.0 / Double(appState.demoRequestsPerHour)).rounded()))
                        Text(L10n.f("settings_demo_rate", appState.appLanguage, appState.demoRequestsPerHour, avgMin))
                            .font(.subheadline)
                    }
                    .accessibilityIdentifier("settingsDemoRateStepper")
                    Text(L10n.t("settings_demo_active_note", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                    Button(role: .destructive) {
                        appState.exitDemoMode()
                    } label: {
                        Label(L10n.t("settings_demo_exit", appState.appLanguage), systemImage: "rectangle.portrait.and.arrow.right")
                    }
                    .accessibilityIdentifier("settingsExitDemoButton")
                } else {
                    Text(L10n.t("settings_demo_intro", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(palette.textSecondary)
                    Button {
                        appState.enterDemoMode()
                    } label: {
                        Label(L10n.t("settings_demo_try", appState.appLanguage), systemImage: "play.rectangle.fill")
                    }
                    .disabled(appState.isPairingMutationInFlight)
                    .accessibilityIdentifier("settingsTryDemoButton")
                }
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_endpoint", appState.appLanguage)) {
                if appState.hasSavedEndpoint && !isEditingEndpoint {
                    LabeledContent("Endpoint") {
                        Text(appState.endpoint)
                            .font(.caption.monospaced())
                            .foregroundStyle(SentinelShellPalette.primaryText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .accessibilityIdentifier("savedEndpointText")
                    }
                    Button("變更 Endpoint") {
                        isEditingEndpoint = true
                    }
                    .font(.caption)
                    .accessibilityIdentifier("changeEndpointButton")
                } else {
                    TextField("https://sentinel.example.ts.net", text: $appState.endpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .accessibilityIdentifier("endpointTextField")
                }

                LabeledContent(L10n.t("settings_pairing_status", appState.appLanguage)) {
                    Text(pairingStatusLabel)
                        .foregroundStyle(pairingStatusColor)
                        .accessibilityIdentifier("pairingStatusText")
                }

                if let record = appState.activeEnrollmentRecord {
                    LabeledContent(L10n.t("settings_device_id", appState.appLanguage)) {
                        Text(record.deviceId)
                            .font(.caption.monospaced())
                            .foregroundStyle(palette.textPrimary)
                            .accessibilityIdentifier("pairedDeviceIdText")
                    }
                    LabeledContent(L10n.t("settings_rp_id", appState.appLanguage)) {
                        Text(record.rpId)
                            .font(.caption.monospaced())
                            .foregroundStyle(palette.textSecondary)
                    }
                }

                LabeledContent(L10n.t("settings_app_version", appState.appLanguage)) {
                    Text(AppVersionDisplay.formatted())
                        .font(.caption.monospaced())
                        .foregroundStyle(palette.textSecondary)
                        .accessibilityIdentifier("appVersionText")
                }

                if !appState.canUnpair && !appState.needsLocalCleanup {
                    Button {
                        let trimmed = appState.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                        if trimmed.isEmpty {
                            pairingMessage = L10n.t("settings_pair_empty_error", appState.appLanguage)
                            return
                        }
                        pairingMessage = L10n.f("settings_pair_connecting", appState.appLanguage, trimmed)
                        Task {
                            await appState.pairDevice()
                            switch appState.pairingState {
                            case .paired(let record):
                                pairingMessage = L10n.f("settings_pair_success", appState.appLanguage, record.deviceId, record.rpId)
                            case .failed(let message):
                                pairingMessage = L10n.f("settings_pair_failed", appState.appLanguage, message)
                            case .pendingRevoke(_, let reason):
                                pairingMessage = reason
                            case .pendingLocalCleanup(_, let reason):
                                pairingMessage = reason
                            case .pairing:
                                pairingMessage = L10n.t("settings_pairing_in_progress", appState.appLanguage)
                            case .unpaired:
                                pairingMessage = nil
                            }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if case .pairing = appState.pairingState {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "link.badge.plus")
                            }
                            Text(appState.hasSavedEndpoint ? "重新配對" : L10n.t("settings_pair_button", appState.appLanguage))
                        }
                    }
                    .disabled(appState.pairingState == .pairing || appState.isDemoMode)
                    .accessibilityIdentifier("pairDeviceButton")
                } else if appState.canUnpair {
                    Text(L10n.t("settings_repair_note", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(palette.textSecondary)
                }

                if case .pendingRevoke(_, let reason) = appState.pairingState {
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                        .accessibilityIdentifier("pendingRevokeReasonText")
                }

                if case .pendingLocalCleanup(_, let reason) = appState.pairingState {
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                        .accessibilityIdentifier("pendingLocalCleanupReasonText")
                }

                if appState.canUnpair {
                    Button(role: .destructive) {
                        Task {
                            await appState.unpairDevice()
                            pairingMessage = appState.statusBanner
                        }
                    } label: {
                        Label(
                            L10n.t(appState.pendingRevokeRecord == nil ? "settings_unpair_button" : "settings_retry_unpair_button", appState.appLanguage),
                            systemImage: "link.badge.minus"
                        )
                    }
                    .accessibilityIdentifier("unpairDeviceButton")
                }

                if appState.needsLocalCleanup {
                    Button(role: .destructive) {
                        Task {
                            await appState.clearOrphanLocalKey()
                            pairingMessage = appState.statusBanner
                        }
                    } label: {
                        Label(L10n.t("settings_clear_key_button", appState.appLanguage), systemImage: "trash")
                    }
                    .accessibilityIdentifier("clearOrphanKeyButton")
                }

                if let pairingMessage {
                    Text(pairingMessage)
                        .font(.caption)
                        .foregroundStyle(palette.textSecondary)
                }
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_swipe", appState.appLanguage)) {
                Toggle(L10n.t("settings_swipe_swap", appState.appLanguage), isOn: $appState.swapSwipeDirection)
                Text(
                    L10n.t(
                        appState.swapSwipeDirection ? "settings_swipe_swapped_hint" : "settings_swipe_default_hint",
                        appState.appLanguage
                    )
                )
                .font(.caption)
                .foregroundStyle(palette.textSecondary)
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_faceid", appState.appLanguage)) {
                ForEach(FaceIDPolicy.allCases) { policy in
                    Button {
                        appState.faceIDPolicy = policy
                    } label: {
                        HStack {
                            Text(L10n.faceIDPolicyName(policy, appState.appLanguage))
                                .foregroundStyle(palette.textPrimary)
                            Spacer()
                            if appState.faceIDPolicy == policy {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(.tint)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .accessibilityIdentifier("faceIDPolicy_\(policy.rawValue)")
                    .accessibilityLabel(L10n.faceIDPolicyName(policy, appState.appLanguage))
                    .accessibilityAddTraits(appState.faceIDPolicy == policy ? .isSelected : [])
                }

                Text(L10n.faceIDPolicyDescription(appState.faceIDPolicy, appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
                    .accessibilityIdentifier("faceIDPolicyDescription")

                Text(L10n.t("settings_faceid_reject_note", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
                    .accessibilityIdentifier("faceIDRejectBypassNote")
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_connection", appState.appLanguage)) {
                Picker(L10n.t("settings_connection_picker", appState.appLanguage), selection: $appState.connectionMode) {
                    ForEach(ConnectionMode.allCases) { mode in
                        Text(L10n.connectionModeName(mode, appState.appLanguage)).tag(mode)
                    }
                }
                .pickerStyle(.inline)

                Text(L10n.connectionModeDescription(appState.connectionMode, appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_identity", appState.appLanguage)) {
                LabeledContent(L10n.t("settings_identity_device", appState.appLanguage)) {
                    Text(L10n.t(appState.identityStatus.deviceLayerTailnetConnected ? "settings_identity_paired" : "settings_identity_unpaired", appState.appLanguage))
                        .foregroundStyle(appState.identityStatus.deviceLayerTailnetConnected ? SentinelSemanticColors.riskTextColor(.none, isDark: isDark) : palette.textSecondary)
                }
                LabeledContent(L10n.t("settings_identity_key", appState.appLanguage)) {
                    Text(L10n.t(appState.identityStatus.deviceLayerEnrolledKey ? "settings_identity_enrolled" : "settings_identity_not_enrolled", appState.appLanguage))
                        .foregroundStyle(appState.identityStatus.deviceLayerEnrolledKey ? SentinelSemanticColors.riskTextColor(.none, isDark: isDark) : SentinelSemanticColors.warningText(isDark: isDark))
                }
                LabeledContent(L10n.t("settings_identity_passkey", appState.appLanguage)) {
                    Text(L10n.t(appState.identityStatus.ownerPresencePasskeyEnrolled ? "settings_identity_enrolled" : "settings_identity_followup", appState.appLanguage))
                        .foregroundStyle(palette.textSecondary)
                }
                LabeledContent(L10n.t("settings_identity_faceid", appState.appLanguage)) {
                    Text(L10n.t("settings_identity_faceid_real", appState.appLanguage))
                        .foregroundStyle(SentinelSemanticColors.riskTextColor(.none, isDark: isDark))
                }
                LabeledContent(L10n.t("settings_identity_apns", appState.appLanguage)) {
                    Text(appState.apnsService.currentTokenHex ?? L10n.t("settings_identity_followup", appState.appLanguage))
                        .font(.caption.monospaced())
                        .foregroundStyle(palette.textSecondary)
                }
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_icon", appState.appLanguage)) {
                HStack(spacing: 12) {
                    appIconOptionCard(
                        title: L10n.t("settings_icon_pushou_title", appState.appLanguage),
                        subtitle: L10n.t("settings_icon_pushou_subtitle", appState.appLanguage),
                        previewImageName: "IconPreviewPushou",
                        iconName: nil,
                        accessibilityID: "appIconOption_pushou"
                    )
                    appIconOptionCard(
                        title: L10n.t("settings_icon_shaobing_title", appState.appLanguage),
                        subtitle: L10n.t("settings_icon_shaobing_subtitle", appState.appLanguage),
                        previewImageName: "IconPreviewShaobing",
                        iconName: "AppIconShaobing",
                        accessibilityID: "appIconOption_shaobing"
                    )
                }
                .padding(.vertical, 4)

                Text(L10n.t("settings_icon_hint", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }
            .listRowBackground(palette.surfaceBackground)

            Section(L10n.t("settings_section_autopilot", appState.appLanguage)) {
                LabeledContent("目前模式") {
                    if let status = appState.autopilotStatus {
                        let overrideNote = status.overridden
                            ? " · 記憶體覆寫，磁碟：\(status.diskMode.displayLabel)"
                            : ""
                        Text("\(status.mode.displayLabel) (gen \(status.policyGeneration)\(overrideNote))")
                            .foregroundStyle(status.mode == .green ? SentinelSemanticColors.riskTextColor(.none, isDark: isDark) : palette.textSecondary)
                            .accessibilityIdentifier("autopilotModeText")
                    } else if appState.autopilotIsLoading {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("尚未載入")
                            .foregroundStyle(palette.textSecondary)
                    }
                }

                if let status = appState.autopilotStatus {
                    if status.activeScope.isEmpty {
                        Text("目前沒有啟用 autopilot_tiers 的授權規則。")
                            .font(.caption)
                            .foregroundStyle(palette.textSecondary)
                    } else {
                        ForEach(status.activeScope) { scope in
                            Text("• \(scope.identity) → \(scope.route) [\(scope.methods.joined(separator: ","))] \(scope.paths.joined(separator: ", "))")
                                .font(.caption.monospaced())
                                .foregroundStyle(palette.textSecondary)
                        }
                    }

                    Button {
                        let target: AutopilotMode = status.mode == .green ? .off : .green
                        Task {
                            await appState.toggleAutopilotMode(to: target)
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if appState.autopilotIsUpdating {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: status.mode == .green ? "pause.circle" : "play.circle")
                            }
                            Text(status.mode == .green ? "切換為 Off（需 Face ID）" : "切換為 Green（需 Face ID）")
                        }
                    }
                    .disabled(appState.isDemoMode || appState.autopilotIsUpdating || appState.autopilotIsLoading)
                    .accessibilityIdentifier("autopilotToggleButton")

                    Toggle(
                        L10n.t("settings_autopilot_ignore_green_title", appState.appLanguage),
                        isOn: Binding(
                            get: { status.ignoreGreenNotifications },
                            set: { newValue in
                                Task {
                                    await appState.updateIgnoreGreenNotifications(newValue)
                                }
                            }
                        )
                    )
                    .disabled(
                        appState.isDemoMode
                            || appState.autopilotIsUpdating
                            || appState.autopilotIsLoading
                            || status.mode == .off
                    )
                    .accessibilityIdentifier("autopilotIgnoreGreenToggle")

                    Text(L10n.t("settings_autopilot_ignore_green_hint", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(palette.textSecondary)
                }

                Button {
                    Task {
                        await appState.refreshAutopilotStatus()
                await appState.refreshTierOverrides()
                    }
                } label: {
                    Label("重新整理狀態", systemImage: "arrow.clockwise")
                }
                .disabled(appState.isDemoMode || appState.autopilotIsLoading || appState.autopilotIsUpdating)
                .accessibilityIdentifier("autopilotRefreshButton")

                if let err = appState.autopilotErrorMessage {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
                        .accessibilityIdentifier("autopilotErrorText")
                }

                Text(L10n.t("settings_autopilot_note", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }
            .listRowBackground(palette.surfaceBackground)

            tierOverridesSection

            Section(L10n.t("settings_section_status_notes", appState.appLanguage)) {
                Text(L10n.t("settings_notes_real", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(SentinelSemanticColors.riskTextColor(.none, isDark: isDark))
                Text(L10n.t("settings_notes_followup", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
            }
            .listRowBackground(palette.surfaceBackground)
        }
                .scrollContentBackground(.hidden)
                .background(palette.appBackground)
                .environment(\.defaultMinListRowHeight, 44)
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .onAppear {
            activeAlternateIconName = UIApplication.shared.alternateIconName
            if !appState.isDemoMode && appState.activeEnrollmentRecord != nil {
                Task {
                    await appState.refreshAutopilotStatus()
                }
            }
        }
    }

    @ViewBuilder
    private func appIconOptionCard(
        title: String,
        subtitle: String,
        previewImageName: String,
        iconName: String?,
        accessibilityID: String
    ) -> some View {
        let isSelected = activeAlternateIconName == iconName
        Button {
            switchAppIcon(to: iconName, displayName: title)
        } label: {
            VStack(spacing: 8) {
                ZStack(alignment: .topTrailing) {
                    Image(previewImageName)
                        .resizable()
                        .scaledToFill()
                        .frame(width: 64, height: 64)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .stroke(isSelected ? palette.primary : palette.surfaceBorder, lineWidth: isSelected ? 2 : 1)
                        )

                    if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 18))
                            .foregroundStyle(palette.primary)
                            .background(Circle().fill(palette.surfaceBackground))
                            .offset(x: 6, y: -6)
                    }
                }
                .padding(.top, 4)

                VStack(spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(palette.textPrimary)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(palette.textSecondary)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .padding(.horizontal, 8)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(isSelected ? palette.selectedSurface : palette.appBackground.opacity(0.75))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(isSelected ? palette.primary : palette.surfaceBorder, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(accessibilityID)
        .accessibilityLabel(title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func switchAppIcon(to iconName: String?, displayName: String) {
        guard activeAlternateIconName != iconName else { return }
        guard UIApplication.shared.supportsAlternateIcons else {
            appState.setStatusBanner(L10n.t("settings_icon_unsupported", appState.appLanguage), isError: true)
            return
        }
        UIApplication.shared.setAlternateIconName(iconName) { error in
            DispatchQueue.main.async {
                if let error {
                    appState.setStatusBanner(L10n.f("settings_icon_failed", appState.appLanguage, error.localizedDescription), isError: true)
                } else {
                    activeAlternateIconName = UIApplication.shared.alternateIconName
                    appState.setStatusBanner(L10n.f("settings_icon_switched", appState.appLanguage, displayName), isError: false)
                }
            }
        }
    }

    private var pairingStatusLabel: String {
        switch appState.pairingState {
        case .unpaired:
            return L10n.t("pairing_unpaired", appState.appLanguage)
        case .pairing:
            return L10n.t("pairing_pairing", appState.appLanguage)
        case .paired:
            return L10n.t("pairing_paired", appState.appLanguage)
        case .pendingRevoke:
            return L10n.t("pairing_pending_revoke", appState.appLanguage)
        case .pendingLocalCleanup:
            return L10n.t("pairing_pending_cleanup", appState.appLanguage)
        case .failed:
            return L10n.t("pairing_failed", appState.appLanguage)
        }
    }

    private var pairingStatusColor: Color {
        switch appState.pairingState {
        case .unpaired:
            return palette.textSecondary
        case .pairing:
            return SentinelSemanticColors.warningText(isDark: isDark)
        case .paired:
            return SentinelSemanticColors.riskTextColor(.none, isDark: isDark)
        case .pendingRevoke, .pendingLocalCleanup:
            return SentinelSemanticColors.warningText(isDark: isDark)
        case .failed:
            return SentinelSemanticColors.statusErrorText(isDark: isDark)
        }
    }

    @ViewBuilder
    private var tierOverridesSection: some View {
        Section(L10n.t("settings_section_tier_overrides", appState.appLanguage)) {
            Text(L10n.t("settings_tier_overrides_hint", appState.appLanguage))
                .font(.caption)
                .foregroundStyle(palette.textSecondary)

            if let resp = appState.tierOverridesResponse {
                ForEach(resp.categories) { entry in
                    tierOverrideRow(entry: entry)
                }
            } else if appState.tierOverridesIsLoading {
                ProgressView()
                    .controlSize(.small)
            } else {
                Text(L10n.t("settings_tier_overrides_unavailable", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }

            Button {
                Task {
                    await appState.refreshTierOverrides()
                }
            } label: {
                Label(L10n.t("settings_tier_overrides_refresh", appState.appLanguage), systemImage: "arrow.clockwise")
            }
            .disabled(appState.isDemoMode || appState.tierOverridesIsLoading || appState.tierOverridesUpdatingCategory != nil)
            .accessibilityIdentifier("tierOverridesRefreshButton")

            Button {
                Task {
                    await appState.rotateStepUpKeyVoluntarily()
                }
            } label: {
                Label(
                    appState.appLanguage == .en ? "Rotate Biometric Step-Up Key" : "輪替生物辨識金鑰",
                    systemImage: "key.horizontal"
                )
            }
            .disabled(appState.isDemoMode || appState.activeEnrollmentRecord == nil || appState.tierOverridesIsRotatingStepUpKey)
            .accessibilityIdentifier("stepUpKeyVoluntaryRotateButton")

            Button(role: .destructive) {
                Task {
                    await appState.recoverStepUpKey()
                }
            } label: {
                Label(
                    appState.appLanguage == .en ? "Recover Invalidated Step-Up Key" : "重設失效的生物辨識金鑰",
                    systemImage: "exclamationmark.shield"
                )
            }
            .disabled(appState.isDemoMode || appState.activeEnrollmentRecord == nil || appState.tierOverridesIsRotatingStepUpKey)
            .accessibilityIdentifier("stepUpKeyInvalidationRecoveryButton")

            if let status = appState.tierOverridesStepUpStatusMessage {
                Text(status)
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
            }

            if let err = appState.tierOverridesErrorMessage {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            }
        }
        .listRowBackground(palette.surfaceBackground)
    }

    @ViewBuilder
    private func tierOverrideRow(entry: TierOverrideEntry) -> some View {
        let isBusy = appState.isDemoMode || appState.tierOverridesUpdatingCategory != nil
        let defaultText = entry.overridden
            ? "default: \(entry.seededDefault.displayLabel) · overridden"
            : "default: \(entry.seededDefault.displayLabel)"
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(entry.category)
                    .font(.subheadline.monospaced().weight(.semibold))
                Spacer()
                Text(defaultText)
                    .font(.caption2)
                    .foregroundStyle(palette.textSecondary)
            }
            HStack(spacing: 8) {
                ForEach(TierOverrideLevel.allCases) { level in
                    tierOverrideChip(entry: entry, level: level, isBusy: isBusy)
                }
                if entry.overridden {
                    Spacer()
                    Button(L10n.t("settings_tier_overrides_reset", appState.appLanguage)) {
                        Task {
                            await appState.updateTierOverride(
                                category: entry.category,
                                targetTier: entry.seededDefault,
                                resetToDefault: true
                            )
                        }
                    }
                    .font(.caption)
                    .disabled(isBusy)
                    .accessibilityIdentifier("tierOverride_\(entry.category)_reset")
                }
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func tierOverrideChip(
        entry: TierOverrideEntry,
        level: TierOverrideLevel,
        isBusy: Bool
    ) -> some View {
        let isSelected = entry.effectiveTier == level
        Button {
            if !isSelected {
                Task {
                    await appState.updateTierOverride(
                        category: entry.category,
                        targetTier: level,
                        resetToDefault: false
                    )
                }
            }
        } label: {
            Text(level.displayLabel)
                .font(.caption.weight(isSelected ? .bold : .regular))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(isSelected ? palette.primary : palette.surfaceBackground)
                .foregroundStyle(isSelected ? Color.white : palette.textPrimary)
                .clipShape(Capsule())
                .overlay(
                    Capsule().stroke(palette.surfaceBorder, lineWidth: isSelected ? 0 : 1)
                )
        }
        .buttonStyle(.plain)
        .disabled(isBusy)
        .accessibilityIdentifier("tierOverride_\(entry.category)_\(level.rawValue)")
    }

}
