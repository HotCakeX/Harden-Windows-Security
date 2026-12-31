// MIT License
//
// Copyright (c) 2023-Present - Violet Hansen - (aka HotCakeX on GitHub) - Email Address: spynetgirl@outlook.com
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// See here for more information: https://github.com/HotCakeX/Harden-Windows-Security/blob/main/LICENSE
//

#if HARDEN_SYSTEM_SECURITY
using HardenSystemSecurity;
#else
using AppControlManager;
#endif
using System.Threading;
using CommonCore.MicrosoftGraph;
using Microsoft.UI.Xaml;
using Microsoft.Windows.Storage;

namespace CommonCore.AppSettings;

/// <summary>
/// A thread-safe, unified settings manager for the application.
/// Properties are strongly typed and any change is immediately persisted to local storage.
/// </summary>
internal sealed partial class Main : ViewModelBase
{
	internal const string DefaultCustomBrushAppPackageBackgroundPicture = "ms-appx:///Assets/TileImages/flower.jpg";

	// Single shared lock for all property setters
	private readonly Lock SettingsLock = new();

	/// <summary>
	/// Event triggered when the <see cref="EncryptPoliciesLibrary"/> setting changes.
	/// </summary>
	internal event EventHandler<bool>? EncryptPoliciesLibraryChanged;

	/// <summary>
	/// https://github.com/microsoft/WindowsAppSDK/blob/main/specs/applicationdata/ApplicationData.md
	/// </summary>
	private readonly ApplicationDataContainer _localSettings;

	internal Main(ApplicationDataContainer LocalSettings) : this(LocalSettings, true) { }

	internal static Main CreateDefaultSettingsSnapshot() => new(Atlas.Settings._localSettings, false);

	private Main(ApplicationDataContainer LocalSettings, bool loadPersistedValues)
	{
		_localSettings = LocalSettings;

		if (!loadPersistedValues)
		{
			return;
		}

		// Load each setting from App storage (if present) or use the default value.
		SoundSetting = ReadValue(nameof(SoundSetting), SoundSetting);
		NavViewBackground = ReadValue(nameof(NavViewBackground), NavViewBackground);
		NavViewPaneDisplayMode = ReadValue(nameof(NavViewPaneDisplayMode), NavViewPaneDisplayMode);
		AppTheme = ReadValue(nameof(AppTheme), AppTheme);
		BackDropBackground = ReadValue(nameof(BackDropBackground), BackDropBackground);
		IconsStyle = ReadValue(nameof(IconsStyle), IconsStyle);
		MainWindowWidth = ReadValue(nameof(MainWindowWidth), MainWindowWidth);
		MainWindowHeight = ReadValue(nameof(MainWindowHeight), MainWindowHeight);
		MainWindowIsMaximized = ReadValue(nameof(MainWindowIsMaximized), MainWindowIsMaximized);
		ListViewsVerticalCentering = ReadValue(nameof(ListViewsVerticalCentering), ListViewsVerticalCentering);
		StickyHeadersForListViews = ReadValue(nameof(StickyHeadersForListViews), StickyHeadersForListViews);
		CacheSecurityCatalogsScanResults = ReadValue(nameof(CacheSecurityCatalogsScanResults), CacheSecurityCatalogsScanResults);
		PromptForElevationOnStartup = ReadValue(nameof(PromptForElevationOnStartup), PromptForElevationOnStartup);
		AutoCheckForUpdateAtStartup = ReadValue(nameof(AutoCheckForUpdateAtStartup), AutoCheckForUpdateAtStartup);
		ApplicationGlobalLanguage = ReadValue(nameof(ApplicationGlobalLanguage), ApplicationGlobalLanguage);
		ApplicationGlobalFlowDirection = ReadValue(nameof(ApplicationGlobalFlowDirection), ApplicationGlobalFlowDirection);
		ScreenShield = ReadValue(nameof(ScreenShield), ScreenShield);
		PublishUserActivityInTheOS = ReadValue(nameof(PublishUserActivityInTheOS), PublishUserActivityInTheOS);
		LinkPreviewsForSecurityMeasure = ReadValue(nameof(LinkPreviewsForSecurityMeasure), LinkPreviewsForSecurityMeasure);
		AutoResizeListViewColumns = ReadValue(nameof(AutoResizeListViewColumns), AutoResizeListViewColumns);
		ListViewFontFamily = ReadValue(nameof(ListViewFontFamily), ListViewFontFamily);
		SelectedSignInMethodForMSGraph = ReadValue(nameof(SelectedSignInMethodForMSGraph), SelectedSignInMethodForMSGraph);
		IsAnimatedRainbowEnabled = ReadValue(nameof(IsAnimatedRainbowEnabled), IsAnimatedRainbowEnabled);
		CustomAppWindowsBorder = ReadValue(nameof(CustomAppWindowsBorder), CustomAppWindowsBorder);
		UseV2CIManagement = ReadValue(nameof(UseV2CIManagement), UseV2CIManagement);
		AppCloseConfirmationBehavior = ReadValue(nameof(AppCloseConfirmationBehavior), AppCloseConfirmationBehavior);
		PersistentPoliciesLibrary = ReadValue(nameof(PersistentPoliciesLibrary), PersistentPoliciesLibrary);
		EncryptPoliciesLibrary = ReadValue(nameof(EncryptPoliciesLibrary), EncryptPoliciesLibrary);
		EncryptionScopePoliciesLibrary = ReadValue(nameof(EncryptionScopePoliciesLibrary), EncryptionScopePoliciesLibrary);
		FirewallSentinelPinnedPolicyID = ReadValue(nameof(FirewallSentinelPinnedPolicyID), FirewallSentinelPinnedPolicyID);
		CacheAuthenticationTokensLocally = ReadValue(nameof(CacheAuthenticationTokensLocally), CacheAuthenticationTokensLocally);
		CustomSidebarPoliciesLibraryCacheLocation = ReadValue(nameof(CustomSidebarPoliciesLibraryCacheLocation), CustomSidebarPoliciesLibraryCacheLocation);
		CustomTotpVaultDirectory = ReadValue(nameof(CustomTotpVaultDirectory), CustomTotpVaultDirectory);
		DownloadManagerDirectory = ReadValue(nameof(DownloadManagerDirectory), DownloadManagerDirectory);
		WinGetDownloadDirectory = ReadValue(nameof(WinGetDownloadDirectory), WinGetDownloadDirectory);
		CustomSandboxStorageDirectory = ReadValue(nameof(CustomSandboxStorageDirectory), CustomSandboxStorageDirectory);
		DownloadManagerMaximumSimultaneousDownloads = ReadValue(nameof(DownloadManagerMaximumSimultaneousDownloads), DownloadManagerMaximumSimultaneousDownloads);
		DownloadManagerParallelConnectionsPerDownload = ReadValue(nameof(DownloadManagerParallelConnectionsPerDownload), DownloadManagerParallelConnectionsPerDownload);
		DownloadManagerSlowPresetKilobytesPerSecond = ReadValue(nameof(DownloadManagerSlowPresetKilobytesPerSecond), DownloadManagerSlowPresetKilobytesPerSecond);
		DownloadManagerMediumPresetKilobytesPerSecond = ReadValue(nameof(DownloadManagerMediumPresetKilobytesPerSecond), DownloadManagerMediumPresetKilobytesPerSecond);
		DownloadManagerFullPresetKilobytesPerSecond = ReadValue(nameof(DownloadManagerFullPresetKilobytesPerSecond), DownloadManagerFullPresetKilobytesPerSecond);
		DownloadManagerSelectedSpeedPreset = ReadValue(nameof(DownloadManagerSelectedSpeedPreset), DownloadManagerSelectedSpeedPreset);
		DownloadManagerIsFullPresetUnlimited = ReadValue(nameof(DownloadManagerIsFullPresetUnlimited), DownloadManagerIsFullPresetUnlimited);
		DownloadManagerCompletionAction = ReadValue(nameof(DownloadManagerCompletionAction), DownloadManagerCompletionAction);
		DownloadManagerExistingDownloadConflictBehavior = ReadValue(nameof(DownloadManagerExistingDownloadConflictBehavior), DownloadManagerExistingDownloadConflictBehavior);
		DownloadManagerRemoveCompletedItemsFromList = ReadValue(nameof(DownloadManagerRemoveCompletedItemsFromList), DownloadManagerRemoveCompletedItemsFromList);
		AcrylicThinLuminosityOpacity = ReadValue(nameof(AcrylicThinLuminosityOpacity), AcrylicThinLuminosityOpacity);
		AcrylicThinTintOpacity = ReadValue(nameof(AcrylicThinTintOpacity), AcrylicThinTintOpacity);
		AcrylicThinTintColor = ReadValue(nameof(AcrylicThinTintColor), AcrylicThinTintColor);
		ToastNotificationsAreEnabled = ReadValue(nameof(ToastNotificationsAreEnabled), ToastNotificationsAreEnabled);
		SidebarPaneDisplayMode = ReadValue(nameof(SidebarPaneDisplayMode), SidebarPaneDisplayMode);
		AutoSwitchToAnalysisPageAfterDataRetrieval = ReadValue(nameof(AutoSwitchToAnalysisPageAfterDataRetrieval), AutoSwitchToAnalysisPageAfterDataRetrieval);
		RememberMSSecurityBaselineFilePath = ReadValue(nameof(RememberMSSecurityBaselineFilePath), RememberMSSecurityBaselineFilePath);
		MSSecurityBaselineFilePath = ReadValue(nameof(MSSecurityBaselineFilePath), MSSecurityBaselineFilePath);
		RememberMS365AppsSecurityBaselineFilePath = ReadValue(nameof(RememberMS365AppsSecurityBaselineFilePath), RememberMS365AppsSecurityBaselineFilePath);
		MS365AppsSecurityBaselineFilePath = ReadValue(nameof(MS365AppsSecurityBaselineFilePath), MS365AppsSecurityBaselineFilePath);
		BackdropCustomBrushPictureSelection = ReadValue(nameof(BackdropCustomBrushPictureSelection), BackdropCustomBrushPictureSelection);
		BackdropMicaBrushLuminosityOpacity = ReadValue(nameof(BackdropMicaBrushLuminosityOpacity), BackdropMicaBrushLuminosityOpacity);
		BackdropMicaBrushTintOpacity = ReadValue(nameof(BackdropMicaBrushTintOpacity), BackdropMicaBrushTintOpacity);
		BackdropMicaBrushTintColor = ReadValue(nameof(BackdropMicaBrushTintColor), BackdropMicaBrushTintColor);
		BackdropMicaBrushBlurAmount = ReadValue(nameof(BackdropMicaBrushBlurAmount), BackdropMicaBrushBlurAmount);
		BackdropBlurBrushTintOpacity = ReadValue(nameof(BackdropBlurBrushTintOpacity), BackdropBlurBrushTintOpacity);
		BackdropBlurBrushTintColor = ReadValue(nameof(BackdropBlurBrushTintColor), BackdropBlurBrushTintColor);
		BackdropBlurBrushBlurAmount = ReadValue(nameof(BackdropBlurBrushBlurAmount), BackdropBlurBrushBlurAmount);
		ApplySideChannelIsolationMitigationsOnStartup = ReadValue(nameof(ApplySideChannelIsolationMitigationsOnStartup), ApplySideChannelIsolationMitigationsOnStartup);
		FeatureHighlightsCarouselShownAutomatically = ReadValue(nameof(FeatureHighlightsCarouselShownAutomatically), FeatureHighlightsCarouselShownAutomatically);
		WindowsTopBarNotchStyle = ReadValue(nameof(WindowsTopBarNotchStyle), WindowsTopBarNotchStyle);
		WindowsTopBarLaunchAtStartup = ReadValue(nameof(WindowsTopBarLaunchAtStartup), WindowsTopBarLaunchAtStartup);
		WindowsTopBarOpenOnHover = ReadValue(nameof(WindowsTopBarOpenOnHover), WindowsTopBarOpenOnHover);
		WindowsTopBarAlwaysOnTop = ReadValue(nameof(WindowsTopBarAlwaysOnTop), WindowsTopBarAlwaysOnTop);
		WindowsTopBarAutoHideInFullScreen = ReadValue(nameof(WindowsTopBarAutoHideInFullScreen), WindowsTopBarAutoHideInFullScreen);
		WindowsTopBarClipboardMonitoring = ReadValue(nameof(WindowsTopBarClipboardMonitoring), WindowsTopBarClipboardMonitoring);
		WindowsTopBarClipboardLinkPreviews = ReadValue(nameof(WindowsTopBarClipboardLinkPreviews), WindowsTopBarClipboardLinkPreviews);
		WindowsTopBarSentryTriggerDecibel = ReadValue(nameof(WindowsTopBarSentryTriggerDecibel), WindowsTopBarSentryTriggerDecibel);
		WindowsTopBarSentryRecordingDurationSeconds = ReadValue(nameof(WindowsTopBarSentryRecordingDurationSeconds), WindowsTopBarSentryRecordingDurationSeconds);
		WindowsTopBarSentryCooldownSeconds = ReadValue(nameof(WindowsTopBarSentryCooldownSeconds), WindowsTopBarSentryCooldownSeconds);
		WindowsTopBarSentryMaxCycles = ReadValue(nameof(WindowsTopBarSentryMaxCycles), WindowsTopBarSentryMaxCycles);
		WindowsTopBarSentryOutputDirectory = ReadValue(nameof(WindowsTopBarSentryOutputDirectory), WindowsTopBarSentryOutputDirectory);
		WindowsTopBarSentryEncryptionMode = ReadValue(nameof(WindowsTopBarSentryEncryptionMode), WindowsTopBarSentryEncryptionMode);
		WindowsTopBarSearchResultLimit = ReadValue(nameof(WindowsTopBarSearchResultLimit), WindowsTopBarSearchResultLimit);
		WindowsTopBarSearchLargeThumbnails = ReadValue(nameof(WindowsTopBarSearchLargeThumbnails), WindowsTopBarSearchLargeThumbnails);
		WindowsTopBarSearchIndexConnectedDrives = ReadValue(nameof(WindowsTopBarSearchIndexConnectedDrives), WindowsTopBarSearchIndexConnectedDrives);
		CustomizableScanLevelsFallbackOrder = ReadValue(nameof(CustomizableScanLevelsFallbackOrder), CustomizableScanLevelsFallbackOrder);
		AppControlManagerOnlyIncludeSelectedItemsInPolicyCreation = ReadValue(nameof(AppControlManagerOnlyIncludeSelectedItemsInPolicyCreation), AppControlManagerOnlyIncludeSelectedItemsInPolicyCreation);
		DNSTorBundleDirectory = ReadValue(nameof(DNSTorBundleDirectory), DNSTorBundleDirectory);
		DNSDomainLogFilePath = ReadValue(nameof(DNSDomainLogFilePath), DNSDomainLogFilePath);
		DNSDomainLogIsEnabled = ReadValue(nameof(DNSDomainLogIsEnabled), DNSDomainLogIsEnabled);
		DNSDomainLogRootDomainsOnly = ReadValue(nameof(DNSDomainLogRootDomainsOnly), DNSDomainLogRootDomainsOnly);
		SecureVaultSiloPaths = ReadValue(nameof(SecureVaultSiloPaths), SecureVaultSiloPaths);
		SecureVaultSiloDeleteOriginalFiles = ReadValue(nameof(SecureVaultSiloDeleteOriginalFiles), SecureVaultSiloDeleteOriginalFiles);
		SecureVaultSiloGridLayout = ReadValue(nameof(SecureVaultSiloGridLayout), SecureVaultSiloGridLayout);
	}

	/// <summary>
	/// Generic helper method to read a value from local storage.
	/// If T is an enum type, expects the stored value to be its string name.
	/// </summary>
	private T ReadValue<T>(string key, T defaultValue)
	{
		if (_localSettings.Values.TryGetValue(key, out object? value))
		{
			// Handle enums stored as strings
			if (typeof(T).IsEnum)
			{
				if (value is string stringValue
					&& Enum.TryParse(typeof(T), stringValue, ignoreCase: true, out object? enumParsed))
				{
					return (T)enumParsed;
				}
			}
			// Handle direct-typed values
			else if (value is T typedValue)
			{
				return typedValue;
			}
		}
		return defaultValue;
	}

	/// <summary>
	/// Helper method to immediately persist the new value to local storage.
	/// TODO: Add logic for Enums that will be added in the future.
	/// </summary>
	private void SaveValue(string key, object value)
	{
		// Use the lock when setting values to the Settings Container
		lock (SettingsLock)
			_localSettings.Values[key] = value;
	}

	/// <summary>
	/// Whether the app emits sounds during navigation or not
	/// </summary>
	internal bool SoundSetting
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SoundSetting), field);

				// Set the sound settings
				ElementSoundPlayer.State = field ? ElementSoundPlayerState.On : ElementSoundPlayerState.Off;
				ElementSoundPlayer.SpatialAudioMode = field ? ElementSpatialAudioMode.On : ElementSpatialAudioMode.Off;
			}
		}
	}

	/// <summary>
	/// If on, the extra layer is removed from the NavigationView's background, giving the entire app a darker look.
	/// </summary>
	internal bool NavViewBackground
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(NavViewBackground), field);

				// Notify NavigationBackgroundManager
				NavigationBackgroundManager.OnNavigationBackgroundChanged(field);
			}
		}
	}

	/// <summary>
	/// The display mode of the main NavigationView, whether it's on top or on the left side
	/// </summary>
	internal string NavViewPaneDisplayMode
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(NavViewPaneDisplayMode), field);
			}
		}
	} = "Left";

	/// <summary>
	/// Light, Dark or System
	/// </summary>
	internal string AppTheme
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AppTheme), field);
			}
		}
	} = "Use System Setting";

	/// <summary>
	/// Mica, MicaAlt or Acrylic
	/// </summary>
	internal string BackDropBackground
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackDropBackground), field);
			}
		}
	} = "Mica";

	/// <summary>
	/// MonoChrome, Animated or accent based
	/// </summary>
	internal string IconsStyle
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(IconsStyle), field);
			}
		}
	} = "Animated";

	/// <summary>
	/// Width of the main window
	/// </summary>
	internal int MainWindowWidth
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(MainWindowWidth), field);
			}
		}
	} = 700;

	/// <summary>
	/// Height of the main window
	/// </summary>
	internal int MainWindowHeight
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(MainWindowHeight), field);
			}
		}
	} = 700;

	/// <summary>
	/// Whether the main window is maximized prior to closing the app.
	/// </summary>
	internal bool MainWindowIsMaximized
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(MainWindowIsMaximized), field);
			}
		}
	}

	/// <summary>
	/// Whether clicks/taps on ListView items will cause the selected row to be vertically centered.
	/// </summary>
	internal bool ListViewsVerticalCentering
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ListViewsVerticalCentering), field);
			}
		}
	}

	/// <summary>
	/// Whether ListView headers remain visible when scrolling through the list content.
	/// Only applies to ListViews that have items grouping.
	/// True -> Sticky headers are enabled.
	/// False -> Sticky headers are not enabled.
	/// </summary>
	internal bool StickyHeadersForListViews
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(StickyHeadersForListViews), field);
			}
		}
	}

	/// <summary>
	/// Cache the security catalog scan results to speed up various components of the app that use them.
	/// </summary>
	internal bool CacheSecurityCatalogsScanResults
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(CacheSecurityCatalogsScanResults), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether the app will prompt for elevation and display a UAC on startup.
	/// </summary>
	internal bool PromptForElevationOnStartup
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(PromptForElevationOnStartup), field);
			}
		}
	}

	/// <summary>
	/// Automatically check for updates on app startup.
	/// </summary>
	internal bool AutoCheckForUpdateAtStartup
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AutoCheckForUpdateAtStartup), field);
			}
		}
	} = true;

	/// <summary>
	/// Selected language for the application. Empty by default so it will be detected from the system.
	/// </summary>
	internal string ApplicationGlobalLanguage
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ApplicationGlobalLanguage), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Whether the User Interface flow direction is Left-to-Right or Right-to-Left
	/// </summary>
	internal string ApplicationGlobalFlowDirection
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ApplicationGlobalFlowDirection), field);
			}
		}
	} = "LeftToRight";

	/// <summary>
	/// Prevent screen recorders and other apps from recording or taking screenshot of the app's window.
	/// </summary>
	internal bool ScreenShield
	{
		get; set
		{
			if (SP(ref field, value))
			{
				WindowDisplayAffinity.SetWindowDisplayAffinity(Atlas.hWnd, field ? WindowDisplayAffinity.DisplayAffinity.WDA_EXCLUDEFROMCAPTURE : WindowDisplayAffinity.DisplayAffinity.WDA_NONE);

				SaveValue(nameof(ScreenShield), field);
			}
		}
	}

	/// <summary>
	/// Whether the application can publish user activity in the OS so that user can then re-trace their steps in features such as Recall.
	/// </summary>
	internal bool PublishUserActivityInTheOS
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(PublishUserActivityInTheOS), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether link previews are enabled for security measures when hovering over.
	/// </summary>
	internal bool LinkPreviewsForSecurityMeasure
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(LinkPreviewsForSecurityMeasure), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether ListViews that implement Incremental Collections also use auto column resizing feature.
	/// </summary>
	internal bool AutoResizeListViewColumns
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AutoResizeListViewColumns), field);
			}
		}
	}

	/// <summary>
	/// The selected Font Family for List View items.
	/// </summary>
	internal string ListViewFontFamily
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ListViewFontFamily), field);
				ListViewHelper.UpdateFontFamily(value); // Update the font family used for list view text measurements.
			}
		}
	} = "Segoe UI"; // https://github.com/MicrosoftDocs/winapps-winrt-api/blob/docs//microsoft.ui.xaml.media/fontfamily_xamlautofontfamily.md

	/// <summary>
	/// The selected sign-in method for Microsoft Graph authentication in ComboBox.
	/// </summary>
	internal int SelectedSignInMethodForMSGraph
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SelectedSignInMethodForMSGraph), field);
			}
		}
	} = (int)SignInMethods.WebBrowser;

	/// <summary>
	/// Whether the app's window is using animated rainbow effect.
	/// </summary>
	internal bool IsAnimatedRainbowEnabled
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(IsAnimatedRainbowEnabled), field);
			}
		}
	}

	/// <summary>
	/// Custom color of the app's window.
	/// </summary>
	internal string CustomAppWindowsBorder
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(CustomAppWindowsBorder), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Whether to use the new mechanisms for Code Integrity policy management on the system.
	/// </summary>
	internal bool UseV2CIManagement
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(UseV2CIManagement), field);
			}
		}
	}

	/// <summary>
	/// The behavior of the app when the user attempts to close it.
	/// </summary>
	internal int AppCloseConfirmationBehavior
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AppCloseConfirmationBehavior), field);
			}
		}
	} = 1; // 0 = Always confirm, 1 = Automatic, 2 = Never confirm

	/// <summary>
	/// Whether the policies in the Sidebar's library must stay in sync with local files version so that closing/starting the app will not cause in-memory policies to be lost.
	/// </summary>
	internal bool PersistentPoliciesLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(PersistentPoliciesLibrary), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether the Policies Library cache on disk is encrypted or not.
	/// </summary>
	internal bool EncryptPoliciesLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(EncryptPoliciesLibrary), field);
				// Notify subscribers about the change
				// Have to use event instead of direct method call because at startup this Settings class is instantiated
				// First and then Window is instantiated and loaded. The logic responsible for processing policies automatically
				// Runs in the MainWindowVM's constructor.
				EncryptPoliciesLibraryChanged?.Invoke(this, field);
			}
		}
	}

	/// <summary>
	/// Whether the policies in the Sidebar's library are encrypted using user-specific or machine-specific encryption scope.
	/// True -> User-specific
	/// False -> Machine-specific
	/// </summary>
	internal bool EncryptionScopePoliciesLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(EncryptionScopePoliciesLibrary), field);
			}
		}
	} = true;

	/// <summary>
	/// The ID of the policy that user pinned in the Firewall Sentinel page.
	/// </summary>
	internal string FirewallSentinelPinnedPolicyID
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(FirewallSentinelPinnedPolicyID), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Whether local authentication token caching for Microsoft Graph is enabled or disabled.
	/// </summary>
	internal bool CacheAuthenticationTokensLocally
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(CacheAuthenticationTokensLocally), field);
			}
		}
	}

	/// <summary>
	/// A custom directory where the Sidebar's Policies Library will use as the local cache instead of the default one.
	/// </summary>
	internal string CustomSidebarPoliciesLibraryCacheLocation
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(CustomSidebarPoliciesLibraryCacheLocation), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Optional custom directory for the encrypted TOTP vault. Empty string means the app default local cache location.
	/// </summary>
	internal string CustomTotpVaultDirectory
	{
		get; set
		{
			string normalizedValue = string.IsNullOrWhiteSpace(value) ? string.Empty : value;
			if (SP(ref field, normalizedValue))
			{
				SaveValue(nameof(CustomTotpVaultDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Optional custom directory for the Download Manager. Empty string means the OS Downloads directory.
	/// </summary>
	internal string DownloadManagerDirectory
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Optional custom directory for WinGet package downloads. Empty string means the OS Downloads directory.
	/// </summary>
	internal string WinGetDownloadDirectory
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WinGetDownloadDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Optional custom directory for Sandbox Maker files. Empty string means the app default local cache location.
	/// </summary>
	internal string CustomSandboxStorageDirectory
	{
		get; set
		{
			string normalizedValue = string.IsNullOrWhiteSpace(value) ? string.Empty : value;
			if (SP(ref field, normalizedValue))
			{
				SaveValue(nameof(CustomSandboxStorageDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Maximum number of simultaneous downloads the Download Manager can run.
	/// </summary>
	internal int DownloadManagerMaximumSimultaneousDownloads
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerMaximumSimultaneousDownloads), field);
			}
		}
	} = 3;

	/// <summary>
	/// Maximum number of parallel connections each download can use when the source supports byte ranges.
	/// </summary>
	internal int DownloadManagerParallelConnectionsPerDownload
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerParallelConnectionsPerDownload), field);
			}
		}
	} = 4;

	/// <summary>
	/// Slow preset download speed in kilobytes per second.
	/// </summary>
	internal int DownloadManagerSlowPresetKilobytesPerSecond
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerSlowPresetKilobytesPerSecond), field);
			}
		}
	} = 100;

	/// <summary>
	/// Medium preset download speed in kilobytes per second.
	/// </summary>
	internal int DownloadManagerMediumPresetKilobytesPerSecond
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerMediumPresetKilobytesPerSecond), field);
			}
		}
	} = 1000;

	/// <summary>
	/// Full preset download speed in kilobytes per second when unlimited mode is disabled.
	/// </summary>
	internal int DownloadManagerFullPresetKilobytesPerSecond
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerFullPresetKilobytesPerSecond), field);
			}
		}
	} = 1048576;

	/// <summary>
	/// Currently selected Download Manager speed preset.
	/// </summary>
	internal int DownloadManagerSelectedSpeedPreset
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerSelectedSpeedPreset), field);
			}
		}
	}

	/// <summary>
	/// Whether the Full preset should run without a speed limit.
	/// </summary>
	internal bool DownloadManagerIsFullPresetUnlimited
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerIsFullPresetUnlimited), field);
			}
		}
	} = true;

	/// <summary>
	/// What the Download Manager should do after all downloads finish.
	/// </summary>
	internal int DownloadManagerCompletionAction
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerCompletionAction), field);
			}
		}
	}

	/// <summary>
	/// What to do when a matching download already exists.
	/// </summary>
	internal int DownloadManagerExistingDownloadConflictBehavior
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerExistingDownloadConflictBehavior), field);
			}
		}
	}

	/// <summary>
	/// Whether completed downloads should be removed from the Download Manager list after they finish.
	/// </summary>
	internal bool DownloadManagerRemoveCompletedItemsFromList
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DownloadManagerRemoveCompletedItemsFromList), field);
			}
		}
	}

	/// <summary>
	/// The Luminosity Opacity of the Acrylic Thin backdrop.
	/// </summary>
	internal float AcrylicThinLuminosityOpacity
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AcrylicThinLuminosityOpacity), field);
			}
		}
	}

	/// <summary>
	/// The Tint Opacity of the Acrylic Thin backdrop.
	/// </summary>
	internal float AcrylicThinTintOpacity
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AcrylicThinTintOpacity), field);

				// This is required for the changes to take effect immediately.
				App.MainWindow?.ReapplyThinAcrylicBackdrop();
			}
		}
	}

	/// <summary>
	/// The Tint Color of the Acrylic Thin backdrop.
	/// </summary>
	internal string AcrylicThinTintColor
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AcrylicThinTintColor), field);
			}
		}
	} = "#E9A6FF";

	/// <summary>
	/// Controls whether toast notifications must be shown or not by the app.
	/// </summary>
	internal bool ToastNotificationsAreEnabled
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ToastNotificationsAreEnabled), field);
			}
		}
	} = true;

	/// <summary>
	/// Controls the display mode of the Sidebar's pane.
	/// 0 = Inline - Default
	/// 1 = Overlay
	/// </summary>
	internal int SidebarPaneDisplayMode
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SidebarPaneDisplayMode), field);
			}
		}
	}

	/// <summary>
	/// Whether the app should automatically switch to the Data Analysis pages after the data have been retrieved in the main pages.
	/// </summary>
	internal bool AutoSwitchToAnalysisPageAfterDataRetrieval
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AutoSwitchToAnalysisPageAfterDataRetrieval), field);
			}
		}
	}

	/// <summary>
	/// Whether or not to remember the path to the Microsoft Security Baseline zip file that user browses for on the local system.
	/// </summary>
	internal bool RememberMSSecurityBaselineFilePath
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(RememberMSSecurityBaselineFilePath), field);

				if (!value)
				{
					MSSecurityBaselineFilePath = string.Empty; // Clear the path if we shouldn't remember it.
				}
			}
		}
	} = true;

	/// <summary>
	/// The path to the Microsoft Security Baseline zip file that user browses for on the local system.
	/// </summary>
	internal string MSSecurityBaselineFilePath
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(MSSecurityBaselineFilePath), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Whether or not to remember the path to the Microsoft 365 Apps Security Baseline zip file that user browses for on the local system.
	/// </summary>
	internal bool RememberMS365AppsSecurityBaselineFilePath
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(RememberMS365AppsSecurityBaselineFilePath), field);

				if (!value)
				{
					MS365AppsSecurityBaselineFilePath = string.Empty; // Clear the path if we shouldn't remember it.
				}
			}
		}
	} = true;

	/// <summary>
	/// The path to the Microsoft Security Baseline zip file that user browses for on the local system.
	/// </summary>
	internal string MS365AppsSecurityBaselineFilePath
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(MS365AppsSecurityBaselineFilePath), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// The Blur Amount of the <see cref="UI.Brush.BackdropBlurBrush"/>
	/// </summary>
	internal double BackdropBlurBrushBlurAmount
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropBlurBrushBlurAmount), field);
			}
		}
	} = 70;

	/// <summary>
	/// The Tint Color of the <see cref="UI.Brush.BackdropBlurBrush"/>
	/// </summary>
	internal string BackdropBlurBrushTintColor
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropBlurBrushTintColor), field);
			}
		}
	} = "#E9A6FF";

	/// <summary>
	/// The Tint Opacity of the <see cref="UI.Brush.BackdropBlurBrush"/>
	/// </summary>
	internal double BackdropBlurBrushTintOpacity
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropBlurBrushTintOpacity), field);
			}
		}
	}

	/// <summary>
	/// The Blur Amount of the <see cref="UI.Brush.BackdropMicaBrush"/>
	/// </summary>
	internal double BackdropMicaBrushBlurAmount
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropMicaBrushBlurAmount), field);
			}
		}
	} = 40;

	/// <summary>
	/// The Tint Color of the <see cref="UI.Brush.BackdropMicaBrush"/>
	/// </summary>
	internal string BackdropMicaBrushTintColor
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropMicaBrushTintColor), field);
			}
		}
	} = "#E9A6FF";

	/// <summary>
	/// The Tint Opacity of the <see cref="UI.Brush.BackdropMicaBrush"/>
	/// </summary>
	internal double BackdropMicaBrushTintOpacity
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropMicaBrushTintOpacity), field);
			}
		}
	}

	/// <summary>
	/// The Luminosity Opacity of the <see cref="UI.Brush.BackdropMicaBrush"/>
	/// </summary>
	internal double BackdropMicaBrushLuminosityOpacity
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropMicaBrushLuminosityOpacity), field);
			}
		}
	} = 0.1;

	/// <summary>
	/// The Background Picture used by the <see cref="UI.Brush.BackdropMicaBrush"/> and <see cref="UI.Brush.BackdropBlurBrush"/>.
	/// </summary>
	internal string BackdropCustomBrushPictureSelection
	{
		get; set
		{
			// Since this is used as the ImageSource, it cannot be null or empty string.
			if (!System.IO.Path.Exists(value))
			{
				value = DefaultCustomBrushAppPackageBackgroundPicture;
			}

			if (SP(ref field, value))
			{
				SaveValue(nameof(BackdropCustomBrushPictureSelection), field);
			}
		}
	} = DefaultCustomBrushAppPackageBackgroundPicture;

	/// <summary>
	/// Whether the feature highlights carousel has already been displayed automatically for this app installation.
	/// Happens only one time after the app is installed.
	/// </summary>
	internal bool FeatureHighlightsCarouselShownAutomatically
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(FeatureHighlightsCarouselShownAutomatically), field);
			}
		}
	}

	/// <summary>
	/// Whether the app should apply process side-channel isolation mitigations on startup.
	/// </summary>
	internal bool ApplySideChannelIsolationMitigationsOnStartup
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(ApplySideChannelIsolationMitigationsOnStartup), field);
			}
		}
	}

	/// <summary>
	/// The shape that the Windows top bar takes while it is collapsed into its notch.
	/// </summary>
	internal int WindowsTopBarNotchStyle
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarNotchStyle), field);
			}
		}
	} // 0 = Standard, 1 = Compact

	/// <summary>
	/// Whether the Windows top bar should be put on the desktop when the user signs in to Windows.
	/// This only mirrors the state of the startup task of the package, which the operating system owns, so the state
	/// that the OS reports always wins over this value.
	/// </summary>
	internal bool WindowsTopBarLaunchAtStartup
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarLaunchAtStartup), field);
			}
		}
	}

	/// <summary>
	/// Whether the Windows top bar expands as soon as the pointer travels over it.
	/// When it is off the bar only expands once its notch is clicked or tapped.
	/// </summary>
	internal bool WindowsTopBarOpenOnHover
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarOpenOnHover), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether the Windows top bar stays above every other window on the desktop.
	/// </summary>
	internal bool WindowsTopBarAlwaysOnTop
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarAlwaysOnTop), field);
			}
		}
	} = true;

	/// <summary>
	/// Whether the Top Bar hides while a foreground app covers its display.
	/// </summary>
	internal bool WindowsTopBarAutoHideInFullScreen
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarAutoHideInFullScreen), field);
				WindowsTopBarAutoHideInFullScreenChanged?.Invoke(this, field);
			}
		}
	} = true;
	internal event EventHandler<bool>? WindowsTopBarAutoHideInFullScreenChanged;

	/// <summary>
	/// Whether the Top Bar monitors clipboard changes and persists captured clipboard history.
	/// </summary>
	internal bool WindowsTopBarClipboardMonitoring
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarClipboardMonitoring), field);
			}
		}
	}

	/// <summary>
	/// Whether the Top Bar Clipboard view shows a copied web link as a card with the preview image, title, and description
	/// that the website publishes for link previews. The preview is downloaded only when this is on.
	/// </summary>
	internal bool WindowsTopBarClipboardLinkPreviews
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarClipboardLinkPreviews), field);
			}
		}
	}

	/// <summary>
	/// The dBFS signal level at or above which the Top Bar Sentry view begins an audio capture cycle.
	/// A value closer to 0 is louder; a value closer to -90 is quieter and therefore more sensitive.
	/// </summary>
	internal double WindowsTopBarSentryTriggerDecibel
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSentryTriggerDecibel), field);
			}
		}
	} = -30.0;

	/// <summary>
	/// How many seconds each Sentry capture lasts once the trigger level is reached.
	/// </summary>
	internal int WindowsTopBarSentryRecordingDurationSeconds
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSentryRecordingDurationSeconds), field);
			}
		}
	} = 30;

	/// <summary>
	/// The cooldown, in seconds, that the Sentry waits after a capture finishes before it is allowed to trigger the
	/// next one. It acts as a timeout so that a sound that stays above the trigger level does not record endlessly.
	/// </summary>
	internal int WindowsTopBarSentryCooldownSeconds
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSentryCooldownSeconds), field);
			}
		}
	} = 5;

	/// <summary>
	/// How many capture cycles the Sentry performs before it disarms itself. Zero means it keeps capturing for as
	/// long as it stays armed.
	/// </summary>
	internal int WindowsTopBarSentryMaxCycles
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSentryMaxCycles), field);
			}
		}
	}

	/// <summary>
	/// Optional custom directory where the Sentry writes its audio captures. An empty string means the app default
	/// folder inside the user's profile directory.
	/// </summary>
	internal string WindowsTopBarSentryOutputDirectory
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSentryOutputDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Harden System Security app only.
	/// Controls Sentry recording protection. 0 disables encryption, 1 uses the current-user scope and 2 uses the local-machine scope.
	/// </summary>
	internal int WindowsTopBarSentryEncryptionMode
	{
		get; set
		{
			int normalizedValue = Math.Clamp(value, 0, 2);
			if (SP(ref field, normalizedValue))
			{
				SaveValue(nameof(WindowsTopBarSentryEncryptionMode), field);
				OnPropertyChanged(nameof(WindowsTopBarSentryNoEncryption));
				OnPropertyChanged(nameof(WindowsTopBarSentryEncryptForUser));
				OnPropertyChanged(nameof(WindowsTopBarSentryEncryptForMachine));
			}
		}
	}
	internal bool WindowsTopBarSentryNoEncryption
	{
		get => WindowsTopBarSentryEncryptionMode == 0;
		set
		{
			if (value)
			{
				WindowsTopBarSentryEncryptionMode = 0;
			}
		}
	}
	internal bool WindowsTopBarSentryEncryptForUser
	{
		get => WindowsTopBarSentryEncryptionMode == 1;
		set
		{
			if (value)
			{
				WindowsTopBarSentryEncryptionMode = 1;
			}
		}
	}
	internal bool WindowsTopBarSentryEncryptForMachine
	{
		get => WindowsTopBarSentryEncryptionMode == 2;
		set
		{
			if (value)
			{
				WindowsTopBarSentryEncryptionMode = 2;
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// The maximum number of results the Top Bar Search view requests from the Global Search service per query.
	/// The value is kept within the range the service accepts.
	/// </summary>
	internal int WindowsTopBarSearchResultLimit
	{
		get; set
		{
			if (SP(ref field, Math.Clamp(value, 1, Atlas.GlobalSearchMaxResultLimit)))
			{
				SaveValue(nameof(WindowsTopBarSearchResultLimit), field);
			}
		}
	} = Atlas.GlobalSearchDefaultResultLimit;

	/// <summary>
	/// Harden System Security app only.
	/// Whether the Top Bar Search view shows its results with large thumbnails instead of compact rows.
	/// </summary>
	internal bool WindowsTopBarSearchLargeThumbnails
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSearchLargeThumbnails), field);
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// Whether the Global Search service detects and automatically indexes any drive that is connected to the system while the service runs.
	/// </summary>
	internal bool WindowsTopBarSearchIndexConnectedDrives
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(WindowsTopBarSearchIndexConnectedDrives), field);
			}
		}
	}

	/// <summary>
	/// For AppControl Manager.
	/// The user-customized selection and ordering of the scan levels' fallbacks, persisted so the customization
	/// made in the Scan Level Selector is never lost across sessions. The value is a compact serialized string.
	/// </summary>
	internal string CustomizableScanLevelsFallbackOrder
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(CustomizableScanLevelsFallbackOrder), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Whether the AppControl Manager should only include the items that the user has selected in the policy creation process, instead of including all items from the scan results.
	/// </summary>
	internal bool AppControlManagerOnlyIncludeSelectedItemsInPolicyCreation
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(AppControlManagerOnlyIncludeSelectedItemsInPolicyCreation), field);
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// The folder of the extracted Tor Expert Bundle that the DNS page uses for every feature that runs through Tor.
	/// Empty string means that no folder has been selected yet.
	/// </summary>
	internal string DNSTorBundleDirectory
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DNSTorBundleDirectory), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Harden System Security app only.
	/// The selected JSON domain log output file shared by DNS and DNS over HTTPS.
	/// Empty means no file has been selected. The file need not exist until logging starts.
	/// </summary>
	internal string DNSDomainLogFilePath
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DNSDomainLogFilePath), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Harden System Security app only.
	/// Whether the DNS over HTTPS server and the DNS server of the DNS page log the queried domain names in the domain log file.
	/// </summary>
	internal bool DNSDomainLogIsEnabled
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DNSDomainLogIsEnabled), field);
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// Whether the domain log of the DNS page only counts the root domains, such as microsoft.com for azure.homefront.microsoft.com, instead of the full names.
	/// </summary>
	internal bool DNSDomainLogRootDomainsOnly
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(DNSDomainLogRootDomainsOnly), field);
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// The full paths of the encrypted silos listed in the Silos section of the Secure Vault page, separated by '|'.
	/// The '|' character can't be part of a Windows path, so it can never split a path.
	/// </summary>
	internal string SecureVaultSiloPaths
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SecureVaultSiloPaths), field);
			}
		}
	} = string.Empty;

	/// <summary>
	/// Harden System Security app only.
	/// Whether the original files are deleted after they were added to a silo in the Silos section of the Secure Vault page.
	/// </summary>
	internal bool SecureVaultSiloDeleteOriginalFiles
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SecureVaultSiloDeleteOriginalFiles), field);
			}
		}
	}

	/// <summary>
	/// Harden System Security app only.
	/// Whether the content of an opened silo is shown as a grid with large thumbnails instead of a list.
	/// </summary>
	internal bool SecureVaultSiloGridLayout
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SaveValue(nameof(SecureVaultSiloGridLayout), field);
			}
		}
	}

}
