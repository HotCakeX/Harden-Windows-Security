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

using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AnimatedVisuals;
using AppControlManager.CustomUIElements;
using AppControlManager.WindowComponents;
using CommonCore.DISM;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WinRT;

namespace HardenSystemSecurity.ViewModels;

/// <summary>
/// ViewModel for the MainWindow
/// </summary>
internal sealed partial class MainWindowVM : ViewModelBase
{
	/// <summary>
	/// Pages that are allowed to run when running without Administrator privileges
	/// </summary>
	internal readonly List<Type> UnelevatedPages = [
		typeof(Pages.Logs),
		typeof(Pages.Settings),
		typeof(Pages.UpdatePage),
		typeof(Pages.GitHubDocumentation),
		typeof(Pages.GroupPolicyEditor),
		typeof(Pages.Protects.NonAdmin),
		typeof(Pages.FileReputation),
		typeof(Pages.WinGetManagement),
		typeof(AppControlManager.Pages.Home),
		typeof(Pages.Intune),
		typeof(AppControlManager.Pages.IntuneDeploymentDetails),
		typeof(Pages.Extras.DuplicatePhotoFinder),
		typeof(Pages.Extras.EXIFManager),
		typeof(Pages.Extras.DownloadManager),
		typeof(Pages.Extras.DownloadManagerSettings),
		typeof(Pages.SandboxMaker),
		typeof(Pages.Extras.SecureVault),
		typeof(AppControlManager.Pages.SettingsBackupRestore),
		typeof(Pages.IntunePolicyDetails),
		typeof(Pages.Tweaks)
		];

	internal void RebuildBreadcrumbMappings()
	{
		breadCrumbMappingsV2.Clear();

		breadCrumbMappingsV2[typeof(Pages.Protect)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ProtectNavigationViewItem/Content")],
			pages: [typeof(Pages.Protect)]
		);

		breadCrumbMappingsV2[typeof(Pages.Logs)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("LogsNavItem/Content")],
			pages: [typeof(Pages.Logs)]
		);

		breadCrumbMappingsV2[typeof(Pages.UpdatePage)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("UpdateNavItem/Content"), Atlas.GetStr("UpdatePageCustomMSIXPath")],
			pages: [typeof(Pages.UpdatePage), typeof(Pages.UpdatePageCustomMSIXPath)]
		);

		breadCrumbMappingsV2[typeof(Pages.UpdatePageCustomMSIXPath)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("UpdateNavItem/Content"), Atlas.GetStr("UpdatePageCustomMSIXPath")],
			pages: [typeof(Pages.UpdatePage), typeof(Pages.UpdatePageCustomMSIXPath)]
		);

		breadCrumbMappingsV2[typeof(Pages.GitHubDocumentation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("GitHubDocsNavItem/Content")],
			pages: [typeof(Pages.GitHubDocumentation)]
		);

		breadCrumbMappingsV2[typeof(Pages.Settings)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SettingsNavItem/Content"), Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header")],
			pages: [typeof(Pages.Settings), typeof(AppControlManager.Pages.SettingsBackupRestore)]
		);

		breadCrumbMappingsV2[typeof(Pages.GroupPolicyEditor)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("GroupPolicyEditorNavItem/Content")],
			pages: [typeof(Pages.GroupPolicyEditor)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.MicrosoftDefender)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MicrosoftDefenderNavItem/Content")],
			pages: [typeof(Pages.Protects.MicrosoftDefender)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.ASR)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ASRNavItem/Content")],
			pages: [typeof(Pages.Protects.ASR)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.BitLocker)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("BitLockerNavItem/Content")],
			pages: [typeof(Pages.Protects.BitLocker)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.TLS)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("TLSSecurityNavItem/Content")],
			pages: [typeof(Pages.Protects.TLS)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.LockScreen)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("LockScreenNavItem/Content")],
			pages: [typeof(Pages.Protects.LockScreen)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.UAC)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("UACNavItem/Content")],
			pages: [typeof(Pages.Protects.UAC)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.DeviceGuard)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DeviceGuardNavItem/Content")],
			pages: [typeof(Pages.Protects.DeviceGuard)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.WindowsFirewall)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("WindowsFirewallNavItem/Content")],
			pages: [typeof(Pages.Protects.WindowsFirewall)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.OptionalWindowsFeatures)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("OptionalWindowsFeaturesNavItem/Content")],
			pages: [typeof(Pages.Protects.OptionalWindowsFeatures)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.WindowsNetworking)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("WindowsNetworkingNavItem/Content")],
			pages: [typeof(Pages.Protects.WindowsNetworking)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.MiscellaneousConfigs)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MiscellaneousNavItem/Content")],
			pages: [typeof(Pages.Protects.MiscellaneousConfigs)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.WindowsUpdate)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("WindowsUpdateNavItem/Content")],
			pages: [typeof(Pages.Protects.WindowsUpdate)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.Edge)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("EdgeBrowserNavItem/Content")],
			pages: [typeof(Pages.Protects.Edge)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.CertificateChecking)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CertificatesNavItem/Content")],
			pages: [typeof(Pages.Protects.CertificateChecking)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.NonAdmin)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("NonAdminCommandsNavItem/Content")],
			pages: [typeof(Pages.Protects.NonAdmin)]
		);

		breadCrumbMappingsV2[typeof(Pages.FileReputation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("FileReputationNavItem/Content")],
			pages: [typeof(Pages.FileReputation)]
		);

		breadCrumbMappingsV2[typeof(Pages.InstalledAppsManagement)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("InstalledAppsManagementNavItem/Content")],
			pages: [typeof(Pages.InstalledAppsManagement)]
		);

		breadCrumbMappingsV2[typeof(Pages.WinGetManagement)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("WinGetManagementNavItem/Content")],
			pages: [typeof(Pages.WinGetManagement)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.MicrosoftSecurityBaseline)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MicrosoftSecurityBaselineNavItem/Content")],
			pages: [typeof(Pages.Protects.MicrosoftSecurityBaseline)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.Microsoft365AppsSecurityBaseline)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("Microsoft365AppsSecurityBaselineNavItem/Content")],
			pages: [typeof(Pages.Protects.Microsoft365AppsSecurityBaseline)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.MicrosoftBaseLinesOverrides)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MicrosoftBaseLinesOverridesNavItem/Content")],
			pages: [typeof(Pages.Protects.MicrosoftBaseLinesOverrides)]
		);

		breadCrumbMappingsV2[typeof(Pages.Protects.CountryIPBlocking)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CountryIPBlockingNavItem/Content")],
			pages: [typeof(Pages.Protects.CountryIPBlocking)]
		);

		breadCrumbMappingsV2[typeof(Pages.AuditPolicies)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("AuditPoliciesNavItem/Content")],
			pages: [typeof(Pages.AuditPolicies)]
		);

		breadCrumbMappingsV2[typeof(AppControlManager.Pages.Home)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("HomeNavItem/Content")],
			pages: [typeof(AppControlManager.Pages.Home)]
		);

		breadCrumbMappingsV2[typeof(Pages.CryptographicBillOfMaterials)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CBOMNavItem/Content")],
			pages: [typeof(Pages.CryptographicBillOfMaterials)]
		);

		breadCrumbMappingsV2[typeof(Pages.Intune)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("IntuneNavItem/Content"), Atlas.GetStr("IntuneDeploymentDetailsNavItem/Content")],
			pages: [typeof(Pages.Intune), typeof(AppControlManager.Pages.IntuneDeploymentDetails)]
		);

		breadCrumbMappingsV2[typeof(AppControlManager.Pages.IntuneDeploymentDetails)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("IntuneNavItem/Content"), Atlas.GetStr("IntuneDeploymentDetailsNavItem/Content")],
			pages: [typeof(Pages.Intune), typeof(AppControlManager.Pages.IntuneDeploymentDetails)]
		);

		breadCrumbMappingsV2[typeof(Pages.IntunePolicyDetails)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("IntuneNavItem/Content"), "Policy Details"],
			pages: [typeof(Pages.Intune), typeof(Pages.IntunePolicyDetails)]
		);

		breadCrumbMappingsV2[typeof(Pages.CSP)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CSPNavItem/Content")],
			pages: [typeof(Pages.CSP)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.DuplicatePhotoFinder)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DuplicatePhotosFinderNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.DuplicatePhotoFinder)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.EXIFManager)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("EXIFManagerNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.EXIFManager)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.DownloadManager)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DownloadManagerNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.DownloadManager)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.DownloadManagerSettings)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DownloadManagerNavigationViewItem/Content"), Atlas.GetStr("DownloadManagerSettingsPageTitle")],
			pages: [typeof(Pages.Extras.DownloadManager), typeof(Pages.Extras.DownloadManagerSettings)]
		);

		breadCrumbMappingsV2[typeof(Pages.ServiceManager)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ServiceManagerNavItem/Content")],
			pages: [typeof(Pages.ServiceManager)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.BootableDriveMaker)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("BootableDriveMakerNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.BootableDriveMaker)]
		);

		breadCrumbMappingsV2[typeof(Pages.ExploitMitigations)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ExploitMitigationsNavItem/Content")],
			pages: [typeof(Pages.ExploitMitigations)]
		);

		breadCrumbMappingsV2[typeof(Pages.ViewExportedFunctions)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ExploitMitigationsNavItem/Content"), Atlas.GetStr("ViewExportedFunctionsButton/Content")],
			pages: [typeof(Pages.ExploitMitigations), typeof(Pages.ViewExportedFunctions)]
		);

		breadCrumbMappingsV2[typeof(Pages.SandboxMaker)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SandboxMakerNavItem/Content")],
			pages: [typeof(Pages.SandboxMaker)]
		);

		breadCrumbMappingsV2[typeof(AppControlManager.Pages.SettingsBackupRestore)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SettingsNavItem/Content"), Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header")],
			pages: [typeof(Pages.Settings), typeof(AppControlManager.Pages.SettingsBackupRestore)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.SecureVault)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SecureVaultNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.SecureVault)]
		);

		breadCrumbMappingsV2[typeof(Pages.Tweaks)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("TweaksNavItem/Content")],
			pages: [typeof(Pages.Tweaks)]
		);

		breadCrumbMappingsV2[typeof(Pages.Extras.DNS)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DNSNavigationViewItem/Content")],
			pages: [typeof(Pages.Extras.DNS)]
		);
		breadCrumbMappingsV2[typeof(Pages.Extras.DNSDetailedQueries)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DNSNavigationViewItem/Content"), "Detailed DNS queries"],
			pages: [typeof(Pages.Extras.DNS), typeof(Pages.Extras.DNSDetailedQueries)]
		);

	}

	// This collection is bound to the BreadCrumbBar's ItemsSource in the XAML
	// initially adding the default page that loads when the app is loaded to the collection
	internal readonly ObservableCollection<Crumb> Breadcrumbs = [new Crumb(Atlas.GetStr("HomeNavItem/Content"), typeof(AppControlManager.Pages.Home))];

	/// <summary>
	/// Dictionary of all the main pages in the app, used for the main navigation.
	/// Keys are the Navigation Item tags (non-localized) and values are the page types.
	/// </summary>
	internal readonly FrozenDictionary<string, Type> NavigationPageToItemContentMap = new Dictionary<string, Type>(StringComparer.OrdinalIgnoreCase)
	{
		{ "Protect", typeof(Pages.Protect) },
		{ "Logs", typeof(Pages.Logs) },
		{ "GitHubDocs", typeof(Pages.GitHubDocumentation) },
		{ "Settings", typeof(Pages.Settings) },
		{ "Update", typeof(Pages.UpdatePage) },
		{ "GroupPolicyEditor", typeof(Pages.GroupPolicyEditor) },
		{ "MicrosoftDefender", typeof(Pages.Protects.MicrosoftDefender) },
		{ "ASR", typeof(Pages.Protects.ASR) },
		{ "BitLocker", typeof(Pages.Protects.BitLocker) },
		{ "TLS", typeof(Pages.Protects.TLS) },
		{ "LockScreen", typeof(Pages.Protects.LockScreen) },
		{ "UAC", typeof(Pages.Protects.UAC) },
		{ "DeviceGuard", typeof(Pages.Protects.DeviceGuard) },
		{ "Firewall", typeof(Pages.Protects.WindowsFirewall) },
		{ "OptionalWindowsFeatures", typeof(Pages.Protects.OptionalWindowsFeatures) },
		{ "WinNetworking", typeof(Pages.Protects.WindowsNetworking) },
		{ "Miscellaneous", typeof(Pages.Protects.MiscellaneousConfigs) },
		{ "WinUpdate", typeof(Pages.Protects.WindowsUpdate) },
		{ "Edge", typeof(Pages.Protects.Edge) },
		{ "Certificates", typeof(Pages.Protects.CertificateChecking) },
		{ "CountryIPBlocking", typeof(Pages.Protects.CountryIPBlocking) },
		{ "NonAdmin", typeof(Pages.Protects.NonAdmin) },
		{ "FileReputation", typeof(Pages.FileReputation) },
		{ "InstalledAppsManagement", typeof(Pages.InstalledAppsManagement) },
		{ "WinGetManagement", typeof(Pages.WinGetManagement) },
		{ "MicrosoftSecurityBaseline", typeof(Pages.Protects.MicrosoftSecurityBaseline) },
		{ "Microsoft365AppsSecurityBaseline", typeof(Pages.Protects.Microsoft365AppsSecurityBaseline) },
		{ "MicrosoftBaseLinesOverrides", typeof(Pages.Protects.MicrosoftBaseLinesOverrides) },
		{ "AuditPolicies", typeof(Pages.AuditPolicies) },
		{ "Home", typeof(AppControlManager.Pages.Home) },
		{ "CBOM", typeof(Pages.CryptographicBillOfMaterials) },
		{ "Intune", typeof(Pages.Intune) },
		{ "CSP", typeof(Pages.CSP) },
		{ "DuplicatePhotosFinder", typeof(Pages.Extras.DuplicatePhotoFinder) },
		{ "EXIFManager", typeof(Pages.Extras.EXIFManager) },
		{ "DownloadManager", typeof(Pages.Extras.DownloadManager) },
		{ "ServiceManager", typeof(Pages.ServiceManager) },
		{ "BootableDriveMaker", typeof(Pages.Extras.BootableDriveMaker) },
		{ "ExploitMitigations", typeof(Pages.ExploitMitigations) },
		{ "SandboxMaker", typeof(Pages.SandboxMaker) },
		{ "SecureVault", typeof(Pages.Extras.SecureVault) },
		{ "Tweaks", typeof(Pages.Tweaks) },
		{ "DNS", typeof(Pages.Extras.DNS) }
	}.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

	/// <summary>
	/// Dictionary of all the pages in the app, used for the search bar.
	/// Keys are page header contents which are localized and values are page types.
	/// </summary>
	internal static readonly Dictionary<Type, string> NavigationPageToItemContentMapForSearch = [];

	internal void RebuildNavigationPageToItemContentMapForSearch()
	{
		NavigationPageToItemContentMapForSearch.Clear();

		NavigationPageToItemContentMapForSearch[typeof(Pages.Protect)] = Atlas.GetStr("ProtectNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Logs)] = Atlas.GetStr("LogsNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.UpdatePage)] = Atlas.GetStr("UpdateNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.GitHubDocumentation)] = Atlas.GetStr("GitHubDocsNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Settings)] = Atlas.GetStr("SettingsNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.GroupPolicyEditor)] = Atlas.GetStr("GroupPolicyEditorNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.MicrosoftDefender)] = Atlas.GetStr("MicrosoftDefenderNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.ASR)] = Atlas.GetStr("ASRNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.BitLocker)] = Atlas.GetStr("BitLockerNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.TLS)] = Atlas.GetStr("TLSSecurityNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.LockScreen)] = Atlas.GetStr("LockScreenNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.UAC)] = Atlas.GetStr("UACNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.DeviceGuard)] = Atlas.GetStr("DeviceGuardNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.WindowsFirewall)] = Atlas.GetStr("WindowsFirewallNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.OptionalWindowsFeatures)] = Atlas.GetStr("OptionalWindowsFeaturesNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.WindowsNetworking)] = Atlas.GetStr("WindowsNetworkingNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.MiscellaneousConfigs)] = Atlas.GetStr("MiscellaneousNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.WindowsUpdate)] = Atlas.GetStr("WindowsUpdateNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.Edge)] = Atlas.GetStr("EdgeBrowserNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.CertificateChecking)] = Atlas.GetStr("CertificatesNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.CountryIPBlocking)] = Atlas.GetStr("CountryIPBlockingNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.NonAdmin)] = Atlas.GetStr("NonAdminCommandsNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.FileReputation)] = Atlas.GetStr("FileReputationNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.InstalledAppsManagement)] = Atlas.GetStr("InstalledAppsManagementNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.WinGetManagement)] = Atlas.GetStr("WinGetManagementNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.MicrosoftSecurityBaseline)] = Atlas.GetStr("MicrosoftSecurityBaselineNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.Microsoft365AppsSecurityBaseline)] = Atlas.GetStr("Microsoft365AppsSecurityBaselineNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Protects.MicrosoftBaseLinesOverrides)] = Atlas.GetStr("MicrosoftBaseLinesOverridesNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.AuditPolicies)] = Atlas.GetStr("AuditPoliciesNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(AppControlManager.Pages.Home)] = Atlas.GetStr("HomeNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.CryptographicBillOfMaterials)] = Atlas.GetStr("CBOMNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Intune)] = Atlas.GetStr("IntuneNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.CSP)] = Atlas.GetStr("CSPNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.UpdatePageCustomMSIXPath)] = Atlas.GetStr("UpdatePageCustomMSIXPath");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.DuplicatePhotoFinder)] = Atlas.GetStr("DuplicatePhotosFinderNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.EXIFManager)] = Atlas.GetStr("EXIFManagerNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.DownloadManager)] = Atlas.GetStr("DownloadManagerNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.DownloadManagerSettings)] = Atlas.GetStr("DownloadManagerSettingsPageTitle");
		NavigationPageToItemContentMapForSearch[typeof(Pages.ServiceManager)] = Atlas.GetStr("ServiceManagerNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.BootableDriveMaker)] = Atlas.GetStr("BootableDriveMakerNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.ExploitMitigations)] = Atlas.GetStr("ExploitMitigationsNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.ViewExportedFunctions)] = Atlas.GetStr("ViewExportedFunctionsButton/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.SandboxMaker)] = Atlas.GetStr("SandboxMakerNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(AppControlManager.Pages.SettingsBackupRestore)] = Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.SecureVault)] = Atlas.GetStr("SecureVaultNavigationViewItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Tweaks)] = Atlas.GetStr("TweaksNavItem/Content");
		NavigationPageToItemContentMapForSearch[typeof(Pages.Extras.DNS)] = Atlas.GetStr("DNSNavigationViewItem/Content");
	}

	/// <summary>
	/// Constructor initializes the ViewModel and subscribes to various events, sets initial values of some variables.
	/// </summary>
	internal MainWindowVM()
	{
		RebuildBreadcrumbMappings();
		RebuildNavigationPageToItemContentMapForSearch();

		// Build mappings for pages, MUnit-based or not, so their titles can participate in the unified search experience
		foreach (KeyValuePair<Type, string> kvp in NavigationPageToItemContentMapForSearch)
		{
			Traverse.MUnitCatalog.RegisterExtraPage(kvp.Key, kvp.Value);
		}

		// Subscribe to the UpdateAvailable event to handle updates to the InfoBadge visibility
		Others.AppUpdate.UpdateAvailable += OnUpdateAvailable!;
	}

	#region UI-Bound Properties

	// Navigation Icon Properties

	/// <summary>
	/// Icon for the Create Policy navigation item.
	/// </summary>
	internal IconElement? ProtectIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the GitHub Documentation navigation item.
	/// </summary>
	internal IconElement? GitHubDocsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Logs navigation item.
	/// </summary>
	internal IconElement? LogsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Update navigation item in the footer.
	/// </summary>
	internal IconElement? UpdateIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Group Policy Editor navigation item.
	/// </summary>
	internal IconElement? GroupPolicyEditorIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the File Reputation navigation item.
	/// </summary>
	internal IconElement? FileReputationIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the File Installed Apps Management item.
	/// </summary>
	internal IconElement? InstalledAppsManagementIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the WinGet Search navigation item.
	/// </summary>
	internal IconElement? WinGetManagementIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Audit Policies item.
	/// </summary>
	internal IconElement? AuditPoliciesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Home navigation item.
	/// </summary>
	internal IconElement? HomeIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the CBOM navigation item.
	/// </summary>
	internal IconElement? CBOMIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Intune navigation item.
	/// </summary>
	internal IconElement? IntuneIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Duplicate Photos Finder navigation item.
	/// </summary>
	internal IconElement? DuplicatePhotosFinderIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Extras section.
	/// </summary>
	internal IconElement? ExtrasIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the EXIF Manager navigation item.
	/// </summary>
	internal IconElement? EXIFManagerIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Download Manager navigation item.
	/// </summary>
	internal IconElement? DownloadManagerIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Service Manager navigation item.
	/// </summary>
	internal IconElement? ServiceManagerIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Sandbox Maker navigation item.
	/// </summary>
	internal IconElement? SandboxMakerIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Exploit Mitigations navigation item.
	/// </summary>
	internal IconElement? ExploitMitigationsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the CSPI navigation item.
	/// </summary>
	internal IconElement? CSPIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Secure Vault navigation item.
	/// </summary>
	internal IconElement? SecureVaultIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Tweaks navigation item.
	/// </summary>
	internal IconElement? TweaksIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the DNS navigation item.
	/// </summary>
	internal IconElement? DNSIcon { get; set => SP(ref field, value); }

	#endregion

	/// <summary>
	/// Event handler for the global Icons Style change event
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Brush))]
	internal void OnIconsStylesChanged(string? style)
	{
		if (MainWindow.RootGridPub is null) throw new InvalidOperationException("RootGrid is null");

		// Get the current theme from the RootGrid or another element.
		ElementTheme currentTheme = MainWindow.RootGridPub.ActualTheme;

		switch (style)
		{
			case "Animated":
				{
					ProtectIcon = new AnimatedIcon
					{
						Margin = new Thickness(-10, -10, -10, -10),
						Source = new Safety()
					};

					LogsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Timeline()
					};

					GitHubDocsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -11, -11, -11),
						Source = new GitHub()
					};

					UpdateIcon = currentTheme == ElementTheme.Dark
						? new AnimatedIcon
						{
							Margin = new Thickness(0, -5, -5, -5),
							Source = new Heart()
						}
						: new AnimatedIcon
						{
							Margin = new Thickness(0, -25, -25, -25),
							Source = new HeartPulse()
						};

					GroupPolicyEditorIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -35, -35, -35),
						Source = new Star()
					};

					FileReputationIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -11, -11, -11),
						Source = new Kawaii()
					};

					InstalledAppsManagementIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Toolbox()
					};

					WinGetManagementIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -27, -27, -27),
						Source = new AppsColored()
					};

					AuditPoliciesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new ChocolateBar()
					};

					HomeIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -7, -7, -7),
						Source = new Home()
					};

					CBOMIcon = new AnimatedIcon
					{
						Margin = new Thickness(-5, -25, -25, -25),
						Source = new CBOM()
					};

					IntuneIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -25, -25, -25),
						Source = new Intune()
					};

					DuplicatePhotosFinderIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Picture()
					};

					ExtrasIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Gift()
					};

					EXIFManagerIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Paint_roller()
					};

					DownloadManagerIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Download()
					};

					ServiceManagerIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Service()
					};

					SandboxMakerIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Box()
					};

					ExploitMitigationsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -25, -25, -25),
						Source = new Goal()
					};

					CSPIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -25, -25, -25),
						Source = new Analytics()
					};

					SecureVaultIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -22, -22, -22),
						Source = new Lock()
					};

					TweaksIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -7, -7, -7),
						Source = new Tweaks()
					};

					DNSIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -12, -12, -12),
						Source = new DNS_Servers()
					};

					break;
				}
			case "Windows Accent":
				{
					// Retrieve the accent brush from the current resources.
					Brush accentBrush = (Brush)Application.Current.Resources["SystemControlHighlightAccentBrush"];

					ProtectIcon = new FontIcon
					{
						Glyph = "\uE83D",
						Foreground = accentBrush
					};

					LogsIcon = new FontIcon
					{
						Glyph = "\uF5A0",
						Foreground = accentBrush
					};

					GitHubDocsIcon = new FontIcon
					{
						Glyph = "\uE8A5",
						Foreground = accentBrush
					};

					UpdateIcon = new FontIcon
					{
						Glyph = "\uEB52",
						Foreground = accentBrush
					};

					GroupPolicyEditorIcon = new FontIcon
					{
						Glyph = "\uE70F",
						Foreground = accentBrush
					};

					FileReputationIcon = new FontIcon
					{
						Glyph = "\uEA91",
						Foreground = accentBrush
					};

					InstalledAppsManagementIcon = new FontIcon
					{
						Glyph = "\uE71D",
						Foreground = accentBrush
					};

					WinGetManagementIcon = new FontIcon
					{
						Glyph = "\uEFDA",
						Foreground = accentBrush
					};

					AuditPoliciesIcon = new FontIcon
					{
						Glyph = "\uE9D5",
						Foreground = accentBrush
					};

					HomeIcon = new FontIcon
					{
						Glyph = "\uE80F",
						Foreground = accentBrush
					};

					CBOMIcon = new FontIcon
					{
						Glyph = "\uE705",
						Foreground = accentBrush
					};

					IntuneIcon = new FontIcon
					{
						Glyph = "\uE753",
						Foreground = accentBrush
					};

					DuplicatePhotosFinderIcon = new FontIcon
					{
						Glyph = "\uF584",
						Foreground = accentBrush
					};

					ExtrasIcon = new FontIcon
					{
						Glyph = "\uF6BA",
						Foreground = accentBrush
					};

					EXIFManagerIcon = new FontIcon
					{
						Glyph = "\uEC5A",
						Foreground = accentBrush
					};

					DownloadManagerIcon = new FontIcon
					{
						Glyph = "\uE896",
						Foreground = accentBrush
					};

					ServiceManagerIcon = new FontIcon
					{
						Glyph = "\uEC7A",
						Foreground = accentBrush
					};

					SandboxMakerIcon = new FontIcon
					{
						Glyph = "\uE990",
						Foreground = accentBrush
					};

					ExploitMitigationsIcon = new FontIcon
					{
						Glyph = "\uF272",
						Foreground = accentBrush
					};

					CSPIcon = new FontIcon
					{
						Glyph = "\uE835",
						Foreground = accentBrush
					};

					SecureVaultIcon = new FontIcon
					{
						Glyph = "\uF540",
						Foreground = accentBrush
					};

					TweaksIcon = new FontIcon
					{
						Glyph = "\uF1BA",
						Foreground = accentBrush
					};

					DNSIcon = new FontIcon
					{
						Glyph = "\uEC27",
						Foreground = accentBrush
					};

					break;
				}
			case "Monochromatic":
			default:
				{
					ProtectIcon = new FontIcon { Glyph = "\uE83D" };
					LogsIcon = new FontIcon { Glyph = "\uF5A0" };
					GitHubDocsIcon = new FontIcon { Glyph = "\uE8A5" };
					UpdateIcon = new FontIcon { Glyph = "\uEB52" };
					GroupPolicyEditorIcon = new FontIcon { Glyph = "\uE70F" };
					FileReputationIcon = new FontIcon { Glyph = "\uEA91" };
					InstalledAppsManagementIcon = new FontIcon { Glyph = "\uE71D" };
					WinGetManagementIcon = new FontIcon { Glyph = "\uEFDA" };
					AuditPoliciesIcon = new FontIcon { Glyph = "\uE9D5" };
					HomeIcon = new FontIcon { Glyph = "\uE80F" };
					CBOMIcon = new FontIcon { Glyph = "\uE705" };
					IntuneIcon = new FontIcon { Glyph = "\uE753" };
					DuplicatePhotosFinderIcon = new FontIcon { Glyph = "\uF584" };
					ExtrasIcon = new FontIcon { Glyph = "\uF6BA" };
					EXIFManagerIcon = new FontIcon { Glyph = "\uEC5A" };
					DownloadManagerIcon = new FontIcon { Glyph = "\uE896" };
					ServiceManagerIcon = new FontIcon { Glyph = "\uEC7A" };
					SandboxMakerIcon = new FontIcon { Glyph = "\uE990" };
					ExploitMitigationsIcon = new FontIcon { Glyph = "\uF272" };
					CSPIcon = new FontIcon { Glyph = "\uE835" };
					SecureVaultIcon = new FontIcon { Glyph = "\uF540" };
					TweaksIcon = new FontIcon { Glyph = "\uF1BA" };
					DNSIcon = new FontIcon { Glyph = "\uEC27" };
					break;
				}
		}

		// The bindings have already applied the new icons to the navigation items, so the tabs can use them now
		ViewModelProvider.NavigationService.RefreshTabIcons();
	}

	/// <summary>
	/// The main InfoBar for the Sidebar.
	/// </summary>
	internal readonly InfoBarSettings MainInfoBar = new();

	/// <summary>
	/// Whether the button for installing or removing DoD certificates on Sidebar is enabled.
	/// </summary>
	internal bool IsDoDCertificatesButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Downloads the official DoD PKI certificate bundle in memory and installs the CA certificates.
	/// </summary>
	internal async void InstallDoDCertificates() => await ConfigureDoDCertificatesAsync(install: true);

	/// <summary>
	/// Downloads the official DoD PKI certificate bundle in memory and removes the matching CA certificates.
	/// </summary>
	internal async void RemoveDoDCertificates() => await ConfigureDoDCertificatesAsync(install: false);

	/// <summary>
	/// Coordinates the DoD certificate install or removal workflow for the sidebar action.
	/// </summary>
	private async Task ConfigureDoDCertificatesAsync(bool install)
	{
		try
		{
			IsDoDCertificatesButtonEnabled = false;

			using ContentDialogV2 confirmationDialog = new()
			{
				Title = install ? "Install DoD/DoW certificates" : "Remove DoD/DoW certificates",
				Content = new TextBlock
				{
					Text = install
						? "This will download the official DoD/DoW PKI PKCS#7 certificate bundle directly from DoD Cyber Exchange and install them into the local machine certificate stores."
						: "This will download the official DoD/DoW PKI PKCS#7 certificate bundle directly from DoD Cyber Exchange and remove matching CA certificates from the local machine certificate stores.",
					TextWrapping = TextWrapping.Wrap
				},
				PrimaryButtonText = Atlas.GetStr("Continue"),
				SecondaryButtonText = Atlas.GetStr("Cancel"),
				DefaultButton = ContentDialogButton.Secondary
			};

			ContentDialogResult dialogResult = await confirmationDialog.ShowAsync();
			if (dialogResult is not ContentDialogResult.Primary)
			{
				return;
			}

			MainInfoBar.WriteInfo(install ? "Downloading and installing DoD certificates..." : "Downloading DoD certificate bundle and removing matching certificates...");
			DoDDoWCertificateMgr.DoDCertificateOperationResult operationResult = await DoDDoWCertificateMgr.ConfigureDoDCertificatesInternalAsync(install);
			string message = install
				? $"DoD/DoW certificate installation completed. Added: {operationResult.ChangedCount}; already present: {operationResult.UnchangedCount}; skipped non-CA certificates: {operationResult.SkippedCount}."
				: $"DoD/DoW certificate removal completed. Removed: {operationResult.ChangedCount}; not present: {operationResult.UnchangedCount}; skipped non-CA certificates: {operationResult.SkippedCount}.";

			MainInfoBar.WriteSuccess(message);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsDoDCertificatesButtonEnabled = true;
		}
	}

	/// <summary>
	/// Whether the button for configuring nested virtualizations on Sidebar is enabled.
	/// </summary>
	internal bool IsHyperVNestedVirtualizationButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Whether the button for sending the graphics driver reset shortcut on Sidebar is enabled.
	/// </summary>
	internal bool IsResetGraphicsDriverButtonEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// Sends the Win + Ctrl + Shift + B shortcut after confirming with the user.
	/// </summary>
	internal async void ResetGraphicsDriverShortcut()
	{
		try
		{
			IsResetGraphicsDriverButtonEnabled = false;

			using ContentDialogV2 confirmationDialog = new()
			{
				Title = Atlas.GetStr("ResetGraphicsDriverShortcutDialogTitle"),
				Content = new TextBlock
				{
					Text = Atlas.GetStr("ResetGraphicsDriverShortcutDialogContent"),
					TextWrapping = TextWrapping.Wrap
				},
				PrimaryButtonText = Atlas.GetStr("Continue"),
				SecondaryButtonText = Atlas.GetStr("Cancel"),
				DefaultButton = ContentDialogButton.Secondary
			};

			ContentDialogResult dialogResult = await confirmationDialog.ShowAsync();
			if (dialogResult is not ContentDialogResult.Primary)
			{
				return;
			}

			MainInfoBar.WriteInfo(Atlas.GetStr("SendingGraphicsDriverResetShortcut"));

			await Task.Run(SendGraphicsDriverResetShortcutInternal);

			MainInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullySentGraphicsDriverResetShortcut"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsResetGraphicsDriverButtonEnabled = true;
		}
	}

	/// <summary>
	/// Synthesizes the Win + Ctrl + Shift + B shortcut sequence.
	/// </summary>
	private static void SendGraphicsDriverResetShortcutInternal()
	{
		INPUT[] inputs =
		[
			CreateKeyboardInput(NativeMethods.VK_LWIN, keyUp: false),
			CreateKeyboardInput(NativeMethods.VK_CONTROL, keyUp: false),
			CreateKeyboardInput(NativeMethods.VK_SHIFT, keyUp: false),
			CreateKeyboardInput(NativeMethods.VK_KEY_B, keyUp: false),
			CreateKeyboardInput(NativeMethods.VK_KEY_B, keyUp: true),
			CreateKeyboardInput(NativeMethods.VK_SHIFT, keyUp: true),
			CreateKeyboardInput(NativeMethods.VK_CONTROL, keyUp: true),
			CreateKeyboardInput(NativeMethods.VK_LWIN, keyUp: true)
		];

		uint sentInputCount = NativeMethods.SendInput((uint)inputs.Length, inputs, sizeof(INPUT));
		if (sentInputCount != (uint)inputs.Length)
		{
			int lastError = Marshal.GetLastPInvokeError();
			throw new Win32Exception(lastError);
		}
	}

	/// <summary>
	/// Creates a keyboard INPUT entry for SendInput.
	/// </summary>
	private static INPUT CreateKeyboardInput(ushort virtualKey, bool keyUp)
	{
		KEYBDINPUT keyboardInput = new()
		{
			wVk = virtualKey,
			wScan = 0,
			dwFlags = keyUp ? NativeMethods.KEYEVENTF_KEYUP : 0,
			time = 0,
			dwExtraInfo = 0
		};

		INPUTUNION inputUnion = new()
		{
			ki = keyboardInput
		};

		return new INPUT
		{
			type = NativeMethods.INPUT_KEYBOARD,
			U = inputUnion
		};
	}

	internal async void EnableNestedVirtualizationForVMs() => await SetNestedVirtualizationForVMs(true);
	internal async void DisableNestedVirtualizationForVMs() => await SetNestedVirtualizationForVMs(false);

	/// <summary>
	/// Configures nested virtualization for all Hyper-V VMs on the system.
	/// </summary>
	private async Task SetNestedVirtualizationForVMs(bool enable)
	{
		try
		{
			IsHyperVNestedVirtualizationButtonEnabled = false;

			MainInfoBar.WriteInfo(Atlas.GetStr("ConfiguringNestedVirtualizationForAllHyperVVMs"));

			await Task.Run(() =>
			{
				string command = enable
					? "Virtualization ExposeVirtualizationExtensions --all --enable true"
					: "Virtualization ExposeVirtualizationExtensions --all --enable false";

				Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, command));
			});

			MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("NestedVirtSuccessFormat"), enable ? Atlas.GetStr("EnabledLowercase") : Atlas.GetStr("DisabledLowercase")));
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
			MainInfoBar.WriteWarning(Atlas.GetStr("ErrorConfiguringNestedVirtualizationForAllHyperVVMsSeeLogs"));
		}
		finally
		{
			IsHyperVNestedVirtualizationButtonEnabled = true;
		}
	}

	/// <summary>
	/// Whether the button for configuring Power Plan on Sidebar is enabled.
	/// </summary>
	internal bool IsPowerPlanConfigButtonEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// Whether the Ultimate Performance power plan is currently active.
	/// This is used by the sidebar ToggleSplitButton.
	/// </summary>
	internal bool IsUltimatePerformancePowerPlanActive { get; set => SP(ref field, value); }

	/// <summary>
	/// Refreshes the current Ultimate Performance plan state.
	/// </summary>
	internal async void RefreshUltimatePerformancePowerPlanState()
	{
		try
		{
			IsUltimatePerformancePowerPlanActive = await Task.Run(CommonCore.Power.PowerPlan.IsUltimateSchemeActive);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Toggles the Ultimate Performance power plan on or off depending on the current active state.
	/// </summary>
	internal async void ToggleUltimatePerformancePowerPlan()
	{
		try
		{
			IsPowerPlanConfigButtonEnabled = false;

			if (IsUltimatePerformancePowerPlanActive)
			{
				await Task.Run(CommonCore.Power.PowerPlan.DeleteUltimateSchemes);
				MainInfoBar.WriteSuccess(Atlas.GetStr("UltimatePerfPlanDisabledAndRemoved"));
			}
			else
			{
				await Task.Run(CommonCore.Power.PowerPlan.EnableUltimateScheme);
				MainInfoBar.WriteSuccess(Atlas.GetStr("UltimatePerfPlanEnabledAndActive"));
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			try
			{
				IsUltimatePerformancePowerPlanActive = await Task.Run(CommonCore.Power.PowerPlan.IsUltimateSchemeActive);
			}
			catch (Exception ex)
			{
				MainInfoBar.WriteError(ex);
				IsUltimatePerformancePowerPlanActive = false;
			}

			IsPowerPlanConfigButtonEnabled = true;
		}
	}

	/// <summary>
	/// Opens the Control Panel Power Options page.
	/// </summary>
	internal void OpenControlPanelPowerOptions()
	{
		try
		{
			_ = Process.Start(new ProcessStartInfo
			{
				FileName = "control.exe",
				Arguments = "/name Microsoft.PowerOptions",
				UseShellExecute = true
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Opens the Windows Settings power page.
	/// </summary>
	internal void OpenWindowsSettingsPowerOptions()
	{
		try
		{
			_ = Process.Start(new ProcessStartInfo
			{
				FileName = "ms-settings:powersleep",
				UseShellExecute = true
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Enables and activates the Ultimate Performance power plan on the system.
	/// </summary>
	internal async void EnableUltimatePerformancePowerPlan()
	{
		try
		{
			IsPowerPlanConfigButtonEnabled = false;

			await Task.Run(CommonCore.Power.PowerPlan.EnableUltimateScheme);

			MainInfoBar.WriteSuccess(Atlas.GetStr("UltimatePerfPlanEnabledAndActive"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsPowerPlanConfigButtonEnabled = true;
		}
	}

	/// <summary>
	/// Disables and removes the Ultimate Performance power plan from the system.
	/// </summary>
	internal async void DisableUltimatePerformancePowerPlan()
	{
		try
		{
			IsPowerPlanConfigButtonEnabled = false;

			await Task.Run(CommonCore.Power.PowerPlan.DeleteUltimateSchemes);

			MainInfoBar.WriteSuccess(Atlas.GetStr("UltimatePerfPlanDisabledAndRemoved"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsPowerPlanConfigButtonEnabled = true;
		}
	}

	internal bool IsCheckForAllAppUpdatesButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Event handler for the UI button.
	/// </summary>
	internal async void CheckForAllAppUpdates() => await CheckForAllAppUpdates_Internal();

	/// <summary>
	/// Called by the UI's event handler and when the app is started via CLI/ScheduledTask
	/// </summary>
	internal async Task CheckForAllAppUpdates_Internal()
	{
		try
		{
			IsCheckForAllAppUpdatesButtonEnabled = false;

			MainInfoBar.WriteInfo(Atlas.GetStr("CheckingForMicrosoftStoreAppUpdates"));

			await Task.Run(() =>
			{
				MainInfoBar.WriteInfo(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "do root\\cimv2\\mdm\\dmmap MDM_EnterpriseModernAppManagement_AppManagement01 UpdateScanMethod"));
			});

			MainInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullyCheckedForMicrosoftStoreAppUpdates"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsCheckForAllAppUpdatesButtonEnabled = true;
		}
	}

	/// <summary>
	/// Whether the button for rebooting the system into UEFI is enabled.
	/// </summary>
	internal bool IsRebootToUEFIButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Whether the button for rebooting the system into Windows Recovery Environment is enabled.
	/// </summary>
	internal bool IsRebootToRecoveryModeButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Reboots the system directly into the firmware settings UI on supported devices.
	/// </summary>
	internal async void RebootToUEFI()
	{
		try
		{
			IsRebootToUEFIButtonEnabled = false;

			using ContentDialogV2 confirmationDialog = new()
			{
				Title = Atlas.GetStr("WarningTitle"),
				Content = new TextBlock
				{
					Text = Atlas.GetStr("RebootToUEFIConfirmationDialogContent"),
					TextWrapping = TextWrapping.Wrap
				},
				PrimaryButtonText = Atlas.GetStr("Cancel"),
				SecondaryButtonText = Atlas.GetStr("OK"),
				DefaultButton = ContentDialogButton.Primary
			};

			ContentDialogResult dialogResult = await confirmationDialog.ShowAsync();
			if (dialogResult is not ContentDialogResult.Secondary)
			{
				return;
			}

			Firmware.RebootToUefiFirmwareSettings();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsRebootToUEFIButtonEnabled = true;
		}
	}

	/// <summary>
	/// Reboots the system directly into Windows Recovery Environment on the next boot.
	/// </summary>
	internal async void RebootToRecoveryMode()
	{
		try
		{
			IsRebootToRecoveryModeButtonEnabled = false;

			using ContentDialogV2 confirmationDialog = new()
			{
				Title = Atlas.GetStr("WarningTitle"),
				Content = new TextBlock
				{
					Text = Atlas.GetStr("RebootToRecoveryModeConfirmationDialogContent"),
					TextWrapping = TextWrapping.Wrap
				},
				PrimaryButtonText = Atlas.GetStr("Cancel"),
				SecondaryButtonText = Atlas.GetStr("OK"),
				DefaultButton = ContentDialogButton.Primary
			};

			ContentDialogResult dialogResult = await confirmationDialog.ShowAsync();
			if (dialogResult is not ContentDialogResult.Secondary)
			{
				return;
			}

			Firmware.RebootToWindowsRecoveryEnvironment();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsRebootToRecoveryModeButtonEnabled = true;
		}
	}

	/// <summary>
	/// Whether the button for generating a battery report is enabled.
	/// Generating a battery report doesn't require administrator privileges.
	/// </summary>
	internal bool IsGenerateBatteryReportButtonEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// Whether the button for restoring the Microsoft Print to PDF printer is enabled.
	/// </summary>
	internal bool IsRestoreMicrosoftPrintToPdfButtonEnabled { get; set => SP(ref field, value); } = Atlas.IsElevated;

	/// <summary>
	/// Generates a battery report and saves it to a user-selected location.
	/// </summary>
	internal async void GenerateBatteryReport()
	{
		try
		{
			IsGenerateBatteryReportButtonEnabled = false;

			string? savePath = FileDialogHelper.ShowSaveFileDialog("HTML Files|*.html", "Battery Life Report.html");

			if (savePath is null)
			{
				MainInfoBar.WriteWarning("Battery report generation cancelled.");
				return;
			}

			// Ensure the file path ends with .html
			if (!savePath.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
			{
				savePath += ".html";
			}

			MainInfoBar.WriteInfo("Generating battery report...");

			await Task.Run(() =>
			{
				_ = ProcessStarter.RunCommand("powercfg.exe", $"/batteryreport /output \"{savePath}\"");
			});

			MainInfoBar.WriteSuccess($"Battery report successfully generated at {savePath}");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsGenerateBatteryReportButtonEnabled = true;
		}
	}

	/// <summary>
	/// Retrieves the current state of the Microsoft Print to PDF optional Windows feature.
	/// </summary>
	private static async Task<DismPackageFeatureState> GetPrintToPdfFeatureStateAsync(DismServiceClient dismServiceClient)
	{
		List<DISMOutput> featureResults = await dismServiceClient.GetSpecificFeaturesAsync([Printer.MicrosoftPrintToPdfFeatureName]);
		return featureResults.Count > 0 ? featureResults[0].State : DismPackageFeatureState.DismStateNotPresent;
	}

	/// <summary>
	/// Restores the Microsoft Print to PDF printer when it has been removed from the system.
	/// </summary>
	internal async void RestoreMicrosoftPrintToPdfPrinter()
	{
		try
		{
			IsRestoreMicrosoftPrintToPdfButtonEnabled = false;

			MainInfoBar.WriteInfo(Atlas.GetStr("CheckingForMicrosoftPrintToPdfPrinter"));

			if (Printer.IsPrinterInstalled(Printer.MicrosoftPrintToPdfPrinterName))
			{
				MainInfoBar.WriteSuccess(Atlas.GetStr("MicrosoftPrintToPdfPrinterAlreadyInstalled"));
				return;
			}

			using DismServiceClient dismServiceClient = new();
			if (!await dismServiceClient.StartServiceAsync(DismServiceClient.DISMServiceLocationInPackage))
			{
				throw new InvalidOperationException(Atlas.GetStr("FailedToStartDISMServiceAdministrator"));
			}

			MainInfoBar.WriteInfo(Atlas.GetStr("RestoringMicrosoftPrintToPdfPrinter"));

			DismPackageFeatureState printToPdfFeatureState = await GetPrintToPdfFeatureStateAsync(dismServiceClient);
			if (printToPdfFeatureState is not DismPackageFeatureState.DismStateInstalled and not DismPackageFeatureState.DismStateInstallPending)
			{
				bool enabled = await dismServiceClient.EnableFeatureAsync(Printer.MicrosoftPrintToPdfFeatureName);
				if (!enabled)
				{
					throw new InvalidOperationException(Atlas.GetStr("FailedToRestoreMicrosoftPrintToPdfPrinter"));
				}
			}

			bool printerRestored = await Printer.WaitForPrinterInstallationAsync(Printer.MicrosoftPrintToPdfPrinterName);
			Exception? addPrinterException = null;

			if (!printerRestored)
			{
				try
				{
					await Task.Run(Printer.AddMicrosoftPrintToPdfPrinterInternal);
				}
				catch (Exception ex)
				{
					addPrinterException = ex;
					Logger.Write(ex);
				}

				printerRestored = await Printer.WaitForPrinterInstallationAsync(Printer.MicrosoftPrintToPdfPrinterName);
			}

			if (printerRestored)
			{
				MainInfoBar.WriteSuccess(Atlas.GetStr("MicrosoftPrintToPdfPrinterRestored"));
				return;
			}

			printToPdfFeatureState = await GetPrintToPdfFeatureStateAsync(dismServiceClient);
			if (printToPdfFeatureState is DismPackageFeatureState.DismStateInstallPending or DismPackageFeatureState.DismStateUninstallPending)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("MicrosoftPrintToPdfPrinterRestoreRequiresRestart"));
				return;
			}

			if (addPrinterException is not null)
			{
				throw new InvalidOperationException(Atlas.GetStr("FailedToRestoreMicrosoftPrintToPdfPrinter"), addPrinterException);
			}

			throw new InvalidOperationException(Atlas.GetStr("FailedToRestoreMicrosoftPrintToPdfPrinter"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsRestoreMicrosoftPrintToPdfButtonEnabled = true;
		}
	}

	private int _searchVersion;
	/// <summary>
	/// Updates ranked suggestions when the search box text changes.
	/// </summary>
	internal async void TitleBarSearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
	{
		try
		{
			int version = System.Threading.Interlocked.Increment(ref _searchVersion);
			if (string.IsNullOrWhiteSpace(sender.Text))
			{
				UnifiedSearchBarSuggestionsCollection = new(0);
				return;
			}
			List<UnifiedSearchBarResult> matches = await Traverse.MUnitCatalog.SearchAsync(sender.Text);
			if (version == _searchVersion)
				UnifiedSearchBarSuggestionsCollection = matches;
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}
}
