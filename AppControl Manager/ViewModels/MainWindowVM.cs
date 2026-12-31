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
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using AnimatedVisuals;
using AppControlManager.Others;
using AppControlManager.SiPolicy;
using AppControlManager.WindowComponents;
using CommonCore.ToolKits;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WinRT;

namespace AppControlManager.ViewModels;

/// <summary>
/// ViewModel for the MainWindow
/// </summary>
internal sealed partial class MainWindowVM : ViewModelBase, IDisposable
{
	/// <summary>
	/// Semaphore to synchronize access to the Policies Library cache on disk.
	/// Used by startup restoration and encryption toggle operations.
	/// </summary>
	internal readonly SemaphoreSlim PoliciesLibraryCacheLock = new(1, 1);

	public void Dispose()
	{
		PoliciesLibraryCacheLock.Dispose();
	}

	/// <summary>
	/// Collection that is the Master List, containing the policies in the Library.
	/// </summary>
	internal readonly UniquePolicyFileRepresentObservableCollection SidebarPoliciesLibrary = [];

	/// <summary>
	/// Collection bound to the UI, representing the filtered version of <see cref="SidebarPoliciesLibrary"/>.
	/// </summary>
	internal readonly ObservableCollection<PolicyFileRepresent> FilteredSidebarPolicies = [];

	// Used by the ToggleButtons on the Sidebar Policies Library. By default, all types are shown.
	internal bool ShowBasePoliciesInLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				PerformSidebarSearch();
			}
		}
	} = true;
	internal bool ShowSupplementalPoliciesInLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				PerformSidebarSearch();
			}
		}
	} = true;
	internal bool ShowAppIDTaggingPoliciesInLibrary
	{
		get; set
		{
			if (SP(ref field, value))
			{
				PerformSidebarSearch();
			}
		}
	} = true;

	// Controls whether searching through contents of each policy is enabled or disabled.
	internal bool PoliciesLibraryContextualSearch
	{
		get; set
		{
			if (SP(ref field, value))
			{
				PerformSidebarSearch();
			}
		}
	}

	/// <summary>
	/// The text used to filter the sidebar policies library.
	/// </summary>
	internal string? SidebarSearchText
	{
		get; set
		{
			if (SPT(ref field, value))
			{
				PerformSidebarSearch();
			}
		}
	}

	/// <summary>
	/// Filters the policies based on the search text.
	/// </summary>
	private void PerformSidebarSearch()
	{
		FilteredSidebarPolicies.Clear();

		if (string.IsNullOrWhiteSpace(SidebarSearchText))
		{
			// If search is empty, loop over all items
			foreach (PolicyFileRepresent policy in SidebarPoliciesLibrary)
			{
				if (ShowBasePoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.BasePolicy)
				{
					FilteredSidebarPolicies.Add(policy);
				}
				if (ShowSupplementalPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.SupplementalPolicy)
				{
					FilteredSidebarPolicies.Add(policy);
				}
				if (ShowAppIDTaggingPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.AppIDTaggingPolicy)
				{
					FilteredSidebarPolicies.Add(policy);
				}
			}
		}
		// Filter items
		else
		{
			foreach (PolicyFileRepresent policy in SidebarPoliciesLibrary)
			{
				if (!PoliciesLibraryContextualSearch)
				{
					if (policy.PolicyIdentifier.Contains(SidebarSearchText, StringComparison.OrdinalIgnoreCase) ||
						(policy.FilePath is not null && policy.FilePath.Contains(SidebarSearchText, StringComparison.OrdinalIgnoreCase)) ||
						policy.PolicyObj.VersionEx.Contains(SidebarSearchText, StringComparison.OrdinalIgnoreCase) ||
						policy.SigningStatus.Contains(SidebarSearchText, StringComparison.OrdinalIgnoreCase)
						)
					{
						if (ShowBasePoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.BasePolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
						if (ShowSupplementalPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.SupplementalPolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
						if (ShowAppIDTaggingPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.AppIDTaggingPolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
					}
				}
				// If Contextual search is enabled.
				else
				{
					XmlDocument xmlObj = CustomSerialization.CreateXmlFromSiPolicy(policy.PolicyObj);

					if (xmlObj.InnerXml.Contains(SidebarSearchText, StringComparison.OrdinalIgnoreCase))
					{
						if (ShowBasePoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.BasePolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
						if (ShowSupplementalPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.SupplementalPolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
						if (ShowAppIDTaggingPoliciesInLibrary && policy.PolicyObj.PolicyType == PolicyType.AppIDTaggingPolicy)
						{
							FilteredSidebarPolicies.Add(policy);
						}
					}
				}
			}
		}
	}

	/// <summary>
	/// Pages that are allowed to run when running without Administrator privileges
	/// </summary>
	internal readonly List<Type> UnelevatedPages = [
		typeof(Pages.ValidatePolicy),
		typeof(Pages.GitHubDocumentation),
		typeof(Pages.MicrosoftDocumentation),
		typeof(Pages.Logs),
		typeof(Pages.GetCIHashes),
		typeof(Pages.PolicyEditor),
		typeof(Pages.MergePolicies),
		typeof(Pages.ComparePolicies),
		typeof(Pages.Settings),
		typeof(Pages.ConfigurePolicyRuleOptions),
		typeof(Pages.ViewFileCertificates),
		typeof(Pages.Home),
		typeof(Pages.CreatePolicy),
		typeof(Pages.MDEAHPolicyCreation),
		typeof(Pages.MDEAdvancedHuntingQueriesForMDEAHPolicyCreationPage),
		typeof(Pages.IntuneDeploymentDetails),
		typeof(Pages.EventLogsPolicyCreation),
		typeof(Pages.CreateDenyPolicy),
		typeof(Pages.CreateDenyPolicyFilesAndFoldersScanResults),
		typeof(Pages.CreateSupplementalPolicy),
		typeof(Pages.CreateSupplementalPolicyFilesAndFoldersScanResults),
		typeof(Pages.StrictKernelPolicyScanResults),
		typeof(Pages.Simulation),
		typeof(Pages.GetSecurePolicySettings),
		typeof(Pages.SystemInformation),
		typeof(Pages.Analysis.EventLogs),
		typeof(Pages.Analysis.MDEAdvancedHunting),
		typeof(Pages.SettingsBackupRestore)
		];

	internal void RebuildBreadcrumbMappings()
	{
		breadCrumbMappingsV2.Clear();

		breadCrumbMappingsV2[typeof(Pages.CreatePolicy)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreatePolicyNavItem/Content")],
			pages: [typeof(Pages.CreatePolicy)]
		);

		breadCrumbMappingsV2[typeof(Pages.GetCIHashes)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("GetCodeIntegrityHashesNavItem/Content")],
			pages: [typeof(Pages.GetCIHashes)]
		);

		breadCrumbMappingsV2[typeof(Pages.GitHubDocumentation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("GitHubDocsNavItem/Content")],
			pages: [typeof(Pages.GitHubDocumentation)]
		);

		breadCrumbMappingsV2[typeof(Pages.MicrosoftDocumentation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MSFTDocsNavItem/Content")],
			pages: [typeof(Pages.MicrosoftDocumentation)]
		);

		breadCrumbMappingsV2[typeof(Pages.GetSecurePolicySettings)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("GetSecurePolicySettingsNavItem/Content")],
			pages: [typeof(Pages.GetSecurePolicySettings)]
		);

		breadCrumbMappingsV2[typeof(Pages.Settings)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SettingsNavItemContent"), Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header")],
			pages: [typeof(Pages.Settings), typeof(AppControlManager.Pages.SettingsBackupRestore)]
		);

		breadCrumbMappingsV2[typeof(Pages.SystemInformation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SystemInformationNavItem/Content")],
			pages: [typeof(Pages.SystemInformation)]
		);

		breadCrumbMappingsV2[typeof(Pages.ConfigurePolicyRuleOptions)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ConfigurePolicyRuleOptionsNavItem/Content")],
			pages: [typeof(Pages.ConfigurePolicyRuleOptions)]
		);

		breadCrumbMappingsV2[typeof(Pages.Logs)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("LogsNavItem/Content")],
			pages: [typeof(Pages.Logs)]
		);

		breadCrumbMappingsV2[typeof(Pages.Simulation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SimulationNavItem/Content")],
			pages: [typeof(Pages.Simulation)]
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

		breadCrumbMappingsV2[typeof(Pages.DeploymentPage)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DeploymentNavItem/Content"), Atlas.GetStr("IntuneDeploymentDetailsNavItemContent")],
			pages: [typeof(Pages.DeploymentPage), typeof(Pages.IntuneDeploymentDetails)]
		);

		breadCrumbMappingsV2[typeof(Pages.IntuneDeploymentDetails)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("DeploymentNavItem/Content"), Atlas.GetStr("IntuneDeploymentDetailsNavItemContent")],
			pages: [typeof(Pages.DeploymentPage), typeof(Pages.IntuneDeploymentDetails)]
		);

		breadCrumbMappingsV2[typeof(Pages.EventLogsPolicyCreation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreatePolicyFromEventLogsNavItem/Content"), Atlas.GetStr("EventLogsAnalysisNavItemContent")],
			pages: [typeof(Pages.EventLogsPolicyCreation), typeof(Pages.Analysis.EventLogs)]
		);

		breadCrumbMappingsV2[typeof(Pages.MDEAHPolicyCreation)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreatePolicyFromMDEAHNavItem/Content"), Atlas.GetStr("MDEAdvancedHuntingAnalysisNavItemContent")],
			pages: [typeof(Pages.MDEAHPolicyCreation), typeof(Pages.Analysis.MDEAdvancedHunting)]
		);

		breadCrumbMappingsV2[typeof(Pages.AllowNewApps)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("AllowNewAppsNavItem/Content")],
			pages: [typeof(Pages.AllowNewApps)]
		);

		breadCrumbMappingsV2[typeof(Pages.BuildNewCertificate)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("BuildNewCertificateNavItem/Content")],
			pages: [typeof(Pages.BuildNewCertificate)]
		);

		breadCrumbMappingsV2[typeof(Pages.MergePolicies)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("MergePoliciesNavItem/Content")],
			pages: [typeof(Pages.MergePolicies)]
		);

		breadCrumbMappingsV2[typeof(Pages.ComparePolicies)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ComparePoliciesNavItem/Content")],
			pages: [typeof(Pages.ComparePolicies)]
		);

		breadCrumbMappingsV2[typeof(Pages.CreateSupplementalPolicy)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreateSupplementalPolicyNavItem/Content"), Atlas.GetStr("ScanResults")],
			pages: [typeof(Pages.CreateSupplementalPolicy), typeof(Pages.CreateSupplementalPolicyFilesAndFoldersScanResults)]
		);

		breadCrumbMappingsV2[typeof(Pages.CreateSupplementalPolicyFilesAndFoldersScanResults)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreateSupplementalPolicyNavItem/Content"), Atlas.GetStr("ScanResults")],
			pages: [typeof(Pages.CreateSupplementalPolicy), typeof(Pages.CreateSupplementalPolicyFilesAndFoldersScanResults)]
		);

		breadCrumbMappingsV2[typeof(Pages.StrictKernelPolicyScanResults)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreateSupplementalPolicyNavItem/Content"), Atlas.GetStr("ScanResults")],
			pages: [typeof(Pages.CreateSupplementalPolicy), typeof(Pages.StrictKernelPolicyScanResults)]
		);

		breadCrumbMappingsV2[typeof(Pages.CreateDenyPolicy)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreateDenyPolicyNavItem/Content"), Atlas.GetStr("ScanResults")],
			pages: [typeof(Pages.CreateDenyPolicy), typeof(Pages.CreateDenyPolicyFilesAndFoldersScanResults)]
		);

		breadCrumbMappingsV2[typeof(Pages.CreateDenyPolicyFilesAndFoldersScanResults)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreateDenyPolicyNavItem/Content"), Atlas.GetStr("ScanResults")],
			pages: [typeof(Pages.CreateDenyPolicy), typeof(Pages.CreateDenyPolicyFilesAndFoldersScanResults)]
		);

		breadCrumbMappingsV2[typeof(Pages.ValidatePolicy)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ValidatePoliciesNavItem/Content")],
			pages: [typeof(Pages.ValidatePolicy)]
		);

		breadCrumbMappingsV2[typeof(Pages.ViewFileCertificates)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("ViewFileCertificatesNavItem/Content")],
			pages: [typeof(Pages.ViewFileCertificates)]
		);

		breadCrumbMappingsV2[typeof(Pages.PolicyEditor)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("PolicyEditorNavItem/Content")],
			pages: [typeof(Pages.PolicyEditor)]
		);

		breadCrumbMappingsV2[typeof(Pages.Home)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("HomeNavItem/Content")],
			pages: [typeof(Pages.Home)]
		);

		breadCrumbMappingsV2[typeof(Pages.FirewallSentinel)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("FirewallSentinelNavItem/Content")],
			pages: [typeof(Pages.FirewallSentinel)]
		);

		breadCrumbMappingsV2[typeof(Pages.Analysis.EventLogs)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreatePolicyFromEventLogsNavItem/Content"), Atlas.GetStr("EventLogsAnalysisNavItemContent")],
			pages: [typeof(Pages.EventLogsPolicyCreation), typeof(Pages.Analysis.EventLogs)]
		);

		breadCrumbMappingsV2[typeof(Pages.Analysis.MDEAdvancedHunting)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("CreatePolicyFromMDEAHNavItem/Content"), Atlas.GetStr("MDEAdvancedHuntingAnalysisNavItemContent")],
			pages: [typeof(Pages.MDEAHPolicyCreation), typeof(Pages.Analysis.MDEAdvancedHunting)]
		);

		breadCrumbMappingsV2[typeof(Pages.SettingsBackupRestore)] = new PageTitleMap
		(
			titles: [Atlas.GetStr("SettingsNavItemContent"), Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header")],
			pages: [typeof(Pages.Settings), typeof(Pages.SettingsBackupRestore)]
		);
	}

	// This collection is bound to the BreadCrumbBar's ItemsSource in the XAML
	// initially adding the default page that loads when the app is loaded to the collection
	internal readonly ObservableCollection<Crumb> Breadcrumbs = [new Crumb(Atlas.GetStr("HomeNavItem/Content"), typeof(Pages.Home))];

	/// <summary>
	/// Dictionary of all the main pages in the app, used for the main navigation.
	/// Keys are the Navigation Item tags (non-localized) and values are the page types.
	/// </summary>
	internal readonly FrozenDictionary<string, Type> NavigationPageToItemContentMap = new Dictionary<string, Type>(StringComparer.OrdinalIgnoreCase)
	{
		{ "CreatePolicy", typeof(Pages.CreatePolicy) },
		{ "GetCodeIntegrityHashes", typeof(Pages.GetCIHashes) },
		{ "GitHubDocs", typeof(Pages.GitHubDocumentation) },
		{ "MSFTDocs", typeof(Pages.MicrosoftDocumentation) },
		{ "GetSecurePolicySettings", typeof(Pages.GetSecurePolicySettings) },
		{ "Settings", typeof(Pages.Settings) },
		{ "SystemInformation", typeof(Pages.SystemInformation) },
		{ "ConfigurePolicyRuleOptions", typeof(Pages.ConfigurePolicyRuleOptions) },
		{ "Logs", typeof(Pages.Logs) },
		{ "Simulation", typeof(Pages.Simulation) },
		{ "Deployment", typeof(Pages.DeploymentPage) },
		{ "CreatePolicyFromEventLogs", typeof(Pages.EventLogsPolicyCreation) },
		{ "CreatePolicyFromMDEAH", typeof(Pages.MDEAHPolicyCreation) },
		{ "AllowNewApps", typeof(Pages.AllowNewApps) },
		{ "BuildNewCertificate", typeof(Pages.BuildNewCertificate) },
		{ "CreateSupplementalPolicy", typeof(Pages.CreateSupplementalPolicy) },
		{ "MergePolicies", typeof(Pages.MergePolicies) },
		{ "ComparePolicies", typeof(Pages.ComparePolicies) },
		{ "CreateDenyPolicy", typeof(Pages.CreateDenyPolicy) },
		{ "ValidatePolicies", typeof(Pages.ValidatePolicy) },
		{ "ViewFileCertificates", typeof(Pages.ViewFileCertificates) },
		{ "PolicyEditor", typeof(Pages.PolicyEditor) },
		{ "Update", typeof(Pages.UpdatePage) },
		{ "Home", typeof(Pages.Home) },
		{ "FirewallSentinel", typeof(Pages.FirewallSentinel) }
	}.ToFrozenDictionary<string, Type>(StringComparer.OrdinalIgnoreCase);

	/// <summary>
	/// Dictionary of all the pages in the app, used for the search bar.
	/// Keys are page header contents which are localized and values are page types.
	/// </summary>
	internal readonly Dictionary<string, Type> NavigationPageToItemContentMapForSearch = [];

	internal void RebuildNavigationPageToItemContentMapForSearch()
	{
		NavigationPageToItemContentMapForSearch.Clear();

		NavigationPageToItemContentMapForSearch[Atlas.GetStr("CreatePolicyNavItem/Content")] = typeof(Pages.CreatePolicy);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("CreateSupplementalPolicyNavItem/Content")] = typeof(Pages.CreateSupplementalPolicy);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ScanResults")] = typeof(Pages.CreateSupplementalPolicyFilesAndFoldersScanResults);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ScanResults")] = typeof(Pages.StrictKernelPolicyScanResults);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("CreateDenyPolicyNavItem/Content")] = typeof(Pages.CreateDenyPolicy);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ScanResults")] = typeof(Pages.CreateDenyPolicyFilesAndFoldersScanResults);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("BuildNewCertificateNavItem/Content")] = typeof(Pages.BuildNewCertificate);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ViewFileCertificatesNavItem/Content")] = typeof(Pages.ViewFileCertificates);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("CreatePolicyFromEventLogsNavItem/Content")] = typeof(Pages.EventLogsPolicyCreation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("CreatePolicyFromMDEAHNavItem/Content")] = typeof(Pages.MDEAHPolicyCreation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("AllowNewAppsNavItem/Content")] = typeof(Pages.AllowNewApps);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("GetCodeIntegrityHashesNavItem/Content")] = typeof(Pages.GetCIHashes);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("GitHubDocsNavItem/Content")] = typeof(Pages.GitHubDocumentation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("MSFTDocsNavItem/Content")] = typeof(Pages.MicrosoftDocumentation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("GetSecurePolicySettingsNavItem/Content")] = typeof(Pages.GetSecurePolicySettings);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("SettingsNavItemContent")] = typeof(Pages.Settings);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("SystemInformationNavItem/Content")] = typeof(Pages.SystemInformation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ConfigurePolicyRuleOptionsNavItem/Content")] = typeof(Pages.ConfigurePolicyRuleOptions);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("LogsNavItem/Content")] = typeof(Pages.Logs);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("SimulationNavItem/Content")] = typeof(Pages.Simulation);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("DeploymentNavItem/Content")] = typeof(Pages.DeploymentPage);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("MergePoliciesNavItem/Content")] = typeof(Pages.MergePolicies);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ComparePoliciesNavItem/Content")] = typeof(Pages.ComparePolicies);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("ValidatePoliciesNavItem/Content")] = typeof(Pages.ValidatePolicy);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("PolicyEditorNavItem/Content")] = typeof(Pages.PolicyEditor);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("UpdateNavItem/Content")] = typeof(Pages.UpdatePage);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("UpdatePageCustomMSIXPath")] = typeof(Pages.UpdatePageCustomMSIXPath);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("HomeNavItem/Content")] = typeof(Pages.Home);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("FirewallSentinelNavItem/Content")] = typeof(Pages.FirewallSentinel);
		NavigationPageToItemContentMapForSearch[Atlas.GetStr("SettingsBackupRestoreSettingsCard/Header")] = typeof(AppControlManager.Pages.SettingsBackupRestore);
	}

	/// <summary>
	/// Constructor initializes the ViewModel and subscribes to various events, sets initial values of some variables.
	/// </summary>
	internal MainWindowVM()
	{
		RebuildBreadcrumbMappings();
		RebuildNavigationPageToItemContentMapForSearch();

		// Subscribe to the collection changed event to update visibility and maintain the filtered list
		SidebarPoliciesLibrary.CollectionChanged += (s, e) =>
		{
			UpdateSidebarVisibilities();
			PerformSidebarSearch();
		};

		// Initial visibility update
		UpdateSidebarVisibilities();

		// Subscribe to the UpdateAvailable event to handle updates to the InfoBadge visibility
		AppUpdate.UpdateAvailable += OnUpdateAvailable!;

		// Subscribe to encryption setting changes
		Atlas.Settings.EncryptPoliciesLibraryChanged += (s, e) => OnEncryptPoliciesLibraryChanged(e);

		// If the App is installed from the Microsoft Store source
		// Then make the update page available for non-elevated usage.
		if (Atlas.PackageSource is 1)
			UnelevatedPages.Add(typeof(Pages.UpdatePage));

		// Fire and forget since this runs at startup and we can't let it slow us down
		_ = InitialPoliciesLibrarySetup();
	}

	/// <summary>
	/// Parses a given hex color code into a Windows.UI.Color object.
	/// </summary>
	internal static Windows.UI.Color ParseColor(string hex)
	{
		if (string.IsNullOrEmpty(hex)) return Colors.Transparent;

		hex = hex.TrimStart('#');
		byte a = 255;
		int offset = 0;

		try
		{
			if (hex.Length == 8)
			{
				a = Convert.ToByte(hex[..2], 16);
				offset = 2;
			}
			byte r = Convert.ToByte(hex.Substring(offset, 2), 16);
			byte g = Convert.ToByte(hex.Substring(offset + 2, 2), 16);
			byte b = Convert.ToByte(hex.Substring(offset + 4, 2), 16);
			return Windows.UI.Color.FromArgb(a, r, g, b);
		}
		catch
		{
			return Colors.Transparent;
		}
	}

	// Commands that need to run during app startup and when the location of the Policies Library cache changes.
	internal async Task InitialPoliciesLibrarySetup()
	{
		// If Persistent library is enabled, populate the policies library on the Sidebar with the local cache content
		if (Atlas.Settings.PersistentPoliciesLibrary)
		{
			await Task.Run(async () =>
			{
				await PoliciesLibraryCacheLock.WaitAsync();
				try
				{
					await Atlas.AppDispatcher.EnqueueAsync(() =>
					{
						// Make sure the sidebar library is cleared first
						SidebarPoliciesLibrary.Clear();
					});

					// Load the color cache before iterating files
					Dictionary<Guid, string> colorCache = [];
					string colorCachePath = Path.Join(GetSidebarPoliciesLibraryCacheLocation(), "PolicyColors.json");
					if (File.Exists(colorCachePath))
					{
						try
						{
							string json = await File.ReadAllTextAsync(colorCachePath);
							colorCache = JsonSerializer.Deserialize(json, PolicyColorsJsonContext.Default.DictionaryGuidString) ?? [];
						}
						catch { }
					}

					// Get all of the files in the cache first
					IEnumerable<string> currentFiles = Directory.EnumerateFiles(GetSidebarPoliciesLibraryCacheLocation());

					foreach (string file in currentFiles)
					{
						// Ignore the cache configuration files
						if (file.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;

						try
						{
							string uniqueID = Path.GetFileNameWithoutExtension(file);

							byte[] fileBytes = await File.ReadAllBytesAsync(file);
							// Non-null when the file on disk was encrypted and was decrypted successfully, null when the file is plain text.
							byte[]? decryptedBytes;
							byte[] plainContentForParsing;

							// Try to decrypt the file content to check its state
							try
							{
								decryptedBytes = ProtectedData.Unprotect(fileBytes, PoliciesLibraryEntropyBytes, Atlas.Settings.EncryptionScopePoliciesLibrary ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine);
							}
							catch (CryptographicException)
							{
								decryptedBytes = null;
							}

							// Ensure the file on disk matches the 'shouldEncrypt' setting.

							// Setting: Encrypt
							if (Atlas.Settings.EncryptPoliciesLibrary)
							{
								if (decryptedBytes is not null)
								{
									// Setting: Encrypt
									// File: Encrypted.
									// We use decrypted bytes for parsing.
									plainContentForParsing = decryptedBytes;
								}
								else
								{
									// Setting: Encrypt
									// File: Plain.
									// We must encrypt the file on disk.
									// The current file is plain text, so 'fileBytes' is the policy content.
									try
									{
										byte[] encrypted = ProtectedData.Protect(fileBytes, PoliciesLibraryEntropyBytes, Atlas.Settings.EncryptionScopePoliciesLibrary ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine);
										if (File.Exists(file))
											File.Delete(file);
										await File.WriteAllBytesAsync(file, encrypted);
									}
									catch (Exception ex)
									{
										MainInfoBar.WriteError(ex, $"Failed to enforce encryption on startup for {file}");
									}

									// We use original file bytes for parsing since they were plain text.
									plainContentForParsing = fileBytes;
								}
							}
							else
							{
								// Setting: Decrypt (Plain)
								if (decryptedBytes is not null)
								{
									// Setting: Plain
									// File: Encrypted.
									// We must decrypt the file on disk.
									try
									{
										if (File.Exists(file))
											File.Delete(file);
										await File.WriteAllBytesAsync(file, decryptedBytes);
									}
									catch (Exception ex)
									{
										MainInfoBar.WriteError(ex, $"Failed to enforce decryption on startup for {file}");
									}

									// Use decrypted bytes for parsing.
									plainContentForParsing = decryptedBytes;
								}
								else
								{
									// Setting: Plain
									// File: Plain.
									// Load directly.
									plainContentForParsing = fileBytes;
								}
							}

							// Create XML doc from the file's bytes
							XmlDocument xmlDocument = new();
							using MemoryStream stream = new(plainContentForParsing);
							xmlDocument.Load(stream);

							PolicyFileRepresent policyToAdd = new(Management.Initialize(null, xmlDocument))
							{
								UniqueObjID = Guid.Parse(uniqueID),
								FileSize = ViewModels.HomeVM.FormatDataSize(fileBytes.Length)
							};

							await Atlas.AppDispatcher.EnqueueAsync(() =>
							{
								// Ensure Brushes are instantiated only on the UI thread
								if (colorCache.TryGetValue(policyToAdd.UniqueObjID, out string? colorName) && !string.IsNullOrEmpty(colorName))
								{
									Windows.UI.Color parsedColor = ParseColor(colorName);

									if (parsedColor != Colors.Transparent)
									{
										policyToAdd.TagColorBrush = new SolidColorBrush(parsedColor);
									}
								}

								SidebarPoliciesLibrary.Add(policyToAdd);
							});
						}
						catch (Exception ex)
						{
							MainInfoBar.WriteError(ex);
						}
					}
				}
				catch (Exception ex)
				{
					MainInfoBar.WriteError(ex);
				}
				finally
				{
					_ = PoliciesLibraryCacheLock.Release();
				}
			});
		}
	}

	/// <summary>
	/// Persists the selected color tag for a specific policy to the library cache directory.
	/// </summary>
	internal async Task UpdatePolicyColorAsync(Guid policyId, string colorName)
	{
		await PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			string cachePath = Path.Join(GetSidebarPoliciesLibraryCacheLocation(), "PolicyColors.json");
			Dictionary<Guid, string> colorCache = [];

			if (File.Exists(cachePath))
			{
				try
				{
					string json = await File.ReadAllTextAsync(cachePath);
					colorCache = JsonSerializer.Deserialize(json, PolicyColorsJsonContext.Default.DictionaryGuidString) ?? [];
				}
				catch { }
			}

			if (string.Equals(colorName, "Transparent", StringComparison.OrdinalIgnoreCase))
			{
				_ = colorCache.Remove(policyId);
			}
			else
			{
				colorCache[policyId] = colorName;
			}

			string newJson = JsonSerializer.Serialize(colorCache, PolicyColorsJsonContext.Default.DictionaryGuidString);
			await File.WriteAllTextAsync(cachePath, newJson);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			_ = PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// The default Local cache of the Sidebar's policies library where policies are kept for persistence.
	/// </summary>
	private static readonly string DefaultSidebarPoliciesLibraryCache = Directory.CreateDirectory(Path.Join(Microsoft.Windows.Storage.ApplicationData.GetDefault().LocalCachePath, "PoliciesLibraryCache")).FullName;

	// Returns the Policies Library Cache directory to be used at runtime.
	// Will return the default path as fallback if any problem happens.
	internal string GetSidebarPoliciesLibraryCacheLocation()
	{
		try
		{
			if (!string.IsNullOrEmpty(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation))
			{
				DirectoryInfo customDirPath = Directory.CreateDirectory(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation);

				return customDirPath.FullName;
			}
		}
		catch (Exception ex)
		{
			// If an error occurred, we want to print it on the Sidebar's infobar and continue using our own guaranteed path.
			MainInfoBar.WriteError(ex);
		}

		return DefaultSidebarPoliciesLibraryCache;
	}

	// Moves the cache directory from the default location to the user-defined location.
	internal async Task SetSidebarPoliciesLibraryCacheLocationToCustom()
	{
		try
		{
			await PoliciesLibraryCacheLock.WaitAsync();
			await Task.Run(static () =>
			{
				// We can only proceed if there is a user-defined location in the first place.
				if (!string.IsNullOrEmpty(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation))
				{
					DirectoryInfo customDirPath = Directory.CreateDirectory(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation);

					// Enumerate all files in the default cache directory
					IEnumerable<string> files = Directory.EnumerateFiles(DefaultSidebarPoliciesLibraryCache);
					foreach (string file in files)
					{
						string fileName = Path.GetFileName(file);
						string pathToCopyTo = Path.Join(customDirPath.FullName, fileName);
						File.Move(file, pathToCopyTo, true);
					}
				}
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			_ = PoliciesLibraryCacheLock.Release();
		}
	}

	// Moves the cache directory from the custom user-defined location to the default location.
	internal async Task SetSidebarPoliciesLibraryCacheLocationToDefault()
	{
		try
		{
			await PoliciesLibraryCacheLock.WaitAsync();
			await Task.Run(static () =>
			{
				// The user-defined directory must exist so we can move files from it. We shouldn't try to create the directory.
				if (!string.IsNullOrEmpty(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation) && Directory.Exists(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation))
				{
					// Enumerate all files in the custom user-defined cache directory
					IEnumerable<string> files = Directory.EnumerateFiles(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation);
					foreach (string file in files)
					{
						string fileName = Path.GetFileName(file);
						string pathToCopyTo = Path.Join(DefaultSidebarPoliciesLibraryCache, fileName);
						File.Move(file, pathToCopyTo, true);
					}
				}
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			_ = PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// Visibility for the ItemsRepeater in the sidebar
	/// </summary>
	internal Visibility SidebarRepeaterVisibility { get; set => SP(ref field, value); } = Visibility.Collapsed;

	/// <summary>
	/// Visibility for the Shimmer effect in the sidebar
	/// </summary>
	internal Visibility SidebarShimmerVisibility { get; set => SP(ref field, value); } = Visibility.Visible;

	/// <summary>
	/// Updates the visibility of the sidebar elements based on the number of items in the library.
	/// </summary>
	private void UpdateSidebarVisibilities()
	{
		if (SidebarPoliciesLibrary.Count > 0)
		{
			SidebarRepeaterVisibility = Visibility.Visible;
			SidebarShimmerVisibility = Visibility.Collapsed;
		}
		else
		{
			SidebarRepeaterVisibility = Visibility.Collapsed;
			SidebarShimmerVisibility = Visibility.Visible;
		}
	}

	#region UI-Bound Properties

	/// <summary>
	/// Icon for the Create Policy navigation item.
	/// </summary>
	internal IconElement? CreatePolicyIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Create Supplemental Policy navigation item.
	/// </summary>
	internal IconElement? CreateSupplementalPolicyIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Create Deny Policy navigation item.
	/// </summary>
	internal IconElement? CreateDenyPolicyIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Build New Certificate navigation item.
	/// </summary>
	internal IconElement? BuildNewCertificateIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the View File Certificates navigation item.
	/// </summary>
	internal IconElement? ViewFileCertificatesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Create Policy from Event Logs navigation item.
	/// </summary>
	internal IconElement? CreatePolicyFromEventLogsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the MDE Advanced Hunting navigation item.
	/// </summary>
	internal IconElement? CreatePolicyFromMDEAHIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Allow New Apps navigation item.
	/// </summary>
	internal IconElement? AllowNewAppsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Policy Editor navigation item.
	/// </summary>
	internal IconElement? PolicyEditorIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Simulation navigation item.
	/// </summary>
	internal IconElement? SimulationIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the System Information navigation item.
	/// </summary>
	internal IconElement? SystemInformationIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Get Code Integrity Hashes navigation item.
	/// </summary>
	internal IconElement? GetCodeIntegrityHashesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Get Secure Policy Settings navigation item.
	/// </summary>
	internal IconElement? GetSecurePolicySettingsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Configure Policy Rule Options navigation item.
	/// </summary>
	internal IconElement? ConfigurePolicyRuleOptionsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Merge Policies navigation item.
	/// </summary>
	internal IconElement? MergePoliciesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Compare Policies navigation item.
	/// </summary>
	internal IconElement? ComparePoliciesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Deployment navigation item.
	/// </summary>
	internal IconElement? DeploymentIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Validate Policies navigation item.
	/// </summary>
	internal IconElement? ValidatePoliciesIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the GitHub Documentation navigation item.
	/// </summary>
	internal IconElement? GitHubDocsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Microsoft Documentation navigation item.
	/// </summary>
	internal IconElement? MSFTDocsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Logs navigation item.
	/// </summary>
	internal IconElement? LogsIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Update navigation item in the footer.
	/// </summary>
	internal IconElement? UpdateIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Home navigation item.
	/// </summary>
	internal IconElement? HomeIcon { get; set => SP(ref field, value); }

	/// <summary>
	/// Icon for the Firewall Sentinel navigation item.
	/// </summary>
	internal IconElement? FirewallSentinelIcon { get; set => SP(ref field, value); }

	#endregion

	/// <summary>
	/// Additional Entropy used for data encryption/decryption of the Policies Library files.
	/// Must always remain the same.
	/// </summary>
	private static readonly byte[] PoliciesLibraryEntropyBytes = Encoding.UTF8.GetBytes("HotCakeX");

	/// <summary>
	/// The only method used to add new policies to the Sidebar's Policies Library.
	/// </summary>
	internal async Task AssignToSidebar(SiPolicy.PolicyFileRepresent policy)
	{
		await PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			await Atlas.AppDispatcher.EnqueueAsync(() =>
			{
				SidebarPoliciesLibrary.Add(policy);
			});

			// If the library should be persistent
			if (Atlas.Settings.PersistentPoliciesLibrary)
			{
				await Task.Run(() =>
				{
					string filePath = Path.Join(GetSidebarPoliciesLibraryCacheLocation(), $"{policy.UniqueObjID}.xml");

					XmlDocument xmlObj = CustomSerialization.CreateXmlFromSiPolicy(policy.PolicyObj);

					using MemoryStream memoryStream = new();

					XmlWriterSettings settings = new()
					{
						Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
						Indent = true
					};

					using (XmlWriter xmlWriter = XmlWriter.Create(memoryStream, settings))
					{
						xmlObj.Save(xmlWriter);
					}

					if (Atlas.Settings.EncryptPoliciesLibrary)
					{
						try
						{
							byte[] enc = ProtectedData.Protect(memoryStream.ToArray(), PoliciesLibraryEntropyBytes, Atlas.Settings.EncryptionScopePoliciesLibrary ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine);
							if (File.Exists(filePath))
								File.Delete(filePath);
							File.WriteAllBytes(filePath, enc);

							policy.FileSize = ViewModels.HomeVM.FormatDataSize(enc.Length);
						}
						catch (Exception ex)
						{
							MainInfoBar.WriteError(ex, $"Error encrypting policy {policy.UniqueObjID}");
						}
					}
					else
					{
						byte[] bites = memoryStream.ToArray();

						if (File.Exists(filePath))
							File.Delete(filePath);
						File.WriteAllBytes(filePath, bites);

						policy.FileSize = ViewModels.HomeVM.FormatDataSize(bites.Length);
					}
				});
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			_ = PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// Handles the change event for the EncryptPoliciesLibrary setting.
	/// Converts existing cache files between encrypted and plain text formats.
	/// </summary>
	private async void OnEncryptPoliciesLibraryChanged(bool shouldEncrypt)
	{
		await PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			await Task.Run(() =>
			{
				// Enumerate all files in the cache directory
				IEnumerable<string> files = Directory.EnumerateFiles(GetSidebarPoliciesLibraryCacheLocation());
				foreach (string file in files)
				{
					if (file.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;

					try
					{
						byte[] currentBytes = File.ReadAllBytes(file);
						byte[] plainBytes;
						bool isEncrypted = false;

						// Determine if the file is currently encrypted by attempting to decrypt it
						try
						{
							plainBytes = ProtectedData.Unprotect(currentBytes, PoliciesLibraryEntropyBytes, Atlas.Settings.EncryptionScopePoliciesLibrary ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine);
							isEncrypted = true;
						}
						catch (CryptographicException)
						{
							// If decryption fails, assume the file is plain text
							plainBytes = currentBytes;
							isEncrypted = false;
						}

						// Encrypt if requested and currently plain text
						if (shouldEncrypt && !isEncrypted)
						{
							byte[] encrypted = ProtectedData.Protect(plainBytes, PoliciesLibraryEntropyBytes, Atlas.Settings.EncryptionScopePoliciesLibrary ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine);
							if (File.Exists(file))
								File.Delete(file);
							File.WriteAllBytes(file, encrypted);
						}
						// Decrypt if requested (toggle off) and currently encrypted
						else if (!shouldEncrypt && isEncrypted)
						{
							if (File.Exists(file))
								File.Delete(file);
							File.WriteAllBytes(file, plainBytes);
						}
					}
					catch (Exception ex)
					{
						MainInfoBar.WriteError(ex, $"Error processing file {file} during encryption toggle.");
					}
				}
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex, "Error enumerating files during encryption toggle.");
		}
		finally
		{
			_ = PoliciesLibraryCacheLock.Release();
		}
	}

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
					CreatePolicyIcon = new AnimatedIcon
					{
						Margin = new Thickness(-10, -35, -35, -35),
						Source = new Blueprint()
					};

					SystemInformationIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new View()
					};

					ConfigurePolicyRuleOptionsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Configure()
					};

					SimulationIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Simulation()
					};

					AllowNewAppsIcon = currentTheme == ElementTheme.Dark
						? new AnimatedIcon
						{
							Margin = new Thickness(0, -6, -6, -6),
							Source = new StarYellow()
						}
						: new AnimatedIcon
						{
							Margin = new Thickness(0, -6, -6, -6),
							Source = new StarBlack()
						};

					CreatePolicyFromEventLogsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Scan()
					};

					CreatePolicyFromMDEAHIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new MDE()
					};

					GetCodeIntegrityHashesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Hash()
					};

					GetSecurePolicySettingsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Shield()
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

					MSFTDocsIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -9, -9, -9),
						Source = new Document()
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

					BuildNewCertificateIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Certificate()
					};

					DeploymentIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -8, -8, -8),
						Source = new Deployment()
					};

					CreateSupplementalPolicyIcon = new AnimatedIcon
					{
						Margin = new Thickness(-5, -28, -28, -28),
						Source = new SupplementalPolicy()
					};

					MergePoliciesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -9, -9, -9),
						Source = new Merge()
					};

					ComparePoliciesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -6, -6, -6),
						Source = new Scales()
					};

					CreateDenyPolicyIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -9, -9, -9),
						Source = new AnimatedVisuals.Deny()
					};

					ValidatePoliciesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -9, -9, -9),
						Source = new Validate()
					};

					ViewFileCertificatesIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -9, -9, -9),
						Source = new ViewAllCertificates()
					};

					PolicyEditorIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -11, -11, -11),
						Source = new Honeymoon()
					};

					HomeIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -7, -7, -7),
						Source = new Home()
					};

					FirewallSentinelIcon = new AnimatedIcon
					{
						Margin = new Thickness(0, -12, -12, -12),
						Source = new AnimatedVisuals.Launch()
					};

					break;
				}
			case "Windows Accent":
				{
					// Retrieve the accent brush from the current resources.
					Brush accentBrush = (Brush)Application.Current.Resources["SystemControlHighlightAccentBrush"];

					CreatePolicyIcon = new FontIcon
					{
						Glyph = "\uE83D",
						Foreground = accentBrush
					};

					SystemInformationIcon = new FontIcon
					{
						Glyph = "\uE7C1",
						Foreground = accentBrush
					};

					ConfigurePolicyRuleOptionsIcon = new FontIcon
					{
						Glyph = "\uEEA3",
						Foreground = accentBrush
					};

					SimulationIcon = new FontIcon
					{
						Glyph = "\uE835",
						Foreground = accentBrush
					};

					AllowNewAppsIcon = new FontIcon
					{
						Glyph = "\uED35",
						Foreground = accentBrush
					};

					CreatePolicyFromEventLogsIcon = new FontIcon
					{
						Glyph = "\uEA18",
						Foreground = accentBrush
					};

					CreatePolicyFromMDEAHIcon = new FontIcon
					{
						Glyph = "\uEB44",
						Foreground = accentBrush
					};

					GetCodeIntegrityHashesIcon = new FontIcon
					{
						Glyph = "\uE950",
						Foreground = accentBrush
					};

					GetSecurePolicySettingsIcon = new FontIcon
					{
						Glyph = "\uF404",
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

					MSFTDocsIcon = new FontIcon
					{
						Glyph = "\uE8A5",
						Foreground = accentBrush
					};

					UpdateIcon = new FontIcon
					{
						Glyph = "\uEB52",
						Foreground = accentBrush
					};

					BuildNewCertificateIcon = new FontIcon
					{
						Glyph = "\uEB95",
						Foreground = accentBrush
					};

					DeploymentIcon = new FontIcon
					{
						Glyph = "\uF32A",
						Foreground = accentBrush
					};

					CreateSupplementalPolicyIcon = new FontIcon
					{
						Glyph = "\uE8F9",
						Foreground = accentBrush
					};

					MergePoliciesIcon = new FontIcon
					{
						Glyph = "\uEE49",
						Foreground = accentBrush
					};

					ComparePoliciesIcon = new FontIcon
					{
						Glyph = "\uE8AB",
						Foreground = accentBrush
					};

					CreateDenyPolicyIcon = new FontIcon
					{
						Glyph = "\uE8D0",
						Foreground = accentBrush
					};

					ValidatePoliciesIcon = new FontIcon
					{
						Glyph = "\uED5E",
						Foreground = accentBrush
					};

					ViewFileCertificatesIcon = new FontIcon
					{
						Glyph = "\uEBD2",
						Foreground = accentBrush
					};

					PolicyEditorIcon = new FontIcon
					{
						Glyph = "\uE70F",
						Foreground = accentBrush
					};

					HomeIcon = new FontIcon
					{
						Glyph = "\uE80F",
						Foreground = accentBrush
					};

					FirewallSentinelIcon = new FontIcon
					{
						Glyph = "\uECAD",
						Foreground = accentBrush
					};

					break;
				}
			case "Monochromatic":
			default:
				{
					CreatePolicyIcon = new FontIcon { Glyph = "\uE83D" };
					SystemInformationIcon = new FontIcon { Glyph = "\uE7C1" };
					ConfigurePolicyRuleOptionsIcon = new FontIcon { Glyph = "\uEEA3" };
					SimulationIcon = new FontIcon { Glyph = "\uE835" };
					AllowNewAppsIcon = new FontIcon { Glyph = "\uED35" };
					CreatePolicyFromEventLogsIcon = new FontIcon { Glyph = "\uEA18" };
					CreatePolicyFromMDEAHIcon = new FontIcon { Glyph = "\uEB44" };
					GetCodeIntegrityHashesIcon = new FontIcon { Glyph = "\uE950" };
					GetSecurePolicySettingsIcon = new FontIcon { Glyph = "\uF404" };
					LogsIcon = new FontIcon { Glyph = "\uF5A0" };
					GitHubDocsIcon = new FontIcon { Glyph = "\uE8A5" };
					MSFTDocsIcon = new FontIcon { Glyph = "\uE8A5" };
					UpdateIcon = new FontIcon { Glyph = "\uEB52" };
					BuildNewCertificateIcon = new FontIcon { Glyph = "\uEB95" };
					DeploymentIcon = new FontIcon { Glyph = "\uF32A" };
					CreateSupplementalPolicyIcon = new FontIcon { Glyph = "\uE8F9" };
					MergePoliciesIcon = new FontIcon { Glyph = "\uEE49" };
					ComparePoliciesIcon = new FontIcon { Glyph = "\uE8AB" };
					CreateDenyPolicyIcon = new FontIcon { Glyph = "\uE8D0" };
					ValidatePoliciesIcon = new FontIcon { Glyph = "\uED5E" };
					ViewFileCertificatesIcon = new FontIcon { Glyph = "\uEBD2" };
					PolicyEditorIcon = new FontIcon { Glyph = "\uE70F" };
					HomeIcon = new FontIcon { Glyph = "\uE80F" };
					FirewallSentinelIcon = new FontIcon { Glyph = "\uECAD" };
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

	internal bool SidebarElementsAreEnabled
	{
		get; set
		{
			if (SP(ref field, value))
			{
				SidebarProgressRingVisibility = field ? Visibility.Collapsed : Visibility.Visible;
			}
		}
	} = true;

	internal Visibility SidebarProgressRingVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;

	/// <summary>
	/// Removes a policy's color from the JSON cache.
	/// NOTE: This must be called from within a block that already holds the PoliciesLibraryCacheLock.
	/// </summary>
	internal async Task RemoveColorFromCacheInternalAsync(Guid policyId)
	{
		string cachePath = Path.Join(GetSidebarPoliciesLibraryCacheLocation(), "PolicyColors.json");
		if (File.Exists(cachePath))
		{
			try
			{
				string json = await File.ReadAllTextAsync(cachePath);
				Dictionary<Guid, string> colorCache = JsonSerializer.Deserialize(json, PolicyColorsJsonContext.Default.DictionaryGuidString) ?? [];

				// If the policy ID existed and was removed, write the updated JSON back to the file
				if (colorCache.Remove(policyId))
				{
					string newJson = JsonSerializer.Serialize(colorCache, PolicyColorsJsonContext.Default.DictionaryGuidString);
					await File.WriteAllTextAsync(cachePath, newJson);
				}
			}
			catch (Exception ex)
			{
				MainInfoBar.WriteError(ex, "Error removing color from cache.");
			}
		}
	}

	/// <summary>
	/// The text typed in the AutoSuggestBox on the Main Window.
	/// </summary>
	internal string? UnifiedSearchBarText
	{
		get; set
		{
			if (SPT(ref field, value))
				UnifiedSearchBarSuggestionsCollection = WindowComponents.SearchPageCatalog.GetPageFromQuery(field);
		}
	}
}
