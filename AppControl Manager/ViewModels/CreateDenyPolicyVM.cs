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

using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AppControlManager.CustomUIElements;
using AppControlManager.Main;
using AppControlManager.Others;
using AppControlManager.Pages;
using AppControlManager.SiPolicy;
using AppControlManager.XMLOps;
using CommonCore.IncrementalCollection;
using CommonCore.IntelGathering;
using CommonCore.ToolKits;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.Windows.AppNotifications.Builder;
using WinRT;

namespace AppControlManager.ViewModels;

internal sealed partial class CreateDenyPolicyVM : ViewModelBase, IDisposable
{
	// Dispose the controller
	public void Dispose() => LVController.Dispose();

	internal CreateDenyPolicyVM()
	{
		FilesAndFoldersProgressRingValueProgress = new Progress<double>(p => FilesAndFoldersProgressRingValue = p);
		FilesAndFoldersScanLevelComboBoxSelectedItem = FilesAndFoldersScanLevelsSource[0];

		FilesAndFoldersCancellableButton = new(Atlas.GetStr("CreateDenyPolicyButton/Content"));

		PFNBasedCancellableButton = new(Atlas.GetStr("CreateDenyPolicyButton/Content"));

		PatternBasedFileRuleCancellableButton = new(Atlas.GetStr("CreateDenyPolicyButton/Content"));

		LVController = new(
			applyWidthCallback: (index, width) =>
			{
				switch (index)
				{
					case 0: ColumnWidth1 = new(width); break;
					case 1: ColumnWidth2 = new(width); break;
					case 2: ColumnWidth3 = new(width); break;
					case 3: ColumnWidth4 = new(width); break;
					case 4: ColumnWidth5 = new(width); break;
					case 5: ColumnWidth6 = new(width); break;
					case 6: ColumnWidth7 = new(width); break;
					case 7: ColumnWidth8 = new(width); break;
					case 8: ColumnWidth9 = new(width); break;
					case 9: ColumnWidth10 = new(width); break;
					case 10: ColumnWidth11 = new(width); break;
					case 11: ColumnWidth12 = new(width); break;
					case 12: ColumnWidth13 = new(width); break;
					case 13: ColumnWidth14 = new(width); break;
					case 14: ColumnWidth15 = new(width); break;
					case 15: ColumnWidth16 = new(width); break;
					case 16: ColumnWidth17 = new(width); break;
					case 17: ColumnWidth18 = new(width); break;
					default: break;
				}
			},
			// Current widths provider handed to controller for delta comparison & anchoring.
			getCurrentWidthsCallback: () => new double[]
			{
				ColumnWidth1.Value,  ColumnWidth2.Value,  ColumnWidth3.Value,  ColumnWidth4.Value,  ColumnWidth5.Value,
				ColumnWidth6.Value,  ColumnWidth7.Value,  ColumnWidth8.Value,  ColumnWidth9.Value,  ColumnWidth10.Value,
				ColumnWidth11.Value, ColumnWidth12.Value, ColumnWidth13.Value, ColumnWidth14.Value, ColumnWidth15.Value,
				ColumnWidth16.Value, ColumnWidth17.Value, ColumnWidth18.Value
			},
			headerResourceKeys: ListViewHelper.SupplementalAndDenyPolicyCreationHeaderResourceKeys,
			columnPropertyKeys: ListViewHelper.SupplementalAndDenyPolicyCreationPropertyKeys
		);

		// Run header-only pass once during VM construction so headers are sized before any data loads.
		LVController.InitializeHeaderOnlyColumnWidths();
	}

	#region Files and Folders scan

	internal readonly ListViewIncrementalController LVController;

	/// <summary>
	/// Whether the UI elements for Files and Folders section are enabled or disabled.
	/// </summary>
	internal bool FilesAndFoldersElementsAreEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// Whether the Settings Expander for the Files and Folders section is expanded.
	/// </summary>
	internal bool FilesAndFoldersSettingsExpanderIsExpanded { get; set => SP(ref field, value); }

	internal readonly InfoBarSettings FilesAndFoldersInfoBar = new();

	internal double FilesAndFoldersProgressRingValue { get; set => SP(ref field, value); }

	// A Progress<double> so Report() callbacks run on the UI thread
	private readonly IProgress<double> FilesAndFoldersProgressRingValueProgress;

	internal Visibility FilesAndFoldersBrowseForFilesSettingsCardVisibility { get; set => SP(ref field, value); } = Visibility.Visible;

	internal ListViewHelper.SortState SortStateFilesAndFolders { get; set; } = new();

	internal Visibility FilesAndFoldersInfoBarActionButtonVisibility { get; set => SP(ref field, value); } = Visibility.Collapsed;

	/// <summary>
	/// Selected File Paths
	/// </summary>
	internal readonly UniqueStringObservableCollection filesAndFoldersFilePaths = [];

	/// <summary>
	/// Selected Folder Paths
	/// </summary>
	internal readonly UniqueStringObservableCollection filesAndFoldersFolderPaths = [];

	/// <summary>
	/// Selected Deny policy name
	/// </summary>
	internal string? filesAndFoldersDenyPolicyName { get; set => SPT(ref field, value); }

	internal bool filesAndFoldersDeployButton { get; set => SP(ref field, value); }

	internal readonly List<ScanLevelsComboBoxType> FilesAndFoldersScanLevelsSource = ScanLevelFallbackCatalog.CreateSource(true);
	internal ScanLevelsComboBoxType FilesAndFoldersScanLevelComboBoxSelectedItem
	{
		get; set
		{
			if (SP(ref field, value))
			{
				// For Wildcard file path rules, only folder paths should be used
				FilesAndFoldersBrowseForFilesSettingsCardVisibility = field.Level is ScanLevels.WildCardFolderPath ? Visibility.Collapsed : Visibility.Visible;
			}
		}
	}

	internal double FilesAndFoldersScalabilityRadialGaugeValue
	{
		get; set
		{
			if (SP(ref field, value))
			{
				FilesAndFoldersScalabilityButtonContent = Atlas.GetStr("Scalability") + field;
			}
		}
	} = 2;

	/// <summary>
	/// The content of the button that has the RadialGauge inside it.
	/// </summary>
	internal string FilesAndFoldersScalabilityButtonContent { get; set => SP(ref field, value); } = Atlas.GetStr("Scalability") + "2";

	// Column width dependency properties
	internal GridLength ColumnWidth1 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth2 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth3 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth4 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth5 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth6 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth7 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth8 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth9 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth10 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth11 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth12 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth13 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth14 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth15 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth16 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth17 { get; set => SP(ref field, value); }
	internal GridLength ColumnWidth18 { get; set => SP(ref field, value); }

	[DynamicWindowsRuntimeCast(typeof(Button))]
	internal void FileAndFoldersHeaderColumnSortingButton_Click(object sender, RoutedEventArgs e)
	{
		try
		{
			FilesAndFoldersElementsAreEnabled = false;

			string key = (string)((Button)sender).Tag;
			LVController.SortByHeader(key, FilesAndFoldersScanResultsSearchTextBox);
		}
		finally
		{
			FilesAndFoldersElementsAreEnabled = true;
		}
	}

	/// <summary>
	/// Search box for the Files and Folders scan results.
	/// </summary>
	internal string? FilesAndFoldersScanResultsSearchTextBox
	{
		get; set
		{
			if (SPT(ref field, value))
			{
				LVController.ApplySearch(value);
			}
		}
	}

	/// <summary>
	/// Initialization details for the main Create button for the Files and Folders section
	/// </summary>
	internal readonly AnimatedCancellableButtonInitializer FilesAndFoldersCancellableButton;

	/// <summary>
	/// Main button's event handler for files and folders Deny policy creation.
	/// </summary>
	internal async void CreateFilesAndFoldersDenyPolicyButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) =>
		await CreateFilesAndFoldersDenyPolicyButton(sender);

	/// <summary>
	/// Core logic for files and folders deny policy creation.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(UIElement))]
	private async Task CreateFilesAndFoldersDenyPolicyButton(object? sender)
	{
		FilesAndFoldersSettingsExpanderIsExpanded = true;

		FilesAndFoldersInfoBarActionButtonVisibility = Visibility.Collapsed;

		// Reset the progress ring from previous runs or in case an error occurred
		FilesAndFoldersProgressRingValue = 0;

		// Check validation conditions but do NOT set button state until all checks pass
		if (filesAndFoldersFilePaths.Count == 0 && filesAndFoldersFolderPaths.Count == 0)
		{
			FilesAndFoldersInfoBar.WriteWarning(Atlas.GetStr("NoFilesOrFoldersSelected"),
				Atlas.GetStr("SelectFilesOrFoldersTitle"));

			return;
		}

		if (OperationModeComboBoxSelectedIndex is 0 && string.IsNullOrWhiteSpace(filesAndFoldersDenyPolicyName))
		{
			FilesAndFoldersInfoBar.WriteWarning(Atlas.GetStr("ChoosePolicyNameSubtitle"),
				Atlas.GetStr("ChoosePolicyNameTitle"));

			return;
		}

		// use the policy to merge with file if that option is enabled by the user
		if (OperationModeComboBoxSelectedIndex is 1 && PolicyFileToMergeWith is null)
		{
			FilesAndFoldersInfoBar.WriteWarning(Atlas.GetStr("SelectPolicyToAddRulesToSubtitle"), Atlas.GetStr("SelectPolicyToAddRulesToTitle"));
			return;
		}

		// All validation passed - NOW we set button state to indicate operation starting
		_FilesAndFoldersDenyPolicyPath = null;

		bool errorsOccurred = false;

		FilesAndFoldersCancellableButton.Begin();

		try
		{
			FilesAndFoldersElementsAreEnabled = false;

			FilesAndFoldersInfoBar.IsClosable = false;

			FilesAndFoldersInfoBar.WriteInfo(Atlas.GetStr("SelectedFilesAndFolders") + filesAndFoldersFilePaths.Count + Atlas.GetStr("FilesAnd") + filesAndFoldersFolderPaths.Count + Atlas.GetStr("Folders"));

			await Task.Run(async () =>
			{
				IEnumerable<FileIdentity> LocalFilesResults = [];

				FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// Do the following steps only if Wildcard paths aren't going to be used because then only the selected folder paths are needed
				if (FilesAndFoldersScanLevelComboBoxSelectedItem.Level is not ScanLevels.WildCardFolderPath)
				{
					// Collect all of the AppControl compatible files from user selected directories and files
					(IEnumerable<string>, int) DetectedFilesInSelectedDirectories = FileUtility.GetFilesFast(filesAndFoldersFolderPaths,
						filesAndFoldersFilePaths,
						null,
						FilesAndFoldersCancellableButton.Cts?.Token);

					// Make sure there are AppControl compatible files
					if (DetectedFilesInSelectedDirectories.Item2 is 0)
					{
						errorsOccurred = true;
						FilesAndFoldersInfoBar.WriteWarning(Atlas.GetStr("NoCompatibleFilesDetected"),
							Atlas.GetStr("NoCompatibleFilesTitle"));
						return;
					}

					FilesAndFoldersInfoBar.WriteInfo(Atlas.GetStr("ScanningFiles") + DetectedFilesInSelectedDirectories.Item2 + Atlas.GetStr("AppControlCompatibleFiles"));

					FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

					// Scan all of the detected files from the user selected directories
					LocalFilesResults = LocalFilesScan.Scan(
						DetectedFilesInSelectedDirectories,
						(ushort)FilesAndFoldersProgressRingValue,
						FilesAndFoldersProgressRingValueProgress,
						FilesAndFoldersCancellableButton.Cts?.Token);

					LVController.FullSource.Clear();

					LVController.FullSource.AddRange(LocalFilesResults);

					// If there are more than 80,000 items, enable auto-resizing of columns to improve performance.
					// Without auto-resize, the column width calculation will run for all items, freezing the UI.
					if (LVController.FullSource.Count > 80000)
					{
						Atlas.Settings.AutoResizeListViewColumns = true;
					}

					FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

					await Atlas.AppDispatcher.EnqueueAsync(() =>
					{
						// Creating incremental collection by passing the source List.
						HighPerfIncrementalCollection<FileIdentity> incrementalCollection = new(LVController.FullSource);

						// Replaces the ItemsSource for the results ListView with the incremental collection.
						LVController.UpdateCollection(incrementalCollection);

						// Kicks off the initial page load for the incremental collection. Intentionally discard the returned Task because:
						// - The first page begins populating asynchronously.
						// - Width recalculation below is safe: the controller will size to headers immediately,
						//   and will re-debounce/recompute widths again as items realize (via ContainerContentChanging/scroll hooks).
						_ = incrementalCollection.RefreshDataAsync();

						// Schedule width recompute
						LVController.RecalculateVisibleColumnWidths();

						LVController.NotifyFullSourceChanged();
					});

					FilesAndFoldersInfoBar.WriteInfo(Atlas.GetStr("ScanCompleted"));
				}

				FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// Separate the signed and unsigned data
				FileBasedInfoPackage DataPackage = SignerAndHashBuilder.BuildSignerAndHashObjects(data: [.. LocalFilesResults], level: FilesAndFoldersScanLevelComboBoxSelectedItem.Level, folderPaths: filesAndFoldersFolderPaths, fallbackLevels: FilesAndFoldersScanLevelComboBoxSelectedItem.SelectedFallbackLevels);

				FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// Create a new SiPolicy object with the data package.
				SiPolicy.SiPolicy policyObj = Master.Initiate(DataPackage, SiPolicyIntel.Authorization.Deny, OperationModeComboBoxSelectedIndex is 1);

				if (OperationModeComboBoxSelectedIndex is 1)
				{
					// Merge the new supplemental policy with the user selected policy - user selected policy is the main one in the merge operation
					PolicyFileToMergeWith!.PolicyObj = Merger.Merge(PolicyFileToMergeWith.PolicyObj, [policyObj]);

					// Save the results back to the user-selected policy file if provided.
					if (PolicyFileToMergeWith.FilePath is not null)
					{
						Management.SavePolicyToFile(PolicyFileToMergeWith.PolicyObj, PolicyFileToMergeWith.FilePath);
					}

					// Assign the same Represent object to the sidebar so that we don't change its Unique ID and create duplicate in the Library.
					_FilesAndFoldersDenyPolicyPath = PolicyFileToMergeWith;
				}
				else
				{
					// Reset PolicyID and BasePolicyID and set a new name
					policyObj = SetCiPolicyInfo.Set(policyObj, true, filesAndFoldersDenyPolicyName, null);

					FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

					// Configure policy rule options
					policyObj = CiRuleOptions.Set(policyObj: policyObj, template: CiRuleOptions.PolicyTemplate.Base);

					// Set policy version
					policyObj = SetCiPolicyInfo.Set(policyObj, new Version(1, 0, 0, 0));

					// Assign the new supplemental policy to the local variable
					_FilesAndFoldersDenyPolicyPath = new(policyObj);
				}

				// Assign the created policy to the Sidebar
				await ViewModelProvider.MainWindowVM.AssignToSidebar(_FilesAndFoldersDenyPolicyPath);

				if (sender is not null)
					MainWindow.TriggerTransferIconAnimationStatic((UIElement)sender);

				FilesAndFoldersCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// If user selected to deploy the policy
				if (filesAndFoldersDeployButton)
				{
					FilesAndFoldersInfoBar.WriteInfo(Atlas.GetStr("DeployingThePolicy"));

					CiToolHelper.UpdatePolicy(Management.ConvertXMLToBinary(_FilesAndFoldersDenyPolicyPath.PolicyObj));
				}

				// Display Toast Notification
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Deny policy creation completed.",
						body: $"The '{filesAndFoldersDenyPolicyName}' policy was added to the library.",
						attributionText: "Access the library on the Sidebar for additional actions.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
				else
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Your policy has been updated.",
						body: "New deny rules have been added to your selected policy.",
						attributionText: $"Successfully Updated '{PolicyFileToMergeWith?.PolicyIdentifier}'.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
			});
		}
		catch (Exception ex)
		{
			HandleExceptions(ex, ref errorsOccurred, ref FilesAndFoldersCancellableButton.wasCancelled, FilesAndFoldersInfoBar, Atlas.GetStr("ErrorOccurredCreatingPolicy"));
		}
		finally
		{
			if (FilesAndFoldersCancellableButton.wasCancelled)
			{
				FilesAndFoldersInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledByUser"));
			}
			else if (!errorsOccurred)
			{
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					FilesAndFoldersInfoBar.WriteSuccess(Atlas.GetStr("DenyPolicyCreatedSuccessfully") + filesAndFoldersDenyPolicyName + "'");
				}
				else
				{
					FilesAndFoldersInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullyUpdatedSelectedPolicyMessage"));
				}

				FilesAndFoldersInfoBarActionButtonVisibility = Visibility.Visible;
			}

			FilesAndFoldersCancellableButton.End();

			FilesAndFoldersInfoBar.IsClosable = true;

			FilesAndFoldersElementsAreEnabled = true;
		}
	}

	/// <summary>
	/// Opens the Create Deny Policy page and pre-populates all selected folders for wildcard folder path rules.
	/// </summary>
	internal async Task OpenInCreateDenyPolicy(IReadOnlyList<string> folderPaths)
	{
		await ViewModelProvider.NavigationService.Navigate(typeof(CreateDenyPolicy), null);

		// We are creating a new policy, not adding to an existing one
		OperationModeComboBoxSelectedIndex = 0;

		// Set the level to WildCardFolderPath
		foreach (ScanLevelsComboBoxType level in FilesAndFoldersScanLevelsSource)
		{
			if (level.Level is ScanLevels.WildCardFolderPath)
			{
				FilesAndFoldersScanLevelComboBoxSelectedItem = level;
				break;
			}
		}

		// Add all the user-provided folder paths to the local variable.
		foreach (string folderPath in folderPaths)
		{
			filesAndFoldersFolderPaths.Add(folderPath);
		}

		FilesAndFoldersSettingsExpanderIsExpanded = true;

		// Policy name creation
		if (folderPaths.Count == 1)
		{
			string path = Path.TrimEndingDirectorySeparator(folderPaths[0]);
			string name = Path.GetFileName(path);
			filesAndFoldersDenyPolicyName = $"Block {(!string.IsNullOrWhiteSpace(name) ? name : path)}";
		}
		else
		{
			filesAndFoldersDenyPolicyName = $"Block {folderPaths.Count} Locations";
		}

		// Set the policy to be deployed
		filesAndFoldersDeployButton = true;

		// Create and deploy the policy.
		await CreateFilesAndFoldersDenyPolicyButton(null);
	}

	/// <summary>
	/// Browse for Files - Button Click
	/// </summary>
	internal void FilesAndFoldersBrowseForFilesButton_Click()
	{
		List<string> selectedFiles = FileDialogHelper.ShowMultipleFilePickerDialog(Atlas.AnyFilePickerFilter);

		foreach (string file in CollectionsMarshal.AsSpan(selectedFiles))
		{
			filesAndFoldersFilePaths.Add(file);
		}
	}

	/// <summary>
	/// Browse for Folders - Button Click
	/// </summary>
	internal void FilesAndFoldersBrowseForFoldersButton_Click()
	{
		List<string> selectedDirectories = FileDialogHelper.ShowMultipleDirectoryPickerDialog();

		foreach (string dir in CollectionsMarshal.AsSpan(selectedDirectories))
		{
			filesAndFoldersFolderPaths.Add(dir);
		}
	}

	internal async void FilesAndFoldersViewFileDetailsSettingsCard_Click() =>
		await ViewModelProvider.NavigationService.Navigate(typeof(CreateDenyPolicyFilesAndFoldersScanResults), null);

	/// <summary>
	/// Button to clear the list of selected folder paths
	/// </summary>
	internal void FilesAndFoldersBrowseForFoldersButton_Flyout_Clear_Click() => filesAndFoldersFolderPaths.Clear();

	/// <summary>
	/// Button to clear the list of selected file paths
	/// </summary>
	internal void FilesAndFoldersBrowseForFilesButton_Flyout_Clear_Click() => filesAndFoldersFilePaths.Clear();

	/// <summary>
	/// The final Files and Folders Deny policy that is created.
	/// </summary>
	private SiPolicy.PolicyFileRepresent? _FilesAndFoldersDenyPolicyPath;

	/// <summary>
	/// Opens a policy editor for files and folders using a specified Deny policy path.
	/// </summary>
	internal async void OpenInPolicyEditor_FilesAndFolders() => await ViewModelProvider.PolicyEditorVM.OpenInPolicyEditor(_FilesAndFoldersDenyPolicyPath);

	internal async void OpenInDefaultFileHandler_FilesAndFolders() => await PolicyFileRepresent.OpenInDefaultFileHandler(_FilesAndFoldersDenyPolicyPath);

	/// <summary>
	/// Exports data to JSON.
	/// </summary>
	internal async void ExportFilesAndFoldersToJsonButton_Click()
	{
		try
		{
			await FileIdentity.ExportToJson(LVController.FullSource, FilesAndFoldersInfoBar);
		}
		catch (Exception ex)
		{
			FilesAndFoldersInfoBar.WriteError(ex);
		}
	}

	#endregion

	#region Package Family Names

	internal readonly InfoBarSettings PFNInfoBar = new();

	internal Visibility PFNInfoBarActionButtonVisibility { get; set => SP(ref field, value); } = Visibility.Collapsed;

	/// <summary>
	/// Whether the UI elements for the PFN section are enabled or disabled.
	/// </summary>
	internal bool PFNElementsAreEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// To track whether the expandable settings section for the PFN Deny policy has expanded so the apps list can be pre-loaded
	/// </summary>
	internal bool packagesLoadedOnExpand;

	/// <summary>
	/// Whether the Settings Expander for the PFN based section is expanded or not.
	/// </summary>
	internal bool PFNBasedSettingsExpanderIsExpanded { get; set => SP(ref field, value); }

	/// <summary>
	/// Items Source of the ListView that displays the list of the installed packaged apps.
	/// </summary>
	internal ObservableCollection<GroupInfoListForPackagedAppView> PFNBasedAppsListItemsSource { get; set => SP(ref field, value); } = [];

	// Used to store the original Apps collection so when we filter the results and then remove the filters,
	// We can still have access to the original collection of apps
	private List<GroupInfoListForPackagedAppView> PFNBasedAppsFullList = [];

	private List<object> PFNBasedAppsListItemsSourceSelectedItems = [];

	/// <summary>
	/// Whether the Deny policy should be deployed at the end.
	/// </summary>
	internal bool PFNBasedShouldDeploy { get; set => SP(ref field, value); }

	/// <summary>
	/// Displays the count of the selected apps from the ListView.
	/// </summary>
	internal string? PFNBasedSelectedItemsCount { get; set => SP(ref field, value); }

	/// <summary>
	/// Initialization details for the main Create button for the PFN-Based section
	/// </summary>
	internal readonly AnimatedCancellableButtonInitializer PFNBasedCancellableButton;

	/// <summary>
	/// The search keyword for filtering the apps list.
	/// </summary>
	internal string? PFNBasedSearchKeywordForAppsList
	{
		get; set
		{
			if (SPT(ref field, value))
			{
				PFNBasedAppsListItemsSource = GetAppsList.PFNAppFilteringTextBox_TextChanged(field, PFNBasedAppsFullList);
			}
		}
	}

	/// <summary>
	/// The name of the Deny policy that will be created.
	/// </summary>
	internal string? PFNBasedDenyPolicyName { get; set => SPT(ref field, value); }

	/// <summary>
	/// Event handler for the Refresh button to get the apps list
	/// </summary>
	internal async void PFNRefreshAppsListButton_Click()
	{
		try
		{
			PFNElementsAreEnabled = false;

			// Get the data first and store in ObservableCollection
			(ObservableCollection<GroupInfoListForPackagedAppView>, List<GroupInfoListForPackagedAppView>) results = await GetAppsList.GetAppsGroupedAsync(this);
			PFNBasedAppsListItemsSource = results.Item1;
			// Store the same data on the FullList used for searching
			PFNBasedAppsFullList = results.Item2;
		}
		finally
		{
			PFNElementsAreEnabled = true;
			PFNBasedAppsListItemsSourceSelectedItems.Clear();
		}
	}

	/// <summary>
	/// Event handler to select all apps in the ListView
	/// </summary>
	internal void PFNSelectAllAppsListButton_Click()
	{
		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.DenyPolicy_PFNBasedRules);
		if (lv is null) return;

		// Ensure the ListView has items
		if (lv.ItemsSource is IEnumerable<object> items)
		{
			lv.SelectedItems.Clear(); // Clear any existing selection

			foreach (object item in items)
			{
				lv.SelectedItems.Add(item); // Add each item to SelectedItems
			}
		}

		PFNBasedAppsListItemsSourceSelectedItems = new(lv.SelectedItems);
	}

	/// <summary>
	/// Event handler to remove all selections of apps in the ListView
	/// </summary>
	internal void PFNRemoveSelectionAppsListButton_Click()
	{
		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.DenyPolicy_PFNBasedRules);
		if (lv is null) return;

		lv.SelectedItems.Clear();

		PFNBasedAppsListItemsSourceSelectedItems.Clear();
	}

	/// <summary>
	/// Event handler to display the selected apps count on the UI TextBlock
	/// </summary>
	internal void PFNPackagedAppsListView_SelectionChanged()
	{
		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.DenyPolicy_PFNBasedRules);
		if (lv is null) return;

		int selectedCount = lv.SelectedItems.Count;
		PFNBasedSelectedItemsCount = string.Format(Atlas.GetStr("SelectedAppsCount"), selectedCount);

		PFNBasedAppsListItemsSourceSelectedItems = new(lv.SelectedItems);
	}

	/// <summary>
	/// Event handler to happen only once when the section is expanded and apps list is loaded
	/// </summary>
	internal async void PFNSettingsCard_Expanded()
	{
		if (!packagesLoadedOnExpand)
		{
			try
			{
				PFNElementsAreEnabled = false;

				// Get the data first and store in ObservableCollection
				(ObservableCollection<GroupInfoListForPackagedAppView>, List<GroupInfoListForPackagedAppView>) results = await GetAppsList.GetAppsGroupedAsync(this);
				PFNBasedAppsListItemsSource = results.Item1;
				// Store the same data on the FullList used for searching
				PFNBasedAppsFullList = results.Item2;
			}
			finally
			{
				PFNElementsAreEnabled = true;
				PFNBasedAppsListItemsSourceSelectedItems.Clear();
			}
			packagesLoadedOnExpand = true;
		}
	}

	/// <summary>
	/// Main button's event handler - Create Deny policy based on PFNs
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(UIElement))]
	internal async void CreatePFNDenyPolicyButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
	{
		PFNBasedSettingsExpanderIsExpanded = true;

		PFNInfoBarActionButtonVisibility = Visibility.Collapsed;

		if (PFNBasedAppsListItemsSourceSelectedItems.Count is 0)
		{
			PFNInfoBar.WriteWarning(Atlas.GetStr("NoAppSelectedForDenyPolicy"),
				"PFN based policy");
			return;
		}

		if (OperationModeComboBoxSelectedIndex is 0 && string.IsNullOrWhiteSpace(PFNBasedDenyPolicyName))
		{
			PFNInfoBar.WriteWarning(Atlas.GetStr("ChoosePolicyNameSubtitle"),
				Atlas.GetStr("ChoosePolicyNameTitle"));
			return;
		}

		// use the policy to merge with file if that option is enabled by the user
		if (OperationModeComboBoxSelectedIndex is 1 && PolicyFileToMergeWith is null)
		{
			PFNInfoBar.WriteWarning(Atlas.GetStr("SelectPolicyToAddRulesToSubtitle"), Atlas.GetStr("SelectPolicyToAddRulesToTitle"));
			return;
		}

		// All validation passed - NOW we set button state to indicate operation starting
		_PFNDenyPolicyPath = null;

		bool errorsOccurred = false;

		PFNBasedCancellableButton.Begin();

		try
		{
			PFNElementsAreEnabled = false;

			PFNInfoBar.IsClosable = false;

			PFNInfoBar.WriteInfo(Atlas.GetStr("CreatingPFNBasedDenyPolicy"));

			PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

			// A list to store the selected PackagedAppView items
			List<string> selectedAppsPFNs = [];

			// Loop through the selected items
			foreach (var selectedItem in PFNBasedAppsListItemsSourceSelectedItems)
			{
				PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				if (selectedItem is PackagedAppView appView)
				{
					// Add the selected item's PFN to the list
					selectedAppsPFNs.Add(appView.PackageFamilyName);
				}
			}

			await Task.Run(async () =>
			{
				PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// Separate the signed and unsigned data
				FileBasedInfoPackage DataPackage = SignerAndHashBuilder.BuildSignerAndHashObjects(level: ScanLevels.PFN, packageFamilyNames: selectedAppsPFNs);

				// Create a new SiPolicy object with the data package.
				SiPolicy.SiPolicy policyObj = Master.Initiate(DataPackage, SiPolicyIntel.Authorization.Deny, OperationModeComboBoxSelectedIndex is 1);

				PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				if (OperationModeComboBoxSelectedIndex is 1)
				{
					// Merge the new supplemental policy with the user selected policy - user selected policy is the main one in the merge operation
					PolicyFileToMergeWith!.PolicyObj = Merger.Merge(PolicyFileToMergeWith.PolicyObj, [policyObj]);

					// Save the results back to the user-selected policy file if provided.
					if (PolicyFileToMergeWith.FilePath is not null)
					{
						Management.SavePolicyToFile(PolicyFileToMergeWith.PolicyObj, PolicyFileToMergeWith.FilePath);
					}

					// Assign the same Represent object to the sidebar so that we don't change its Unique ID and create duplicate in the Library.
					_PFNDenyPolicyPath = PolicyFileToMergeWith;
				}
				else
				{
					// Reset PolicyID and BasePolicyID and set a new name
					policyObj = SetCiPolicyInfo.Set(policyObj, true, PFNBasedDenyPolicyName, null);

					// Configure policy rule options
					policyObj = CiRuleOptions.Set(policyObj: policyObj, template: CiRuleOptions.PolicyTemplate.Base);

					// Set policy version
					policyObj = SetCiPolicyInfo.Set(policyObj, new Version(1, 0, 0, 0));

					PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

					// Assign the new supplemental policy to the local variable
					_PFNDenyPolicyPath = new(policyObj);
				}

				// Assign the created policy to the Sidebar
				await ViewModelProvider.MainWindowVM.AssignToSidebar(_PFNDenyPolicyPath);

				MainWindow.TriggerTransferIconAnimationStatic((UIElement)sender);

				PFNBasedCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// If user selected to deploy the policy
				if (PFNBasedShouldDeploy)
				{
					PFNInfoBar.WriteInfo(Atlas.GetStr("DeployingThePolicy"));

					CiToolHelper.UpdatePolicy(Management.ConvertXMLToBinary(_PFNDenyPolicyPath.PolicyObj));
				}

				// Display Toast Notification
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Deny policy creation completed.",
						body: $"The '{PFNBasedDenyPolicyName}' policy was added to the library.",
						attributionText: "Access the library on the Sidebar for additional actions.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
				else
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Your policy has been updated.",
						body: "New deny rules have been added to your selected policy.",
						attributionText: $"Successfully Updated '{PolicyFileToMergeWith?.PolicyIdentifier}'.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
			});
		}
		catch (Exception ex)
		{
			HandleExceptions(ex, ref errorsOccurred, ref PFNBasedCancellableButton.wasCancelled, PFNInfoBar, Atlas.GetStr("ErrorOccurredScanningDrivers"));
		}
		finally
		{
			if (PFNBasedCancellableButton.wasCancelled)
			{
				PFNInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledByUser"));
			}
			else if (!errorsOccurred)
			{
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					PFNInfoBar.WriteSuccess(Atlas.GetStr("DenyPolicyCreated"));
				}
				else
				{
					PFNInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullyUpdatedSelectedPolicyMessage"));
				}

				PFNInfoBarActionButtonVisibility = Visibility.Visible;
			}

			PFNBasedCancellableButton.End();

			PFNElementsAreEnabled = true;

			PFNInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// The final PFN Deny policy that is created.
	/// </summary>
	private SiPolicy.PolicyFileRepresent? _PFNDenyPolicyPath;

	/// <summary>
	/// Opens a policy editor for PFN using a specified Deny policy path.
	/// </summary>
	internal async void OpenInPolicyEditor_PFN() => await ViewModelProvider.PolicyEditorVM.OpenInPolicyEditor(_PFNDenyPolicyPath);

	internal async void OpenInDefaultFileHandler_PFN() => await PolicyFileRepresent.OpenInDefaultFileHandler(_PFNDenyPolicyPath);

	/// <summary>
	/// Event handler for copying app details to clipboard from the context menu.
	/// </summary>
	/// <param name="sender">The MenuFlyoutItem that was clicked</param>
	/// <param name="e">Event arguments</param>
	[DynamicWindowsRuntimeCast(typeof(MenuFlyoutItem))]
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	internal void CopyAppDetails_Click(object sender, RoutedEventArgs e)
	{
		try
		{
			PFNInfoBar.IsClosable = false;

			if (sender is not MenuFlyoutItem menuItem)
			{
				return;
			}

			// Navigate up the visual tree to find the PackagedAppView data context
			DependencyObject? current = menuItem;
			PackagedAppView? targetApp = null;

			while (current is not null)
			{
				if (current is FrameworkElement element && element.DataContext is PackagedAppView app)
				{
					targetApp = app;
					break;
				}
				current = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(current);
			}

			if (targetApp is null)
			{
				PFNInfoBar.WriteWarning("Could not determine which app's details to copy.");
				return;
			}

			ListViewHelper.ConvertRowToText([targetApp], ListViewHelper.PackagedAppPropertyMappings);
		}
		catch (Exception ex)
		{
			PFNInfoBar.WriteError(ex);
		}
		finally
		{
			PFNInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Event handler for opening the installation location of a single app from the context menu.
	/// </summary>
	/// <param name="sender">The MenuFlyoutItem that was clicked</param>
	/// <param name="e">Event arguments</param>
	[DynamicWindowsRuntimeCast(typeof(MenuFlyoutItem))]
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	internal async void OpenAppLocation_Click(object sender, RoutedEventArgs e)
	{
		try
		{
			PFNInfoBar.IsClosable = false;

			if (sender is not MenuFlyoutItem menuItem)
			{
				return;
			}

			// Navigate up the visual tree to find the PackagedAppView data context
			DependencyObject? current = menuItem;
			PackagedAppView? targetApp = null;

			while (current is not null)
			{
				if (current is FrameworkElement element && element.DataContext is PackagedAppView app)
				{
					targetApp = app;
					break;
				}
				current = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetParent(current);
			}

			if (targetApp is null)
			{
				PFNInfoBar.WriteWarning("Could not determine which app's location to open.");
				return;
			}

			if (string.IsNullOrWhiteSpace(targetApp.InstallLocation))
			{
				PFNInfoBar.WriteWarning($"No installation location available for {targetApp.DisplayName}.");
				return;
			}

			// Check if the directory exists
			if (!Directory.Exists(targetApp.InstallLocation))
			{
				PFNInfoBar.WriteWarning($"Installation location does not exist: {targetApp.InstallLocation}");
				return;
			}

			// Open the folder in File Explorer
			await OpenFileInDefaultFileHandler(targetApp.InstallLocation);

			PFNInfoBar.WriteInfo($"Opened installation location for {targetApp.DisplayName}");
		}
		catch (Exception ex)
		{
			PFNInfoBar.WriteError(ex);
		}
		finally
		{
			PFNInfoBar.IsClosable = true;
		}
	}

	#endregion

	#region Custom Pattern-based File Rule

	/// <summary>
	/// Whether the UI elements for the Custom File Path Rules section are enabled or disabled.
	/// </summary>
	internal bool CustomFilePathRulesElementsAreEnabled { get; set => SP(ref field, value); } = true;

	/// <summary>
	/// Whether the Settings Expander for the Custom File Path Rules section is expanded.
	/// </summary>
	internal bool CustomFilePathRulesSettingsExpanderIsExpanded { get; set => SP(ref field, value); }

	internal readonly InfoBarSettings CustomFilePathRulesInfoBar = new();

	internal Visibility CustomFilePathRulesInfoBarActionButtonVisibility { get; set => SP(ref field, value); } = Visibility.Collapsed;

	internal bool CustomPatternBasedFileRuleBasedDeployButton { get; set => SP(ref field, value); }

	/// <summary>
	/// The custom pattern used for file rule.
	/// </summary>
	internal string? DenyPolicyCustomPatternBasedCustomPatternTextBox { get; set => SPT(ref field, value); }

	/// <summary>
	/// Selected Deny policy name
	/// </summary>
	internal string? CustomPatternBasedFileRuleBasedDenyPolicyName { get; set => SPT(ref field, value); }

	/// <summary>
	/// Initialization details for the main Create button for the Pattern Based FileRule section
	/// </summary>
	internal readonly AnimatedCancellableButtonInitializer PatternBasedFileRuleCancellableButton;

	/// <summary>
	/// Event handler for the main button - to create Deny pattern based File path policy
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(UIElement))]
	internal async void CreateCustomPatternBasedFileRuleDenyPolicyButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
	{

		CustomFilePathRulesSettingsExpanderIsExpanded = true;

		CustomFilePathRulesInfoBarActionButtonVisibility = Visibility.Collapsed;

		// Remove the wrapping double quotes that pasted paths can have, e.g. from File Explorer's "Copy as path".
		string customPattern = FilePathWildcardRulesSettings.NormalizeFilePathRule(DenyPolicyCustomPatternBasedCustomPatternTextBox ?? string.Empty);

		if (customPattern.Length is 0)
		{
			CustomFilePathRulesInfoBar.WriteWarning(Atlas.GetStr("EnterCustomPatternSubtitle"),
				Atlas.GetStr("EnterCustomPatternTitle"));
			return;
		}

		if (OperationModeComboBoxSelectedIndex is 0 && string.IsNullOrWhiteSpace(CustomPatternBasedFileRuleBasedDenyPolicyName))
		{
			CustomFilePathRulesInfoBar.WriteWarning(Atlas.GetStr("ChoosePolicyNameSubtitle"),
				Atlas.GetStr("ChoosePolicyNameTitle"));
			return;
		}

		// use the policy to merge with file if that option is enabled by the user
		if (OperationModeComboBoxSelectedIndex is 1 && PolicyFileToMergeWith is null)
		{
			CustomFilePathRulesInfoBar.WriteWarning(Atlas.GetStr("SelectPolicyToAddRulesToSubtitle"), Atlas.GetStr("SelectPolicyToAddRulesToTitle"));
			return;
		}

		// All validation passed - NOW we set button state to indicate operation starting
		_CustomPatternBasedFileRuleDenyPolicyPath = null;

		bool errorsOccurred = false;

		PatternBasedFileRuleCancellableButton.Begin();

		try
		{
			CustomFilePathRulesElementsAreEnabled = false;

			CustomFilePathRulesInfoBar.IsClosable = false;

			CustomFilePathRulesInfoBar.WriteInfo(Atlas.GetStr("CreatingPatternBasedFilePathRuleDenyPolicyMessage"));

			PatternBasedFileRuleCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

			await Task.Run(async () =>
			{
				// Separate the signed and unsigned data
				FileBasedInfoPackage DataPackage = SignerAndHashBuilder.BuildSignerAndHashObjects(data: null, level: ScanLevels.CustomFileRulePattern, folderPaths: null, customFileRulePatterns: [customPattern]);

				PatternBasedFileRuleCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// Create a new SiPolicy object with the data package.
				SiPolicy.SiPolicy policyObj = Master.Initiate(DataPackage, SiPolicyIntel.Authorization.Deny, OperationModeComboBoxSelectedIndex is 1);

				PatternBasedFileRuleCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				if (OperationModeComboBoxSelectedIndex is 1)
				{
					// Merge the new supplemental policy with the user selected policy - user selected policy is the main one in the merge operation
					PolicyFileToMergeWith!.PolicyObj = Merger.Merge(PolicyFileToMergeWith.PolicyObj, [policyObj]);

					// Save the results back to the user-selected policy file if provided.
					if (PolicyFileToMergeWith.FilePath is not null)
					{
						Management.SavePolicyToFile(PolicyFileToMergeWith.PolicyObj, PolicyFileToMergeWith.FilePath);
					}

					// Assign the same Represent object to the sidebar so that we don't change its Unique ID and create duplicate in the Library.
					_CustomPatternBasedFileRuleDenyPolicyPath = PolicyFileToMergeWith;
				}
				else
				{
					// Reset PolicyID and BasePolicyID and set a new name
					policyObj = SetCiPolicyInfo.Set(policyObj, true, CustomPatternBasedFileRuleBasedDenyPolicyName, null);

					// Configure policy rule options
					policyObj = CiRuleOptions.Set(policyObj: policyObj, template: CiRuleOptions.PolicyTemplate.Base);

					// Set policy version
					policyObj = SetCiPolicyInfo.Set(policyObj, new Version(1, 0, 0, 0));

					PatternBasedFileRuleCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

					// Assign the new supplemental policy to the local variable
					_CustomPatternBasedFileRuleDenyPolicyPath = new(policyObj);
				}

				// Assign the created policy to the Sidebar
				await ViewModelProvider.MainWindowVM.AssignToSidebar(_CustomPatternBasedFileRuleDenyPolicyPath);

				MainWindow.TriggerTransferIconAnimationStatic((UIElement)sender);

				PatternBasedFileRuleCancellableButton.Cts?.Token.ThrowIfCancellationRequested();

				// If user selected to deploy the policy
				if (CustomPatternBasedFileRuleBasedDeployButton)
				{
					CustomFilePathRulesInfoBar.WriteInfo(Atlas.GetStr("DeployingThePolicy"));

					CiToolHelper.UpdatePolicy(Management.ConvertXMLToBinary(_CustomPatternBasedFileRuleDenyPolicyPath.PolicyObj));
				}

				// Display Toast Notification
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Deny policy creation completed.",
						body: $"The '{CustomPatternBasedFileRuleBasedDenyPolicyName}' policy was added to the library.",
						attributionText: "Access the library on the Sidebar for additional actions.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
				else
				{
					UnelevatedOperations.ToastNotifications.ShowToastNotification(
						title: "Your policy has been updated.",
						body: "New deny rules have been added to your selected policy.",
						attributionText: $"Successfully Updated '{PolicyFileToMergeWith?.PolicyIdentifier}'.",
						group: "Policy Creation",
						soundEvent: AppNotificationSoundEvent.SMS);
				}
			});
		}
		catch (Exception ex)
		{
			HandleExceptions(ex, ref errorsOccurred, ref PatternBasedFileRuleCancellableButton.wasCancelled, CustomFilePathRulesInfoBar, Atlas.GetStr("ErrorOccurredCreatingPolicy"));
		}
		finally
		{
			if (PatternBasedFileRuleCancellableButton.wasCancelled)
			{
				CustomFilePathRulesInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledByUser"));
			}
			else if (!errorsOccurred)
			{
				if (OperationModeComboBoxSelectedIndex is 0)
				{
					CustomFilePathRulesInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullyCreatedPatternBasedFilePathRuleDenyPolicyMessage"));
				}
				else
				{
					CustomFilePathRulesInfoBar.WriteSuccess(Atlas.GetStr("SuccessfullyUpdatedSelectedPolicyMessage"));
				}

				CustomFilePathRulesInfoBarActionButtonVisibility = Visibility.Visible;
			}

			PatternBasedFileRuleCancellableButton.End();

			CustomFilePathRulesElementsAreEnabled = true;

			CustomFilePathRulesInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Event handler to display the content dialog for more info about patterns
	/// </summary>
	internal async void DenyPolicyCustomPatternBasedFileRuleSettingsCard_Click()
	{
		try
		{
			// Instantiate the Content Dialog
			using CustomUIElements.CustomPatternBasedFilePath customDialog = new();

			// Show the dialog
			_ = await customDialog.ShowAsync();
		}
		catch (Exception ex)
		{
			CustomFilePathRulesInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// The final CustomPatternBasedFileRule Deny policy that is created.
	/// </summary>
	private SiPolicy.PolicyFileRepresent? _CustomPatternBasedFileRuleDenyPolicyPath;

	/// <summary>
	/// Opens a policy editor for CustomPatternBasedFileRule using a specified Deny policy path.
	/// </summary>
	internal async void OpenInPolicyEditor_CustomPatternBasedFileRule() => await ViewModelProvider.PolicyEditorVM.OpenInPolicyEditor(_CustomPatternBasedFileRuleDenyPolicyPath);

	internal async void OpenInDefaultFileHandler_CustomPatternBasedFileRule() => await PolicyFileRepresent.OpenInDefaultFileHandler(_CustomPatternBasedFileRuleDenyPolicyPath);

	#endregion

	#region Policy Creation Mode

	internal Visibility PolicyFileToMergeWithLightAnimatedIconVisibility { get; set => SP(ref field, value); } = Visibility.Collapsed;

	/// <summary>
	/// The policy that user selected to add the new rules to.
	/// </summary>
	internal PolicyFileRepresent? PolicyFileToMergeWith { get; set => SP(ref field, value); }

	/// <summary>
	/// Whether the button that allows for picking a policy file to add the rules to is enabled or disabled.
	/// </summary>
	internal bool PolicyFileToMergeWithPickerButtonIsEnabled { get; set => SP(ref field, value); }

	/// <summary>
	/// Controls the visibility of all of the elements related to browsing for base policy file.
	/// </summary>
	internal Visibility BasePolicyElementsVisibility { get; set => SP(ref field, value); } = Visibility.Visible;

	/// <summary>
	/// The mode of operation for the Deny creation page.
	/// Set to 0 (Creating New Policies) by default.
	/// </summary>
	internal int OperationModeComboBoxSelectedIndex
	{
		get; set
		{
			// Update the operation mode property
			_ = SP(ref field, value);

			// Automate the update of elements responsible for accepting base policy path.
			// If this is set to 0, they should be visible, otherwise they should be collapsed.
			BasePolicyElementsVisibility = field == 0 ? Visibility.Visible : Visibility.Collapsed;

			PolicyFileToMergeWithPickerButtonIsEnabled = field == 1;
		}
	}

	/// <summary>
	/// Clears the PolicyFileToMergeWith
	/// </summary>
	internal void ClearPolicyFileToMergeWith() => PolicyFileToMergeWith = null;

	internal async void PolicyFileToMergeWithButton_Click()
	{
		try
		{
			string? selectedFile = FileDialogHelper.ShowFilePickerDialog(Atlas.XMLFilePickerFilter);

			if (!string.IsNullOrEmpty(selectedFile))
			{
				await Task.Run(() =>
				{
					SiPolicy.SiPolicy policyObj = Management.Initialize(selectedFile, null);

					PolicyFileToMergeWith = new(policyObj) { FilePath = selectedFile };
				});
			}
		}
		catch (Exception ex)
		{
			FilesAndFoldersInfoBar.WriteError(ex);
		}
	}

	#endregion

	/// <summary>
	/// Inverts the selection of the Files and Folders scan results ListView.
	/// </summary>
	internal void InvertFilesAndFoldersSelection()
	{
		ListView? listView = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.DenyPolicy_FilesAndFolders_ScanResults);
		if (listView is ListViewV2 listViewV2)
		{
			listViewV2.InvertSelection();
		}
	}

	internal void _OpenInFileExplorer() => OpenInFileExplorer(ListViewHelper.ListViewsRegistry.DenyPolicy_FilesAndFolders_ScanResults);
	internal void _OpenInFileExplorerShortCut(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
	{
		_OpenInFileExplorer();
		args.Handled = true;
	}
}
