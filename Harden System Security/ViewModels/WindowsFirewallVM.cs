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
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AppControlManager.Others;
using CommonCore.GroupPolicy;
using CommonCore.IncrementalCollection;
using HardenSystemSecurity.Helpers;
using HardenSystemSecurity.Protect;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WinRT;

namespace HardenSystemSecurity.ViewModels;

internal sealed partial class WindowsFirewallVM : MUnitListViewModelBase
{
	internal WindowsFirewallVM() => _ = Atlas.AppDispatcher.TryEnqueue(ComputeColumnWidths);

	/// <summary>
	/// Creates all MUnits for this ViewModel.
	/// </summary>
	private static readonly Lazy<List<MUnit>> LazyCatalog =
		new(static () =>
		{
			// Create MUnits from Group Policies.
			List<MUnit> temp = MUnit.CreateMUnitsFromPolicies(Categories.WindowsFirewall);

			#region Create MUnits that are not from Group Policies.

			temp.Add(new(
				category: Categories.WindowsFirewall,
				name: Atlas.GetSecurityStr("mDNSInboundBlocking-WindowsFirewall"),

				applyStrategy: new DefaultApply(static () =>
				{
					_ = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "firewallmdns set false");
				}),

				verifyStrategy: new DefaultVerify(static () =>
				{
					string result = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "firewallmdns status");

					if (bool.TryParse(result, out bool actualResult))
					{
						return actualResult;
					}

					return false;
				}),

				removeStrategy: new DefaultRemove(static () =>
				{
					_ = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "firewallmdns set true");
				}),

				url: "https://techcommunity.microsoft.com/t5/networking-blog/mdns-in-the-enterprise/ba-p/3275777",

				deviceIntents: [
					Intent.Business,
					Intent.SpecializedAccessWorkstation,
					Intent.PrivilegedAccessWorkstation
				],

				id: new("019abc74-7e26-7825-b763-6a7577ee5d87")
			));

			temp.Add(new(
				category: Categories.WindowsFirewall,
				name: Atlas.GetSecurityStr("SetAllNetworkLocationsPublic-WindowsFirewall"),

				applyStrategy: new DefaultApply(static () =>
				{
					_ = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "networkprofiles set 0");
				}),

				verifyStrategy: new DefaultVerify(static () =>
				{
					string result = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "networkprofiles status");

					if (bool.TryParse(result, out bool actualResult))
					{
						return actualResult;
					}

					return false;
				}),

				removeStrategy: new DefaultRemove(static () =>
				{
					_ = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "networkprofiles set 1");
				}),

				url: "https://support.microsoft.com/en-us/windows/make-a-wi-fi-network-public-or-private-in-windows-0460117d-8d3e-a7ac-f003-7a0da607448d",

				deviceIntents: [
					Intent.Business,
					Intent.SpecializedAccessWorkstation,
					Intent.PrivilegedAccessWorkstation
				],

				id: new("019abec8-2702-7fa7-9db2-404dd3647126")
			));

			#endregion

			return temp;

		}, LazyThreadSafetyMode.ExecutionAndPublication);

	/// <summary>
	/// Gets the current catalog of all MUnits for this ViewModel.
	/// </summary>
	public override List<MUnit> AllMUnits => LazyCatalog.Value;

	#region Windows Firewall Management

	/// <summary>
	/// Controls the visibility of the progress ring in the Firewall Management tab.
	/// </summary>
	internal Visibility ManagementProgressVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;

	// Direction
	// Using "GroupName" in XAML isn't enough, we have to handle the radio button groups here manually when navigation cache is disabled.
	internal bool FirewallDirectionInbound
	{
		get; set
		{
			// Prevent unchecking if the other ones aren't checked
			if (!value && !FirewallDirectionOutbound && !FirewallDirectionBoth) return;

			if (SP(ref field, value) && value)
			{
				FirewallDirectionOutbound = false;
				FirewallDirectionBoth = false;
			}
		}
	}
	internal bool FirewallDirectionOutbound
	{
		get; set
		{
			// Prevent unchecking if the other ones aren't checked
			if (!FirewallDirectionInbound && !value && !FirewallDirectionBoth) return;

			if (SP(ref field, value) && value)
			{
				FirewallDirectionInbound = false;
				FirewallDirectionBoth = false;
			}
		}
	}
	internal bool FirewallDirectionBoth
	{
		get; set
		{
			// Prevent unchecking if the other ones aren't checked
			if (!FirewallDirectionInbound && !FirewallDirectionOutbound && !value) return;

			if (SP(ref field, value) && value)
			{
				FirewallDirectionInbound = false;
				FirewallDirectionOutbound = false;
			}
		}
	} = true;

	// Action
	internal bool FirewallActionAllow
	{
		get; set
		{
			// Prevent unchecking if the other one isn't checked
			if (!value && !FirewallActionBlock) return;

			if (SP(ref field, value) && value)
			{
				FirewallActionBlock = false;
			}
		}
	}
	internal bool FirewallActionBlock
	{
		get; set
		{
			// Prevent unchecking if the other one isn't checked
			if (!FirewallActionAllow && !value) return;

			if (SP(ref field, value) && value)
			{
				FirewallActionAllow = false;
			}
		}
	} = true;

	// Store
	internal bool FirewallStoreGPO
	{
		get; set
		{
			// Prevent unchecking if the other one isn't checked
			if (!value && !FirewallStorePersistentStore) return;

			if (SP(ref field, value) && value)
			{
				FirewallStorePersistentStore = false;
			}
		}
	} = true;
	internal bool FirewallStorePersistentStore
	{
		get; set
		{
			// Prevent unchecking if the other one isn't checked
			if (!FirewallStoreGPO && !value) return;

			if (SP(ref field, value) && value)
			{
				FirewallStoreGPO = false;
			}
		}
	}

	/// <summary>
	/// The list of executable files selected by the user for firewall rule management.
	/// </summary>
	internal readonly UniqueStringObservableCollection SelectedFiles = [];

	// Column widths
	internal GridLength FWRuleColWidth1 { get; set => SP(ref field, value); }
	internal GridLength FWRuleColWidth2 { get; set => SP(ref field, value); }
	internal GridLength FWRuleColWidth3 { get; set => SP(ref field, value); }

	/// <summary>
	/// UI Search box value for firewall rules list.
	/// </summary>
	internal string? FirewallRulesSearchText
	{
		get; set
		{
			if (SPT(ref field, value))
			{
				FirewallRulesSearchTextChanged();
			}
		}
	}

	/// <summary>
	/// Compute dynamic column widths.
	/// </summary>
	private void ComputeColumnWidths()
	{
		double w1 = ListViewHelper.MeasureText(Atlas.GetStr("NameHeader/Text"));
		double w2 = ListViewHelper.MeasureText(Atlas.GetStr("DirectionHeader/Text"));
		double w3 = ListViewHelper.MeasureText(Atlas.GetStr("ActionHeader/Text"));

		foreach (FirewallRule v in FirewallRules)
		{
			w1 = ListViewHelper.MeasureText(v.DisplayString, w1);
			w2 = ListViewHelper.MeasureText(v.Direction, w2);
			w3 = ListViewHelper.MeasureText(v.Action, w3);
		}

		FWRuleColWidth1 = new(w1);
		FWRuleColWidth2 = new(w2);
		FWRuleColWidth3 = new(w3);
	}

	internal readonly RangedObservableCollection<FirewallRule> FirewallRules = [];
	private readonly List<FirewallRule> AllFirewallRules = [];

	/// <summary>
	/// Used to keep sort direction and last-sorted column.
	/// </summary>
	private ListViewHelper.SortState SortState { get; set; } = new();

	/// <summary>
	/// Controls whether the UI elements for the Firewall Management tab are enabled or disabled.
	/// </summary>
	internal bool ManagementUIIsEnabled
	{
		get; set
		{
			if (SP(ref field, value))
				ManagementProgressVisibility = value ? Visibility.Collapsed : Visibility.Visible;
		}
	} = true;

	/// <summary>
	/// Event handler for the UI button to select files.
	/// </summary>
	internal void SelectFiles()
	{
		try
		{
			ManagementUIIsEnabled = false;

			List<string> selectedFiles = FileDialogHelper.ShowMultipleFilePickerDialog(Atlas.ExecutablesPickerFilter);

			foreach (string item in CollectionsMarshal.AsSpan(selectedFiles))
			{
				SelectedFiles.Add(item);
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
		}
	}

	/// <summary>
	/// Event handler for the UI button to select folders.
	/// </summary>
	internal async void SelectFolders()
	{
		try
		{
			ManagementUIIsEnabled = false;

			List<string> selectedDirectories = FileDialogHelper.ShowMultipleDirectoryPickerDialog();

			if (selectedDirectories.Count == 0)
				return;

			await Task.Run(() =>
			{
				// Get all of the .exe files in the folders user selected.
				(IEnumerable<string>, int) detectedCatFiles = FileUtility.GetFilesFast(selectedDirectories, null, [".exe"]);

				_ = Atlas.AppDispatcher.TryEnqueue(() =>
				{
					foreach (string item in detectedCatFiles.Item1)
					{
						SelectedFiles.Add(item);
					}
				});

				MainInfoBar.WriteInfo($"Detected {detectedCatFiles.Item2} executable files in the folders you selected.");
			});
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Clears the list of selected files.
	/// </summary>
	internal void ClearSelectedFiles() => SelectedFiles.Clear();

	/// <summary>
	/// Event handler for the UI button to create firewall rules for the selected files.
	/// </summary>
	internal async void CreateFirewallRules()
	{
		try
		{
			ManagementUIIsEnabled = false;

			if (SelectedFiles.Count == 0)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("WindowsFirewallNoFilesSelectedWarningMessage"));
				return;
			}

			using IDisposable taskTracker = TaskTracking.RegisterOperation();

			await Task.Run(() => CreateProgramRules(
				files: SelectedFiles,
				inbound: FirewallDirectionInbound || FirewallDirectionBoth,
				outbound: FirewallDirectionOutbound || FirewallDirectionBoth,
				block: FirewallActionBlock,
				useGPOStore: FirewallStoreGPO,
				infoBar: MainInfoBar));

			await RetrieveFirewallRules_internal();

			MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("WindowsFirewallRulesCreatedSuccessMessage"), SelectedFiles.Count));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
		}
	}

	/// <summary>
	/// Creates the firewall rules for programs and makes them take effect. Must not run on the UI thread.
	/// </summary>
	/// <param name="files">The full paths of the programs.</param>
	/// <param name="inbound">Whether to create an inbound rule for each program.</param>
	/// <param name="outbound">Whether to create an outbound rule for each program.</param>
	/// <param name="block">If true, the rules block the programs. If false, they allow them.</param>
	/// <param name="useGPOStore">If true, the rules are saved in the Group Policy store. If false, in the Persistent Store.</param>
	/// <param name="infoBar">The InfoBar that shows the progress.</param>
	private static void CreateProgramRules(IEnumerable<string> files, bool inbound, bool outbound, bool block, bool useGPOStore, InfoBarSettings infoBar)
	{
		string action = block ? "block" : "allow";
		string store = useGPOStore ? "localhost" : "PersistentStore";

		foreach (string file in files)
		{
			string ruleNameInbound = $"{(block ? "Blocking" : "Allowing")}-{file}-Inbound";
			string ruleNameOutbound = $"{(block ? "Blocking" : "Allowing")}-{file}-Outbound";

			infoBar.WriteInfo(string.Format(Atlas.GetStr("WindowsFirewallCreateRuleForMessage"), file));

			if (inbound)
			{
				Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, $"""firewallprogram "{ruleNameInbound}" inbound {action} "{ruleNameInbound}" --program "{file}" --store "{store}" """));
			}

			if (outbound)
			{
				Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, $"""firewallprogram "{ruleNameOutbound}" outbound {action} "{ruleNameOutbound}" --program "{file}" --store "{store}" """));
			}
		}

		// Update policies to take effect immediately
		CSEMgr.RegisterCSEGuids();
	}

	/// <summary>
	/// Blocks one program in both directions through the Group Policy store. Suitable for other parts of the app that need this functionality.
	/// It does not use or change the options, selected files and rules list of the Firewall Management tab.
	/// </summary>
	/// <param name="file">The full path of the program.</param>
	/// <param name="infoBar">The InfoBar of the page that requested the block.</param>
	internal async Task BlockProgram(string file, InfoBarSettings infoBar)
	{
		// The Firewall Management tab disables its UI during each operation. Respect that so two operations never change the rules at once.
		if (!ManagementUIIsEnabled)
		{
			infoBar.WriteWarning($"Another firewall operation is still running. Try again when it is finished to block {file}.");
			return;
		}

		try
		{
			ManagementUIIsEnabled = false;

			using IDisposable taskTracker = TaskTracking.RegisterOperation();

			await Task.Run(() => CreateProgramRules(
				files: new string[] { file },
				inbound: true,
				outbound: true,
				block: true,
				useGPOStore: true,
				infoBar: infoBar));

			infoBar.WriteSuccess($"Created inbound and outbound firewall rules that block {file}. You can manage them in the Windows Firewall page.");
		}
		catch (Exception ex)
		{
			infoBar.WriteError(ex, file);
		}
		finally
		{
			ManagementUIIsEnabled = true;
		}
	}

	/// <summary>
	/// List of Dual-Use programs that could be used maliciously.
	/// </summary>
	private static readonly List<string> DualUsePrograms =
	[
		@"C:\Windows\System32\bitsadmin.exe",
		@"C:\Windows\System32\certreq.exe",
		@"C:\Windows\System32\certutil.exe",
		@"C:\Windows\System32\cmstp.exe",
		@"C:\Windows\System32\cmd.exe",
		@"C:\Windows\System32\cscript.exe",
		@"C:\Windows\System32\forfiles.exe",
		@"C:\Windows\hh.exe",
		@"C:\Windows\System32\mshta.exe",
		@"C:\Windows\System32\msiexec.exe",
		@"C:\Windows\System32\netsh.exe",
		@"C:\Windows\System32\presentationhost.exe",
		@"C:\Windows\System32\reg.exe",
		@"C:\Windows\System32\regsvr32.exe",
		@"C:\Windows\System32\rundll32.exe",
		@"C:\Windows\System32\schtasks.exe",
		@"C:\Windows\System32\wscript.exe",
		@"C:\Windows\System32\wmic.exe",
		@"C:\Windows\System32\xwizard.exe",
		@"C:\Windows\SysWOW64\bitsadmin.exe",
		@"C:\Windows\SysWOW64\certreq.exe",
		@"C:\Windows\SysWOW64\certutil.exe",
		@"C:\Windows\SysWOW64\cmstp.exe",
		@"C:\Windows\SysWOW64\cmd.exe",
		@"C:\Windows\SysWOW64\cscript.exe",
		@"C:\Windows\SysWOW64\forfiles.exe",
		@"C:\Windows\SysWOW64\hh.exe",
		@"C:\Windows\SysWOW64\mshta.exe",
		@"C:\Windows\SysWOW64\msiexec.exe",
		@"C:\Windows\SysWOW64\netsh.exe",
		@"C:\Windows\SysWOW64\presentationhost.exe",
		@"C:\Windows\SysWOW64\reg.exe",
		@"C:\Windows\SysWOW64\regsvr32.exe",
		@"C:\Windows\SysWOW64\rundll32.exe",
		@"C:\Windows\SysWOW64\schtasks.exe",
		@"C:\Windows\SysWOW64\wscript.exe",
		@"C:\Windows\SysWOW64\wmic.exe",
		@"C:\Windows\SysWOW64\xwizard.exe",
		@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
	];

	/// <summary>
	/// Event handler for the UI button to block dual-use binaries in the firewall.
	/// </summary>
	internal async void BlockDualUseBinariesInFirewall()
	{
		try
		{
			ManagementUIIsEnabled = false;

			using IDisposable taskTracker = TaskTracking.RegisterOperation();

			await Task.Run(() =>
			{
				foreach (string file in CollectionsMarshal.AsSpan(DualUsePrograms))
				{
					string ruleNameInbound = $"BlockingDualUseProgram-{file}-Inbound";
					string ruleNameOutbound = $"BlockingDualUseProgram-{file}-Outbound";

					MainInfoBar.WriteInfo(string.Format(Atlas.GetStr("WindowsFirewallCreateRuleForMessage"), file));

					Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, $"""firewallprogram "{ruleNameInbound}" inbound block "{ruleNameInbound}" --program "{file}" """));
					Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, $"""firewallprogram "{ruleNameOutbound}" outbound block "{ruleNameOutbound}" --program "{file}" """));
				}

				// Update policies to take effect immediately
				CSEMgr.RegisterCSEGuids();
			});

			await RetrieveFirewallRules_internal();

			MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("WindowsFirewallRulesCreatedSuccessMessage"), DualUsePrograms.Count));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
		}
	}

	/// <summary>
	/// Event handler for the button that retrieves all of the Firewall rules made by Harden System Security app.
	/// </summary>
	internal async void RetrieveFirewallRules() => await RetrieveFirewallRules_internal();

	/// <summary>
	/// Retrieve the Firewall rules managed by the app.
	/// </summary>
	private async Task RetrieveFirewallRules_internal()
	{
		try
		{
			ManagementUIIsEnabled = false;

			// Clear current data so repeated retrieval doesn't duplicate rows.
			ClearFirewallRulesListInternal();

			List<FirewallRule>? firewallRules = await Task.Run(static () =>
			{
				string rulesOutput = QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, "firewallprogramlist");

				return JsonSerializer.Deserialize(rulesOutput, FirewallRuleJSONContext.Default.ListFirewallRule);
			});

			if (firewallRules is not null)
			{
				FirewallRules.AddRange(firewallRules);
				AllFirewallRules.AddRange(firewallRules);

				ComputeColumnWidths();

				MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("SuccessfullyRetrievedFirewallRulesMessage"), FirewallRules.Count));
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
		}
	}

	/// <summary>
	/// Deletes a Firewall rule using rule Name.
	/// </summary>
	private static void DeleteFirewallRule(string ruleName) =>
		Logger.Write(QuantumRelayHSS.Client.RunCommand(Atlas.ComManagerProcessPath, $"""firewalldelete "{ruleName}" """));

	#region Search

	/// <summary>
	/// Search callback for firewall rules.
	/// </summary>
	private void FirewallRulesSearchTextChanged()
	{
		string? searchTerm = FirewallRulesSearchText?.Trim();
		if (searchTerm is null)
		{
			return;
		}

		ScrollViewer? sv = ListViewHelper.GetScrollViewerFromCache(ListViewHelper.ListViewsRegistry.Firewall_Management);

		double? savedHorizontal = null;
		if (sv is not null)
		{
			savedHorizontal = sv.HorizontalOffset;
		}

		List<FirewallRule> filteredResults = [];
		foreach (FirewallRule rule in CollectionsMarshal.AsSpan(AllFirewallRules))
		{
			if (rule.DisplayString.Contains(searchTerm, StringComparison.OrdinalIgnoreCase) ||
				rule.Direction.Contains(searchTerm, StringComparison.OrdinalIgnoreCase) ||
				rule.Action.Contains(searchTerm, StringComparison.OrdinalIgnoreCase))
			{
				filteredResults.Add(rule);
			}
		}

		FirewallRules.Clear();
		FirewallRules.AddRange(filteredResults);

		ComputeColumnWidths();

		_ = sv?.ChangeView(savedHorizontal, null, null, disableAnimation: false);
	}

	#endregion

	#region Sort

	/// <summary>
	/// Mapping of sortable / copyable fields for FirewallRule.
	/// </summary>
	private static readonly FrozenDictionary<string, (string Label, Func<FirewallRule, object?> Getter)> _firewallRuleMappings =
		new Dictionary<string, (string Label, Func<FirewallRule, object?> Getter)>(StringComparer.OrdinalIgnoreCase)
		{
			{ "DisplayString", (Atlas.GetStr("NameHeader/Text"),      static r => r.DisplayString) },
			{ "Direction",    (Atlas.GetStr("DirectionHeader/Text"), static r => r.Direction) },
			{ "Action",       (Atlas.GetStr("ActionHeader/Text"),    static r => r.Action) }
		}.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

	/// <summary>
	/// Column sorting handler for the Firewall rules ListView header buttons.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Button))]
	internal void HeaderColumnSortingButton_Click(object sender, RoutedEventArgs e)
	{
		if (sender is Button button &&
			button.Tag is string key &&
			_firewallRuleMappings.TryGetValue(key, out (string Label, Func<FirewallRule, object?> Getter) mapping))
		{
			ListViewHelper.SortColumn(
				mapping.Getter,
				FirewallRulesSearchText,
				AllFirewallRules,
				FirewallRules,
				SortState,
				key,
				regKey: ListViewHelper.ListViewsRegistry.Firewall_Management);
		}
	}

	#endregion

	#region Copy

	/// <summary>
	/// Converts selected FirewallRule rows to text.
	/// </summary>
	internal void CopySelectedFirewallRules_Click()
	{
		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.Firewall_Management);
		if (lv is null) return;

		if (lv.SelectedItems.Count > 0)
		{
			ListViewHelper.ConvertRowToText(lv.SelectedItems, _firewallRuleMappings);
		}
	}

	/// <summary>
	/// Copy a single property of the current selection.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(MenuFlyoutItem))]
	internal void CopyFirewallRuleProperty_Click(object sender, RoutedEventArgs e)
	{
		MenuFlyoutItem menuItem = (MenuFlyoutItem)sender;
		string key = (string)menuItem.Tag;

		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.Firewall_Management);
		if (lv is null) return;

		if (_firewallRuleMappings.TryGetValue(key, out (string Label, Func<FirewallRule, object?> Getter) map))
		{
			ListViewHelper.CopyToClipboard<FirewallRule>(ci => map.Getter(ci)?.ToString(), lv);
		}
	}

	#endregion

	#region Delete

	/// <summary>
	/// Deletes the selected firewall rules (uses rule.Name, not DisplayString), then refreshes.
	/// </summary>
	internal async void DeleteSelectedFirewallRules_Click()
	{
		ListView? lv = ListViewHelper.GetListViewFromCache(ListViewHelper.ListViewsRegistry.Firewall_Management);

		if (lv is null || lv.SelectedItems.Count == 0)
		{
			MainInfoBar.WriteWarning("No firewall rules selected for deletion.");
			return;
		}

		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			List<FirewallRule> rulesToDelete = [];
			foreach (object item in lv.SelectedItems)
			{
				if (item is FirewallRule rule)
				{
					rulesToDelete.Add(rule);
				}
			}

			if (rulesToDelete.Count == 0)
			{
				MainInfoBar.WriteWarning("No firewall rules selected for deletion.");
				return;
			}

			await Task.Run(() =>
			{
				foreach (FirewallRule rule in CollectionsMarshal.AsSpan(rulesToDelete))
				{
					DeleteFirewallRule(rule.Name);
				}

				// Update policies to take effect immediately
				CSEMgr.RegisterCSEGuids();
			});

			await RetrieveFirewallRules_internal();

			MainInfoBar.WriteSuccess($"Successfully deleted {rulesToDelete.Count} firewall rules.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			MainInfoBar.IsClosable = true;
			ManagementUIIsEnabled = true;
		}
	}

	#endregion

	#region Helpers

	/// <summary>
	/// Clears firewall rules collection and resets search text.
	/// </summary>
	private void ClearFirewallRulesListInternal()
	{
		FirewallRules.Clear();
		AllFirewallRules.Clear();
		FirewallRulesSearchText = null;
		ComputeColumnWidths();
	}

	#endregion

	/// <summary>
	/// Event handler for the UI to export Local Firewall rules.
	/// </summary>
	internal async void ExportLocalFirewallRules() => await ExportFirewallRules(false);

	/// <summary>
	/// Event handler for the UI to export GPO-defined Firewall rules.
	/// </summary>
	internal async void ExportGPOFirewallRules() => await ExportFirewallRules(true);

	/// <summary>
	/// Helper to Export Firewall rules from different stores.
	/// </summary>
	/// <param name="isGpo">If true, exports GPO-defined rules. If false, exports local Firewall rules.</param>
	private async Task ExportFirewallRules(bool isGpo)
	{
		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			string defaultFileName = isGpo ? "GPO_Firewall_Rules.wfw" : "Local_Firewall_Rules.wfw";

			string? saveLocation = FileDialogHelper.ShowSaveFileDialog(
				"Windows Firewall Policy|*.wfw", defaultFileName);

			if (string.IsNullOrEmpty(saveLocation))
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			await Task.Run(() => Firewall.ExportFirewallPolicy(saveLocation, isGpo));

			MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("FirewallExportSuccess"), isGpo ? "GPO" : "Local", saveLocation));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Imports local firewall rules.
	/// </summary>
	internal async void ImportLocalFirewallRules() => await ImportFirewallRules(false);

	/// <summary>
	/// Imports GPO firewall rules.
	/// </summary>
	internal async void ImportGPOFirewallRules() => await ImportFirewallRules(true);

	/// <summary>
	/// Imports firewall rules to different stores.
	/// </summary>
	private async Task ImportFirewallRules(bool isGpo)
	{
		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			string? fileLocation = FileDialogHelper.ShowFilePickerDialog("Windows Firewall Policy|*.wfw");

			if (string.IsNullOrEmpty(fileLocation))
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			using AppControlManager.CustomUIElements.ContentDialogV2 dialog = new()
			{
				Title = isGpo ? Atlas.GetStr("ImportGPOFirewallRulesTitle") : Atlas.GetStr("ImportLocalFirewallRulesTitle"),
				Content = string.Format(Atlas.GetStr("ImportFirewallRulesWarning"), Path.GetFileName(fileLocation)),
				CloseButtonText = Atlas.GetStr("Cancel"),
				PrimaryButtonText = Atlas.GetStr("ImportButtonText"),
				DefaultButton = ContentDialogButton.Close
			};

			ContentDialogResult result = await dialog.ShowAsync();

			if (result is not ContentDialogResult.Primary)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			await Task.Run(() => Firewall.ImportFirewallPolicy(fileLocation, isGpo));

			MainInfoBar.WriteSuccess(string.Format(Atlas.GetStr("FirewallImportSuccess"), isGpo ? "GPO" : "Local"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Restores default Firewall rules for the local store.
	/// </summary>
	internal async void RestoreDefaultFirewallRules()
	{
		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			using AppControlManager.CustomUIElements.ContentDialogV2 dialog = new()
			{
				Title = Atlas.GetStr("RestoreLocalFirewallRulesTitle"),
				Content = Atlas.GetStr("RestoreLocalFirewallRulesWarning"),
				CloseButtonText = Atlas.GetStr("Cancel"),
				PrimaryButtonText = Atlas.GetStr("RestoreDefaultsButtonText"),
				DefaultButton = ContentDialogButton.Close
			};

			ContentDialogResult result = await dialog.ShowAsync();

			if (result is not ContentDialogResult.Primary)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			await Task.Run(Firewall.RestoreDefaultFirewallPolicy);

			MainInfoBar.WriteSuccess(Atlas.GetStr("FirewallRestoreSuccess"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Deletes all Firewall rules from the Local store.
	/// </summary>
	internal async void DeleteAllLocalFirewallRules()
	{
		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			using AppControlManager.CustomUIElements.ContentDialogV2 dialog = new()
			{
				Title = Atlas.GetStr("DeleteAllLocalFirewallRulesTitle"),
				Content = Atlas.GetStr("DeleteAllLocalFirewallRulesWarning"),
				CloseButtonText = Atlas.GetStr("Cancel"),
				PrimaryButtonText = Atlas.GetStr("DeleteAllButtonText"),
				DefaultButton = ContentDialogButton.Close
			};

			ContentDialogResult result = await dialog.ShowAsync();

			if (result is not ContentDialogResult.Primary)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			await Task.Run(static () => Firewall.DeleteAllFirewallRules(FW_STORE_TYPE.LOCAL));

			MainInfoBar.WriteSuccess(Atlas.GetStr("FirewallDeleteSuccess"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	/// <summary>
	/// Deletes all Firewall rules from the GPO store.
	/// </summary>
	internal async void DeleteAllGPOFirewallRules()
	{
		try
		{
			ManagementUIIsEnabled = false;
			MainInfoBar.IsClosable = false;

			using AppControlManager.CustomUIElements.ContentDialogV2 dialog = new()
			{
				Title = Atlas.GetStr("DeleteAllGPOFirewallRulesTitle"),
				Content = Atlas.GetStr("DeleteAllGPOFirewallRulesWarning"),
				CloseButtonText = Atlas.GetStr("Cancel"),
				PrimaryButtonText = Atlas.GetStr("DeleteAllButtonText"),
				DefaultButton = ContentDialogButton.Close
			};

			ContentDialogResult result = await dialog.ShowAsync();

			if (result is not ContentDialogResult.Primary)
			{
				MainInfoBar.WriteWarning(Atlas.GetStr("OperationCancelledMsg"));
				return;
			}

			await Task.Run(static () => Firewall.DeleteAllFirewallRules(FW_STORE_TYPE.GPO));

			await RetrieveFirewallRules_internal();

			MainInfoBar.WriteSuccess(Atlas.GetStr("FirewallDeleteSuccess"));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			ManagementUIIsEnabled = true;
			MainInfoBar.IsClosable = true;
		}
	}

	#endregion
}
