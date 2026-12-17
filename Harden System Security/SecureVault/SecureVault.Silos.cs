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

using System.ComponentModel;
using HardenSystemSecurity.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.System;
using WinRT;

namespace HardenSystemSecurity.Pages.Extras;

/// <summary>
/// The Silos section of the Secure Vault page and the selector bar that switches between the Tokens and the Silos sections.
/// Everything the Silos section does is implemented in <see cref="SecureVaultSilosVM"/>, which outlives the page.
/// This part of the page only forwards what can't be bound directly in XAML, and drives the connected animations.
/// </summary>
internal sealed partial class SecureVault
{
	// Keys of the connected animations between the icon of a silo tile and the header of the opened silo.
	private const string SiloOpenAnimationKey = "SecureVaultSiloOpen";
	private const string SiloBackAnimationKey = "SecureVaultSiloBack";

	// The x:Name of the icon inside the item template of the silo tiles.
	private const string SiloTileIconName = "SiloTileIcon";

	// The silo that was open when the user went back, so the back animation lands on its tile.
	private SiloItem? lastBrowsedSilo;

	private SecureVaultSilosVM SilosVM => ViewModelProvider.SecureVaultSilosVM;

	private bool IsTokensSectionSelected => SilosVM.SelectedSectionIndex == 0;

	private Visibility TokensSectionVisibility => IsTokensSectionSelected ? Visibility.Visible : Visibility.Collapsed;

	private Visibility SilosSectionVisibility => IsTokensSectionSelected ? Visibility.Collapsed : Visibility.Visible;

	#region Section selection

	/// <summary>
	/// Selects the section that was displayed the last time the page was open.
	/// </summary>
	private void SectionSelectorBar_Loaded()
	{
		SelectRememberedSection();

		// The section can also be changed by the ViewModel, for example when a silo is opened from File Explorer while the page is open.
		SilosVM.PropertyChanged -= SilosVM_PropertyChanged;
		SilosVM.PropertyChanged += SilosVM_PropertyChanged;
	}

	private void SectionSelectorBar_Unloaded() => SilosVM.PropertyChanged -= SilosVM_PropertyChanged;

	private void SelectRememberedSection() => (IsTokensSectionSelected ? TokensSelectorBarItem : SilosSelectorBarItem).IsSelected = true;

	private void SilosVM_PropertyChanged(object? sender, PropertyChangedEventArgs e)
	{
		if (string.Equals(e.PropertyName, nameof(SecureVaultSilosVM.SelectedSectionIndex), StringComparison.Ordinal))
			SelectRememberedSection();
	}

	private void SectionSelectorBar_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
	{
		// Nothing is selected while the selector bar is initializing, which must not change the remembered section.
		if (sender.SelectedItem is null)
			return;

		SilosVM.SelectedSectionIndex = string.Equals(sender.SelectedItem.Tag as string, "Silos", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
		RaisePropertyChanged(nameof(TokensSectionVisibility));
		RaisePropertyChanged(nameof(SilosSectionVisibility));
	}

	#endregion

	#region View transitions

	/// <summary>
	/// The ViewModel outlives the page, so the page only listens to it while it is loaded.
	/// </summary>
	private void SilosSectionRoot_Loaded()
	{
		SilosVM.BrowserOpening -= OnSiloBrowserOpening;
		SilosVM.BrowserClosing -= OnSiloBrowserClosing;
		SilosVM.BrowserOpening += OnSiloBrowserOpening;
		SilosVM.BrowserClosing += OnSiloBrowserClosing;
	}

	private void SilosSectionRoot_Unloaded()
	{
		SilosVM.BrowserOpening -= OnSiloBrowserOpening;
		SilosVM.BrowserClosing -= OnSiloBrowserClosing;
		lastBrowsedSilo = null;
	}

	/// <summary>
	/// Captures the icon of the clicked tile before the list of silos is unloaded. The connected animation then flies it
	/// into the header of the opened silo. When the tile isn't on screen, for example while the Tokens section is shown,
	/// no animation is prepared and the view simply plays its entrance transition.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(GridViewItem))]
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private void OnSiloBrowserOpening(SiloItem silo)
	{
		if (SilosGridView is null || IsTokensSectionSelected)
			return;

		try
		{
			// The tile of a silo that was just created or opened may not be realized yet.
			if (SilosGridView.ContainerFromItem(silo) is not GridViewItem container ||
				container.ContentTemplateRoot is not FrameworkElement templateRoot ||
				templateRoot.FindName(SiloTileIconName) is not FrameworkElement { IsLoaded: true } icon)
				return;

			_ = ConnectedAnimationService.GetForCurrentView().PrepareToAnimate(SiloOpenAnimationKey, icon);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// Starts the connected animation once the content of the silo is on screen. An animation that was not prepared or
	/// can't start is simply skipped by the system, so the view never stays in an intermediate state.
	/// </summary>
	private void BrowserView_Loaded()
	{
		ConnectedAnimation? animation = ConnectedAnimationService.GetForCurrentView().GetAnimation(SiloOpenAnimationKey);
		if (animation is null)
			return;

		if (BrowserSiloIcon is null || !animation.TryStart(BrowserSiloIcon))
			animation.Cancel();
	}

	/// <summary>
	/// Captures the icon in the header of the opened silo before the content is unloaded, so it can fly back into the tile.
	/// </summary>
	private void OnSiloBrowserClosing(SiloItem silo)
	{
		lastBrowsedSilo = silo;
		if (BrowserSiloIcon is null || IsTokensSectionSelected)
			return;

		try
		{
			_ = ConnectedAnimationService.GetForCurrentView().PrepareToAnimate(SiloBackAnimationKey, BrowserSiloIcon);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// Lands the back animation on the tile of the silo that was open.
	/// </summary>
	private async void SilosGridView_Loaded()
	{
		SiloItem? silo = lastBrowsedSilo;
		lastBrowsedSilo = null;
		ConnectedAnimation? animation = ConnectedAnimationService.GetForCurrentView().GetAnimation(SiloBackAnimationKey);
		if (animation is null)
			return;

		try
		{
			if (silo is null || SilosGridView is null || !SilosVM.Silos.Contains(silo))
			{
				animation.Cancel();
				return;
			}

			SilosGridView.ScrollIntoView(silo);
			_ = await SilosGridView.TryStartConnectedAnimationAsync(animation, silo, SiloTileIconName);
		}
		catch (Exception ex)
		{
			animation.Cancel();
			Logger.Write(ex);
		}
	}

	private void BackToSilos_Click() => SilosVM.BackToSilos();

	#endregion

	#region Settings of the silos view

	/// <summary>
	/// A Flyout stays open when a button in it is clicked, and the Settings flyout would cover the progress bar and the message of the command,
	/// so it closes before the command runs.
	/// </summary>
	private void RemoveSiloDriveSetup_Click()
	{
		SilosSettingsFlyout?.Hide();
		SilosVM.RemoveDriveSetup_Click();
	}

	/// <summary>
	/// Closes the Settings flyout first, as <see cref="RemoveSiloDriveSetup_Click"/> does.
	/// </summary>
	private void RunSiloDriveSelfTest_Click()
	{
		SilosSettingsFlyout?.Hide();
		SilosVM.RunDriveSelfTest_Click();
	}

	#endregion

	#region Content of the opened silo

	private void ListLayoutButton_Click()
	{
		SilosVM.SetGridLayout(false);
		ClearEntrySelections();
	}

	private void GridLayoutButton_Click()
	{
		SilosVM.SetGridLayout(true);
		ClearEntrySelections();
	}

	/// <summary>
	/// The hidden layout must not keep a selection that the visible one doesn't show.
	/// </summary>
	private void ClearEntrySelections()
	{
		SiloEntriesListView?.SelectedItems.Clear();
		SiloEntriesGridView?.SelectedItems.Clear();
	}

	/// <summary>
	/// The selection of a list can't be bound, so it is passed to the ViewModel whenever it changes.
	/// The list and the grid share this handler.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(ListViewBase))]
	private void SiloEntries_SelectionChanged(object sender, SelectionChangedEventArgs args)
	{
		if (sender is ListViewBase view && view.Visibility == Visibility.Visible)
			SilosVM.UpdateSelectedEntries(view.SelectedItems);
	}

	/// <summary>
	/// Double-clicking a folder opens it, and double-clicking a file shows it in the viewer of the app.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(ListViewBase))]
	private void SiloEntries_DoubleTapped(object sender, DoubleTappedRoutedEventArgs args)
	{
		if (sender is ListViewBase view)
			_ = OpenSelectedSiloEntry(view);
	}

	/// <summary>
	/// Pressing Enter opens the selected folder or file, and Backspace goes up one folder like in File Explorer.
	/// Pressing Delete removes the selected entries, and F2 renames the selected entry if there is only one.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(ListViewBase))]
	private void SiloEntries_KeyDown(object sender, KeyRoutedEventArgs args)
	{
		if (args.Key == VirtualKey.Enter && sender is ListViewBase view)
		{
			// A held key doesn't reopen the file after its viewer was closed with the same key.
			args.Handled = args.KeyStatus.WasKeyDown || OpenSelectedSiloEntry(view);
		}
		else if (args.Key == VirtualKey.Back && SilosVM.CanNavigateUp)
		{
			args.Handled = true;
			SilosVM.NavigateUp_Click();
		}
		else if (args.Key == VirtualKey.Delete && SilosVM.HasSelectedEntries)
		{
			args.Handled = true;
			if (!args.KeyStatus.WasKeyDown)
				SilosVM.RemoveSelected_Click();
		}
		else if (args.Key == VirtualKey.F2 && SilosVM.HasSingleSelectedEntry)
		{
			args.Handled = true;
			if (!args.KeyStatus.WasKeyDown)
				SilosVM.RenameSelected_Click();
		}
	}

	private bool OpenSelectedSiloEntry(ListViewBase view)
	{
		if (view.SelectedItems.Count != 1 || view.SelectedItem is not SiloEntryItem entry)
			return false;

		if (entry.IsFolder)
			SilosVM.OpenFolder(entry);
		else
			SilosVM.OpenFile(entry);
		return true;
	}

	/// <summary>
	/// Loads the thumbnail when an item of the list or the grid is shown.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Image))]
	private async void SiloThumbnail_Loaded(object sender, RoutedEventArgs e)
	{
		if (sender is Image image)
			await SilosVM.LoadThumbnailAsync(image);
	}

	/// <summary>
	/// Virtualized containers are reused for other entries, so the previous thumbnail is cleared right away and the new one is loaded.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Image))]
	private async void SiloThumbnail_DataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args)
	{
		if (sender is not Image image)
			return;

		image.Source = null;
		if (image.IsLoaded)
			await SilosVM.LoadThumbnailAsync(image);
	}

	#endregion
}
