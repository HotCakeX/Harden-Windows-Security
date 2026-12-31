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
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using AppControlManager.ViewModels;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Graphics;
using WinRT;

#if APP_CONTROL_MANAGER
namespace AppControlManager.WindowComponents;
#endif
#if HARDEN_SYSTEM_SECURITY
using AppControlManager.WindowComponents;
using HardenSystemSecurity.ViewModels;
namespace HardenSystemSecurity.WindowComponents;
#endif

internal sealed class NavigationService
{
	internal readonly MainWindowVM mainWindowVM;
	private bool NavItemsHaveBeenCollected;

	/// <summary>
	/// Stores the ID of the MUnit that needs to be highlighted after navigation.
	/// Consumed by CustomUIElements.MUnitListViewControl
	/// </summary>
	internal static Guid? PendingNavigationTargetId { get; set; }

#if APP_CONTROL_MANAGER
	private readonly SidebarVM sidebarVM;

	internal NavigationService(MainWindowVM _MainWindowVM, SidebarVM _SidebarVM)
	{
		mainWindowVM = _MainWindowVM;
		sidebarVM = _SidebarVM;
	}
#endif

#if HARDEN_SYSTEM_SECURITY
	internal NavigationService(MainWindowVM _MainWindowVM) => mainWindowVM = _MainWindowVM;
#endif

	/// <summary>
	/// The Frame of the active tab.
	/// </summary>
	private Frame? _frame;
	private NavigationView? MainNavigation;

	/// <summary>
	/// Every open page has its own Frame. The Frames of the inactive tabs are only collapsed so their pages stay alive and loaded.
	/// </summary>
	private readonly List<(TabViewItem Item, Frame Frame)> _tabs = [];
	private Grid? _frameHost;
	private TabView? _tabStrip;

	/// <summary>
	/// The context menu shared by all of the main navigation items.
	/// </summary>
	private MenuFlyout? _navItemContextMenu;

	/// <summary>
	/// Called once (from MainWindow) to supply the necessary elements.
	/// </summary>
	internal void Initialize(Grid frameHost, TabView tabStrip, NavigationView mainNavigation, MenuFlyout navItemContextMenu)
	{
		_frameHost = frameHost;
		_tabStrip = tabStrip;
		MainNavigation = mainNavigation;
		_navItemContextMenu = navItemContextMenu;

		if (!NavItemsHaveBeenCollected)
		{
			CollectNavigationItems();
			NavItemsHaveBeenCollected = true;
		}

		AddTab();
	}

	/// <summary>
	/// Adds the context menu to the Settings item, which the NavigationView only creates once its template is applied.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(NavigationViewItem))]
	internal void AddContextMenuToSettingsItem()
	{
		if (MainNavigation?.SettingsItem is NavigationViewItem settingsItem)
		{
			settingsItem.ContextFlyout = _navItemContextMenu;
		}
	}

	/// <summary>
	/// Releases references to the MainWindow visual tree.
	/// </summary>
	internal void Uninitialize()
	{
		foreach ((_, Frame frame) in _tabs)
		{
			frame.BackStack.Clear();
			frame.Content = null;
		}
		_tabs.Clear();
		_frame = null;
		_frameHost = null;
		_tabStrip = null;
		_navItemContextMenu = null;
		MainNavigation = null;
		mainWindowVM.NavViewSelectedItem = null;
		mainWindowVM.allNavigationItems.Clear();
		MainWindowVM.PageTypeToNavItem = null;
		NavItemsHaveBeenCollected = false;
	}

	#region Tabs

	/// <summary>
	/// Creates the icon of a tab from the icon of the page's navigation item, or the navigation item of the section the page belongs to.
	/// A new IconSource is created because an IconElement can only have one parent.
	/// Animated icons are displayed without their animations.
	/// </summary>
	/// <param name="pageType">The type of the page displayed in the tab.</param>
	/// <param name="info">The breadcrumb mapping of the page.</param>
	[DynamicWindowsRuntimeCast(typeof(BitmapIcon))]
	[DynamicWindowsRuntimeCast(typeof(FontIcon))]
	[DynamicWindowsRuntimeCast(typeof(SymbolIcon))]
	[DynamicWindowsRuntimeCast(typeof(PathIcon))]
	[DynamicWindowsRuntimeCast(typeof(ImageIcon))]
	[DynamicWindowsRuntimeCast(typeof(AnimatedIcon))]
	private static IconSource? GetTabIcon(Type pageType, PageTitleMap info)
	{
		// The auto-created Settings item is not part of the navigation items map
		if (Equals(info.Pages[0], typeof(Pages.Settings)))
			return new SymbolIconSource { Symbol = Symbol.Setting };

		if (MainWindowVM.PageTypeToNavItem is null ||
			(!MainWindowVM.PageTypeToNavItem.TryGetValue(pageType, out NavigationViewItem? navItem) &&
			!MainWindowVM.PageTypeToNavItem.TryGetValue(info.Pages[0], out navItem)))
			return null;

		return navItem.Icon switch
		{
			BitmapIcon b => new BitmapIconSource { UriSource = b.UriSource, ShowAsMonochrome = b.ShowAsMonochrome },
			FontIcon f => new FontIconSource { Glyph = f.Glyph, FontFamily = f.FontFamily, Foreground = f.Foreground },
			SymbolIcon s => new SymbolIconSource { Symbol = s.Symbol },
			PathIcon p => new PathIconSource { Data = p.Data, Foreground = p.Foreground },
			ImageIcon i => new ImageIconSource { ImageSource = i.Source },
			AnimatedIcon a => new AnimatedIconSource { Source = a.Source, FallbackIconSource = a.FallbackIconSource },
			_ => null
		};
	}

	/// <summary>
	/// Updates the icons of all tabs in the main window's TabView. Used after the icons of the navigation items change.
	/// </summary>
	internal void RefreshTabIcons()
	{
		foreach ((TabViewItem item, Frame frame) in _tabs)
		{
			if (frame.CurrentSourcePageType is Type pageType && mainWindowVM.breadCrumbMappingsV2.TryGetValue(pageType, out PageTitleMap? info))
			{
				item.IconSource = GetTabIcon(pageType, info);
			}
		}
	}

	/// <summary>
	/// Adds an empty tab and makes it the active one.
	/// </summary>
	private void AddTab()
	{
		if (_frameHost is null || _tabStrip is null) return;

		Frame frame = new()
		{
			// Global margin settings for every page's content
			Margin = new Thickness(10),
			// It is 10 by default when printed here -> "Microsoft.WindowsAppSDK.WinUI" Version="2.2.1"
			CacheSize = 1
		};
		AutomationProperties.SetLandmarkType(frame, AutomationLandmarkType.Main);
		frame.Navigated += (_, _) => UpdateHeaderFromCurrentPage();

		TabViewItem item = new();
		_tabs.Add((item, frame));
		_frameHost.Children.Add(frame);
		_tabStrip.TabItems.Add(item);

		ActivateTab(_tabs.Count - 1);
	}

	/// <summary>
	/// Shows the page of a tab and updates the rest of the UI for it. No navigation happens.
	/// </summary>
	private void ActivateTab(int index)
	{
		if (_tabStrip is null) return;

		(TabViewItem activeItem, _frame) = _tabs[index];

		foreach ((_, Frame frame) in _tabs)
		{
			frame.Visibility = ReferenceEquals(frame, _frame) ? Visibility.Visible : Visibility.Collapsed;
		}

		_tabStrip.SelectedItem = activeItem;
		_tabStrip.Visibility = _tabs.Count > 1 ? Visibility.Visible : Visibility.Collapsed;

		// A new tab is still empty at this point. The navigation to its page updates the rest of the UI.
		if (_frame.Content is null) return;

#if APP_CONTROL_MANAGER
		AffectPagesAnimatedIconsVisibilities(_frame);
#endif
		UpdateHeaderFromCurrentPage();
		SetCrumbBar(_frame.CurrentSourcePageType);
	}

	/// <summary>
	/// Switches to the tab that has the page open, if there is one, so that no page is ever open twice.
	/// </summary>
	private bool SwitchToOpenPage(Type pageType)
	{
		int index = _tabs.FindIndex(tab => Equals(tab.Frame.CurrentSourcePageType, pageType));

		if (index < 0) return false;

		ActivateTab(index);
		return true;
	}

	/// <summary>
	/// Event handler for when the user selects a tab.
	/// </summary>
	internal void TabStrip_SelectionChanged(object sender, SelectionChangedEventArgs args)
	{
		int index = _tabs.FindIndex(tab => ReferenceEquals(tab.Item, _tabStrip?.SelectedItem));

		// Ignore the selections made by ActivateTab
		if (index >= 0 && !ReferenceEquals(_tabs[index].Frame, _frame))
		{
			ActivateTab(index);
		}
	}

	/// <summary>
	/// Event handler for when the close button of a tab is pressed.
	/// </summary>
	internal void TabStrip_TabCloseRequested(TabView sender, TabViewTabCloseRequestedEventArgs args)
	{
		int index = _tabs.FindIndex(tab => ReferenceEquals(tab.Item, args.Tab));

		// The only remaining page can't be closed
		if (index < 0 || _tabs.Count is 1) return;

		(TabViewItem item, Frame frame) = _tabs[index];
		_tabs.RemoveAt(index);

		// Leave the page the same way as any other navigation, so that its OnNavigatingFrom and OnNavigatedFrom run and it can clean up.
		_ = frame.Navigate(typeof(Page), null, new SuppressNavigationTransitionInfo());
		_ = _frameHost?.Children.Remove(frame);

		// Closing the active tab activates the one next to it. Otherwise the active tab remains the same.
		ActivateTab(ReferenceEquals(frame, _frame) ? Math.Min(index, _tabs.Count - 1) : _tabs.FindIndex(tab => ReferenceEquals(tab.Frame, _frame)));

		_ = sender.TabItems.Remove(item);
	}

	/// <summary>
	/// Event handler for the context menu of the main navigation items.
	/// </summary>
	internal async void OpenInNewTab_Click(object sender, RoutedEventArgs args)
	{
		try
		{
			// The target is the navigation item that was right-clicked
			await Navigate(null, _navItemContextMenu?.Target?.Tag?.ToString(), openInNewTab: true);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	#endregion

#if APP_CONTROL_MANAGER
	/// <summary>
	/// Event handler to change visibility of the AnimatedIcons on the currently visible page in the frame
	/// It is called by the Sidebar's Browse/Clear buttons' event handlers
	/// </summary>
	internal void AffectPagesAnimatedIconsVisibilitiesEx(bool on)
	{
		// Decide the visibility to set the animated icons to based on the parameter
		Visibility visibility = on ? Visibility.Visible : Visibility.Collapsed;

		if (_frame is null || MainNavigation is null)
			throw new InvalidOperationException("NavigationService has not been initialized.");

		if (_frame.Content is IAnimatedIconsManager currentPage)
		{
			currentPage.SetVisibility(visibility);

			// Set the visibility of the AnimatedIcon on Sidebar's Select button for Unsigned policy
			sidebarVM.SidebarBasePolicySelectButtonLightAnimatedIconVisibility = visibility;
		}
	}

	/// <summary>
	/// This method is called via the methods responsible for Navigations.
	/// </summary>
	internal void AffectPagesAnimatedIconsVisibilities(Frame contentFrame)
	{
		sidebarVM.Nullify();

		// Check if the currently displayed content (page) in the ContentFrame implements the IAnimatedIconsManager interface.
		// If it does, cast ContentFrame.Content to IAnimatedIconsManager
		// And if the sidebar policies library has any policies then set the visibility of animated icons
		if (contentFrame.Content is IAnimatedIconsManager currentPage)
		{
			if (mainWindowVM.SidebarPoliciesLibrary.Count > 0)
			{
				currentPage.SetVisibility(Visibility.Visible);
				sidebarVM.SidebarBasePolicySelectButtonLightAnimatedIconVisibility = Visibility.Visible;
			}
			else
			{
				currentPage.SetVisibility(Visibility.Collapsed);
				sidebarVM.SidebarBasePolicySelectButtonLightAnimatedIconVisibility = Visibility.Collapsed;
			}
		}
		else
		{
			sidebarVM.SidebarBasePolicySelectButtonLightAnimatedIconVisibility = Visibility.Collapsed;
		}
	}
#endif

	/// <summary>
	/// Main navigation method that is used by the search bar, direct clicks on the main navigation items
	/// And by other methods throughout the app in order to navigate to sub-pages
	/// </summary>
	/// <param name="targetId">Optional ID of an item to scroll to on the target page.</param>
	/// <param name="openInNewTab">Whether the page must be opened in a new tab instead of the active one.</param>
	internal async Task Navigate(Type? navPageType, string? navItemTag = null, Guid? targetId = null, bool openInNewTab = false)
	{
		if (_frame is null || MainNavigation is null)
			throw new InvalidOperationException("NavigationService has not been initialized.");

		// Store the target ID for the destination page to consume
		PendingNavigationTargetId = targetId;

		// Get the page's type before navigation so we can prevent duplicate entries in the BackStack
		// This will prevent reloading the same page if we're already on it and works with sub-pages to navigate back to the main page
		Type preNavPageType = _frame.CurrentSourcePageType;

		// The next page that will be navigated to
		Type? nextNavPageType;

		// Check if the method was called by supplying page type and it's not the same page as the current page
		if (navPageType is not null && !Equals(preNavPageType, navPageType))
		{
			nextNavPageType = navPageType;
		}
		// Check if the method was called by a page's NavigationViewItem's content and it's not the same page as the current page - Used by the search bar
		// Others calls this method by supplying page's type instead
		// The dictionary used to find the page's type doesn't contain sub-pages for the reasons explained on dictionary definition.
		else if (navItemTag is not null && mainWindowVM.NavigationPageToItemContentMap.TryGetValue(navItemTag, out Type? page) && !Equals(page, preNavPageType))
		{
			nextNavPageType = page;
		}
		else
		{
			return;
		}

		if (nextNavPageType is null)
		{
			return;
		}

		if (SwitchToOpenPage(nextNavPageType))
		{
#if HARDEN_SYSTEM_SECURITY
			// The page is already loaded so it won't look for the item to scroll to by itself
			if (targetId is not null)
			{
				_frame.UpdateLayout();
				AppControlManager.CustomUIElements.MUnitListViewControl.FindVisualChild<AppControlManager.CustomUIElements.MUnitListViewControl>(_frame)?.CheckForPendingNavigationHighlight();
			}
#endif
			return;
		}

		// If not running as Admin
		if (!Atlas.IsElevated)
		{
			// If the requested page requires elevation
			if (!mainWindowVM.UnelevatedPages.Contains(nextNavPageType))
			{
				// a StackPanel to hold the text and checkbox.
				StackPanel panel = new();

				// a TextBlock for the informational text.
				TextBlock infoText = new()
				{
					Text = Atlas.GetStr("AppElevationNoticeMain"),
					TextWrapping = TextWrapping.Wrap
				};
				panel.Children.Add(infoText);

				// a CheckBox for the extra input.
				CheckBox extraInfoCheckBox = new()
				{
					Content = Atlas.GetStr("AppElevationNoticeExtraPrompt"),
					Margin = new Thickness(0, 12, 0, 0)
				};
				panel.Children.Add(extraInfoCheckBox);

				// Create and configure the ContentDialog.
				using AppControlManager.CustomUIElements.ContentDialogV2 dialog = new()
				{
					Title = Atlas.GetStr("AppElevationNoticeTitle"),
					Content = panel,
					CloseButtonText = Atlas.GetStr("Cancel"),
					SecondaryButtonText = Atlas.GetStr("AppElevationNoticeRelaunch"),
					DefaultButton = ContentDialogButton.Secondary
				};

				// Show the dialog and wait for user response
				ContentDialogResult result = await dialog.ShowAsync();

				// If user chose to elevate to Admin
				if (result is ContentDialogResult.Secondary)
				{
					bool isChecked = extraInfoCheckBox.IsChecked ?? false;

					if (isChecked)
					{
						Atlas.Settings.PromptForElevationOnStartup = true;
					}

					// Attempt to find a tag for the page, only top-level pages that have a tab in MainWindow XAML work
					KeyValuePair<string, Type> taggedEntry = mainWindowVM.NavigationPageToItemContentMap
						.FirstOrDefault(kv => Equals(kv.Value, nextNavPageType));

					// Build navigation argument to restore this page after elevation.
					string navArg = $"--navtag={taggedEntry.Key}";

					// Relaunch elevated with the navigation argument
					if (Relaunch.Start(Atlas.AUMID, navArg, Relaunch.Context.Elevated))
					{
						Application.Current.Exit();
					}

					return;
				}
				// Opening a page in a new tab doesn't change the selected item so there is nothing to restore
				else if (!openInNewTab)
				{
					// Settings page is not in the MainNavigation by default so we need to explicitly check for it
					// Casting MainNavigation.SettingsItem to <NavigationViewItem> in order to add it to allNavigationItems wouldn't work because it results in null
					if (Equals(preNavPageType, typeof(Pages.Settings)))
					{
						mainWindowVM.NavViewSelectedItem = MainNavigation.SettingsItem;
					}
					else
					{
						// The SelectedItem is automatically set to the page that is unavailable
						// But here we set it back to the last available page to make it a smooth experience
						mainWindowVM.NavViewSelectedItem = mainWindowVM.allNavigationItems.FirstOrDefault(x => string.Equals(x.Tag.ToString(), mainWindowVM.NavigationPageToItemContentMap.FirstOrDefault(x => Equals(x.Value, preNavPageType)).Key, StringComparison.OrdinalIgnoreCase));
					}
				}

				return;
			}
		}

		if (openInNewTab)
		{
			AddTab();
		}
		// Sub-pages open in the tab of the section they belong to.
		// This way when a job that ends in a sub-page finishes in an inactive tab, it doesn't replace the page of the active tab.
		else if (mainWindowVM.breadCrumbMappingsV2.TryGetValue(nextNavPageType, out PageTitleMap? map) &&
			!Equals(map.Pages[0], nextNavPageType) && !map.Pages.Contains(preNavPageType))
		{
			int sectionTabIndex = _tabs.FindIndex(tab => map.Pages.Contains(tab.Frame.CurrentSourcePageType));

			if (sectionTabIndex >= 0)
			{
				ActivateTab(sectionTabIndex);
			}
		}

		// Play a sound
		ElementSoundPlayer.Play(ElementSoundKind.MoveNext);

		// Navigate to the new page
		_ = _frame.Navigate(nextNavPageType, null, new ContinuumNavigationTransitionInfo());

#if APP_CONTROL_MANAGER
		// For page Interface and light augmentation
		AffectPagesAnimatedIconsVisibilities(_frame);
#endif

		SetCrumbBar(nextNavPageType);
	}

	/// <summary>
	/// Updates the BreadCrumbBar in response to a page navigation in the app.
	/// </summary>
	private void SetCrumbBar(Type currentPageType)
	{
		// Get the item from BreadCrumb dictionary that belongs to the next page we navigated to
		if (mainWindowVM.breadCrumbMappingsV2.TryGetValue(currentPageType, out PageTitleMap? info))
		{
			// Get the index location of the page we navigated to in the list of pages
			int currentPageLocation = info.Pages.IndexOf(currentPageType);

			// Clear the breadcrumb bar's collection
			mainWindowVM.Breadcrumbs.Clear();

			// Add the breadcrumbs to the bar one by one, starting from the first item
			// Which is the main item in the main NavigationMenu all the way to the item that was selected
			// E.g, if there are 5 pages in one of the valid app navigation paths and the page user wants to navigate to is the 3rd one
			// Then the name of all the pages starting from index 0 to index 2 will be added to the breadcrumb bar (total of 3)
			for (int i = 0; i <= currentPageLocation; i++)
			{
				mainWindowVM.Breadcrumbs.Add(new Crumb(info.Titles[i], info.Pages[i]));
			}

			// The active tab has the same title and icon as the page
			TabViewItem activeTabItem = _tabs.Find(tab => ReferenceEquals(tab.Frame, _frame)).Item;
			activeTabItem.Header = info.Titles[currentPageLocation];
			activeTabItem.IconSource = GetTabIcon(currentPageType, info);

			// Since settings page doesn't have content when it is in Top mode (it only has Tag property)
			// And also content for the auto-created Settings page varies based on localization, adding an explicit check for it here.
			// This must also apply to sub-pages that belong to the Settings breadcrumb path because SettingsItem is not part of allNavigationItems.
			if (Equals(info.Pages[0], typeof(Pages.Settings)))
			{
				// Set the selected item in the MainNavigation to the Settings page
				mainWindowVM.NavViewSelectedItem = MainNavigation?.SettingsItem;
			}
			else
			{
				// Set the selected item in the MainNavigation to the next page by first detecting it via its NavigationViewItem's context set in XAML
				// info.Titles[0] ensures the selected item in the NavigationView will correctly be set to the main item in the menu even when the page being navigated to is a sub-page in that valid navigational path
				mainWindowVM.NavViewSelectedItem = mainWindowVM.allNavigationItems.First(x => string.Equals(x.Content.ToString(), info.Titles[0], StringComparison.OrdinalIgnoreCase));
			}
		}
	}

	/// <summary>
	/// Used to refresh the Settings page but re-navigating to it so we can display the new language after user changes app language.
	/// Settings page is the only point where language can be changed for the app.
	/// </summary>
	internal void RefreshSettingsPage()
	{
		if (_frame is null) return;

		_ = _frame.Navigate(typeof(Pages.Settings));

		// Remove the last navigation history because it will be the same Settings page due to in-place refresh.
		_frame.BackStack.RemoveAt(_frame.BackStack.Count - 1);

		// Update the Crumb Bar header title of the page with new localized texts.
		SetCrumbBar(typeof(Pages.Settings));
	}

	/// <summary>
	/// Main navigation event of the Nav View
	/// ItemInvoked event is much better than SelectionChanged because it allows click/tap on the same selected menu on main navigation
	/// which is necessary if the same main page is selected but user has navigated to inner pages and then wants to go back by selecting the already selected main navigation item again.
	/// The duplicate-loading logic is implemented manually in code behind.
	/// </summary>
	internal async void MainNavigation_ItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs? args)
	{
		try
		{
			// If any other page was invoked
			if (args?.InvokedItemContainer is not null)
			{
				// The "Content" property of the Settings page is null when NavigationView is in "Top" mode since it has no label/content on the UI
				// That is why we use the "IsSettingsInvoked" property to check for the Settings page click/tap.
				// Settings' content is also auto translated on different system localizations so this is also useful for those situations.
				// https://learn.microsoft.com/windows/windows-app-sdk/api/winrt/microsoft.ui.xaml.controls.navigationviewiteminvokedeventargs.issettingsinvoked
				if (args.IsSettingsInvoked)
				{
					await Navigate(typeof(Pages.Settings), null);
				}
				else
				{
					await Navigate(null, args.InvokedItemContainer.Tag.ToString());
				}
			}
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// Event handler for when the back button is pressed
	/// </summary>
	internal void BackButtonTitleBar_Click()
	{
		if (_frame is null) return;

		if (_frame.CanGoBack)
		{
			// The previous page might have been opened in another tab in the meantime
			if (SwitchToOpenPage(_frame.BackStack[^1].SourcePageType)) return;

			// Don't go back if the nav pane is overlaid.
			/*
                if (MainNavigation.IsPaneOpen &&
                    (MainNavigation.DisplayMode == NavigationViewDisplayMode.Compact ||
                     MainNavigation.DisplayMode == NavigationViewDisplayMode.Minimal))
                */

			// Play sound for back navigation
			ElementSoundPlayer.Play(ElementSoundKind.GoBack);

			// Go back to the previous page
			_frame.GoBack(new ContinuumNavigationTransitionInfo());

			// Get the current page after navigating back
			Type currentPage = _frame.CurrentSourcePageType;

#if APP_CONTROL_MANAGER
			// For page Interface and light augmentation
			AffectPagesAnimatedIconsVisibilities(_frame);
#endif
			SetCrumbBar(currentPage);
		}
	}

	/// <summary>
	/// Event handler for when a suggestion is chosen in the AutoSuggestBox
	/// </summary>
	internal async void SearchBox_SuggestionChosen(AutoSuggestBox sender, AutoSuggestBoxSuggestionChosenEventArgs args)
	{
		UnifiedSearchBarResult result = (UnifiedSearchBarResult)args.SelectedItem;
		await Navigate(result.PageType, null, result.MUnitId);
	}

	/// <summary>
	/// Event handler to run at Window launch to restore its size to the one before closing
	/// </summary>
	internal static void RestoreWindowSize(AppWindow m_AppWindow)
	{
		// Using .As<>() instead of direct cast because in NAOT mode direct cast would throw error for invalid cast operation. This is a bug in CsWinRT
		OverlappedPresenter presenter = m_AppWindow.Presenter.As<OverlappedPresenter>();

		try
		{
			// If the window was last maximized then restore it to maximized
			if (Atlas.Settings.MainWindowIsMaximized)
			{
				Logger.Write(Atlas.GetStr("WindowMaximizedMsg"));

				// Set the presenter to maximized
				presenter.Maximize();

				return;
			}

			// If the previous window size was bigger than 700 pixels width/height use it.
			// Otherwise let the OS decide.
			if (Atlas.Settings.MainWindowWidth > 700 && Atlas.Settings.MainWindowHeight > 700)
			{
				Logger.Write(string.Format(Atlas.GetStr("SettingWindowSizeMessage"), Atlas.Settings.MainWindowHeight, Atlas.Settings.MainWindowWidth));

				// Apply to the current AppWindow
				m_AppWindow.Resize(new SizeInt32(Atlas.Settings.MainWindowWidth, Atlas.Settings.MainWindowHeight));
			}
		}
		finally
		{
			presenter.PreferredMinimumWidth = 700;
			presenter.PreferredMinimumHeight = 700;

			m_AppWindow.SetPresenter(presenter);
		}
	}

	/// <summary>
	/// Get all NavigationViewItem items in the MainNavigation, that includes MenuItems + any nested MenuItems + FooterMenuItems.
	/// Only needs to run once.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(NavigationViewItem))]
	private void CollectNavigationItems()
	{
		if (MainNavigation is null) return;

		List<NavigationViewItem> allItems = new(capacity: 23);

		// Recursively collects NavigationViewItems
		static void CollectItems(NavigationViewItem item, List<NavigationViewItem> allItems)
		{
			allItems.Add(item);

			foreach (object child in item.MenuItems)
			{
				if (child is NavigationViewItem childItem)
				{
					CollectItems(childItem, allItems);
				}
			}
		}

		// Process Main MenuItems
		foreach (object item in MainNavigation.MenuItems)
		{
			if (item is NavigationViewItem navItem)
			{
				CollectItems(navItem, allItems);
			}
		}

		// Process Footer MenuItems
		foreach (object item in MainNavigation.FooterMenuItems)
		{
			if (item is NavigationViewItem navItem)
			{
				CollectItems(navItem, allItems);
			}
		}

		mainWindowVM.allNavigationItems = allItems;

		// Build Type -> NavigationViewItem map using Tag -> Type map we already have.
		Dictionary<Type, NavigationViewItem> typeToItem = new(capacity: mainWindowVM.allNavigationItems.Count);

		foreach (NavigationViewItem item in CollectionsMarshal.AsSpan(mainWindowVM.allNavigationItems))
		{
			// Tag is the non-localized identifier defined in XAML
			string? tag = item.Tag?.ToString();

			if (tag is not null && mainWindowVM.NavigationPageToItemContentMap.TryGetValue(tag, out Type? pageType))
			{
				typeToItem[pageType] = item;
				item.ContextFlyout = _navItemContextMenu;
			}
		}

		MainWindowVM.PageTypeToNavItem = typeToItem.ToFrozenDictionary();
	}

	/// <summary>
	/// Event handler for the BreadCrumbBar's ItemClicked event
	/// </summary>
	internal async void BreadcrumbBar_ItemClicked(BreadcrumbBar sender, BreadcrumbBarItemClickedEventArgs args)
	{
		Crumb crumb = (Crumb)args.Item;
		await Navigate(crumb.Page, null);
	}

	/// <summary>
	/// Updates ViewModel header props from the current Frame.Content if it implements IPageHeaderProvider.
	/// </summary>
	private void UpdateHeaderFromCurrentPage()
	{
		// Determine provider presence and update header content
		if (_frame?.Content is CommonCore.UI.IPageHeaderProvider provider)
		{
			mainWindowVM.PageHeaderTitle = provider.HeaderTitle;
			mainWindowVM.PageHeaderGuideUri = provider.HeaderGuideUri;
			mainWindowVM.HasPageHeader = true;
		}
		else
		{
			mainWindowVM.PageHeaderTitle = null;
			mainWindowVM.PageHeaderGuideUri = null;
			mainWindowVM.HasPageHeader = false;
		}

		// Compute layout once per navigation using current width
		bool wide = App.MainWindow?.AppWindow.Size.Width >= MainWindowVM.HeaderThresholdWidth;

		// Inline vs flyout header visibility depends on width and presence of a header
		mainWindowVM.HeaderInlineVisibility = (wide && mainWindowVM.HasPageHeader) ? Visibility.Visible : Visibility.Collapsed;
		mainWindowVM.HeaderFlyoutVisibility = (!wide && mainWindowVM.HasPageHeader) ? Visibility.Visible : Visibility.Collapsed;

		// Guide button must be invisible when URL is null
		mainWindowVM.GuideButtonVisibility = mainWindowVM.PageHeaderGuideUri is not null ? Visibility.Visible : Visibility.Collapsed;

		// Determine whether the crumb bar must be visible or not.
		mainWindowVM.IsCrumbBarVisible = _frame?.Content is CommonCore.UI.IInvisibleCrumbar ? Visibility.Collapsed : Visibility.Visible;
	}
}
