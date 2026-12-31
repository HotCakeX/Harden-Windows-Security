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

using Microsoft.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel;
using Windows.Graphics;
using AnimatedVisuals;
using Microsoft.UI.Xaml.Automation;
using CommonCore.AppSettings;
using Microsoft.UI.Xaml.Hosting;
using System.Numerics;
using Windows.Foundation;
using Microsoft.UI.Dispatching;
using System.Threading.Tasks;
using System.IO;
using System.Collections.Generic;
using AppControlManager.Others;
using Microsoft.UI.Xaml.Input;
using CommonCore.ToolKits;
using AppControlManager.CustomUIElements;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Composition;
using WinRT;
using System.ComponentModel;
using Windows.UI.ViewManagement;
using Microsoft.UI.Content;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml.Controls.Primitives;
using Windows.Storage;

#if APP_CONTROL_MANAGER
using AppControlManager.ViewModels;
using AppControlManager.XMLOps;
using AppControlManager.WindowComponents;
using AppControlManager.SiPolicy;
namespace AppControlManager;
#endif

#if HARDEN_SYSTEM_SECURITY
using HardenSystemSecurity.ViewModels;
using HardenSystemSecurity.WindowComponents;
using System.Threading;
namespace HardenSystemSecurity;
#endif

/// <summary>
/// MainWindow is a sealed class that represents the main application window, managing navigation, UI elements, and
/// event handling.
/// </summary>
internal sealed partial class MainWindow : Window, INPCImplant
{
	#region IPropertyChangeHost Implementation
	public event PropertyChangedEventHandler? PropertyChanged;
	public void RaisePropertyChanged(string? propertyName) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
	#endregion

	private MainWindowVM ViewModel => ViewModelProvider.MainWindowVM;

#if APP_CONTROL_MANAGER

	private SidebarVM sidebarVM => ViewModelProvider.SidebarVM;

	// Animated ItemsRepeater fields
	private double AnimatedBtnHeight;
	private Thickness AnimatedBtnMargin;

	/// <summary>
	/// Track the currently selected sidebar item (The inner Grid 'ItemRoot') to apply styles
	/// </summary>
	private Grid? _lastSelectedSidebarGrid;

	/// <summary>
	/// Flag to ignore scroll-based selection updates when the user has explicitly clicked an item.
	/// This prevents the scroll logic from immediately overriding the user's selection.
	/// </summary>
	private bool _ignoreScrollUpdates;

	/// <summary>
	/// Timer to reset the scroll update lock after an animation completes.
	/// </summary>
	private readonly DispatcherQueueTimer _resetScrollUpdateTimer;

#endif

	internal static Grid? RootGridPub { get; private set; }
	internal static Microsoft.UI.Xaml.Shapes.Rectangle? CustomAcrylicWithPictureBackdropHostPub { get; private set; }

	private NavigationService Nav => ViewModelProvider.NavigationService;

	private readonly ContentCoordinateConverter contentCoordinateConverter;
	private readonly OverlappedPresenter overlappedPresenter;
	internal bool IsWindowMaximized { get; set => this.SP(ref field, value); }
	internal bool IsWindowAlwaysOnTop { get; set => this.SP(ref field, value); }
	private static MainWindow? Instance { get; set; }

	/// <summary>
	/// Initializes the main window, sets up event handlers, and configures UI elements like the title bar and navigation
	/// items.
	/// </summary>
	internal MainWindow()
	{
		InitializeComponent();

		// Set the icon for the app's preview on the taskbar.
		AppWindow.SetIcon(@"Assets\AppIcon.ico");

		Instance = this;

		Nav.Initialize(ContentFrames, TabStrip, MainNavigation, NavItemContextMenu);

		RootGridPub = RootGrid;
		CustomAcrylicWithPictureBackdropHostPub = CustomAcrylicWithPictureBackdropHost;

		// Retrieve the window handle (HWND) of the main WinUI 3 window and store it in the Atlas
		Atlas.hWnd = WinRT.Interop.WindowNative.GetWindowHandle(this);

		overlappedPresenter = AppWindow.Presenter.As<OverlappedPresenter>();
		IsWindowMaximized = overlappedPresenter.State is OverlappedPresenterState.Maximized;
		contentCoordinateConverter = ContentCoordinateConverter.CreateForWindowId(AppWindow.Id);

		// Set up window subclass
		IntPtr mainWindowSubclassProcPtr;
		unsafe
		{
			mainWindowSubclassProcPtr = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, WinMsg, UIntPtr, IntPtr, uint, IntPtr, IntPtr>)&MainWindowSubClassProc_Unmanaged;
		}

		// Passing IntPtr.Zero instead of GCHandle because we're using single-window app.
		NativeMethods.SetWindowSubclass(Atlas.hWnd, mainWindowSubclassProcPtr, 1, IntPtr.Zero);

		IntPtr inputNonClientPointerSourceHandle = NativeMethods.FindWindowExW(Atlas.hWnd, IntPtr.Zero, "InputNonClientPointerSource", null);

		if (inputNonClientPointerSourceHandle != IntPtr.Zero)
		{
			IntPtr inputNonClientSubclassProcPtr;
			unsafe
			{
				inputNonClientSubclassProcPtr = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, WinMsg, UIntPtr, IntPtr, uint, IntPtr, IntPtr>)&InputNonClientPointerSourceSubClassProc_Unmanaged;
			}

			// Passing IntPtr.Zero instead of GCHandle because we're using single-window app.
			NativeMethods.SetWindowSubclass(inputNonClientPointerSourceHandle, inputNonClientSubclassProcPtr, 2, IntPtr.Zero);
		}

		// Set the window display affinity upon window creation to exclude it from capture if ScreenShield is enabled, otherwise set it to
		WindowDisplayAffinity.SetWindowDisplayAffinity(Atlas.hWnd, Atlas.Settings.ScreenShield ? WindowDisplayAffinity.DisplayAffinity.WDA_EXCLUDEFROMCAPTURE : WindowDisplayAffinity.DisplayAffinity.WDA_NONE);

		// https://learn.microsoft.com/windows/windows-app-sdk/api/winrt/microsoft.ui.xaml.window.extendscontentintotitlebar
		// Make title bar Mica
		ExtendsContentIntoTitleBar = true;

		// Set the title bar's height style to tall
		AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;

		// Set the TitleBar title text to the app's display name
		TitleBarTextBlock.Text = AppInfo.Current.DisplayInfo.DisplayName;

		// https://learn.microsoft.com/windows/windows-app-sdk/api/winrt/microsoft.ui.xaml.window.settitlebar
		// This is required. Without it, the page that has the TabView would make the App Window's TitleBar non-draggable.
		SetTitleBar(AppTitleBar);

		// Apply the BackDrop at startup.
		ViewModel.UpdateSystemBackDrop(this);

		// Subscribe to the NavigationView Content background change event
		NavigationBackgroundManager.NavViewBackgroundChange += OnNavigationBackgroundChanged;

		// Subscribe to the global NavigationView location change event
		NavigationViewLocationManager.NavigationViewLocationChanged += OnNavigationViewLocationChanged;

		// Subscribe to the global App theme change event
		AppThemeManager.AppThemeChanged += OnAppThemeChanged;

		// Subscribe to the size changed of the AppWindow
		AppWindow.Changed += MainWindow_SizeChanged;

		// Subscribe to size and window state changes to update the MenuFlyout controls correctly
		SizeChanged += OnSizeChanged;

		// Subscribe to the AppWindow Closing event
		AppWindow.Closing += AppWindow_Closing;

		// Subscribe to the Window Closed event
		Closed += MainWindow_Closed;

		// Subscribe to the system-wide theme changes triggered when user changes color/theme in Windows personalization settings
		UISettingInstance.ColorValuesChanged += SystemWideThemeChangedEventHandler;

		// Set the initial background setting based on the user's settings
		OnNavigationBackgroundChanged(null, new(Atlas.Settings.NavViewBackground));

		// Set the initial App Theme based on the user's settings
		OnAppThemeChanged(null, new(Atlas.Settings.AppTheme));

		MainWindowVM.SetCaptionButtonsFlowDirection(Enum.Parse<FlowDirection>(Atlas.Settings.ApplicationGlobalFlowDirection));
		NavigationService.RestoreWindowSize(AppWindow); // Restore window size on startup
		ViewModel.OnIconsStylesChanged(Atlas.Settings.IconsStyle); // Set the initial Icons styles based on the user's settings

#if APP_CONTROL_MANAGER

		// Initialize the TransferIcon visual state here.
		// By setting Composition Opacity to 0 here (and keeping XAML Opacity at 1),
		// we ensure the render engine is aware of the element but it remains invisible
		// until we animate it. This fixes the issue where the animation fails on the first click.
		Microsoft.UI.Composition.Visual transferIconVisual = ElementCompositionPreview.GetElementVisual(TransferIcon);
		transferIconVisual.Opacity = 0.0f;

		// Initialize the timer for scroll locking
		_resetScrollUpdateTimer = DispatcherQueue.CreateTimer();
		_resetScrollUpdateTimer.Interval = TimeSpan.FromMilliseconds(600); // Slightly longer than standard animations (500ms)
		_resetScrollUpdateTimer.Tick += (s, e) =>
		{
			// Re-enable scroll-based updates after the "BringIntoView" animation is likely finished
			_ignoreScrollUpdates = false;
			_resetScrollUpdateTimer.Stop();
		};

#endif

		// If the user has enabled animated rainbow border for the app window, start it
		if (Atlas.Settings.IsAnimatedRainbowEnabled)
		{
			CustomUIElements.AppWindowBorderCustomization.StartAnimatedFrame();
		}
		// If the user has set a custom color for the app window border, apply it
		else if (!string.IsNullOrEmpty(Atlas.Settings.CustomAppWindowsBorder) &&
			RGBHEX.ToRGB(Atlas.Settings.CustomAppWindowsBorder, out byte r, out byte g, out byte b))
		{
			CustomUIElements.AppWindowBorderCustomization.SetBorderColor(r, g, b);
		}
	}

	private void MainWindow_Closed(object sender, WindowEventArgs args)
	{
		RemoveAcrylicController();

		NavigationBackgroundManager.NavViewBackgroundChange -= OnNavigationBackgroundChanged;
		NavigationViewLocationManager.NavigationViewLocationChanged -= OnNavigationViewLocationChanged;
		AppThemeManager.AppThemeChanged -= OnAppThemeChanged;
		UISettingInstance.ColorValuesChanged -= SystemWideThemeChangedEventHandler;
		AppWindow.Changed -= MainWindow_SizeChanged;
		SizeChanged -= OnSizeChanged;
		AppWindow.Closing -= AppWindow_Closing;

		try
		{
			// Stop any active custom border
			CustomUIElements.AppWindowBorderCustomization.StopAnimatedFrameForAppShutdown();
		}
		catch { }

		try
		{
			// Get the current size of the window
			SizeInt32 size = AppWindow.Size;

			// Save to window width and height to the app settings
			Atlas.Settings.MainWindowWidth = size.Width;
			Atlas.Settings.MainWindowHeight = size.Height;

			WINDOWPLACEMENT windowPlacement = new();

			// Check if the window is maximized
			_ = NativeMethods.GetWindowPlacement(Atlas.hWnd, ref windowPlacement);

			// Save the maximized status of the window before closing to the app settings
			Atlas.Settings.MainWindowIsMaximized = windowPlacement.showCmd is ShowWindowCommands.SW_SHOWMAXIMIZED;
		}
		catch (Exception ex)
		{
			Logger.Write(string.Format(Atlas.GetStr("WindowSizeSaveErrorMessage"), ex.Message));
		}
		finally
		{
			Nav.Uninitialize();
			CustomAcrylicWithPictureBackdropHost.Fill = null;
			Content = null;

			if (ReferenceEquals(App.MainWindow, this))
			{
				App.MainWindow = null;
			}

			RootGridPub = null;
			CustomAcrylicWithPictureBackdropHostPub = null;
			Instance = null;
		}
	}

	private void OnSizeChanged(object sender, WindowSizeChangedEventArgs args)
	{
		if (TopBarOverrideMenuFlyout.IsOpen)
			TopBarOverrideMenuFlyout.Hide();
		IsWindowMaximized = overlappedPresenter.State is OverlappedPresenterState.Maximized;
	}

	private void RestoreWindow_Click() => overlappedPresenter.Restore();

	private void MoveWindow_Click()
	{
		TopBarOverrideMenuFlyout.Hide();
		_ = NativeMethods.SendMessageW(Atlas.hWnd, WinMsg.WM_SYSCOMMAND, 0xF010, 0);
	}

	private void ResizeWindow_Click()
	{
		TopBarOverrideMenuFlyout.Hide();
		_ = NativeMethods.SendMessageW(Atlas.hWnd, WinMsg.WM_SYSCOMMAND, 0xF000, 0);
	}

	private void MinimizeWindow_Click() => overlappedPresenter.Minimize();

	private void MaximizeWindow_Click() => overlappedPresenter.Maximize();

	[DynamicWindowsRuntimeCast(typeof(ToggleMenuFlyoutItem))]
	private void ToggleWindowAlwaysOnTop_Click(object sender, RoutedEventArgs args)
	{
		if (sender is not ToggleMenuFlyoutItem toggleMenuFlyoutItem)
		{
			return;
		}

		bool shouldStayOnTop = toggleMenuFlyoutItem.IsChecked;
		IntPtr hWndInsertAfter = shouldStayOnTop ? NativeMethods.HWND_TOPMOST : NativeMethods.HWND_NOTOPMOST;

		if (NativeMethods.SetWindowPos(Atlas.hWnd, hWndInsertAfter, 0, 0, 0, 0, NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOSIZE | NativeMethods.SWP_NOACTIVATE))
		{
			IsWindowAlwaysOnTop = shouldStayOnTop;
		}
		else
		{
			toggleMenuFlyoutItem.IsChecked = IsWindowAlwaysOnTop;
		}
	}

	private async void CloseWindow_Click()
	{
		if (Atlas.Settings.AppCloseConfirmationBehavior == 0 ||
			(Atlas.Settings.AppCloseConfirmationBehavior == 1 && TaskTracking.AppNeedsCloseConfirmation))
		{
			await AskForConfirmation(Close);
		}
		else
		{
			Close();
		}
	}

	private async void NavigateToSettings() => await Nav.Navigate(typeof(Pages.Settings));

	private async void DisplayFeatureHighlightsCarousel_FirstAppLaunch()
	{
		if (!Atlas.Settings.FeatureHighlightsCarouselShownAutomatically)
		{
			await DisplayFeatureHighlightsCarousel();
			Atlas.Settings.FeatureHighlightsCarouselShownAutomatically = true;
		}
	}

	private async void FeatureHighlightsCarouselButton_Click() => await DisplayFeatureHighlightsCarousel();

	private static async Task DisplayFeatureHighlightsCarousel()
	{
		using FeatureHighlightsCarouselDialog dialog = new();
		_ = await dialog.ShowAsync();
	}

	private static readonly FlyoutShowOptions SC_MOUSEMENUFlyoutShowOptions = new()
	{
		Position = new Point(0, 15),
		ShowMode = FlyoutShowMode.Standard
	};

	private static readonly FlyoutShowOptions SC_KEYMENUFlyoutShowOptions = new()
	{
		Position = new Point(0, 45),
		ShowMode = FlyoutShowMode.Standard
	};

	/// <summary>
	/// Callback for main window subclass procedure.
	/// This method is called by Windows for window messages.
	/// </summary>
	[UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
	private static IntPtr MainWindowSubClassProc_Unmanaged(IntPtr hWnd, WinMsg Msg, UIntPtr wParam, IntPtr lParam, uint uIdSubclass, IntPtr dwRefData)
	{
		MainWindow? instance = Instance;

		if (instance is null)
		{
			return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
		}

		if (instance.TryHandleNotificationAreaWindowMessage(hWnd, Msg, wParam, lParam, out IntPtr notificationAreaResult))
		{
			return notificationAreaResult;
		}

		// Clean up subclass to prevent memory leaks.
		if (Msg == WinMsg.WM_NCDESTROY)
		{
			instance.RemoveNotificationAreaIcon();

			IntPtr mainWindowSubclassProcPtr;
			unsafe
			{
				// https://learn.microsoft.com/windows/win32/api/commctrl/nc-commctrl-subclassproc
				mainWindowSubclassProcPtr = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, WinMsg, UIntPtr, IntPtr, uint, IntPtr, IntPtr>)&MainWindowSubClassProc_Unmanaged;
			}

			_ = NativeMethods.RemoveWindowSubclass(hWnd, mainWindowSubclassProcPtr, uIdSubclass);

			return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
		}

		if (Msg is WinMsg.WM_SYSCOMMAND)
		{
			WM_SYSCOMMAND sisCommand = (WM_SYSCOMMAND)(wParam.ToUInt32() & 0xFFF0);

			if (sisCommand is WM_SYSCOMMAND.SC_MOUSEMENU)
			{
				instance.TopBarOverrideMenuFlyout.ShowAt(null, SC_MOUSEMENUFlyoutShowOptions);
				return 0;
			}
			else if (sisCommand is WM_SYSCOMMAND.SC_KEYMENU)
			{
				instance.TopBarOverrideMenuFlyout.ShowAt(null, SC_KEYMENUFlyoutShowOptions);
				return 0;
			}
		}

		return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
	}

	/// <summary>
	/// Callback for input non-client pointer source subclass procedure.
	/// This method is called by Windows for window messages on the InputNonClientPointerSource window.
	/// </summary>
	[UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
	private static IntPtr InputNonClientPointerSourceSubClassProc_Unmanaged(IntPtr hWnd, WinMsg Msg, UIntPtr wParam, IntPtr lParam, uint uIdSubclass, IntPtr dwRefData)
	{
		MainWindow? instance = Instance;

		if (instance is null)
		{
			return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
		}

		// Clean up subclass to prevent memory leaks.
		if (Msg == WinMsg.WM_NCDESTROY)
		{
			IntPtr inputNonClientSubclassProcPtr;
			unsafe
			{
				inputNonClientSubclassProcPtr = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, WinMsg, UIntPtr, IntPtr, uint, IntPtr, IntPtr>)&InputNonClientPointerSourceSubClassProc_Unmanaged;
			}

			_ = NativeMethods.RemoveWindowSubclass(hWnd, inputNonClientSubclassProcPtr, uIdSubclass);

			return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
		}

#pragma warning disable IDE0010

		switch (Msg)
		{
			case WinMsg.WM_NCRBUTTONUP:
				{
					if (wParam.ToUInt32() is 2 && instance.Content?.XamlRoot is XamlRoot xamlRoot)
					{
						int screenX = unchecked((short)lParam);
						int screenY = unchecked((short)(lParam >> 16));
						Point local = instance.contentCoordinateConverter.ConvertScreenToLocal(new PointInt32(screenX, screenY));
						double scale = xamlRoot.RasterizationScale;
						double x = local.X / scale;

						// WS_EX_LAYOUTRTL measures X from the right, but ShowAt(null, ...) expects a left-origin XAML root point.
						if (MainWindowVM.IsWindowRTL())
							x = xamlRoot.Size.Width - x;

						FlyoutShowOptions options = new()
						{
							ShowMode = FlyoutShowMode.Standard,
							Position = new(x, local.Y / scale)
						};

						instance.TopBarOverrideMenuFlyout.ShowAt(null, options);
					}
					return 0;
				}
			case WinMsg.WM_NCLBUTTONDOWN:
				{
					if (instance.TopBarOverrideMenuFlyout.IsOpen)
						instance.TopBarOverrideMenuFlyout.Hide();

					break;
				}
			default:
				break;
		}
#pragma warning restore IDE0010

		return NativeMethods.DefSubclassProc(hWnd, Msg, wParam, lParam);
	}

#if APP_CONTROL_MANAGER

	/// <summary>
	/// Static method to trigger the transfer icon animation from anywhere in the app.
	/// </summary>
	/// <param name="sourceElement">The UIElement that starts the animation.</param>
	internal static void TriggerTransferIconAnimationStatic(UIElement sourceElement)
	{
		_ = Atlas.AppDispatcher.TryEnqueue(() =>
		{
			App.MainWindow!.TriggerTransferIconAnimation(sourceElement);
		});
	}

#endif

	/// <summary>
	/// Event handler for when the main AppWindow size changes.
	/// Throughout the app the AppWindow's size must be used, nothing else such as frame size, Window size etc.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Style))]
	internal void MainWindow_SizeChanged(AppWindow sender, AppWindowChangedEventArgs args)
	{
		if (args.DidSizeChange)
		{
			double mainWindowWidth = sender.Size.Width; // Width of the main AppWindow

			// Hide TitleColumn if width is less than certain amount, Restore the TitleColumn if width is more
			ViewModel.TitleColumnWidth = mainWindowWidth < 950 ? new(0) : GridLength.Auto;

			bool wide = mainWindowWidth >= MainWindowVM.HeaderThresholdWidth;

			// Update breadcrumb text style based on width threshold
			ViewModel.BreadcrumbItemStyle = (Style)Application.Current.Resources[wide ? "TitleTextBlockStyle" : "SubtitleTextBlockStyle"];

			ViewModel.HeaderInlineVisibility = (wide && ViewModel.HasPageHeader) ? Visibility.Visible : Visibility.Collapsed;
			ViewModel.HeaderFlyoutVisibility = (!wide && ViewModel.HasPageHeader) ? Visibility.Visible : Visibility.Collapsed;
		}

		if (args.DidPositionChange)
		{
			if (TopBarOverrideMenuFlyout.IsOpen)
			{
				TopBarOverrideMenuFlyout.Hide();
			}
			IsWindowMaximized = overlappedPresenter.State is OverlappedPresenterState.Maximized;
		}
	}

	private readonly UISettings UISettingInstance = new();

	private async void SystemWideThemeChangedEventHandler(UISettings sender, object args)
	{
		// Only respond to system-wide theme changes if the app's theme is set to "Use System Setting"
		if (string.Equals(Atlas.Settings.AppTheme, "Use System Setting", StringComparison.OrdinalIgnoreCase))
		{
			await Atlas.AppDispatcher.EnqueueAsync(() =>
			{
				OnAppThemeChanged(null, new(Application.Current.RequestedTheme.ToString()));
			});
		}
	}

	/// <summary>
	/// Specifies the interactive (passthrough) regions of the title bar-including proper RTL mirroring.
	/// </summary>
	internal void SetRegionsForCustomTitleBar()
	{
		// Ensure all ActualWidth/Height and transforms are up to date
		AppTitleBar.UpdateLayout();

		double scale = AppTitleBar.XamlRoot.RasterizationScale;
		bool isRtl = MainWindowVM.IsWindowRTL();

		// Adjust padding columns
		if (isRtl)
		{
			LeftPaddingColumn.Width = new(AppWindow.TitleBar.RightInset / scale);
			RightPaddingColumn.Width = new(AppWindow.TitleBar.LeftInset / scale);
		}
		else
		{
			RightPaddingColumn.Width = new(AppWindow.TitleBar.RightInset / scale);
			LeftPaddingColumn.Width = new(AppWindow.TitleBar.LeftInset / scale);
		}

		// Compute each element's rect
		RectInt32 backRect = MainWindowVM.CalculatePixelRect(BackButtonTitleBar, scale);
		RectInt32 menuRect = MainWindowVM.CalculatePixelRect(HamburgerMenuButton, scale);
		RectInt32 searchRect = MainWindowVM.CalculatePixelRect(TitleBarSearchBox, scale);
		RectInt32 elevationButtonRect = MainWindowVM.CalculatePixelRect(ElevationContextSwitchButton, scale);
		RectInt32 featureHighlightsCarouselButtonRect = MainWindowVM.CalculatePixelRect(FeatureHighlightsCarouselButton, scale);
#if HARDEN_SYSTEM_SECURITY
		RectInt32 mcpServerAppTitleBarButtonRect = MainWindowVM.CalculatePixelRect(MCPServerAppTitleBarButton, scale);
#endif
		RectInt32 intuneCheckInButtonRect = MainWindowVM.CalculatePixelRect(IntuneCheckInTitleBarButton, scale);
		RectInt32 notificationAreaButtonRect = MainWindowVM.CalculatePixelRect(MinimizeToNotificationAreaButton, scale);
		RectInt32 sidebarRect = MainWindowVM.CalculatePixelRect(SidebarButton, scale);

		// If RTL, flip X around the full window width in pixels
		double windowWidthPx = RootGrid.ActualWidth * scale;

		if (isRtl)
		{
			backRect = MainWindowVM.FlipHorizontally(backRect, windowWidthPx);
			menuRect = MainWindowVM.FlipHorizontally(menuRect, windowWidthPx);
			searchRect = MainWindowVM.FlipHorizontally(searchRect, windowWidthPx);
			featureHighlightsCarouselButtonRect = MainWindowVM.FlipHorizontally(featureHighlightsCarouselButtonRect, windowWidthPx);
#if HARDEN_SYSTEM_SECURITY
			mcpServerAppTitleBarButtonRect = MainWindowVM.FlipHorizontally(mcpServerAppTitleBarButtonRect, windowWidthPx);
#endif
			elevationButtonRect = MainWindowVM.FlipHorizontally(elevationButtonRect, windowWidthPx);
			intuneCheckInButtonRect = MainWindowVM.FlipHorizontally(intuneCheckInButtonRect, windowWidthPx);
			notificationAreaButtonRect = MainWindowVM.FlipHorizontally(notificationAreaButtonRect, windowWidthPx);
			sidebarRect = MainWindowVM.FlipHorizontally(sidebarRect, windowWidthPx);
		}

		InputNonClientPointerSource nonClient = InputNonClientPointerSource.GetForWindowId(AppWindow.Id);

		nonClient.ClearRegionRects(NonClientRegionKind.Passthrough);
#if HARDEN_SYSTEM_SECURITY
		nonClient.SetRegionRects(
			NonClientRegionKind.Passthrough,
			[backRect, menuRect, searchRect, featureHighlightsCarouselButtonRect, mcpServerAppTitleBarButtonRect, elevationButtonRect, intuneCheckInButtonRect, notificationAreaButtonRect, sidebarRect]
		);
#else
		nonClient.SetRegionRects(
			NonClientRegionKind.Passthrough,
			[backRect, menuRect, searchRect, featureHighlightsCarouselButtonRect, elevationButtonRect, intuneCheckInButtonRect, notificationAreaButtonRect, sidebarRect]
		);
#endif
	}

	/*

	 This will make keep the title bar text white even on light theme, making it unreadable
	 It's not even necessary to change the text based on Window being in focus or not

	/// <summary>
	/// Ensures the TitleBar's text follows the app's appearance when the window is in and out of focus
	/// </summary>
	private void MainWindow_Activated(object sender, WindowActivatedEventArgs args)
	{
		if (args.WindowActivationState == WindowActivationState.Deactivated)
		{
			TitleBarTextBlock.Foreground =
				(SolidColorBrush)Application.Current.Resources["WindowCaptionForegroundDisabled"];
		}
		else
		{
			TitleBarTextBlock.Foreground =
				(SolidColorBrush)Application.Current.Resources["WindowCaptionForeground"];
		}
	}

	*/

	/// <summary>
	/// Restores the persisted NavigationView location and adds the context menu to the Settings item once the window visual tree is loaded.
	/// </summary>
	private void RestoreNavigationViewLocation(object sender, RoutedEventArgs e)
	{
		OnNavigationViewLocationChanged(null, new(Atlas.Settings.NavViewPaneDisplayMode));
		Nav.AddContextMenuToSettingsItem();
	}

	/// <summary>
	/// Event handler for the global NavigationView location change event
	/// </summary>
	private void OnNavigationViewLocationChanged(object? sender, NavigationViewLocationChangedEventArgs e)
	{
		// Set the NavigationView's location based on the event
		switch (e.NewLocation)
		{
			case "Left":
				{
					// Set it to left once, regardless of whether it's already left or coming from top position
					MainNavigation.PaneDisplayMode = NavigationViewPaneDisplayMode.Left;

					// Set it to auto after setting it to left because we need the XAML-defined triggers for the pane to take control
					MainNavigation.PaneDisplayMode = NavigationViewPaneDisplayMode.Auto;

					// Set the main menu's button on the TitleBar visible since we'll need it for left navigation
					HamburgerMenuButton.Visibility = Visibility.Visible;

					break;
				}
			case "Top":
				{
					MainNavigation.PaneDisplayMode = NavigationViewPaneDisplayMode.Top;

					// Hide the main menu's button on the TitleBar since we don't need it in Top mode
					HamburgerMenuButton.Visibility = Visibility.Collapsed;

					break;
				}
			default:
				{
					HamburgerMenuButton.Visibility = Visibility.Visible;
					MainNavigation.PaneDisplayMode = NavigationViewPaneDisplayMode.Auto;
					break;
				}
		}

		// The title-bar passthrough map depends on the current button visibility.
		// Recompute it after any NavigationView location change that shows or hides title-bar buttons.
		SetRegionsForCustomTitleBar();
	}

	#region Custom Acrylic Backdrop details

	internal void RemoveAcrylicController()
	{
		if (ViewModel.AcrylicController is not null || ViewModel.ConfigurationSource is not null)
		{
			ViewModel.AcrylicController?.Dispose();
			ViewModel.AcrylicController = null;
			Activated -= Window_Activated;
			ViewModel.ConfigurationSource = null;
		}
	}

	internal void SetThinAcrylicBackdrop()
	{
		if (DesktopAcrylicController.IsSupported())
		{
			DesktopAcrylicController? acrylicController = null;

			try
			{
				SystemBackdropConfiguration configurationSource = new()
				{
					IsInputActive = true,

					// On Acrylic Thin, only Dark theme looks nice, light theme creates white background for various elements.
					Theme = SystemBackdropTheme.Dark
				};

				// Keep the controller in a local variable until setup succeeds so it can be disposed on all exception paths.
				acrylicController = new()
				{
					Kind = DesktopAcrylicKind.Thin,
					TintOpacity = Atlas.Settings.AcrylicThinTintOpacity,
					LuminosityOpacity = Atlas.Settings.AcrylicThinLuminosityOpacity
				};

				try
				{
					if (RGBHEX.ToRGB(Atlas.Settings.AcrylicThinTintColor, out byte R, out byte G, out byte B))
					{
						acrylicController.TintColor = Windows.UI.Color.FromArgb(255, R, G, B);
					}
				}
				catch (Exception ex)
				{
					Logger.Write(ex);
				}

				// Enable the system backdrop
				_ = acrylicController.AddSystemBackdropTarget(this.As<ICompositionSupportsSystemBackdrop>());
				acrylicController.SetSystemBackdropConfiguration(configurationSource);

				ViewModel.ConfigurationSource = configurationSource;
				ViewModel.AcrylicController = acrylicController;

				// Acrylic controller was successfully created at this point and assigned to the ViewModel,
				// So we set the local variable to null so that it doesn't get disposed in the finally block.
				acrylicController = null;

				Activated += Window_Activated;

				// Needed to null this since it's bound to the XAML in UI.
				ViewModel.SystemBackDropStyle = null;
			}
			finally
			{
				acrylicController?.Dispose();
			}
		}
		else
		{
			Logger.Write("Your system does not support Acrylic backdrop.");
		}
	}

	internal void ReapplyThinAcrylicBackdrop()
	{
		if (DesktopAcrylicController.IsSupported())
		{
			ViewModel.AcrylicController?.Dispose();
			ViewModel.AcrylicController = null;

			DesktopAcrylicController? acrylicController = null;

			try
			{
				// Keep the controller in a local variable until setup succeeds so it can be disposed on all exception paths.
				acrylicController = new()
				{
					Kind = DesktopAcrylicKind.Thin,
					TintOpacity = Atlas.Settings.AcrylicThinTintOpacity
				};

				try
				{
					if (RGBHEX.ToRGB(Atlas.Settings.AcrylicThinTintColor, out byte R, out byte G, out byte B))
					{
						acrylicController.TintColor = Windows.UI.Color.FromArgb(255, R, G, B);
					}
				}
				catch (Exception ex)
				{
					Logger.Write(ex);
				}

				acrylicController.LuminosityOpacity = Atlas.Settings.AcrylicThinLuminosityOpacity;

				// Enable the system backdrop
				_ = acrylicController.AddSystemBackdropTarget(this.As<ICompositionSupportsSystemBackdrop>());
				acrylicController.SetSystemBackdropConfiguration(ViewModel.ConfigurationSource);

				ViewModel.AcrylicController = acrylicController;
				acrylicController = null;
			}
			finally
			{
				acrylicController?.Dispose();
			}
		}
		else
		{
			Logger.Write("Your system does not support Acrylic backdrop.");
		}
	}

	private void Window_Activated(object sender, WindowActivatedEventArgs args)
	{
		_ = (ViewModel.ConfigurationSource?.IsInputActive = true);
		args.Handled = true; // Doesn't look good when AcrylicThin is in use so we never set input as inactive.
	}

	#endregion

	/// <summary>
	/// Note: Keeping it transparent would probably not be good for accessibility.
	/// Changing it during runtime is not possible without trigger a theme change: Light/Dark.
	/// Application.RequestedTheme is read-only, so we use RootGrid which is the origin of all other elements.
	/// </summary>
	private void OnNavigationBackgroundChanged(object? sender, NavigationBackgroundChangedEventArgs e)
	{
		// Get the current theme
		ElementTheme currentTheme = RootGrid.ActualTheme;

		// Calculate the opposite theme and switch to it
		RootGrid.RequestedTheme = currentTheme == ElementTheme.Dark ? ElementTheme.Light : ElementTheme.Dark;

		// Perform NavigationView background changes based on the settings' page's button
		if (e.IsBackgroundOn)
		{
			MainNavigation.Resources["NavigationViewContentBackground"] = new SolidColorBrush(Colors.Transparent);
		}
		else
		{
			_ = MainNavigation.Resources.Remove("NavigationViewContentBackground");
		}

		// Switch back to the current theme
		RootGrid.RequestedTheme = currentTheme;
	}

	/// <summary>
	/// Event handler for the global AppThemeChanged event
	/// Also changes the AnimatedIcons based on the theme to maintain their accessibility
	/// </summary>
	private void OnAppThemeChanged(object? sender, AppThemeChangedEventArgs e)
	{
		if (ViewModel.ForceDarkModeTheme)
		{
			e.NewTheme = "Dark";
		}

		// Get the current system color mode
		ElementTheme currentColorMode = Application.Current.RequestedTheme == ApplicationTheme.Dark
			? ElementTheme.Dark
			: ElementTheme.Light;

		// Set the requested theme based on the event
		// If "Use System Setting" is used, the current system color mode will be assigned which can be either light/dark
		// Also performs animated icon switch based on theme
		switch (e.NewTheme)
		{
			case "Light":
				{
					// Set the title bar theme
					AppWindow.TitleBar.PreferredTheme = TitleBarTheme.Light;

					// Set the app's theme
					RootGrid.RequestedTheme = ElementTheme.Light;

					// Change the navigation icons based on dark/light theme only if "Animated" is the current icons style in use
					if (string.Equals(Atlas.Settings.IconsStyle, "Animated", StringComparison.OrdinalIgnoreCase))
					{
#if APP_CONTROL_MANAGER
						ViewModel.AllowNewAppsIcon = new AnimatedIcon
						{
							Margin = new(0, -6, -6, -6),
							Source = new StarBlack()
						};
#endif
						ViewModel.UpdateIcon = new AnimatedIcon
						{
							Margin = new(0, -25, -25, -25),
							Source = new HeartPulse()
						};

					}

					break;
				}
			case "Dark":
				{
					AppWindow.TitleBar.PreferredTheme = TitleBarTheme.Dark;

					RootGrid.RequestedTheme = ElementTheme.Dark;

					// Change the navigation icons based on dark/light theme only if "Animated" is the current icons style in use
					if (string.Equals(Atlas.Settings.IconsStyle, "Animated", StringComparison.OrdinalIgnoreCase))
					{
#if APP_CONTROL_MANAGER
						ViewModel.AllowNewAppsIcon = new AnimatedIcon
						{
							Margin = new(0, -6, -6, -6),
							Source = new StarYellow()
						};
#endif
						ViewModel.UpdateIcon = new AnimatedIcon
						{
							Margin = new(0, -5, -5, -5),
							Source = new Heart()
						};

					}

					break;
				}

			// if System Theme is selected
			default:
				{
					AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;

					RootGrid.RequestedTheme = currentColorMode;

					if (currentColorMode is ElementTheme.Dark)
					{
						// Change the navigation icons based on dark/light theme only if "Animated" is the current icons style in use
						if (string.Equals(Atlas.Settings.IconsStyle, "Animated", StringComparison.OrdinalIgnoreCase))
						{
#if APP_CONTROL_MANAGER
							ViewModel.AllowNewAppsIcon = new AnimatedIcon
							{
								Margin = new(0, -6, -6, -6),
								Source = new StarYellow()
							};
#endif
							ViewModel.UpdateIcon = new AnimatedIcon
							{
								Margin = new(0, -5, -5, -5),
								Source = new Heart()
							};

						}
					}
					else
					{
						// Change the navigation icons based on dark/light theme only if "Animated" is the current icons style in use
						if (string.Equals(Atlas.Settings.IconsStyle, "Animated", StringComparison.OrdinalIgnoreCase))
						{
#if APP_CONTROL_MANAGER
							ViewModel.AllowNewAppsIcon = new AnimatedIcon
							{
								Margin = new(0, -6, -6, -6),
								Source = new StarBlack()
							};
#endif
							ViewModel.UpdateIcon = new AnimatedIcon
							{
								Margin = new(0, -25, -25, -25),
								Source = new HeartPulse()
							};

						}
					}

					break;
				}
		}

		Evaluate_SidebarSplitViewDisplayModeChangerButtonIsChecked(); // The sidebar border's background must be re-assigned since it uses ThemeResource background.
	}

	/// <summary>
	/// Event handler for the AppWindow Closing event.
	/// Shows a confirmation dialog before closing the application.
	/// </summary>
	private async void AppWindow_Closing(AppWindow sender, AppWindowClosingEventArgs args)
	{
		// If confirmation is never required, or automatic confirmation is selected and no activity requires confirmation,
		// allow the existing close operation to continue without showing a confirmation dialog.
		if (Atlas.Settings.AppCloseConfirmationBehavior == 2 ||
			(Atlas.Settings.AppCloseConfirmationBehavior == 1 && !TaskTracking.AppNeedsCloseConfirmation))
		{
			return;
		}

		// Cancel the closing operation immediately to allow for async confirmation
		args.Cancel = true;

		// Close without re-triggering the cancelable AppWindow.Closing event loop
		await AskForConfirmation(Close);
	}

	/// <summary>
	/// a method to manually refresh localized text for all UI elements in the MainWindow.
	/// All of the elements in the window's XAML that use x:UID must have an x:Name to be easily referenced in this method.
	/// </summary>
	internal void RefreshLocalizedContent()
	{
		try
		{
			// Create a new Resource Loader after changing the language of the app
			Microsoft.Windows.ApplicationModel.Resources.ResourceLoader resourceLoader = new();

			// Assign it to the Rizz in Atlas so any subsequent calls to it will receive the new strings
			Atlas.Rizz = resourceLoader;

			// Rebuild the dictionaries related to UI elements
			// Anything else that will be added in the future that will store texts related to UI elements on the Window itself from the resw file will have to be updated as well.
			ViewModel.RebuildBreadcrumbMappings();
			ViewModel.RebuildNavigationPageToItemContentMapForSearch();

#if HARDEN_SYSTEM_SECURITY
			HardenSystemSecurity.Traverse.MUnitCatalog.MarkContentSearchStale();
#endif

			HomeNavItem.Content = Atlas.GetStr("HomeNavItem/Content");
			AutomationProperties.SetHelpText(HomeNavItem, Atlas.GetStr("HomeNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(HomeNavItem, Atlas.GetStr("HomeNavItem/ToolTipService/ToolTip"));

			GitHubDocsNavItem.Content = Atlas.GetStr("GitHubDocsNavItem/Content");
			AutomationProperties.SetHelpText(GitHubDocsNavItem, Atlas.GetStr("GitHubDocsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(GitHubDocsNavItem, Atlas.GetStr("GitHubDocsNavItem/ToolTipService/ToolTip"));

			LogsNavItem.Content = Atlas.GetStr("LogsNavItem/Content");
			AutomationProperties.SetHelpText(LogsNavItem, Atlas.GetStr("LogsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(LogsNavItem, Atlas.GetStr("LogsNavItem/ToolTipService/ToolTip"));

			UpdateNavItem.Content = Atlas.GetStr("UpdateNavItem/Content");
			AutomationProperties.SetHelpText(UpdateNavItem, Atlas.GetStr("UpdateNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(UpdateNavItem, Atlas.GetStr("UpdateNavItem/ToolTipService/ToolTip"));

#if HARDEN_SYSTEM_SECURITY

			TitleBarSearchBox.PlaceholderText = Atlas.GetStr("MainSearchAutoSuggestBox/PlaceholderText");
			AutomationProperties.SetHelpText(TitleBarSearchBox, Atlas.GetStr("MainSearchAutoSuggestBox/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(TitleBarSearchBox, Atlas.GetStr("MainSearchAutoSuggestBox/ToolTipService/ToolTip"));

			// Main navigation items for Harden System Security
			ProtectNavigationViewItemHeader.Content = Atlas.GetStr("ProtectNavigationViewItemHeader/Content");

			ProtectNavItem.Content = Atlas.GetStr("ProtectNavigationViewItem/Content");
			AutomationProperties.SetHelpText(ProtectNavItem, Atlas.GetStr("ProtectNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ProtectNavItem, Atlas.GetStr("ProtectNavigationViewItem/ToolTipService/ToolTip"));

			MicrosoftDefenderNavItem.Content = Atlas.GetStr("MicrosoftDefenderNavItem/Content");
			AutomationProperties.SetHelpText(MicrosoftDefenderNavItem, Atlas.GetStr("MicrosoftDefenderNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MicrosoftDefenderNavItem, Atlas.GetStr("MicrosoftDefenderNavItem/ToolTipService/ToolTip"));

			ASRNavItem.Content = Atlas.GetStr("ASRNavItem/Content");
			AutomationProperties.SetHelpText(ASRNavItem, Atlas.GetStr("ASRNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ASRNavItem, Atlas.GetStr("ASRNavItem/ToolTipService/ToolTip"));

			BitLockerNavItem.Content = Atlas.GetStr("BitLockerNavItem/Content");
			AutomationProperties.SetHelpText(BitLockerNavItem, Atlas.GetStr("BitLockerNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(BitLockerNavItem, Atlas.GetStr("BitLockerNavItem/ToolTipService/ToolTip"));

			TLSSecurityNavItem.Content = Atlas.GetStr("TLSSecurityNavItem/Content");
			AutomationProperties.SetHelpText(TLSSecurityNavItem, Atlas.GetStr("TLSSecurityNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(TLSSecurityNavItem, Atlas.GetStr("TLSSecurityNavItem/ToolTipService/ToolTip"));

			LockScreenNavItem.Content = Atlas.GetStr("LockScreenNavItem/Content");
			AutomationProperties.SetHelpText(LockScreenNavItem, Atlas.GetStr("LockScreenNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(LockScreenNavItem, Atlas.GetStr("LockScreenNavItem/ToolTipService/ToolTip"));

			UACNavItem.Content = Atlas.GetStr("UACNavItem/Content");
			AutomationProperties.SetHelpText(UACNavItem, Atlas.GetStr("UACNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(UACNavItem, Atlas.GetStr("UACNavItem/ToolTipService/ToolTip"));

			DeviceGuardNavItem.Content = Atlas.GetStr("DeviceGuardNavItem/Content");
			AutomationProperties.SetHelpText(DeviceGuardNavItem, Atlas.GetStr("DeviceGuardNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(DeviceGuardNavItem, Atlas.GetStr("DeviceGuardNavItem/ToolTipService/ToolTip"));

			WindowsFirewallNavItem.Content = Atlas.GetStr("WindowsFirewallNavItem/Content");
			AutomationProperties.SetHelpText(WindowsFirewallNavItem, Atlas.GetStr("WindowsFirewallNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(WindowsFirewallNavItem, Atlas.GetStr("WindowsFirewallNavItem/ToolTipService/ToolTip"));

			OptionalWindowsFeaturesNavItem.Content = Atlas.GetStr("OptionalWindowsFeaturesNavItem/Content");
			AutomationProperties.SetHelpText(OptionalWindowsFeaturesNavItem, Atlas.GetStr("OptionalWindowsFeaturesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(OptionalWindowsFeaturesNavItem, Atlas.GetStr("OptionalWindowsFeaturesNavItem/ToolTipService/ToolTip"));

			WindowsNetworkingNavItem.Content = Atlas.GetStr("WindowsNetworkingNavItem/Content");
			AutomationProperties.SetHelpText(WindowsNetworkingNavItem, Atlas.GetStr("WindowsNetworkingNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(WindowsNetworkingNavItem, Atlas.GetStr("WindowsNetworkingNavItem/ToolTipService/ToolTip"));

			MiscellaneousNavItem.Content = Atlas.GetStr("MiscellaneousNavItem/Content");
			AutomationProperties.SetHelpText(MiscellaneousNavItem, Atlas.GetStr("MiscellaneousNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MiscellaneousNavItem, Atlas.GetStr("MiscellaneousNavItem/ToolTipService/ToolTip"));

			WindowsUpdateNavItem.Content = Atlas.GetStr("WindowsUpdateNavItem/Content");
			AutomationProperties.SetHelpText(WindowsUpdateNavItem, Atlas.GetStr("WindowsUpdateNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(WindowsUpdateNavItem, Atlas.GetStr("WindowsUpdateNavItem/ToolTipService/ToolTip"));

			EdgeBrowserNavItem.Content = Atlas.GetStr("EdgeBrowserNavItem/Content");
			AutomationProperties.SetHelpText(EdgeBrowserNavItem, Atlas.GetStr("EdgeBrowserNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(EdgeBrowserNavItem, Atlas.GetStr("EdgeBrowserNavItem/ToolTipService/ToolTip"));

			CertificatesNavItem.Content = Atlas.GetStr("CertificatesNavItem/Content");
			AutomationProperties.SetHelpText(CertificatesNavItem, Atlas.GetStr("CertificatesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CertificatesNavItem, Atlas.GetStr("CertificatesNavItem/ToolTipService/ToolTip"));

			CountryIPBlockingNavItem.Content = Atlas.GetStr("CountryIPBlockingNavItem/Content");
			AutomationProperties.SetHelpText(CountryIPBlockingNavItem, Atlas.GetStr("CountryIPBlockingNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CountryIPBlockingNavItem, Atlas.GetStr("CountryIPBlockingNavItem/ToolTipService/ToolTip"));

			NonAdminCommandsNavItem.Content = Atlas.GetStr("NonAdminCommandsNavItem/Content");
			AutomationProperties.SetHelpText(NonAdminCommandsNavItem, Atlas.GetStr("NonAdminCommandsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(NonAdminCommandsNavItem, Atlas.GetStr("NonAdminCommandsNavItem/ToolTipService/ToolTip"));

			InstalledAppsManagementNavItem.Content = Atlas.GetStr("InstalledAppsManagementNavItem/Content");
			AutomationProperties.SetHelpText(InstalledAppsManagementNavItem, Atlas.GetStr("InstalledAppsManagementNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(InstalledAppsManagementNavItem, Atlas.GetStr("InstalledAppsManagementNavItem/ToolTipService/ToolTip"));

			WinGetManagementNavItem.Content = Atlas.GetStr("WinGetManagementNavItem/Content");
			AutomationProperties.SetHelpText(WinGetManagementNavItem, Atlas.GetStr("WinGetManagementNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(WinGetManagementNavItem, Atlas.GetStr("WinGetManagementNavItem/ToolTipService/ToolTip"));

			FileReputationNavItem.Content = Atlas.GetStr("FileReputationNavItem/Content");
			AutomationProperties.SetHelpText(FileReputationNavItem, Atlas.GetStr("FileReputationNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(FileReputationNavItem, Atlas.GetStr("FileReputationNavItem/ToolTipService/ToolTip"));

			GroupPolicyEditorNavItem.Content = Atlas.GetStr("GroupPolicyEditorNavItem/Content");
			AutomationProperties.SetHelpText(GroupPolicyEditorNavItem, Atlas.GetStr("GroupPolicyEditorNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(GroupPolicyEditorNavItem, Atlas.GetStr("GroupPolicyEditorNavItem/ToolTipService/ToolTip"));

			DocumentationNavigationViewItemHeader.Content = Atlas.GetStr("DocumentationNavigationViewItemHeader/Content");

			SidebarTextBlock.Text = Atlas.GetStr("SidebarTextBlock/Text");

			SidebarMainCaptionTextBlock.Text = Atlas.GetStr("SidebarMainCaptionTextBlock/Text");

			SidebarHelpHyperlinkTextBlock.Text = Atlas.GetStr("SidebarHelpHyperlinkTextBlock/Text");

			MicrosoftSecurityBaselineNavItem.Content = Atlas.GetStr("MicrosoftSecurityBaselineNavItem/Content");
			AutomationProperties.SetHelpText(MicrosoftSecurityBaselineNavItem, Atlas.GetStr("MicrosoftSecurityBaselineNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MicrosoftSecurityBaselineNavItem, Atlas.GetStr("MicrosoftSecurityBaselineNavItem/ToolTipService/ToolTip"));

			MicrosoftBaseLinesOverridesNavItem.Content = Atlas.GetStr("MicrosoftBaseLinesOverridesNavItem/Content");
			AutomationProperties.SetHelpText(MicrosoftBaseLinesOverridesNavItem, Atlas.GetStr("MicrosoftBaseLinesOverridesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MicrosoftBaseLinesOverridesNavItem, Atlas.GetStr("MicrosoftBaseLinesOverridesNavItem/ToolTipService/ToolTip"));

			Microsoft365AppsSecurityBaselineNavItem.Content = Atlas.GetStr("Microsoft365AppsSecurityBaselineNavItem/Content");
			AutomationProperties.SetHelpText(Microsoft365AppsSecurityBaselineNavItem, Atlas.GetStr("Microsoft365AppsSecurityBaselineNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(Microsoft365AppsSecurityBaselineNavItem, Atlas.GetStr("Microsoft365AppsSecurityBaselineNavItem/ToolTipService/ToolTip"));

			AuditPoliciesNavItem.Content = Atlas.GetStr("AuditPoliciesNavItem/Content");
			AutomationProperties.SetHelpText(AuditPoliciesNavItem, Atlas.GetStr("AuditPoliciesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(AuditPoliciesNavItem, Atlas.GetStr("AuditPoliciesNavItem/ToolTipService/ToolTip"));

			CBOMNavItem.Content = Atlas.GetStr("CBOMNavItem/Content");
			AutomationProperties.SetHelpText(CBOMNavItem, Atlas.GetStr("CBOMNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CBOMNavItem, Atlas.GetStr("CBOMNavItem/ToolTipService/ToolTip"));

			IntuneNavItem.Content = Atlas.GetStr("IntuneNavItem/Content");
			AutomationProperties.SetHelpText(IntuneNavItem, Atlas.GetStr("IntuneNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(IntuneNavItem, Atlas.GetStr("IntuneNavItem/ToolTipService/ToolTip"));

			CSPNavItem.Content = Atlas.GetStr("CSPNavItem/Content");
			AutomationProperties.SetHelpText(CSPNavItem, Atlas.GetStr("CSPNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CSPNavItem, Atlas.GetStr("CSPNavItem/ToolTipService/ToolTip"));

			ExtraFeaturesNavigationViewItemHeader.Content = Atlas.GetStr("ExtraFeaturesNavigationViewItemHeader/Content");

			ExtrasNavigationViewItem.Content = Atlas.GetStr("ExtrasNavigationViewItem/Content");
			AutomationProperties.SetHelpText(ExtrasNavigationViewItem, Atlas.GetStr("ExtrasNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ExtrasNavigationViewItem, Atlas.GetStr("ExtrasNavigationViewItem/ToolTipService/ToolTip"));

			DuplicatePhotosFinderNavigationViewItem.Content = Atlas.GetStr("DuplicatePhotosFinderNavigationViewItem/Content");
			AutomationProperties.SetHelpText(DuplicatePhotosFinderNavigationViewItem, Atlas.GetStr("DuplicatePhotosFinderNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(DuplicatePhotosFinderNavigationViewItem, Atlas.GetStr("DuplicatePhotosFinderNavigationViewItem/ToolTipService/ToolTip"));

			EXIFManagerNavigationViewItem.Content = Atlas.GetStr("EXIFManagerNavigationViewItem/Content");
			AutomationProperties.SetHelpText(EXIFManagerNavigationViewItem, Atlas.GetStr("EXIFManagerNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(EXIFManagerNavigationViewItem, Atlas.GetStr("EXIFManagerNavigationViewItem/ToolTipService/ToolTip"));

			DownloadManagerNavigationViewItem.Content = Atlas.GetStr("DownloadManagerNavigationViewItem/Content");
			AutomationProperties.SetHelpText(DownloadManagerNavigationViewItem, Atlas.GetStr("DownloadManagerNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(DownloadManagerNavigationViewItem, Atlas.GetStr("DownloadManagerNavigationViewItem/ToolTipService/ToolTip"));

			ServiceManagerNavItem.Content = Atlas.GetStr("ServiceManagerNavItem/Content");
			AutomationProperties.SetHelpText(ServiceManagerNavItem, Atlas.GetStr("ServiceManagerNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ServiceManagerNavItem, Atlas.GetStr("ServiceManagerNavItem/ToolTipService/ToolTip"));

			BootableDriveMakerNavigationViewItem.Content = Atlas.GetStr("BootableDriveMakerNavigationViewItem/Content");
			AutomationProperties.SetHelpText(BootableDriveMakerNavigationViewItem, Atlas.GetStr("BootableDriveMakerNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(BootableDriveMakerNavigationViewItem, Atlas.GetStr("BootableDriveMakerNavigationViewItem/ToolTipService/ToolTip"));

			ExploitMitigationsNavItem.Content = Atlas.GetStr("ExploitMitigationsNavItem/Content");
			AutomationProperties.SetHelpText(ExploitMitigationsNavItem, Atlas.GetStr("ExploitMitigationsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ExploitMitigationsNavItem, Atlas.GetStr("ExploitMitigationsNavItem/ToolTipService/ToolTip"));

			SandboxMakerNavItem.Content = Atlas.GetStr("SandboxMakerNavItem/Content");
			AutomationProperties.SetHelpText(SandboxMakerNavItem, Atlas.GetStr("SandboxMakerNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(SandboxMakerNavItem, Atlas.GetStr("SandboxMakerNavItem/ToolTipService/ToolTip"));

			SecureVaultNavigationViewItem.Content = Atlas.GetStr("SecureVaultNavigationViewItem/Content");
			AutomationProperties.SetHelpText(SecureVaultNavigationViewItem, Atlas.GetStr("SecureVaultNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(SecureVaultNavigationViewItem, Atlas.GetStr("SecureVaultNavigationViewItem/ToolTipService/ToolTip"));

			TweaksNavItem.Content = Atlas.GetStr("TweaksNavItem/Content");
			AutomationProperties.SetHelpText(TweaksNavItem, Atlas.GetStr("TweaksNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(TweaksNavItem, Atlas.GetStr("TweaksNavItem/ToolTipService/ToolTip"));

			DNSNavigationViewItem.Content = Atlas.GetStr("DNSNavigationViewItem/Content");
			AutomationProperties.SetHelpText(DNSNavigationViewItem, Atlas.GetStr("DNSNavigationViewItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(DNSNavigationViewItem, Atlas.GetStr("DNSNavigationViewItem/ToolTipService/ToolTip"));
#endif

#if APP_CONTROL_MANAGER
			CustomUIElements.CustomPatternBasedFilePath.PopulateFilePathPatternExamplesCollection();

			CreationNavigationViewItemHeader.Content = Atlas.GetStr("CreationNavigationViewItemHeader/Content");

			CreatePolicyNavItem.Content = Atlas.GetStr("CreatePolicyNavItem/Content");
			AutomationProperties.SetHelpText(CreatePolicyNavItem, Atlas.GetStr("CreatePolicyNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CreatePolicyNavItem, Atlas.GetStr("CreatePolicyNavItem/ToolTipService/ToolTip"));

			CreateSupplementalPolicyNavItem.Content = Atlas.GetStr("CreateSupplementalPolicyNavItem/Content");
			AutomationProperties.SetHelpText(CreateSupplementalPolicyNavItem, Atlas.GetStr("CreateSupplementalPolicyNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CreateSupplementalPolicyNavItem, Atlas.GetStr("CreateSupplementalPolicyNavItem/ToolTipService/ToolTip"));

			CreateDenyPolicyNavItem.Content = Atlas.GetStr("CreateDenyPolicyNavItem/Content");
			AutomationProperties.SetHelpText(CreateDenyPolicyNavItem, Atlas.GetStr("CreateDenyPolicyNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CreateDenyPolicyNavItem, Atlas.GetStr("CreateDenyPolicyNavItem/ToolTipService/ToolTip"));

			CertificatesNavigationViewItemHeader.Content = Atlas.GetStr("CertificatesNavigationViewItemHeader/Content");

			BuildNewCertificateNavItem.Content = Atlas.GetStr("BuildNewCertificateNavItem/Content");
			AutomationProperties.SetHelpText(BuildNewCertificateNavItem, Atlas.GetStr("BuildNewCertificateNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(BuildNewCertificateNavItem, Atlas.GetStr("BuildNewCertificateNavItem/ToolTipService/ToolTip"));

			ViewFileCertificatesNavItem.Content = Atlas.GetStr("ViewFileCertificatesNavItem/Content");
			AutomationProperties.SetHelpText(ViewFileCertificatesNavItem, Atlas.GetStr("ViewFileCertificatesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ViewFileCertificatesNavItem, Atlas.GetStr("ViewFileCertificatesNavItem/ToolTipService/ToolTip"));

			LogsProcessingNavigationViewItemHeader.Content = Atlas.GetStr("LogsProcessingNavigationViewItemHeader/Content");

			CreatePolicyFromEventLogsNavItem.Content = Atlas.GetStr("CreatePolicyFromEventLogsNavItem/Content");
			AutomationProperties.SetHelpText(CreatePolicyFromEventLogsNavItem, Atlas.GetStr("CreatePolicyFromEventLogsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CreatePolicyFromEventLogsNavItem, Atlas.GetStr("CreatePolicyFromEventLogsNavItem/ToolTipService/ToolTip"));

			CreatePolicyFromMDEAHNavItem.Content = Atlas.GetStr("CreatePolicyFromMDEAHNavItem/Content");
			AutomationProperties.SetHelpText(CreatePolicyFromMDEAHNavItem, Atlas.GetStr("CreatePolicyFromMDEAHNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(CreatePolicyFromMDEAHNavItem, Atlas.GetStr("CreatePolicyFromMDEAHNavItem/ToolTipService/ToolTip"));

			TacticalNavigationViewItemHeader.Content = Atlas.GetStr("TacticalNavigationViewItemHeader/Content");

			AllowNewAppsNavItem.Content = Atlas.GetStr("AllowNewAppsNavItem/Content");
			AutomationProperties.SetHelpText(AllowNewAppsNavItem, Atlas.GetStr("AllowNewAppsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(AllowNewAppsNavItem, Atlas.GetStr("AllowNewAppsNavItem/ToolTipService/ToolTip"));

			PolicyEditorNavItem.Content = Atlas.GetStr("PolicyEditorNavItem/Content");

			SimulationNavItem.Content = Atlas.GetStr("SimulationNavItem/Content");
			AutomationProperties.SetHelpText(SimulationNavItem, Atlas.GetStr("SimulationNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(SimulationNavItem, Atlas.GetStr("SimulationNavItem/ToolTipService/ToolTip"));

			InfoGatheringNavigationViewItemHeader.Content = Atlas.GetStr("InfoGatheringNavigationViewItemHeader/Content");

			SystemInformationNavItem.Content = Atlas.GetStr("SystemInformationNavItem/Content");
			AutomationProperties.SetHelpText(SystemInformationNavItem, Atlas.GetStr("SystemInformationNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(SystemInformationNavItem, Atlas.GetStr("SystemInformationNavItem/ToolTipService/ToolTip"));

			GetCodeIntegrityHashesNavItem.Content = Atlas.GetStr("GetCodeIntegrityHashesNavItem/Content");
			AutomationProperties.SetHelpText(GetCodeIntegrityHashesNavItem, Atlas.GetStr("GetCodeIntegrityHashesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(GetCodeIntegrityHashesNavItem, Atlas.GetStr("GetCodeIntegrityHashesNavItem/ToolTipService/ToolTip"));

			GetSecurePolicySettingsNavItem.Content = Atlas.GetStr("GetSecurePolicySettingsNavItem/Content");
			AutomationProperties.SetHelpText(GetSecurePolicySettingsNavItem, Atlas.GetStr("GetSecurePolicySettingsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(GetSecurePolicySettingsNavItem, Atlas.GetStr("GetSecurePolicySettingsNavItem/ToolTipService/ToolTip"));

			PolicyManagementNavigationViewItemHeader.Content = Atlas.GetStr("PolicyManagementNavigationViewItemHeader/Content");

			ConfigurePolicyRuleOptionsNavItem.Content = Atlas.GetStr("ConfigurePolicyRuleOptionsNavItem/Content");
			AutomationProperties.SetHelpText(ConfigurePolicyRuleOptionsNavItem, Atlas.GetStr("ConfigurePolicyRuleOptionsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ConfigurePolicyRuleOptionsNavItem, Atlas.GetStr("ConfigurePolicyRuleOptionsNavItem/ToolTipService/ToolTip"));

			MergePoliciesNavItem.Content = Atlas.GetStr("MergePoliciesNavItem/Content");
			AutomationProperties.SetHelpText(MergePoliciesNavItem, Atlas.GetStr("MergePoliciesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MergePoliciesNavItem, Atlas.GetStr("MergePoliciesNavItem/ToolTipService/ToolTip"));

			DeploymentNavItem.Content = Atlas.GetStr("DeploymentNavItem/Content");
			AutomationProperties.SetHelpText(DeploymentNavItem, Atlas.GetStr("DeploymentNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(DeploymentNavItem, Atlas.GetStr("DeploymentNavItem/ToolTipService/ToolTip"));

			ValidatePoliciesNavItem.Content = Atlas.GetStr("ValidatePoliciesNavItem/Content");
			AutomationProperties.SetHelpText(ValidatePoliciesNavItem, Atlas.GetStr("ValidatePoliciesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ValidatePoliciesNavItem, Atlas.GetStr("ValidatePoliciesNavItem/ToolTipService/ToolTip"));

			SidebarPoliciesLibraryTextBlock.Text = Atlas.GetStr("SidebarPoliciesLibraryTextBlock/Text");

			OpenConfigDirectoryButtonText.Text = Atlas.GetStr("OpenConfigDirectoryButtonText/Text");

			MSFTDocsNavItem.Content = Atlas.GetStr("MSFTDocsNavItem/Content");
			AutomationProperties.SetHelpText(MSFTDocsNavItem, Atlas.GetStr("MSFTDocsNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(MSFTDocsNavItem, Atlas.GetStr("MSFTDocsNavItem/ToolTipService/ToolTip"));

			AutomationProperties.SetHelpText(OpenConfigDirectoryButton, Atlas.GetStr("OpenConfigDirectoryButton/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(OpenConfigDirectoryButton, Atlas.GetStr("OpenConfigDirectoryButton/ToolTipService/ToolTip"));

			PersistentPoliciesLibraryToggleSwitch.OnContent = Atlas.GetStr("ToggleSwitchGeneral/OnContent");
			PersistentPoliciesLibraryToggleSwitch.OffContent = Atlas.GetStr("ToggleSwitchGeneral/OffContent");

			FirewallSentinelNavItem.Content = Atlas.GetStr("FirewallSentinelNavItem/Content");
			AutomationProperties.SetHelpText(FirewallSentinelNavItem, Atlas.GetStr("FirewallSentinelNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(FirewallSentinelNavItem, Atlas.GetStr("FirewallSentinelNavItem/ToolTipService/ToolTip"));

			ComparePoliciesNavItem.Content = Atlas.GetStr("ComparePoliciesNavItem/Content");
			AutomationProperties.SetHelpText(ComparePoliciesNavItem, Atlas.GetStr("ComparePoliciesNavItem/AutomationProperties/HelpText"));
			ToolTipService.SetToolTip(ComparePoliciesNavItem, Atlas.GetStr("ComparePoliciesNavItem/ToolTipService/ToolTip"));

#endif

			Logger.Write("MainWindow localized text refreshed successfully");
		}
		catch (Exception ex)
		{
			Logger.Write($"Error refreshing localized text: {ex.Message}");
		}
	}

#if APP_CONTROL_MANAGER

	/// <summary>
	/// Handles clicking on a sidebar item.
	/// 1. Finds the parent Grid (ItemRoot).
	/// 2. Manually applies the active visual state (Border + Elevation).
	/// 3. Sets a lock (_ignoreScrollUpdates) so the scroll logic doesn't override this selection immediately.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Button))]
	[DynamicWindowsRuntimeCast(typeof(Grid))]
	private void OnAnimatedItemClicked(object sender, RoutedEventArgs e)
	{
		Button button = (Button)sender;

		// Walk up the visual tree to find the root Grid of the DataTemplate (ItemRoot)
		// Structure: Button -> Grid (ItemRoot) -> SwipeControl
		Grid? itemRoot = null;

		DependencyObject parent = VisualTreeHelper.GetParent(button);
		while (parent != null)
		{
			if (parent is Grid grid && string.Equals(grid.Name, "ItemRoot", StringComparison.Ordinal))
			{
				itemRoot = grid;
				break;
			}
			parent = VisualTreeHelper.GetParent(parent);
		}

		if (itemRoot != null)
		{
			// Disable scroll-based auto-selection temporarily
			// This ensures that clicking an item (even in a small list where it doesn't move to center)
			// will still select it visually.
			_ignoreScrollUpdates = true;
			_resetScrollUpdateTimer?.Start();

			// Apply active visual state to the clicked item
			UpdateActiveSidebarItemVisuals(itemRoot);

			// Start the bring-into-view animation
			itemRoot.StartBringIntoView(new BringIntoViewOptions()
			{
				VerticalAlignmentRatio = 0.5,
				AnimationDesired = true,
			});
		}
	}

	/// <summary>
	/// Handles automatic selection of the center item during scrolling.
	/// respects the _ignoreScrollUpdates lock to prevent overriding explicit clicks.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(SwipeControl))]
	[DynamicWindowsRuntimeCast(typeof(Grid))]
	private void Animated_ScrollViewer_ViewChanged(object sender, ScrollViewerViewChangedEventArgs e)
	{
		// If the user just clicked an item, ignore scroll updates for a short time
		if (_ignoreScrollUpdates) return;

		// Ensure we have items
		if (animatedScrollRepeater.ItemsSource is not System.Collections.IEnumerable source || !source.GetEnumerator().MoveNext())
			return;

		// Calculate the vertical center of the viewport.
		// Since we will transform item coordinates directly to the ScrollViewer, we just need the center of the visible area (ViewportHeight / 2).
		double viewportCenterY = Animated_ScrollViewer.ViewportHeight / 2.0;

		double minDistance = double.MaxValue;
		Grid? closestElement = null;

		// Iterate through realized elements
		// Using FilteredSidebarPolicies because that's what the ItemsRepeater is bound to.
		for (int i = 0; i < ViewModel.FilteredSidebarPolicies.Count; i++)
		{
			// TryGetElement returns the Root of DataTemplate -> SwipeControl
			UIElement? element = animatedScrollRepeater.TryGetElement(i);

			if (element is SwipeControl swipeControl && swipeControl.Content is Grid itemRoot)
			{
				// Get position relative to the ScrollViewer directly.
				// This handles cases where the ItemsRepeater is centered inside the ScrollViewer (via Grid wrapper).
				GeneralTransform transform = swipeControl.TransformToVisual(Animated_ScrollViewer);
				Point position = transform.TransformPoint(new Point(0, 0));

				// Calculate the center Y of the item itself
				double itemCenterY = position.Y + (swipeControl.ActualSize.Y / 2.0);

				// Distance from viewport center
				double distance = Math.Abs(itemCenterY - viewportCenterY);

				if (distance < minDistance)
				{
					minDistance = distance;
					closestElement = itemRoot; // We still want to style the inner Grid
				}
			}
		}

		if (closestElement != null)
		{
			UpdateActiveSidebarItemVisuals(closestElement);
		}
	}

	/// <summary>
	/// Applies visual styles (Gradient Border + Elevation) to the target Grid.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Border))]
	private void UpdateActiveSidebarItemVisuals(Grid newGrid)
	{
		// 1. Reset the previously selected item if it's different
		if (_lastSelectedSidebarGrid != null && _lastSelectedSidebarGrid != newGrid)
		{
			ResetSidebarItemVisuals(_lastSelectedSidebarGrid);
		}

		// Avoid unnecessary property setting if it's the same item
		if (_lastSelectedSidebarGrid == newGrid)
			return;

		// 2. Apply active styles

		// Elevation: Lift the Grid up by 32px on Z-axis to cast Shadow
		newGrid.Translation = new Vector3(0, 0, 32);

		// Gradient Border: Find the overlay border and set Opacity to 1
		// Visual Tree: Grid(ItemRoot) -> Children -> Border
		foreach (UIElement child in newGrid.Children)
		{
			if (child is Border border && string.Equals(border.Name, "HighlightBorder", StringComparison.Ordinal))
			{
				border.Opacity = 1.0;
				break;
			}
		}

		// 3. Update reference
		_lastSelectedSidebarGrid = newGrid;
	}

	/// <summary>
	/// Resets the visual state of a sidebar item to its default (inactive) state.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Border))]
	private static void ResetSidebarItemVisuals(Grid grid)
	{
		// Reset Elevation
		grid.Translation = Vector3.Zero;

		// Hide Gradient Border
		foreach (UIElement child in grid.Children)
		{
			if (child is Border border && string.Equals(border.Name, "HighlightBorder", StringComparison.Ordinal))
			{
				border.Opacity = 0.0;
				break;
			}
		}
	}

	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private void OnAnimatedItemGotFocus(object sender, RoutedEventArgs e)
	{
		// When the clicked item has been received, bring it to the middle of the viewport.
		((FrameworkElement)sender).StartBringIntoView(new BringIntoViewOptions()
		{
			VerticalAlignmentRatio = 0.5,
			AnimationDesired = true,
		});
	}

	/// <summary>
	/// Occurs each time an element is made ready for use, necessary for virtualization.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(Control))]
	[DynamicWindowsRuntimeCast(typeof(SwipeControl))]
	[DynamicWindowsRuntimeCast(typeof(Grid))]
	private void OnElementPrepared(ItemsRepeater sender, ItemsRepeaterElementPreparedEventArgs args)
	{
		// Cache Height and Margin for optimization
		if (AnimatedBtnHeight == 0)
		{
			if (args.Element is Control control)
			{
				AnimatedBtnHeight = control.ActualHeight;
				AnimatedBtnMargin = control.Margin;
			}
		}

		// Handle Element Reset and Composition Animation
		// Root is SwipeControl
		if (args.Element is SwipeControl swipeControl)
		{
			// 1. Reset Visuals on Inner Grid
			if (swipeControl.Content is Grid itemRoot)
			{
				ResetSidebarItemVisuals(itemRoot);

				if (_lastSelectedSidebarGrid == itemRoot)
				{
					_lastSelectedSidebarGrid = null;
				}
			}

			// 2. Apply Composition Scaling Animation to the SwipeControl (Stable Root)
			Microsoft.UI.Composition.Visual item = ElementCompositionPreview.GetElementVisual(swipeControl);
			Microsoft.UI.Composition.Visual svVisual = ElementCompositionPreview.GetElementVisual(Animated_ScrollViewer);

			// We also need the ItemsRepeater visual to account for its Offset (Centering logic in XAML)
			Microsoft.UI.Composition.Visual repeaterVisual = ElementCompositionPreview.GetElementVisual(sender);

			Microsoft.UI.Composition.CompositionPropertySet scrollProperties = ElementCompositionPreview.GetScrollViewerManipulationPropertySet(Animated_ScrollViewer);

			Microsoft.UI.Composition.ExpressionAnimation scaleExpression = scrollProperties.Compositor.CreateExpressionAnimation();
			scaleExpression.SetReferenceParameter("svVisual", svVisual);
			scaleExpression.SetReferenceParameter("scrollProperties", scrollProperties);
			scaleExpression.SetReferenceParameter("item", item);
			scaleExpression.SetReferenceParameter("repeaterVisual", repeaterVisual);

			// Scale the item based on the distance of the item relative to the center of the viewport.
			// This operates on the Visual layer (Scale), while our active logic operates on Translation and Border Opacity.
			// Adding 'repeaterVisual.Offset.Y' to the item position calculation
			// So that when the list is short, the ItemsRepeater is centered in the Grid, creating a Y Offset.
			// We must add this offset to the item's local offset to get the true visual position relative to the ScrollViewer's content root.
			scaleExpression.Expression = "1 - abs((svVisual.Size.Y/2 - scrollProperties.Translation.Y) - (repeaterVisual.Offset.Y + item.Offset.Y + item.Size.Y/2))*(.25/(svVisual.Size.Y/2))";

			// Animate the item based on its distance to the center of the viewport.
			item.StartAnimation("Scale.X", scaleExpression);
			item.StartAnimation("Scale.Y", scaleExpression);
			Microsoft.UI.Composition.ExpressionAnimation centerPointExpression = scrollProperties.Compositor.CreateExpressionAnimation();
			centerPointExpression.SetReferenceParameter("item", item);
			centerPointExpression.Expression = "Vector3(item.Size.X/2, item.Size.Y/2, 0)";
			item.StartAnimation("CenterPoint", centerPointExpression);
		}
	}

	/// <summary>
	/// Triggers the transfer icon animation from any source UIElement to the SidebarButton.
	/// </summary>
	/// <param name="sourceElement">The element starting the animation.</param>
	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private void TriggerTransferIconAnimation(UIElement? sourceElement)
	{
		if (sourceElement == null || AnimationOverlay == null || SidebarButton == null || TransferIcon == null)
			return;

		// Get the visual of the TransferIcon icon
		Microsoft.UI.Composition.Visual transferIconVisual = ElementCompositionPreview.GetElementVisual(TransferIcon);
		Microsoft.UI.Composition.Compositor compositor = transferIconVisual.Compositor;

		// Calculate Start Position (Center of the source element)
		// We calculate relative to AnimationOverlay to ensure coordinates match the Canvas coordinate space directly
		GeneralTransform buttonTransform = sourceElement.TransformToVisual(AnimationOverlay);
		Point buttonPosition = buttonTransform.TransformPoint(new Point(0, 0));

		// Use ActualSize if available (FrameworkElement), otherwise 0
		double sourceWidth = (sourceElement as FrameworkElement)?.ActualWidth ?? 0;
		double sourceHeight = (sourceElement as FrameworkElement)?.ActualHeight ?? 0;

		float startX = (float)buttonPosition.X + (float)sourceWidth / 2 - (float)TransferIcon.ActualWidth / 2;
		float startY = (float)buttonPosition.Y + (float)sourceHeight / 2 - (float)TransferIcon.ActualHeight / 2;

		// Calculate End Position (Center of the SidebarButton in the TitleBar)
		GeneralTransform targetTransform = SidebarButton.TransformToVisual(AnimationOverlay);
		Point targetPosition = targetTransform.TransformPoint(new Point(0, 0));
		float endX = (float)targetPosition.X + (float)SidebarButton.ActualWidth / 2 - (float)TransferIcon.ActualWidth / 2;
		float endY = (float)targetPosition.Y + (float)SidebarButton.ActualHeight / 2 - (float)TransferIcon.ActualHeight / 2;

		// Reset visual state before starting animation
		transferIconVisual.Offset = new Vector3(startX, startY, 0);
		transferIconVisual.Opacity = 0.0f;
		transferIconVisual.Scale = new Vector3(1.0f, 1.0f, 1.0f); // Fixed size at 1.0

		// Create the easing function
		// Use a cubic bezier for a swoosh effect (starts slow, speeds up, slows down)
		Microsoft.UI.Composition.CubicBezierEasingFunction swooshEasing = compositor.CreateCubicBezierEasingFunction(new Vector2(0.55f, 0.055f), new Vector2(0.675f, 0.19f));

		// 1. Movement Animation (Vector3)
		Microsoft.UI.Composition.Vector3KeyFrameAnimation offsetAnimation = compositor.CreateVector3KeyFrameAnimation();
		offsetAnimation.InsertKeyFrame(0.0f, new Vector3(startX, startY, 0)); // Start at button
		offsetAnimation.InsertKeyFrame(1.0f, new Vector3(endX, endY, 0), swooshEasing);     // End at sidebar button
		offsetAnimation.Duration = TimeSpan.FromMilliseconds(800);

		// Set the target property for the offset animation
		offsetAnimation.Target = "Offset";

		// 2. Opacity Animation (Fade In then Fade Out)
		Microsoft.UI.Composition.ScalarKeyFrameAnimation opacityAnimation = compositor.CreateScalarKeyFrameAnimation();
		opacityAnimation.InsertKeyFrame(0.0f, 0.0f); // Invisible at start
		opacityAnimation.InsertKeyFrame(0.1f, 1.0f); // Quickly visible
		opacityAnimation.InsertKeyFrame(0.9f, 1.0f); // Stay visible until 90%
		opacityAnimation.InsertKeyFrame(1.0f, 0.0f); // Fade out rapidly at the very end
		opacityAnimation.Duration = TimeSpan.FromMilliseconds(800);

		// Set the target property for the opacity animation
		opacityAnimation.Target = "Opacity";

		// Create an Animation Group
		Microsoft.UI.Composition.CompositionAnimationGroup animationGroup = compositor.CreateAnimationGroup();
		animationGroup.Add(offsetAnimation);
		animationGroup.Add(opacityAnimation);

		// Start the animation
		// We use Offset for position relative to the Canvas parent
		// StartAnimationGroup expects animations inside to have their Target property set.
		transferIconVisual.StartAnimationGroup(animationGroup);
	}

	#region Event handlers for the Sidebar's Policies Library

	private async void OnSwipeSaveAsXML(SwipeItem sender, SwipeItemInvokedEventArgs args)
	{
		if (sender.CommandParameter is PolicyFileRepresent policyContext)
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				_ = await ExecuteSaveAsXML(policyContext);
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	private async void OnSwipeSaveAsCIP(SwipeItem sender, SwipeItemInvokedEventArgs args)
	{
		if (sender.CommandParameter is PolicyFileRepresent policyContext)
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				await ExecuteSaveAsCIP(policyContext);
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	private async void OnSwipeRemove(SwipeItem sender, SwipeItemInvokedEventArgs args)
	{
		if (sender.CommandParameter is PolicyFileRepresent policyContext)
		{
			await ExecuteRemove(policyContext);
		}
	}

	private async void OnSwipeOpenInPolicyEditor(SwipeItem sender, SwipeItemInvokedEventArgs args)
	{
		if (sender.CommandParameter is PolicyFileRepresent policyContext)
		{
			await ExecuteOpenInPolicyEditor(policyContext);
		}
	}

	private async void OnSaveAsXMLClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				_ = await ExecuteSaveAsXML(policyContext);
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	private async void OnSaveAsCIPClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				await ExecuteSaveAsCIP(policyContext);
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	private async void OnRemoveClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			await ExecuteRemove(policyContext);
		}
	}

	private async void OnOpenInPolicyEditorClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			await ExecuteOpenInPolicyEditor(policyContext);
		}
	}

	private async void OnConfigureRuleOptionsClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				await ViewModelProvider.ConfigurePolicyRuleOptionsVM.OpenInConfigurePolicyRuleOptions(policyContext);
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	private async void OnDeployClicked(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			try
			{
				ViewModel.SidebarElementsAreEnabled = false;

				await Task.Run(() =>
				{
					ViewModel.MainInfoBar.WriteInfo($"Deploying the policy: {policyContext.PolicyIdentifier}");

					PreDeploymentChecks.CheckForSignatureConflict(policyContext.PolicyObj);

					// If a base policy is being deployed, ensure its supplemental policy for AppControl Manager also gets deployed
					if (SupplementalForSelf.IsEligible(policyContext.PolicyObj))
						SupplementalForSelf.Deploy(policyContext.PolicyObj.PolicyID);

					CiToolHelper.UpdatePolicy(Management.ConvertXMLToBinary(policyContext.PolicyObj));

					ViewModel.MainInfoBar.WriteSuccess($"Successfully deployed the policy: {policyContext.PolicyIdentifier}");
				});
			}
			catch (Exception ex)
			{
				ViewModel.MainInfoBar.WriteError(ex);
			}
			finally
			{
				ViewModel.SidebarElementsAreEnabled = true;
			}
		}
	}

	internal static async Task<string?> ExecuteSaveAsXML(PolicyFileRepresent policyContext)
	{
		string fileName = $"{policyContext.PolicyIdentifier}.xml";

		string? savePath = await Atlas.AppDispatcher.EnqueueAsync(() =>
			 FileDialogHelper.ShowSaveFileDialog(Atlas.XMLFilePickerFilter, fileName)
		);

		if (savePath is null)
			return null;

		await Task.Run(() =>
		{
			// Ensure the file path ends with .xml
			if (!savePath.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
			{
				savePath += ".xml";
			}
			Management.SavePolicyToFile(policyContext.PolicyObj, savePath);
		});

		return savePath;
	}

	private static async Task ExecuteSaveAsCIP(PolicyFileRepresent policyContext)
	{
		string fileName = $"{policyContext.PolicyIdentifier}.cip";

		string? savePath = await Atlas.AppDispatcher.EnqueueAsync(() =>
			FileDialogHelper.ShowSaveFileDialog(Atlas.CIPFilesPickerFilter, fileName)
		);

		if (savePath is null)
			return;

		await Task.Run(() =>
		{
			// Ensure the file path ends with .cip
			if (!savePath.EndsWith(".cip", StringComparison.OrdinalIgnoreCase))
			{
				savePath += ".cip";
			}
			Management.ConvertXMLToBinary(policyContext.PolicyObj, savePath);
		});
	}

	/// <summary>
	/// Used when searching for policies in the Policies Library local cache.
	/// </summary>
	private static readonly EnumerationOptions enumerationOptionsForPoliciesLibraryRemoval = new()
	{
		RecurseSubdirectories = false,
		MatchCasing = MatchCasing.CaseInsensitive
	};

	/// <summary>
	/// The only method that should ever remove policies from the Sidebar Library.
	/// </summary>
	/// <exception cref="InvalidOperationException"></exception>
	private async Task ExecuteRemove(PolicyFileRepresent policyContext)
	{
		await ViewModel.PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			if (!ViewModel.SidebarPoliciesLibrary.Remove(policyContext))
			{
				throw new InvalidOperationException("Failed to remove the policy from the sidebar library.");
			}

			if (ViewModel.SidebarPoliciesLibrary.Count == 0)
			{
				// Hide the animated icons on the currently visible page
				Nav.AffectPagesAnimatedIconsVisibilitiesEx(false);

				sidebarVM.Nullify();
			}

			// If the library should be persistent
			if (Atlas.Settings.PersistentPoliciesLibrary)
			{
				await Task.Run(async () =>
				{
					IEnumerable<string> currentFiles = Directory.EnumerateFiles(ViewModel.GetSidebarPoliciesLibraryCacheLocation(), $"{policyContext.UniqueObjID}.xml", enumerationOptionsForPoliciesLibraryRemoval);
					foreach (string file in currentFiles)
					{
						File.Delete(file);
					}

					// Clean up the color tag cache to prevent orphaned entries
					await ViewModel.RemoveColorFromCacheInternalAsync(policyContext.UniqueObjID);
				});
			}
		}
		catch (Exception ex)
		{
			ViewModel.MainInfoBar.WriteError(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;

			_ = ViewModel.PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// Opens a policy from the Sidebar's Library in the Policy Editor.
	/// </summary>
	private static async Task ExecuteOpenInPolicyEditor(PolicyFileRepresent policyContext)
	{
		try
		{
			await ViewModelProvider.PolicyEditorVM.OpenInPolicyEditor(policyContext);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// The method responsible for clearing the Sidebar's policies library.
	/// </summary>
	private async void ClearPoliciesLibrary()
	{
		await ViewModel.PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			// If library is persistent then remove one by one from the cache first
			if (Atlas.Settings.PersistentPoliciesLibrary)
			{
				await Task.Run(() =>
				{
					// Get all of the files in the cache first
					IEnumerable<string> currentFiles = Directory.EnumerateFiles(ViewModel.GetSidebarPoliciesLibraryCacheLocation());

					// Loop over all of the policies in the in-memory library
					foreach (PolicyFileRepresent item in ViewModelProvider.MainWindowVM.SidebarPoliciesLibrary)
					{
						foreach (string file in currentFiles)
						{
							if (file.EndsWith($"{item.UniqueObjID}.xml", StringComparison.OrdinalIgnoreCase))
							{
								File.Delete(file);
							}
						}
					}

					// Safely delete the entire color cache file since all policies are cleared
					string cachePath = Path.Join(ViewModel.GetSidebarPoliciesLibraryCacheLocation(), "PolicyColors.json");
					if (File.Exists(cachePath))
					{
						File.Delete(cachePath);
					}
				});
			}

			// Bulk remove from the in-memory library
			ViewModelProvider.MainWindowVM.SidebarPoliciesLibrary.Clear();

			// Hide the animated icons on the currently visible page
			Nav.AffectPagesAnimatedIconsVisibilitiesEx(false);

			sidebarVM.Nullify();
		}
		catch (Exception ex)
		{
			ViewModel.MainInfoBar.WriteError(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;

			_ = ViewModel.PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// The method responsible for backing up the entire Policies Library to XML files.
	/// </summary>
	private async void BackupLibrary()
	{
		await ViewModel.PoliciesLibraryCacheLock.WaitAsync();
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			if (ViewModelProvider.MainWindowVM.SidebarPoliciesLibrary.Count is 0)
			{
				Logger.Write("The Policies Library is empty. Nothing to back up.");
				return;
			}

			Logger.Write("Backing up the Policies Library");

			string? selectedDirectory = FileDialogHelper.ShowDirectoryPickerDialog();

			if (selectedDirectory is null)
				return;

			await Task.Run(() =>
			{
				foreach (PolicyFileRepresent item in ViewModelProvider.MainWindowVM.SidebarPoliciesLibrary)
				{
					string savePath = Path.Join(selectedDirectory, $"{item.UniqueObjID}.xml");

					Management.SavePolicyToFile(item.PolicyObj, savePath);
				}
			});
		}
		catch (Exception ex)
		{
			ViewModel.MainInfoBar.WriteError(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;

			_ = ViewModel.PoliciesLibraryCacheLock.Release();
		}
	}

	/// <summary>
	/// Event handler for right-click context menu option for each policy in the library.
	/// </summary>
	private void OnCopyPolicyID(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			ClipboardManagement.CopyText(policyContext.PolicyObj.PolicyID);
		}
	}

	/// <summary>
	/// Event handler for right-click context menu option for each policy in the library.
	/// </summary>
	private void OnCopyBasePolicyID(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			ClipboardManagement.CopyText(policyContext.PolicyObj.BasePolicyID);
		}
	}

	/// <summary>
	/// Event handler for setting the tag color of a policy in the sidebar library.
	/// </summary>
	private async void OnSetPolicyColorClicked(object sender, RoutedEventArgs e)
	{
		if (sender is MenuFlyoutItem { Tag: string colorTag, DataContext: PolicyFileRepresent policyContext })
		{
			// For None
			if (string.Equals(colorTag, "Transparent", StringComparison.OrdinalIgnoreCase))
			{
				policyContext.TagColorBrush = new SolidColorBrush(Colors.Transparent);
				await ViewModel.UpdatePolicyColorAsync(policyContext.UniqueObjID, "Transparent");
			}
			// For Custom colors from the picker
			else if (string.Equals(colorTag, "Custom", StringComparison.OrdinalIgnoreCase))
			{
				ColorPicker picker = new()
				{
					ColorSpectrumShape = ColorSpectrumShape.Ring,
					IsMoreButtonVisible = true,
					IsColorSliderVisible = true,
					IsColorChannelTextInputVisible = true,
					IsHexInputVisible = true,
					IsAlphaEnabled = true,
					IsAlphaSliderVisible = true,
					IsAlphaTextInputVisible = true,
					Opacity = 100,
					Color = policyContext.TagColorBrush?.Color ?? Colors.White
				};

				// ScrollViewer for the content
				ScrollViewer scrollViewer = new()
				{
					Content = picker,
					VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
					HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
					Padding = new Thickness(16, 0, 16, 0)
				};

				using ContentDialogV2 dialog = new()
				{
					Title = "Select Custom Color",
					Content = scrollViewer,
					PrimaryButtonText = "Apply",
					CloseButtonText = "Cancel",
				};

				if (await dialog.ShowAsync() == ContentDialogResult.Primary)
				{
					Windows.UI.Color selectedColor = picker.Color;
					policyContext.TagColorBrush = new SolidColorBrush(selectedColor);

					string hexColor = $"#{selectedColor.A:X2}{selectedColor.R:X2}{selectedColor.G:X2}{selectedColor.B:X2}";
					await ViewModel.UpdatePolicyColorAsync(policyContext.UniqueObjID, hexColor);
				}
			}
			// For the pre-defined colors
			else
			{
				Windows.UI.Color parsedColor = MainWindowVM.ParseColor(colorTag);
				policyContext.TagColorBrush = new SolidColorBrush(parsedColor);
				await ViewModel.UpdatePolicyColorAsync(policyContext.UniqueObjID, colorTag);
			}
		}
	}

	/// <summary>
	/// Event handler for when policies are dragged over the Sidebar's policies library.
	/// </summary>
	private void OnSidebarDragOver(object sender, DragEventArgs e)
	{
		e.AcceptedOperation = Windows.ApplicationModel.DataTransfer.DataPackageOperation.None;

		if (e.DataView.Contains(Windows.ApplicationModel.DataTransfer.StandardDataFormats.StorageItems))
		{
			e.AcceptedOperation = Windows.ApplicationModel.DataTransfer.DataPackageOperation.Copy;
			e.DragUIOverride.Caption = Atlas.GetStr("AddPoliciesMenuFlyoutSubItem/Text");
		}
	}

	/// <summary>
	/// Event handler for when policies are dropped over the Sidebar's policies library.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(StorageFile))]
	private async void OnSidebarDrop(object sender, DragEventArgs e)
	{
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			if (e.DataView.Contains(Windows.ApplicationModel.DataTransfer.StandardDataFormats.StorageItems))
			{
				IReadOnlyList<Windows.Storage.IStorageItem> items = await e.DataView.GetStorageItemsAsync();
				List<string> validFiles = [];

				foreach (Windows.Storage.IStorageItem item in items)
				{
					if (item is Windows.Storage.StorageFile file)
					{
						string extension = file.FileType;
						if (string.Equals(extension, ".xml", StringComparison.OrdinalIgnoreCase) ||
							string.Equals(extension, ".cip", StringComparison.OrdinalIgnoreCase) ||
							string.Equals(extension, ".bin", StringComparison.OrdinalIgnoreCase) ||
							string.Equals(extension, ".p7b", StringComparison.OrdinalIgnoreCase))
						{
							validFiles.Add(file.Path);
						}
					}
				}

				await AddPoliciesFromPaths(validFiles);
			}
		}
		catch (Exception ex)
		{
			ViewModel.MainInfoBar.WriteError(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;
		}
	}

	/// <summary>
	/// Event handler for the UI button that opens the location of the Policies Library cache on disk.
	/// </summary>
	private async void OpenPoliciesLibraryCacheLocation()
	{
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			await ViewModelBase.OpenFileInDefaultFileHandler(ViewModel.GetSidebarPoliciesLibraryCacheLocation());
		}
		catch (Exception ex)
		{
			ViewModel.MainInfoBar.WriteError(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;
		}
	}

	/// <summary>
	/// Event handler for the sidebar base policy browse button
	/// </summary>
	private async void SidebarBasePolicyBrowseButton_Click()
	{
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			List<string> selectedFilePaths = FileDialogHelper.ShowMultipleFilePickerDialog(Atlas.MultiAppControlPolicyPickerFilter);
			await AddPoliciesFromPaths(selectedFilePaths);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;
		}
	}

	/// <summary>
	/// Adds policies to the sidebar library from a list of file paths.
	/// </summary>
	/// <param name="filePaths">The paths of the files to add.</param>
	private async Task AddPoliciesFromPaths(List<string> filePaths)
	{
		try
		{
			ViewModel.SidebarElementsAreEnabled = false;

			if (filePaths.Count > 0)
			{
				foreach (string selectedFile in filePaths)
				{
					PolicyFileRepresent pol = await Task.Run(() => ViewModels.PolicyEditorVM.ParseFilePathAsPolicyRepresent(selectedFile));

					await ViewModel.AssignToSidebar(pol);
				}

				// Show the animated icons on the currently visible page
				Nav.AffectPagesAnimatedIconsVisibilitiesEx(true);
			}
		}
		finally
		{
			ViewModel.SidebarElementsAreEnabled = true;
		}
	}

	// Opens a content dialog to display options to user for managing the cache location of the Policies Library.
	private async void ManageCustomPoliciesLibraryCacheLocation_Click()
	{
		using CustomPoliciesLibraryCacheLocationManagerDialog customDialog = new();
		_ = await customDialog.ShowAsync();
	}

	/// <summary>
	/// Event handler for right-click context menu option for each policy in the library to duplicate it.
	/// </summary>
	private async void OnDuplicatePolicy(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			await ViewModel.AssignToSidebar(policyContext.CreateCopy());
		}
	}

	/// <summary>
	/// Event handler for right-click context menu option for each policy in the library to clear/remove its file path association.
	/// </summary>
	private void OnRemovePolicyFilePath(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { DataContext: PolicyFileRepresent policyContext })
		{
			policyContext.FilePath = null;
		}
	}

	#endregion

#endif

	/// <summary>
	/// Event handler for the Ctrl+F keyboard accelerator.
	/// Focuses the search box when the accelerator is invoked.
	/// </summary>
	private void SearchAccelerator_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
	{
		_ = TitleBarSearchBox.Focus(FocusState.Programmatic);
		args.Handled = true;
	}

	/// <summary>
	/// Helper function for XAML binding to toggle visibility based on text content.
	/// Used for the "Ctrl+F" overlay in the search box.
	/// </summary>
	/// <param name="text">The search query text</param>
	/// <returns>Visible if text is null/empty, otherwise Collapsed.</returns>
	private Visibility IsSearchBoxEmpty(string? text) => string.IsNullOrEmpty(text) ? Visibility.Visible : Visibility.Collapsed;

	/// <summary>
	/// Performs app elevation context switch.
	/// </summary>
	private static void ContextSwitchAction()
	{
		if (Atlas.IsElevated)
		{
			_ = Relaunch.Start(Atlas.AUMID, null, Relaunch.Context.Unelevated);
			Application.Current.Exit();
		}
		else
		{
			if (Relaunch.Start(Atlas.AUMID, null, Relaunch.Context.Elevated))
			{
				Application.Current.Exit();
			}
		}
	}

	/// <summary>
	/// Shows a ContentDialog to the user asking for confirmation for app closing.
	/// </summary>
	private async Task AskForConfirmation(Action action)
	{
		await DispatcherQueue.EnqueueAsync(async () =>
		{
			using AppControlManager.CustomUIElements.ContentDialogV2 confirmCloseDialog = new()
			{
				Title = Atlas.GetStr("ConfirmExitTitle"),
#if APP_CONTROL_MANAGER
				// if there is no policy in the Policies library in the Sidebar or if there is but Persistence is enabled
				Content = (ViewModel.SidebarPoliciesLibrary.Count == 0 || Atlas.Settings.PersistentPoliciesLibrary) ? Atlas.GetStr("ConfirmExitMsg") : Atlas.GetStr("ConfirmExitForUnsavedPoliciesMsg"),
#else
				Content = Atlas.GetStr("ConfirmExitMsg"),
#endif
				PrimaryButtonText = Atlas.GetStr("Yes"),
				CloseButtonText = Atlas.GetStr("No"),
				DefaultButton = ContentDialogButton.Close
			};

			ContentDialogResult result = await confirmCloseDialog.ShowAsync();

			if (result == ContentDialogResult.Primary)
			{
				action();
			}
		});
	}

	/// <summary>
	/// Switches elevation context for the entire app.
	/// </summary>
	private async void SwitchElevationContext()
	{
		try
		{
			// If we should always ask for confirmation
			if (Atlas.Settings.AppCloseConfirmationBehavior == 0)
			{
				await AskForConfirmation(ContextSwitchAction);
			}
			// If we should automatically/conditionally ask for confirmation
			else if (Atlas.Settings.AppCloseConfirmationBehavior == 1)
			{
				if (!TaskTracking.AppNeedsCloseConfirmation)
				{
					ContextSwitchAction();
				}
				else
				{
					await AskForConfirmation(ContextSwitchAction);
				}
			}
			// If we should never ask for confirmation
			else if (Atlas.Settings.AppCloseConfirmationBehavior == 2)
			{
				ContextSwitchAction();
			}
			else
			{
				// Should never reach here since only 0/1/2 are valid values for "AppCloseConfirmationBehavior"
				ContextSwitchAction();
			}
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	// When the Elevation Context Switch button on the toolbar is right-tapped.
	private void ElevationContextSwitchButton_RightTapped() => ElevationContextSwitchButtonTeachingTip.IsOpen = true;

	// Subtitle text for the UI's TeachingTip
	private readonly string ElevationContextSwitchButtonTeachingTipSubtitle = Atlas.GetStr(Atlas.IsElevated ? "ElevationContextSwitchButtonTeachingTipSubtitleElevated" : "ElevationContextSwitchButtonTeachingTipSubtitleUnelevated");

	private void ElevationContextSwitchButton_Click() => ElevationContextSwitchButtonTeachingTip.IsOpen = true;

	// The display Mode of the Sidebar's SplitView pane.
	private SplitViewDisplayMode SidebarSplitViewDisplayMode { get; set => this.SP(ref field, value); } = Atlas.Settings.SidebarPaneDisplayMode == 0 ? SplitViewDisplayMode.Inline : SplitViewDisplayMode.Overlay;

	// Controls the Display Mode of the Sidebar's SplitView pane.
	private bool SidebarSplitViewDisplayModeChangerButtonIsChecked
	{
		get; set
		{
			if (this.SP(ref field, value))
			{
				Evaluate_SidebarSplitViewDisplayModeChangerButtonIsChecked();
			}
		}

	} = Atlas.Settings.SidebarPaneDisplayMode != 0;

	private void Evaluate_SidebarSplitViewDisplayModeChangerButtonIsChecked()
	{
		// Overlay mode is when the toggle button is checked
		if (SidebarSplitViewDisplayModeChangerButtonIsChecked)
		{
			SidebarSplitViewDisplayMode = SplitViewDisplayMode.Overlay;
			SidebarBorder.Background = SolidBackgroundFillColorSecondaryBrush_Helper.Background; // Get the ThemeResource background from the theme-aware border and assign it to our border.
			Atlas.Settings.SidebarPaneDisplayMode = 1; // Save the change to the app settings.
		}
		else // Inline Mode when the toggle button is unchecked
		{
			SidebarSplitViewDisplayMode = SplitViewDisplayMode.Inline;
			SidebarBorder.Background = CardBackgroundFillColorDefaultBrush_Helper.Background; // Get the ThemeResource background from the theme-aware border and assign it to our border.
			Atlas.Settings.SidebarPaneDisplayMode = 0; // Save the change to the app settings.
		}
	}

#if APP_CONTROL_MANAGER
	private bool AdminApprovalModeWarningShown;
	private void SidebarPoliciesLibraryPaneOpened()
	{
		// Only display the warning once to the user.
		if (AdminApprovalModeWarningShown) return;

		// If user already set a custom Policies Library location then this warning isn't necessary to be displayed.
		if (!string.IsNullOrEmpty(Atlas.Settings.CustomSidebarPoliciesLibraryCacheLocation))
		{
			AdminApprovalModeWarningShown = true;
			return;
		}

		try
		{
			using Microsoft.Win32.RegistryKey? systemPolicy = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
			AdministratorProtectionInfoBar.IsOpen = systemPolicy?.GetValue("TypeOfAdminApprovalMode") is 2;
			AdminApprovalModeWarningShown = true;
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}
#endif

}
