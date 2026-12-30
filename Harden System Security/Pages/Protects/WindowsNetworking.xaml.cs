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

using HardenSystemSecurity.ViewModels;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Windows.Foundation;

namespace HardenSystemSecurity.Pages.Protects;

internal sealed partial class WindowsNetworking : Page, IDisposable, CommonCore.UI.IPageHeaderProvider
{
	private WindowsNetworkingVM ViewModel => ViewModelProvider.WindowsNetworkingVM;
	private NetworkWorldMap? _map;
	private Pointer? _panPointer;
	private Point _panAnchor;

	internal WindowsNetworking() => InitializeComponent();

	// A tab switch unloads the content but must not dispose the security measures or its child buttons.
	protected override void OnNavigatedFrom(NavigationEventArgs e)
	{
		base.OnNavigatedFrom(e);
		Dispose();
		ViewModelBase.DisposeExplicitOptInDescendants(SecurityMeasuresList);
		SecurityMeasuresList.Dispose();
	}

	private async void Connections_Loaded()
	{
		if (_map is not null)
			return;
		_map = new(ViewModel, MapBackground, Routes, Pulses, Markers);
		ResizeMap();
		ViewModel.StartOnFirstVisit();
		// When user first opens the Network Connections tab and the country IP data is not downloaded/available, start its download as if user pressed the Download button, improving user experience.
		ViewModel.DownloadMissingCountries();
		_map.DrawConnections();
		await _map.ShowWorldAsync();
	}

	private void Connections_Unloaded() => Dispose();

	// The page only displays what the ViewModel holds. Closing it removes the map and leaves the monitoring and its data alone.
	public void Dispose()
	{
		EndPan();
		_map?.Dispose();
		_map = null;
	}

	private void Map_SizeChanged(object sender, SizeChangedEventArgs e)
	{
		MapViewport.Width = e.NewSize.Width;
		MapViewport.Height = e.NewSize.Height;
		ResizeMap();
	}

	private void Map_ViewChanged() => ResizeMap();

	private void ResizeMap()
	{
		double width = MapViewport.Width * MapScroll.ZoomFactor;
		double height = MapViewport.Height * MapScroll.ZoomFactor;
		double scale = Math.Min(width / 1440, height / 720);
		if (double.IsFinite(scale) && scale > 0)
			_map?.SetView(scale, ((width - (1440 * scale)) / 2) - MapScroll.HorizontalOffset,
				((height - (720 * scale)) / 2) - MapScroll.VerticalOffset);
	}

	private void ZoomIn_Click() => Zoom(MapScroll.ZoomFactor * 1.5f);
	private void ZoomOut_Click() => Zoom(MapScroll.ZoomFactor / 1.5f);

	// Handle the wheel on the content before ScrollViewer can use it for vertical scrolling.
	private void Map_PointerWheelChanged(object sender, PointerRoutedEventArgs e)
	{
		PointerPoint pointer = e.GetCurrentPoint(MapScroll);
		if (pointer.Properties.IsHorizontalMouseWheel)
			return;
		e.Handled = true;
		if (_panPointer is null)
			Zoom(MapScroll.ZoomFactor * MathF.Pow(1.25f, pointer.Properties.MouseWheelDelta / 120f), pointer.Position);
	}

	private void Zoom(float factor, Point? anchor = null)
	{
		float zoom = Math.Clamp(factor, MapScroll.MinZoomFactor, MapScroll.MaxZoomFactor);
		double ratio = (double)zoom / MapScroll.ZoomFactor;
		double x = anchor?.X ?? MapScroll.ViewportWidth / 2;
		double y = anchor?.Y ?? MapScroll.ViewportHeight / 2;
		// ScrollableWidth and ScrollableHeight still describe the old zoom level.
		double maxX = Math.Max(0, (MapViewport.ActualWidth * zoom) - MapScroll.ViewportWidth);
		double maxY = Math.Max(0, (MapViewport.ActualHeight * zoom) - MapScroll.ViewportHeight);
		_ = MapScroll.ChangeView(Math.Clamp(((MapScroll.HorizontalOffset + x) * ratio) - x, 0, maxX),
			Math.Clamp(((MapScroll.VerticalOffset + y) * ratio) - y, 0, maxY), zoom, anchor.HasValue || _map?.AnimationsEnabled is not true);
	}

	private void Map_PointerPressed(object sender, PointerRoutedEventArgs e)
	{
		PointerPoint pointer = e.GetCurrentPoint(MapScroll);
		if (e.Pointer.PointerDeviceType != PointerDeviceType.Mouse || !pointer.Properties.IsLeftButtonPressed ||
			MapScroll.ZoomFactor <= MapScroll.MinZoomFactor || !MapViewport.CapturePointer(e.Pointer))
			return;

		_panPointer = e.Pointer;
		_panAnchor = new Point(MapScroll.HorizontalOffset + pointer.Position.X, MapScroll.VerticalOffset + pointer.Position.Y);
		e.Handled = true;
	}

	private void Map_PointerMoved(object sender, PointerRoutedEventArgs e)
	{
		if (_panPointer is null && e.Pointer.PointerDeviceType == PointerDeviceType.Mouse)
		{
			_map?.HoverAt(e.GetCurrentPoint(MapWorld).Position);
			return;
		}
		if (_panPointer?.PointerId != e.Pointer.PointerId)
			return;
		_map?.Hover(null);
		Point position = e.GetCurrentPoint(MapScroll).Position;
		_ = MapScroll.ChangeView(Math.Clamp(_panAnchor.X - position.X, 0, MapScroll.ScrollableWidth),
			Math.Clamp(_panAnchor.Y - position.Y, 0, MapScroll.ScrollableHeight), null, disableAnimation: true);
		e.Handled = true;
	}

	private void Map_PointerExited(object sender, PointerRoutedEventArgs e) => _map?.Hover(null);

	private void Map_Tapped(object sender, TappedRoutedEventArgs e) => _map?.SelectAt(e.GetPosition(MapWorld));

	private void Map_PanEnded(object sender, PointerRoutedEventArgs e)
	{
		if (_panPointer?.PointerId == e.Pointer.PointerId)
			EndPan();
	}

	private void EndPan()
	{
		if (_panPointer is not Pointer pointer)
			return;
		_panPointer = null;
		MapViewport.ReleasePointerCapture(pointer);
	}

	private void ResetMap_Click()
	{
		ViewModel.FilterByCountry(null);
		_ = MapScroll.ChangeView(0, 0, 1, _map?.AnimationsEnabled is not true);
	}

	string CommonCore.UI.IPageHeaderProvider.HeaderTitle => Atlas.GetStr("WindowsNetworkingPageTitle");
	Uri? CommonCore.UI.IPageHeaderProvider.HeaderGuideUri => new("https://github.com/HotCakeX/Harden-Windows-Security/wiki/Windows-Networking");
}
