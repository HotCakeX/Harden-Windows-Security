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
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WinRT;

namespace HardenSystemSecurity.DNS;

/// <summary>
/// Shares the existing refresh/scroll behavior between the two typed history lists.
/// </summary>
internal sealed class DnsHistoryViewport
{
	private ListView? List;
	private long Version;
	private bool ResetToTopPending;

	[DynamicWindowsRuntimeCast(typeof(ListView))]
	internal void Attach(object sender, RoutedEventArgs args) => List = (ListView)sender;

	internal void Detach(object sender, RoutedEventArgs args)
	{
		if (!ReferenceEquals(List, sender)) return;
		List = null;
		ResetToTopPending = false;
		++Version;
	}

	internal void Replace<T>(List<T> previousRows, List<T> rows, bool resetToTop, Action<List<T>> publish, Func<T, T, bool> sameRow) where T : class
	{
		if (List is not { IsLoaded: true } list)
		{
			publish(rows);
			return;
		}
		long version = ++Version;
		resetToTop |= ResetToTopPending;
		ResetToTopPending = resetToTop;
		double offset = resetToTop ? 0 : FindScrollViewer(list)?.VerticalOffset ?? 0;
		int previousIndex = list.SelectedIndex;
		T? selected = !resetToTop && previousIndex >= 0 && previousIndex < previousRows.Count ? previousRows[previousIndex] : null;

		// Do not reselect the old row after sorting: selection anchoring can scroll to its new position.
		list.SelectedIndex = -1;

		// Publish the order as one source replacement. The ListView must not anchor to an intermediate order.
		publish(rows);

		if (selected is not null)
		{
			int index = rows.FindIndex(row => sameRow(row, selected));
			if (index >= 0 && index < list.Items.Count) list.SelectedIndex = index;
		}
		SetViewport(list, offset, resetToTop);

		// A posted callback from an older refresh or a page that has unloaded must not move this view.
		_ = list.DispatcherQueue.TryEnqueue(DispatcherQueuePriority.Low, () =>
		{
			if (list.IsLoaded && version == Version && ReferenceEquals(list, List))
			{
				SetViewport(list, offset, resetToTop);
				ResetToTopPending = false;
			}
		});
	}

	/// <summary>
	/// Reasserts the requested position after the collection and selection changes have completed layout.
	/// </summary>
	private static void SetViewport(ListView list, double offset, bool resetToTop)
	{
		list.UpdateLayout();
		if (FindScrollViewer(list) is ScrollViewer scrollViewer)
		{
			// Leave horizontal position alone, and disable animation so sorting starts at the top immediately.
			_ = scrollViewer.ChangeView(null, Math.Clamp(offset, 0, scrollViewer.ScrollableHeight), null, true);
		}
		else if (resetToTop && list.Items.Count != 0)
		{
			list.ScrollIntoView(list.Items[0], ScrollIntoViewAlignment.Leading);
		}
	}

	[DynamicWindowsRuntimeCast(typeof(ScrollViewer))]
	private static ScrollViewer? FindScrollViewer(DependencyObject root)
	{
		if (root is ScrollViewer scrollViewer) return scrollViewer;
		int count = VisualTreeHelper.GetChildrenCount(root);
		for (int index = 0; index < count; index++)
		{
			ScrollViewer? child = FindScrollViewer(VisualTreeHelper.GetChild(root, index));
			if (child is not null) return child;
		}
		return null;
	}
}
