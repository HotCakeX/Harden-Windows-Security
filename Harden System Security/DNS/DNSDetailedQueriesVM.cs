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
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using HardenSystemSecurity.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using WinRT;

namespace HardenSystemSecurity.DNS;

/// <summary>
/// One cumulative counting bucket, not one retained query.
/// </summary>
internal sealed partial record DnsDomainTotal(string Domain, long Count)
{
	internal string CountText => Count.ToString("N0", CultureInfo.CurrentCulture);
}

/// <summary>
/// Non-paginated file-backed view. Polling is scoped to the visible page lifetime.
/// </summary>
internal sealed partial class DNSDetailedQueriesVM : ViewModelBase
{
	private static readonly string[] SortNames = ["Time", "Type", "Domain", "Client", "Resolution time", "Count"];

	// The gates are static so this page-local model owns no disposable instance state (CA1001).
	// They are never disposed because only WaitAsync and Release are used, which never allocate the
	// lazily created wait handle that SemaphoreSlim.Dispose would release.
	// Disposing them per instance would also be unsafe: work still in flight after the page unloads
	// releases its gate in a finally block, and Release on a disposed SemaphoreSlim throws.
	// Sharing them across page instances additionally serializes access to the single selected log file.
	private static readonly SemaphoreSlim FileGate = new(1, 1);
	private static readonly SemaphoreSlim ViewGate = new(1, 1);

	private CancellationTokenSource? Lifetime;
	private SnapshotView? Data;
	private string Filter = string.Empty;
	private string LastPath = string.Empty;
	private DateTime LastWrite;
	private (int Column, bool Descending) QuerySort = (0, true);
	private (int Column, bool Descending) DomainSort = (5, true);
	private long ViewRevision;
	private bool ResetOnPublish;

	// A one-time compiled binding creates one model for this page, not a second file reader for the toggle.
	internal static DNSDetailedQueriesVM Create() => new();
	internal DnsHistoryViewport QueryViewport { get; } = new();
	internal DnsHistoryViewport DomainViewport { get; } = new();
	internal List<DnsDetailedEntry> QueryRows { get; private set => SP(ref field, value); } = [];
	internal List<DnsDomainTotal> DomainRows { get; private set => SP(ref field, value); } = [];
	internal bool? LiveUpdates { get; set; } = true;
	internal bool? ShowTotals { get; private set => SP(ref field, value); } = false;
	internal Visibility QueryVisibility => ShowTotals is true ? Visibility.Collapsed : Visibility.Visible;
	internal Visibility TotalsVisibility => ShowTotals is true ? Visibility.Visible : Visibility.Collapsed;
	internal string FilterHeader => ShowTotals is true ? "Filter by domain" : "Filter by domain, client or type";
	internal string Status { get; private set => SP(ref field, value); } = string.Empty;
	internal double QueryLimit => Data?.Snapshot.MaximumEntries ?? DnsDomainLog.DefaultMaximumEntries;
	internal bool CanEditLimit { get => Lifetime is not null && LastPath.Length != 0 && !field; private set; }

	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	internal async void OnLoaded(object sender, RoutedEventArgs args)
	{
		if (Lifetime is not null || sender is not FrameworkElement root) return;
		using CancellationTokenSource lifetime = new();
		Lifetime = lifetime;
		try
		{
			await RefreshAsync(true, lifetime.Token);
			using PeriodicTimer timer = new(TimeSpan.FromSeconds(1));
			while (await timer.WaitForNextTickAsync(lifetime.Token) && root.IsLoaded)
			{
				if (LiveUpdates is true) await RefreshAsync(false, lifetime.Token);
			}
		}
		catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
		catch (Exception exception)
		{
			// An exception from this awaited event handler must not terminate the application.
			if (ReferenceEquals(Lifetime, lifetime)) Status = "Detailed query updates stopped: " + exception.Message;
		}
		finally
		{
			if (ReferenceEquals(Lifetime, lifetime)) Lifetime = null;
		}
	}

	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	internal void OnUnloaded(object sender, RoutedEventArgs args)
	{
		if (sender is FrameworkElement { IsLoaded: true }) return;
		Lifetime?.Cancel();
		Lifetime = null;
		++ViewRevision;
		OnPropertyChanged(nameof(CanEditLimit));
	}

	internal async void Refresh_Click()
	{
		if (Lifetime is not CancellationTokenSource lifetime) return;
		try { await RefreshAsync(true, lifetime.Token); }
		catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
	}

	private async Task RefreshAsync(bool force, CancellationToken token)
	{
		// Serialize manual refresh, polling, and settings writes instead of dropping a requested refresh.
		await FileGate.WaitAsync(token);
		try
		{
			token.ThrowIfCancellationRequested();
			string mainPath = ViewModelProvider.DNSVM.DomainLogPath;
			string path = string.IsNullOrWhiteSpace(mainPath) ? string.Empty : Path.GetFullPath(mainPath);
			bool pathChanged = !string.Equals(path, LastPath, StringComparison.OrdinalIgnoreCase);
			if (pathChanged && Data is not null)
			{
				// Do not display another file's domains if opening the newly selected file fails.
				++ViewRevision;
				Data = null;
				LastPath = string.Empty;
				QueryRows = [];
				DomainRows = [];
				OnPropertyChanged(nameof(QueryLimit));
				OnPropertyChanged(nameof(CanEditLimit));
			}
			if (path.Length == 0)
			{
				Status = "Select a domain log file on the DNS page first.";
				return;
			}
			DateTime stamp = File.GetLastWriteTimeUtc(path);
			if (!force && !pathChanged && Data is not null && stamp == LastWrite) return;
			DnsDomainLogSnapshot snapshot = await Task.Run(() => DnsDomainLog.ReadSnapshot(path), token);
			token.ThrowIfCancellationRequested();

			// A navigation or file selection must not publish the previous file's asynchronous read.
			if (!string.Equals(mainPath, ViewModelProvider.DNSVM.DomainLogPath, StringComparison.OrdinalIgnoreCase)) return;
			Data = new(snapshot);
			LastPath = path;
			LastWrite = stamp;
			OnPropertyChanged(nameof(QueryLimit));
			OnPropertyChanged(nameof(CanEditLimit));
			await ApplyViewAsync(pathChanged);
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
		catch (Exception exception)
		{
			// Retry failed reads without advancing the timestamp or clearing the last good view.
			if (!token.IsCancellationRequested) Status = "Could not read detailed queries: " + exception.Message;
		}
		finally { _ = FileGate.Release(); }
	}

	/// <summary>
	/// Accepts whole positive limits only and persists them outside the UI thread.
	/// </summary>
	internal async void QueryLimit_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args)
	{
		if (!CanEditLimit || Lifetime is not CancellationTokenSource lifetime || args.NewValue == QueryLimit) return;
		double value = args.NewValue;
		if (!double.IsFinite(value) || value != Math.Truncate(value) ||
			value is < DnsDomainLog.MinimumEntries or > DnsDomainLog.MaximumEntries)
		{
			sender.Value = QueryLimit;
			Status = "Enter a whole number from 1 to 500,000.";
			return;
		}
		string path = LastPath;
		CanEditLimit = true;
		OnPropertyChanged(nameof(CanEditLimit));
		CancellationToken token = lifetime.Token;
		try
		{
			await FileGate.WaitAsync(token);
			try
			{
				string selected = ViewModelProvider.DNSVM.DomainLogPath;
				if (!string.IsNullOrWhiteSpace(selected) &&
					string.Equals(Path.GetFullPath(selected), path, StringComparison.OrdinalIgnoreCase))
				{
					await Task.Run(() => DnsDomainLog.SetMaximumEntries(path, (int)value), token);
				}
			}
			finally { _ = FileGate.Release(); }

			// Reload the saved limit and retained tail even when live updates are paused.
			await RefreshAsync(true, token);
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested) { }
		catch (Exception exception)
		{
			if (!token.IsCancellationRequested) Status = "Could not save the detailed query limit: " + exception.Message;
		}
		finally
		{
			if (!token.IsCancellationRequested) sender.Value = QueryLimit;
			CanEditLimit = false;
			OnPropertyChanged(nameof(CanEditLimit));
		}
	}

	internal async void ToggleTotals_Click()
	{
		ShowTotals = ShowTotals is not true;
		OnPropertyChanged(nameof(QueryVisibility));
		OnPropertyChanged(nameof(TotalsVisibility));
		OnPropertyChanged(nameof(FilterHeader));
		if (ShowTotals is true) QueryRows = [];
		else DomainRows = [];
		await ApplyViewAsync(true);
	}

	[DynamicWindowsRuntimeCast(typeof(TextBox))]
	internal async void Filter_TextChanged(object sender, TextChangedEventArgs args)
	{
		if (sender is not TextBox box) return;
		Filter = box.Text.Trim();
		await ApplyViewAsync(true);
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	internal async void Sort_Click(object sender, RoutedEventArgs args)
	{
		if (sender is not Button { Tag: string tag } ||
			!int.TryParse(tag, NumberStyles.Integer, CultureInfo.InvariantCulture, out int column) ||
			(ShowTotals is true ? column is not (2 or 5) : column is < 0 or > 4)) return;
		(int Column, bool Descending) = ShowTotals is true ? DomainSort : QuerySort;
		bool descending = Column == column ? !Descending : column == 5;
		if (ShowTotals is true) DomainSort = (column, descending);
		else QuerySort = (column, descending);
		await ApplyViewAsync(true);
	}

	private async Task ApplyViewAsync(bool resetToTop)
	{
		if (Data is not SnapshotView data || Lifetime is not CancellationTokenSource lifetime) return;
		CancellationToken token = lifetime.Token;
		long revision = ++ViewRevision;

		// A live snapshot arriving before a posted sort reset must not reinstate the old offset.
		ResetOnPublish |= resetToTop;
		await ViewGate.WaitAsync();
		try
		{
			if (token.IsCancellationRequested || revision != ViewRevision) return;
			bool totals = ShowTotals is true;
			(int Column, bool Descending) sort = totals ? DomainSort : QuerySort;
			string filter = Filter;

			// Only prepare the visible table. A superseded filter, sort or page cannot publish stale results.
			string summary;
			if (totals)
			{
				List<DnsDomainTotal> rows = await Task.Run(() => data.DomainsFor(sort, filter), token);
				if (token.IsCancellationRequested || revision != ViewRevision) return;
				DomainViewport.Replace(DomainRows, rows, ResetOnPublish, value => DomainRows = value,
					static (left, right) => string.Equals(left.Domain, right.Domain, StringComparison.OrdinalIgnoreCase));
				summary = $"{rows.Count:N0} of {data.Snapshot.Counts.Count:N0} domains. Counts include queries outside the retained history.";
			}
			else
			{
				List<DnsDetailedEntry> rows = await Task.Run(() => data.QueriesFor(sort, filter), token);
				if (token.IsCancellationRequested || revision != ViewRevision) return;
				QueryViewport.Replace(QueryRows, rows, ResetOnPublish, value => QueryRows = value, SameQuery);
				summary = $"{rows.Count:N0} of {data.Snapshot.Queries.Count:N0} queries. Latest {QueryLimit:N0} query details retained. Saved every 5 seconds.";
			}
			Status = $"{summary} Sort: {SortNames[sort.Column]} ({(sort.Descending ? "descending" : "ascending")}).";
			ResetOnPublish = false;
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested) { }
		catch (Exception exception)
		{
			if (!token.IsCancellationRequested && revision == ViewRevision) Status = "Could not display DNS history: " + exception.Message;
		}
		finally { _ = ViewGate.Release(); }
	}

	// The cumulative count can change on each refresh; it does not identify a query or its selection.
	private static bool SameQuery(DnsDetailedEntry left, DnsDetailedEntry right) => left.Time == right.Time &&
		left.DurationMs == right.DurationMs && string.Equals(left.Domain, right.Domain, StringComparison.OrdinalIgnoreCase) &&
		string.Equals(left.Type, right.Type, StringComparison.OrdinalIgnoreCase) &&
		string.Equals(left.Client, right.Client, StringComparison.OrdinalIgnoreCase) &&
		string.Equals(left.CountDomain, right.CountDomain, StringComparison.OrdinalIgnoreCase);

	/// <summary>
	/// Sort each table on demand for this snapshot. Filtering never mutates a list bound to the UI.
	/// </summary>
	private sealed class SnapshotView(DnsDomainLogSnapshot snapshot)
	{
		internal DnsDomainLogSnapshot Snapshot { get; } = snapshot;
		private List<DnsDetailedEntry>? Queries;
		private List<DnsDomainTotal>? Domains;
		private (int Column, bool Descending) QueryOrder, DomainOrder;

		internal List<DnsDomainTotal> DomainsFor((int Column, bool Descending) order, string filter)
		{
			if (Domains is null || DomainOrder != order)
			{
				// Use the authoritative cumulative keys, including roots or domains with no retained queries.
				List<DnsDomainTotal> ordered;
				if (Domains is null)
				{
					ordered = new(Snapshot.Counts.Count);
					foreach (KeyValuePair<string, long> entry in Snapshot.Counts) ordered.Add(new(entry.Key, entry.Value));
				}
				else
				{
					// Reuse immutable rows, but never reorder a list that WinUI may still be displaying.
					ordered = new(Domains);
				}
				ordered.Sort((left, right) =>
				{
					if (order.Column == 5)
					{
						int comparison = order.Descending ? right.Count.CompareTo(left.Count) : left.Count.CompareTo(right.Count);
						if (comparison != 0) return comparison;
						// Keep ties alphabetical regardless of count direction or JSON property order.
					}
					else if (order.Descending) return StringComparer.OrdinalIgnoreCase.Compare(right.Domain, left.Domain);
					return StringComparer.OrdinalIgnoreCase.Compare(left.Domain, right.Domain);
				});
				DomainOrder = order;
				Domains = ordered;
			}
			return filter.Length == 0 ? Domains : Domains.FindAll(row => row.Domain.Contains(filter, StringComparison.OrdinalIgnoreCase));
		}

		internal List<DnsDetailedEntry> QueriesFor((int Column, bool Descending) order, string filter)
		{
			if (Queries is null || QueryOrder != order)
			{
				List<DnsDetailedEntry> ordered = new(Snapshot.Queries);
				ordered.Sort((left, right) =>
				{
					int comparison = order.Column switch
					{
						1 => StringComparer.OrdinalIgnoreCase.Compare(left.Type, right.Type),
						2 => StringComparer.OrdinalIgnoreCase.Compare(left.Domain, right.Domain),
						3 => StringComparer.OrdinalIgnoreCase.Compare(left.Client, right.Client),
						4 => left.DurationMs.CompareTo(right.DurationMs),
						_ => left.Time.CompareTo(right.Time)
					};
					// Sign normalization avoids overflow when reversing a comparer result.
					return order.Descending ? -Math.Sign(comparison) : comparison;
				});
				QueryOrder = order;
				Queries = ordered;
			}
			return filter.Length == 0 ? Queries : Queries.FindAll(row => row.Domain.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
				row.Client.Contains(filter, StringComparison.OrdinalIgnoreCase) || row.Type.Contains(filter, StringComparison.OrdinalIgnoreCase));
		}
	}
}
