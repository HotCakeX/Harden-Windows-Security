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

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using AppControlManager.ViewModels;
using CommonCore.GroupPolicy;
using CommonCore.IntelGathering;
using HardenSystemSecurity.Helpers;
using HardenSystemSecurity.Protect;
using Microsoft.Graphics.Canvas;
using Microsoft.Graphics.Canvas.Geometry;
using Microsoft.Graphics.Canvas.Svg;
using Microsoft.Graphics.Canvas.UI.Xaml;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Foundation;
using Windows.Globalization;
using Windows.Storage;
using Windows.Storage.FileProperties;
using Windows.System;
using Windows.UI;
using Windows.UI.ViewManagement;
using WinRT;
using static HardenSystemSecurity.ViewModels.WindowsNetworkingVM;

namespace HardenSystemSecurity.ViewModels;

internal sealed partial class WindowsNetworkingVM : MUnitListViewModelBase
{
	/// <summary>
	/// Creates all MUnits for this ViewModel.
	/// </summary>
	private static readonly Lazy<List<MUnit>> LazyCatalog =
		new(static () =>
		{
			return MUnit.CreateMUnitsFromPolicies(Categories.WindowsNetworking);
		}, LazyThreadSafetyMode.ExecutionAndPublication);

	/// <summary>
	/// Gets the current catalog of all MUnits for this ViewModel.
	/// </summary>
	public override List<MUnit> AllMUnits => LazyCatalog.Value;

	#region Network Connections Tab

	private const string AllProcessesName = "All processes";
	private static string CountryDataPath => Path.Join(ApplicationData.Current.LocalCacheFolder.Path, "NetworkCountries.zip");
	private readonly Dictionary<string, NetworkProcess> _processes = new(StringComparer.OrdinalIgnoreCase);
	private readonly Dictionary<NetworkFlow, NetworkConnection> _connections = [];
	private CancellationTokenSource? _session;
	private bool _visited;
	private HostNameResolver? _resolver;
	private IPCountryLookup? _countries;
	private bool _loadingCountries;
	private bool _downloadingCountries;
	private long _sequence;
	private const int MaxWebRequests = 5000;
	private readonly Dictionary<(NetworkProcess Owner, string Method, string Url), NetworkWebRequest> _webRequests = [];
	private readonly Queue<NetworkWebRequest> _webRequestOrder = [];
	private CancellationTokenSource? _webCapture;
	private WebTrace? _webTrace;

	internal InfoBarSettings ConnectionsInfoBar { get; } = new();

	/// <summary>
	/// Raised on the UI thread when the map has to be drawn again. A page only listens while it shows the map.
	/// </summary>
	internal event Action? MapChanged;
	internal bool IsMonitoring
	{
		get; private set
		{
			if (SP(ref field, value))
				OnPropertyChanged(nameof(IsStopped));
		}
	}
	internal bool IsStopped => !IsMonitoring;
	internal ObservableCollection<NetworkProcess> Processes { get; } = [];
	internal NetworkProcess AllProcesses { get; private set => SP(ref field, value); } = new(AllProcessesName, true);
	internal NetworkProcess? SelectedProcess
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			ListWebRequests();
			FilterByCountry(null);
		}
	}
	private NetworkProcess Selection => SelectedProcess ?? AllProcesses;
	internal string? PublicIpCountry { get; private set; }
	internal string? CountryFilter { get; private set; }
	internal ObservableCollection<NetworkConnection> VisibleConnections { get; private set => SP(ref field, value); } = [];
	internal int ProcessSortIndex
	{
		get; set
		{
			if (SP(ref field, value))
				Sort(Processes, CompareProcesses, SelectedProcess);
		}
	}
	internal int ConnectionSortIndex
	{
		get; set
		{
			if (SP(ref field, value))
				ShowConnections();
		}
	}
	internal int WebRequestSortIndex
	{
		get; set
		{
			if (SP(ref field, value))
				ListWebRequests();
		}
	}
	internal string CountryFilterTitle { get; private set => SP(ref field, value); } = "All countries";
	internal string ConnectionsSummary { get; private set => SP(ref field, value); } = string.Empty;
	internal string ProcessSearchText
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			foreach (NetworkProcess process in _processes.Values)
				UpdateVisibility(process);
		}
	} = string.Empty;
	internal bool HideLocalConnections
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			AllProcesses.HideLocal = value;
			foreach (NetworkProcess process in _processes.Values)
				UpdateVisibility(process);
			Sort(Processes, CompareProcesses, SelectedProcess);
			FilterByCountry(CountryFilter);
		}
	} = true;
	internal bool ResolveDomainNames
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			_resolver?.Enabled = value;
			if (value)
				return;
			foreach (NetworkConnection row in _connections.Values)
				row.HostName = null;
		}
	} = true;

	/// <summary>
	/// Captures web requests and lists them instead of the connections. The session loop starts and stops the capture.
	/// </summary>
	internal bool ShowWebRequests
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			WebRequestsVisibility = value ? Visibility.Visible : Visibility.Collapsed;
			ConnectionsVisibility = value ? Visibility.Collapsed : Visibility.Visible;
			UpdateSummary();
		}
	}

	// The splitter between the map and the details changes these. The page is not cached, so they are kept here.
	internal GridLength MapHeight { get; set => SP(ref field, value); } = new(3, GridUnitType.Star);
	internal GridLength DetailsHeight { get; set => SP(ref field, value); } = new(2, GridUnitType.Star);
	internal Visibility WebRequestsVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;
	internal Visibility ConnectionsVisibility { get; private set => SP(ref field, value); } = Visibility.Visible;
	internal ObservableCollection<NetworkWebRequest> VisibleWebRequests { get; private set => SP(ref field, value); } = [];

	internal string WebRequestSearchText
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			ListWebRequests();
			UpdateSummary();
		}
	} = string.Empty;

	internal bool IsLoadingCountries { get; private set => SP(ref field, value); }
	internal bool CanDownloadCountries { get; private set => SP(ref field, value); }
	internal bool CanManageCountryData { get; private set => SP(ref field, value); }
	internal string DownloadCountriesLabel { get; private set => SP(ref field, value); } = "Download country data";
	internal string CountryDataSize { get; private set => SP(ref field, value); } = "IP data: 0 B";
	internal string CountryDataDate { get; private set => SP(ref field, value); } = string.Empty;
	internal string? HoveredCountry
	{
		get; set
		{
			if (SP(ref field, value))
				HoveredCountryVisibility = value is null ? Visibility.Collapsed : Visibility.Visible;
		}
	}
	internal Visibility HoveredCountryVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;

	internal void ShowAllProcesses_Click()
	{
		if (SelectedProcess is null)
			FilterByCountry(null);
		else
			SelectedProcess = null;
	}

	// Only countries with connections can be selected. Selecting one again keeps its filter.
	internal void SelectCountry(string code)
	{
		if (string.Equals(CountryFilter, code, StringComparison.OrdinalIgnoreCase))
			return;
		foreach (NetworkConnection row in Selection.Rows)
		{
			if (string.Equals(row.CountryCode, code, StringComparison.OrdinalIgnoreCase))
			{
				FilterByCountry(code);
				return;
			}
		}
	}

	internal void FilterByCountry(string? code)
	{
		CountryFilter = code;
		CountryFilterTitle = code is null ? "All countries" : NetworkConnection.CountryName(code);
		ShowConnections();
		UpdateSummary();
		MapChanged?.Invoke();
	}

	private void ShowConnections()
	{
		List<NetworkConnection> rows = Selection.Rows.FindAll(MatchesFilter);
		rows.Sort(CompareConnections);
		VisibleConnections = new(rows);
	}

	// Newer entries come first when the chosen values are equal, so the order never depends on the previous one.
	private int CompareProcesses(NetworkProcess left, NetworkProcess right)
	{
		int order = (NetworkProcessSort)ProcessSortIndex switch
		{
			NetworkProcessSort.Name => string.Compare(left.Name, right.Name, StringComparison.OrdinalIgnoreCase),
			NetworkProcessSort.Connections => right.Count.CompareTo(left.Count),
			NetworkProcessSort.Data => right.Traffic.Total.CompareTo(left.Traffic.Total),
			_ => 0
		};
		return order != 0 ? order : right.Sequence.CompareTo(left.Sequence);
	}

	private int CompareConnections(NetworkConnection left, NetworkConnection right)
	{
		int order = (NetworkConnectionSort)ConnectionSortIndex is NetworkConnectionSort.Data ? right.Total.CompareTo(left.Total) : 0;
		return order != 0 ? order : right.Sequence.CompareTo(left.Sequence);
	}

	private int CompareWebRequests(NetworkWebRequest left, NetworkWebRequest right)
	{
		int order = (NetworkWebRequestSort)WebRequestSortIndex is NetworkWebRequestSort.Size ? right.TotalSize.CompareTo(left.TotalSize) : 0;
		return order != 0 ? order : right.Sequence.CompareTo(left.Sequence);
	}

	private static void Insert<T>(ObservableCollection<T> items, T item, Comparison<T> comparison)
	{
		int index = 0;
		while (index < items.Count && comparison(items[index], item) <= 0)
			index++;
		items.Insert(index, item);
	}

	/// <summary>
	/// Sorts a displayed list with as few changes as possible. WinUI rebuilds the whole list for <see cref="ObservableCollection{T}.Move"/>
	/// and deselects a removed item, so items are removed and inserted, and the selected one stays while the others move around it.
	/// </summary>
	private static void Sort<T>(ObservableCollection<T> items, Comparison<T> comparison, T? selected = null) where T : class
	{
		int first = 1;
		while (first < items.Count && comparison(items[first - 1], items[first]) <= 0)
			first++;
		if (first >= items.Count)
			return;

		List<T> sorted = [.. items];
		sorted.Sort(comparison);
		for (int i = 0; i < sorted.Count; i++)
		{
			T wanted = sorted[i];
			while (!ReferenceEquals(items[i], wanted))
			{
				T current = items[i];
				int position = items.IndexOf(wanted);
				int target = sorted.IndexOf(current);
				// Move the item that has further to go. The selected item never moves itself.
				if (ReferenceEquals(wanted, selected) || (!ReferenceEquals(current, selected) && target > position))
				{
					items.RemoveAt(i);
					items.Insert(Math.Max(target, position), current);
				}
				else
				{
					items.RemoveAt(position);
					items.Insert(i, wanted);
				}
			}
		}
	}

	/// <summary>
	/// The countries of the selected process and whether each one sent or received data in the latest sample.
	/// </summary>
	internal Dictionary<string, (bool Sending, bool Receiving)> GetCountryActivity()
	{
		Dictionary<string, (bool Sending, bool Receiving)> countries = new(StringComparer.OrdinalIgnoreCase);
		foreach (NetworkConnection row in Selection.Rows)
		{
			if (row.CountryCode is string code)
			{
				_ = countries.TryGetValue(code, out (bool Sending, bool Receiving) active);
				countries[code] = (active.Sending || row.Sending, active.Receiving || row.Receiving);
			}
		}
		return countries;
	}

	private void UpdateSummary()
	{
		if (ShowWebRequests)
		{
			ConnectionsSummary = $"{Selection.Name}: {(VisibleWebRequests.Count == 1 ? "1 web address" : $"{VisibleWebRequests.Count:N0} web addresses")}";
			return;
		}
		string total = NetworkProcess.FormatCount(Selection.Count);
		ConnectionsSummary = CountryFilter is null ? $"{Selection.Name}: {total}" : $"{Selection.Name}: {VisibleConnections.Count:N0} of {total}";
	}

	private bool MatchesFilter(NetworkConnection row) =>
		(!HideLocalConnections || !row.IsLocal) && (CountryFilter is null || string.Equals(row.CountryCode, CountryFilter, StringComparison.OrdinalIgnoreCase));

	private void UpdateVisibility(NetworkProcess process)
	{
		process.HideLocal = HideLocalConnections;
		if (process.Count == 0)
			process.Sequence = 0;
		else if (process.Sequence == 0)
			process.Sequence = ++_sequence;
		bool visible = process.Count > 0 && process.Name.Contains(ProcessSearchText.Trim(), StringComparison.OrdinalIgnoreCase);
		if (process.Listed == visible)
			return;
		process.Listed = visible;
		if (visible)
			Insert(Processes, process, CompareProcesses);
		else
		{
			_ = Processes.Remove(process);
			if (ReferenceEquals(SelectedProcess, process))
				SelectedProcess = null;
		}
	}

	/// <summary>
	/// Starts monitoring when the Network Connections tab is opened for the first time. After that only the buttons start and stop it.
	/// </summary>
	internal void StartOnFirstVisit()
	{
		if (_visited)
			return;
		_visited = true;
		StartMonitoring_Click();
	}

	/// <summary>
	/// Runs one session until it is stopped or fails.
	/// </summary>
	internal async void StartMonitoring_Click()
	{
		if (IsMonitoring)
			return;
		using CancellationTokenSource session = new();
		_session = session;
		IsMonitoring = true;
		ConnectionsInfoBar.IsOpen = false;
		try
		{
			await RunSessionAsync(session.Token);
		}
		catch (Exception ex)
		{
			if (session.IsCancellationRequested)
				Logger.Write(ex);
			else
				ConnectionsInfoBar.WriteError(ex);
		}
		finally
		{
			if (ReferenceEquals(_session, session))
				EndSession();
		}
	}

	internal void StopMonitoring_Click()
	{
		EndSession();
		ConnectionsInfoBar.IsOpen = false;
	}

	// Releases everything that the session collected.
	private void EndSession()
	{
		_session?.Cancel();
		_session = null;
		_resolver = null;
		_countries = null;
		_loadingCountries = false;
		PublicIpCountry = null;
		_webCapture = null;
		_webTrace = null;
		_webRequests.Clear();
		_webRequestOrder.Clear();
		VisibleWebRequests = [];
		_processes.Clear();
		_connections.Clear();
		// Clearing the list resets its selection, which must already find the new empty total.
		AllProcesses = new(AllProcessesName, HideLocalConnections);
		Processes.Clear();
		SelectedProcess = null;
		FilterByCountry(null);
		UpdateCountryData();
		IsMonitoring = false;
	}

	private async Task RunSessionAsync(CancellationToken sessionToken)
	{
		using CancellationTokenSource lifetime = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
		CancellationToken token = lifetime.Token;
		NetworkTrace trace = new();
		HostNameResolver resolver = new() { Enabled = ResolveDomainNames };
		_resolver = resolver;
		List<Task> background = [ConsumeAsync(), resolver.RunAsync(token), LoadCountriesAsync(token)];
		try
		{
			// Do not publish a TCP snapshot until the real-time consumer has opened successfully.
			await trace.Ready.WaitAsync(token);
			long last = Stopwatch.GetTimestamp();
			using NetworkSampler sampler = new();
			using PeriodicTimer timer = new(TimeSpan.FromSeconds(1));
			bool lossReported = false;
			do
			{
				// A tick can already be waiting when monitoring is stopped. It must not start a web capture for the ended session.
				token.ThrowIfCancellationRequested();
				if (ShowWebRequests != (_webCapture is not null))
					SwitchWebCapture(background, token);
				WebTrace? webTrace = _webTrace;
				NetworkSample sample = await Task.Run(() =>
				{
					trace.CheckHealth();
					return sampler.Sample(trace, webTrace);
				}, token);
				token.ThrowIfCancellationRequested();
				long now = Stopwatch.GetTimestamp();
				Apply(sample, now, Stopwatch.GetElapsedTime(last, now).TotalSeconds, trace, process => background.Add(process.LoadIconAsync(token)));
				last = now;
				if (trace.Incomplete && !lossReported)
				{
					ConnectionsInfoBar.WriteWarning("Some network events were lost. Traffic totals are incomplete.");
					lossReported = true;
				}
			} while (await timer.WaitForNextTickAsync(token));
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested)
		{
			// A stopped trace cancels sampling. Await the consumer below to surface its actual error.
		}
		finally
		{
			await lifetime.CancelAsync();
			await Task.WhenAll(background);
		}

		async Task ConsumeAsync()
		{
			try
			{
				await Task.Run(() => trace.Run(token), token).ConfigureAwait(false);
			}
			catch (OperationCanceledException) when (token.IsCancellationRequested)
			{
				// Monitoring was stopped before the consumer started.
			}
			finally
			{
				await lifetime.CancelAsync().ConfigureAwait(false);
			}
		}
	}

	private void SwitchWebCapture(List<Task> background, CancellationToken token)
	{
		if (_webCapture is not null)
		{
			_webCapture.Cancel();
			_webCapture = null;
			_webTrace = null;
			return;
		}
		CancellationTokenSource capture = CancellationTokenSource.CreateLinkedTokenSource(token);
		_webCapture = capture;
		_webTrace = new();
		background.Add(CaptureWebRequestsAsync(_webTrace, capture));
	}

	// The connections stay available when this capture fails.
	private async Task CaptureWebRequestsAsync(WebTrace trace, CancellationTokenSource capture)
	{
		using (capture)
		{
			CancellationToken token = capture.Token;
			try
			{
				await Task.Run(() => trace.Run(token), token);
			}
			catch (OperationCanceledException) when (token.IsCancellationRequested)
			{
				// Turned off, or monitoring was stopped.
			}
			catch (Exception ex)
			{
				if (token.IsCancellationRequested)
				{
					Logger.Write(ex);
					return;
				}
				_webCapture = null;
				_webTrace = null;
				ShowWebRequests = false;
				ConnectionsInfoBar.WriteError(ex, "Could not capture web requests");
			}
		}
	}

	private void AddWebRequest(WebActivity activity, NetworkProcess process)
	{
		(NetworkProcess, string, string) key = (process, activity.Method, activity.Url);
		if (_webRequests.TryGetValue(key, out NetworkWebRequest? request))
		{
			request.Observe(activity);
			return;
		}
		if (_webRequests.Count >= MaxWebRequests)
		{
			NetworkWebRequest oldest = _webRequestOrder.Dequeue();
			_ = _webRequests.Remove((oldest.Owner, oldest.Method, oldest.Url));
			_ = VisibleWebRequests.Remove(oldest);
		}
		request = new(process, activity, ++_sequence);
		request.Observe(activity);
		_webRequests.Add(key, request);
		_webRequestOrder.Enqueue(request);
		if (MatchesWebFilter(request))
			Insert(VisibleWebRequests, request, CompareWebRequests);
	}

	private bool MatchesWebFilter(NetworkWebRequest request) =>
		(SelectedProcess is null || ReferenceEquals(SelectedProcess, request.Owner)) && request.Url.Contains(WebRequestSearchText.Trim(), StringComparison.OrdinalIgnoreCase);

	private void ListWebRequests()
	{
		List<NetworkWebRequest> requests = [];
		foreach (NetworkWebRequest request in _webRequestOrder)
		{
			if (MatchesWebFilter(request))
				requests.Add(request);
		}
		requests.Sort(CompareWebRequests);
		VisibleWebRequests = new(requests);
	}

	private void Apply(NetworkSample sample, long now, double seconds, NetworkTrace trace, Action<NetworkProcess> processAdded)
	{
		// The first sample contains every open connection, so list them all at once instead of one by one.
		bool first = _connections.Count == 0;
		foreach ((NetworkFlow key, FlowActivity activity) in sample.Flows)
		{
			_ = _connections.TryGetValue(key, out NetworkConnection? row);
			(long created, string? path, _) = sample.Owners[key.ProcessId];

			// An exited process no longer exposes its path, but its connections already have an owner.
			NetworkProcess process = path is null && row is not null ? row.Owner : GetProcess(path ?? "Unknown");

			// Another executable can reuse the PID and ports of a recently closed connection.
			if (row is not null && !ReferenceEquals(row.Owner, process))
			{
				Remove(row);
				row = null;
			}
			if (row is null)
			{
				bool local = NetworkConnection.IsLocalAddress(key.Remote.ToEndPoint().Address, sample.LocalNetworks);

				// Bound retained UI history even during a burst of unique UDP peers.
				if (_connections.Count >= 8192)
				{
					trace.Incomplete = true;
					AllProcesses.Add(activity, local);
					process.Add(activity, local);
					continue;
				}
				row = new(key, process, local, sample.LocalAddresses.GetValueOrDefault(key.Local.Address), ++_sequence);
				row.Locate(_countries);
				_connections.Add(key, row);
				process.Rows.Add(row);
				AllProcesses.Rows.Add(row);
				if (!local)
				{
					process.ExternalCount++;
					AllProcesses.ExternalCount++;
				}
				UpdateVisibility(process);
				if (!first && (SelectedProcess is null || ReferenceEquals(SelectedProcess, process)) && MatchesFilter(row))
					Insert(VisibleConnections, row, CompareConnections);
			}
			// An exited process no longer exposes its creation time, so keep the last known one.
			if (created != 0)
				row.ProcessCreated = created;
			row.Observe(activity, now);
			process.Add(activity, row.IsLocal);
			AllProcesses.Add(activity, row.IsLocal);
		}

		foreach (WebActivity activity in sample.WebActivities)
			AddWebRequest(activity, GetProcess(sample.Owners[activity.ProcessId].Path ?? "Unknown"));

		foreach (NetworkConnection row in _connections.Values)
		{
			if (Stopwatch.GetElapsedTime(row.LastSeen, now).TotalSeconds >= 30)
			{
				Remove(row);
				continue;
			}
			if (row.LastSeen != now)
				row.MarkRecent();
			if (ResolveDomainNames && !row.IsLocal)
				row.HostName ??= _resolver?.Find(row.RemoteAddress);
			row.UpdateRates(seconds);
		}
		// Executables without connections are hidden, but keep their totals for the whole session.
		foreach (NetworkProcess process in _processes.Values)
		{
			if (process.Rows.Count > 0)
				process.UpdateRates(seconds);
		}
		AllProcesses.UpdateRates(seconds);
		Sort(Processes, CompareProcesses, SelectedProcess);
		if (first)
			ShowConnections();
		else
			Sort(VisibleConnections, CompareConnections);
		Sort(VisibleWebRequests, CompareWebRequests);
		UpdateSummary();
		MapChanged?.Invoke();

		NetworkProcess GetProcess(string path)
		{
			if (!_processes.TryGetValue(path, out NetworkProcess? process))
			{
				process = new(path, HideLocalConnections);
				_processes.Add(path, process);
				processAdded(process);
			}
			return process;
		}
	}

	private void Remove(NetworkConnection row)
	{
		_ = _connections.Remove(row.Flow);
		_ = VisibleConnections.Remove(row);
		_ = AllProcesses.Rows.Remove(row);
		_ = row.Owner.Rows.Remove(row);
		if (!row.IsLocal)
		{
			row.Owner.ExternalCount--;
			AllProcesses.ExternalCount--;
		}
		UpdateVisibility(row.Owner);
	}

	// Reads the data that is already on this PC. A download that is still running from an earlier session is left alone.
	private async Task LoadCountriesAsync(CancellationToken token)
	{
		_loadingCountries = true;
		UpdateCountryData();
		try
		{
			if (File.Exists(CountryDataPath))
				await ShowCountriesAsync(await IPCountryLookup.ReadAsync(CountryDataPath, token), token);
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested)
		{
			// Monitoring was stopped.
		}
		catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
		{
			if (!token.IsCancellationRequested)
				ConnectionsInfoBar.WriteError(ex, DownloadCountriesLabel);
		}
		finally
		{
			// After cancellation this state belongs to the next session.
			if (!token.IsCancellationRequested)
			{
				_loadingCountries = false;
				UpdateCountryData();
			}
		}
	}

	/// <summary>
	/// Event handler for the UI button that starts downloading the countries IPs database.
	/// </summary>
	internal async void DownloadCountries_Click()
	{
		if (!CanDownloadCountries)
			return;
		_downloadingCountries = true;
		UpdateCountryData();
		CancellationToken session = CancellationToken.None;
		try
		{
			IPCountryLookup countries = await IPCountryLookup.DownloadAsync(CountryDataPath, CancellationToken.None);
			// This can be a newer session than the one that started the download, or none at all.
			if (_session is not null)
			{
				session = _session.Token;
				await ShowCountriesAsync(countries, session);
			}
		}
		catch (OperationCanceledException) when (session.IsCancellationRequested)
		{
			// Monitoring was stopped after the download finished.
		}
		catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or HttpRequestException or OperationCanceledException)
		{
			ConnectionsInfoBar.WriteError(ex, DownloadCountriesLabel);
		}
		finally
		{
			_downloadingCountries = false;
			UpdateCountryData();
		}
	}

	/// <summary>
	/// Starts the IP country data download if it is not already present. A download that is already running is left alone.
	/// </summary>
	internal void DownloadMissingCountries()
	{
		if (!File.Exists(CountryDataPath))
			DownloadCountries_Click();
	}

	private async Task ShowCountriesAsync(IPCountryLookup countries, CancellationToken token)
	{
		token.ThrowIfCancellationRequested();
		SetCountries(countries);
		UpdateCountryData();
		string publicIp = await Task.Run(() => HomeVM.TryResolvePublicIpAsync(token), token);
		token.ThrowIfCancellationRequested();
		PublicIpCountry = IPAddress.TryParse(publicIp, out IPAddress? address) ? countries.Find(address) : null;
		if (PublicIpCountry is null)
			ConnectionsInfoBar.WriteWarning("Could not identify the country of your public IP. Only remote countries are shown.");
		MapChanged?.Invoke();
	}

	private void SetCountries(IPCountryLookup? countries)
	{
		_countries = countries;
		PublicIpCountry = null;
		foreach (NetworkConnection row in _connections.Values)
			row.Locate(countries);
		FilterByCountry(countries is null ? null : CountryFilter);
	}

	private void UpdateCountryData()
	{
		FileInfo file = new(CountryDataPath);
		IsLoadingCountries = _loadingCountries || _downloadingCountries;
		CanDownloadCountries = !IsLoadingCountries;
		CanManageCountryData = !IsLoadingCountries && file.Exists;
		DownloadCountriesLabel = file.Exists ? "Refresh country data" : "Download country data";
		CountryDataSize = file.Exists ? $"IP data: {HomeVM.FormatDataSize(file.Length)}" : "IP data: 0 B";
		CountryDataDate = file.Exists ? file.LastWriteTime.ToString("g", CultureInfo.CurrentCulture) : string.Empty;
	}

	internal async void OpenCountryData_Click()
	{
		if (!CanManageCountryData)
			return;
		try
		{
			StorageFile file = await StorageFile.GetFileFromPathAsync(CountryDataPath);
			if (!await Launcher.LaunchFileAsync(file))
				ConnectionsInfoBar.WriteWarning("Windows could not open the country data archive.");
		}
		catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or COMException)
		{
			ConnectionsInfoBar.WriteError(ex);
			UpdateCountryData();
		}
	}

	internal void ClearCountryData_Click()
	{
		if (!CanManageCountryData)
			return;
		try
		{
			File.Delete(CountryDataPath);
			SetCountries(null);
			UpdateCountryData();
		}
		catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
		{
			ConnectionsInfoBar.WriteError(ex);
		}
	}

	// The order of the items in the sort boxes.
	internal enum NetworkProcessSort
	{
		Newest,
		Name,
		Connections,
		Data
	}

	internal enum NetworkConnectionSort
	{
		Newest,
		Data
	}

	internal enum NetworkWebRequestSort
	{
		Newest,
		Size
	}

	// Keep the ETW callback independent of the UI and avoid creating address objects for each packet.
	internal readonly record struct NetworkEndpoint(UInt128 Address, ushort Port)
	{
		internal static NetworkEndpoint Read(ReadOnlySpan<byte> address, ReadOnlySpan<byte> port) =>
			new(address.Length == 4 ? 0xFFFF00000000UL | BinaryPrimitives.ReadUInt32BigEndian(address) : BinaryPrimitives.ReadUInt128BigEndian(address),
				BinaryPrimitives.ReadUInt16BigEndian(port));

		// The same representation as Read, where IPv4 addresses are mapped to IPv6.
		internal static UInt128 ToNumber(IPAddress address)
		{
			Span<byte> bytes = stackalloc byte[16];
			_ = address.MapToIPv6().TryWriteBytes(bytes, out _);
			return BinaryPrimitives.ReadUInt128BigEndian(bytes);
		}

		internal IPEndPoint ToEndPoint()
		{
			Span<byte> bytes = stackalloc byte[16];
			BinaryPrimitives.WriteUInt128BigEndian(bytes, Address);
			return new IPEndPoint(new IPAddress(Address >> 32 == 0xFFFF ? bytes[12..] : bytes), Port);
		}
	}

	internal readonly record struct NetworkFlow(uint ProcessId, bool IsUdp, NetworkEndpoint Local, NetworkEndpoint Remote);

	internal struct FlowActivity
	{
		internal ulong Sent;
		internal ulong Received;
		internal bool? Inbound;
		internal TcpState State;
	}

	internal readonly record struct NetworkSample(Dictionary<NetworkFlow, FlowActivity> Flows, Dictionary<uint, NetworkSampler.ProcessIdentity> Owners, HashSet<IPNetwork> LocalNetworks, Dictionary<UInt128, string> LocalAddresses, List<WebActivity> WebActivities);

	/// <summary>
	/// A request that started, a response (with a status), or both. The method is empty when the source does not report it.
	/// </summary>
	internal readonly record struct WebActivity(uint ProcessId, DateTime Time, string Method, string Url, bool Started, int Status, string? ContentType, ulong Length);

	/// <summary>
	/// IP Helper supplies idle and pre-existing connections that a real-time trace alone cannot see.
	/// </summary>
	internal sealed unsafe partial class NetworkSampler : IDisposable
	{
		private byte[] _table = new byte[16384];
		private readonly char[] _path = new char[32768];
		private Dictionary<NetworkFlow, bool?> _directions = [];
		private Dictionary<uint, ProcessIdentity> _owners = [];
		// The addresses of this PC with the names of the network adapters they belong to.
		private Dictionary<UInt128, string> _localAddresses = [];
		private HashSet<IPNetwork> _localNetworks = [];
		private volatile bool _addressesChanged = true;

		internal readonly record struct ProcessIdentity(long Created, string? Path, int SamplesSinceExit = 0);

		internal NetworkSampler() => NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

		public void Dispose() => NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;

		private void OnNetworkAddressChanged(object? sender, EventArgs e) => _addressesChanged = true;

		// A LAN can use globally routable addresses, especially with IPv6. Ignore default routes.
		private void ReadLocalNetworks()
		{
			_addressesChanged = false;
			HashSet<IPNetwork> networks = [];
			Dictionary<UInt128, string> addresses = [];
			try
			{
				foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
				{
					if (adapter.OperationalStatus != OperationalStatus.Up)
						continue;
					foreach (UnicastIPAddressInformation address in adapter.GetIPProperties().UnicastAddresses)
					{
						// Adapters rarely share an address. The address alone cannot tell them apart, so list all of them.
						UInt128 number = NetworkEndpoint.ToNumber(address.Address);
						addresses[number] = addresses.TryGetValue(number, out string? other) ? $"{other}, {adapter.Name}" : adapter.Name;
						if (address.PrefixLength > 0)
							_ = networks.Add(new IPNetwork(address.Address, address.PrefixLength));
					}
				}
			}
			catch (NetworkInformationException ex)
			{
				// An adapter can disappear while it is read. Windows reports that as another address change.
				Logger.Write(ex);
				return;
			}
			_localAddresses = addresses;
			_localNetworks = networks;
		}

		// An endpoint that belongs to this PC is the local one, whichever way the event listed them.
		private Dictionary<NetworkFlow, FlowActivity> Orient(Dictionary<NetworkFlow, FlowActivity> events)
		{
			Dictionary<NetworkFlow, FlowActivity> flows = new(events.Count);
			foreach ((NetworkFlow flow, FlowActivity activity) in events)
			{
				NetworkFlow key = !_localAddresses.ContainsKey(flow.Local.Address) && _localAddresses.ContainsKey(flow.Remote.Address)
					? flow with { Local = flow.Remote, Remote = flow.Local }
					: flow;
				ref FlowActivity total = ref CollectionsMarshal.GetValueRefOrAddDefault(flows, key, out _);
				total.Sent += activity.Sent;
				total.Received += activity.Received;
				total.Inbound ??= activity.Inbound;
			}
			return flows;
		}

		internal NetworkSample Sample(NetworkTrace trace, WebTrace? webTrace)
		{
			if (_addressesChanged)
				ReadLocalNetworks();
			Dictionary<NetworkFlow, FlowActivity> sample = Orient(trace.Drain());
			Dictionary<NetworkFlow, bool?> directions = new(_directions.Count);
			ReadTable(NativeMethods.AF_INET, sample, directions);
			ReadTable(NativeMethods.AF_INET6, sample, directions);
			_directions = directions;
			List<WebActivity> webActivities = webTrace?.Drain() ?? [];
			Dictionary<uint, ProcessIdentity> owners = new(_owners.Count);
			foreach (NetworkFlow flow in sample.Keys)
				AddOwner(flow.ProcessId);
			foreach (WebActivity activity in webActivities)
				AddOwner(activity.ProcessId);
			// A live process may go quiet for longer than the connection history window.
			// The last events of an exited process can arrive more than a second later, so remember it for a few samples.
			foreach ((uint pid, ProcessIdentity previous) in _owners)
			{
				if (previous.Path is null || owners.ContainsKey(pid))
					continue;
				long created = Identify(pid).Created;
				if (created == previous.Created)
					owners.Add(pid, previous);
				else if (created == 0 && previous.SamplesSinceExit < 5)
					owners.Add(pid, previous with { SamplesSinceExit = previous.SamplesSinceExit + 1 });
			}
			_owners = owners;
			return new(sample, owners, _localNetworks, _localAddresses, webActivities);

			void AddOwner(uint pid)
			{
				if (owners.ContainsKey(pid))
					return;
				ProcessIdentity identity = Identify(pid);
				if (identity.Created == 0 && _owners.TryGetValue(pid, out ProcessIdentity last))
					identity = last;
				owners.Add(pid, identity);
			}
		}

		// Creation time distinguishes reused PIDs. Protected or already exited processes may expose only a PID.
		private ProcessIdentity Identify(uint pid)
		{
			if (pid == 4)
				return new(0, "System");
			nint process = NativeMethods.OpenProcess(0x1000, false, pid);
			if (process == 0)
				return default;
			try
			{
				if (!NativeMethods.GetProcessTimes(process, out long created, out _, out _, out _))
					return default;
				if (_owners.TryGetValue(pid, out ProcessIdentity previous) && previous.Created == created)
					return previous;
				uint size = (uint)_path.Length;
				fixed (char* path = _path)
					return new(created, NativeMethods.QueryFullProcessImageNameW(process, 0, path, ref size) ? new string(path, 0, (int)size) : null);
			}
			finally
			{
				_ = NativeMethods.CloseHandle(process);
			}
		}

		private void ReadTable(int family, Dictionary<NetworkFlow, FlowActivity> sample, Dictionary<NetworkFlow, bool?> directions)
		{
			FillTable(family, ref _table);
			fixed (byte* buffer = _table)
			{
				int count = *(int*)buffer;
				for (int i = 0; i < count; i++)
				{
					if (!ReadRow(family, buffer, i, out MIB_TCPROW_OWNER_PID* v4, out MIB_TCP6ROW_OWNER_PID* v6, out TcpState state, out NetworkFlow key))
						continue;

					ref FlowActivity activity = ref CollectionsMarshal.GetValueRefOrAddDefault(sample, key, out _);
					activity.State = state;
					if (activity.Inbound is null && (!_directions.TryGetValue(key, out activity.Inbound) || activity.Inbound is null))
					{
						activity.Inbound = state switch
						{
							TcpState.SynSent => false,
							TcpState.SynReceived => true,
							_ => GetInbound(v4, v6)
						};
					}
					directions[key] = activity.Inbound;
				}
			}
		}

		// Reads the TCP connections of one address family and enlarges the buffer when they do not fit.
		private static void FillTable(int family, ref byte[] table)
		{
			while (true)
			{
				int size = table.Length;
				uint status;
				fixed (byte* buffer = table)
					status = NativeMethods.GetExtendedTcpTable((nint)buffer, ref size, false, family, (int)TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
				if (status == 0)
					return;
				if (status != NativeMethods.ERROR_INSUFFICIENT_BUFFER)
					throw new Win32Exception((int)status);
				table = new byte[checked(size + 4096)];
			}
		}

		// Returns false for a row without an open connection. Only the pointer of the requested address family is set.
		private static bool ReadRow(int family, byte* table, int index, out MIB_TCPROW_OWNER_PID* v4, out MIB_TCP6ROW_OWNER_PID* v6, out TcpState state, out NetworkFlow key)
		{
			byte* rows = table + sizeof(uint);
			v4 = family == NativeMethods.AF_INET ? &((MIB_TCPROW_OWNER_PID*)rows)[index] : null;
			v6 = family == NativeMethods.AF_INET6 ? &((MIB_TCP6ROW_OWNER_PID*)rows)[index] : null;
			state = (TcpState)(v4 is not null ? v4->state : v6->state);
			uint pid = v4 is not null ? v4->owningPid : v6->owningPid;
			if (pid == 0 || state is TcpState.Closed or TcpState.TimeWait or TcpState.DeleteTcb)
			{
				key = default;
				return false;
			}
			key = v4 is not null
				? new(pid, false, Endpoint(&v4->localAddr, 4, &v4->localPort), Endpoint(&v4->remoteAddr, 4, &v4->remotePort))
				: new(pid, false, Endpoint(v6->localAddr, 16, &v6->localPort), Endpoint(v6->remoteAddr, 16, &v6->remotePort));
			return true;
		}

		/// <summary>
		/// Closes one TCP connection. Must not run on the UI thread.
		/// It reads the connection again because it can be gone by now, and because the monitor does not keep the IPv6 scope IDs.
		/// </summary>
		/// <param name="flow">The connection to close.</param>
		/// <returns>False if the connection was already closed.</returns>
		internal static bool Disconnect(NetworkFlow flow)
		{
			byte[] table = new byte[16384];
			return Disconnect(NativeMethods.AF_INET, flow, ref table) || Disconnect(NativeMethods.AF_INET6, flow, ref table);
		}

		private static bool Disconnect(int family, NetworkFlow flow, ref byte[] table)
		{
			FillTable(family, ref table);
			fixed (byte* buffer = table)
			{
				int count = *(int*)buffer;
				for (int i = 0; i < count; i++)
				{
					if (!ReadRow(family, buffer, i, out MIB_TCPROW_OWNER_PID* v4, out MIB_TCP6ROW_OWNER_PID* v6, out _, out NetworkFlow key) || key != flow)
						continue;

					uint status;
					if (v4 is not null)
					{
						v4->state = (uint)TcpState.DeleteTcb;
						status = NativeMethods.SetTcpEntry(v4);
					}
					else
					{
						status = CloseIPv6(v6);
					}
					return status == 0 ? true : throw new Win32Exception((int)status, $"Windows could not close the connection (error {status}).");
				}
			}
			return false;
		}

		// NPI_MS_TCP_MODULEID: the size of the structure (24), its type (1 for a GUID) and {EB004A03-9B1A-11D4-9123-0050047759BC}.
		private static ReadOnlySpan<byte> TcpModuleId =>
		[
			0x18, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x4A, 0x00, 0xEB,
			0x1A, 0x9B, 0xD4, 0x11, 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC
		];

		// SetTcpEntry has no IPv6 version, so make the same call that it makes for IPv4.
		// The ports and scope IDs of the row are already in the form that this call expects.
		private static uint CloseIPv6(MIB_TCP6ROW_OWNER_PID* row)
		{
			NSI_TCP6_KEY key = default;
			key.Local.Family = NativeMethods.AF_INET6;
			key.Local.Port = (ushort)row->localPort;
			key.Local.ScopeId = row->localScopeId;
			new ReadOnlySpan<byte>(row->localAddr, 16).CopyTo(new Span<byte>(key.Local.Address, 16));
			key.Remote.Family = NativeMethods.AF_INET6;
			key.Remote.Port = (ushort)row->remotePort;
			key.Remote.ScopeId = row->remoteScopeId;
			new ReadOnlySpan<byte>(row->remoteAddr, 16).CopyTo(new Span<byte>(key.Remote.Address, 16));
			fixed (byte* moduleId = TcpModuleId)
				return NativeMethods.NsiSetAllParameters(1, 2, moduleId, 16, &key, (uint)sizeof(NSI_TCP6_KEY), null, 0); // NsiActive, NsiSetCreateOrSet, NsiTcpObjectConnection
		}

		/// <summary>
		/// Ends one process. Must not run on the UI thread.
		/// </summary>
		/// <param name="pid">The process ID.</param>
		/// <param name="created">The creation time of the process. Windows reuses PIDs, so this makes sure that a newer process is never ended instead.</param>
		/// <returns>False if the process had already exited.</returns>
		internal static bool EndProcess(uint pid, long created)
		{
			const uint access = 0x0001 | 0x1000 | 0x00100000; // PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
			nint process = NativeMethods.OpenProcess(access, false, pid);
			if (process == 0 && Marshal.GetLastPInvokeError() == 5) // ERROR_ACCESS_DENIED
			{
				// Administrators need this privilege for the processes of other accounts, such as services that run as SYSTEM.
				Firmware.EnablePrivilege("SeDebugPrivilege");
				process = NativeMethods.OpenProcess(access, false, pid);
			}
			if (process == 0)
			{
				int error = Marshal.GetLastPInvokeError();
				return error == 87 ? false : throw new Win32Exception(error); // ERROR_INVALID_PARAMETER: no process has this PID.
			}
			try
			{
				if (created == 0)
					throw new InvalidOperationException("Windows did not identify the process of this connection, so its PID may belong to another process by now.");
				if (!NativeMethods.GetProcessTimes(process, out long current, out _, out _, out _) || current != created)
					return false;
				if (NativeMethods.TerminateProcess(process, 1))
					return true;
				int error = Marshal.GetLastPInvokeError();
				// An exited process keeps its PID while another program still has a handle to it.
				return NativeMethods.WaitForSingleObject(process, 0) == 0 ? false : throw new Win32Exception(error);
			}
			finally
			{
				_ = NativeMethods.CloseHandle(process);
			}
		}

		private static NetworkEndpoint Endpoint(void* address, int length, uint* port) =>
			NetworkEndpoint.Read(new ReadOnlySpan<byte>(address, length), new ReadOnlySpan<byte>(port, 2));

		// TcpConnectionEstatsSynOpts is read-only and requires no configuration. A row can disappear during the query.
		// https://learn.microsoft.com/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_syn_opts_ros_v0
		private static bool? GetInbound(MIB_TCPROW_OWNER_PID* v4, MIB_TCP6ROW_OWNER_PID* v6)
		{
			TCP_ESTATS_SYN_OPTS_ROS_V0 options = default;
			uint size = (uint)sizeof(TCP_ESTATS_SYN_OPTS_ROS_V0);
			uint status;
			if (v4 is not null)
			{
				status = NativeMethods.GetPerTcpConnectionEStats(v4, 0, null, 0, 0, &options, 0, size, null, 0, 0);
			}
			else
			{
				// MIB_TCP6ROW puts State before the local address, unlike MIB_TCP6ROW_OWNER_PID.
				MIB_TCP6ROW row = new()
				{
					State = v6->state,
					LocalPort = v6->localPort,
					LocalScopeId = v6->localScopeId,
					RemotePort = v6->remotePort,
					RemoteScopeId = v6->remoteScopeId
				};
				new ReadOnlySpan<byte>(v6->localAddr, 16).CopyTo(new Span<byte>(row.LocalAddr, 16));
				new ReadOnlySpan<byte>(v6->remoteAddr, 16).CopyTo(new Span<byte>(row.RemoteAddr, 16));
				status = NativeMethods.GetPerTcp6ConnectionEStats(&row, 0, null, 0, 0, &options, 0, size, null, 0, 0);
			}
			return status == 0 ? options.ActiveOpen == 0 : null;
		}
	}

	/// <summary>
	/// A real-time ETW session that runs until monitoring is stopped.
	/// https://learn.microsoft.com/windows/win32/etw/consuming-events
	/// </summary>
	internal abstract unsafe class TraceSession(string sessionName, Guid sessionId, Lock sessionLock, uint bufferKilobytes, uint maximumBuffers)
	{
		private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private ulong _session;
		private ulong _consumer = ulong.MaxValue;
		private Exception? _callbackError;
		internal volatile bool Incomplete;
		internal Task Ready => _ready.Task;

		protected abstract void EnableProviders(ulong session);

		protected abstract void Record(EVENT_RECORD* record);

		protected virtual void OnRecordError(Exception ex) => _ = Interlocked.CompareExchange(ref _callbackError, ex, null);

		// ProcessTrace blocks until the controller stops the session. Serialize teardown and a quick restart.
		internal void Run(CancellationToken token)
		{
			lock (sessionLock)
			{
				token.ThrowIfCancellationRequested();
				// ETW controllers can outlive a crashed process. Do not take over a live HSS instance's session.
				using Mutex owner = new(false, $@"Global\{sessionName}", out bool created);
				if (!created)
					throw new Win32Exception(183); // ERROR_ALREADY_EXISTS
				Start();
				AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
				try
				{
					EnableProviders(_session);
					Consume(token);
				}
				finally
				{
					Stop();
					AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
				}
			}
		}

		private void Consume(CancellationToken token)
		{
			GCHandle context = GCHandle.Alloc(this);
			try
			{
				fixed (char* loggerName = sessionName)
				{
					EVENT_TRACE_LOGFILEW logFile = new()
					{
						LoggerName = loggerName,
						ProcessTraceMode = 0x00000100 | 0x10000000, // PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
						EventRecordCallback = &OnEvent,
						Context = GCHandle.ToIntPtr(context)
					};
					ulong consumer = NativeMethods.OpenTraceW(&logFile);
					if (consumer == ulong.MaxValue)
						throw new Win32Exception(Marshal.GetLastPInvokeError());
					_consumer = consumer;
					// CloseTrace interrupts real-time processing without making the UI wait for ControlTraceW.
					using CancellationTokenRegistration registration = token.Register(CloseConsumer);
					token.ThrowIfCancellationRequested();
					_ready.SetResult();
					uint status = NativeMethods.ProcessTrace(&consumer, 1, null, null);
					if (!token.IsCancellationRequested)
						throw new Win32Exception(status == 0 ? 4201 : (int)status);
				}
			}
			finally
			{
				CloseConsumer();
				context.Free();
			}
		}

		private void CloseConsumer()
		{
			ulong consumer = Interlocked.Exchange(ref _consumer, ulong.MaxValue);
			if (consumer == ulong.MaxValue)
				return;
			uint status = NativeMethods.CloseTrace(consumer);
			if (status is not (0 or 7007)) // ERROR_CTX_CLOSE_PENDING: ProcessTrace is draining the last buffer.
			{
				Logger.Write(new Win32Exception((int)status));
				Stop();
			}
		}

		private static readonly int PropertiesSize = sizeof(EVENT_TRACE_PROPERTIES) + (1024 * sizeof(char));

		private static EVENT_TRACE_PROPERTIES* Initialize(byte* buffer)
		{
			new Span<byte>(buffer, PropertiesSize).Clear();
			EVENT_TRACE_PROPERTIES* properties = (EVENT_TRACE_PROPERTIES*)buffer;
			properties->WnodeBufferSize = (uint)PropertiesSize;
			properties->LoggerNameOffset = (uint)sizeof(EVENT_TRACE_PROPERTIES);
			return properties;
		}

		private void Start()
		{
			byte* buffer = stackalloc byte[PropertiesSize];
			EVENT_TRACE_PROPERTIES* properties = Initialize(buffer);
			if (NativeMethods.ControlTraceW(0, sessionName, properties, 0) == 0 && properties->WnodeGuid == sessionId)
			{
				uint stopStatus = NativeMethods.ControlTraceW(0, sessionName, Initialize(buffer), 1);
				if (stopStatus is not (0 or 4201))
					throw new Win32Exception((int)stopStatus);
			}
			properties = Initialize(buffer);
			properties->WnodeGuid = sessionId;
			// 0 uses the defaults of Windows.
			properties->BufferSize = bufferKilobytes;
			properties->MaximumBuffers = maximumBuffers;
			properties->WnodeClientContext = 1; // QPC
			properties->WnodeFlags = 0x00020000; // WNODE_FLAG_TRACED_GUID
			properties->LogFileMode = 0x00000100; // EVENT_TRACE_REAL_TIME_MODE
			properties->FlushTimer = 1;
			uint status = NativeMethods.StartTraceW(out ulong session, sessionName, properties);
			if (status != 0)
				throw new Win32Exception((int)status);
			Volatile.Write(ref _session, session);
		}

		private void OnProcessExit(object? sender, EventArgs args) => Stop();

		private void Stop()
		{
			ulong session = Interlocked.Exchange(ref _session, 0);
			if (session == 0)
				return;

			byte* buffer = stackalloc byte[PropertiesSize];
			uint status = NativeMethods.ControlTraceW(session, null, Initialize(buffer), 1);
			if (status is not (0 or 4201)) // ERROR_WMI_INSTANCE_NOT_FOUND if already stopped.
				Logger.Write(new Win32Exception((int)status));
		}

		internal void CheckHealth()
		{
			if (Volatile.Read(ref _callbackError) is Exception error)
				throw new InvalidOperationException(error.Message, error);

			ulong session = Volatile.Read(ref _session);
			if (session == 0 || Incomplete)
				return;
			byte* buffer = stackalloc byte[PropertiesSize];
			EVENT_TRACE_PROPERTIES* properties = Initialize(buffer);
			uint status = NativeMethods.ControlTraceW(session, null, properties, 0);
			if (status == 0 && (properties->EventsLost != 0 || properties->RealTimeBuffersLost != 0))
				Incomplete = true;
			else if (status != 0 && Volatile.Read(ref _session) != 0)
				throw new Win32Exception((int)status);
		}

		[UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
		private static void OnEvent(EVENT_RECORD* record)
		{
			if (record->UserData is null || record->UserContext == 0 || GCHandle.FromIntPtr(record->UserContext).Target is not TraceSession trace)
				return;
			try
			{
				trace.Record(record);
			}
			catch (Exception ex)
			{
				// Never unwind a managed exception through ProcessTrace.
				trace.OnRecordError(ex);
			}
		}
	}

	/// <summary>
	/// Connections and traffic from Microsoft-Windows-Kernel-Network. Only metadata is consumed.
	/// </summary>
	internal sealed unsafe class NetworkTrace() : TraceSession("Harden System Security - Network Connections", new("395607ae-58c6-4d20-8609-7342b5d4a735"), SessionLock, 0, 0)
	{
		private static readonly Lock SessionLock = new();
		private static readonly Guid Provider = new("7dd42a49-5329-4832-8dfd-43d979153a88");
		private readonly Lock _gate = new();
		private Dictionary<NetworkFlow, FlowActivity> _pending = [];

		internal Dictionary<NetworkFlow, FlowActivity> Drain()
		{
			lock (_gate)
			{
				Dictionary<NetworkFlow, FlowActivity> result = _pending;
				_pending = [];
				return result;
			}
		}

		protected override void EnableProviders(ulong session)
		{
			uint status = NativeMethods.EnableTraceEx2(session, Provider, 1, 4, 0x30, 0, 5000, null);
			if (status != 0)
				throw new Win32Exception((int)status);
		}

		protected override void Record(EVENT_RECORD* record)
		{
			if (record->ProviderId != Provider)
				return;
			if (record->Version != 0)
			{
				Incomplete = true;
				return;
			}
			ushort id = record->Id;
			ReadOnlySpan<byte> data = new(record->UserData, record->UserDataLength);
			// Manifest v0: PID, size, destination/source addresses, destination/source ports (network order).
			// TCP events describe the connection, so the source is always the local endpoint, even when receiving.
			// UDP events describe the datagram, so the source of a received one is the remote endpoint.
			// IPv6 event IDs are the corresponding IPv4 IDs + 16. Ignore retransmit/copy events.
			if (id is not (10 or 11 or 12 or 15 or 26 or 27 or 28 or 31 or 42 or 43 or 58 or 59))
				return;
			int width = (id & 16) == 0 ? 4 : 16;
			int ports = 8 + (2 * width);
			if (data.Length < ports + 4)
			{
				Incomplete = true;
				return;
			}

			NetworkEndpoint destination = NetworkEndpoint.Read(data.Slice(8, width), data[ports..]);
			NetworkEndpoint source = NetworkEndpoint.Read(data.Slice(8 + width, width), data[(ports + 2)..]);
			bool receive = id is 11 or 27 or 43 or 59;
			bool udp = id >= 42;
			bool datagramReceived = udp && receive;
			NetworkFlow key = new(BinaryPrimitives.ReadUInt32LittleEndian(data), udp, datagramReceived ? destination : source, datagramReceived ? source : destination);
			uint bytes = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);

			lock (_gate)
			{
				if (_pending.Count >= 16384 && !_pending.ContainsKey(key))
				{
					Incomplete = true;
					return;
				}
				ref FlowActivity activity = ref CollectionsMarshal.GetValueRefOrAddDefault(_pending, key, out _);
				if (udp)
					activity.Inbound ??= receive; // UDP has no handshake. Show the first datagram observed.
				if (receive)
					activity.Received += bytes;
				else if (id is 10 or 26 or 42 or 58)
					activity.Sent += bytes;
				else
					activity.Inbound = id is 15 or 31;
			}
		}
	}

	/// <summary>
	/// The addresses that programs request, as reported by the web libraries themselves before encryption. No proxy or certificate is involved.
	/// Programs with any other web library are not visible here.
	/// </summary>
	internal sealed unsafe class WebTrace() : TraceSession("Harden System Security - Web Requests", new("b0c1d6c2-5f5e-4b0e-9a53-6f0b2f0c7a41"), SessionLock, 128, 256)
	{
		private const int MaxOpenRequests = 8192;
		private const int MaxPending = 32768;
		private const uint EventIdFilter = 0x80000200; // EVENT_FILTER_TYPE_EVENT_ID
		private const uint EventNameFilter = 0x80000400; // EVENT_FILTER_TYPE_EVENT_NAME
		private const ushort EventHeader32Bit = 0x0020; // EVENT_HEADER_FLAG_32_BIT_HEADER
		private const ushort TraceLoggingSchema = 0x000B; // EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL
		private static readonly Lock SessionLock = new();
		private static readonly Guid WebIO = new("50b3e73c-9370-461d-bb9f-26f32d68887d"); // Used by WinHTTP
		private static readonly Guid WinINet = new("43d1a55c-76d6-4f7e-995c-64c711e5cafe");
		private static readonly Guid Firefox = new("c923f508-96e4-5515-e32c-7539d1b10504");
		// https://source.chromium.org/chromium/chromium/src/+/main:components/tracing/common/etw_export_win.cc
		private static readonly Guid[] Chromium =
		[
			new("d2d578d9-2936-45b6-a09f-30e32715f42d"), // Chrome and other Chromium based programs
			new("3a5f2396-5c8f-4f1f-9b67-6cca6c990e61"), // Edge
			new("bd089baa-4e52-4794-a887-9e96868570d2"), // Edge Beta
			new("c56b8664-45c5-4e65-b3c7-a8d6bd3f2e67"), // Edge Canary
			new("d30b5c9f-b58f-4dc9-afaf-134405d72107"), // Edge Dev
			new("e16ec3d2-bb0f-4e8f-bdb8-de0bea82dc3d") // WebView2
		];
		private readonly Lock _gate = new();
		private List<WebActivity> _pending = [];
		// Only used by the ETW callback, which never runs concurrently.
		private readonly Dictionary<(uint ProcessId, ulong Id), OpenRequest> _open = [];
		private readonly HashSet<string> _firefoxLoads = [];

		private readonly record struct OpenRequest(string Method, string Url, bool Redirected);

		internal List<WebActivity> Drain()
		{
			lock (_gate)
			{
				List<WebActivity> result = _pending;
				_pending = [];
				return result;
			}
		}

		protected override void EnableProviders(ulong session)
		{
			// The keywords cover creation (CONFIGURATION) and headers (PII_PRESENT). The IDs leave out everything else, especially the content.
			Enable(session, WebIO, 4, 0x24000000000, EventIdFilter, CreateIdFilter(17, 101));
			Enable(session, WinINet, 4, 0x20000000000, EventIdFilter, CreateIdFilter(1057));
			// Browsers report far more than web requests. Without the names, their events would overflow the session.
			foreach (Guid browser in Chromium)
				Enable(session, browser, 5, 0x80, EventNameFilter, CreateNameFilter(0x80, 2, "URL_REQUEST_START_JOB\0HTTP_TRANSACTION_READ_RESPONSE_HEADERS\0"u8)); // netlog
			Enable(session, Firefox, 5, 1, EventNameFilter, CreateNameFilter(1, 1, "Network\0"u8)); // Generic markers
		}

		// EVENT_FILTER_EVENT_ID: FilterIn, Reserved, Count, Events[]
		private static byte[] CreateIdFilter(params ReadOnlySpan<ushort> ids)
		{
			byte[] filter = new byte[4 + (2 * ids.Length)];
			filter[0] = 1;
			BinaryPrimitives.WriteUInt16LittleEndian(filter.AsSpan(2), (ushort)ids.Length);
			MemoryMarshal.AsBytes(ids).CopyTo(filter.AsSpan(4));
			return filter;
		}

		// EVENT_FILTER_EVENT_NAME: MatchAnyKeyword, MatchAllKeyword, Level, FilterIn, NameCount, Names (null-terminated)
		private static byte[] CreateNameFilter(ulong keywords, ushort count, ReadOnlySpan<byte> names)
		{
			byte[] filter = new byte[20 + names.Length];
			BinaryPrimitives.WriteUInt64LittleEndian(filter, keywords);
			filter[16] = 5;
			filter[17] = 1;
			BinaryPrimitives.WriteUInt16LittleEndian(filter.AsSpan(18), count);
			names.CopyTo(filter.AsSpan(20));
			return filter;
		}

		private static void Enable(ulong session, Guid provider, byte level, ulong keywords, uint filterType, byte[] filter)
		{
			fixed (byte* data = filter)
			{
				EVENT_FILTER_DESCRIPTOR descriptor = new() { Ptr = (ulong)data, Size = (uint)filter.Length, Type = filterType };
				ENABLE_TRACE_PARAMETERS parameters = new() { Version = 2, EnableFilterDesc = &descriptor, FilterDescCount = 1 };
				uint status = NativeMethods.EnableTraceEx2(session, provider, 1, level, keywords, 0, 0, &parameters);
				// The callback checks the names too, so a browser also works without its filter.
				if (status != 0 && filterType == EventNameFilter)
					status = NativeMethods.EnableTraceEx2(session, provider, 1, level, keywords, 0, 0, null);
				if (status != 0)
					Logger.Write(new Win32Exception((int)status)); // The other sources still work.
			}
		}

		// Other programs write these events, so skip one that cannot be read.
		protected override void OnRecordError(Exception ex)
		{
		}

		protected override void Record(EVENT_RECORD* record)
		{
			ReadOnlySpan<byte> data = new(record->UserData, record->UserDataLength);
			if (record->ProviderId == WebIO)
				RecordWebIO(record, data);
			else if (record->ProviderId == WinINet)
				RecordWinINet(record, data);
			else if (record->ProviderId == Firefox)
				RecordFirefox(record, data);
			else if (Chromium.Contains(record->ProviderId))
				RecordChromium(record, data);
		}

		private void Add(EVENT_RECORD* record, string method, string url, bool started, int status = 0, string? contentType = null, ulong length = 0)
		{
			lock (_gate)
			{
				if (_pending.Count < MaxPending)
					_pending.Add(new(record->ProcessId, DateTime.FromFileTime(record->TimeStamp), method, url, started, status, contentType, length));
			}
		}

		private void Open(EVENT_RECORD* record, ulong id, OpenRequest request)
		{
			// Requests without a response are never closed explicitly.
			if (_open.Count >= MaxOpenRequests)
				_open.Clear();
			_open[(record->ProcessId, id)] = request;
		}

		private static bool IsWebAddress(string? url) => url is not null &&
			(url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
			url.StartsWith("wss://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("ws://", StringComparison.OrdinalIgnoreCase));

		private void RecordWebIO(EVENT_RECORD* record, ReadOnlySpan<byte> data)
		{
			int pointer = (record->Flags & EventHeader32Bit) != 0 ? 4 : 8;
			ulong id = pointer == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(data) : BinaryPrimitives.ReadUInt64LittleEndian(data);
			if (record->Id == 17)
			{
				// Request, RequestHandle (8), Session, SessionHandle (8), Method, URI
				int offset = (2 * pointer) + 16;
				string method = ReadAnsi(data, ref offset);
				string url = ReadUnicode(data, ref offset);
				if (!IsWebAddress(url))
					return;
				Open(record, id, new(method, url, false));
				Add(record, method, url, started: true);
				return;
			}

			// Request, Length (2), Headers
			if (record->Id != 101 || !_open.TryGetValue((record->ProcessId, id), out OpenRequest request))
				return;
			int length = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(data[pointer..]), data.Length - pointer - 2);
			AddResponse(record, id, request, Encoding.Latin1.GetString(data.Slice(pointer + 2, length)));
		}

		private void AddResponse(EVENT_RECORD* record, ulong id, OpenRequest request, string headers)
		{
			int status = ReadStatus(headers);
			if (status < 200) // Interim responses are followed by the real one.
				return;
			Add(record, request.Method, request.Url, request.Redirected, status, ReadHeader(headers, "Content-Type"), ReadLength(headers));
			// The next response to the same request belongs to the new address, unless the library reports that address as a request of its own.
			if (status is 301 or 302 or 303 or 307 or 308 && ReadHeader(headers, "Location") is string location &&
				Uri.TryCreate(request.Url, UriKind.Absolute, out Uri? source) && Uri.TryCreate(source, location, out Uri? target) && IsWebAddress(target.AbsoluteUri))
			{
				bool becomesGet = status == 303 || (status is 301 or 302 && string.Equals(request.Method, "POST", StringComparison.OrdinalIgnoreCase));
				Open(record, id, new(becomesGet ? "GET" : request.Method, target.AbsoluteUri, true));
			}
		}

		private static int ReadStatus(ReadOnlySpan<char> headers)
		{
			int space = headers.IndexOf(' ');
			return headers.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) && space > 0 && headers.Length >= space + 4 &&
				int.TryParse(headers.Slice(space + 1, 3), NumberStyles.None, CultureInfo.InvariantCulture, out int status) ? status : 0;
		}

		private static ulong ReadLength(string headers) =>
			ulong.TryParse(ReadHeader(headers, "Content-Length"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong length) ? length : 0;

		private static string? ReadHeader(string headers, string name)
		{
			foreach (ReadOnlySpan<char> line in headers.AsSpan().EnumerateLines())
			{
				if (line.Length > name.Length && line[name.Length] == ':' && line.StartsWith(name, StringComparison.OrdinalIgnoreCase))
					return line[(name.Length + 1)..].Trim().ToString();
			}
			return null;
		}

		private void RecordWinINet(EVENT_RECORD* record, ReadOnlySpan<byte> data)
		{
			// URL, Verb, RequestHeaders, ResponseHeaders, Status (4), Cache (4). WinINet reports a request when it is complete.
			int offset = 0;
			string url = ReadAnsi(data, ref offset);
			string method = ReadAnsi(data, ref offset);
			SkipAnsi(data, ref offset);
			string headers = ReadAnsi(data, ref offset);
			int status = BinaryPrimitives.ReadInt32LittleEndian(data[offset..]);
			int cache = BinaryPrimitives.ReadInt32LittleEndian(data[(offset + 4)..]);
			if (cache != 1 && IsWebAddress(url)) // A cache hit never used the network.
				Add(record, method, url, started: true, status, ReadHeader(headers, "Content-Type"), ReadLength(headers));
		}

		private void RecordFirefox(EVENT_RECORD* record, ReadOnlySpan<byte> data)
		{
			if (!TryReadSchema(record, out ReadOnlySpan<byte> name, out ReadOnlySpan<byte> fields) || !name.SequenceEqual("Network"u8) ||
				!TryReadField(fields, data, "MarkerName"u8, out ReadOnlySpan<byte> value))
				return;
			// "Load 123: https://..." is repeated when the load ends and by the process of the page.
			string marker = Encoding.UTF8.GetString(value);
			int separator = marker.IndexOf(": ", StringComparison.Ordinal);
			if (separator < 0 || !IsWebAddress(marker[(separator + 2)..]))
				return;
			if (_firefoxLoads.Count >= MaxOpenRequests)
				_firefoxLoads.Clear();
			if (_firefoxLoads.Add(marker))
				Add(record, string.Empty, marker[(separator + 2)..], started: true);
		}

		private void RecordChromium(EVENT_RECORD* record, ReadOnlySpan<byte> data)
		{
			if (!TryReadSchema(record, out ReadOnlySpan<byte> name, out ReadOnlySpan<byte> fields))
				return;
			bool start = name.SequenceEqual("URL_REQUEST_START_JOB"u8);
			if ((!start && !name.SequenceEqual("HTTP_TRANSACTION_READ_RESPONSE_HEADERS"u8)) ||
				!TryReadField(fields, data, "Phase"u8, out ReadOnlySpan<byte> phase) || phase.SequenceEqual("End"u8) ||
				!TryReadField(fields, data, "Id"u8, out ReadOnlySpan<byte> idBytes) || idBytes.Length != 8 ||
				!TryReadField(fields, data, "params"u8, out ReadOnlySpan<byte> json))
				return;

			ulong id = BinaryPrimitives.ReadUInt64LittleEndian(idBytes);
			Utf8JsonReader reader = new(json);
			using JsonDocument document = JsonDocument.ParseValue(ref reader);
			if (start)
			{
				// Each redirect starts another job with the same ID.
				string? url = document.RootElement.TryGetProperty("url", out JsonElement urlElement) ? urlElement.GetString() : null;
				string? method = document.RootElement.TryGetProperty("method", out JsonElement methodElement) ? methodElement.GetString() : null;
				if (url is null || method is null || !IsWebAddress(url))
					return;
				Open(record, id, new(method, url, false));
				Add(record, method, url, started: true);
			}
			else if (_open.TryGetValue((record->ProcessId, id), out OpenRequest request) && document.RootElement.TryGetProperty("headers", out JsonElement headers))
			{
				StringBuilder text = new();
				foreach (JsonElement header in headers.EnumerateArray())
					_ = text.Append(header.GetString()).Append("\r\n");
				AddResponse(record, id, request, text.ToString());
			}
		}

		private static int FindEnd(ReadOnlySpan<byte> data, int offset)
		{
			int length = data[offset..].IndexOf((byte)0);
			return length < 0 ? throw new InvalidDataException() : offset + length;
		}

		private static void SkipAnsi(ReadOnlySpan<byte> data, ref int offset) => offset = FindEnd(data, offset) + 1;

		private static string ReadAnsi(ReadOnlySpan<byte> data, ref int offset)
		{
			int start = offset;
			SkipAnsi(data, ref offset);
			return Encoding.Latin1.GetString(data[start..(offset - 1)]);
		}

		private static string ReadUnicode(ReadOnlySpan<byte> data, ref int offset)
		{
			int start = offset;
			while (BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]) != 0)
				offset += 2;
			string value = Encoding.Unicode.GetString(data[start..offset]);
			offset += 2;
			return value;
		}

		// TraceLogging events describe themselves: size (2), tags, name and then the name and type of each field.
		private static bool TryReadSchema(EVENT_RECORD* record, out ReadOnlySpan<byte> name, out ReadOnlySpan<byte> fields)
		{
			name = fields = default;
			for (int i = 0; i < record->ExtendedDataCount; i++)
			{
				EVENT_HEADER_EXTENDED_DATA_ITEM* item = &record->ExtendedData[i];
				if (item->ExtType != TraceLoggingSchema)
					continue;
				ReadOnlySpan<byte> schema = new((void*)item->DataPtr, item->DataSize);
				int offset = 2;
				while ((schema[offset++] & 0x80) != 0)
				{
					// Skip the event tags. A set high bit means that another tag byte follows.
				}
				int end = FindEnd(schema, offset);
				name = schema[offset..end];
				fields = schema[(end + 1)..];
				return true;
			}
			return false;
		}

		private static bool TryReadField(ReadOnlySpan<byte> fields, ReadOnlySpan<byte> data, ReadOnlySpan<byte> wanted, out ReadOnlySpan<byte> value)
		{
			value = default;
			int offset = 0;
			while (offset < fields.Length)
			{
				int end = FindEnd(fields, offset);
				ReadOnlySpan<byte> name = fields[offset..end];
				byte type = fields[end + 1];
				offset = end + 2;
				// The high bits announce an output type and then tags.
				if ((type & 0x80) != 0 && (fields[offset++] & 0x80) != 0)
				{
					while ((fields[offset++] & 0x80) != 0)
					{
						// Skip the field tags. A set high bit means that another tag byte follows.
					}
				}
				int length;
				int terminator = 0;
				switch (type & 0x7F)
				{
					case 2: // ANSI string
						length = FindEnd(data, 0);
						terminator = 1;
						break;
					case 3 or 4:
						length = 1;
						break;
					case 5 or 6:
						length = 2;
						break;
					case 7 or 8 or 11 or 13 or 20:
						length = 4;
						break;
					case 9 or 10 or 12 or 17 or 21:
						length = 8;
						break;
					default:
						return false;
				}
				if (name.SequenceEqual(wanted))
				{
					value = data[..length];
					return true;
				}
				data = data[(length + terminator)..];
			}
			return false;
		}
	}

	/// <summary>
	/// Resolves the reverse DNS names of remote addresses in the background for one monitoring session.
	/// </summary>
	internal sealed class HostNameResolver
	{
		private const int MaxNames = 16384;
		private readonly Channel<IPAddress> _queue = Channel.CreateUnbounded<IPAddress>();
		// A null name means that the lookup is pending or that no name was found.
		private readonly ConcurrentDictionary<IPAddress, string?> _names = [];
		private volatile bool _enabled;

		/// <summary>
		/// Turning it off also forgets failed lookups, so they are retried when it is turned on again.
		/// </summary>
		internal bool Enabled
		{
			get => _enabled;
			set
			{
				_enabled = value;
				if (!value)
					_names.Clear();
			}
		}

		/// <summary>
		/// Returns the resolved name or queues the address the first time it is seen.
		/// </summary>
		internal string? Find(IPAddress address)
		{
			if (_names.TryGetValue(address, out string? name))
				return name;
			// Monitoring can run for days. Listed connections keep their names, and the others are looked up again when they return.
			if (_names.Count >= MaxNames)
				_names.Clear();
			if (_names.TryAdd(address, null))
				_ = _queue.Writer.TryWrite(address);
			return null;
		}

		internal async Task RunAsync(CancellationToken token)
		{
			ParallelOptions options = new() { MaxDegreeOfParallelism = 8, CancellationToken = token };
			try
			{
				// The lookups are synchronous. Do not hold up the end of the session for the last few.
				await Parallel.ForEachAsync(_queue.Reader.ReadAllAsync(token), options, (address, _) =>
				{
					// Skip addresses that were still waiting when the option was turned off.
					if (Enabled)
					{
						string ip = address.ToString();
						string name = GetFirewallLogs.ResolveIpAddress(ip);
						_names[address] = string.Equals(name, ip, StringComparison.OrdinalIgnoreCase) ? null : name;
					}
					return ValueTask.CompletedTask;
				}).WaitAsync(token).ConfigureAwait(false);
			}
			catch (OperationCanceledException) when (token.IsCancellationRequested)
			{
				// Monitoring was stopped.
			}
		}
	}

	/// <summary>
	/// Matches registry allocations locally. No endpoint observed by the monitor is sent to a geolocation service.
	/// </summary>
	internal sealed class IPCountryLookup
	{
		private static readonly Uri Source = new("https://raw.githubusercontent.com/HotCakeX/Official-IANA-IP-blocks/main/IANASources/");
		private static readonly string[] Registries = ["afrinic", "apnic", "arin", "lacnic", "ripencc"];
		private const int MaximumBytes = 32 * 1024 * 1024;
		// A finished download cannot replace the cache while a new session reads it.
		private static readonly SemaphoreSlim CacheLock = new(1, 1);
		private readonly record struct Allocation(UInt128 First, UInt128 Last, string Country);
		private readonly List<Allocation> _ipv4 = [];
		private readonly List<Allocation> _ipv6 = [];

		internal static async Task<IPCountryLookup> DownloadAsync(string path, CancellationToken token)
		{
			string temporary = $"{path}.{Guid.NewGuid():N}.tmp";
			byte[] buffer = GC.AllocateUninitializedArray<byte>(81920);
			try
			{
				await using (ZipArchive archive = await ZipFile.OpenAsync(temporary, ZipArchiveMode.Create, token).ConfigureAwait(false))
				{
					foreach (string registry in Registries)
					{
						string name = registry.Equals("arin", StringComparison.OrdinalIgnoreCase) ? "arin-extended" : registry;
						Uri url = new(Source, $"delegated-{name}-latest.txt");
						await DownloadRegistryAsync(url, archive.CreateEntry(registry, CompressionLevel.Fastest), buffer, token).ConfigureAwait(false);
					}
				}
				IPCountryLookup result = Load(temporary, token);
				await CacheLock.WaitAsync(token).ConfigureAwait(false);
				try
				{
					File.Move(temporary, path, overwrite: true);
				}
				finally
				{
					_ = CacheLock.Release();
				}
				return result;
			}
			finally
			{
				File.Delete(temporary);
			}
		}

		private static async Task DownloadRegistryAsync(Uri url, ZipArchiveEntry entry, byte[] buffer, CancellationToken token)
		{
			using HttpRequestMessage request = new(HttpMethod.Get, url);
			// Requests created manually do not inherit the version settings of the client.
			request.Version = SecHttpClient.Instance.DefaultRequestVersion;
			request.VersionPolicy = SecHttpClient.Instance.DefaultVersionPolicy;
			// Compression makes these text files several times smaller to download.
			request.Headers.AcceptEncoding.Add(new("gzip"));
			using HttpResponseMessage response = await SecHttpClient.Instance.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
			_ = response.EnsureSuccessStatusCode();
			await using Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
			await using Stream output = await entry.OpenAsync(token).ConfigureAwait(false);
			// The server is free to ignore the requested compression.
			if (string.Equals(string.Join(',', response.Content.Headers.ContentEncoding), "gzip", StringComparison.OrdinalIgnoreCase))
			{
				await using GZipStream decompressed = new(body, CompressionMode.Decompress);
				await CopyRegistryAsync(decompressed, output, buffer, token).ConfigureAwait(false);
			}
			else
			{
				await CopyRegistryAsync(body, output, buffer, token).ConfigureAwait(false);
			}
		}

		private static async Task CopyRegistryAsync(Stream source, Stream output, byte[] buffer, CancellationToken token)
		{
			using CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
			int totalBytes = 0;
			while (true)
			{
				int bytesRead;
				try
				{
					bytesRead = await DownloadManagerVM.ReadDownloadAsync(source, buffer, readTimeout).ConfigureAwait(false);
				}
				catch (OperationCanceledException ex) when (!token.IsCancellationRequested)
				{
					throw new IOException("The server stopped sending data. Check your internet connection and try again.", ex);
				}
				if (bytesRead == 0)
					return;
				// Counts the decompressed bytes, so a small compressed response cannot expand past the limit.
				totalBytes += bytesRead;
				if (totalBytes > MaximumBytes)
					throw new InvalidDataException();
				await output.WriteAsync(buffer.AsMemory(0, bytesRead), token).ConfigureAwait(false);
			}
		}

		internal static async Task<IPCountryLookup> ReadAsync(string path, CancellationToken token)
		{
			await CacheLock.WaitAsync(token).ConfigureAwait(false);
			try
			{
				return await Task.Run(() => Load(path, token), token).ConfigureAwait(false);
			}
			finally
			{
				_ = CacheLock.Release();
			}
		}

		private static IPCountryLookup Load(string path, CancellationToken token)
		{
			using ZipArchive archive = ZipFile.OpenRead(path);
			IPCountryLookup result = new();
			Dictionary<string, string> codes = new(StringComparer.OrdinalIgnoreCase);
			foreach (string registry in Registries)
			{
				ZipArchiveEntry entry = archive.GetEntry(registry) ?? throw new InvalidDataException();
				if (entry.Length > MaximumBytes)
					throw new InvalidDataException();
				using StreamReader reader = new(entry.Open());
				result.ReadRegistry(reader, registry, codes, token);
			}
			SortAndResolveOverlaps(result._ipv4);
			SortAndResolveOverlaps(result._ipv6);
			return result;
		}

		// https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/
		// IPv4 allocations have exact host counts, not necessarily powers of two. Only IPv6 uses prefix lengths.
		private void ReadRegistry(StreamReader reader, string registry, Dictionary<string, string> codes, CancellationToken token)
		{
			Span<int> recordsLeft = [-1, -1];
			Span<Range> fields = stackalloc Range[8];
			Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>> countries = codes.GetAlternateLookup<ReadOnlySpan<char>>();
			while (reader.ReadLine() is string line)
			{
				token.ThrowIfCancellationRequested();
				ReadOnlySpan<char> row = line.AsSpan().Trim();
				if (row.IsEmpty || row[0] == '#')
					continue;
				int count = row.Split(fields, '|');
				if (count < 6)
					throw new InvalidDataException();
				if (row[0] == '2' && row[fields[1]].Equals(registry, StringComparison.OrdinalIgnoreCase))
					continue;
				if (!row[fields[0]].Equals(registry, StringComparison.OrdinalIgnoreCase))
					throw new InvalidDataException();
				if (row[fields[2]].Equals("asn", StringComparison.OrdinalIgnoreCase))
					continue;
				bool ipv4 = row[fields[2]].Equals("ipv4", StringComparison.OrdinalIgnoreCase);
				if ((!ipv4 && !row[fields[2]].Equals("ipv6", StringComparison.OrdinalIgnoreCase)) ||
					!uint.TryParse(row[fields[4]], NumberStyles.None, CultureInfo.InvariantCulture, out uint value) || value == 0)
					throw new InvalidDataException();
				ref int remaining = ref recordsLeft[ipv4 ? 0 : 1];
				if (row[fields[5]].Equals("summary", StringComparison.OrdinalIgnoreCase))
				{
					if (remaining != -1 || value > int.MaxValue)
						throw new InvalidDataException();
					remaining = (int)value;
					continue;
				}
				if (count < 7 || --remaining < 0)
					throw new InvalidDataException();
				ReadOnlySpan<char> status = row[fields[6]];
				ReadOnlySpan<char> code = row[fields[1]];
				if (code.IsEmpty || status.Equals("reserved", StringComparison.OrdinalIgnoreCase) || status.Equals("available", StringComparison.OrdinalIgnoreCase))
					continue;
				if ((!status.Equals("allocated", StringComparison.OrdinalIgnoreCase) && !status.Equals("assigned", StringComparison.OrdinalIgnoreCase)) ||
					code.Length != 2 || !char.IsAsciiLetterUpper(code[0]) || !char.IsAsciiLetterUpper(code[1]) ||
					!IPAddress.TryParse(row[fields[3]], out IPAddress? address) || ipv4 != (address.AddressFamily == AddressFamily.InterNetwork) ||
					(!ipv4 && value > 128))
					throw new InvalidDataException();
				if (!countries.TryGetValue(code, out string? country))
				{
					country = code.ToString();
					codes.Add(country, country);
				}
				UInt128 first = Number(address);
				UInt128 offset = ipv4 ? value - 1 : (UInt128.One << (128 - (int)value)) - 1;
				if (ipv4 ? first + offset > uint.MaxValue : (first & offset) != 0)
					throw new InvalidDataException();
				(ipv4 ? _ipv4 : _ipv6).Add(new(first, first + offset, country));
			}
			if (recordsLeft[0] != 0 || recordsLeft[1] != 0)
				throw new InvalidDataException();
		}

		/// <summary>
		/// Sorts the blocks and removes overlaps, because <see cref="Find"/> needs blocks that do not share addresses.
		/// Registries publish on their own schedules, so a block that moves between two of them can be listed by both for a while.
		/// Addresses claimed for different countries are left without a country, and the rest of the data stays usable.
		/// </summary>
		private static void SortAndResolveOverlaps(List<Allocation> blocks)
		{
			blocks.Sort(static (left, right) => left.First.CompareTo(right.First));
			bool overlaps = false;
			for (int i = 1; i < blocks.Count && !overlaps; i++)
				overlaps = blocks[i - 1].Last >= blocks[i].First;
			if (!overlaps)
				return;

			// The part of a block that extends past an overlap goes back in the queue, since later blocks can start before it.
			PriorityQueue<Allocation, UInt128> pending = new(blocks.Count);
			foreach (Allocation block in blocks)
				pending.Enqueue(block, block.First);
			blocks.Clear();
			Allocation current = pending.Dequeue();
			while (pending.TryDequeue(out Allocation next, out _))
			{
				if (next.First > current.Last)
				{
					AddResolved(blocks, current);
					current = next;
				}
				else if (string.Equals(current.Country, next.Country, StringComparison.OrdinalIgnoreCase))
				{
					current = current with { Last = UInt128.Max(current.Last, next.Last) };
				}
				else
				{
					if (current.First < next.First)
						AddResolved(blocks, current with { Last = next.First - 1 });
					UInt128 overlapEnd = UInt128.Min(current.Last, next.Last);
					Allocation longer = current.Last > next.Last ? current : next;
					if (longer.Last > overlapEnd)
						pending.Enqueue(longer with { First = overlapEnd + 1 }, overlapEnd + 1);
					// An empty country marks disputed addresses.
					current = new(next.First, overlapEnd, string.Empty);
				}
			}
			AddResolved(blocks, current);
		}

		// Disputed addresses are left out, so looking them up finds no country.
		private static void AddResolved(List<Allocation> blocks, Allocation block)
		{
			if (block.Country.Length != 0)
				blocks.Add(block);
		}

		internal string? Find(IPAddress address)
		{
			List<Allocation> blocks = address.AddressFamily == AddressFamily.InterNetwork ? _ipv4 : _ipv6;
			UInt128 number = Number(address);
			int low = 0;
			int high = blocks.Count - 1;
			while (low <= high)
			{
				int middle = low + ((high - low) / 2);
				Allocation block = blocks[middle];
				if (number < block.First)
					high = middle - 1;
				else if (number > block.Last)
					low = middle + 1;
				else
					return block.Country;
			}
			return null;
		}

		private static UInt128 Number(IPAddress address)
		{
			Span<byte> buffer = stackalloc byte[16];
			_ = address.TryWriteBytes(buffer, out int count);
			return count == 4 ? BinaryPrimitives.ReadUInt32BigEndian(buffer) : BinaryPrimitives.ReadUInt128BigEndian(buffer);
		}
	}

	#endregion
}

#region Network Connections Tab

internal partial class NetworkTraffic : ViewModelBase
{
	private ulong _sent;
	private ulong _received;
	private ulong _previousSent;
	private ulong _previousReceived;
	internal ulong Total => _sent + _received;
	internal bool Sending { get; private set; }
	internal bool Receiving { get; private set; }
	internal string Upload { get; private set => SP(ref field, value); } = string.Empty;
	internal string Download { get; private set => SP(ref field, value); } = string.Empty;

	internal void Add(FlowActivity activity)
	{
		_sent += activity.Sent;
		_received += activity.Received;
	}

	internal void UpdateRates(double seconds)
	{
		Sending = _sent != _previousSent;
		Receiving = _received != _previousReceived;
		Upload = $"↑ {Format(_sent, _previousSent, seconds)}";
		Download = $"↓ {Format(_received, _previousReceived, seconds)}";
		_previousSent = _sent;
		_previousReceived = _received;
	}

	private static string Format(ulong total, ulong previous, double seconds) =>
		$"{HomeVM.FormatDataSize(total)}  ({HomeVM.FormatDataSize((ulong)((total - previous) / seconds))}/s)";
}

/// <summary>
/// All running instances of one executable path.
/// </summary>
internal sealed partial class NetworkProcess(string path, bool hideLocal) : ViewModelBase
{
	private readonly NetworkTraffic _total = new();
	private readonly NetworkTraffic _external = new();

	internal string Name { get; } = Path.GetFileName(path);
	internal string? ImagePath { get; } = Path.IsPathFullyQualified(path) ? path : null;
	internal bool HasLocation => ImagePath is not null;
	internal BitmapImage? Icon { get; private set => SP(ref field, value); }
	internal List<NetworkConnection> Rows { get; } = [];
	internal int ExternalCount { get; set; }
	internal int Count => HideLocal ? ExternalCount : Rows.Count;
	internal string CountText { get; private set => SP(ref field, value); } = string.Empty;
	internal bool Listed { get; set; }

	// When its current connections first appeared, or 0 without any.
	internal long Sequence { get; set; }
	internal NetworkTraffic Traffic => HideLocal ? _external : _total;
	internal bool HideLocal
	{
		get; set
		{
			if (!SP(ref field, value))
				return;
			OnPropertyChanged(nameof(Traffic));
			UpdateCount();
		}
	} = hideLocal;

	internal void Add(FlowActivity activity, bool local)
	{
		_total.Add(activity);
		if (!local)
			_external.Add(activity);
	}

	internal void UpdateRates(double seconds)
	{
		_total.UpdateRates(seconds);
		_external.UpdateRates(seconds);
		UpdateCount();
	}

	private void UpdateCount() => CountText = FormatCount(Count);

	internal static string FormatCount(int count) => count == 1 ? "1 connection" : $"{count:N0} connections";

	internal async Task LoadIconAsync(CancellationToken token)
	{
		if (ImagePath is null)
			return;
		const int pendingHResult = unchecked((int)0x8000000A);
		int delayMilliseconds = 250;
		try
		{
			while (Icon is null)
			{
				try
				{
					StorageFile file = await StorageFile.GetFileFromPathAsync(ImagePath).AsTask(token);
					using StorageItemThumbnail? thumbnail = await file.GetThumbnailAsync(ThumbnailMode.ListView, 32, ThumbnailOptions.UseCurrentScale).AsTask(token);
					if (thumbnail is null || thumbnail.Size == 0)
						return;
					BitmapImage image = new();
					await image.SetSourceAsync(thumbnail).AsTask(token);
					Icon = image;
				}
				catch (Exception ex) when (ex.HResult == pendingHResult)
				{
					// The shell is still making the icon. Ask again after a delay until it is ready or the monitor is closed.
					await Task.Delay(delayMilliseconds, token);
					delayMilliseconds = Math.Min(30_000, delayMilliseconds * 2);
				}
			}
		}
		catch (OperationCanceledException) when (token.IsCancellationRequested)
		{
			// The monitor was closed.
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	internal async void OpenLocation_Click()
	{
		if (ImagePath is null)
			return;
		InfoBarSettings infoBar = ViewModelProvider.WindowsNetworkingVM.ConnectionsInfoBar;
		try
		{
			StorageFile file = await StorageFile.GetFileFromPathAsync(ImagePath);
			FolderLauncherOptions options = new();
			options.ItemsToSelect.Add(file);
			if (!await Launcher.LaunchFolderPathAsync(Path.GetDirectoryName(ImagePath), options))
				infoBar.WriteWarning($"File Explorer could not show {ImagePath}.");
		}
		catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or COMException)
		{
			infoBar.WriteError(ex, ImagePath);
		}
	}

	/// <summary>
	/// Event handler for the UI to block this executable in the Windows Firewall.
	/// </summary>
	internal async void BlockViaFirewall_Click()
	{
		if (ImagePath is null)
			return;
		await ViewModelProvider.WindowsFirewallVM.BlockProgram(ImagePath, ViewModelProvider.WindowsNetworkingVM.ConnectionsInfoBar);
	}
}

internal sealed partial class NetworkConnection(NetworkFlow flow, NetworkProcess owner, bool isLocal, string? adapterName, long sequence) : NetworkTraffic
{
	private static readonly IPNetwork IPv4Multicast = IPNetwork.Parse("224.0.0.0/4");
	private readonly IPEndPoint _remote = flow.Remote.ToEndPoint();
	private bool? _inbound;
	private TcpState _state;
	internal NetworkFlow Flow => flow;
	internal NetworkProcess Owner => owner;

	// The owner combines all instances of an executable, so only the connection knows which process it belongs to.
	internal uint ProcessId => flow.ProcessId;

	// Tells this process apart from a later one with the same PID, or 0 if Windows did not expose it.
	internal long ProcessCreated { get; set; }

	// Wildcard and multicast addresses do not belong to a single adapter, so they have no name.
	internal string Local { get; } = adapterName is null ? flow.Local.ToEndPoint().ToString() : $"{flow.Local.ToEndPoint()} ({adapterName})";
	internal IPAddress RemoteAddress => _remote.Address;
	internal string Remote => HostName is null ? _remote.ToString() : $"{HostName}  ({_remote})";
	internal string? HostName
	{
		get; set
		{
			if (SP(ref field, value))
				OnPropertyChanged(nameof(Remote));
		}
	}
	internal bool IsLocal => isLocal;
	internal long Sequence => sequence;
	internal string? CountryCode { get; private set; }
	internal string Country { get; private set => SP(ref field, value); } = string.Empty;
	internal string Protocol => flow.IsUdp ? "UDP" : "TCP";
	internal string Direction { get; private set => SP(ref field, value); } = "Unknown";
	internal string State { get; private set => SP(ref field, value); } = string.Empty;

	// UDP has no connection that can be closed.
	internal bool CanDisconnect { get; private set => SP(ref field, value); }
	internal long LastSeen { get; private set; }

	internal static bool IsLocalAddress(IPAddress address, HashSet<IPNetwork> localNetworks)
	{
		if (GetFirewallLogs.IsPrivateOrLocalIpAddress(address) || address.Equals(IPAddress.Any) ||
			address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast) || IPv4Multicast.Contains(address))
			return true;

		foreach (IPNetwork network in localNetworks)
		{
			if (network.Contains(address))
				return true;
		}
		return false;
	}

	internal void Locate(IPCountryLookup? lookup)
	{
		CountryCode = IsLocal ? null : lookup?.Find(_remote.Address);
		Country = CountryCode is string code
			? CountryName(code)
			: IsLocal ? "Local network" : "Unknown";
	}

	internal static string CountryName(string code)
	{
		if (string.Equals(code, "XK", StringComparison.OrdinalIgnoreCase))
			return "Kosovo (XK)";
		if (string.Equals(code, "EU", StringComparison.OrdinalIgnoreCase))
			return "European Union (EU)";
		return GeographicRegion.IsSupported(code) ? $"{new GeographicRegion(code).DisplayName} ({code})" : code;
	}

	internal void Observe(FlowActivity activity, long now)
	{
		Add(activity);
		LastSeen = now;
		bool? inbound = flow.IsUdp ? _inbound ?? activity.Inbound : activity.Inbound ?? _inbound;
		// Windows no longer lists a TCP connection that only has late trace events.
		SetDescription(inbound, !flow.IsUdp && activity.State == TcpState.Unknown ? TcpState.Closed : activity.State);
	}

	internal void MarkRecent() => SetDescription(_inbound, TcpState.Closed);

	private void SetDescription(bool? inbound, TcpState state)
	{
		if (State.Length > 0 && inbound == _inbound && state == _state)
			return;
		_inbound = inbound;
		_state = state;
		Direction = _inbound switch
		{
			true => "Inbound",
			false => "Outbound",
			null => "Unknown"
		};
		State = flow.IsUdp ? (state == TcpState.Closed ? "Recent" : "Active") : state.ToString();
		CanDisconnect = !flow.IsUdp && state != TcpState.Closed;
	}

	/// <summary>
	/// Event handler for the UI to close this TCP connection.
	/// </summary>
	internal async void Disconnect_Click()
	{
		InfoBarSettings infoBar = ViewModelProvider.WindowsNetworkingVM.ConnectionsInfoBar;
		string description = $"{Owner.Name} (PID {ProcessId}) and {_remote}";
		try
		{
			if (await Task.Run(() => NetworkSampler.Disconnect(flow)))
				infoBar.WriteSuccess($"Closed the connection between {description}.");
			else
				infoBar.WriteWarning($"The connection between {description} was already closed.");
		}
		catch (Exception ex)
		{
			infoBar.WriteError(ex, description);
		}
	}

	/// <summary>
	/// Event handler for the UI to end the process that owns this connection. Other instances of the same executable keep running.
	/// </summary>
	internal async void EndProcess_Click()
	{
		InfoBarSettings infoBar = ViewModelProvider.WindowsNetworkingVM.ConnectionsInfoBar;
		string description = $"{Owner.Name} (PID {ProcessId})";
		try
		{
			long created = ProcessCreated;
			if (await Task.Run(() => NetworkSampler.EndProcess(ProcessId, created)))
				infoBar.WriteSuccess($"Ended {description}.");
			else
				infoBar.WriteWarning($"{description} had already exited.");
		}
		catch (Exception ex)
		{
			infoBar.WriteError(ex, description);
		}
	}
}

/// <summary>
/// All requests of one executable for the same address. Large downloads use many requests for parts of one file.
/// </summary>
internal sealed partial class NetworkWebRequest(NetworkProcess owner, WebActivity first, long sequence) : ViewModelBase
{
	private const string NotReported = "Not reported";
	private int _count;

	internal NetworkProcess Owner => owner;
	internal long Sequence => sequence;
	internal ulong TotalSize { get; private set; }
	internal string Method => first.Method;
	internal string Url => first.Url;
	internal string MethodText => first.Method.Length == 0 ? NotReported : first.Method;
	internal string Time { get; } = first.Time.ToString("T", CultureInfo.CurrentCulture);
	internal string Count { get; private set => SP(ref field, value); } = "0";
	internal string Status { get; private set => SP(ref field, value); } = first.Method.Length == 0 ? NotReported : "Waiting";
	internal string ContentType { get; private set => SP(ref field, value); } = NotReported;
	internal string Size { get; private set => SP(ref field, value); } = NotReported;

	internal void Observe(WebActivity activity)
	{
		if (activity.Started)
			Count = (++_count).ToString("N0", CultureInfo.CurrentCulture);
		if (activity.Status == 0)
			return;
		Status = activity.Status.ToString(CultureInfo.CurrentCulture);
		if (activity.ContentType is not null)
			ContentType = activity.ContentType;
		if (activity.Length == 0)
			return;
		// The server chooses this number, so an absurd one must not overflow.
		TotalSize = activity.Length > ulong.MaxValue - TotalSize ? ulong.MaxValue : TotalSize + activity.Length;
		Size = HomeVM.FormatDataSize(TotalSize);
	}

	internal void CopyUrl_Click() => ClipboardManagement.CopyText(Url);

	internal async void OpenUrl_Click()
	{
		try
		{
			// Browsers cannot open ws:// and wss:// addresses, but the same server answers http:// and https://.
			_ = await Launcher.LaunchUriAsync(new Uri(Url.StartsWith("ws", StringComparison.OrdinalIgnoreCase) ? $"http{Url[2..]}" : Url));
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}
}

/// <summary>
/// Draws the world, country markers, routes and traffic for one visit to the tab. The page supplies the layers.
/// The render target stays at viewport resolution, even when the world is zoomed to 16x.
/// The canvas is added once the world is ready. Until then the page shows the same color as the ocean.
/// </summary>
internal sealed partial class NetworkWorldMap : IDisposable
{
	private static readonly Color Ocean = Color.FromArgb(255, 16, 18, 22);
	private static readonly Color Land = Color.FromArgb(255, 40, 44, 51);
	private static readonly Color Border = Color.FromArgb(255, 20, 23, 28);
	private static readonly Lazy<Dictionary<string, Point>> MapPoints = new(ReadMapPoints, LazyThreadSafetyMode.None);
	private readonly CanvasControl _canvas = new() { ClearColor = Ocean };
	private WorldShapes? _world;
	private bool _disposed;
	private Matrix3x2 _transform = Matrix3x2.Identity;
	private long _hoverStart;
	private string? _hovered;
	private readonly WindowsNetworkingVM _viewModel;
	private readonly Grid _background;
	private readonly Canvas _routeLayer;
	private readonly Canvas _pulseLayer;
	private readonly Canvas _markerLayer;
	private readonly HashSet<string> _mapped = new(StringComparer.OrdinalIgnoreCase);
	private readonly List<(Button Button, Point Point, ScaleTransform Scale, Microsoft.UI.Xaml.Shapes.Line Leader)> _markers = [];
	private readonly List<Point> _labels = new(251);
	private readonly List<Microsoft.UI.Xaml.Shapes.Path> _routes = [];
	private readonly List<(UIElement Pulse, CompositionAnimation Animation)> _pulseAnimations = [];
	private readonly UISettings _uiSettings = new();
	private string? _hoverMarker;
	private string? _origin;
	private string? _filter;
	private double _scale = 1;
	// The UI thread owns its compositor, so it must not be disposed with the map.
	private static Compositor Compositor => CompositionTarget.GetCompositorForCurrentThread();
	internal bool AnimationsEnabled => _uiSettings.AnimationsEnabled;

	internal NetworkWorldMap(WindowsNetworkingVM viewModel, Grid background, Canvas routes, Canvas pulses, Canvas markers)
	{
		_viewModel = viewModel;
		_background = background;
		_routeLayer = routes;
		_pulseLayer = pulses;
		_markerLayer = markers;
		_canvas.Draw += Draw;
		_viewModel.MapChanged += DrawConnections;
	}

	/// <summary>
	/// Prepares the world in the background and shows it. Prepares it again whenever Windows resets the graphics device, until the map is disposed.
	/// </summary>
	internal async Task ShowWorldAsync()
	{
		try
		{
			while (!_disposed)
			{
				WorldShapes world = await Task.Run(static () => new WorldShapes());
				if (_disposed)
				{
					world.Dispose();
					return;
				}
				_world = world;
				_canvas.CustomDevice = world.Device;
				if (_background.Children.Count == 0)
					_background.Children.Add(_canvas);
				await world.Ended;
				if (_disposed)
					return;
				// The canvas must not use the device that is about to be closed. It draws only the ocean until the new world is ready.
				_canvas.CustomDevice = null;
				ReleaseWorld();
			}
		}
		catch (Exception ex)
		{
			// The connections stay available without the map.
			if (_disposed)
				Logger.Write(ex);
			else
				_viewModel.ConnectionsInfoBar.WriteError(ex);
		}
	}

	private static Dictionary<string, Point> ReadMapPoints()
	{
		Dictionary<string, Point> points = new(251, StringComparer.OrdinalIgnoreCase);
		foreach (string line in File.ReadLines(Path.Join(AppContext.BaseDirectory, "Resources", "CountryIPsData", "MapPoints.csv")))
		{
			string[] fields = line.Split(',');
			points.Add(fields[0], new Point(double.Parse(fields[1], CultureInfo.InvariantCulture), double.Parse(fields[2], CultureInfo.InvariantCulture)));
		}
		return points;
	}

	internal void SetView(double scale, double left, double top)
	{
		_transform = new Matrix3x2((float)scale, 0, 0, (float)scale, (float)left, (float)top);
		_canvas.Invalidate();
		if (Math.Abs(scale - _scale) < 0.001)
			return;
		_scale = scale;
		PositionMarkers();
		foreach (Microsoft.UI.Xaml.Shapes.Path route in _routes)
			route.StrokeThickness = 1.6 / scale;
	}

	internal void SelectAt(Point point)
	{
		if (HitTest(point) is string code)
			_viewModel.SelectCountry(code);
	}

	// Markers can be displaced from their country, so a hovered marker takes precedence over the land below it.
	internal void HoverAt(Point point) => Hover(_hoverMarker ?? HitTest(point));

	private string? HitTest(Point point)
	{
		if (_world is null)
			return null;
		Vector2 position = new((float)point.X, (float)point.Y);
		foreach ((string code, (CanvasGeometry shape, Rect bounds)) in _world.Countries)
		{
			if (bounds.Contains(point) && shape.FillContainsPoint(position))
				return _world.Lakes.FillContainsPoint(position) ? null : code;
		}
		return null;
	}

	internal void Hover(string? code)
	{
		if (string.Equals(_hovered, code, StringComparison.OrdinalIgnoreCase))
			return;
		_hovered = code;
		_hoverStart = AnimationsEnabled ? Stopwatch.GetTimestamp() : 0;
		_canvas.Invalidate();
		_viewModel.HoveredCountry = code?.Length == 2 ? NetworkConnection.CountryName(code) : code?.Replace('_', ' ');
	}

	private void Draw(CanvasControl sender, CanvasDrawEventArgs args)
	{
		if (_world is null)
			return;
		CanvasDrawingSession drawing = args.DrawingSession;
		drawing.Transform = _transform;
		drawing.DrawCachedGeometry(_world.Land, Land);
		if (_filter is not null && _world.Countries.TryGetValue(_filter, out (CanvasGeometry Shape, Rect Bounds) selected))
			drawing.FillGeometry(selected.Shape, Color.FromArgb(255, 38, 72, 112));
		drawing.DrawCachedGeometry(_transform.M11 < 2 ? _world.Borders : _world.FineBorders, Border);
		if (_hovered is not null && _world.Countries.TryGetValue(_hovered, out (CanvasGeometry Shape, Rect Bounds) hover))
		{
			double t = _hoverStart == 0 ? 1 : Math.Min(1, Stopwatch.GetElapsedTime(_hoverStart).TotalMilliseconds / 160);
			drawing.FillGeometry(hover.Shape, Color.FromArgb((byte)(155 * t), 64, 139, 222));
			drawing.DrawGeometry(hover.Shape, Color.FromArgb((byte)(255 * t), 113, 188, 255), 1.4f / _transform.M11);
			if (t < 1)
				sender.Invalidate();
		}
		drawing.FillGeometry(_world.Lakes, Ocean);
	}

	/// <summary>
	/// Shows the countries of the selected process and animates the data transferred during the latest sample.
	/// </summary>
	internal void DrawConnections()
	{
		Dictionary<string, (bool Sending, bool Receiving)> countries = _viewModel.GetCountryActivity();
		ClearPulses();
		bool filterChanged = !string.Equals(_filter, _viewModel.CountryFilter, StringComparison.OrdinalIgnoreCase);
		bool redraw = filterChanged || !_mapped.SetEquals(countries.Keys) || _markers.Count == 0 ||
			!string.Equals(_origin, _viewModel.PublicIpCountry, StringComparison.OrdinalIgnoreCase);
		_origin = _viewModel.PublicIpCountry;
		_filter = _viewModel.CountryFilter;
		if (filterChanged)
			_canvas.Invalidate();
		bool hasOrigin = MapPoints.Value.TryGetValue(_origin ?? string.Empty, out Point origin);
		if (redraw)
		{
			ClearMap();
			_mapped.UnionWith(countries.Keys);
			if (hasOrigin && _origin is not null)
				AddMarker(origin, _origin, true);
		}
		foreach ((string code, (bool sending, bool receiving)) in countries)
		{
			if (!MapPoints.Value.TryGetValue(code, out Point point))
				continue;
			if (redraw && !string.Equals(code, _origin, StringComparison.OrdinalIgnoreCase))
				AddMarker(point, code, false);
			if ((!hasOrigin || point == origin) && (sending || receiving) && AnimationsEnabled)
				AnimateEndpoint(point, receiving ? Colors.Cyan : Colors.Gold);
			if (hasOrigin && point != origin)
			{
				Point control = new((origin.X + point.X) / 2, Math.Max(8, Math.Min(origin.Y, point.Y) - (Math.Abs(origin.X - point.X) * 0.25)));
				if (redraw)
					AddRoute(origin, control, point);
				if (AnimationsEnabled)
				{
					if (sending)
						AnimateTraffic(origin, control, point, Colors.Gold);
					if (receiving)
						AnimateTraffic(point, control, origin, Colors.Cyan);
				}
			}
		}
		if (redraw)
			PositionMarkers();
	}

	// Domestic traffic and peers with no known local origin have a marker but no route to animate.
	private void AnimateEndpoint(Point point, Color color)
	{
		double size = 40 / _scale;
		Microsoft.UI.Xaml.Shapes.Ellipse halo = new()
		{
			Width = size,
			Height = size,
			Stroke = new SolidColorBrush(color),
			StrokeThickness = 2 / _scale
		};
		Canvas.SetLeft(halo, point.X - (size / 2));
		Canvas.SetTop(halo, point.Y - (size / 2));
		ScalarKeyFrameAnimation fade = Compositor.CreateScalarKeyFrameAnimation();
		fade.Target = nameof(UIElement.Opacity);
		fade.InsertKeyFrame(0, 1);
		fade.InsertKeyFrame(1, 0);
		fade.Duration = TimeSpan.FromMilliseconds(900);
		StartPulse(halo, fade);
	}

	private void AddRoute(Point start, Point control, Point end)
	{
		PathFigure figure = new() { StartPoint = start };
		figure.Segments.Add(new QuadraticBezierSegment { Point1 = control, Point2 = end });
		PathGeometry geometry = new();
		geometry.Figures.Add(figure);
		Microsoft.UI.Xaml.Shapes.Path route = new()
		{
			Data = geometry,
			Stroke = new SolidColorBrush(Color.FromArgb(255, 86, 159, 245)),
			StrokeThickness = 1.6 / _scale,
			Opacity = 0.85
		};
		_routes.Add(route);
		_routeLayer.Children.Add(route);
	}

	// One pass per direction that actually transferred bytes during this sample, never an idle loop.
	private void AnimateTraffic(Point start, Point control, Point end, Color color)
	{
		double radius = 3.5 / _scale;
		Microsoft.UI.Xaml.Shapes.Ellipse pulse = new() { Width = 2 * radius, Height = 2 * radius, Fill = new SolidColorBrush(color) };
		Vector3KeyFrameAnimation animation = Compositor.CreateVector3KeyFrameAnimation();
		animation.Target = nameof(UIElement.Translation);
		using LinearEasingFunction linear = Compositor.CreateLinearEasingFunction();
		animation.Duration = TimeSpan.FromMilliseconds(930);
		for (int i = 0; i <= 24; i++)
		{
			float t = i / 24f;
			float s = 1 - t;
			double x = (s * s * start.X) + (2 * s * t * control.X) + (t * t * end.X);
			double y = (s * s * start.Y) + (2 * s * t * control.Y) + (t * t * end.Y);
			animation.InsertKeyFrame(t, new Vector3((float)(x - radius), (float)(y - radius), 0), linear);
		}
		StartPulse(pulse, animation);
	}

	// Translation belongs to UIElement, not Visual. Halos only animate Opacity.
	private void StartPulse(UIElement pulse, CompositionAnimation animation)
	{
		_pulseLayer.Children.Add(pulse);
		pulse.StartAnimation(animation);
		_pulseAnimations.Add((pulse, animation));
	}

	private void ClearPulses()
	{
		foreach ((UIElement pulse, CompositionAnimation animation) in _pulseAnimations)
		{
			pulse.StopAnimation(animation);
			animation.Dispose();
		}
		_pulseAnimations.Clear();
		_pulseLayer.Children.Clear();
	}

	private void AddMarker(Point point, string code, bool home)
	{
		string name = NetworkConnection.CountryName(code);
		bool selected = string.Equals(_filter, code, StringComparison.OrdinalIgnoreCase);
		ScaleTransform scale = new();
		Button marker = new()
		{
			Tag = code,
			Content = code,
			RequestedTheme = ElementTheme.Dark,
			Background = new SolidColorBrush(home ? Colors.Gold : selected ? Colors.DodgerBlue : Color.FromArgb(240, 28, 37, 51)),
			Foreground = new SolidColorBrush(home ? Colors.MidnightBlue : Colors.White),
			BorderBrush = new SolidColorBrush(selected ? Colors.Cyan : Colors.CornflowerBlue),
			BorderThickness = new Thickness(selected ? 2 : 1),
			CornerRadius = new CornerRadius(16),
			FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
			FontSize = 13,
			Padding = new Thickness(0),
			MinWidth = 0,
			MinHeight = 0,
			Width = 34,
			Height = 24,
			RenderTransform = scale
		};
		AutomationProperties.SetName(marker, name);
		ToolTipService.SetToolTip(marker, name);
		marker.Click += Marker_Click;
		marker.PointerEntered += Marker_PointerEntered;
		marker.PointerExited += Marker_PointerExited;
		Microsoft.UI.Xaml.Shapes.Line leader = new()
		{
			X1 = point.X,
			Y1 = point.Y,
			Stroke = new SolidColorBrush(Colors.LightSteelBlue)
		};
		_routeLayer.Children.Add(leader);
		_markers.Add((marker, point, scale, leader));
		_markerLayer.Children.Add(marker);
	}

	private void ClearMap()
	{
		foreach ((Button marker, _, _, _) in _markers)
		{
			marker.Click -= Marker_Click;
			marker.PointerEntered -= Marker_PointerEntered;
			marker.PointerExited -= Marker_PointerExited;
			ToolTipService.SetToolTip(marker, null);
		}
		_hoverMarker = null;
		_markers.Clear();
		_labels.Clear();
		_routes.Clear();
		_mapped.Clear();
		_markerLayer.Children.Clear();
		_routeLayer.Children.Clear();
	}

	// Keep the native buttons and routes alive during zoom. Collision checks use only projected coordinates.
	private void PositionMarkers()
	{
		_labels.Clear();
		foreach ((Button marker, Point point, ScaleTransform scale, Microsoft.UI.Xaml.Shapes.Line leader) in _markers)
		{
			Point label = PlaceLabel(point);
			_labels.Add(label);
			scale.ScaleX = scale.ScaleY = 1 / _scale;
			leader.X2 = label.X;
			leader.Y2 = label.Y;
			leader.StrokeThickness = 1 / _scale;
			Canvas.SetLeft(marker, label.X - (17 / _scale));
			Canvas.SetTop(marker, label.Y - (12 / _scale));
		}
	}

	private bool Occupied(double x, double y)
	{
		foreach (Point other in _labels)
		{
			if (Math.Abs((other.X * _scale) - x) < 35 && Math.Abs((other.Y * _scale) - y) < 25)
				return true;
		}
		return false;
	}

	// Only displace labels, never map endpoints. Search neighboring slots for dense groups of countries.
	private Point PlaceLabel(Point point)
	{
		double width = 1440 * _scale;
		double height = 720 * _scale;
		double x = Math.Clamp(point.X * _scale, 17, Math.Max(17, width - 17));
		double y = Math.Clamp(point.Y * _scale, 12, Math.Max(12, height - 12));
		for (int ring = 0; ring <= 8; ring++)
		{
			for (int i = -ring; i <= ring; i++)
			{
				for (int j = -ring; j <= ring; j++)
				{
					if (Math.Abs(i) != ring && Math.Abs(j) != ring)
						continue;
					double cx = x + (36 * i);
					double cy = y + (26 * j);
					if (cx < 17 || cx > width - 17 || cy < 12 || cy > height - 12)
						continue;
					if (!Occupied(cx, cy))
						return new Point(cx / _scale, cy / _scale);
				}
			}
		}
		return new Point(x / _scale, y / _scale);
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private void Marker_Click(object sender, RoutedEventArgs e)
	{
		if (sender is Button { Tag: string code })
			_viewModel.SelectCountry(code);
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private void Marker_PointerEntered(object sender, PointerRoutedEventArgs e)
	{
		if (sender is Button { Tag: string code })
		{
			_hoverMarker = code;
			Hover(code);
		}
	}

	private void Marker_PointerExited(object sender, PointerRoutedEventArgs e) => _hoverMarker = null;

	private void ReleaseWorld()
	{
		_world?.Dispose();
		_world = null;
	}

	public void Dispose()
	{
		_disposed = true;
		// The ViewModel outlives the page, so it must not keep a reference to the map.
		_viewModel.MapChanged -= DrawConnections;
		_canvas.Draw -= Draw;
		ClearPulses();
		ClearMap();
		_viewModel.HoveredCountry = null;
		_background.Children.Clear();
		_canvas.RemoveFromVisualTree();
		ReleaseWorld();
	}

	/// <summary>
	/// The shapes of the world. Parsing and tessellating them takes long enough to freeze the app, so create this on a background thread.
	/// Direct2D lets only one thread at a time use a device. The world has its own, so the other animations in the app never wait for it.
	/// </summary>
	private sealed partial class WorldShapes : IDisposable
	{
		private readonly TaskCompletionSource _ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
		internal CanvasDevice Device { get; } = new();
		internal Dictionary<string, (CanvasGeometry Shape, Rect Bounds)> Countries { get; } = new(265, StringComparer.OrdinalIgnoreCase);
		internal CanvasCachedGeometry Land { get; }
		internal CanvasCachedGeometry Borders { get; }
		internal CanvasCachedGeometry FineBorders { get; }
		internal CanvasGeometry Lakes { get; }

		/// <summary>
		/// Completes when Windows resets the graphics device or the shapes are disposed.
		/// </summary>
		internal Task Ended => _ended.Task;

		[DynamicWindowsRuntimeCast(typeof(CanvasSvgNamedElement))]
		internal WorldShapes()
		{
			string path = Path.Join(AppContext.BaseDirectory, "Assets", "Others", "NetworkWorld.svg");
			using CanvasSvgDocument document = CanvasSvgDocument.LoadFromXml(Device, File.ReadAllText(path));
			using CanvasSvgNamedElement countries = document.FindElementById("countries");
			ICanvasSvgElement? child = countries.FirstChild;
			while (child is not null)
			{
				using ICanvasSvgElement element = child;
				child = countries.GetNextSibling(element);
				if (element is not CanvasSvgNamedElement country)
					continue;
				string code = country.GetStringAttribute("id");
				CanvasGeometry shape = ReadShape(country);
				Countries.Add(code, (shape, shape.ComputeBounds()));
			}
			using CanvasSvgNamedElement lakes = document.FindElementById("lakes");
			Lakes = ReadShape(lakes);
			CanvasGeometry[] shapes = new CanvasGeometry[Countries.Count];
			int index = 0;
			foreach ((CanvasGeometry shape, _) in Countries.Values)
				shapes[index++] = shape;
			using CanvasGeometry world = CanvasGeometry.CreateGroup(Device, shapes, CanvasFilledRegionDetermination.Alternate);
			Land = CanvasCachedGeometry.CreateFill(world, 0.01f);
			// Cache both stroke widths so zooming never tessellates the entire coastline again.
			using CanvasStrokeStyle style = new() { LineJoin = CanvasLineJoin.Round };
			Borders = CanvasCachedGeometry.CreateStroke(world, 0.8f, style, 0.02f);
			FineBorders = CanvasCachedGeometry.CreateStroke(world, 0.22f, style, 0.01f);
			Device.DeviceLost += OnDeviceLost;
		}

		[DynamicWindowsRuntimeCast(typeof(CanvasSvgPathAttribute))]
		private static CanvasGeometry ReadShape(CanvasSvgNamedElement element)
		{
			using CanvasSvgPathAttribute data = (CanvasSvgPathAttribute)element.GetAttribute("d");
			return data.CreatePathGeometry(CanvasFilledRegionDetermination.Alternate);
		}

		private void OnDeviceLost(CanvasDevice sender, object args) => _ended.TrySetResult();

		public void Dispose()
		{
			Device.DeviceLost -= OnDeviceLost;
			Land.Dispose();
			Borders.Dispose();
			FineBorders.Dispose();
			Lakes.Dispose();
			foreach ((CanvasGeometry shape, _) in Countries.Values)
				shape.Dispose();
			Countries.Clear();
			Device.Dispose();
			_ = _ended.TrySetResult();
		}
	}
}

#endregion
