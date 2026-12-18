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

using System.Buffers;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AppControlManager.CustomUIElements;
using AppControlManager.ViewModels;
using HardenSystemSecurity.ViewModels;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.Web.WebView2.Core;
using WinRT;

namespace HardenSystemSecurity.MediaCapture;

/// <summary>
/// Opens a web page in an embedded browser and lists the video files the page plays, loads or offers for download,
/// with their size and resolution, so the right one can be added to the download list.
/// Videos streamed in segments (HLS and DASH) are listed once per quality from the playlist or manifest the page loads,
/// or from one embedded in the page's data. Players that stream whole files in byte ranges have those files listed.
/// The browser behaves like Microsoft Edge. Cookies, sign-ins and CAPTCHAs work in the page and the user completes them there.
/// </summary>
internal sealed partial class MediaCaptureDialog : ContentDialogV2
{
	private const double MinimumContentWidth = 760;
	private const double MinimumContentHeight = 460;

	// Room around the content for the dialog's title, buttons, padding and shadow.
	private const double HorizontalWindowMargin = 160;
	private const double VerticalWindowMargin = 250;

	private const int MaxCapturedItems = 100;
	private const int MaxStreamManifests = 256;
	private const int MaxStreamCandidates = 48;
	private const int MaxFallbackCandidates = 6;
	private const int MaxPlayerFileReads = 64;
	private const int MaxPlayerFilesPerTrack = 4;
	private const int MaxTrackedRequests = 2048;
	private const int MaxRecentMediaPaths = 1024;
	private const int MaxProbesPerScan = 3;
	private const int MaxScanResultLength = 16 * 1024 * 1024;
	private const int MaxFoundTextPerScan = 3 * 1024 * 1024;
	private const int MaxUrlLength = 8192;
	private const int MaxTitleLength = 120;

	// Scans (two seconds each) that a player streams something unrecognized before the manifests found in the page's data
	// are offered without a match, and that a media request stays recent.
	private const int UnresolvedScansBeforeFallback = 2;
	private const int RecentMediaScans = 15;

	// A player's data is read as coming from its files when the traced requests carry at least this share of it.
	private const double MinTracedShare = 0.9;

	private const string ReadyStatus = "Open a page and play its video. Complete any sign-in or CAPTCHA in the page yourself, as in any browser.";
	private const string EmptyListHint = "Videos the page plays or loads show up here with their size and resolution.";
	private const string ReadingStreamHint = "Reading the qualities of the page's video stream...";
	private const string ReadingPlayerHint = "Finding out where the page's player gets its video...";
	private const string MediaSourceHint = "The page's player builds this video from data that doesn't come from a playlist, a manifest or whole files, so Media Capture has nothing it can download for it.";
	private const string WebmHint = "The page's player streams WebM video, which Media Capture can't join into a file.";

	private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(2);

	private readonly DownloadManagerVM _downloadManager;
	private readonly XamlRoot? _hostXamlRoot;
	private readonly Dictionary<string, CapturedMediaItem> _capturedByUrl = new(StringComparer.Ordinal);

	// Requests made by the browser's media player. Stream players fetch their segments with scripts instead.
	private readonly HashSet<string> _mediaElementRequests = new(StringComparer.Ordinal);

	// Each redirect target mapped to the link the page requested, so a video stays listed under its stable address
	// rather than under a short-lived signed one.
	private readonly Dictionary<string, string> _redirectSources = new(StringComparer.Ordinal);

	private readonly List<CoreWebView2Frame> _frames = [];

	// Stream manifests of the current page that were read or are being read, so each is read once.
	private readonly HashSet<string> _streamManifests = new(StringComparer.Ordinal);

	// Quality and rendition playlists that a master playlist of the page lists. The player loads some of them as well,
	// and the master playlist's entries already cover them with their resolution and audio.
	private readonly HashSet<string> _coveredPlaylists = new(StringComparer.Ordinal);

	// Manifests embedded in the page's data and manifest links it mentions. A page such as a feed carries many of them,
	// so one is listed once a player is seen streaming its files, or as a last resort when a player streams something else.
	private readonly List<StreamCandidate> _streamCandidates = [];
	private readonly HashSet<string> _candidateKeys = new(StringComparer.Ordinal);

	// Paths of media the page's scripts downloaded, with the scan that last saw each, to match the embedded manifests even
	// when a player's data can't be traced to its requests.
	private readonly Dictionary<string, int> _recentMediaPaths = new(StringComparer.Ordinal);

	// The video and audio files of players that were read as a quality, so each pair is read once, and those that couldn't
	// be downloaded whole, which leaves their player to the manifests found in the page's data.
	private readonly HashSet<string> _requestedPlayerFiles = new(StringComparer.Ordinal);
	private readonly HashSet<string> _failedPlayerFiles = new(StringComparer.Ordinal);

	// What each listed stream offers, so the same stream reached through another address, such as another CDN, is listed once.
	private readonly HashSet<string> _catalogSignatures = new(StringComparer.Ordinal);

	// Stops the stream requests when the dialog closes.
	private readonly CancellationTokenSource _closing = new();

	private DispatcherQueueTimer? _scanTimer;
	private string _userAgent = string.Empty;

	// The scan script from the app's MediaCapture folder, a function expression the scans call with their arguments.
	private string _scanScript = string.Empty;

	// Why a stream the page plays isn't listed, shown while the list is empty.
	private string? _streamMessage;
	private bool _pageUsesMediaSource;
	private bool _pageUsesDrm;
	private bool _pageIsLive;
	private bool _pageUsesWebm;
	private int _pendingStreamReads;
	private int _unresolvedScans;
	private int _fallbackCandidates;

	// Changes with every new page, so stream reads that finish after the page changed are dropped.
	private int _pageGeneration;
	private bool _suppressLoadError;
	private bool _scanRunning;
	private bool _released;
	private int _scanCount;

	internal readonly ObservableCollection<CapturedMediaItem> CapturedMedia = [];

	internal MediaCaptureDialog(DownloadManagerVM downloadManager)
	{
		_downloadManager = downloadManager;
		InitializeComponent();

		if (XamlRoot is { } hostXamlRoot)
		{
			_hostXamlRoot = hostXamlRoot;
			ApplyContentSize(hostXamlRoot);
			hostXamlRoot.Changed += HostXamlRoot_Changed;
		}

		PreviewKeyDown += MediaCaptureDialog_PreviewKeyDown;
		Opened += MediaCaptureDialog_Opened;
		Closed += MediaCaptureDialog_Closed;
		UpdateListState();
	}

	private async void MediaCaptureDialog_Opened(ContentDialog sender, ContentDialogOpenedEventArgs args)
	{
		try
		{
			_ = AddressTextBox.Focus(FocusState.Programmatic);

			// The browser starts without a page, so every handler is attached before the first navigation.
			await WebView2Config.ConfigureWebView2(CaptureWebView, null);

			if (_released)
			{
				return;
			}

			if (CaptureWebView.CoreWebView2 is not { } coreWebView)
			{
				SetStatus("The browser couldn't start. Make sure the Microsoft Edge WebView2 Runtime is installed.");
				return;
			}

			(string captureScript, string scanScript) = await MediaCaptureScripts.LoadAsync();

			if (_released)
			{
				return;
			}

			// In place before the first page loads, so it runs ahead of every page's own scripts.
			_ = await coreWebView.AddScriptToExecuteOnDocumentCreatedAsync(captureScript);

			if (_released)
			{
				return;
			}

			_scanScript = scanScript;
			AttachBrowser(coreWebView);
			SetStatus(ReadyStatus);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
			SetStatus(ex.Message);
		}
	}

	private void AttachBrowser(CoreWebView2 coreWebView)
	{
		_userAgent = coreWebView.Settings.UserAgent;

		coreWebView.NavigationStarting += CoreWebView_NavigationStarting;
		coreWebView.FrameNavigationStarting += CoreWebView_FrameNavigationStarting;
		coreWebView.ContentLoading += CoreWebView_ContentLoading;
		coreWebView.NavigationCompleted += CoreWebView_NavigationCompleted;
		coreWebView.SourceChanged += CoreWebView_SourceChanged;
		coreWebView.HistoryChanged += CoreWebView_HistoryChanged;
		coreWebView.NewWindowRequested += CoreWebView_NewWindowRequested;
		coreWebView.DownloadStarting += CoreWebView_DownloadStarting;
		coreWebView.FrameCreated += CoreWebView_FrameCreated;
		coreWebView.WebResourceRequested += CoreWebView_WebResourceRequested;
		coreWebView.WebResourceResponseReceived += CoreWebView_WebResourceResponseReceived;

		// Only the media player's requests are routed to the app, which tells them apart from script requests for stream segments.
		// Playlist and manifest addresses are routed too, because players that fetch them in a web worker reach neither the
		// response events nor the capture script. The Document source covers the page, its frames and their dedicated workers.
		coreWebView.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.Media, CoreWebView2WebResourceRequestSourceKinds.Document);
		coreWebView.AddWebResourceRequestedFilter("*.m3u8*", CoreWebView2WebResourceContext.All, CoreWebView2WebResourceRequestSourceKinds.Document);
		coreWebView.AddWebResourceRequestedFilter("*.mpd*", CoreWebView2WebResourceContext.All, CoreWebView2WebResourceRequestSourceKinds.Document);

		_scanTimer = DispatcherQueue.CreateTimer();
		_scanTimer.Interval = ScanInterval;
		_scanTimer.Tick += ScanTimer_Tick;
		_scanTimer.Start();
	}

	/// <summary>
	/// Escape normally closes a ContentDialog. Here it would end the browsing session, often when the user only meant to
	/// leave a video's full screen mode, so the dialog closes through its Close button only.
	/// </summary>
	private void MediaCaptureDialog_PreviewKeyDown(object sender, KeyRoutedEventArgs e)
	{
		if (e.Key is Windows.System.VirtualKey.Escape)
		{
			e.Handled = true;
		}
	}

	private void HostXamlRoot_Changed(XamlRoot sender, XamlRootChangedEventArgs args) => ApplyContentSize(sender);

	/// <summary>
	/// ContentDialog sizes itself to its content, so the content takes most of the window to keep the page usable.
	/// </summary>
	private void ApplyContentSize(XamlRoot hostXamlRoot)
	{
		RootGrid.Width = Math.Max(MinimumContentWidth, hostXamlRoot.Size.Width - HorizontalWindowMargin);
		RootGrid.Height = Math.Max(MinimumContentHeight, hostXamlRoot.Size.Height - VerticalWindowMargin);
	}

	private void AddressTextBox_KeyDown(object sender, KeyRoutedEventArgs e)
	{
		if (e.Key is Windows.System.VirtualKey.Enter)
		{
			e.Handled = true;
			NavigateToAddress();
		}
	}

	private void OpenButton_Click(object sender, RoutedEventArgs e) => NavigateToAddress();

	private void BackButton_Click(object sender, RoutedEventArgs e) => CaptureWebView.CoreWebView2?.GoBack();

	private void ForwardButton_Click(object sender, RoutedEventArgs e) => CaptureWebView.CoreWebView2?.GoForward();

	private void ReloadButton_Click(object sender, RoutedEventArgs e) => CaptureWebView.CoreWebView2?.Reload();

	private void NavigateToAddress()
	{
		if (CaptureWebView.CoreWebView2 is not { } coreWebView)
		{
			SetStatus("The browser is still starting.");
			return;
		}

		string address = AddressTextBox.Text.Trim();
		if (address.Length == 0)
		{
			return;
		}

		// As in a browser's address bar, a link typed without a scheme opens over HTTPS.
		if (!address.Contains("://", StringComparison.Ordinal))
		{
			address = $"https://{address}";
		}

		if (!TryCreateWebUri(address, out Uri? link))
		{
			SetStatus("Enter a valid HTTP or HTTPS link.");
			return;
		}

		if (MediaCaptureBlockList.IsBlocked(link))
		{
			SetStatus(MediaCaptureBlockList.BlockedMessage);
			return;
		}

		try
		{
			coreWebView.Navigate(link.AbsoluteUri);
			_ = CaptureWebView.Focus(FocusState.Programmatic);
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
			SetStatus(ex.Message);
		}
	}

	private void CoreWebView_NavigationStarting(CoreWebView2 sender, CoreWebView2NavigationStartingEventArgs args)
	{
		_suppressLoadError = false;

		if (IsBlockedLink(args.Uri))
		{
			args.Cancel = true;
			SetStatus(MediaCaptureBlockList.BlockedMessage);
		}
	}

	private void CoreWebView_FrameNavigationStarting(CoreWebView2 sender, CoreWebView2NavigationStartingEventArgs args) => CancelBlockedNavigation(args);

	private void Frame_NavigationStarting(CoreWebView2Frame sender, CoreWebView2NavigationStartingEventArgs args) => CancelBlockedNavigation(args);

	/// <summary>
	/// Sites embed players in frames, so blocking only top-level pages would leave those players playable and their videos listed.
	/// </summary>
	private void CancelBlockedNavigation(CoreWebView2NavigationStartingEventArgs args)
	{
		if (IsBlockedLink(args.Uri))
		{
			args.Cancel = true;
			SetStatus(MediaCaptureBlockList.BlockedMessage);
		}
	}

	/// <summary>
	/// A new document replaced the page, so the previous page's videos are no longer there.
	/// Navigations that turn into downloads never load content, which keeps the list of the page that offered them.
	/// </summary>
	private void CoreWebView_ContentLoading(CoreWebView2 sender, CoreWebView2ContentLoadingEventArgs args) => ResetCapture();

	private void CoreWebView_NavigationCompleted(CoreWebView2 sender, CoreWebView2NavigationCompletedEventArgs args)
	{
		if (_suppressLoadError)
		{
			// The navigation became a download that the download manager took over, so it didn't fail.
			_suppressLoadError = false;
			return;
		}

		if (!args.IsSuccess && args.WebErrorStatus is not CoreWebView2WebErrorStatus.OperationCanceled)
		{
			SetStatus($"The page didn't load: {args.WebErrorStatus}.");
		}
	}

	private void CoreWebView_SourceChanged(CoreWebView2 sender, CoreWebView2SourceChangedEventArgs args)
	{
		// What the user is typing in the address bar takes precedence over pages that update their address in the background.
		if (AddressTextBox.FocusState is FocusState.Unfocused)
		{
			AddressTextBox.Text = sender.Source;
		}
	}

	private void CoreWebView_HistoryChanged(CoreWebView2 sender, object args)
	{
		BackButton.IsEnabled = sender.CanGoBack;
		ForwardButton.IsEnabled = sender.CanGoForward;
	}

	/// <summary>
	/// The dialog shows a single page. Links the user opens in a new window on the same site load in place;
	/// other pop-ups, usually ads, are blocked.
	/// </summary>
	private void CoreWebView_NewWindowRequested(CoreWebView2 sender, CoreWebView2NewWindowRequestedEventArgs args)
	{
		args.Handled = true;

		if (!TryCreateWebUri(args.Uri, out Uri? target))
		{
			return;
		}

		if (MediaCaptureBlockList.IsBlocked(target))
		{
			SetStatus(MediaCaptureBlockList.BlockedMessage);
			return;
		}

		if (args.IsUserInitiated && TryCreateWebUri(sender.Source, out Uri? current) && IsSameSite(current, target))
		{
			sender.Navigate(target.AbsoluteUri);
			return;
		}

		SetStatus($"Blocked a pop-up window from {target.IdnHost}.");
	}

	/// <summary>
	/// Downloads the page starts, such as its own download button or Save video as, are listed for the download manager
	/// instead of being saved by the browser.
	/// </summary>
	private void CoreWebView_DownloadStarting(CoreWebView2 sender, CoreWebView2DownloadStartingEventArgs args)
	{
		CoreWebView2DownloadOperation operation = args.DownloadOperation;

		// blob: and data: downloads exist only inside the page, so the browser saves those itself.
		if (!TryCreateWebUri(operation.Uri, out Uri? link))
		{
			return;
		}

		args.Cancel = true;
		_suppressLoadError = true;

		if (MediaCaptureBlockList.IsBlocked(link))
		{
			SetStatus(MediaCaptureBlockList.BlockedMessage);
			return;
		}

		long? totalBytes = operation.TotalBytesToReceive;
		string fileName = Path.GetFileName(args.ResultFilePath);

		if (GetOrAddCaptured(link, sender.Source, isWebsiteDownload: true) is { } item)
		{
			item.ApplyDownloadDetails(fileName, MediaCaptureFormats.GetMediaType(operation.MimeType), totalBytes);
			KeepSortedBySize(item);
			SetStatus($"The page offered '{fileName}' for download. Add it from the list to save it with the download manager.");
		}
	}

	private void CoreWebView_FrameCreated(CoreWebView2 sender, CoreWebView2FrameCreatedEventArgs args) => TrackFrame(args.Frame);

	private void Frame_FrameCreated(CoreWebView2Frame sender, CoreWebView2FrameCreatedEventArgs args) => TrackFrame(args.Frame);

	/// <summary>
	/// Players are often embedded from other sites. Their frames, nested ones included, are scanned and checked against the block list like the page.
	/// </summary>
	private void TrackFrame(CoreWebView2Frame frame)
	{
		_frames.Add(frame);
		frame.NavigationStarting += Frame_NavigationStarting;
		frame.FrameCreated += Frame_FrameCreated;
		frame.Destroyed += Frame_Destroyed;
	}

	private void Frame_Destroyed(CoreWebView2Frame sender, object args) => _ = _frames.Remove(sender);

	private void CoreWebView_WebResourceRequested(CoreWebView2 sender, CoreWebView2WebResourceRequestedEventArgs args)
	{
		if (!TryCreateWebUri(args.Request.Uri, out Uri? link))
		{
			return;
		}

		if (args.ResourceContext is CoreWebView2WebResourceContext.Media)
		{
			if (_mediaElementRequests.Count < MaxTrackedRequests)
			{
				_ = _mediaElementRequests.Add(NormalizeUrl(link));
			}

			return;
		}

		// A playlist or manifest, read as soon as it is requested, which also covers those a web worker requests.
		if (MediaCaptureFormats.GetStreamFormat(link, string.Empty) is { } streamFormat)
		{
			string referrer = GetHeader(args.Request.Headers, "Referer");
			ReadStreamManifest(link, streamFormat, referrer.Length > 0 ? referrer : GetDefaultReferrer(sender.Source, link), sender.Source, null, readAddress: true);
		}
	}

	private void CoreWebView_WebResourceResponseReceived(CoreWebView2 sender, CoreWebView2WebResourceResponseReceivedEventArgs args)
	{
		try
		{
			CoreWebView2WebResourceResponseView response = args.Response;
			int statusCode = response.StatusCode;
			if (statusCode is not (200 or 206 or (>= 300 and < 400)))
			{
				return;
			}

			CoreWebView2WebResourceRequest request = args.Request;
			if (!TryCreateWebUri(request.Uri, out Uri? link) || MediaCaptureBlockList.IsBlocked(link))
			{
				return;
			}

			string url = NormalizeUrl(link);
			string fetchDestination = GetHeader(request.Headers, "Sec-Fetch-Dest");
			bool isMediaElementRequest = fetchDestination is "video" or "audio"
				|| _mediaElementRequests.Contains(url)
				|| _redirectSources.ContainsKey(url);

			if (statusCode >= 300)
			{
				if (isMediaElementRequest)
				{
					TrackRedirect(link, url, GetHeader(response.Headers, "Location"));
				}

				return;
			}

			string mediaType = MediaCaptureFormats.GetMediaType(GetHeader(response.Headers, "Content-Type"));
			if (MediaCaptureFormats.GetStreamFormat(link, mediaType) is { } streamFormat)
			{
				string referrer = GetHeader(request.Headers, "Referer");
				ReadStreamManifest(link, streamFormat, referrer.Length > 0 ? referrer : GetDefaultReferrer(sender.Source, link), sender.Source, null, readAddress: true);
				return;
			}

			// Media that scripts download, such as the byte ranges a player streams, tells which manifest embedded in the
			// page's data belongs to the video that plays.
			if (fetchDestination is "empty" && MediaCaptureFormats.IsMediaData(link, mediaType))
			{
				NoteMediaPath(link);
			}

			// Stream players fetch segments with scripts. Whole files are what the browser's media player requests,
			// or a page that is the video itself.
			if (!MediaCaptureFormats.IsVideoFile(link, mediaType)
				|| !(isMediaElementRequest || fetchDestination is "document" or "iframe" or "embed" or "object"))
			{
				return;
			}

			Uri capturedLink = _redirectSources.TryGetValue(url, out string? requestedUrl) ? new(requestedUrl) : link;

			if (GetOrAddCaptured(capturedLink, sender.Source, isWebsiteDownload: false) is { } item)
			{
				item.ApplyNetworkDetails(mediaType, GetTotalBytes(statusCode, response.Headers), GetHeader(request.Headers, "Referer"));
				KeepSortedBySize(item);
			}
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	private void TrackRedirect(Uri link, string url, string location)
	{
		if (location.Length == 0
			|| _redirectSources.Count >= MaxTrackedRequests
			|| !Uri.TryCreate(link, location, out Uri? target)
			|| !IsWebUri(target))
		{
			return;
		}

		_redirectSources[NormalizeUrl(target)] = _redirectSources.TryGetValue(url, out string? requestedUrl) ? requestedUrl : url;
	}

	private async void ScanTimer_Tick(DispatcherQueueTimer sender, object args)
	{
		if (_scanRunning || _released || CaptureWebView.CoreWebView2 is not { } coreWebView)
		{
			return;
		}

		_scanRunning = true;
		_scanCount++;
		int generation = _pageGeneration;
		HashSet<string> playingUrls = new(StringComparer.Ordinal);
		List<ScanPlayer> players = [];

		try
		{
			ApplyScanResult(await coreWebView.ExecuteScriptAsync(BuildScanScript(TakeProbeUrls())), playingUrls, players, isPageDocument: true);

			if (_frames.Count > 0)
			{
				string frameScript = BuildScanScript([]);

				foreach (CoreWebView2Frame frame in _frames.ToArray())
				{
					try
					{
						ApplyScanResult(await frame.ExecuteScriptAsync(frameScript), playingUrls, players, isPageDocument: false);
					}
					catch (Exception)
					{
						// A frame that navigated or was removed during the scan has nothing to report this time.
					}
				}
			}

			// A page that changed during the scan reported players that are gone.
			if (generation != _pageGeneration || _released)
			{
				return;
			}

			ResolvePlayers(players);

			HashSet<string> playingPaths = new(StringComparer.Ordinal);
			foreach (ScanPlayer player in players)
			{
				if (player.IsPlaying)
				{
					playingPaths.UnionWith(player.GetSourcePaths());
				}
			}

			foreach (CapturedMediaItem item in CapturedMedia)
			{
				item.IsPlaying = playingUrls.Contains(item.Url)
					|| (item.StreamChoice is { } stream
						&& (stream.VideoPaths.Overlaps(playingPaths) || (!stream.HasVideo && stream.AudioPaths.Overlaps(playingPaths))));
			}
		}
		catch (Exception)
		{
			// The page can navigate or close while a scan runs. The next scan reads the new document.
		}
		finally
		{
			_scanRunning = false;
		}
	}

	/// <summary>
	/// Picks the listed videos whose resolution or size is still unknown, a few per scan to keep the extra requests light.
	/// </summary>
	private List<string> TakeProbeUrls()
	{
		List<string> probeUrls = [];

		foreach (CapturedMediaItem item in CapturedMedia)
		{
			if (probeUrls.Count == MaxProbesPerScan)
			{
				break;
			}

			if (!item.ProbeRequested
				&& item.IsInPageDocument
				&& !item.IsWebsiteDownload
				&& item.FirstSeenScan < _scanCount
				&& (item.Width == 0 || item.TotalBytes is null))
			{
				item.ProbeRequested = true;
				probeUrls.Add(item.Url);
			}
		}

		return probeUrls;
	}

	/// <summary>
	/// The links come from the page, so they reach the script as JSON values and never as script text.
	/// The line break before the closing parenthesis ends a line comment that the script file may end with.
	/// </summary>
	private string BuildScanScript(List<string> probeUrls)
	{
		ArrayBufferWriter<byte> buffer = new();
		using Utf8JsonWriter writer = new(buffer);

		writer.WriteStartArray();
		foreach (string probeUrl in probeUrls)
		{
			writer.WriteStringValue(probeUrl);
		}
		writer.WriteEndArray();
		writer.Flush();

		return $"({_scanScript}\n)({Encoding.UTF8.GetString(buffer.WrittenSpan)}, {MaxFoundTextPerScan.ToString(CultureInfo.InvariantCulture)});";
	}

	/// <summary>
	/// Reads what the scan script found. The page can change what the script returns, so every value is checked before use.
	/// </summary>
	private void ApplyScanResult(string json, HashSet<string> playingUrls, List<ScanPlayer> players, bool isPageDocument)
	{
		if (json.Length is 0 or > MaxScanResultLength)
		{
			return;
		}

		using JsonDocument document = JsonDocument.Parse(json);
		JsonElement root = document.RootElement;
		if (root.ValueKind is not JsonValueKind.Object)
		{
			return;
		}

		string pageUrl = GetString(root, "page");
		Dictionary<string, ScanPlayer> framePlayers = ReadPlayers(root, pageUrl);

		if (root.TryGetProperty("videos", out JsonElement videos) && videos.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement video in videos.EnumerateArray())
			{
				if (video.ValueKind is JsonValueKind.Object)
				{
					ApplyVideoElement(video, pageUrl, playingUrls, framePlayers, isPageDocument);
				}
			}
		}

		players.AddRange(framePlayers.Values);

		if (root.TryGetProperty("media", out JsonElement media) && media.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement mediaLink in media.EnumerateArray())
			{
				if (mediaLink.ValueKind is JsonValueKind.String && TryCreateWebUri(mediaLink.GetString(), out Uri? mediaUri))
				{
					NoteMediaPath(mediaUri);
				}
			}
		}

		if (root.TryGetProperty("found", out JsonElement found) && found.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement entry in found.EnumerateArray())
			{
				if (entry.ValueKind is JsonValueKind.Object)
				{
					ApplyFoundManifest(entry, pageUrl);
				}
			}
		}

		if (root.TryGetProperty("manifests", out JsonElement manifests) && manifests.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement manifest in manifests.EnumerateArray())
			{
				if (manifest.ValueKind is JsonValueKind.String
					&& TryCreateWebUri(manifest.GetString(), out Uri? manifestLink)
					&& MediaCaptureFormats.GetStreamFormat(manifestLink, string.Empty) is { } streamFormat)
				{
					ReadStreamManifest(manifestLink, streamFormat, GetDefaultReferrer(pageUrl, manifestLink), pageUrl, null, readAddress: true);
				}
			}
		}

		if (root.TryGetProperty("probes", out JsonElement probes) && probes.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement probe in probes.EnumerateArray())
			{
				if (probe.ValueKind is JsonValueKind.Object
					&& TryCreateWebUri(GetString(probe, "url"), out Uri? link)
					&& _capturedByUrl.TryGetValue(NormalizeUrl(link), out CapturedMediaItem? item))
				{
					item.ApplyVideoDetails(GetInt32(probe, "w"), GetInt32(probe, "h"), GetDouble(probe, "d"));
				}
			}
		}
	}

	private void ApplyVideoElement(JsonElement video, string pageUrl, HashSet<string> playingUrls, Dictionary<string, ScanPlayer> framePlayers, bool isPageDocument)
	{
		string source = GetString(video, "src");
		bool isPlaying = GetBoolean(video, "playing");

		if (source.StartsWith("blob:", StringComparison.OrdinalIgnoreCase))
		{
			// Media Source Extensions play a stream the page assembles itself. Its qualities come from the playlist or manifest
			// the page loaded, or from what the capture script traced the player's data to.
			string playerId = GetString(video, "player");
			if (!framePlayers.TryGetValue(playerId, out ScanPlayer? player) && isPlaying && framePlayers.Count < ScanPlayer.MaxPlayers)
			{
				// A player the capture script didn't trace still counts, so the list explains why it has nothing for it.
				player = new(pageUrl);
				framePlayers[string.Concat("untraced|", source)] = player;
			}

			if (player is not null)
			{
				player.Width = GetInt32(video, "w");
				player.Height = GetInt32(video, "h");
				player.DurationSeconds = GetDouble(video, "d");
				player.IsPlaying |= isPlaying;
				player.HasPlayed |= isPlaying || GetBoolean(video, "played");
				player.IsLive |= GetBoolean(video, "live");
				player.UsesDrm |= GetBoolean(video, "keys");
			}

			if (isPlaying)
			{
				NoteMediaSourceVideo(GetInt32(video, "w"), GetInt32(video, "h"));
			}
		}
		else if (TryCreateWebUri(source, out Uri? link))
		{
			if (MediaCaptureFormats.GetStreamFormat(link, string.Empty) is { } streamFormat)
			{
				ReadStreamManifest(link, streamFormat, GetDefaultReferrer(pageUrl, link), pageUrl, null, readAddress: true);
			}
			else if (GetOrAddCaptured(link, pageUrl, isWebsiteDownload: false) is { } item)
			{
				item.IsInPageDocument |= isPageDocument;
				item.ApplyVideoDetails(GetInt32(video, "w"), GetInt32(video, "h"), GetDouble(video, "d"));

				if (isPlaying)
				{
					_ = playingUrls.Add(item.Url);
				}
			}
		}

		if (!video.TryGetProperty("sources", out JsonElement sources) || sources.ValueKind is not JsonValueKind.Array)
		{
			return;
		}

		foreach (JsonElement sourceElement in sources.EnumerateArray())
		{
			if (sourceElement.ValueKind is not JsonValueKind.Object || !TryCreateWebUri(GetString(sourceElement, "src"), out Uri? sourceLink))
			{
				continue;
			}

			if (MediaCaptureFormats.GetStreamFormat(sourceLink, MediaCaptureFormats.GetMediaType(GetString(sourceElement, "type"))) is { } streamFormat)
			{
				ReadStreamManifest(sourceLink, streamFormat, GetDefaultReferrer(pageUrl, sourceLink), pageUrl, null, readAddress: true);
				continue;
			}

			if (GetOrAddCaptured(sourceLink, pageUrl, isWebsiteDownload: false) is { } sourceItem)
			{
				sourceItem.IsInPageDocument |= isPageDocument;
				sourceItem.ApplyQualityLabel(GetString(sourceElement, "label"));
			}
		}
	}

	private CapturedMediaItem? GetOrAddCaptured(Uri link, string pageUrl, bool isWebsiteDownload)
	{
		string url = NormalizeUrl(link);
		if (_capturedByUrl.TryGetValue(url, out CapturedMediaItem? existingItem))
		{
			return existingItem;
		}

		if (MediaCaptureBlockList.IsBlocked(link)
			|| (!isWebsiteDownload && MediaCaptureFormats.IsStreamSegment(link))
			|| !MakeRoom())
		{
			return null;
		}

		CapturedMediaItem item = new(url, pageUrl, isWebsiteDownload, _scanCount);
		_capturedByUrl.Add(url, item);

		// A new item's size is still unknown, which places it at the bottom.
		CapturedMedia.Add(item);
		UpdateListState();
		return item;
	}

	/// <summary>
	/// Makes room in a full list by dropping the entry found longest ago that isn't added, being added or playing.
	/// Pages that switch videos without loading a new document, such as feeds, would otherwise stop getting new entries.
	/// </summary>
	/// <returns>Whether there is room for one more entry.</returns>
	private bool MakeRoom()
	{
		if (_capturedByUrl.Count < MaxCapturedItems)
		{
			return true;
		}

		CapturedMediaItem? oldest = null;
		foreach (CapturedMediaItem item in CapturedMedia)
		{
			if (item is { IsAdded: false, IsAdding: false, IsPlaying: false } && (oldest is null || item.FirstSeenScan < oldest.FirstSeenScan))
			{
				oldest = item;
			}
		}

		if (oldest is null)
		{
			return false;
		}

		_ = CapturedMedia.Remove(oldest);
		_ = _capturedByUrl.Remove(oldest.StreamChoice?.Key ?? oldest.Url);
		return true;
	}

	/// <summary>
	/// Keeps the list sorted by size with the largest file on top, which is usually the full video in its best quality.
	/// Files of unknown size stay at the bottom until a response states their size, and files of equal size keep their order.
	/// </summary>
	private void KeepSortedBySize(CapturedMediaItem item)
	{
		int currentIndex = CapturedMedia.IndexOf(item);
		if (currentIndex < 0)
		{
			return;
		}

		long size = item.TotalBytes ?? 0;
		int newIndex = 0;

		for (int index = 0; index < CapturedMedia.Count; index++)
		{
			long otherSize = CapturedMedia[index].TotalBytes ?? 0;

			if (index != currentIndex && (otherSize > size || (otherSize == size && index < currentIndex)))
			{
				newIndex++;
			}
		}

		if (newIndex != currentIndex)
		{
			CapturedMedia.RemoveAt(currentIndex);
			CapturedMedia.Insert(newIndex, item);
		}
	}

	/// <summary>
	/// Reads the qualities of a stream the page loaded. Each manifest is read once per page.
	/// </summary>
	/// <param name="link">The playlist or manifest, or for one embedded in the page's data, the address relative links resolve against.</param>
	/// <param name="format">"HLS" or "DASH".</param>
	/// <param name="referrer">The Referer the browser sent for it.</param>
	/// <param name="pageUrl">The page or frame that loaded it.</param>
	/// <param name="capturedText">The text the page received, or null when only the address is known.</param>
	/// <param name="readAddress">Whether the address serves the playlist or manifest. Its text is read from there first,
	/// because it may be newer than the page's copy, and the page's copy is the fallback.</param>
	private void ReadStreamManifest(Uri link, string format, string referrer, string pageUrl, string? capturedText, bool readAddress)
	{
		string key = readAddress || capturedText is null ? NormalizeUrl(link) : GetTextKey(capturedText);
		if (_released
			|| _coveredPlaylists.Contains(key)
			|| _streamManifests.Count >= MaxStreamManifests
			|| MediaCaptureBlockList.IsBlocked(link)
			|| !_streamManifests.Add(key))
		{
			return;
		}

		_ = ReadStreamManifestAsync(link, key, format, referrer, pageUrl, capturedText, readAddress, _pageGeneration);
	}

	private async Task ReadStreamManifestAsync(Uri link, string url, string format, string referrer, string pageUrl, string? capturedText, bool readAddress, int generation)
	{
		_pendingStreamReads++;
		UpdateListState();

		try
		{
			if (CaptureWebView.CoreWebView2 is not { } coreWebView)
			{
				return;
			}

			// The manifest is requested the way the browser requested it: same cookies, Referer and User-Agent.
			List<Cookie> cookies = ToNetworkCookies(await coreWebView.CookieManager.GetCookiesAsync(link.AbsoluteUri));
			MediaStreamCatalog catalog;

			if (readAddress && capturedText is not null)
			{
				try
				{
					catalog = await _downloadManager.ReadCapturedStreamAsync(link, format, null, referrer, _userAgent, cookies, _closing.Token);
				}
				catch (Exception ex) when (ex is HttpRequestException or InvalidDataException)
				{
					// The address gives nothing usable without the page's own request, for example one with a POST body or
					// extra headers, so the copy the page received is used and kept for the download.
					catalog = await _downloadManager.ReadCapturedStreamAsync(link, format, capturedText, referrer, _userAgent, cookies, _closing.Token);
				}
			}
			else
			{
				catalog = await _downloadManager.ReadCapturedStreamAsync(link, format, readAddress ? null : capturedText, referrer, _userAgent, cookies, _closing.Token);
			}

			if (generation == _pageGeneration && !_released)
			{
				AddStreamCatalog(catalog, pageUrl, referrer);
			}
		}
		catch (OperationCanceledException) when (_closing.IsCancellationRequested)
		{
			// The dialog closed.
		}
		catch (Exception ex) when (generation == _pageGeneration && !_released)
		{
			// A manifest from the page's data was a guess, so its failure is no news for the user. It no longer stands for the
			// player whose files it lists, which lets those files be listed on their own.
			if (_candidateKeys.Contains(url))
			{
				Logger.Write(ex);
				foreach (StreamCandidate candidate in _streamCandidates)
				{
					if (string.Equals(candidate.Key, url, StringComparison.Ordinal))
					{
						candidate.HasFailed = true;
					}
				}

				return;
			}

			if (ex is not NotSupportedException)
			{
				// A later load of the manifest, for example after a reload, tries again.
				Logger.Write(ex);
				_ = _streamManifests.Remove(url);
			}

			_streamMessage = ex is NotSupportedException or InvalidOperationException
				? ex.Message
				: $"The page's {format} stream couldn't be read: {ex.Message}";
			SetStatus(_streamMessage);
		}
		catch (Exception ex)
		{
			// The page changed while the manifest was read.
			Logger.Write(ex);
		}
		finally
		{
			if (generation == _pageGeneration && !_released)
			{
				_pendingStreamReads--;
				UpdateListState();
			}
		}
	}

	/// <summary>
	/// Lists a stream's qualities. A quality the page loaded on its own before its master playlist was read is replaced
	/// by the master playlist's entry, which also knows its resolution and separate audio, and the files of a player are
	/// replaced by the manifest that lists them with the other qualities.
	/// </summary>
	private void AddStreamCatalog(MediaStreamCatalog catalog, string pageUrl, string referrer)
	{
		foreach (Uri playlist in catalog.Playlists)
		{
			if (_coveredPlaylists.Add(NormalizeUrl(playlist)))
			{
				RemoveStandaloneStream(NormalizeUrl(playlist));
			}
		}

		_streamMessage = null;

		if (catalog.Choices.Count > 0 && !_catalogSignatures.Add(GetCatalogSignature(catalog)))
		{
			UpdateListState();
			return;
		}

		RemoveCoveredPlayerFiles(catalog);

		bool isStandalone = catalog.Playlists.Count == 0 && catalog.Choices.Count == 1 && string.Equals(catalog.Choices[0].Format, MediaCaptureStreams.Hls, StringComparison.Ordinal);

		foreach (MediaStreamChoice choice in catalog.Choices)
		{
			// A player's files whose manifest was listed while they were being read are already offered by it.
			if (_capturedByUrl.ContainsKey(choice.Key)
				|| (isStandalone && _coveredPlaylists.Contains(NormalizeUrl(choice.Source)))
				|| (string.Equals(choice.Format, MediaCaptureStreams.Files, StringComparison.Ordinal) && IsCoveredByManifest(choice.VideoPaths))
				|| !MakeRoom())
			{
				continue;
			}

			CapturedMediaItem item = new(choice.Source.AbsoluteUri, pageUrl, isWebsiteDownload: false, _scanCount)
			{
				StreamChoice = choice,
				IsStandaloneStream = isStandalone,
				Referrer = referrer,
				Width = choice.Width,
				Height = choice.Height,
				DurationSeconds = choice.DurationSeconds,
				TotalBytes = choice.TotalBytes
			};

			_capturedByUrl.Add(choice.Key, item);
			CapturedMedia.Add(item);
			KeepSortedBySize(item);
		}

		UpdateListState();
	}

	/// <summary>
	/// Describes what a stream offers, so the same stream reached through another address, such as a mirror on another CDN,
	/// is recognized: the same qualities with the same length and size. A player's files are told apart by their paths.
	/// </summary>
	private static string GetCatalogSignature(MediaStreamCatalog catalog)
	{
		List<string> parts = new(catalog.Choices.Count);

		foreach (MediaStreamChoice choice in catalog.Choices)
		{
			string files = string.Equals(choice.Format, MediaCaptureStreams.Files, StringComparison.Ordinal) ? choice.Source.AbsolutePath : string.Empty;
			parts.Add(string.Create(CultureInfo.InvariantCulture, $"{choice.Format}|{choice.Width}x{choice.Height}|{Math.Round(choice.DurationSeconds)}|{choice.HasVideo}|{choice.TotalBytes}|{files}"));
		}

		parts.Sort(StringComparer.Ordinal);
		return string.Join(';', parts);
	}

	/// <summary>
	/// Removes the files of a player that were listed on their own before the manifest that lists them with the other qualities was read.
	/// </summary>
	private void RemoveCoveredPlayerFiles(MediaStreamCatalog catalog)
	{
		HashSet<string> paths = new(StringComparer.Ordinal);
		foreach (MediaStreamChoice choice in catalog.Choices)
		{
			if (!string.Equals(choice.Format, MediaCaptureStreams.Files, StringComparison.Ordinal))
			{
				paths.UnionWith(choice.VideoPaths);
				paths.UnionWith(choice.AudioPaths);
			}
		}

		if (paths.Count == 0)
		{
			return;
		}

		for (int index = CapturedMedia.Count - 1; index >= 0; index--)
		{
			CapturedMediaItem item = CapturedMedia[index];
			if (item is { IsAdded: false, IsAdding: false, StreamChoice: { } stream }
				&& string.Equals(stream.Format, MediaCaptureStreams.Files, StringComparison.Ordinal)
				&& stream.VideoPaths.Overlaps(paths))
			{
				CapturedMedia.RemoveAt(index);
				_ = _capturedByUrl.Remove(stream.Key);
			}
		}
	}

	private void RemoveStandaloneStream(string playlistUrl)
	{
		for (int index = CapturedMedia.Count - 1; index >= 0; index--)
		{
			CapturedMediaItem item = CapturedMedia[index];
			if (item is { IsStandaloneStream: true, IsAdded: false, StreamChoice: { } stream } && string.Equals(NormalizeUrl(stream.Source), playlistUrl, StringComparison.Ordinal))
			{
				CapturedMedia.RemoveAt(index);
				_ = _capturedByUrl.Remove(stream.Key);
			}
		}
	}

	/// <summary>
	/// A playing video that the page assembles itself. A playlist of a single quality doesn't state its resolution,
	/// so the playing video's resolution fills it in when that is the only such stream on the page.
	/// </summary>
	private void NoteMediaSourceVideo(int width, int height)
	{
		if (!_pageUsesMediaSource)
		{
			_pageUsesMediaSource = true;
			UpdateListState();
		}

		if (width <= 0 || height <= 0)
		{
			return;
		}

		CapturedMediaItem? candidate = null;
		foreach (CapturedMediaItem item in CapturedMedia)
		{
			if (item is { IsStandaloneStream: true, Width: 0 })
			{
				if (candidate is not null)
				{
					return;
				}

				candidate = item;
			}
		}

		candidate?.ApplyVideoDetails(width, height, 0);
	}

	/// <summary>
	/// Handles a playlist or manifest the capture script recognized by its content.
	/// </summary>
	private void ApplyFoundManifest(JsonElement entry, string pageUrl)
	{
		string format = GetString(entry, "f");
		string text = GetString(entry, "t");
		bool isEmbedded = GetBoolean(entry, "e");
		Uri? link = TryCreateWebUri(GetString(entry, "u"), out Uri? address) ? address : null;

		if (string.Equals(format, "LINK", StringComparison.Ordinal))
		{
			if (link is not null)
			{
				AddStreamCandidate(link, MediaCaptureFormats.GetStreamFormat(link, string.Empty) ?? MediaCaptureStreams.Dash, null, pageUrl);
			}

			return;
		}

		if (text.Length == 0 || !(format is MediaCaptureStreams.Hls or MediaCaptureStreams.Dash))
		{
			return;
		}

		if (!isEmbedded && link is not null)
		{
			// Downloaded by the page from an address that didn't look like a playlist or manifest.
			ReadStreamManifest(link, format, GetDefaultReferrer(pageUrl, link), pageUrl, text, readAddress: true);
			return;
		}

		// Relative links in an embedded manifest resolve against the response that carried it, or else the page.
		Uri? baseLink = link;
		if (baseLink is null && TryCreateWebUri(pageUrl, out Uri? pageLink))
		{
			baseLink = pageLink;
		}

		if (baseLink is null)
		{
			return;
		}

		Uri manifestLink = GetManifestAddress(baseLink, text);

		if (isEmbedded)
		{
			AddStreamCandidate(manifestLink, format, text, pageUrl);
		}
		else
		{
			// A playlist the page built itself and handed to its player as a blob, so only the page's copy exists.
			ReadStreamManifest(manifestLink, format, GetDefaultReferrer(pageUrl, manifestLink), pageUrl, text, readAddress: false);
		}
	}

	/// <summary>
	/// The address a manifest without one of its own is listed and saved under: the address it came with, plus a fragment
	/// naming the manifest, so the downloads of different manifests from one page don't share a source address.
	/// The fragment is never sent and doesn't change how links in the manifest resolve.
	/// </summary>
	private static Uri GetManifestAddress(Uri baseLink, string text) =>
		new(string.Create(CultureInfo.InvariantCulture, $"{baseLink.GetLeftPart(UriPartial.Query)}#manifest-{text.Length}-{text.GetHashCode(StringComparison.Ordinal):x8}"));

	/// <summary>
	/// Keeps a manifest embedded in the page's data, or a manifest link the data mentions, until a player is seen using it.
	/// </summary>
	private void AddStreamCandidate(Uri link, string format, string? text, string pageUrl)
	{
		string key = text is null ? NormalizeUrl(link) : GetTextKey(text);
		if (MediaCaptureBlockList.IsBlocked(link)
			|| _streamManifests.Contains(key)
			|| !_candidateKeys.Add(key))
		{
			return;
		}

		// A feed keeps sending the manifests of the videos further down, so the oldest one nobody played makes room.
		if (_streamCandidates.Count >= MaxStreamCandidates)
		{
			int oldestIndex = _streamCandidates.FindIndex(static candidate => !candidate.IsListed);
			if (oldestIndex < 0)
			{
				return;
			}

			_streamCandidates.RemoveAt(oldestIndex);
		}

		HashSet<string> paths = text is null ? new(StringComparer.Ordinal) : MediaCaptureStreams.GetMediaPaths(text, link);
		_streamCandidates.Add(new(key, link, format, text, pageUrl, paths));
	}

	private void ListCandidate(StreamCandidate candidate)
	{
		candidate.IsListed = true;
		ReadStreamManifest(candidate.Link, candidate.Format, GetDefaultReferrer(candidate.PageUrl, candidate.Link), candidate.PageUrl, candidate.Text, readAddress: candidate.Text is null);
	}

	/// <summary>
	/// Works out what each player in the page streams. A player is covered when a listed stream, or a manifest found in the
	/// page's data, has its files or segments. A player that streams whole files in byte ranges without a manifest gets those
	/// files listed. When a player stays unrecognized, the manifests the page's data mentions are offered as the best match left.
	/// </summary>
	private void ResolvePlayers(List<ScanPlayer> players)
	{
		PruneRecentMediaPaths();

		foreach (StreamCandidate candidate in _streamCandidates)
		{
			if (!candidate.IsListed && candidate.Paths.Count > 0 && (candidate.Paths.Overlaps(_recentMediaPaths.Keys) || IsUsedByPlayer(players, candidate.Paths)))
			{
				ListCandidate(candidate);
			}
		}

		bool hasUnresolvedPlayer = false;

		foreach (ScanPlayer player in players)
		{
			if (!player.HasPlayed)
			{
				continue;
			}

			if (player.UsesDrm)
			{
				_pageUsesDrm = true;
				continue;
			}

			if (player.IsLive)
			{
				_pageIsLive = true;
				continue;
			}

			HashSet<string> paths = player.GetSourcePaths();
			if (paths.Count > 0 && IsCoveredByManifest(paths))
			{
				continue;
			}

			if (player.UsesWebm)
			{
				_pageUsesWebm = true;
				continue;
			}

			bool hasUsableFiles = false;
			if (player.TryGetFiles(out List<Uri> files, out Uri? audioFile, out bool hasVideo))
			{
				foreach (Uri file in files)
				{
					// Only one quality's resolution is known: the one the player shows.
					bool isShown = files.Count == 1;
					hasUsableFiles |= RequestPlayerFiles(file, audioFile, hasVideo, isShown ? player.Width : 0, isShown ? player.Height : 0, player.DurationSeconds, player.PageUrl);
				}
			}

			hasUnresolvedPlayer |= !hasUsableFiles;
		}

		_unresolvedScans = hasUnresolvedPlayer ? _unresolvedScans + 1 : 0;

		if (_unresolvedScans >= UnresolvedScansBeforeFallback && _pendingStreamReads == 0 && !HasListedStream())
		{
			ListFallbackCandidates();
		}

		UpdateListState();
	}

	private static bool IsUsedByPlayer(List<ScanPlayer> players, HashSet<string> paths)
	{
		foreach (ScanPlayer player in players)
		{
			if (paths.Overlaps(player.GetSourcePaths()))
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>
	/// Whether a listed stream other than a player's files, or a manifest from the page's data, has any of the paths.
	/// </summary>
	private bool IsCoveredByManifest(HashSet<string> paths)
	{
		foreach (CapturedMediaItem item in CapturedMedia)
		{
			if (item.StreamChoice is { } stream
				&& !string.Equals(stream.Format, MediaCaptureStreams.Files, StringComparison.Ordinal)
				&& (stream.VideoPaths.Overlaps(paths) || stream.AudioPaths.Overlaps(paths)))
			{
				return true;
			}
		}

		foreach (StreamCandidate candidate in _streamCandidates)
		{
			if (!candidate.HasFailed && candidate.Paths.Overlaps(paths))
			{
				return true;
			}
		}

		return false;
	}

	private bool HasListedStream()
	{
		foreach (CapturedMediaItem item in CapturedMedia)
		{
			if (item.StreamChoice is not null)
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>
	/// Offers the most recent manifests from the page's data when a player streams something none of them could be matched
	/// to, such as segments of a format the page describes only in its own data. A few at a time keeps a feed's many
	/// manifests from flooding the list.
	/// </summary>
	private void ListFallbackCandidates()
	{
		int listed = 0;

		for (int index = _streamCandidates.Count - 1; index >= 0 && listed < MaxFallbackCandidates / 2 && _fallbackCandidates < MaxFallbackCandidates; index--)
		{
			StreamCandidate candidate = _streamCandidates[index];
			if (!candidate.IsListed)
			{
				ListCandidate(candidate);
				listed++;
				_fallbackCandidates++;
			}
		}
	}

	/// <summary>
	/// Reads the files a player streams in byte ranges as one quality, once per pair of files.
	/// </summary>
	/// <returns>Whether the files are listed or being read, rather than refused.</returns>
	private bool RequestPlayerFiles(Uri file, Uri? audioFile, bool hasVideo, int width, int height, double durationSeconds, string pageUrl)
	{
		string key = string.Concat(MediaCaptureStreams.GetMediaPath(file), "|", audioFile is null ? string.Empty : MediaCaptureStreams.GetMediaPath(audioFile));
		if (_requestedPlayerFiles.Contains(key))
		{
			return !_failedPlayerFiles.Contains(key);
		}

		if (_released
			|| _requestedPlayerFiles.Count >= MaxPlayerFileReads
			|| MediaCaptureBlockList.IsBlocked(file)
			|| (audioFile is not null && MediaCaptureBlockList.IsBlocked(audioFile)))
		{
			return false;
		}

		_ = _requestedPlayerFiles.Add(key);
		_ = ReadPlayerFilesAsync(key, file, audioFile, hasVideo, width, height, durationSeconds, pageUrl, _pageGeneration);
		return true;
	}

	private async Task ReadPlayerFilesAsync(string key, Uri file, Uri? audioFile, bool hasVideo, int width, int height, double durationSeconds, string pageUrl, int generation)
	{
		_pendingStreamReads++;
		UpdateListState();

		try
		{
			if (CaptureWebView.CoreWebView2 is not { } coreWebView)
			{
				return;
			}

			// The files are requested the way the player requested them: same cookies, Referer and User-Agent.
			string referrer = GetDefaultReferrer(pageUrl, file);
			List<Cookie> cookies = ToNetworkCookies(await coreWebView.CookieManager.GetCookiesAsync(file.AbsoluteUri));
			if (audioFile is not null)
			{
				cookies.AddRange(ToNetworkCookies(await coreWebView.CookieManager.GetCookiesAsync(audioFile.AbsoluteUri)));
			}

			MediaStreamCatalog catalog = await _downloadManager.ReadCapturedFilesAsync(file, audioFile, hasVideo, width, height, durationSeconds, referrer, _userAgent, cookies, _closing.Token);

			if (generation == _pageGeneration && !_released)
			{
				AddStreamCatalog(catalog, pageUrl, referrer);
			}
		}
		catch (OperationCanceledException) when (_closing.IsCancellationRequested)
		{
			// The dialog closed.
		}
		catch (Exception ex) when (generation == _pageGeneration && !_released)
		{
			Logger.Write(ex);
			_ = _failedPlayerFiles.Add(key);
			_streamMessage = ex is InvalidOperationException ? ex.Message : $"The video file the page's player streams couldn't be read: {ex.Message}";
			SetStatus(_streamMessage);
		}
		catch (Exception ex)
		{
			// The page changed while the files were read.
			Logger.Write(ex);
		}
		finally
		{
			if (generation == _pageGeneration && !_released)
			{
				_pendingStreamReads--;
				UpdateListState();
			}
		}
	}

	/// <summary>
	/// Notes a media file or segment the page's scripts downloaded.
	/// </summary>
	private void NoteMediaPath(Uri link) => _recentMediaPaths[MediaCaptureStreams.GetMediaPath(link)] = _scanCount;

	/// <summary>
	/// Forgets media requests older than <see cref="RecentMediaScans"/> scans once there are many, so a long session's
	/// requests can't match manifests of videos that stopped long ago.
	/// </summary>
	private void PruneRecentMediaPaths()
	{
		if (_recentMediaPaths.Count <= MaxRecentMediaPaths)
		{
			return;
		}

		List<string> stalePaths = [];
		foreach (KeyValuePair<string, int> entry in _recentMediaPaths)
		{
			if (entry.Value < _scanCount - RecentMediaScans)
			{
				stalePaths.Add(entry.Key);
			}
		}

		foreach (string stalePath in stalePaths)
		{
			_ = _recentMediaPaths.Remove(stalePath);
		}

		if (_recentMediaPaths.Count > MaxRecentMediaPaths)
		{
			_recentMediaPaths.Clear();
		}
	}

	/// <summary>
	/// Reads the players the capture script traced in one document, with what each SourceBuffer's data came from.
	/// The page can change what the script returns, so every value is checked before use.
	/// </summary>
	private static Dictionary<string, ScanPlayer> ReadPlayers(JsonElement root, string pageUrl)
	{
		Dictionary<string, ScanPlayer> players = new(StringComparer.Ordinal);
		if (!root.TryGetProperty("players", out JsonElement entries) || entries.ValueKind is not JsonValueKind.Array)
		{
			return players;
		}

		foreach (JsonElement entry in entries.EnumerateArray())
		{
			if (entry.ValueKind is not JsonValueKind.Object || players.Count >= ScanPlayer.MaxPlayers)
			{
				continue;
			}

			string id = GetString(entry, "id");
			if (id.Length == 0)
			{
				continue;
			}

			ScanPlayer player = new(pageUrl);
			if (entry.TryGetProperty("buffers", out JsonElement buffers) && buffers.ValueKind is JsonValueKind.Array)
			{
				foreach (JsonElement buffer in buffers.EnumerateArray())
				{
					if (buffer.ValueKind is JsonValueKind.Object && player.Buffers.Count < ScanPlayer.MaxBuffers)
					{
						player.Buffers.Add(ReadBuffer(buffer));
					}
				}
			}

			_ = players.TryAdd(id, player);
		}

		return players;
	}

	private static ScanBuffer ReadBuffer(JsonElement entry)
	{
		ScanBuffer buffer = new(MediaCaptureFormats.GetMediaType(GetString(entry, "type")))
		{
			Bytes = GetInt64(entry, "bytes"),
			KnownBytes = GetInt64(entry, "known"),
			SegmentCount = (int)Math.Min(GetInt64(entry, "segments"), int.MaxValue)
		};

		if (entry.TryGetProperty("files", out JsonElement files) && files.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement file in files.EnumerateArray())
			{
				if (file.ValueKind is JsonValueKind.Object
					&& buffer.Files.Count < MaxPlayerFilesPerTrack * 2
					&& TryCreateWebUri(GetString(file, "u"), out Uri? fileLink))
				{
					buffer.Files.Add(new(fileLink, GetInt64(file, "b")));
				}
			}
		}

		if (entry.TryGetProperty("recent", out JsonElement recent) && recent.ValueKind is JsonValueKind.Array)
		{
			foreach (JsonElement segment in recent.EnumerateArray())
			{
				if (segment.ValueKind is JsonValueKind.String && buffer.Recent.Count < 8 && TryCreateWebUri(segment.GetString(), out Uri? segmentLink))
				{
					buffer.Recent.Add(segmentLink);
				}
			}
		}

		return buffer;
	}

	private static string GetTextKey(string text) =>
		string.Create(CultureInfo.InvariantCulture, $"text:{text.Length}:{text.GetHashCode(StringComparison.Ordinal)}");

	private void ResetCapture()
	{
		_pageGeneration++;
		_capturedByUrl.Clear();
		_mediaElementRequests.Clear();
		_redirectSources.Clear();
		_streamManifests.Clear();
		_coveredPlaylists.Clear();
		_streamCandidates.Clear();
		_candidateKeys.Clear();
		_recentMediaPaths.Clear();
		_requestedPlayerFiles.Clear();
		_failedPlayerFiles.Clear();
		_catalogSignatures.Clear();
		_streamMessage = null;
		_pageUsesMediaSource = false;
		_pageUsesDrm = false;
		_pageIsLive = false;
		_pageUsesWebm = false;
		_pendingStreamReads = 0;
		_unresolvedScans = 0;
		_fallbackCandidates = 0;
		CapturedMedia.Clear();
		UpdateListState();
	}

	private void UpdateListState()
	{
		int count = CapturedMedia.Count;
		DetectedHeaderTextBlock.Text = count == 0 ? "Detected media" : $"Detected media ({count})";
		EmptyListTextBlock.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
		EmptyListTextBlock.Text = _pendingStreamReads > 0
			? ReadingStreamHint
			: _streamMessage ?? GetPlayerHint();
	}

	/// <summary>
	/// Why nothing is listed for the page's player yet, or for good.
	/// </summary>
	private string GetPlayerHint()
	{
		if (_pageUsesDrm)
		{
			return MediaCaptureStreams.EncryptedMessage;
		}

		if (_pageIsLive)
		{
			return MediaCaptureStreams.LiveMessage;
		}

		if (_pageUsesWebm)
		{
			return WebmHint;
		}

		if (!_pageUsesMediaSource)
		{
			return EmptyListHint;
		}

		return _unresolvedScans >= UnresolvedScansBeforeFallback ? MediaSourceHint : ReadingPlayerHint;
	}

	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private async void AddMediaButton_Click(object sender, RoutedEventArgs e)
	{
		if (sender is not FrameworkElement { Tag: CapturedMediaItem item } || !item.CanAdd || CaptureWebView.CoreWebView2 is not { } coreWebView)
		{
			return;
		}

		item.IsAdding = true;

		try
		{
			string referrer = item.Referrer.Length > 0
				? item.Referrer
				: GetDefaultReferrer(item.PageUrl.Length > 0 ? item.PageUrl : coreWebView.Source, item.Link);
			string queuedName = item.StreamChoice is { } stream
				? await _downloadManager.QueueCapturedStreamAsync(
					stream,
					BuildFileName(item, coreWebView.DocumentTitle),
					referrer,
					_userAgent,
					await GetStreamCookiesAsync(coreWebView, stream))
				: await _downloadManager.QueueCapturedMediaAsync(
					item.Link,
					BuildFileName(item, coreWebView.DocumentTitle),
					referrer,
					_userAgent,
					ToNetworkCookies(await coreWebView.CookieManager.GetCookiesAsync(item.Url)));

			// The download manager sends what the browser sent for the video, as media hosts often refuse other requests.

			item.IsAdded = true;
			SetStatus($"Added '{queuedName}' to the download list.");
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
			SetStatus(ex.Message);
		}
		finally
		{
			item.IsAdding = false;
		}
	}

	[DynamicWindowsRuntimeCast(typeof(FrameworkElement))]
	private void CopyMediaLinkButton_Click(object sender, RoutedEventArgs e)
	{
		if (sender is FrameworkElement { Tag: CapturedMediaItem item })
		{
			ClipboardManagement.CopyText(item.Url);
			SetStatus("Copied the link to the clipboard.");
		}
	}

	/// <summary>
	/// Names a video after the page that plays it, which describes it far better than file names on media servers
	/// such as 720p.mp4. Downloads the page offered keep the name the browser chose for them.
	/// </summary>
	private static string BuildFileName(CapturedMediaItem item, string pageTitle)
	{
		if (item.IsWebsiteDownload && item.SuggestedFileName.Length > 0)
		{
			return item.SuggestedFileName;
		}

		string baseName = pageTitle.Trim();
		if (baseName.Length == 0)
		{
			baseName = Uri.UnescapeDataString(Path.GetFileNameWithoutExtension(item.Link.AbsolutePath)).Trim();
		}

		if (baseName.Length == 0)
		{
			baseName = "video";
		}
		else if (baseName.Length > MaxTitleLength)
		{
			int length = char.IsHighSurrogate(baseName[MaxTitleLength - 1]) ? MaxTitleLength - 1 : MaxTitleLength;
			baseName = baseName[..length].TrimEnd();
		}

		// The shorter side names the quality, so portrait videos read as 1080p rather than 1920p.
		string quality = item.Width > 0 && item.Height > 0
			? $" {Math.Min(item.Width, item.Height)}p"
			: item.QualityLabel.Length > 0 ? $" {item.QualityLabel}" : string.Empty;

		return $"{baseName}{quality}{item.FileExtension}";
	}

	/// <summary>
	/// The Referer a browser sends for the video under the default referrer policy (strict-origin-when-cross-origin):
	/// the full page address within the same origin, only the page's origin elsewhere and nothing from HTTPS to HTTP.
	/// </summary>
	private static string GetDefaultReferrer(string pageUrl, Uri link)
	{
		if (!TryCreateWebUri(pageUrl, out Uri? page)
			|| (page.Scheme == Uri.UriSchemeHttps && link.Scheme == Uri.UriSchemeHttp))
		{
			return string.Empty;
		}

		string pageOrigin = page.GetLeftPart(UriPartial.Authority);

		return string.Equals(pageOrigin, link.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase)
			? page.GetLeftPart(UriPartial.Query)
			: $"{pageOrigin}/";
	}

	/// <summary>
	/// A stream's manifest, playlists and segments can come from different hosts and paths, each with its own cookies.
	/// </summary>
	private static async Task<List<Cookie>> GetStreamCookiesAsync(CoreWebView2 coreWebView, MediaStreamChoice stream)
	{
		List<Cookie> cookies = [];
		HashSet<string> seenCookies = new(StringComparer.Ordinal);
		HashSet<string> seenLinks = new(StringComparer.Ordinal);

		foreach (Uri cookieLink in stream.CookieLinks)
		{
			if (!seenLinks.Add(cookieLink.GetLeftPart(UriPartial.Path)))
			{
				continue;
			}

			foreach (Cookie cookie in ToNetworkCookies(await coreWebView.CookieManager.GetCookiesAsync(cookieLink.AbsoluteUri)))
			{
				if (seenCookies.Add(string.Concat(cookie.Domain, "|", cookie.Path, "|", cookie.Name)))
				{
					cookies.Add(cookie);
				}
			}
		}

		return cookies;
	}

	private static List<Cookie> ToNetworkCookies(IReadOnlyList<CoreWebView2Cookie> browserCookies)
	{
		List<Cookie> cookies = new(browserCookies.Count);

		foreach (CoreWebView2Cookie browserCookie in browserCookies)
		{
			if (string.IsNullOrEmpty(browserCookie.Name) || string.IsNullOrEmpty(browserCookie.Domain))
			{
				continue;
			}

			try
			{
				Cookie cookie = new(browserCookie.Name, browserCookie.Value, string.IsNullOrEmpty(browserCookie.Path) ? "/" : browserCookie.Path, browserCookie.Domain)
				{
					Secure = browserCookie.IsSecure,
					HttpOnly = browserCookie.IsHttpOnly
				};

				if (!browserCookie.IsSession && browserCookie.Expires > 0)
				{
					cookie.Expires = DateTime.UnixEpoch.AddSeconds(browserCookie.Expires);
				}

				cookies.Add(cookie);
			}
			catch (Exception ex) when (ex is CookieException or ArgumentException)
			{
				// System.Net rejects some names and dates that browsers accept. The download goes ahead without that cookie.
			}
		}

		return cookies;
	}

	/// <summary>
	/// The size of the whole file. A partial response states it after the slash of Content-Range ("bytes 0-1023/52428800"),
	/// and a compressed response's Content-Length is the compressed size rather than the file's.
	/// </summary>
	private static long? GetTotalBytes(int statusCode, CoreWebView2HttpResponseHeaders headers)
	{
		if (statusCode == 206)
		{
			string contentRange = GetHeader(headers, "Content-Range");
			int separatorIndex = contentRange.LastIndexOf('/');

			return separatorIndex >= 0
				&& long.TryParse(contentRange.AsSpan(separatorIndex + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out long totalBytes)
				&& totalBytes > 0
					? totalBytes
					: null;
		}

		string contentEncoding = GetHeader(headers, "Content-Encoding");
		if (contentEncoding.Length > 0 && !string.Equals(contentEncoding, "identity", StringComparison.OrdinalIgnoreCase))
		{
			return null;
		}

		return long.TryParse(GetHeader(headers, "Content-Length"), NumberStyles.Integer, CultureInfo.InvariantCulture, out long contentLength) && contentLength > 0
			? contentLength
			: null;
	}

	private static string GetHeader(CoreWebView2HttpRequestHeaders headers, string name) => headers.Contains(name) ? headers.GetHeader(name) : string.Empty;

	private static string GetHeader(CoreWebView2HttpResponseHeaders headers, string name) => headers.Contains(name) ? headers.GetHeader(name) : string.Empty;

	private static string GetString(JsonElement element, string name) =>
		element.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.String
			? value.GetString() ?? string.Empty
			: string.Empty;

	private static long GetInt64(JsonElement element, string name) =>
		element.TryGetProperty(name, out JsonElement value)
		&& value.ValueKind is JsonValueKind.Number
		&& value.TryGetInt64(out long number)
		&& number > 0
			? number
			: 0;

	private static int GetInt32(JsonElement element, string name) =>
		element.TryGetProperty(name, out JsonElement value)
		&& value.ValueKind is JsonValueKind.Number
		&& value.TryGetInt32(out int number)
		&& number > 0
			? number
			: 0;

	private static double GetDouble(JsonElement element, string name) =>
		element.TryGetProperty(name, out JsonElement value)
		&& value.ValueKind is JsonValueKind.Number
		&& value.TryGetDouble(out double number)
		&& double.IsFinite(number)
		&& number > 0
			? number
			: 0;

	private static bool GetBoolean(JsonElement element, string name) =>
		element.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.True;

	private static bool IsBlockedLink(string link) => Uri.TryCreate(link, UriKind.Absolute, out Uri? uri) && MediaCaptureBlockList.IsBlocked(uri);

	private static bool IsWebUri(Uri uri) => uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp;

	private static bool TryCreateWebUri(string? value, [NotNullWhen(true)] out Uri? uri)
	{
		if (!string.IsNullOrEmpty(value)
			&& value.Length <= MaxUrlLength
			&& Uri.TryCreate(value, UriKind.Absolute, out Uri? candidate)
			&& IsWebUri(candidate))
		{
			uri = candidate;
			return true;
		}

		uri = null;
		return false;
	}

	private static string NormalizeUrl(Uri link) => link.GetLeftPart(UriPartial.Query);

	/// <summary>
	/// Compares the last two labels of the hosts. Public suffixes such as co.uk make that looser than a browser's site check,
	/// which only means some pop-ups on those domains open in place instead of being blocked.
	/// </summary>
	private static bool IsSameSite(Uri first, Uri second) =>
		string.Equals(GetSiteKey(first.IdnHost), GetSiteKey(second.IdnHost), StringComparison.OrdinalIgnoreCase);

	private static string GetSiteKey(string host)
	{
		int lastSeparatorIndex = host.LastIndexOf('.');
		if (lastSeparatorIndex <= 0)
		{
			return host;
		}

		int previousSeparatorIndex = host.LastIndexOf('.', lastSeparatorIndex - 1);
		return previousSeparatorIndex < 0 ? host : host[(previousSeparatorIndex + 1)..];
	}

	private void SetStatus(string message) => StatusTextBlock.Text = message;

	private void MediaCaptureDialog_Closed(ContentDialog sender, ContentDialogClosedEventArgs args) => ReleaseBrowser();

	private void ReleaseBrowser()
	{
		if (_released)
		{
			return;
		}

		_released = true;
		_scanTimer?.Stop();
		_frames.Clear();
		_closing.Cancel();

		_hostXamlRoot?.Changed -= HostXamlRoot_Changed;

		try
		{
			// Ends the page's browser processes right away, including a video that is still playing.
			CaptureWebView.Close();
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			ReleaseBrowser();
			_closing.Dispose();
		}

		base.Dispose(disposing);
	}

	/// <summary>
	/// A player in one document that builds its video with Media Source Extensions, as one scan found it.
	/// </summary>
	/// <param name="pageUrl">The page or frame the player runs in.</param>
	private sealed class ScanPlayer(string pageUrl)
	{
		internal const int MaxPlayers = 64;
		internal const int MaxBuffers = 8;

		private HashSet<string>? _sourcePaths;

		internal string PageUrl => pageUrl;

		internal List<ScanBuffer> Buffers { get; } = [];

		internal int Width { get; set; }

		internal int Height { get; set; }

		internal double DurationSeconds { get; set; }

		internal bool IsPlaying { get; set; }

		internal bool HasPlayed { get; set; }

		internal bool IsLive { get; set; }

		internal bool UsesDrm { get; set; }

		internal bool UsesWebm => Buffers.Exists(static buffer => buffer.MediaType.EndsWith("/webm", StringComparison.Ordinal));

		/// <summary>
		/// The paths of the files and recent segments the player's data came from.
		/// </summary>
		internal HashSet<string> GetSourcePaths()
		{
			if (_sourcePaths is null)
			{
				_sourcePaths = new(StringComparer.Ordinal);

				foreach (ScanBuffer buffer in Buffers)
				{
					foreach (PlayerFile file in buffer.Files)
					{
						_ = _sourcePaths.Add(MediaCaptureStreams.GetMediaPath(file.Link));
					}

					foreach (Uri segment in buffer.Recent)
					{
						_ = _sourcePaths.Add(MediaCaptureStreams.GetMediaPath(segment));
					}
				}
			}

			return _sourcePaths;
		}

		/// <summary>
		/// The files the player streams in byte ranges, when nearly all of its data came from them: its video files, one per
		/// quality it switched between with the largest share first, and its separate audio file.
		/// </summary>
		internal bool TryGetFiles(out List<Uri> files, out Uri? audioFile, out bool hasVideo)
		{
			files = [];
			audioFile = null;
			hasVideo = false;
			List<Uri>? videoFiles = null;
			List<Uri>? audioFiles = null;

			foreach (ScanBuffer buffer in Buffers)
			{
				// The files are joined like MP4 streams, which is what the data appended to an MP4 SourceBuffer is.
				if (!buffer.MediaType.EndsWith("/mp4", StringComparison.Ordinal) || buffer.GetTracedFiles() is not { Count: > 0 } traced)
				{
					return false;
				}

				// CA1508 is a false positive here: the analyzer assumes "videoFiles" and "audioFiles" always stay null
				// because it doesn't see that the property pattern above assigns the list to "traced".
#pragma warning disable CA1508
				if (videoFiles is null && buffer.MediaType.StartsWith("video/", StringComparison.Ordinal))
				{
					videoFiles = traced;
				}
				else if (audioFiles is null && buffer.MediaType.StartsWith("audio/", StringComparison.Ordinal))
				{
					audioFiles = traced;
				}
				else
				{
					return false;
				}
			}

			if (videoFiles is not null)
			{
				files = videoFiles;
				audioFile = audioFiles?[0];
				hasVideo = true;
				return true;
			}

			if (audioFiles is not null)
			{
				files = [audioFiles[0]];
				return true;
			}
#pragma warning restore CA1508

			return false;
		}
	}

	/// <summary>
	/// One SourceBuffer of a player: its media type and where the data appended to it came from.
	/// </summary>
	/// <param name="mediaType">The media type of the SourceBuffer, without its codecs.</param>
	private sealed class ScanBuffer(string mediaType)
	{
		internal string MediaType => mediaType;

		internal long Bytes { get; init; }

		/// <summary>
		/// The bytes whose request the capture script traced.
		/// </summary>
		internal long KnownBytes { get; init; }

		/// <summary>
		/// How many different addresses the data came from in whole responses, such as segments.
		/// </summary>
		internal int SegmentCount { get; init; }

		/// <summary>
		/// The files the data came from in byte ranges, largest share first.
		/// </summary>
		internal List<PlayerFile> Files { get; } = [];

		/// <summary>
		/// The latest addresses the data came from in whole responses.
		/// </summary>
		internal List<Uri> Recent { get; } = [];

		/// <summary>
		/// The files the data came from, when they carry nearly all of it: those streamed in byte ranges, or a single
		/// file the player fetched whole, as players of short videos do.
		/// </summary>
		internal List<Uri>? GetTracedFiles()
		{
			if (Bytes <= 0 || KnownBytes < Bytes * MinTracedShare)
			{
				return null;
			}

			long fileBytes = 0;
			foreach (PlayerFile file in Files)
			{
				fileBytes += file.Bytes;
			}

			if (Files.Count > 0 && fileBytes >= KnownBytes * MinTracedShare)
			{
				List<Uri> links = [];
				foreach (PlayerFile file in Files)
				{
					if (links.Count < MaxPlayerFilesPerTrack)
					{
						links.Add(file.Link);
					}
				}

				return links;
			}

			if (Files.Count == 0 && SegmentCount == 1 && Recent.Count == 1)
			{
				return [Recent[0]];
			}

			return null;
		}
	}

	private sealed class PlayerFile(Uri link, long bytes)
	{
		internal Uri Link => link;

		internal long Bytes => bytes;
	}

	/// <summary>
	/// A manifest embedded in the page's data, or a manifest link the data mentions, with the paths of the files and segments it lists.
	/// </summary>
	/// <param name="key">Identifies it among the manifests the page loaded and mentioned.</param>
	/// <param name="link">The manifest link, or the address of the data the manifest was embedded in.</param>
	/// <param name="format">"HLS" or "DASH".</param>
	/// <param name="text">The embedded manifest, or null for a link.</param>
	/// <param name="pageUrl">The page or frame whose data mentioned it.</param>
	/// <param name="paths">The paths of the files and segments it lists; none for a link, which is read only when offered.</param>
	private sealed class StreamCandidate(string key, Uri link, string format, string? text, string pageUrl, HashSet<string> paths)
	{
		internal string Key => key;

		internal Uri Link => link;

		internal string Format => format;

		internal string? Text => text;

		internal string PageUrl => pageUrl;

		internal HashSet<string> Paths => paths;

		internal bool IsListed { get; set; }

		internal bool HasFailed { get; set; }
	}
}

/// <summary>
/// A file that Media Capture saw a web page play, load or offer for download.
/// </summary>
internal sealed partial class CapturedMediaItem(string url, string pageUrl, bool isWebsiteDownload, int firstSeenScan) : ViewModelBase
{
	/// <summary>
	/// Longest quality label taken from a page, such as "1080p" or "HD". Longer values are page text rather than labels.
	/// </summary>
	private const int MaxQualityLabelLength = 24;

	/// <summary>
	/// Longer durations come from live streams or broken metadata, not from files.
	/// </summary>
	private const double MaxDurationSeconds = 360_000;

	internal string Url { get; } = url;

	internal Uri Link { get; } = new(url);

	/// <summary>
	/// The address of the page or frame that showed the file. It is sent as the Referer when the browser didn't report one.
	/// </summary>
	internal string PageUrl => pageUrl;

	internal bool IsWebsiteDownload => isWebsiteDownload;

	/// <summary>
	/// The page scan that found the item. Probing waits for a later scan, so a video element that is already playing
	/// the file reports its resolution first and no extra request is made.
	/// </summary>
	internal int FirstSeenScan => firstSeenScan;

	internal bool ProbeRequested { get; set; }

	/// <summary>
	/// The stream quality the entry stands for, or null for a file.
	/// </summary>
	internal MediaStreamChoice? StreamChoice { get; init; }

	/// <summary>
	/// A stream the page loaded as a single quality's playlist, without a master playlist read so far.
	/// </summary>
	internal bool IsStandaloneStream { get; init; }

	/// <summary>
	/// Whether the top-level document lists the file itself. Only those files are probed there, because the probe
	/// runs in that document's scripts, and a link found in another site's frame must not be handed to it.
	/// </summary>
	internal bool IsInPageDocument { get; set; }

	internal string Referrer { get; set; } = string.Empty;

	internal string MediaType
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	} = string.Empty;

	internal string SuggestedFileName
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	} = string.Empty;

	internal long? TotalBytes
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	}

	internal int Width
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	}

	internal int Height
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	}

	internal double DurationSeconds
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	}

	internal string QualityLabel
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(Summary));
			}
		}
	} = string.Empty;

	internal bool IsPlaying
	{
		get; set
		{
			if (SP(ref field, value))
			{
				OnPropertyChanged(nameof(StatusText));
			}
		}
	}

	internal bool IsAdding
	{
		get; set
		{
			if (SP(ref field, value))
			{
				NotifyAddStateChanged();
			}
		}
	}

	internal bool IsAdded
	{
		get; set
		{
			if (SP(ref field, value))
			{
				NotifyAddStateChanged();
			}
		}
	}

	internal bool CanAdd => !IsAdding && !IsAdded;

	internal string AddButtonText => IsAdded ? "Added" : IsAdding ? "Adding..." : "Add to downloads";

	internal string StatusText => IsAdded
		? "In the download list"
		: IsPlaying
			? "Playing now"
			: StreamChoice is { } stream
				? stream.Label
				: IsWebsiteDownload ? "Download offered by the page" : "Video in the page";

	internal string FileExtension => StreamChoice?.Extension ?? MediaCaptureFormats.GetFileExtension(SuggestedFileName, MediaType, Link, IsWebsiteDownload);

	/// <summary>
	/// Format, resolution, size and duration, as far as they are known. Stream sizes worked out from the bit rate are marked as estimates.
	/// </summary>
	internal string Summary
	{
		get
		{
			List<string> parts = [MediaCaptureFormats.GetFormatLabel(FileExtension)];

			if (Width > 0 && Height > 0)
			{
				parts.Add($"{Width} × {Height}");
			}
			else if (QualityLabel.Length > 0)
			{
				parts.Add(QualityLabel);
			}

			parts.Add(TotalBytes is long totalBytes
				? StreamChoice is { IsSizeEstimated: true } ? $"≈ {HomeVM.FormatDataSize(totalBytes)}" : HomeVM.FormatDataSize(totalBytes)
				: "Size unknown");

			if (DurationSeconds >= 1)
			{
				parts.Add(FormatDuration(DurationSeconds));
			}

			return string.Join(" • ", parts);
		}
	}

	internal void ApplyVideoDetails(int width, int height, double durationSeconds)
	{
		if (width > 0 && height > 0)
		{
			Width = width;
			Height = height;
		}

		if (durationSeconds is > 0 and <= MaxDurationSeconds)
		{
			DurationSeconds = durationSeconds;
		}
	}

	internal void ApplyQualityLabel(string label)
	{
		string trimmedLabel = label.Trim();
		if (QualityLabel.Length == 0 && trimmedLabel.Length is > 0 and <= MaxQualityLabelLength)
		{
			QualityLabel = trimmedLabel;
		}
	}

	internal void ApplyNetworkDetails(string mediaType, long? totalBytes, string referrer)
	{
		if (MediaType.Length == 0 && mediaType.Length > 0)
		{
			MediaType = mediaType;
		}

		if (totalBytes is > 0)
		{
			TotalBytes = totalBytes;
		}

		if (Referrer.Length == 0 && referrer.Length > 0)
		{
			Referrer = referrer;
		}
	}

	internal void ApplyDownloadDetails(string suggestedFileName, string mediaType, long? totalBytes)
	{
		if (suggestedFileName.Length > 0)
		{
			SuggestedFileName = suggestedFileName;
		}

		ApplyNetworkDetails(mediaType, totalBytes, string.Empty);
	}

	private void NotifyAddStateChanged()
	{
		OnPropertyChanged(nameof(CanAdd));
		OnPropertyChanged(nameof(AddButtonText));
		OnPropertyChanged(nameof(StatusText));
	}

	private static string FormatDuration(double seconds)
	{
		long totalSeconds = (long)Math.Round(seconds);
		long hours = totalSeconds / 3600;
		long minutes = totalSeconds % 3600 / 60;
		long remainingSeconds = totalSeconds % 60;

		return hours > 0
			? string.Create(CultureInfo.InvariantCulture, $"{hours}:{minutes:00}:{remainingSeconds:00}")
			: string.Create(CultureInfo.InvariantCulture, $"{minutes}:{remainingSeconds:00}");
	}
}
