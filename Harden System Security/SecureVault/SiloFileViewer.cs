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
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using HardenSystemSecurity.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Data.Pdf;
using Windows.Foundation;
using Windows.Graphics;
using Windows.Media.Core;
using Windows.Media.Playback;
using Windows.Storage.Streams;
using Windows.System;
using WinRT;

namespace HardenSystemSecurity.Pages.Extras;

/// <summary>
/// Shows a file of the opened silo inside the app: images, audio and video, text and PDF documents, and any other file as text on request.
/// Every viewer reads the file through a stream that decrypts it from the silo in memory while it is read,
/// so no decrypted copy of the file is ever written to the disk.
/// </summary>
internal static partial class SiloFileViewer
{
	// The whole text is loaded into the RichEditBox, which becomes slow with very large documents.
	private const long MaxTextFileBytes = 10L * 1024L * 1024L;

	// The RichEditBox draws nothing when a line is wider than its scroll area can hold.
	// Text with a line longer than this is wrapped instead.
	private const int MaxUnwrappedLineLength = 4096;

	// UTF-8 that throws on bytes that aren't valid UTF-8, so a file that isn't UTF-8 text can be read in another way.
	private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

	// ERROR_WRONG_PASSWORD, which PdfDocument reports when the password of a protected document is missing or wrong.
	private const int WrongPasswordHResult = unchecked((int)0x8007052B);

	// The owner of a window, which stays below it.
	private const int GWLP_HWNDPARENT = -8;

	// Keeps the window out of screenshots and screen recordings, like the main window when Screen Shield is on.
	private const uint WDA_EXCLUDEFROMCAPTURE = 0x11;

	// The audio and video formats that Windows plays, with the MIME type that Media Foundation uses to pick the parser of the stream.
	internal static readonly Dictionary<string, string> MediaContentTypes = new(StringComparer.OrdinalIgnoreCase)
	{
		[".mp4"] = "video/mp4",
		[".m4v"] = "video/mp4",
		[".mov"] = "video/mp4",
		[".3gp"] = "video/3gpp",
		[".3g2"] = "video/3gpp2",
		[".mkv"] = "video/x-matroska",
		[".webm"] = "video/webm",
		[".avi"] = "video/avi",
		[".wmv"] = "video/x-ms-wmv",
		[".mp3"] = "audio/mpeg",
		[".m4a"] = "audio/mp4",
		[".aac"] = "audio/aac",
		[".wav"] = "audio/wav",
		[".wma"] = "audio/x-ms-wma",
		[".flac"] = "audio/flac"
	};

	// Files that are shown as plain text.
	private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
	{
		".txt", ".log", ".md", ".json", ".jsonc", ".csv", ".tsv", ".xml", ".xaml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config",
		".reg", ".inf", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".sh", ".py", ".cs", ".csproj", ".props", ".targets", ".sln", ".slnx", ".js", ".ts",
		".html", ".htm", ".css", ".sql", ".c", ".cpp", ".h", ".hpp", ".rs", ".go", ".java", ".srt", ".vtt", ".pem", ".gitignore", ".editorconfig"
	};

	// The subtitle formats that Windows reads, which a video picks up from its own folder in the silo.
	private static readonly HashSet<string> SubtitleExtensions = new(StringComparer.OrdinalIgnoreCase)
	{
		".srt", ".vtt", ".ttml", ".dfxp", ".ssa", ".ass"
	};

	// The open viewer, so it can be closed when its silo is locked. It is modal, so only one can be open at a time.
	private static Window? OpenWindow;

	private enum ViewerKind
	{
		None,
		Image,
		Svg,
		Media,
		Text,
		RichText,
		Pdf
	}

	private static ViewerKind GetKind(string extension) =>
		SecureVaultSilosVM.DecodableImageExtensions.Contains(extension) ? ViewerKind.Image
		: MediaContentTypes.ContainsKey(extension) ? ViewerKind.Media
		: TextExtensions.Contains(extension) ? ViewerKind.Text
		: string.Equals(extension, ".svg", StringComparison.OrdinalIgnoreCase) ? ViewerKind.Svg
		: string.Equals(extension, ".rtf", StringComparison.OrdinalIgnoreCase) ? ViewerKind.RichText
		: string.Equals(extension, ".pdf", StringComparison.OrdinalIgnoreCase) ? ViewerKind.Pdf
		: ViewerKind.None;

	/// <summary>
	/// Whether the app has a viewer for the file. Text files are limited in size because they are loaded as a whole.
	/// </summary>
	internal static bool CanOpen(SiloCatalogEntry entry) => !entry.IsFolder && GetKind(Path.GetExtension(entry.Name)) switch
	{
		ViewerKind.None => false,
		ViewerKind.Text or ViewerKind.RichText => entry.Length <= MaxTextFileBytes,
		_ => true
	};

	/// <summary>
	/// Whether the file can be shown as text instead: a file of a type that has no viewer in the app, small enough to be loaded as a whole.
	/// </summary>
	internal static bool CanOpenAsText(SiloCatalogEntry entry) =>
		!entry.IsFolder && entry.Length <= MaxTextFileBytes && GetKind(Path.GetExtension(entry.Name)) == ViewerKind.None;

	/// <summary>
	/// Closes the viewer, for example because the silo of the displayed file is being locked.
	/// </summary>
	internal static void Close() => OpenWindow?.Close();

	/// <summary>
	/// Shows the file in a modal window and returns once the window is closed. The buttons in its title bar show the previous
	/// and the next file of <paramref name="folder"/> that the app can display, which the Left and Right keys do as well, and switch
	/// the window to full screen and back, which F11 does as well. <paramref name="asText"/> shows the file as text. A file that can't be displayed shows why in the window.
	/// </summary>
	[DynamicWindowsRuntimeCast(typeof(MediaPlayerElement))]
	[DynamicWindowsRuntimeCast(typeof(TextBox))]
	[DynamicWindowsRuntimeCast(typeof(RichEditBox))]
	[DynamicWindowsRuntimeCast(typeof(PasswordBox))]
	[DynamicWindowsRuntimeCast(typeof(UIElement))]
	internal static async Task ShowAsync(SiloContainer container, SiloCatalogEntry entry, List<SiloCatalogEntry> folder, bool asText)
	{
		Close();

		Window window = new()
		{
			Title = entry.Name,
			SystemBackdrop = new MicaBackdrop(),
			ExtendsContentIntoTitleBar = true
		};
		window.AppWindow.SetIcon(@"Assets\AppIcon.ico");
		window.AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;

		Button previousButton = CreateTitleBarButton("\uE76B", "Previous file");
		Button nextButton = CreateTitleBarButton("\uE76C", "Next file");
		Button fullScreenButton = CreateTitleBarButton("\uE740", "Full screen (F11)");

		// The buttons are in the right header, which the TitleBar keeps clickable instead of dragging the window with it.
		// A header or content makes the TitleBar as tall as the caption buttons of the tall title bar.
		TitleBar titleBar = new()
		{
			Title = entry.Name,
			IconSource = new ImageIconSource { ImageSource = new BitmapImage(new Uri("ms-appx:///Assets/StoreLogo.png")) },
			RightHeader = new StackPanel
			{
				Orientation = Orientation.Horizontal,
				Spacing = 4D,
				Margin = new Thickness(0D, 0D, 8D, 0D),
				Children = { previousButton, nextButton, fullScreenButton }
			}
		};

		// The viewer of the displayed file fills the window below the title bar.
		Border host = new();
		Grid.SetRow(host, 1);
		Grid root = new()
		{
			RowDefinitions = { new RowDefinition { Height = GridLength.Auto }, new RowDefinition() },
			Children = { titleBar, host }
		};

		// The window follows the theme and the layout direction of the app.
		if (MainWindow.RootGridPub is Grid mainRoot)
		{
			root.RequestedTheme = mainRoot.ActualTheme;
			root.FlowDirection = mainRoot.FlowDirection;
			window.AppWindow.TitleBar.PreferredTheme = mainRoot.ActualTheme == ElementTheme.Dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
		}
		window.Content = root;
		window.SetTitleBar(titleBar);

		// The window belongs to the main window, so it stays above it, and the main window is disabled while it is open.
		IntPtr hWnd = Win32Interop.GetWindowFromWindowId(window.AppWindow.Id);
		_ = NativeMethods.SetWindowLongPtrW(hWnd, GWLP_HWNDPARENT, Atlas.hWnd);
		if (Atlas.Settings.ScreenShield)
			_ = NativeMethods.SetWindowDisplayAffinity(hWnd, WDA_EXCLUDEFROMCAPTURE);

		OverlappedPresenter presenter = OverlappedPresenter.CreateForDialog();
		presenter.IsResizable = true;
		presenter.IsMaximizable = true;
		window.AppWindow.SetPresenter(presenter);

		// The window opens over the middle of the main window and covers most of it.
		if (App.MainWindow?.AppWindow is AppWindow owner)
		{
			int width = owner.Size.Width * 9 / 10;
			int height = owner.Size.Height * 9 / 10;
			window.AppWindow.MoveAndResize(new RectInt32(owner.Position.X + ((owner.Size.Width - width) / 2), owner.Position.Y + ((owner.Size.Height - height) / 2), width, height));
		}

		// Full screen has no title bar, so F11 and Esc bring the window back with the presenter it had before.
		void ToggleFullScreen()
		{
			bool enter = window.AppWindow.Presenter.Kind != AppWindowPresenterKind.FullScreen;
			if (enter)
				window.AppWindow.SetPresenter(AppWindowPresenterKind.FullScreen);
			else
				window.AppWindow.SetPresenter(presenter);
			titleBar.Visibility = enter ? Visibility.Collapsed : Visibility.Visible;
		}
		fullScreenButton.Click += (sender, args) => ToggleFullScreen();

		KeyboardAccelerator fullScreenKey = new() { Key = VirtualKey.F11 };
		fullScreenKey.Invoked += (sender, args) =>
		{
			args.Handled = true;
			ToggleFullScreen();
		};
		KeyboardAccelerator exitFullScreenKey = new() { Key = VirtualKey.Escape };
		exitFullScreenKey.Invoked += (sender, args) =>
		{
			args.Handled = window.AppWindow.Presenter.Kind == AppWindowPresenterKind.FullScreen;
			if (args.Handled)
				ToggleFullScreen();
		};
		root.KeyboardAccelerators.Add(fullScreenKey);
		root.KeyboardAccelerators.Add(exitFullScreenKey);

		// Everything that decrypts the displayed file. It is released when another file is shown and when the window closes.
		List<IDisposable> resources = [];
		MediaPlayerElement? player = null;
		bool isLoading = false;
		bool isClosed = false;
		void Release()
		{
			// The player is stopped and detached before the decrypting streams are disposed. Detaching closes the MediaPlayer that
			// the element created, right away instead of whenever the garbage collector collects the element.
			if (player is not null)
			{
				player.Source = null;
				player.SetMediaPlayer(null);
				player = null;
			}
			for (int i = resources.Count - 1; i >= 0; i--)
				resources[i].Dispose();
			resources.Clear();
		}

		async void Show(SiloCatalogEntry file, bool showAsText)
		{
			isLoading = true;
			window.Title = file.Name;
			titleBar.Title = file.Name;
			host.Child = new ProgressRing { IsActive = true, Width = 48D, Height = 48D };
			Release();
			KeepScreenOn(false);
			try
			{
				UIElement viewer = await CreateViewerAsync(host, container, file, showAsText, resources);
				player = viewer as MediaPlayerElement;
				if (!isClosed)
				{
					host.Child = viewer;

					// Playback is started once the player is in the window, because AutoPlay didn't start it.
					player?.MediaPlayer.Play();
				}
			}
			catch (Exception ex)
			{
				// A file that can't be displayed shows why, and the buttons still move on from it.
				if (!isClosed)
					host.Child = CreateMessage(ex.Message);
			}
			finally
			{
				isLoading = false;

				// The window can be closed while the file loads. What the load created after the window closed is released here.
				// The screen state is left alone, because it belongs to the thread and another viewer may be playing by now.
				if (isClosed)
					Release();
			}
		}

		// The next file in the direction of the button that the app can display. After the last file it continues from the first one.
		int index = folder.IndexOf(entry);
		void Move(int direction)
		{
			for (int offset = 1; offset < folder.Count && !isLoading; offset++)
			{
				int candidate = (((index + (direction * offset)) % folder.Count) + folder.Count) % folder.Count;
				if (candidate != index && CanOpen(folder[candidate]))
				{
					index = candidate;
					Show(folder[candidate], showAsText: false);
					return;
				}
			}
		}
		previousButton.Click += (sender, args) => Move(-1);
		nextButton.Click += (sender, args) => Move(1);
		previousButton.IsEnabled = nextButton.IsEnabled = folder.Exists(other => !ReferenceEquals(other, entry) && CanOpen(other));

		// Left and Right show the previous and the next file too, unless the element that has the focus uses them itself: the text of a text
		// file, the page number and the password box of a PDF, and the player of a video, whose seek bar, buttons and menus do. The keys that
		// the element handles don't reach the window at all, and this check covers the ones that it lets through, such as Left at the start of
		// a text. An element that has the focus outside of the window content is in a menu or a flyout, such as the menus of the player.
		bool IsArrowKeyTaken()
		{
			object? focused = FocusManager.GetFocusedElement(root.XamlRoot);
			for (DependencyObject? element = focused as UIElement; element is not null; element = VisualTreeHelper.GetParent(element))
			{
				if (element is TextBox or RichEditBox or PasswordBox or MediaPlayerElement)
					return true;
				if (ReferenceEquals(element, root))
					return false;
			}
			return focused is not null;
		}

		KeyboardAccelerator previousKey = new() { Key = VirtualKey.Left };
		previousKey.Invoked += (sender, args) =>
		{
			args.Handled = !IsArrowKeyTaken();
			if (args.Handled)
				Move(-1);
		};
		KeyboardAccelerator nextKey = new() { Key = VirtualKey.Right };
		nextKey.Invoked += (sender, args) =>
		{
			args.Handled = !IsArrowKeyTaken();
			if (args.Handled)
				Move(1);
		};
		root.KeyboardAccelerators.Add(previousKey);
		root.KeyboardAccelerators.Add(nextKey);

		TaskCompletionSource closed = new();
		window.Closed += (sender, args) =>
		{
			isClosed = true;
			if (ReferenceEquals(OpenWindow, window))
				OpenWindow = null;
			host.Child = null;
			Release();
			KeepScreenOn(false);

			// The main window is enabled again, also when the window is closed in full screen, and gets the focus back.
			_ = NativeMethods.EnableWindow(Atlas.hWnd, true);
			App.MainWindow?.Activate();
			_ = closed.TrySetResult();
		};

		// The window disables the main window itself instead of using OverlappedPresenter.IsModal, because putting the modal presenter
		// back after full screen didn't disable the main window again. This way it stays disabled whatever the presenter is.
		OpenWindow = window;
		window.AppWindow.Show();
		_ = NativeMethods.EnableWindow(Atlas.hWnd, false);
		Show(entry, asText);
		await closed.Task;
	}

	[DynamicWindowsRuntimeCast(typeof(Style))]
	private static Button CreateTitleBarButton(string glyph, string toolTip)
	{
		Button button = new()
		{
			Width = 40D,
			Height = 40D,
			Padding = new Thickness(0D),
			Style = (Style)Application.Current.Resources["SubtleButtonStyle"],
			Content = new FontIcon { Glyph = glyph, FontSize = 16D }
		};
		ToolTipService.SetToolTip(button, toolTip);
		Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, toolTip);
		return button;
	}

	private static TextBlock CreateMessage(string text) => new()
	{
		Text = text,
		TextWrapping = TextWrapping.Wrap,
		HorizontalAlignment = HorizontalAlignment.Center,
		VerticalAlignment = VerticalAlignment.Center,
		Margin = new Thickness(24D)
	};

	/// <summary>
	/// Creates the viewer of a file. The streams and the media it reads from are added to <paramref name="resources"/>,
	/// so they are disposed once the file is no longer shown.
	/// </summary>
	private static async Task<UIElement> CreateViewerAsync(Border host, SiloContainer container, SiloCatalogEntry entry, bool asText, List<IDisposable> resources)
	{
		ViewerKind kind = asText ? ViewerKind.Text : GetKind(Path.GetExtension(entry.Name));
		SiloEntryStream stream = new(container, entry);
		resources.Add(stream);
		IRandomAccessStream source = stream.AsRandomAccessStream();
		resources.Add(source);

		return kind switch
		{
			ViewerKind.Image or ViewerKind.Svg => await CreateImageViewerAsync(source, kind == ViewerKind.Svg),
			ViewerKind.Text or ViewerKind.RichText => await CreateTextViewerAsync(stream, kind == ViewerKind.RichText),
			ViewerKind.Pdf => await CreatePdfViewerAsync(source),
			ViewerKind.Media => await CreateMediaPlayerAsync(host, container, entry, source, resources),
			_ => throw new NotSupportedException("The app has no viewer for this type of file.")
		};
	}

	/// <summary>
	/// Keeps the screen and the system awake, or lets them go idle again. The state belongs to the calling thread, which is always the UI thread here.
	/// </summary>
	private static void KeepScreenOn(bool keepOn) => _ = NativeMethods.SetThreadExecutionState(keepOn
		? NativeMethods.ES_CONTINUOUS | NativeMethods.ES_DISPLAY_REQUIRED | NativeMethods.ES_SYSTEM_REQUIRED
		: NativeMethods.ES_CONTINUOUS);

	/// <summary>
	/// A scrollable view that zooms with a pinch, and with the mouse wheel around the pointer. When zoomed in, the content can be
	/// dragged around with the left mouse button. An image fits the view, while a document page fits its width, keeps the wheel
	/// for scrolling and zooms with Ctrl + wheel instead. The view doesn't zoom out below the size that fits it.
	/// </summary>
	private static ScrollViewer CreateZoomViewer(Image content, bool isPage)
	{
		content.Stretch = Stretch.Uniform;
		content.HorizontalAlignment = HorizontalAlignment.Center;
		content.VerticalAlignment = isPage ? VerticalAlignment.Top : VerticalAlignment.Center;

		// The content is at least as large as the view, so the wheel and the mouse are caught anywhere in it, also around a small image.
		Grid surface = new()
		{
			Background = new SolidColorBrush(Colors.Transparent),
			Children = { content }
		};

		ScrollViewer viewer = new()
		{
			ZoomMode = ZoomMode.Enabled,
			MinZoomFactor = 1F,
			HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
			VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
			Content = surface
		};

		// The content follows the size of the window.
		viewer.SizeChanged += (sender, args) =>
		{
			surface.Width = args.NewSize.Width;
			if (isPage)
				surface.MinHeight = args.NewSize.Height;
			else
				surface.Height = args.NewSize.Height;
		};

		// The wheel is handled on the content, before the ScrollViewer would scroll with it. The point under the pointer stays in place.
		surface.PointerWheelChanged += (sender, args) =>
		{
			PointerPoint pointer = args.GetCurrentPoint(viewer);
			if (pointer.Properties.IsHorizontalMouseWheel || (isPage && (args.KeyModifiers & VirtualKeyModifiers.Control) == 0))
				return;

			float zoom = Math.Clamp(viewer.ZoomFactor * MathF.Pow(1.25F, pointer.Properties.MouseWheelDelta / 120F), viewer.MinZoomFactor, viewer.MaxZoomFactor);
			Point position = args.GetCurrentPoint(surface).Position;
			_ = viewer.ChangeView((position.X * zoom) - pointer.Position.X, (position.Y * zoom) - pointer.Position.Y, zoom, disableAnimation: true);
			args.Handled = true;
		};

		// Dragging with the left mouse button moves the content with the pointer. Touch and pen already pan the ScrollViewer by themselves.
		Point? dragStart = null;
		double startHorizontalOffset = 0D;
		double startVerticalOffset = 0D;
		surface.PointerPressed += (sender, args) =>
		{
			PointerPoint pointer = args.GetCurrentPoint(viewer);
			if (args.Pointer.PointerDeviceType != PointerDeviceType.Mouse || !pointer.Properties.IsLeftButtonPressed || !surface.CapturePointer(args.Pointer))
				return;
			dragStart = pointer.Position;
			startHorizontalOffset = viewer.HorizontalOffset;
			startVerticalOffset = viewer.VerticalOffset;
			args.Handled = true;
		};
		surface.PointerMoved += (sender, args) =>
		{
			if (dragStart is not Point start)
				return;
			Point position = args.GetCurrentPoint(viewer).Position;
			_ = viewer.ChangeView(startHorizontalOffset + start.X - position.X, startVerticalOffset + start.Y - position.Y, null, disableAnimation: true);
		};
		surface.PointerReleased += (sender, args) => surface.ReleasePointerCapture(args.Pointer);
		surface.PointerCaptureLost += (sender, args) => dragStart = null;
		return viewer;
	}

	private static async Task<ScrollViewer> CreateImageViewerAsync(IRandomAccessStream source, bool isSvg)
	{
		// The image is shrunk to fit the window.
		Image image = new();
		if (isSvg)
		{
			SvgImageSource svg = new();
			if (await svg.SetSourceAsync(source) != SvgImageSourceLoadStatus.Success)
				throw new InvalidDataException("The SVG image could not be loaded.");
			image.Source = svg;
		}
		else
		{
			BitmapImage bitmap = new();
			await bitmap.SetSourceAsync(source);

			// An image that already fits is shown at its own size instead of being enlarged.
			image.MaxWidth = bitmap.PixelWidth;
			image.MaxHeight = bitmap.PixelHeight;
			image.Source = bitmap;
		}

		return CreateZoomViewer(image, isPage: false);
	}

	/// <summary>
	/// A player with every optional button of the built-in controls. The window starts playback once the player is shown.
	/// </summary>
	private static async Task<MediaPlayerElement> CreateMediaPlayerAsync(Border host, SiloContainer container, SiloCatalogEntry entry, IRandomAccessStream source, List<IDisposable> resources)
	{
		MediaSource media = MediaSource.CreateFromStream(source, MediaContentTypes[Path.GetExtension(entry.Name)]);
		resources.Add(media);
		AddSubtitles(container, entry, media, resources);

		// Opening reads the format and the tracks, so a file that Windows can't play is reported before it is shown.
		await media.OpenAsync();
		MediaPlayerElement player = new()
		{
			AreTransportControlsEnabled = true,
			TransportControls = new MediaTransportControls
			{
				IsSkipBackwardButtonVisible = true,
				IsSkipBackwardEnabled = true,
				IsSkipForwardButtonVisible = true,
				IsSkipForwardEnabled = true,
				IsFastRewindButtonVisible = true,
				IsFastRewindEnabled = true,
				IsFastForwardButtonVisible = true,
				IsFastForwardEnabled = true,
				IsPlaybackRateButtonVisible = true,
				IsPlaybackRateEnabled = true,
				IsRepeatButtonVisible = true,
				IsRepeatEnabled = true,
				IsStopButtonVisible = true,
				IsStopEnabled = true
			},
			Source = media
		};

		// A stream that fails while it plays, for example because of a missing codec, shows the error in place of the player.
		// A player that is no longer shown is ignored.
		player.MediaPlayer.MediaFailed += (sender, args) => _ = Atlas.AppDispatcher.TryEnqueue(() =>
		{
			if (ReferenceEquals(host.Child, player))
			{
				KeepScreenOn(false);
				host.Child = CreateMessage(string.Concat("The file could not be played. ", args.ErrorMessage));
			}
		});

		// Watching doesn't count as user activity, so the screen is kept on while a video plays. A paused video
		// lets the screen turn off and lock as usual, and a player that is no longer shown is ignored.
		player.MediaPlayer.PlaybackSession.PlaybackStateChanged += (session, args) =>
		{
			bool isPlayingVideo = session.PlaybackState == MediaPlaybackState.Playing && session.NaturalVideoHeight > 0U;
			_ = Atlas.AppDispatcher.TryEnqueue(() =>
			{
				if (ReferenceEquals(host.Child, player))
					KeepScreenOn(isPlayingVideo);
			});
		};
		return player;
	}

	/// <summary>
	/// Offers the subtitle files that sit next to a video and start with its name, such as "Movie.srt" or "Movie.en.vtt" for "Movie.mkv",
	/// in the captions menu of the player. They are decrypted on demand like the video, through streams that are added to <paramref name="resources"/>.
	/// </summary>
	private static void AddSubtitles(SiloContainer container, SiloCatalogEntry video, MediaSource media, List<IDisposable> resources)
	{
		string prefix = string.Concat(Path.GetFileNameWithoutExtension(video.Name), ".");
		foreach (SiloCatalogEntry subtitle in container.GetChildren(SiloContainer.GetParentPath(video.Path)))
		{
			if (subtitle.IsFolder || !subtitle.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !SubtitleExtensions.Contains(Path.GetExtension(subtitle.Name)))
				continue;

			SiloEntryStream stream = new(container, subtitle);
			resources.Add(stream);
			IRandomAccessStream subtitleSource = stream.AsRandomAccessStream();
			resources.Add(subtitleSource);
			TimedTextSource subtitles = TimedTextSource.CreateFromStream(subtitleSource);
			string label = subtitle.Name;

			// The captions menu lists the track by the name of its file. A file that Windows can't read is left out of the menu.
			subtitles.Resolved += (sender, args) =>
			{
				if (args.Error is not null)
				{
					Logger.Write(string.Concat("The subtitles in \"", label, "\" could not be read."));
					return;
				}
				foreach (TimedMetadataTrack track in args.Tracks)
					track.Label = label;
			};
			media.ExternalTimedTextSources.Add(subtitles);
		}
	}

	private static async Task<RichEditBox> CreateTextViewerAsync(SiloEntryStream stream, bool isRtf)
	{
		// The encoding comes from the byte order mark, and UTF-8 is used when there is none. Zero bytes are shown as replacement
		// characters, so they don't end the text early.
		// A file that isn't valid UTF-8, such as a binary file shown as text, is read as Latin-1 instead, one character for each byte. As UTF-8,
		// its bytes would turn into characters of many scripts that the RichEditBox lays out very slowly with fallback fonts and right-to-left
		// runs, while Latin-1 stays in the font of the viewer. Its control characters, other than tabs and line breaks, are shown as dots.
		string text;
		try
		{
			using StreamReader reader = new(stream, StrictUtf8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
			text = (await reader.ReadToEndAsync()).Replace('\0', '\uFFFD');
		}
		catch (DecoderFallbackException)
		{
			stream.Position = 0L;
			using StreamReader reader = new(stream, Encoding.Latin1, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
			string bytes = await reader.ReadToEndAsync();
			text = string.Create(bytes.Length, bytes, static (characters, source) =>
			{
				for (int i = 0; i < source.Length; i++)
					characters[i] = char.IsControl(source[i]) && source[i] is not ('\t' or '\r' or '\n') ? '.' : source[i];
			});
		}

		RichEditBox editor = new()
		{
			IsSpellCheckEnabled = false,
			TextWrapping = isRtf || HasLongLine(text) ? TextWrapping.Wrap : TextWrapping.NoWrap
		};

		// Plain text such as code, JSON and CSV keeps its columns in a monospace font and scrolls sideways instead of wrapping,
		// unless one of its lines is too long to be drawn that way.
		if (!isRtf)
			editor.FontFamily = new FontFamily("Cascadia Mono, Consolas");
		ScrollViewer.SetHorizontalScrollBarVisibility(editor, ScrollBarVisibility.Auto);

		editor.Document.SetText(isRtf ? TextSetOptions.FormatRtf : TextSetOptions.None, text);

		// Read-only is set after the text, because SetText throws on a read-only RichEditBox.
		editor.IsReadOnly = true;
		return editor;
	}

	/// <summary>
	/// Whether the text has a line longer than <see cref="MaxUnwrappedLineLength"/>. Only carriage returns and line feeds count as
	/// line breaks, so a line is never measured shorter than the RichEditBox draws it.
	/// </summary>
	private static bool HasLongLine(string text)
	{
		ReadOnlySpan<char> rest = text;
		while (rest.Length > MaxUnwrappedLineLength)
		{
			int lineLength = rest.IndexOfAny('\r', '\n');
			if (lineLength < 0 || lineLength > MaxUnwrappedLineLength)
				return true;
			rest = rest[(lineLength + 1)..];
		}
		return false;
	}

	private static async Task<UIElement> CreatePdfViewerAsync(IRandomAccessStream source)
	{
		try
		{
			return await CreatePdfPagesViewerAsync(await PdfDocument.LoadFromStreamAsync(source));
		}
		catch (Exception ex) when (ex.HResult == WrongPasswordHResult)
		{
			// A protected PDF asks for its password inside the viewer, and its pages take the place of the password box once it is right.
			PasswordBox passwordBox = new()
			{
				Header = "This PDF is protected with a password",
				Width = 360D
			};
			Button openButton = new() { Content = "Open" };
			StackPanel prompt = new()
			{
				Spacing = 12D,
				HorizontalAlignment = HorizontalAlignment.Center,
				VerticalAlignment = VerticalAlignment.Center
			};
			prompt.Children.Add(passwordBox);
			prompt.Children.Add(openButton);
			Border host = new() { Child = prompt };

			async void Open()
			{
				openButton.IsEnabled = false;
				try
				{
					source.Seek(0UL);
					host.Child = await CreatePdfPagesViewerAsync(await PdfDocument.LoadFromStreamAsync(source, passwordBox.Password));
				}
				catch (Exception openError)
				{
					passwordBox.Description = openError.HResult == WrongPasswordHResult ? "The password is incorrect." : openError.Message;
				}
				finally
				{
					openButton.IsEnabled = true;
				}
			}

			openButton.Click += (sender, args) => Open();
			passwordBox.KeyDown += (sender, args) =>
			{
				if (args.Key == VirtualKey.Enter)
				{
					args.Handled = true;
					Open();
				}
			};
			return host;
		}
	}

	/// <summary>
	/// Shows one page at a time between two buttons that step through the pages, and keep stepping while they are held down until
	/// the first or the last page. The page number turns into a box when it is clicked, and the page typed into it is shown on Enter
	/// or when the box loses the focus. Only the displayed page is rendered, so a long document doesn't fill the memory with rendered pages.
	/// </summary>
	private static async Task<Grid> CreatePdfPagesViewerAsync(PdfDocument document)
	{
		int pageCount = (int)document.PageCount;
		Image pageImage = new();
		ScrollViewer pageViewer = CreateZoomViewer(pageImage, isPage: true);
		RepeatButton previousButton = new() { Content = new FontIcon { Glyph = "\uE76B" } };
		RepeatButton nextButton = new() { Content = new FontIcon { Glyph = "\uE76C" } };

		// Without a border and a background, the page number reads as text until it is clicked. The number of pages looks
		// the same, but it can't be clicked or edited.
		TextBox pageBox = CreatePageNumberBox();
		TextBox pageCountBox = CreatePageNumberBox();
		pageCountBox.Text = pageCount.ToString(CultureInfo.CurrentCulture);
		pageCountBox.IsReadOnly = true;
		pageCountBox.IsTabStop = false;
		pageCountBox.IsHitTestVisible = false;

		int displayedIndex = 0;
		int requestedIndex = 0;
		bool isRendering = false;

		// The page number and the buttons follow the displayed page, also while a held button keeps stepping. A button that
		// reaches the first or the last page is disabled, which stops it.
		void UpdatePageBar()
		{
			pageBox.Text = (displayedIndex + 1).ToString(CultureInfo.CurrentCulture);
			previousButton.IsEnabled = displayedIndex > 0;
			nextButton.IsEnabled = displayedIndex + 1 < pageCount;
		}

		// A page that is requested while another one renders is rendered right after it, and only the latest request is kept.
		// So a held button that steps faster than the pages render skips pages instead of queuing them.
		async Task RenderAsync()
		{
			isRendering = true;
			try
			{
				int index;
				do
				{
					index = requestedIndex;
					using PdfPage page = document.GetPage((uint)index);
					using InMemoryRandomAccessStream rendered = new();

					// Rendered at twice its size, so the page stays sharp on high DPI screens and when zoomed in.
					await page.RenderToStreamAsync(rendered, new PdfPageRenderOptions { DestinationWidth = (uint)Math.Clamp(page.Size.Width * 2D, 1D, 4096D) });
					BitmapImage bitmap = new();
					await bitmap.SetSourceAsync(rendered);
					pageImage.Source = bitmap;
					displayedIndex = index;
					UpdatePageBar();
					_ = pageViewer.ChangeView(null, 0D, null, disableAnimation: true);
				}
				while (index != requestedIndex);
			}
			finally
			{
				isRendering = false;
				UpdatePageBar();
			}
		}

		async void GoTo(int index)
		{
			requestedIndex = Math.Clamp(index, 0, pageCount - 1);
			if (isRendering)
				return;
			try
			{
				await RenderAsync();
			}
			catch (Exception ex)
			{
				// A page that can't be rendered, or a document whose silo was locked meanwhile.
				Logger.Write(ex);
			}
		}

		// A page number beyond the document goes to its first or last page, and text that isn't a number puts the displayed page number back.
		void GoToTypedPage()
		{
			int index = long.TryParse(pageBox.Text, NumberStyles.Integer, CultureInfo.CurrentCulture, out long pageNumber)
				? (int)Math.Clamp(pageNumber, 1L, pageCount) - 1
				: displayedIndex;
			if (index != displayedIndex)
				GoTo(index);
			else
				UpdatePageBar();
		}

		previousButton.Click += (sender, args) => GoTo(requestedIndex - 1);
		nextButton.Click += (sender, args) => GoTo(requestedIndex + 1);
		pageBox.LostFocus += (sender, args) => GoToTypedPage();
		pageBox.KeyDown += (sender, args) =>
		{
			if (args.Key == VirtualKey.Enter)
			{
				args.Handled = true;
				GoToTypedPage();
			}
		};

		// The first page is rendered before the document is shown, so a document that can't be displayed is reported instead.
		await RenderAsync();

		StackPanel navigation = new()
		{
			Orientation = Orientation.Horizontal,
			HorizontalAlignment = HorizontalAlignment.Center,
			Spacing = 8D,
			Margin = new Thickness(0D, 8D, 0D, 8D),
			Children =
			{
				previousButton,
				pageBox,
				new TextBlock { Text = "of", VerticalAlignment = VerticalAlignment.Center },
				pageCountBox,
				nextButton
			}
		};
		Grid.SetRow(navigation, 1);

		// The page takes the whole window above the page bar.
		return new Grid
		{
			RowDefinitions = { new RowDefinition(), new RowDefinition { Height = GridLength.Auto } },
			Children = { pageViewer, navigation }
		};
	}

	private static TextBox CreatePageNumberBox() => new()
	{
		TextAlignment = TextAlignment.Center,
		VerticalAlignment = VerticalAlignment.Center,
		BorderThickness = new Thickness(0D),
		Background = new SolidColorBrush(Colors.Transparent)
	};

	/// <summary>
	/// A read-only, seekable stream over a file inside a silo. The blocks are read and decrypted on demand, a few at a time,
	/// so even a video of many gigabytes plays without being loaded into memory as a whole, and nothing is written to the disk.
	/// </summary>
	internal sealed partial class SiloEntryStream(SiloContainer container, SiloCatalogEntry entry) : Stream
	{
		private readonly byte[] plaintext = SecureVaultCryptography.CreatePinnedByteArray(GetCacheChunkCount(entry) * SiloContainer.BlockPayloadSizeInBytes);
		private readonly byte[] physical = SecureVaultCryptography.CreatePinnedByteArray(GetCacheChunkCount(entry) * SiloContainer.BlockSizeInBytes);
		private readonly Lock gate = new();
		private long position;
		private long firstCachedChunk;
		private int cachedChunkCount;
		private bool disposed;

		public override bool CanRead => !disposed;
		public override bool CanSeek => !disposed;
		public override bool CanWrite => false;
		public override long Length => entry.Length;

		public override long Position
		{
			get
			{
				lock (gate)
					return position;
			}
			set
			{
				ArgumentOutOfRangeException.ThrowIfNegative(value);
				lock (gate)
					position = value;
			}
		}

		// Up to 16 blocks (about 1 MiB) are decrypted at once, so sequential reads such as video playback don't decrypt every small read separately.
		// A smaller file gets a cache that is just large enough for all of its blocks.
		private static int GetCacheChunkCount(SiloCatalogEntry entry) => (int)Math.Clamp(SiloContainer.GetChunkCount(entry.Length), 1L, 16L);

		public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

		public override int Read(Span<byte> buffer)
		{
			lock (gate)
			{
				ObjectDisposedException.ThrowIf(disposed, this);
				int total = 0;
				while (total < buffer.Length && position < entry.Length)
				{
					long chunk = position / SiloContainer.BlockPayloadSizeInBytes;
					if (chunk < firstCachedChunk || chunk >= firstCachedChunk + cachedChunkCount)
					{
						// The cache is marked empty first, so a block that fails to decrypt is never served from a half-filled cache.
						cachedChunkCount = 0;
						firstCachedChunk = chunk;
						cachedChunkCount = container.ReadChunks(entry, chunk, plaintext, physical);
					}

					int offsetInCache = (int)(position - (firstCachedChunk * SiloContainer.BlockPayloadSizeInBytes));
					int count = (int)Math.Min(Math.Min(buffer.Length - total, (cachedChunkCount * SiloContainer.BlockPayloadSizeInBytes) - offsetInCache), entry.Length - position);
					plaintext.AsSpan(offsetInCache, count).CopyTo(buffer[total..]);
					total += count;
					position += count;
				}
				return total;
			}
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			// A read must not advance the stream between calculating a relative seek and applying it.
			lock (gate)
			{
				long value = origin switch
				{
					SeekOrigin.Begin => offset,
					SeekOrigin.Current => position + offset,
					SeekOrigin.End => entry.Length + offset,
					_ => throw new ArgumentOutOfRangeException(nameof(origin))
				};
				ArgumentOutOfRangeException.ThrowIfNegative(value);
				position = value;
				return position;
			}
		}

		public override void Flush()
		{
		}

		public override void SetLength(long value) => throw new NotSupportedException();

		public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

		/// <summary>
		/// Clears the decrypted blocks. A player can still hold the stream after its window closed, and its reads fail from then on.
		/// </summary>
		protected override void Dispose(bool disposing)
		{
			lock (gate)
			{
				disposed = true;
				cachedChunkCount = 0;
				CryptographicOperations.ZeroMemory(plaintext);
			}
			base.Dispose(disposing);
		}
	}
}
