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
using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32.SafeHandles;

namespace HardenSystemSecurity.MediaCapture;

/// <summary>
/// Tells the whole video files a page loads apart from the playlists and segments of adaptive streams (HLS, DASH),
/// whose qualities are read from their playlists instead.
/// </summary>
internal static class MediaCaptureFormats
{
	private const string DefaultVideoExtension = ".mp4";

	private static readonly FrozenDictionary<string, string> MediaTypeExtensions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
	{
		["video/mp4"] = ".mp4",
		["video/x-m4v"] = ".m4v",
		["video/webm"] = ".webm",
		["video/quicktime"] = ".mov",
		["video/x-matroska"] = ".mkv",
		["video/x-msvideo"] = ".avi",
		["video/avi"] = ".avi",
		["video/x-ms-wmv"] = ".wmv",
		["video/x-flv"] = ".flv",
		["video/3gpp"] = ".3gp",
		["video/3gpp2"] = ".3g2",
		["video/ogg"] = ".ogv",
		["video/mpeg"] = ".mpg"
	}.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

	private static readonly FrozenSet<string> VideoFileExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		".mp4", ".m4v", ".webm", ".mov", ".mkv", ".avi", ".wmv", ".flv", ".3gp", ".3g2", ".ogv", ".mpg", ".mpeg"
	}.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

	/// <summary>
	/// Segments of adaptive streams. Each one holds a few seconds of a single track, so on its own it isn't the video.
	/// </summary>
	private static readonly FrozenSet<string> SegmentFileExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		".ts", ".m4s", ".m4f", ".cmfv", ".cmfa"
	}.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

	private static readonly FrozenSet<string> SegmentMediaTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"video/mp2t", "video/iso.segment", "video/vnd.dlna.mpeg-tts"
	}.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

	private static readonly FrozenSet<string> HlsMediaTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"application/vnd.apple.mpegurl", "application/x-mpegurl", "audio/mpegurl", "audio/x-mpegurl"
	}.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

	/// <summary>
	/// The media type of a Content-Type header or a source element's type, without parameters such as codecs.
	/// </summary>
	internal static string GetMediaType(string contentType)
	{
		int separatorIndex = contentType.IndexOf(';', StringComparison.Ordinal);
		return (separatorIndex >= 0 ? contentType[..separatorIndex] : contentType).Trim().ToLowerInvariant();
	}

	/// <summary>
	/// Gets "HLS" or "DASH" for the playlist of an adaptive stream, and null for anything else.
	/// </summary>
	internal static string? GetStreamFormat(Uri link, string mediaType)
	{
		string extension = Path.GetExtension(link.AbsolutePath);

		if (HlsMediaTypes.Contains(mediaType) || string.Equals(extension, ".m3u8", StringComparison.OrdinalIgnoreCase))
		{
			return "HLS";
		}

		return string.Equals(mediaType, "application/dash+xml", StringComparison.Ordinal) || string.Equals(extension, ".mpd", StringComparison.OrdinalIgnoreCase)
			? "DASH"
			: null;
	}

	/// <summary>
	/// Whether a response is a whole video file. Servers that label every file as generic binary data are recognized by the file extension.
	/// </summary>
	internal static bool IsVideoFile(Uri link, string mediaType)
	{
		if (mediaType.StartsWith("video/", StringComparison.Ordinal))
		{
			return !SegmentMediaTypes.Contains(mediaType) && !IsStreamSegment(link);
		}

		return (mediaType.Length == 0 || mediaType is "application/octet-stream" or "binary/octet-stream")
			&& VideoFileExtensions.Contains(Path.GetExtension(link.AbsolutePath));
	}

	internal static bool IsStreamSegment(Uri link) => SegmentFileExtensions.Contains(Path.GetExtension(link.AbsolutePath));

	/// <summary>
	/// Whether a response carries audio or video data: a whole file, a byte range of one or a stream segment.
	/// </summary>
	internal static bool IsMediaData(Uri link, string mediaType)
	{
		if (mediaType.StartsWith("video/", StringComparison.Ordinal) || mediaType.StartsWith("audio/", StringComparison.Ordinal))
		{
			return true;
		}

		string extension = Path.GetExtension(link.AbsolutePath);
		return (mediaType.Length == 0 || mediaType is "application/octet-stream" or "binary/octet-stream")
			&& (VideoFileExtensions.Contains(extension) || SegmentFileExtensions.Contains(extension));
	}

	/// <summary>
	/// The extension to save a capture under: the page's suggested file name first, then a video extension in the link, then the media type.
	/// </summary>
	internal static string GetFileExtension(string suggestedFileName, string mediaType, Uri link, bool isWebsiteDownload)
	{
		string extension = Path.GetExtension(suggestedFileName);
		if (extension.Length > 1)
		{
			return extension;
		}

		extension = Path.GetExtension(link.AbsolutePath);
		if (VideoFileExtensions.Contains(extension) || (isWebsiteDownload && extension.Length > 1))
		{
			return extension;
		}

		if (MediaTypeExtensions.TryGetValue(mediaType, out string? mediaTypeExtension))
		{
			return mediaTypeExtension;
		}

		// A page's download link without an extension gets its real name from the server once the download starts.
		return isWebsiteDownload ? string.Empty : DefaultVideoExtension;
	}

	internal static string GetFormatLabel(string extension) => extension.Length > 1 ? extension[1..].ToUpperInvariant() : "File";
}

/// <summary>
/// Sites whose videos Media Capture never opens, lists or adds to the download list.
/// Each entry also covers its subdomains, so the sites' embedded players and the servers that deliver their streams are blocked with them.
/// </summary>
internal static class MediaCaptureBlockList
{
	internal const string BlockedMessage = "YouTube is blocked in Media Capture.";

	private static readonly FrozenSet<string> BlockedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
	{
		"youtube.com",
		"youtu.be",
		"youtube-nocookie.com",
		"youtubekids.com",
		"youtube.googleapis.com",
		"youtubei.googleapis.com",
		"googlevideo.com"
	}.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

	internal static bool IsBlocked(Uri link)
	{
		string host = link.IdnHost.TrimEnd('.');

		while (host.Length > 0)
		{
			if (BlockedHosts.Contains(host))
			{
				return true;
			}

			int separatorIndex = host.IndexOf('.', StringComparison.Ordinal);
			if (separatorIndex < 0)
			{
				break;
			}

			host = host[(separatorIndex + 1)..];
		}

		return false;
	}
}

/// <summary>
/// The scripts Media Capture runs in its browser. They are content files of the app, in its MediaCapture folder.
/// </summary>
internal static class MediaCaptureScripts
{
	private static readonly string CaptureScriptPath = Path.Join(AppContext.BaseDirectory, "MediaCapture", "CaptureScript.js");

	private static readonly string ScanScriptPath = Path.Join(AppContext.BaseDirectory, "MediaCapture", "ScanScript.js");

	/// <summary>
	/// Reads the capture script, which runs in every document and frame before the page's own scripts, and the scan
	/// script, a function expression that the dialog calls in the page and in each frame on every scan.
	/// </summary>
	/// <returns>The capture script and the scan script.</returns>
	internal static async Task<(string CaptureScript, string ScanScript)> LoadAsync()
	{
		string captureScript = await File.ReadAllTextAsync(CaptureScriptPath).ConfigureAwait(false);
		string scanScript = await File.ReadAllTextAsync(ScanScriptPath).ConfigureAwait(false);

		// The dialog calls the scan script as "(script)(arguments)", where a semicolon that an editor or formatter
		// adds after the expression would be a syntax error.
		return (captureScript, scanScript.TrimEnd().TrimEnd(';'));
	}
}

/// <summary>
/// A part of an adaptive stream to download: a segment, an initialization section or a byte range of a stream file.
/// </summary>
internal sealed class MediaStreamPiece(Uri link, long offset, long length, double durationSeconds)
{
	internal Uri Link => link;

	/// <summary>
	/// The first byte to download.
	/// </summary>
	internal long Offset => offset;

	/// <summary>
	/// The number of bytes to download, or -1 for everything from <see cref="Offset"/> to the end of the resource.
	/// </summary>
	internal long Length => length;

	internal double DurationSeconds => durationSeconds;

	/// <summary>
	/// The AES-128 key of a piece that the playlist encrypts as a whole, or null for a clear piece.
	/// </summary>
	internal Uri? KeyLink { get; init; }

	/// <summary>
	/// The initialization vector that goes with <see cref="KeyLink"/>.
	/// </summary>
	internal ReadOnlyMemory<byte> KeyIV { get; init; }
}

/// <summary>
/// The pieces of one track of a stream, in playback order.
/// </summary>
internal sealed class MediaStreamTrackPlan
{
	internal MediaStreamPiece? Initialization { get; set; }

	internal List<MediaStreamPiece> Pieces { get; } = [];

	/// <summary>
	/// A representation the manifest describes as one file. The download manager splits it into byte ranges once it knows its size.
	/// </summary>
	internal Uri? SingleFile { get; set; }

	internal double DurationSeconds { get; set; }
}

/// <summary>
/// A quality of a stream that Media Capture can save as one file: an adaptive stream (HLS or DASH), or the video and audio
/// files a page's player streams in byte ranges without a manifest (FILES).
/// </summary>
/// <param name="format">"HLS", "DASH" or "FILES".</param>
/// <param name="source">HLS: the media playlist of the quality. DASH: the manifest. FILES: the video file, or the audio file when there is no video.</param>
/// <param name="video">DASH: the id of the video representation. Empty for HLS and FILES.</param>
/// <param name="audio">HLS: the playlist of the separate audio rendition. DASH: the id of the audio representation. FILES: the separate audio file. Empty when the audio is part of the video stream.</param>
/// <param name="manifestText">The playlist or manifest itself when it can't be read again from its address, such as one embedded in the page's data. Empty otherwise.</param>
internal sealed class MediaStreamChoice(string format, Uri source, string video, string audio, string manifestText)
{
	internal string Format => format;

	internal Uri Source => source;

	internal string Video => video;

	internal string Audio => audio;

	internal string ManifestText => manifestText;

	/// <summary>
	/// Identifies the quality among everything the page loaded, because DASH qualities share one manifest address
	/// and manifests embedded in the page's data share the address of the response that carried them.
	/// </summary>
	internal string Key => manifestText.Length == 0
		? string.Concat(source.AbsoluteUri, "#", video, "#", audio)
		: string.Concat(source.AbsoluteUri, "#", video, "#", audio, "#", manifestText.GetHashCode(StringComparison.Ordinal).ToString(CultureInfo.InvariantCulture));

	internal int Width { get; init; }

	internal int Height { get; init; }

	internal double DurationSeconds { get; init; }

	internal long? TotalBytes { get; init; }

	/// <summary>
	/// Whether <see cref="TotalBytes"/> comes from the stream's bit rate or a few segments rather than from the exact byte counts.
	/// </summary>
	internal bool IsSizeEstimated { get; init; }

	internal bool HasVideo { get; init; } = true;

	internal string Extension => HasVideo ? ".mp4" : ".m4a";

	internal string Label => string.Equals(format, MediaCaptureStreams.Files, StringComparison.Ordinal)
		? audio.Length > 0 ? "Video and audio files" : HasVideo ? "Video file" : "Audio file"
		: HasVideo ? $"{format} stream" : $"{format} stream, audio only";

	/// <summary>
	/// Addresses the download requests, so the browser's cookies for each of them can be handed to the download manager.
	/// </summary>
	internal List<Uri> CookieLinks { get; } = [];

	/// <summary>
	/// The paths of the files and segments of the quality's own track, which tell the stream that a player is playing apart from the others.
	/// </summary>
	internal HashSet<string> VideoPaths { get; } = new(StringComparer.Ordinal);

	/// <summary>
	/// The paths of the separate audio's files and segments, shared by the qualities that use the same audio.
	/// </summary>
	internal HashSet<string> AudioPaths { get; init; } = new(StringComparer.Ordinal);
}

/// <summary>
/// What a stream manifest offers.
/// </summary>
internal sealed class MediaStreamCatalog
{
	internal List<MediaStreamChoice> Choices { get; } = [];

	/// <summary>
	/// The quality and rendition playlists a master playlist lists. The player loads some of them as well,
	/// and the master playlist's choices already cover them.
	/// </summary>
	internal List<Uri> Playlists { get; } = [];
}

/// <summary>
/// Reads HLS playlists and DASH manifests: lists the qualities a stream offers and the pieces to download for one of them.
/// Streams under DRM or SAMPLE-AES and live streams are refused, so only streams any player could save to a file are offered.
/// HLS AES-128 encryption of whole segments, whose key the playlist links to, is removed while downloading, as players do.
/// </summary>
internal static partial class MediaCaptureStreams
{
	internal const string Hls = "HLS";
	internal const string Dash = "DASH";
	internal const string Files = "FILES";

	internal const string EncryptedMessage = "This stream is encrypted (DRM), so it can't be saved.";
	internal const string LiveMessage = "This is a live stream, which can't be saved as a file.";
	private const string UnsupportedMessage = "This stream uses a format Media Capture can't save.";

	// Master playlists rarely list more qualities than this, and each one costs a playlist request.
	private const int MaxVariants = 12;

	// A two-hour stream in one-second segments has 7200. More than this points to a broken manifest.
	private const int MaxPieces = 200_000;

	// Paths kept per track to recognize the stream a player plays. A player's recent requests are always among the first
	// few thousand segments of what it plays, or among later ones that share their paths with nothing else.
	private const int MaxTrackPaths = 20_000;

	private static readonly string[] VideoCodecPrefixes = ["avc1", "avc3", "hvc1", "hev1", "av01", "vp09", "vp08", "dvh1", "dvhe", "mp4v"];

	/// <summary>
	/// Lists the qualities of a stream.
	/// </summary>
	/// <param name="manifest">The HLS playlist or DASH manifest the page loaded. For one embedded in the page's data, the address of the data, which relative links resolve against.</param>
	/// <param name="format">"HLS" or "DASH" as the address or the page suggests. The text decides when it clearly is the other format.</param>
	/// <param name="capturedText">The playlist or manifest as the page received it, kept with the qualities because it can't be read again from its address; or null to download it.</param>
	/// <param name="readText">Downloads a playlist or manifest.</param>
	/// <param name="readSize">Gets the size of a file, or null when the server doesn't state it.</param>
	/// <param name="cancellationToken">Stops the requests.</param>
	/// <returns>The qualities, best first.</returns>
	internal static async Task<MediaStreamCatalog> ReadCatalogAsync(
		Uri manifest,
		string format,
		string? capturedText,
		Func<Uri, CancellationToken, Task<string>> readText,
		Func<Uri, CancellationToken, Task<long?>> readSize,
		CancellationToken cancellationToken)
	{
		string text = capturedText ?? await readText(manifest, cancellationToken).ConfigureAwait(false);
		string keptText = capturedText ?? string.Empty;

		return string.Equals(DetectFormat(text) ?? format, Dash, StringComparison.Ordinal)
			? await ReadDashCatalogAsync(manifest, text, keptText, readSize, cancellationToken).ConfigureAwait(false)
			: await ReadHlsCatalogAsync(manifest, text, keptText, readText, readSize, cancellationToken).ConfigureAwait(false);
	}

	/// <summary>
	/// Lists the files a player streams in byte ranges as one quality: its video file, with its separate audio file when it has one.
	/// </summary>
	/// <param name="file">The video file, or the audio file of a player without video.</param>
	/// <param name="audioFile">The separate audio file, or null when the file holds the audio or is the audio.</param>
	/// <param name="hasVideo">Whether <paramref name="file"/> holds video.</param>
	/// <param name="width">The video's width as the player shows it, or 0 when unknown.</param>
	/// <param name="height">The video's height as the player shows it, or 0 when unknown.</param>
	/// <param name="durationSeconds">The video's length as the player states it, or 0 when unknown.</param>
	/// <param name="readSize">Gets the size of a file and fails when the server refuses it, which proves the file can be downloaded whole.</param>
	/// <param name="cancellationToken">Stops the requests.</param>
	/// <returns>The files as one quality.</returns>
	internal static async Task<MediaStreamCatalog> ReadFilesCatalogAsync(
		Uri file,
		Uri? audioFile,
		bool hasVideo,
		int width,
		int height,
		double durationSeconds,
		Func<Uri, CancellationToken, Task<long?>> readSize,
		CancellationToken cancellationToken)
	{
		long? fileBytes = await readSize(file, cancellationToken).ConfigureAwait(false);
		long? audioBytes = audioFile is null ? 0 : await readSize(audioFile, cancellationToken).ConfigureAwait(false);

		HashSet<string> audioPaths = new(StringComparer.Ordinal);
		if (audioFile is not null)
		{
			_ = audioPaths.Add(GetMediaPath(audioFile));
		}

		MediaStreamChoice choice = new(Files, file, string.Empty, audioFile?.AbsoluteUri ?? string.Empty, string.Empty)
		{
			Width = width,
			Height = height,
			DurationSeconds = durationSeconds,
			TotalBytes = fileBytes + audioBytes is > 0 and long totalBytes ? totalBytes : null,
			IsSizeEstimated = false,
			HasVideo = hasVideo,
			AudioPaths = audioPaths
		};

		_ = choice.VideoPaths.Add(GetMediaPath(file));
		choice.CookieLinks.Add(file);
		if (audioFile is not null)
		{
			choice.CookieLinks.Add(audioFile);
		}

		MediaStreamCatalog catalog = new();
		catalog.Choices.Add(choice);
		return catalog;
	}

	/// <summary>
	/// The paths of the files and segments a playlist or manifest lists, read without any request, to find out whether a
	/// player in the page plays it before its qualities are read.
	/// </summary>
	/// <param name="text">The playlist or manifest.</param>
	/// <param name="baseLink">The address relative links resolve against.</param>
	/// <returns>The paths, or none for master playlists, which list qualities rather than segments, and for text that can't be read.</returns>
	internal static HashSet<string> GetMediaPaths(string text, Uri baseLink)
	{
		HashSet<string> paths = new(StringComparer.Ordinal);

		try
		{
			if (string.Equals(DetectFormat(text), Dash, StringComparison.Ordinal))
			{
				DashManifest manifest = DashManifest.Parse(text, baseLink);
				foreach (DashRepresentation representation in manifest.GetRepresentations())
				{
					AddTrackPaths(paths, manifest, representation.Id);
				}
			}
			else
			{
				HlsPlaylist playlist = HlsPlaylist.Parse(text, baseLink);
				AddPaths(paths, playlist.Initialization, playlist.Segments);
			}
		}
		catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
		{
			// Text that isn't a readable playlist or manifest matches no player.
		}

		return paths;
	}

	/// <summary>
	/// The path that identifies a file or segment of a stream, whichever host serves it and whatever tokens its address carries.
	/// </summary>
	/// <param name="link">The file or segment.</param>
	/// <returns>The path of the address.</returns>
	internal static string GetMediaPath(Uri link) => link.AbsolutePath;

	/// <summary>
	/// "HLS" or "DASH" when the text clearly is a playlist or manifest of that format, otherwise null.
	/// </summary>
	private static string? DetectFormat(string text)
	{
		ReadOnlySpan<char> start = text.AsSpan().TrimStart('\uFEFF').TrimStart();
		if (start.StartsWith("#EXTM3U", StringComparison.Ordinal))
		{
			return Hls;
		}

		return !start.IsEmpty && start[0] == '<' && start[..Math.Min(start.Length, 65_536)].Contains("<MPD", StringComparison.Ordinal)
			? Dash
			: null;
	}

	private static void AddPaths(HashSet<string> paths, MediaStreamPiece? initialization, List<MediaStreamPiece> pieces)
	{
		if (initialization is not null && paths.Count < MaxTrackPaths)
		{
			_ = paths.Add(GetMediaPath(initialization.Link));
		}

		foreach (MediaStreamPiece piece in pieces)
		{
			if (paths.Count >= MaxTrackPaths)
			{
				break;
			}

			_ = paths.Add(GetMediaPath(piece.Link));
		}
	}

	private static void AddTrackPaths(HashSet<string> paths, DashManifest manifest, string representationId)
	{
		try
		{
			MediaStreamTrackPlan track = manifest.BuildTrack(representationId);
			if (track.SingleFile is { } singleFile)
			{
				_ = paths.Add(GetMediaPath(singleFile));
			}

			AddPaths(paths, track.Initialization, track.Pieces);
		}
		catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
		{
			// A representation whose segments can't be listed is still offered; only its player can't be recognized.
		}
	}

	/// <summary>
	/// Gets the pieces to download for one quality. The manifest is read again on every attempt, because the segment
	/// addresses of many sites carry tokens that expire.
	/// </summary>
	/// <param name="format">"HLS", "DASH" or "FILES".</param>
	/// <param name="source">HLS: the media playlist. DASH: the manifest. FILES: the video file, or the only file.</param>
	/// <param name="video">DASH: the id of the video representation.</param>
	/// <param name="audio">HLS: the audio playlist. DASH: the id of the audio representation. FILES: the separate audio file.</param>
	/// <param name="manifestText">The playlist or manifest kept when the quality was listed, used in place of downloading it; or empty.</param>
	/// <param name="readText">Downloads a playlist or manifest.</param>
	/// <param name="cancellationToken">Stops the requests.</param>
	/// <returns>One plan per track: the video or the only track first, then the separate audio.</returns>
	internal static async Task<List<MediaStreamTrackPlan>> PlanAsync(
		string format,
		Uri source,
		string video,
		string audio,
		string manifestText,
		Func<Uri, CancellationToken, Task<string>> readText,
		CancellationToken cancellationToken)
	{
		List<MediaStreamTrackPlan> tracks = [];

		if (string.Equals(format, Files, StringComparison.Ordinal))
		{
			tracks.Add(new() { SingleFile = source });

			if (audio.Length > 0)
			{
				tracks.Add(new() { SingleFile = ResolveLink(source, audio) });
			}
		}
		else if (string.Equals(format, Dash, StringComparison.Ordinal))
		{
			string text = manifestText.Length > 0 ? manifestText : await readText(source, cancellationToken).ConfigureAwait(false);
			DashManifest manifest = DashManifest.Parse(text, source);
			if (manifest.IsDynamic)
			{
				throw new NotSupportedException(LiveMessage);
			}

			if (video.Length > 0)
			{
				tracks.Add(manifest.BuildTrack(video));
			}

			if (audio.Length > 0)
			{
				tracks.Add(manifest.BuildTrack(audio));
			}
		}
		else
		{
			string text = manifestText.Length > 0 ? manifestText : await readText(source, cancellationToken).ConfigureAwait(false);
			tracks.Add(PlanHlsTrack(source, text));

			if (audio.Length > 0)
			{
				Uri audioLink = ResolveLink(source, audio);
				tracks.Add(PlanHlsTrack(audioLink, await readText(audioLink, cancellationToken).ConfigureAwait(false)));
			}
		}

		if (tracks.Count == 0)
		{
			throw new InvalidDataException("The stream has no tracks to download.");
		}

		return tracks;
	}

	/// <summary>
	/// Whether a codecs list names a video codec.
	/// </summary>
	private static bool HasVideoCodec(string codecs)
	{
		foreach (string codec in codecs.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
		{
			foreach (string prefix in VideoCodecPrefixes)
			{
				if (codec.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
				{
					return true;
				}
			}
		}

		return false;
	}

	private static Uri ResolveLink(Uri baseLink, string reference)
	{
		if (!Uri.TryCreate(baseLink, reference.Trim(), out Uri? link)
			|| (link.Scheme != Uri.UriSchemeHttps && link.Scheme != Uri.UriSchemeHttp))
		{
			throw new InvalidDataException("The stream lists an address that isn't a web link.");
		}

		return link;
	}

	private static long EstimateBytes(long bitsPerSecond, double durationSeconds) =>
		bitsPerSecond > 0 && durationSeconds > 0
			? (long)Math.Min(bitsPerSecond / 8D * durationSeconds, long.MaxValue / 2D)
			: 0;

	#region HLS

	private static async Task<MediaStreamCatalog> ReadHlsCatalogAsync(
		Uri playlistLink,
		string text,
		string keptText,
		Func<Uri, CancellationToken, Task<string>> readText,
		Func<Uri, CancellationToken, Task<long?>> readSize,
		CancellationToken cancellationToken)
	{
		HlsPlaylist playlist = HlsPlaylist.Parse(text, playlistLink);
		MediaStreamCatalog catalog = new();

		if (!playlist.IsMaster)
		{
			playlist.EnsureSavable();

			(long? totalBytes, bool isEstimated) = await GetHlsSizeAsync(playlist, readSize, cancellationToken).ConfigureAwait(false);
			MediaStreamChoice choice = new(Hls, playlistLink, string.Empty, string.Empty, keptText)
			{
				DurationSeconds = playlist.DurationSeconds,
				TotalBytes = totalBytes,
				IsSizeEstimated = isEstimated
			};

			AddHlsCookieLinks(choice, playlistLink, playlist);
			AddPaths(choice.VideoPaths, playlist.Initialization, playlist.Segments);
			catalog.Choices.Add(choice);
			return catalog;
		}

		if (playlist.IsEncrypted)
		{
			throw new NotSupportedException(EncryptedMessage);
		}

		foreach (HlsVariant variant in playlist.Variants)
		{
			catalog.Playlists.Add(variant.Link);
		}

		foreach (HlsRendition rendition in playlist.Renditions)
		{
			if (rendition.Link is { } renditionLink)
			{
				catalog.Playlists.Add(renditionLink);
			}
		}

		List<HlsVariant> variants = new(playlist.Variants);
		variants.Sort(static (first, second) => second.EffectiveBandwidth.CompareTo(first.EffectiveBandwidth));

		Dictionary<string, HlsPlaylist> audioPlaylists = new(StringComparer.Ordinal);
		Dictionary<string, HashSet<string>> audioPaths = new(StringComparer.Ordinal);
		HashSet<string> listedVariants = new(StringComparer.Ordinal);
		Exception? lastError = null;

		foreach (HlsVariant variant in variants)
		{
			if (listedVariants.Count >= MaxVariants || !listedVariants.Add(variant.Link.AbsoluteUri))
			{
				continue;
			}

			try
			{
				HlsPlaylist media = HlsPlaylist.Parse(await readText(variant.Link, cancellationToken).ConfigureAwait(false), variant.Link);
				media.EnsureSavable();

				HlsRendition? audioRendition = playlist.FindAudio(variant.AudioGroup);
				HlsPlaylist? audioPlaylist = null;

				HashSet<string>? sharedAudioPaths = null;
				if (audioRendition?.Link is { } audioLink
					&& !audioPlaylists.TryGetValue(audioLink.AbsoluteUri, out audioPlaylist))
				{
					audioPlaylist = HlsPlaylist.Parse(await readText(audioLink, cancellationToken).ConfigureAwait(false), audioLink);
					audioPlaylist.EnsureSavable();
					audioPlaylists.Add(audioLink.AbsoluteUri, audioPlaylist);

					sharedAudioPaths = new(StringComparer.Ordinal);
					AddPaths(sharedAudioPaths, audioPlaylist.Initialization, audioPlaylist.Segments);
					audioPaths.Add(audioLink.AbsoluteUri, sharedAudioPaths);
				}
				else if (audioRendition?.Link is { } knownAudioLink)
				{
					sharedAudioPaths = audioPaths.GetValueOrDefault(knownAudioLink.AbsoluteUri);
				}

				long estimatedBytes = EstimateBytes(variant.EffectiveBandwidth, media.DurationSeconds);
				MediaStreamChoice choice = new(Hls, variant.Link, string.Empty, audioRendition?.Link?.AbsoluteUri ?? string.Empty, string.Empty)
				{
					Width = variant.Width,
					Height = variant.Height,
					DurationSeconds = media.DurationSeconds,
					TotalBytes = estimatedBytes > 0 ? estimatedBytes : null,
					IsSizeEstimated = true,
					HasVideo = variant.HasVideo,
					AudioPaths = sharedAudioPaths ?? new(StringComparer.Ordinal)
				};

				AddHlsCookieLinks(choice, variant.Link, media);
				AddPaths(choice.VideoPaths, media.Initialization, media.Segments);
				if (audioRendition?.Link is { } renditionLink && audioPlaylist is not null)
				{
					AddHlsCookieLinks(choice, renditionLink, audioPlaylist);
				}

				catalog.Choices.Add(choice);
			}
			catch (Exception ex) when (ex is NotSupportedException or InvalidDataException or HttpRequestException)
			{
				// One unreadable quality doesn't hide the others.
				lastError = ex;
			}
		}

		if (catalog.Choices.Count == 0)
		{
			switch (lastError)
			{
				case NotSupportedException:
					throw new NotSupportedException(lastError.Message, lastError);
				case HttpRequestException:
					throw new HttpRequestException(lastError.Message, lastError);
				case not null:
					throw new InvalidDataException(lastError.Message, lastError);
				default:
					break;
			}
		}

		return catalog;
	}

	private static MediaStreamTrackPlan PlanHlsTrack(Uri playlistLink, string text)
	{
		HlsPlaylist playlist = HlsPlaylist.Parse(text, playlistLink);
		if (playlist.IsMaster)
		{
			throw new InvalidDataException("The stream's playlist lists qualities instead of segments.");
		}

		playlist.EnsureSavable();

		MediaStreamTrackPlan track = new()
		{
			Initialization = playlist.Initialization,
			DurationSeconds = playlist.DurationSeconds
		};
		track.Pieces.AddRange(playlist.Segments);
		return track;
	}

	/// <summary>
	/// A playlist with byte ranges states its exact size. Otherwise the size of up to three segments, spread over the stream,
	/// gives an estimate, because a playlist without a master playlist has no bit rate.
	/// </summary>
	private static async Task<(long? TotalBytes, bool IsEstimated)> GetHlsSizeAsync(HlsPlaylist playlist, Func<Uri, CancellationToken, Task<long?>> readSize, CancellationToken cancellationToken)
	{
		List<MediaStreamPiece> segments = playlist.Segments;
		if (segments.Count == 0)
		{
			return (null, true);
		}

		long exactBytes = playlist.Initialization is { Length: > 0 } initialization ? initialization.Length : 0;
		bool isExact = playlist.Initialization is null or { Length: > 0 };

		foreach (MediaStreamPiece segment in segments)
		{
			if (segment.Length <= 0)
			{
				isExact = false;
				break;
			}

			exactBytes += segment.Length;
		}

		if (isExact)
		{
			return (exactBytes, false);
		}

		long sampledBytes = 0;
		int sampledCount = 0;
		HashSet<int> sampledIndexes = [0, segments.Count / 2, segments.Count - 1];

		foreach (int index in sampledIndexes)
		{
			try
			{
				if (await readSize(segments[index].Link, cancellationToken).ConfigureAwait(false) is > 0 and long size)
				{
					sampledBytes += size;
					sampledCount++;
				}
			}
			catch (HttpRequestException)
			{
				// The estimate uses the segments whose size could be read.
			}
		}

		return sampledCount > 0 ? (sampledBytes / sampledCount * segments.Count, true) : (null, true);
	}

	private static void AddHlsCookieLinks(MediaStreamChoice choice, Uri playlistLink, HlsPlaylist playlist)
	{
		choice.CookieLinks.Add(playlistLink);

		if (playlist.Initialization is { } initialization)
		{
			choice.CookieLinks.Add(initialization.Link);
		}

		if (playlist.Segments.Count > 0)
		{
			choice.CookieLinks.Add(playlist.Segments[0].Link);

			// Key servers usually check the viewer's session, so the key's cookies go along as well.
			if (playlist.Segments[0].KeyLink is { } keyLink && (keyLink.Scheme == Uri.UriSchemeHttps || keyLink.Scheme == Uri.UriSchemeHttp))
			{
				choice.CookieLinks.Add(keyLink);
			}
		}
	}

	/// <summary>
	/// Reads an attribute list such as BANDWIDTH=1280000,CODECS="avc1.4d401f,mp4a.40.2". Quoted values can contain commas.
	/// </summary>
	private static Dictionary<string, string> ParseAttributes(ReadOnlySpan<char> text)
	{
		Dictionary<string, string> attributes = new(StringComparer.OrdinalIgnoreCase);

		while (!text.IsEmpty)
		{
			int separatorIndex = text.IndexOf('=');
			if (separatorIndex <= 0)
			{
				break;
			}

			string name = text[..separatorIndex].Trim().ToString();
			text = text[(separatorIndex + 1)..];
			string value;

			if (!text.IsEmpty && text[0] == '"')
			{
				int closingIndex = text[1..].IndexOf('"');
				if (closingIndex < 0)
				{
					value = text[1..].ToString();
					text = [];
				}
				else
				{
					value = text.Slice(1, closingIndex).ToString();
					text = text[(closingIndex + 2)..];
					int commaIndex = text.IndexOf(',');
					text = commaIndex < 0 ? [] : text[(commaIndex + 1)..];
				}
			}
			else
			{
				int commaIndex = text.IndexOf(',');
				value = (commaIndex < 0 ? text : text[..commaIndex]).Trim().ToString();
				text = commaIndex < 0 ? [] : text[(commaIndex + 1)..];
			}

			attributes[name] = value;
		}

		return attributes;
	}

	private static long ParseLong(string? value) =>
		long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number > 0 ? number : 0;

	/// <summary>
	/// Reads a byte range in the HLS form "length@offset", where a missing offset continues after the previous range of the same file.
	/// </summary>
	private static (long Offset, long Length) ParseHlsByteRange(string value, long nextOffset)
	{
		int separatorIndex = value.IndexOf('@', StringComparison.Ordinal);
		ReadOnlySpan<char> lengthText = separatorIndex < 0 ? value.AsSpan() : value.AsSpan(0, separatorIndex);

		if (!long.TryParse(lengthText, NumberStyles.Integer, CultureInfo.InvariantCulture, out long length) || length <= 0)
		{
			throw new InvalidDataException("The stream's playlist has an invalid byte range.");
		}

		long offset = nextOffset;
		if (separatorIndex >= 0
			&& (!long.TryParse(value.AsSpan(separatorIndex + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out offset) || offset < 0))
		{
			throw new InvalidDataException("The stream's playlist has an invalid byte range.");
		}

		return (offset, length);
	}

	private sealed class HlsVariant(Uri link, long bandwidth, long averageBandwidth, int width, int height, string codecs, string audioGroup)
	{
		internal Uri Link => link;
		internal long EffectiveBandwidth => averageBandwidth > 0 ? averageBandwidth : bandwidth;
		internal int Width => width;
		internal int Height => height;
		internal string AudioGroup => audioGroup;

		// Without a resolution or a codecs list, the variant is assumed to carry video, as almost all do.
		internal bool HasVideo => width > 0 || codecs.Length == 0 || HasVideoCodec(codecs);
	}

	private sealed class HlsRendition(string type, string groupId, Uri? link, bool isDefault, bool isAutoSelect)
	{
		internal string Type => type;
		internal string GroupId => groupId;
		internal Uri? Link => link;
		internal bool IsDefault => isDefault;
		internal bool IsAutoSelect => isAutoSelect;
	}

	/// <summary>
	/// The key of an EXT-X-KEY tag.
	/// </summary>
	/// <param name="link">Where the key is: a web address, or a data address that holds it.</param>
	/// <param name="initializationVector">The IV the tag states, or empty when each segment's media sequence number is its IV.</param>
	private sealed class HlsKey(Uri link, ReadOnlyMemory<byte> initializationVector)
	{
		internal Uri Link => link;
		internal ReadOnlyMemory<byte> InitializationVector => initializationVector;
	}

	private sealed class HlsPlaylist
	{
		internal List<HlsVariant> Variants { get; } = [];
		internal List<HlsRendition> Renditions { get; } = [];
		internal List<MediaStreamPiece> Segments { get; } = [];
		internal MediaStreamPiece? Initialization { get; private set; }

		/// <summary>
		/// Encrypted in a way that can't be removed here: SAMPLE-AES, or a key format of a DRM system.
		/// </summary>
		internal bool IsEncrypted { get; private set; }
		internal bool HasEnded { get; private set; }
		internal double DurationSeconds { get; private set; }
		internal bool IsMaster => Variants.Count > 0;

		/// <summary>
		/// A quality's separate audio: the default rendition of its audio group, else one chosen automatically, else the first.
		/// Renditions without a playlist are carried in the quality's own stream.
		/// </summary>
		internal HlsRendition? FindAudio(string groupId)
		{
			if (groupId.Length == 0)
			{
				return null;
			}

			HlsRendition? fallback = null;
			HlsRendition? automatic = null;

			foreach (HlsRendition rendition in Renditions)
			{
				if (!string.Equals(rendition.Type, "AUDIO", StringComparison.OrdinalIgnoreCase)
					|| !string.Equals(rendition.GroupId, groupId, StringComparison.Ordinal)
					|| rendition.Link is null)
				{
					continue;
				}

				if (rendition.IsDefault)
				{
					return rendition;
				}

				if (rendition.IsAutoSelect)
				{
					automatic ??= rendition;
				}

				fallback ??= rendition;
			}

			return automatic ?? fallback;
		}

		internal void EnsureSavable()
		{
			if (IsMaster)
			{
				throw new InvalidDataException("The stream's playlist lists qualities instead of segments.");
			}

			if (IsEncrypted)
			{
				throw new NotSupportedException(EncryptedMessage);
			}

			if (!HasEnded)
			{
				throw new NotSupportedException(LiveMessage);
			}

			if (Segments.Count is 0 or > MaxPieces)
			{
				throw new InvalidDataException("The stream's playlist has no usable segments.");
			}
		}

		internal static HlsPlaylist Parse(string text, Uri link)
		{
			HlsPlaylist playlist = new();
			Dictionary<string, string>? pendingVariant = null;
			Dictionary<string, long> nextRangeOffsets = new(StringComparer.Ordinal);
			string? pendingByteRange = null;
			double pendingDuration = 0;
			bool isFirstLine = true;
			long mediaSequence = 0;
			HlsKey? key = null;

			foreach (ReadOnlySpan<char> rawLine in text.AsSpan().EnumerateLines())
			{
				ReadOnlySpan<char> line = rawLine.Trim().TrimStart('\uFEFF');
				if (line.IsEmpty)
				{
					continue;
				}

				if (isFirstLine)
				{
					if (!line.StartsWith("#EXTM3U", StringComparison.Ordinal))
					{
						throw new InvalidDataException("The stream's playlist isn't an HLS playlist.");
					}

					isFirstLine = false;
					continue;
				}

				if (line[0] == '#')
				{
					int colonIndex = line.IndexOf(':');
					ReadOnlySpan<char> tag = colonIndex < 0 ? line : line[..colonIndex];
					ReadOnlySpan<char> value = colonIndex < 0 ? [] : line[(colonIndex + 1)..];

					if (tag.Equals("#EXT-X-STREAM-INF", StringComparison.Ordinal))
					{
						pendingVariant = ParseAttributes(value);
					}
					else if (tag.Equals("#EXT-X-MEDIA", StringComparison.Ordinal))
					{
						Dictionary<string, string> attributes = ParseAttributes(value);
						playlist.Renditions.Add(new(
							attributes.GetValueOrDefault("TYPE", string.Empty),
							attributes.GetValueOrDefault("GROUP-ID", string.Empty),
							attributes.TryGetValue("URI", out string? renditionUri) ? ResolveLink(link, renditionUri) : null,
							string.Equals(attributes.GetValueOrDefault("DEFAULT"), "YES", StringComparison.OrdinalIgnoreCase),
							string.Equals(attributes.GetValueOrDefault("AUTOSELECT"), "YES", StringComparison.OrdinalIgnoreCase)));
					}
					else if (tag.Equals("#EXTINF", StringComparison.Ordinal))
					{
						int commaIndex = value.IndexOf(',');
						ReadOnlySpan<char> durationText = (commaIndex < 0 ? value : value[..commaIndex]).Trim();
						pendingDuration = double.TryParse(durationText, NumberStyles.Float, CultureInfo.InvariantCulture, out double duration) && double.IsFinite(duration) && duration > 0
							? duration
							: 0;
					}
					else if (tag.Equals("#EXT-X-BYTERANGE", StringComparison.Ordinal))
					{
						pendingByteRange = value.Trim().ToString();
					}
					else if (tag.Equals("#EXT-X-MAP", StringComparison.Ordinal))
					{
						Dictionary<string, string> attributes = ParseAttributes(value);

						// Streams that change their initialization section midway are read with the first one.
						// A key in effect before it encrypts it as well, with the IV of the segment that follows.
						if (playlist.Initialization is null && attributes.TryGetValue("URI", out string? mapUri))
						{
							Uri mapLink = ResolveLink(link, mapUri);
							(long offset, long length) = attributes.TryGetValue("BYTERANGE", out string? mapRange)
								? ParseHlsByteRange(mapRange, 0)
								: (0, -1);
							playlist.Initialization = new(mapLink, offset, length, 0)
							{
								KeyLink = key?.Link,
								KeyIV = GetKeyIV(key, mediaSequence + playlist.Segments.Count)
							};
						}
					}
					else if (tag.Equals("#EXT-X-MEDIA-SEQUENCE", StringComparison.Ordinal))
					{
						// Players keep only the low 64 bits of the 128-bit IV, so larger numbers are refused rather than wrapped.
						mediaSequence = long.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long sequence) && sequence >= 0
							? sequence <= long.MaxValue - MaxPieces ? sequence : throw new InvalidDataException("The stream's playlist has an invalid media sequence number.")
							: 0;
					}
					else if (tag.Equals("#EXT-X-KEY", StringComparison.Ordinal))
					{
						key = ReadKey(ParseAttributes(value), link, playlist);
					}
					else if (tag.Equals("#EXT-X-SESSION-KEY", StringComparison.Ordinal))
					{
						_ = ReadKey(ParseAttributes(value), link, playlist);
					}
					else if (tag.Equals("#EXT-X-ENDLIST", StringComparison.Ordinal))
					{
						playlist.HasEnded = true;
					}

					continue;
				}

				Uri segmentLink = ResolveLink(link, line.ToString());

				if (pendingVariant is not null)
				{
					(int width, int height) = ParseResolution(pendingVariant.GetValueOrDefault("RESOLUTION", string.Empty));
					playlist.Variants.Add(new(
						segmentLink,
						ParseLong(pendingVariant.GetValueOrDefault("BANDWIDTH")),
						ParseLong(pendingVariant.GetValueOrDefault("AVERAGE-BANDWIDTH")),
						width,
						height,
						pendingVariant.GetValueOrDefault("CODECS", string.Empty),
						pendingVariant.GetValueOrDefault("AUDIO", string.Empty)));
					pendingVariant = null;
					continue;
				}

				if (playlist.Segments.Count >= MaxPieces)
				{
					throw new InvalidDataException("The stream's playlist has too many segments.");
				}

				long segmentOffset = 0;
				long segmentLength = -1;

				if (pendingByteRange is not null)
				{
					(segmentOffset, segmentLength) = ParseHlsByteRange(pendingByteRange, nextRangeOffsets.GetValueOrDefault(segmentLink.AbsoluteUri));
					nextRangeOffsets[segmentLink.AbsoluteUri] = segmentOffset + segmentLength;
					pendingByteRange = null;
				}

				playlist.Segments.Add(new(segmentLink, segmentOffset, segmentLength, pendingDuration)
				{
					KeyLink = key?.Link,
					KeyIV = GetKeyIV(key, mediaSequence + playlist.Segments.Count)
				});
				playlist.DurationSeconds += pendingDuration;
				pendingDuration = 0;
			}

			if (isFirstLine)
			{
				throw new InvalidDataException("The stream's playlist is empty.");
			}

			return playlist;
		}

		/// <summary>
		/// Reads an EXT-X-KEY or EXT-X-SESSION-KEY tag. AES-128 over whole segments, with a key at a web or data address in
		/// the plain key format, is removed while downloading. Anything else, SAMPLE-AES or the key format of a DRM system,
		/// marks the playlist as one that can't be saved.
		/// </summary>
		/// <returns>The key for the segments that follow, or null when they are clear or can't be decrypted here.</returns>
		private static HlsKey? ReadKey(Dictionary<string, string> attributes, Uri playlistLink, HlsPlaylist playlist)
		{
			string method = attributes.GetValueOrDefault("METHOD", "NONE");
			if (string.Equals(method, "NONE", StringComparison.OrdinalIgnoreCase))
			{
				return null;
			}

			if (string.Equals(method, "AES-128", StringComparison.OrdinalIgnoreCase)
				&& string.Equals(attributes.GetValueOrDefault("KEYFORMAT", "identity"), "identity", StringComparison.Ordinal)
				&& attributes.TryGetValue("URI", out string? keyUri)
				&& Uri.TryCreate(playlistLink, keyUri.Trim(), out Uri? keyLink)
				&& (keyLink.Scheme == Uri.UriSchemeHttps || keyLink.Scheme == Uri.UriSchemeHttp || string.Equals(keyLink.Scheme, "data", StringComparison.OrdinalIgnoreCase)))
			{
				return new(keyLink, attributes.TryGetValue("IV", out string? initializationVector) ? ParseInitializationVector(initializationVector) : ReadOnlyMemory<byte>.Empty);
			}

			playlist.IsEncrypted = true;
			return null;
		}

		/// <summary>
		/// The IV of a piece: the one the key states, otherwise the piece's media sequence number as a 128-bit big-endian number.
		/// </summary>
		private static ReadOnlyMemory<byte> GetKeyIV(HlsKey? key, long sequenceNumber)
		{
			if (key is null)
			{
				return ReadOnlyMemory<byte>.Empty;
			}

			if (!key.InitializationVector.IsEmpty)
			{
				return key.InitializationVector;
			}

			byte[] initializationVector = new byte[16];
			BinaryPrimitives.WriteInt64BigEndian(initializationVector.AsSpan(8), sequenceNumber);
			return initializationVector;
		}

		/// <summary>
		/// Reads an IV such as 0x9c7db8778570d05c3177c349fd9236aa: up to 32 hexadecimal digits, zero-padded on the left.
		/// </summary>
		private static ReadOnlyMemory<byte> ParseInitializationVector(string value)
		{
			ReadOnlySpan<char> text = value.AsSpan().Trim();
			if (text.Length is < 3 or > 34 || text[0] != '0' || (text[1] != 'x' && text[1] != 'X'))
			{
				throw new InvalidDataException("The stream's playlist has an invalid encryption IV.");
			}

			try
			{
				return Convert.FromHexString(text[2..].ToString().PadLeft(32, '0'));
			}
			catch (FormatException ex)
			{
				throw new InvalidDataException("The stream's playlist has an invalid encryption IV.", ex);
			}
		}

		private static (int Width, int Height) ParseResolution(string value)
		{
			int separatorIndex = value.IndexOf('x', StringComparison.OrdinalIgnoreCase);

			return separatorIndex > 0
				&& int.TryParse(value.AsSpan(0, separatorIndex), NumberStyles.Integer, CultureInfo.InvariantCulture, out int width)
				&& int.TryParse(value.AsSpan(separatorIndex + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out int height)
				&& width > 0
				&& height > 0
					? (width, height)
					: (0, 0);
		}
	}

	#endregion

	#region DASH

	private static async Task<MediaStreamCatalog> ReadDashCatalogAsync(Uri manifestLink, string text, string keptText, Func<Uri, CancellationToken, Task<long?>> readSize, CancellationToken cancellationToken)
	{
		DashManifest manifest = DashManifest.Parse(text, manifestLink);
		if (manifest.IsDynamic)
		{
			throw new NotSupportedException(LiveMessage);
		}

		List<DashRepresentation> representations = manifest.GetRepresentations();
		List<DashRepresentation> videos = [];
		DashRepresentation? audio = null;
		bool hasProtected = false;
		bool hasUnsupported = false;

		foreach (DashRepresentation representation in representations)
		{
			if (representation.IsProtected)
			{
				hasProtected = true;
				continue;
			}

			// WebM and MPEG-2 TS representations are left out; the file is assembled from MP4 fragments.
			if (!representation.MimeType.EndsWith("/mp4", StringComparison.OrdinalIgnoreCase))
			{
				hasUnsupported = true;
				continue;
			}

			if (string.Equals(representation.Kind, "video", StringComparison.Ordinal))
			{
				videos.Add(representation);
			}
			else if (string.Equals(representation.Kind, "audio", StringComparison.Ordinal)
				&& (audio is null
					|| (representation.AdaptationSetIndex == audio.AdaptationSetIndex && representation.Bandwidth > audio.Bandwidth)))
			{
				// The first audio adaptation set is the main language; its highest bit rate is the best quality.
				audio = representation;
			}
		}

		videos.Sort(static (first, second) => second.Bandwidth.CompareTo(first.Bandwidth));

		MediaStreamCatalog catalog = new();
		long? audioBytes = audio is null ? 0 : await GetDashSizeAsync(audio, manifest.DurationSeconds, readSize, cancellationToken).ConfigureAwait(false);
		HashSet<string> audioPaths = new(StringComparer.Ordinal);
		if (audio is not null)
		{
			AddTrackPaths(audioPaths, manifest, audio.Id);
		}

		foreach (DashRepresentation video in videos)
		{
			long? videoBytes = await GetDashSizeAsync(video, manifest.DurationSeconds, readSize, cancellationToken).ConfigureAwait(false);
			MediaStreamChoice choice = new(Dash, manifestLink, video.Id, audio?.Id ?? string.Empty, keptText)
			{
				Width = video.Width,
				Height = video.Height,
				DurationSeconds = manifest.DurationSeconds,
				TotalBytes = videoBytes + audioBytes is > 0 and long totalBytes ? totalBytes : null,
				IsSizeEstimated = video.SingleFile is null || audio is { SingleFile: null },
				AudioPaths = audioPaths
			};

			AddDashCookieLinks(choice, manifestLink, video, audio);
			AddTrackPaths(choice.VideoPaths, manifest, video.Id);
			catalog.Choices.Add(choice);
		}

		if (videos.Count == 0 && audio is not null)
		{
			MediaStreamChoice choice = new(Dash, manifestLink, string.Empty, audio.Id, keptText)
			{
				DurationSeconds = manifest.DurationSeconds,
				TotalBytes = audioBytes is > 0 ? audioBytes : null,
				IsSizeEstimated = audio.SingleFile is null,
				HasVideo = false,
				AudioPaths = audioPaths
			};

			AddDashCookieLinks(choice, manifestLink, null, audio);
			catalog.Choices.Add(choice);
		}

		if (catalog.Choices.Count == 0)
		{
			throw new NotSupportedException(hasProtected ? EncryptedMessage : hasUnsupported ? UnsupportedMessage : "The stream's manifest lists no video.");
		}

		return catalog;
	}

	/// <summary>
	/// A representation stored as one file has an exact size. For segmented ones, the bit rate and length give an estimate.
	/// </summary>
	private static async Task<long?> GetDashSizeAsync(DashRepresentation representation, double durationSeconds, Func<Uri, CancellationToken, Task<long?>> readSize, CancellationToken cancellationToken)
	{
		if (representation.SingleFile is { } singleFile)
		{
			try
			{
				if (await readSize(singleFile, cancellationToken).ConfigureAwait(false) is > 0 and long size)
				{
					return size;
				}
			}
			catch (HttpRequestException)
			{
				// Falls back to the estimate.
			}
		}

		long estimatedBytes = EstimateBytes(representation.Bandwidth, durationSeconds);
		return estimatedBytes > 0 ? estimatedBytes : null;
	}

	private static void AddDashCookieLinks(MediaStreamChoice choice, Uri manifestLink, DashRepresentation? video, DashRepresentation? audio)
	{
		choice.CookieLinks.Add(manifestLink);

		foreach (DashRepresentation? representation in (DashRepresentation?[])[video, audio])
		{
			if (representation?.SampleLink is { } sampleLink)
			{
				choice.CookieLinks.Add(sampleLink);
			}
		}
	}

	/// <summary>
	/// Reads an ISO 8601 duration such as PT1H2M3.5S. Years and months don't occur in stream manifests and aren't read.
	/// </summary>
	private static double? ParseDuration(string? text)
	{
		if (string.IsNullOrWhiteSpace(text))
		{
			return null;
		}

		ReadOnlySpan<char> span = text.AsSpan().Trim();
		if (span.IsEmpty || span[0] != 'P')
		{
			return null;
		}

		double seconds = 0;
		bool isTime = false;
		int numberStart = -1;

		for (int index = 1; index < span.Length; index++)
		{
			char current = span[index];
			if (current == 'T')
			{
				isTime = true;
				continue;
			}

			if (char.IsAsciiDigit(current) || current == '.')
			{
				if (numberStart < 0)
				{
					numberStart = index;
				}

				continue;
			}

			if (numberStart < 0
				|| !double.TryParse(span[numberStart..index], NumberStyles.Float, CultureInfo.InvariantCulture, out double value))
			{
				return null;
			}

			numberStart = -1;
			double unit = (current, isTime) switch
			{
				('D', false) => 86_400,
				('H', true) => 3_600,
				('M', true) => 60,
				('S', true) => 1,
				_ => -1
			};

			if (unit < 0)
			{
				return null;
			}

			seconds += value * unit;
		}

		return numberStart < 0 ? seconds : null;
	}

	private static (long Offset, long Length) ParseDashByteRange(string? range)
	{
		if (string.IsNullOrWhiteSpace(range))
		{
			return (0, -1);
		}

		int separatorIndex = range.IndexOf('-', StringComparison.Ordinal);
		if (separatorIndex <= 0
			|| !long.TryParse(range.AsSpan(0, separatorIndex), NumberStyles.Integer, CultureInfo.InvariantCulture, out long first)
			|| !long.TryParse(range.AsSpan(separatorIndex + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out long last)
			|| first < 0
			|| last < first)
		{
			throw new InvalidDataException("The stream's manifest has an invalid byte range.");
		}

		return (first, last - first + 1);
	}

	/// <summary>
	/// Fills in a segment template: $RepresentationID$, $Number$, $Bandwidth$ and $Time$, with optional widths such as $Number%05d$.
	/// </summary>
	private static string FillTemplate(string template, string representationId, string bandwidth, long number, long time) =>
		TemplateIdentifierRegex().Replace(template, match =>
		{
			if (!match.Groups[1].Success)
			{
				return "$";
			}

			string value = match.Groups[1].Value switch
			{
				"RepresentationID" => representationId,
				"Number" => number.ToString(CultureInfo.InvariantCulture),
				"Bandwidth" => bandwidth,
				_ => time.ToString(CultureInfo.InvariantCulture)
			};

			return match.Groups[2].Success
				&& int.TryParse(match.Groups[2].ValueSpan, NumberStyles.Integer, CultureInfo.InvariantCulture, out int width)
				&& width is > 0 and <= 32
					? value.PadLeft(width, '0')
					: value;
		});

	[GeneratedRegex(@"\$(?:(RepresentationID|Number|Bandwidth|Time)(?:%0(\d+)d)?)?\$", RegexOptions.CultureInvariant)]
	private static partial Regex TemplateIdentifierRegex();

	private static IEnumerable<XElement> Children(XElement element, string localName)
	{
		foreach (XElement child in element.Elements())
		{
			if (string.Equals(child.Name.LocalName, localName, StringComparison.Ordinal))
			{
				yield return child;
			}
		}
	}

	private static XElement? Child(XElement? element, string localName)
	{
		if (element is null)
		{
			return null;
		}

		foreach (XElement child in element.Elements())
		{
			if (string.Equals(child.Name.LocalName, localName, StringComparison.Ordinal))
			{
				return child;
			}
		}

		return null;
	}

	/// <summary>
	/// The first of the given elements that has the attribute. A representation's settings take precedence over its adaptation set's and period's.
	/// </summary>
	private static string? GetAttribute(string name, XElement? first, XElement? second, XElement? third = null)
	{
		foreach (XElement? element in (XElement?[])[first, second, third])
		{
			if (element?.Attribute(name) is { } attribute)
			{
				return attribute.Value;
			}
		}

		return null;
	}

	private static Uri ResolveBaseLink(Uri parentLink, XElement element) =>
		Child(element, "BaseURL") is { } baseElement && !string.IsNullOrWhiteSpace(baseElement.Value)
			? ResolveLink(parentLink, baseElement.Value)
			: parentLink;

	private sealed class DashRepresentation(string id, string kind, long bandwidth, int width, int height, string mimeType, bool isProtected, int adaptationSetIndex, Uri? singleFile, Uri? sampleLink)
	{
		internal string Id => id;
		internal string Kind => kind;
		internal long Bandwidth => bandwidth;
		internal int Width => width;
		internal int Height => height;
		internal string MimeType => mimeType;
		internal bool IsProtected => isProtected;
		internal int AdaptationSetIndex => adaptationSetIndex;

		/// <summary>
		/// The file of a representation stored as one file (SegmentBase or a bare BaseURL).
		/// </summary>
		internal Uri? SingleFile => singleFile;

		/// <summary>
		/// An address the representation's requests go to, for reading cookies.
		/// </summary>
		internal Uri? SampleLink => sampleLink;
	}

	private sealed class DashPeriod(XElement element, Uri baseLink, double? durationSeconds)
	{
		internal XElement Element => element;
		internal Uri BaseLink => baseLink;
		internal double? DurationSeconds => durationSeconds;
	}

	private sealed class DashManifest(XElement root, List<DashPeriod> periods)
	{
		internal bool IsDynamic => string.Equals(root.Attribute("type")?.Value, "dynamic", StringComparison.OrdinalIgnoreCase);

		internal double DurationSeconds
		{
			get
			{
				double total = 0;
				foreach (DashPeriod period in periods)
				{
					total += period.DurationSeconds ?? 0;
				}

				return total > 0 ? total : ParseDuration(root.Attribute("mediaPresentationDuration")?.Value) ?? 0;
			}
		}

		internal static DashManifest Parse(string text, Uri link)
		{
			XElement root;

			try
			{
				// Manifests never need a DTD; refusing one keeps entity expansion out of the parser.
				using StringReader stringReader = new(text);
				using XmlReader xmlReader = XmlReader.Create(stringReader, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
				root = XElement.Load(xmlReader);
			}
			catch (XmlException ex)
			{
				throw new InvalidDataException("The stream's manifest isn't valid XML.", ex);
			}

			if (!string.Equals(root.Name.LocalName, "MPD", StringComparison.Ordinal))
			{
				throw new InvalidDataException("The stream's manifest isn't a DASH manifest.");
			}

			Uri manifestBase = ResolveBaseLink(link, root);
			double? totalSeconds = ParseDuration(root.Attribute("mediaPresentationDuration")?.Value);
			List<XElement> periodElements = Children(root, "Period").ToList();
			List<DashPeriod> periods = new(periodElements.Count);
			double start = 0;

			for (int index = 0; index < periodElements.Count; index++)
			{
				XElement period = periodElements[index];
				start = ParseDuration(period.Attribute("start")?.Value) ?? start;
				double? duration = ParseDuration(period.Attribute("duration")?.Value);

				if (duration is null)
				{
					double? nextStart = index + 1 < periodElements.Count ? ParseDuration(periodElements[index + 1].Attribute("start")?.Value) : null;
					duration = (nextStart - start) ?? (totalSeconds - start);
				}

				periods.Add(new(period, ResolveBaseLink(manifestBase, period), duration is > 0 ? duration : null));
				start += duration ?? 0;
			}

			return new(root, periods);
		}

		/// <summary>
		/// The representations of the first period, which the qualities are chosen from.
		/// </summary>
		internal List<DashRepresentation> GetRepresentations()
		{
			List<DashRepresentation> representations = [];
			if (periods.Count == 0)
			{
				return representations;
			}

			DashPeriod period = periods[0];
			int adaptationSetIndex = 0;

			foreach (XElement adaptationSet in Children(period.Element, "AdaptationSet"))
			{
				Uri setBase = ResolveBaseLink(period.BaseLink, adaptationSet);
				bool isSetProtected = Child(adaptationSet, "ContentProtection") is not null;

				foreach (XElement representation in Children(adaptationSet, "Representation"))
				{
					string id = representation.Attribute("id")?.Value ?? string.Empty;
					string mimeType = GetAttribute("mimeType", representation, adaptationSet) ?? string.Empty;
					string codecs = GetAttribute("codecs", representation, adaptationSet) ?? string.Empty;
					string contentType = GetAttribute("contentType", representation, adaptationSet) ?? string.Empty;
					Uri representationBase = ResolveBaseLink(setBase, representation);
					bool isSingleFile = IsSingleFile(period.Element, adaptationSet, representation);

					// Ids are required by the DASH standard; a representation without one can't be found again when the download starts.
					if (id.Length > 0)
					{
						representations.Add(new(
							id,
							Classify(contentType, mimeType, codecs),
							ParseLong(representation.Attribute("bandwidth")?.Value),
							(int)Math.Min(ParseLong(GetAttribute("width", representation, adaptationSet)), int.MaxValue),
							(int)Math.Min(ParseLong(GetAttribute("height", representation, adaptationSet)), int.MaxValue),
							mimeType,
							isSetProtected || Child(representation, "ContentProtection") is not null,
							adaptationSetIndex,
							isSingleFile ? representationBase : null,
							isSingleFile ? representationBase : GetSampleLink(period, adaptationSet, representation, representationBase, id)));
					}
				}

				adaptationSetIndex++;
			}

			return representations;
		}

		/// <summary>
		/// Lists a representation's pieces across every period that has it, so content split into periods comes out whole.
		/// </summary>
		internal MediaStreamTrackPlan BuildTrack(string representationId)
		{
			MediaStreamTrackPlan track = new();
			bool found = false;

			foreach (DashPeriod period in periods)
			{
				foreach (XElement adaptationSet in Children(period.Element, "AdaptationSet"))
				{
					foreach (XElement representation in Children(adaptationSet, "Representation"))
					{
						if (!string.Equals(representation.Attribute("id")?.Value, representationId, StringComparison.Ordinal))
						{
							continue;
						}

						if (Child(adaptationSet, "ContentProtection") is not null || Child(representation, "ContentProtection") is not null)
						{
							throw new NotSupportedException(EncryptedMessage);
						}

						found = true;
						AddPeriodPieces(track, period, adaptationSet, representation, representationId);
					}
				}
			}

			if (!found)
			{
				throw new InvalidDataException("The stream's manifest no longer lists the chosen quality.");
			}

			if (track.SingleFile is null && track.Pieces.Count == 0)
			{
				throw new InvalidDataException("The stream's manifest lists no segments for the chosen quality.");
			}

			return track;
		}

		private static bool IsSingleFile(XElement period, XElement adaptationSet, XElement representation) =>
			Child(representation, "SegmentTemplate") is null
			&& Child(adaptationSet, "SegmentTemplate") is null
			&& Child(period, "SegmentTemplate") is null
			&& Child(representation, "SegmentList") is null
			&& Child(adaptationSet, "SegmentList") is null;

		private static Uri? GetSampleLink(DashPeriod period, XElement adaptationSet, XElement representation, Uri representationBase, string id)
		{
			string? initialization = GetAttribute("initialization", Child(representation, "SegmentTemplate"), Child(adaptationSet, "SegmentTemplate"), Child(period.Element, "SegmentTemplate"));
			if (initialization is null)
			{
				return representationBase;
			}

			string bandwidth = representation.Attribute("bandwidth")?.Value ?? "0";
			return Uri.TryCreate(representationBase, FillTemplate(initialization, id, bandwidth, 0, 0), out Uri? sampleLink) ? sampleLink : representationBase;
		}

		private static string Classify(string contentType, string mimeType, string codecs)
		{
			if (contentType is "video" or "audio")
			{
				return contentType;
			}

			if (mimeType.StartsWith("video/", StringComparison.OrdinalIgnoreCase))
			{
				return "video";
			}

			if (mimeType.StartsWith("audio/", StringComparison.OrdinalIgnoreCase))
			{
				return "audio";
			}

			return codecs.Length == 0 ? string.Empty : HasVideoCodec(codecs) ? "video" : "audio";
		}

		private void AddPeriodPieces(MediaStreamTrackPlan track, DashPeriod period, XElement adaptationSet, XElement representation, string representationId)
		{
			Uri representationBase = ResolveBaseLink(ResolveBaseLink(period.BaseLink, adaptationSet), representation);
			string bandwidth = representation.Attribute("bandwidth")?.Value ?? "0";
			XElement? representationTemplate = Child(representation, "SegmentTemplate");
			XElement? setTemplate = Child(adaptationSet, "SegmentTemplate");
			XElement? periodTemplate = Child(period.Element, "SegmentTemplate");
			XElement? segmentList = Child(representation, "SegmentList") ?? Child(adaptationSet, "SegmentList");

			if (representationTemplate is not null || setTemplate is not null || periodTemplate is not null)
			{
				AddTemplatePieces(track, period, representationTemplate, setTemplate, periodTemplate, representationBase, representationId, bandwidth);
			}
			else if (segmentList is not null)
			{
				AddListPieces(track, period, segmentList, representationBase);
			}
			else
			{
				// SegmentBase or a bare BaseURL: the representation is one file, downloaded whole.
				if (track.SingleFile is not null || track.Pieces.Count > 0)
				{
					throw new NotSupportedException(UnsupportedMessage);
				}

				track.SingleFile = representationBase;
				track.DurationSeconds += period.DurationSeconds ?? DurationSeconds;
			}

			if (track.Pieces.Count > MaxPieces)
			{
				throw new InvalidDataException("The stream's manifest lists too many segments.");
			}
		}

		private static void AddTemplatePieces(MediaStreamTrackPlan track, DashPeriod period, XElement? representationTemplate, XElement? setTemplate, XElement? periodTemplate, Uri representationBase, string representationId, string bandwidth)
		{
			string media = GetAttribute("media", representationTemplate, setTemplate, periodTemplate)
				?? throw new InvalidDataException("The stream's manifest has a segment template without segments.");
			long timescale = Math.Max(1, ParseLong(GetAttribute("timescale", representationTemplate, setTemplate, periodTemplate)));
			long number = GetAttribute("startNumber", representationTemplate, setTemplate, periodTemplate) is { } startNumber
				&& long.TryParse(startNumber, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedNumber)
					? parsedNumber
					: 1;

			if (track.Initialization is null
				&& GetAttribute("initialization", representationTemplate, setTemplate, periodTemplate) is { } initialization)
			{
				track.Initialization = new(ResolveLink(representationBase, FillTemplate(initialization, representationId, bandwidth, number, 0)), 0, -1, 0);
			}

			XElement? timeline = Child(representationTemplate, "SegmentTimeline") ?? Child(setTemplate, "SegmentTimeline") ?? Child(periodTemplate, "SegmentTimeline");

			if (timeline is not null)
			{
				List<XElement> entries = Children(timeline, "S").ToList();
				long presentationTimeOffset = ParseLong(GetAttribute("presentationTimeOffset", representationTemplate, setTemplate, periodTemplate));
				long time = 0;

				for (int index = 0; index < entries.Count; index++)
				{
					XElement entry = entries[index];
					if (entry.Attribute("t") is { } startTime)
					{
						time = ParseLong(startTime.Value);
					}

					long duration = ParseLong(entry.Attribute("d")?.Value);
					if (duration <= 0)
					{
						throw new InvalidDataException("The stream's manifest has a segment without a length.");
					}

					long repeat = entry.Attribute("r") is { } repeatText
						&& long.TryParse(repeatText.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedRepeat)
							? parsedRepeat
							: 0;

					if (repeat < 0)
					{
						// A negative repeat count lasts until the next entry's start or the end of the period.
						long end = index + 1 < entries.Count && entries[index + 1].Attribute("t") is { } nextTime
							? ParseLong(nextTime.Value)
							: period.DurationSeconds is double seconds
								? presentationTimeOffset + (long)(seconds * timescale)
								: throw new InvalidDataException("The stream's manifest doesn't state its length.");
						repeat = Math.Max(0, ((end - time + duration - 1) / duration) - 1);
					}

					if (repeat >= MaxPieces)
					{
						throw new InvalidDataException("The stream's manifest lists too many segments.");
					}

					for (long repetition = 0; repetition <= repeat; repetition++)
					{
						track.Pieces.Add(new(ResolveLink(representationBase, FillTemplate(media, representationId, bandwidth, number, time)), 0, -1, duration / (double)timescale));
						track.DurationSeconds += duration / (double)timescale;
						time += duration;
						number++;
					}

					if (track.Pieces.Count > MaxPieces)
					{
						throw new InvalidDataException("The stream's manifest lists too many segments.");
					}
				}

				return;
			}

			long segmentDuration = ParseLong(GetAttribute("duration", representationTemplate, setTemplate, periodTemplate));
			if (segmentDuration <= 0 || period.DurationSeconds is not double periodSeconds)
			{
				throw new InvalidDataException("The stream's manifest doesn't state its segments' length.");
			}

			double count = Math.Ceiling((periodSeconds * timescale / segmentDuration) - 1e-9);
			if (count is < 1 or > MaxPieces)
			{
				throw new InvalidDataException("The stream's manifest lists too many segments.");
			}

			double secondsPerSegment = segmentDuration / (double)timescale;
			for (long index = 0; index < (long)count; index++)
			{
				track.Pieces.Add(new(ResolveLink(representationBase, FillTemplate(media, representationId, bandwidth, number, index * segmentDuration)), 0, -1, secondsPerSegment));
				number++;
			}

			track.DurationSeconds += periodSeconds;
		}

		private static void AddListPieces(MediaStreamTrackPlan track, DashPeriod period, XElement segmentList, Uri representationBase)
		{
			if (track.Initialization is null && Child(segmentList, "Initialization") is { } initialization)
			{
				Uri initializationLink = initialization.Attribute("sourceURL") is { } source ? ResolveLink(representationBase, source.Value) : representationBase;
				(long offset, long length) = ParseDashByteRange(initialization.Attribute("range")?.Value);
				track.Initialization = new(initializationLink, offset, length, 0);
			}

			long timescale = Math.Max(1, ParseLong(segmentList.Attribute("timescale")?.Value));
			double secondsPerSegment = ParseLong(segmentList.Attribute("duration")?.Value) / (double)timescale;
			int added = 0;

			foreach (XElement segment in Children(segmentList, "SegmentURL"))
			{
				Uri segmentLink = segment.Attribute("media") is { } media ? ResolveLink(representationBase, media.Value) : representationBase;
				(long offset, long length) = ParseDashByteRange(segment.Attribute("mediaRange")?.Value);
				track.Pieces.Add(new(segmentLink, offset, length, secondsPerSegment));
				added++;
			}

			track.DurationSeconds += secondsPerSegment > 0 ? secondsPerSegment * added : period.DurationSeconds ?? 0;
		}
	}

	#endregion
}

/// <summary>
/// A stretch of a downloaded stream inside the download's part file.
/// </summary>
internal sealed class MediaStreamRegion(long offset, long length)
{
	internal long Offset => offset;

	internal long Length => length;
}

/// <summary>
/// Joins the downloaded pieces of an adaptive stream into one file that every player opens.
/// Fragmented MP4 tracks (HLS and DASH) and MPEG-TS with H.264 and AAC (HLS) are rewritten as a regular MP4 with
/// complete sample tables, interleaved and kept in sync through edit lists. The samples are copied unchanged, so no quality is lost.
/// MPEG-TS with other codecs is saved as MPEG-TS, which players open as well.
/// </summary>
internal static class MediaCaptureMuxer
{
	private const string TruncatedMessage = "A downloaded piece of the stream is incomplete.";
	private const uint MovieTimescale = 1000;
	private const long Mask33 = (1L << 33) - 1;
	private const int TsPacketSize = 188;

	// Samples of each track are written in runs of about half a second, so players read audio and video from nearby places.
	private const double InterleaveSeconds = 0.5;

	private static readonly int[] AacSampleRates = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];

	/// <summary>
	/// Writes the stream's tracks into one file.
	/// </summary>
	/// <param name="partFilePath">The file holding the downloaded pieces.</param>
	/// <param name="sources">For each downloaded track, its pieces in playback order.</param>
	/// <param name="outputPath">The file to create.</param>
	/// <param name="cancellationToken">Stops the work.</param>
	/// <returns>True for an MP4 file; false when the stream was kept as MPEG-TS because its codecs don't go into MP4 here.</returns>
	internal static bool Assemble(string partFilePath, List<List<MediaStreamRegion>> sources, string outputPath, CancellationToken cancellationToken)
	{
		using SafeFileHandle partFile = File.OpenHandle(partFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
		List<SampleSource> sampleSources = new(sources.Count);

		foreach (List<MediaStreamRegion> regions in sources)
		{
			RegionReader reader = new(partFile, regions);
			SampleSource source = DetectContainer(reader) switch
			{
				Container.TransportStream => new TransportStreamSource(reader),
				Container.Adts => new AdtsSource(reader),
				_ => new Mp4Source(reader)
			};

			if (source is TransportStreamSource transportStream && !transportStream.CanRemux())
			{
				if (sources.Count != 1)
				{
					throw new NotSupportedException("The stream's video and audio use codecs that can't be combined into one file here.");
				}

				CopyTransportStream(reader, outputPath, cancellationToken);
				return false;
			}

			sampleSources.Add(source);
		}

		List<OutputTrack> tracks = [];
		foreach (SampleSource source in sampleSources)
		{
			tracks.AddRange(source.Open());
		}

		using FileStream output = new(outputPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None, bufferSize: 1 << 20);
		WriteMovie(output, sampleSources, tracks, cancellationToken);
		return true;
	}

	private enum Container
	{
		Mp4,
		TransportStream,
		Adts
	}

	private static Container DetectContainer(RegionReader reader)
	{
		Span<byte> header = stackalloc byte[8];
		if (reader.Length < header.Length)
		{
			throw new InvalidDataException(TruncatedMessage);
		}

		reader.Read(0, header);

		if (header[0] == 0x47)
		{
			return Container.TransportStream;
		}

		// Packed audio segments start with an ID3 tag that holds their timestamp, or directly with an ADTS frame.
		if (header.StartsWith("ID3"u8) || (header[0] == 0xFF && (header[1] & 0xF6) == 0xF0))
		{
			return Container.Adts;
		}

		// Some sites disguise MPEG-TS segments as pictures by putting an image header in front of them, which their players
		// skip. MP4 data always starts with a box, so anything else is checked for MPEG-TS packets further in.
		return !IsBoxHeader(header) && HasTransportStreamPackets(reader) ? Container.TransportStream : Container.Mp4;
	}

	/// <summary>
	/// Whether the bytes start like an MP4 box: a size and a four-character type of letters, digits or spaces.
	/// </summary>
	private static bool IsBoxHeader(ReadOnlySpan<byte> header)
	{
		foreach (byte character in header[4..8])
		{
			if (!(char.IsAsciiLetterOrDigit((char)character) || character == (byte)' '))
			{
				return false;
			}
		}

		return true;
	}

	/// <summary>
	/// Looks for three MPEG-TS packets in a row within the first 64 KB.
	/// </summary>
	private static bool HasTransportStreamPackets(RegionReader reader)
	{
		byte[] head = new byte[(int)Math.Min(64 * 1024, reader.Length)];
		reader.Read(0, head);

		for (int index = 0; index + (TsPacketSize * 2) < head.Length; index++)
		{
			if (head[index] == 0x47 && head[index + TsPacketSize] == 0x47 && head[index + (TsPacketSize * 2)] == 0x47)
			{
				return true;
			}
		}

		return false;
	}

	private static void CopyTransportStream(RegionReader reader, string outputPath, CancellationToken cancellationToken)
	{
		using FileStream output = new(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 1 << 20);
		byte[] buffer = new byte[1 << 20];

		for (long position = 0; position < reader.Length;)
		{
			cancellationToken.ThrowIfCancellationRequested();
			int count = (int)Math.Min(buffer.Length, reader.Length - position);
			reader.Read(position, buffer.AsSpan(0, count));
			output.Write(buffer, 0, count);
			position += count;
		}
	}

	private static void WriteMovie(FileStream output, List<SampleSource> sources, List<OutputTrack> tracks, CancellationToken cancellationToken)
	{
		BoxWriter header = new();
		int fileType = header.Start("ftyp"u8);
		header.Bytes("isom"u8);
		header.UInt32(512);
		header.Bytes("isomiso2mp41"u8);
		header.End(fileType);

		// The media data box takes the 64-bit size form, because the final size is only known at the end.
		header.UInt32(1);
		header.Bytes("mdat"u8);
		header.UInt64(0);
		output.Write(header.Span);

		long mediaDataStart = header.Length - 16;
		long position = header.Length;
		byte[] buffer = new byte[256 * 1024];
		SampleSource? current = null;
		double windowEnd = 0;
		int writtenSamples = 0;

		while (true)
		{
			if ((++writtenSamples & 0x3FF) == 0)
			{
				cancellationToken.ThrowIfCancellationRequested();
			}

			SampleSource? next = null;
			double nextTime = 0;

			foreach (SampleSource source in sources)
			{
				if (source.PeekTime() is double time && (next is null || time < nextTime))
				{
					next = source;
					nextTime = time;
				}
			}

			if (next is null)
			{
				break;
			}

			if (current is not null && !ReferenceEquals(current, next) && current.PeekTime() is double currentTime && currentTime < windowEnd)
			{
				next = current;
			}
			else if (!ReferenceEquals(current, next))
			{
				current = next;
				windowEnd = nextTime + InterleaveSeconds;
			}

			MediaSample sample = next.Take();
			int size = sample.Data.IsEmpty ? sample.Size : sample.Data.Length;

			if (!sample.Data.IsEmpty)
			{
				output.Write(sample.Data.Span);
			}
			else if (size > 0)
			{
				if (buffer.Length < size)
				{
					buffer = new byte[Math.Max(size, buffer.Length * 2)];
				}

				next.ReadSampleData(sample, buffer.AsSpan(0, size));
				output.Write(buffer, 0, size);
			}

			sample.Track.Add(sample, size, position);
			position += size;
		}

		_ = output.Seek(mediaDataStart + 8, SeekOrigin.Begin);
		Span<byte> mediaDataSize = stackalloc byte[8];
		BinaryPrimitives.WriteUInt64BigEndian(mediaDataSize, checked((ulong)(position - mediaDataStart)));
		output.Write(mediaDataSize);
		_ = output.Seek(position, SeekOrigin.Begin);

		List<OutputTrack> usedTracks = [];
		foreach (OutputTrack track in tracks)
		{
			if (track.Sizes.Count > 0 && !track.SampleDescription.IsEmpty && track.Timescale > 0)
			{
				usedTracks.Add(track);
			}
		}

		if (usedTracks.Count == 0)
		{
			throw new InvalidDataException("The stream has no audio or video samples.");
		}

		// Video first, as players expect.
		usedTracks.Sort(static (first, second) => second.IsVideo.CompareTo(first.IsVideo));
		output.Write(BuildMovieBox(usedTracks).Span);
	}

	#region Movie box

	private static BoxWriter BuildMovieBox(List<OutputTrack> tracks)
	{
		// Each track starts where the source presented its first sample, so audio and video stay in sync.
		// Sources that don't state their start (packed audio without a timestamp) start with the earliest track.
		double? earliestStart = null;
		double? latestStart = null;

		foreach (OutputTrack track in tracks)
		{
			track.ResolveStart();
			if (track.StartSeconds is double start)
			{
				earliestStart = earliestStart is double earliest ? Math.Min(earliest, start) : start;
				latestStart = latestStart is double latest ? Math.Max(latest, start) : start;
			}
		}

		// Starts far apart come from unrelated clocks rather than from the content, so the tracks then all start at zero.
		bool keepOffsets = earliestStart is not null && latestStart - earliestStart <= 30;

		BoxWriter writer = new();
		int movie = writer.Start("moov"u8);
		int movieHeaderPosition = writer.Length;
		WriteMovieHeader(writer, 0, tracks.Count);

		ulong movieDuration = 0;
		for (int index = 0; index < tracks.Count; index++)
		{
			OutputTrack track = tracks[index];
			double offsetSeconds = keepOffsets && track.StartSeconds is double start && earliestStart is double earliest ? start - earliest : 0;
			ulong emptyDuration = offsetSeconds >= 0.001 ? (ulong)Math.Round(offsetSeconds * MovieTimescale) : 0;
			ulong presentedDuration = (ulong)(Math.Max(0, track.CompositionEnd - track.MediaStart) * (decimal)MovieTimescale / track.Timescale);
			movieDuration = Math.Max(movieDuration, emptyDuration + presentedDuration);
			WriteTrack(writer, track, checked((uint)(index + 1)), emptyDuration, presentedDuration);
		}

		// The movie header was written before the durations were known.
		BoxWriter movieHeader = new();
		WriteMovieHeader(movieHeader, movieDuration, tracks.Count);
		writer.Overwrite(movieHeaderPosition, movieHeader.Span);

		writer.End(movie);
		return writer;
	}

	private static readonly uint[] UnityMatrix = [0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000];

	private static void WriteMovieHeader(BoxWriter writer, ulong duration, int trackCount)
	{
		int box = writer.StartFull("mvhd"u8, 1, 0);
		writer.UInt64(0);
		writer.UInt64(0);
		writer.UInt32(MovieTimescale);
		writer.UInt64(duration);
		writer.UInt32(0x00010000);
		writer.UInt16(0x0100);
		writer.Zeros(10);
		WriteMatrix(writer);
		writer.Zeros(24);
		writer.UInt32(checked((uint)(trackCount + 1)));
		writer.End(box);
	}

	private static void WriteMatrix(BoxWriter writer)
	{
		foreach (uint value in UnityMatrix)
		{
			writer.UInt32(value);
		}
	}

	private static void WriteTrack(BoxWriter writer, OutputTrack track, uint trackId, ulong emptyDuration, ulong presentedDuration)
	{
		int trackBox = writer.Start("trak"u8);

		int trackHeader = writer.StartFull("tkhd"u8, 1, 3);
		writer.UInt64(0);
		writer.UInt64(0);
		writer.UInt32(trackId);
		writer.UInt32(0);
		writer.UInt64(emptyDuration + presentedDuration);
		writer.Zeros(8);
		writer.UInt16(0);
		writer.UInt16(0);
		writer.UInt16(track.IsVideo ? 0 : 0x0100);
		writer.UInt16(0);
		WriteMatrix(writer);
		writer.UInt32(track.IsVideo ? track.Width : 0);
		writer.UInt32(track.IsVideo ? track.Height : 0);
		writer.End(trackHeader);

		int edits = writer.Start("edts"u8);
		int editList = writer.StartFull("elst"u8, 1, 0);
		writer.UInt32(emptyDuration > 0 ? 2u : 1u);
		if (emptyDuration > 0)
		{
			writer.UInt64(emptyDuration);
			writer.Int64(-1);
			writer.UInt16(1);
			writer.UInt16(0);
		}

		writer.UInt64(presentedDuration);
		writer.Int64(track.MediaStart);
		writer.UInt16(1);
		writer.UInt16(0);
		writer.End(editList);
		writer.End(edits);

		int media = writer.Start("mdia"u8);
		int mediaHeader = writer.StartFull("mdhd"u8, 1, 0);
		writer.UInt64(0);
		writer.UInt64(0);
		writer.UInt32(track.Timescale);
		writer.UInt64(checked((ulong)track.MediaDuration));
		writer.UInt16(track.Language);
		writer.UInt16(0);
		writer.End(mediaHeader);

		int handler = writer.StartFull("hdlr"u8, 0, 0);
		writer.UInt32(0);
		writer.Bytes(track.IsVideo ? "vide"u8 : "soun"u8);
		writer.Zeros(12);
		writer.Bytes(track.IsVideo ? "VideoHandler\0"u8 : "SoundHandler\0"u8);
		writer.End(handler);

		int mediaInformation = writer.Start("minf"u8);
		if (track.IsVideo)
		{
			int videoHeader = writer.StartFull("vmhd"u8, 0, 1);
			writer.Zeros(8);
			writer.End(videoHeader);
		}
		else
		{
			int soundHeader = writer.StartFull("smhd"u8, 0, 0);
			writer.Zeros(4);
			writer.End(soundHeader);
		}

		int dataInformation = writer.Start("dinf"u8);
		int dataReference = writer.StartFull("dref"u8, 0, 0);
		writer.UInt32(1);
		int selfReference = writer.StartFull("url "u8, 0, 1);
		writer.End(selfReference);
		writer.End(dataReference);
		writer.End(dataInformation);

		int sampleTable = writer.Start("stbl"u8);
		writer.Bytes(track.SampleDescription.Span);
		WriteTimeToSample(writer, track);
		WriteCompositionOffsets(writer, track);
		WriteSyncSamples(writer, track);
		WriteChunks(writer, track);
		writer.End(sampleTable);

		writer.End(mediaInformation);
		writer.End(media);
		writer.End(trackBox);
	}

	private static void WriteTimeToSample(BoxWriter writer, OutputTrack track)
	{
		List<(uint Count, uint Value)> runs = [];
		foreach (long duration in track.Durations)
		{
			AppendRun(runs, (uint)Math.Clamp(duration, 0, uint.MaxValue));
		}

		int box = writer.StartFull("stts"u8, 0, 0);
		writer.UInt32(checked((uint)runs.Count));
		foreach ((uint count, uint value) in runs)
		{
			writer.UInt32(count);
			writer.UInt32(value);
		}

		writer.End(box);
	}

	private static void WriteCompositionOffsets(BoxWriter writer, OutputTrack track)
	{
		bool hasOffsets = false;
		bool hasNegative = false;
		foreach (int offset in track.CompositionOffsets)
		{
			hasOffsets |= offset != 0;
			hasNegative |= offset < 0;
		}

		if (!hasOffsets)
		{
			return;
		}

		List<(uint Count, uint Value)> runs = [];
		foreach (int offset in track.CompositionOffsets)
		{
			AppendRun(runs, unchecked((uint)offset));
		}

		// Version 1 stores the offsets as signed values.
		int box = writer.StartFull("ctts"u8, hasNegative ? (byte)1 : (byte)0, 0);
		writer.UInt32(checked((uint)runs.Count));
		foreach ((uint count, uint value) in runs)
		{
			writer.UInt32(count);
			writer.UInt32(value);
		}

		writer.End(box);
	}

	private static void AppendRun(List<(uint Count, uint Value)> runs, uint value)
	{
		if (runs.Count > 0 && runs[^1].Value == value)
		{
			runs[^1] = (runs[^1].Count + 1, value);
		}
		else
		{
			runs.Add((1, value));
		}
	}

	private static void WriteSyncSamples(BoxWriter writer, OutputTrack track)
	{
		int syncCount = 0;
		foreach (bool isSync in track.SyncSamples)
		{
			if (isSync)
			{
				syncCount++;
			}
		}

		// Without this box every sample is a sync sample, as in audio tracks.
		if (syncCount == track.SyncSamples.Count)
		{
			return;
		}

		int box = writer.StartFull("stss"u8, 0, 0);
		writer.UInt32(checked((uint)syncCount));
		for (int index = 0; index < track.SyncSamples.Count; index++)
		{
			if (track.SyncSamples[index])
			{
				writer.UInt32(checked((uint)(index + 1)));
			}
		}

		writer.End(box);
	}

	/// <summary>
	/// A chunk is a run of the track's samples that lie next to each other in the file.
	/// </summary>
	private static void WriteChunks(BoxWriter writer, OutputTrack track)
	{
		List<long> chunkOffsets = [];
		List<uint> chunkSampleCounts = [];
		long previousEnd = -1;

		for (int index = 0; index < track.Sizes.Count; index++)
		{
			long offset = track.Offsets[index];
			if (offset == previousEnd && chunkSampleCounts.Count > 0)
			{
				chunkSampleCounts[^1]++;
			}
			else
			{
				chunkOffsets.Add(offset);
				chunkSampleCounts.Add(1);
			}

			previousEnd = offset + track.Sizes[index];
		}

		List<(uint FirstChunk, uint SampleCount)> sampleToChunk = [];
		for (int index = 0; index < chunkSampleCounts.Count; index++)
		{
			if (sampleToChunk.Count == 0 || sampleToChunk[^1].SampleCount != chunkSampleCounts[index])
			{
				sampleToChunk.Add((checked((uint)(index + 1)), chunkSampleCounts[index]));
			}
		}

		int sampleToChunkBox = writer.StartFull("stsc"u8, 0, 0);
		writer.UInt32(checked((uint)sampleToChunk.Count));
		foreach ((uint firstChunk, uint sampleCount) in sampleToChunk)
		{
			writer.UInt32(firstChunk);
			writer.UInt32(sampleCount);
			writer.UInt32(1);
		}

		writer.End(sampleToChunkBox);

		int sampleSizeBox = writer.StartFull("stsz"u8, 0, 0);
		writer.UInt32(0);
		writer.UInt32(checked((uint)track.Sizes.Count));
		foreach (int size in track.Sizes)
		{
			writer.UInt32(checked((uint)size));
		}

		writer.End(sampleSizeBox);

		// 32-bit chunk offsets are the most widely supported; files past 4 GB need the 64-bit form.
		bool needsLargeOffsets = chunkOffsets.Count > 0 && chunkOffsets[^1] > uint.MaxValue;
		int chunkOffsetBox = writer.StartFull(needsLargeOffsets ? "co64"u8 : "stco"u8, 0, 0);
		writer.UInt32(checked((uint)chunkOffsets.Count));
		foreach (long offset in chunkOffsets)
		{
			if (needsLargeOffsets)
			{
				writer.UInt64(checked((ulong)offset));
			}
			else
			{
				writer.UInt32(checked((uint)offset));
			}
		}

		writer.End(chunkOffsetBox);
	}

	#endregion

	#region Codec configuration

	/// <summary>
	/// Builds the sample description of an H.264 track from its sequence and picture parameter sets.
	/// </summary>
	private static byte[] BuildAvcSampleDescription(byte[] sequenceParameterSet, byte[] pictureParameterSet, out int width, out int height)
	{
		SequenceParameterSet sps = SequenceParameterSet.Parse(sequenceParameterSet);
		width = sps.Width;
		height = sps.Height;

		BoxWriter writer = new();
		int sampleDescription = writer.StartFull("stsd"u8, 0, 0);
		writer.UInt32(1);

		int entry = writer.Start("avc1"u8);
		writer.Zeros(6);
		writer.UInt16(1);
		writer.Zeros(16);
		writer.UInt16(Math.Clamp(width, 0, ushort.MaxValue));
		writer.UInt16(Math.Clamp(height, 0, ushort.MaxValue));
		writer.UInt32(0x00480000);
		writer.UInt32(0x00480000);
		writer.UInt32(0);
		writer.UInt16(1);
		writer.Zeros(32);
		writer.UInt16(0x0018);
		writer.UInt16(0xFFFF);

		int configuration = writer.Start("avcC"u8);
		writer.UInt8(1);
		writer.UInt8(sequenceParameterSet[1]);
		writer.UInt8(sequenceParameterSet[2]);
		writer.UInt8(sequenceParameterSet[3]);
		writer.UInt8(0xFF);
		writer.UInt8(0xE1);
		writer.UInt16(sequenceParameterSet.Length);
		writer.Bytes(sequenceParameterSet);
		writer.UInt8(1);
		writer.UInt16(pictureParameterSet.Length);
		writer.Bytes(pictureParameterSet);

		// The High profiles add their chroma format and bit depths.
		if (sps.ProfileIndication is 100 or 110 or 122 or 144)
		{
			writer.UInt8(checked((byte)(0xFC | (sps.ChromaFormat & 0x03))));
			writer.UInt8(checked((byte)(0xF8 | (sps.LumaBitDepthMinus8 & 0x07))));
			writer.UInt8(checked((byte)(0xF8 | (sps.ChromaBitDepthMinus8 & 0x07))));
			writer.UInt8(0);
		}

		writer.End(configuration);
		writer.End(entry);
		writer.End(sampleDescription);
		return writer.Span.ToArray();
	}

	/// <summary>
	/// Builds the sample description of an AAC track from the values in its ADTS headers.
	/// </summary>
	private static byte[] BuildAacSampleDescription(int objectType, int sampleRateIndex, int channelConfiguration)
	{
		BoxWriter writer = new();
		int sampleDescription = writer.StartFull("stsd"u8, 0, 0);
		writer.UInt32(1);

		int entry = writer.Start("mp4a"u8);
		writer.Zeros(6);
		writer.UInt16(1);
		writer.Zeros(8);
		writer.UInt16(channelConfiguration switch
		{
			0 => 2,
			7 => 8,
			_ => channelConfiguration
		});
		writer.UInt16(16);
		writer.Zeros(4);

		// The field holds 16.16 fixed point. Rates above 65535 Hz don't fit, and decoders take the rate from the configuration below.
		int sampleRate = AacSampleRates[sampleRateIndex];
		writer.UInt32(sampleRate <= ushort.MaxValue ? (uint)sampleRate << 16 : 0);

		// AudioSpecificConfig: 5 bits object type, 4 bits sample rate index, 4 bits channel configuration.
		byte firstConfigurationByte = checked((byte)(((objectType & 0x1F) << 3) | ((sampleRateIndex & 0x0F) >> 1)));
		byte secondConfigurationByte = checked((byte)(((sampleRateIndex & 0x01) << 7) | ((channelConfiguration & 0x0F) << 3)));

		int descriptorBox = writer.StartFull("esds"u8, 0, 0);
		writer.UInt8(0x03);
		writer.UInt8(25);
		writer.UInt16(0);
		writer.UInt8(0);
		writer.UInt8(0x04);
		writer.UInt8(17);
		writer.UInt8(0x40);
		writer.UInt8(0x15);
		writer.Zeros(3);
		writer.UInt32(0);
		writer.UInt32(0);
		writer.UInt8(0x05);
		writer.UInt8(2);
		writer.UInt8(firstConfigurationByte);
		writer.UInt8(secondConfigurationByte);
		writer.UInt8(0x06);
		writer.UInt8(1);
		writer.UInt8(0x02);
		writer.End(descriptorBox);

		writer.End(entry);
		writer.End(sampleDescription);
		return writer.Span.ToArray();
	}

	/// <summary>
	/// The values of an H.264 sequence parameter set that the MP4 sample description needs.
	/// </summary>
	private sealed class SequenceParameterSet(int profileIndication, int chromaFormat, int lumaBitDepthMinus8, int chromaBitDepthMinus8, int width, int height)
	{
		internal int ProfileIndication => profileIndication;
		internal int ChromaFormat => chromaFormat;
		internal int LumaBitDepthMinus8 => lumaBitDepthMinus8;
		internal int ChromaBitDepthMinus8 => chromaBitDepthMinus8;
		internal int Width => width;
		internal int Height => height;

		internal static SequenceParameterSet Parse(byte[] unit)
		{
			if (unit.Length < 4)
			{
				throw new InvalidDataException("The stream's H.264 parameters are incomplete.");
			}

			BitReader reader = new(unit.AsSpan(1));
			int profile = reader.ReadBits(8);
			_ = reader.ReadBits(16);
			_ = reader.ReadExpGolomb();
			int chromaFormat = 1;
			int lumaBitDepthMinus8 = 0;
			int chromaBitDepthMinus8 = 0;

			if (profile is 100 or 110 or 122 or 244 or 44 or 83 or 86 or 118 or 128 or 138 or 139 or 134 or 135)
			{
				chromaFormat = reader.ReadExpGolomb();
				if (chromaFormat == 3)
				{
					_ = reader.ReadBits(1);
				}

				lumaBitDepthMinus8 = reader.ReadExpGolomb();
				chromaBitDepthMinus8 = reader.ReadExpGolomb();
				_ = reader.ReadBits(1);

				if (reader.ReadBits(1) == 1)
				{
					SkipScalingLists(reader, chromaFormat == 3 ? 12 : 8);
				}
			}

			_ = reader.ReadExpGolomb();
			int pictureOrderCountType = reader.ReadExpGolomb();
			if (pictureOrderCountType == 0)
			{
				_ = reader.ReadExpGolomb();
			}
			else if (pictureOrderCountType == 1)
			{
				_ = reader.ReadBits(1);
				_ = reader.ReadSignedExpGolomb();
				_ = reader.ReadSignedExpGolomb();
				int cycleLength = reader.ReadExpGolomb();
				for (int index = 0; index < cycleLength; index++)
				{
					_ = reader.ReadSignedExpGolomb();
				}
			}

			_ = reader.ReadExpGolomb();
			_ = reader.ReadBits(1);
			int widthInMacroblocks = reader.ReadExpGolomb() + 1;
			int heightInMapUnits = reader.ReadExpGolomb() + 1;
			int frameMacroblocksOnly = reader.ReadBits(1);
			if (frameMacroblocksOnly == 0)
			{
				_ = reader.ReadBits(1);
			}

			_ = reader.ReadBits(1);
			int cropLeft = 0;
			int cropRight = 0;
			int cropTop = 0;
			int cropBottom = 0;

			if (reader.ReadBits(1) == 1)
			{
				cropLeft = reader.ReadExpGolomb();
				cropRight = reader.ReadExpGolomb();
				cropTop = reader.ReadExpGolomb();
				cropBottom = reader.ReadExpGolomb();
			}

			int cropUnitX = chromaFormat is 1 or 2 ? 2 : 1;
			int cropUnitY = (chromaFormat == 1 ? 2 : 1) * (2 - frameMacroblocksOnly);
			int width = (widthInMacroblocks * 16) - (cropUnitX * (cropLeft + cropRight));
			int height = ((2 - frameMacroblocksOnly) * heightInMapUnits * 16) - (cropUnitY * (cropTop + cropBottom));

			return new(profile, chromaFormat, lumaBitDepthMinus8, chromaBitDepthMinus8, Math.Max(0, width), Math.Max(0, height));
		}

		private static void SkipScalingLists(BitReader reader, int count)
		{
			for (int list = 0; list < count; list++)
			{
				if (reader.ReadBits(1) == 0)
				{
					continue;
				}

				int size = list < 6 ? 16 : 64;
				int lastScale = 8;
				int nextScale = 8;

				for (int index = 0; index < size; index++)
				{
					if (nextScale != 0)
					{
						nextScale = (lastScale + reader.ReadSignedExpGolomb() + 256) % 256;
					}

					lastScale = nextScale == 0 ? lastScale : nextScale;
				}
			}
		}
	}

	/// <summary>
	/// Reads the bits of an H.264 parameter set after removing its emulation prevention bytes.
	/// </summary>
	private sealed class BitReader
	{
		private readonly byte[] _data;
		private int _bitPosition;

		internal BitReader(ReadOnlySpan<byte> unit)
		{
			byte[] data = new byte[unit.Length];
			int length = 0;
			int zeros = 0;

			foreach (byte value in unit)
			{
				if (zeros >= 2 && value == 0x03)
				{
					zeros = 0;
					continue;
				}

				data[length++] = value;
				zeros = value == 0 ? zeros + 1 : 0;
			}

			_data = data.AsSpan(0, length).ToArray();
		}

		internal int ReadBits(int count)
		{
			int value = 0;
			for (int index = 0; index < count; index++)
			{
				if (_bitPosition >= _data.Length * 8)
				{
					throw new InvalidDataException("The stream's H.264 parameters are incomplete.");
				}

				int bit = (_data[_bitPosition >> 3] >> (7 - (_bitPosition & 7))) & 1;
				value = (value << 1) | bit;
				_bitPosition++;
			}

			return value;
		}

		internal int ReadExpGolomb()
		{
			int leadingZeros = 0;
			while (ReadBits(1) == 0)
			{
				if (++leadingZeros > 30)
				{
					throw new InvalidDataException("The stream's H.264 parameters are invalid.");
				}
			}

			return (1 << leadingZeros) - 1 + ReadBits(leadingZeros);
		}

		internal int ReadSignedExpGolomb()
		{
			int code = ReadExpGolomb();
			return (code & 1) == 1 ? (code + 1) / 2 : -(code / 2);
		}
	}

	#endregion

	#region Output

	/// <summary>
	/// A track of the output file and the table of its samples.
	/// </summary>
	private sealed class OutputTrack(bool isVideo)
	{
		private bool _hasSamples;

		internal bool IsVideo => isVideo;
		internal uint Timescale { get; set; }
		internal ReadOnlyMemory<byte> SampleDescription { get; set; }

		/// <summary>
		/// Display size in 16.16 fixed point.
		/// </summary>
		internal uint Width { get; set; }
		internal uint Height { get; set; }

		/// <summary>
		/// ISO 639-2 code packed into 15 bits; "und" by default.
		/// </summary>
		internal ushort Language { get; set; } = 0x55C4;

		/// <summary>
		/// The media time the source's edit list starts presenting at, which skips encoder delay such as AAC priming.
		/// </summary>
		internal long? SourceEditMediaTime { get; set; }

		/// <summary>
		/// When the source presents the track's first sample, in seconds on the source's clock.
		/// </summary>
		internal double? StartSeconds { get; set; }

		internal bool IsStartKnown { get; set; } = true;

		internal long FirstDecodeTime { get; private set; }
		internal long FirstCompositionOffset { get; private set; }

		/// <summary>
		/// Where presentation starts on the output's media timeline, which begins at the first sample.
		/// </summary>
		internal long MediaStart { get; private set; }

		/// <summary>
		/// The end of the last presented sample on the output's media timeline.
		/// </summary>
		internal long CompositionEnd { get; private set; }

		internal long MediaDuration { get; private set; }

		internal List<int> Sizes { get; } = [];
		internal List<long> Durations { get; } = [];
		internal List<int> CompositionOffsets { get; } = [];
		internal List<bool> SyncSamples { get; } = [];
		internal List<long> Offsets { get; } = [];

		internal void Add(MediaSample sample, int size, long offset)
		{
			if (!_hasSamples)
			{
				_hasSamples = true;
				FirstDecodeTime = sample.DecodeTime;
				FirstCompositionOffset = sample.CompositionOffset;
			}

			int compositionOffset = (int)Math.Clamp(sample.CompositionOffset, int.MinValue, int.MaxValue);
			long duration = Math.Max(0, sample.Duration);
			CompositionEnd = Math.Max(CompositionEnd, MediaDuration + compositionOffset + duration);
			MediaDuration += duration;

			Sizes.Add(size);
			Durations.Add(duration);
			CompositionOffsets.Add(compositionOffset);
			SyncSamples.Add(sample.IsSync);
			Offsets.Add(offset);
		}

		/// <summary>
		/// Lengthens the last sample written. A source's next fragment reads its samples only after the previous ones were
		/// written, so a gap before that fragment is closed here, which keeps the later samples at their time.
		/// </summary>
		internal void ExtendLastDuration(long extra)
		{
			if (Durations.Count == 0 || extra <= 0)
			{
				return;
			}

			Durations[^1] += extra;
			MediaDuration += extra;
			CompositionEnd = Math.Max(CompositionEnd, MediaDuration + CompositionOffsets[^1]);
		}

		/// <summary>
		/// Works out where presentation starts, from the source's edit list when it has one and from the first sample otherwise.
		/// </summary>
		internal void ResolveStart()
		{
			long firstComposition = FirstDecodeTime + FirstCompositionOffset;

			if (SourceEditMediaTime is long editMediaTime)
			{
				long visible = Math.Max(firstComposition, editMediaTime);
				MediaStart = visible - FirstDecodeTime;
				if (StartSeconds is null && IsStartKnown)
				{
					StartSeconds = (visible - editMediaTime) / (double)Timescale;
				}
			}
			else
			{
				MediaStart = Math.Max(0, FirstCompositionOffset);
				if (StartSeconds is null && IsStartKnown)
				{
					StartSeconds = firstComposition / (double)Timescale;
				}
			}
		}
	}

	/// <summary>
	/// A sample on its way to the output. Its data is either held in memory or read from the source when written.
	/// </summary>
	private sealed class MediaSample(OutputTrack track, long decodeTime, long duration, long compositionOffset, bool isSync)
	{
		internal OutputTrack Track => track;
		internal long DecodeTime => decodeTime;
		internal long Duration => duration;
		internal long CompositionOffset => compositionOffset;
		internal bool IsSync => isSync;
		internal ReadOnlyMemory<byte> Data { get; init; }
		internal long Position { get; init; }
		internal int Size { get; init; }
	}

	/// <summary>
	/// Grows a byte buffer that boxes are written into. Box sizes are filled in when each box ends.
	/// </summary>
	private sealed class BoxWriter
	{
		private byte[] _data = new byte[4096];

		internal int Length { get; private set; }

		internal ReadOnlySpan<byte> Span => _data.AsSpan(0, Length);

		internal int Start(ReadOnlySpan<byte> type)
		{
			int start = Length;
			UInt32(0);
			Bytes(type);
			return start;
		}

		internal int StartFull(ReadOnlySpan<byte> type, byte version, uint flags)
		{
			int start = Start(type);
			UInt32(((uint)version << 24) | (flags & 0x00FFFFFF));
			return start;
		}

		internal void End(int start) => BinaryPrimitives.WriteUInt32BigEndian(_data.AsSpan(start, 4), checked((uint)(Length - start)));

		internal void Overwrite(int position, ReadOnlySpan<byte> value) => value.CopyTo(_data.AsSpan(position, value.Length));

		internal void UInt8(byte value) => Reserve(1)[0] = value;

		internal void UInt16(int value) => BinaryPrimitives.WriteUInt16BigEndian(Reserve(2), checked((ushort)value));

		internal void UInt32(uint value) => BinaryPrimitives.WriteUInt32BigEndian(Reserve(4), value);

		internal void UInt64(ulong value) => BinaryPrimitives.WriteUInt64BigEndian(Reserve(8), value);

		internal void Int64(long value) => BinaryPrimitives.WriteInt64BigEndian(Reserve(8), value);

		internal void Bytes(ReadOnlySpan<byte> value) => value.CopyTo(Reserve(value.Length));

		internal void Zeros(int count) => Reserve(count).Clear();

		private Span<byte> Reserve(int count)
		{
			if (Length + count > _data.Length)
			{
				Array.Resize(ref _data, Math.Max(_data.Length * 2, Length + count));
			}

			Span<byte> span = _data.AsSpan(Length, count);
			Length += count;
			return span;
		}
	}

	#endregion

	#region Readers

	/// <summary>
	/// Reads a track's pieces as one continuous stream, wherever they landed in the part file.
	/// </summary>
	private sealed class RegionReader
	{
		private readonly SafeFileHandle _file;
		private readonly List<MediaStreamRegion> _regions = [];
		private readonly List<long> _starts = [];

		internal RegionReader(SafeFileHandle file, List<MediaStreamRegion> regions)
		{
			_file = file;
			long length = 0;

			// Empty pieces are left out, so every position belongs to exactly one region.
			foreach (MediaStreamRegion region in regions)
			{
				if (region.Length > 0)
				{
					_starts.Add(length);
					_regions.Add(region);
					length += region.Length;
				}
			}

			Length = length;
		}

		internal long Length { get; }

		internal void Read(long position, Span<byte> destination)
		{
			if (position < 0 || position > Length - destination.Length)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			while (!destination.IsEmpty)
			{
				int index = FindRegion(position);
				MediaStreamRegion region = _regions[index];
				long offsetInRegion = position - _starts[index];
				int count = (int)Math.Min(destination.Length, region.Length - offsetInRegion);
				int read = RandomAccess.Read(_file, destination[..count], region.Offset + offsetInRegion);
				if (read <= 0)
				{
					throw new InvalidDataException(TruncatedMessage);
				}

				destination = destination[read..];
				position += read;
			}
		}

		private int FindRegion(long position)
		{
			int low = 0;
			int high = _starts.Count - 1;

			while (low < high)
			{
				int middle = (low + high + 1) / 2;
				if (_starts[middle] <= position)
				{
					low = middle;
				}
				else
				{
					high = middle - 1;
				}
			}

			return low;
		}
	}

	/// <summary>
	/// Reads forward through a <see cref="RegionReader"/> in large blocks, for formats parsed a few bytes at a time.
	/// </summary>
	private sealed class SequentialReader(RegionReader reader)
	{
		private readonly byte[] _buffer = new byte[1 << 20];
		private long _bufferPosition;
		private int _bufferLength;

		internal long Position { get; private set; }

		internal long Remaining => reader.Length - Position;

		/// <summary>
		/// Returns up to <paramref name="count"/> bytes from the current position without moving past them.
		/// </summary>
		internal ReadOnlySpan<byte> Peek(int count)
		{
			count = (int)Math.Min(Math.Min(count, _buffer.Length), Remaining);
			long offset = Position - _bufferPosition;

			if (offset < 0 || offset + count > _bufferLength)
			{
				int length = (int)Math.Min(_buffer.Length, Remaining);
				reader.Read(Position, _buffer.AsSpan(0, length));
				_bufferPosition = Position;
				_bufferLength = length;
				offset = 0;
			}

			return _buffer.AsSpan((int)offset, count);
		}

		internal byte[] Read(int count)
		{
			if (count > Remaining)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			byte[] data = new byte[count];
			if (count <= _buffer.Length)
			{
				Peek(count).CopyTo(data);
			}
			else
			{
				reader.Read(Position, data);
			}

			Position += count;
			return data;
		}

		internal void Skip(long count) => Position += Math.Clamp(count, 0, Remaining);
	}

	#endregion

	#region Sources

	/// <summary>
	/// Hands out the samples of one downloaded track source in decode order.
	/// </summary>
	private abstract class SampleSource
	{
		protected Queue<MediaSample> Pending { get; } = new();

		internal abstract List<OutputTrack> Open();

		/// <summary>
		/// Queues more samples. Returns false at the end of the source.
		/// </summary>
		protected abstract bool Fill();

		internal virtual void ReadSampleData(MediaSample sample, Span<byte> destination) => throw new InvalidOperationException();

		/// <summary>
		/// The next sample's time in seconds from the start of its track, or null at the end of the source.
		/// </summary>
		internal double? PeekTime()
		{
			while (Pending.Count == 0)
			{
				if (!Fill())
				{
					return null;
				}
			}

			MediaSample next = Pending.Peek();
			if (next.Track.Timescale == 0)
			{
				return 0;
			}

			long start = next.Track.Sizes.Count > 0 ? next.Track.FirstDecodeTime : next.DecodeTime;
			return (next.DecodeTime - start) / (double)next.Track.Timescale;
		}

		internal MediaSample Take() => Pending.Dequeue();
	}

	/// <summary>
	/// Fragmented MP4 (HLS fMP4, DASH, CMAF) and regular MP4 files.
	/// </summary>
	private sealed class Mp4Source(RegionReader reader) : SampleSource
	{
		private readonly Dictionary<uint, Mp4Track> _tracks = [];
		private long _position;
		private bool _progressiveQueued;

		internal override List<OutputTrack> Open()
		{
			while (true)
			{
				if (NextBox() is not { } box)
				{
					throw new InvalidDataException("The stream has no MP4 movie header.");
				}

				if (box.Type == BoxType("moov"u8))
				{
					ParseMovie(ReadBoxPayload(box));
					break;
				}

				if (box.Type == BoxType("moof"u8))
				{
					throw new InvalidDataException("The stream's MP4 fragments come before its movie header.");
				}
			}

			List<Mp4Track> tracks = new(_tracks.Values);
			tracks.Sort(static (first, second) => first.Id.CompareTo(second.Id));

			List<OutputTrack> outputTracks = new(tracks.Count);
			foreach (Mp4Track track in tracks)
			{
				outputTracks.Add(track.Output);
			}

			return outputTracks;
		}

		internal override void ReadSampleData(MediaSample sample, Span<byte> destination) => reader.Read(sample.Position, destination);

		protected override bool Fill()
		{
			if (!_progressiveQueued)
			{
				_progressiveQueued = true;
				if (QueueProgressiveSamples())
				{
					return true;
				}
			}

			while (NextBox() is { } box)
			{
				// A repeated movie header comes from an HLS discontinuity; the stream keeps its first one.
				if (box.Type == BoxType("moof"u8))
				{
					ParseFragment(ReadBoxPayload(box), box.Start);
					if (Pending.Count > 0)
					{
						return true;
					}
				}
			}

			return false;
		}

		private static uint BoxType(ReadOnlySpan<byte> type) => BinaryPrimitives.ReadUInt32BigEndian(type);

		private TopLevelBox? NextBox()
		{
			if (reader.Length - _position < 8)
			{
				return null;
			}

			Span<byte> header = stackalloc byte[16];
			int headerLength = (int)Math.Min(16, reader.Length - _position);
			reader.Read(_position, header[..headerLength]);

			ulong size = BinaryPrimitives.ReadUInt32BigEndian(header);
			uint type = BinaryPrimitives.ReadUInt32BigEndian(header[4..]);
			int headerSize = 8;

			if (size == 1)
			{
				if (headerLength < 16)
				{
					throw new InvalidDataException(TruncatedMessage);
				}

				size = BinaryPrimitives.ReadUInt64BigEndian(header[8..]);
				headerSize = 16;
			}
			else if (size == 0)
			{
				size = (ulong)(reader.Length - _position);
			}

			if (size < (ulong)headerSize || size > (ulong)(reader.Length - _position))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			TopLevelBox box = new(type, _position, headerSize, (long)size);
			_position += (long)size;
			return box;
		}

		private byte[] ReadBoxPayload(TopLevelBox box)
		{
			long payloadLength = box.Size - box.HeaderSize;
			if (payloadLength > 512L * 1024 * 1024)
			{
				throw new InvalidDataException("The stream has an MP4 box too large to read.");
			}

			byte[] payload = new byte[payloadLength];
			reader.Read(box.Start + box.HeaderSize, payload);
			return payload;
		}

		private void ParseMovie(byte[] movie)
		{
			Dictionary<uint, (uint Duration, uint Size, uint Flags)> trackDefaults = [];

			foreach (Box child in Box.Children(movie, 0, movie.Length))
			{
				if (child.Is("trak"u8))
				{
					if (ParseTrack(movie, child) is { } track)
					{
						_tracks[track.Id] = track;
					}
				}
				else if (child.Is("mvex"u8))
				{
					foreach (Box extends in Box.Children(movie, child.PayloadStart, child.End))
					{
						if (extends.Is("trex"u8) && extends.PayloadLength >= 24)
						{
							ReadOnlySpan<byte> trex = movie.AsSpan(extends.PayloadStart, 24);
							trackDefaults[BinaryPrimitives.ReadUInt32BigEndian(trex[4..])] = (
								BinaryPrimitives.ReadUInt32BigEndian(trex[12..]),
								BinaryPrimitives.ReadUInt32BigEndian(trex[16..]),
								BinaryPrimitives.ReadUInt32BigEndian(trex[20..]));
						}
					}
				}
			}

			foreach (KeyValuePair<uint, (uint Duration, uint Size, uint Flags)> defaults in trackDefaults)
			{
				if (_tracks.TryGetValue(defaults.Key, out Mp4Track? track))
				{
					track.DefaultDuration = defaults.Value.Duration;
					track.DefaultSize = defaults.Value.Size;
					track.DefaultFlags = defaults.Value.Flags;
				}
			}

			if (_tracks.Count == 0)
			{
				throw new NotSupportedException("The stream has no audio or video track.");
			}
		}

		private static Mp4Track? ParseTrack(byte[] data, Box trak)
		{
			Box trackHeader = Box.Find(data, trak, "tkhd"u8) ?? throw new InvalidDataException("The stream's MP4 track has no header.");
			Box media = Box.Find(data, trak, "mdia"u8) ?? throw new InvalidDataException("The stream's MP4 track has no media box.");
			Box handler = Box.Find(data, media, "hdlr"u8) ?? throw new InvalidDataException("The stream's MP4 track has no handler.");
			Box mediaHeader = Box.Find(data, media, "mdhd"u8) ?? throw new InvalidDataException("The stream's MP4 track has no media header.");
			Box mediaInformation = Box.Find(data, media, "minf"u8) ?? throw new InvalidDataException("The stream's MP4 track has no media information.");
			Box sampleTable = Box.Find(data, mediaInformation, "stbl"u8) ?? throw new InvalidDataException("The stream's MP4 track has no sample table.");
			Box sampleDescription = Box.Find(data, sampleTable, "stsd"u8) ?? throw new InvalidDataException("The stream's MP4 track has no sample description.");

			if (handler.PayloadLength < 12)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			ReadOnlySpan<byte> handlerType = data.AsSpan(handler.PayloadStart + 8, 4);
			bool isVideo = handlerType.SequenceEqual("vide"u8);
			if (!isVideo && !handlerType.SequenceEqual("soun"u8))
			{
				// Subtitle, metadata and hint tracks are left out.
				return null;
			}

			ReadOnlySpan<byte> header = data.AsSpan(trackHeader.PayloadStart, trackHeader.PayloadLength);
			bool isHeaderVersion1 = header[0] == 1;
			int headerFieldsLength = isHeaderVersion1 ? 96 : 84;
			if (header.Length < headerFieldsLength)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			uint trackId = BinaryPrimitives.ReadUInt32BigEndian(header[(isHeaderVersion1 ? 20 : 12)..]);
			int sizeOffset = headerFieldsLength - 8;

			ReadOnlySpan<byte> mediaHeaderData = data.AsSpan(mediaHeader.PayloadStart, mediaHeader.PayloadLength);
			bool isMediaHeaderVersion1 = mediaHeaderData[0] == 1;
			if (mediaHeaderData.Length < (isMediaHeaderVersion1 ? 36 : 24))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			uint timescale = BinaryPrimitives.ReadUInt32BigEndian(mediaHeaderData[(isMediaHeaderVersion1 ? 20 : 12)..]);
			ushort language = BinaryPrimitives.ReadUInt16BigEndian(mediaHeaderData[(isMediaHeaderVersion1 ? 32 : 20)..]);
			if (timescale == 0)
			{
				throw new InvalidDataException("The stream's MP4 track has no timescale.");
			}

			ReadOnlySpan<byte> description = data.AsSpan(sampleDescription.PayloadStart, sampleDescription.PayloadLength);
			if (description.Length < 16 || BinaryPrimitives.ReadUInt32BigEndian(description[4..]) == 0)
			{
				throw new InvalidDataException("The stream's MP4 track has no sample description.");
			}

			// Encrypted sample entries mean DRM, which isn't removed.
			ReadOnlySpan<byte> entryType = description.Slice(12, 4);
			if (entryType.SequenceEqual("encv"u8) || entryType.SequenceEqual("enca"u8))
			{
				throw new NotSupportedException(MediaCaptureStreams.EncryptedMessage);
			}

			OutputTrack output = new(isVideo)
			{
				Timescale = timescale,
				SampleDescription = data.AsSpan(sampleDescription.Start, sampleDescription.End - sampleDescription.Start).ToArray(),
				Width = BinaryPrimitives.ReadUInt32BigEndian(header[sizeOffset..]),
				Height = BinaryPrimitives.ReadUInt32BigEndian(header[(sizeOffset + 4)..]),
				Language = language,
				SourceEditMediaTime = ReadEditMediaTime(data, trak)
			};

			Mp4Track track = new(trackId, output);
			if (Box.Find(data, sampleTable, "stsz"u8) is not null && (Box.Find(data, sampleTable, "stco"u8) is not null || Box.Find(data, sampleTable, "co64"u8) is not null))
			{
				track.ProgressiveSamples = ReadSampleTable(data, sampleTable, output);
			}

			return track;
		}

		/// <summary>
		/// The media time of the first edit that presents media. Empty edits (-1) only shift the track.
		/// </summary>
		private static long? ReadEditMediaTime(byte[] data, Box trak)
		{
			if (Box.Find(data, trak, "edts"u8) is not { } edits || Box.Find(data, edits, "elst"u8) is not { } editList || editList.PayloadLength < 8)
			{
				return null;
			}

			ReadOnlySpan<byte> list = data.AsSpan(editList.PayloadStart, editList.PayloadLength);
			bool isVersion1 = list[0] == 1;
			int entrySize = isVersion1 ? 20 : 12;
			uint count = BinaryPrimitives.ReadUInt32BigEndian(list[4..]);

			for (long index = 0; index < count && 8 + ((index + 1) * entrySize) <= list.Length; index++)
			{
				ReadOnlySpan<byte> entry = list[(int)(8 + (index * entrySize))..];
				long mediaTime = isVersion1 ? BinaryPrimitives.ReadInt64BigEndian(entry[8..]) : BinaryPrimitives.ReadInt32BigEndian(entry[4..]);
				if (mediaTime >= 0)
				{
					return mediaTime;
				}
			}

			return null;
		}

		/// <summary>
		/// Reads the sample tables of a regular, unfragmented MP4 file.
		/// </summary>
		private static List<MediaSample>? ReadSampleTable(byte[] data, Box sampleTable, OutputTrack output)
		{
			Box sizes = Box.Find(data, sampleTable, "stsz"u8) ?? throw new InvalidDataException(TruncatedMessage);
			ReadOnlySpan<byte> sizeTable = data.AsSpan(sizes.PayloadStart, sizes.PayloadLength);
			if (sizeTable.Length < 12)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			uint fixedSize = BinaryPrimitives.ReadUInt32BigEndian(sizeTable[4..]);
			int sampleCount = checked((int)BinaryPrimitives.ReadUInt32BigEndian(sizeTable[8..]));
			if (sampleCount == 0)
			{
				return null;
			}

			if (fixedSize == 0 && sizeTable.Length < 12 + (4L * sampleCount))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			bool isLargeOffsets = Box.Find(data, sampleTable, "stco"u8) is null;
			Box chunkOffsets = (isLargeOffsets ? Box.Find(data, sampleTable, "co64"u8) : Box.Find(data, sampleTable, "stco"u8)) ?? throw new InvalidDataException(TruncatedMessage);
			Box sampleToChunk = Box.Find(data, sampleTable, "stsc"u8) ?? throw new InvalidDataException(TruncatedMessage);
			Box timeToSample = Box.Find(data, sampleTable, "stts"u8) ?? throw new InvalidDataException(TruncatedMessage);

			List<long> durations = ReadRuns(data, timeToSample, signed: false, sampleCount);
			List<long> compositionOffsets = Box.Find(data, sampleTable, "ctts"u8) is { } offsetsBox
				? ReadRuns(data, offsetsBox, signed: true, sampleCount)
				: [];

			bool[]? syncSamples = null;
			if (Box.Find(data, sampleTable, "stss"u8) is { } syncBox)
			{
				syncSamples = new bool[sampleCount];
				ReadOnlySpan<byte> syncTable = data.AsSpan(syncBox.PayloadStart, syncBox.PayloadLength);
				uint syncCount = BinaryPrimitives.ReadUInt32BigEndian(syncTable[4..]);
				for (int index = 0; index < syncCount && 8 + (4 * (index + 1)) <= syncTable.Length; index++)
				{
					long sampleNumber = BinaryPrimitives.ReadUInt32BigEndian(syncTable[(8 + (4 * index))..]);
					if (sampleNumber >= 1 && sampleNumber <= sampleCount)
					{
						syncSamples[sampleNumber - 1] = true;
					}
				}
			}

			ReadOnlySpan<byte> offsetTable = data.AsSpan(chunkOffsets.PayloadStart, chunkOffsets.PayloadLength);
			int chunkCount = checked((int)BinaryPrimitives.ReadUInt32BigEndian(offsetTable[4..]));
			int offsetSize = isLargeOffsets ? 8 : 4;
			if (offsetTable.Length < 8 + ((long)offsetSize * chunkCount))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			ReadOnlySpan<byte> chunkTable = data.AsSpan(sampleToChunk.PayloadStart, sampleToChunk.PayloadLength);
			uint runCount = BinaryPrimitives.ReadUInt32BigEndian(chunkTable[4..]);
			if (chunkTable.Length < 8 + (12L * runCount))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			List<MediaSample> samples = new(sampleCount);
			int sampleIndex = 0;
			long decodeTime = 0;
			int run = 0;

			for (int chunk = 0; chunk < chunkCount && sampleIndex < sampleCount; chunk++)
			{
				// The run that covers this chunk is the last one whose first chunk is at or before it.
				while (run + 1 < runCount && BinaryPrimitives.ReadUInt32BigEndian(chunkTable[(8 + (12 * (run + 1)))..]) <= chunk + 1)
				{
					run++;
				}

				uint samplesInChunk = BinaryPrimitives.ReadUInt32BigEndian(chunkTable[(8 + (12 * run) + 4)..]);
				long position = isLargeOffsets
					? (long)BinaryPrimitives.ReadUInt64BigEndian(offsetTable[(8 + (8 * chunk))..])
					: BinaryPrimitives.ReadUInt32BigEndian(offsetTable[(8 + (4 * chunk))..]);

				for (uint index = 0; index < samplesInChunk && sampleIndex < sampleCount; index++)
				{
					int size = checked((int)(fixedSize != 0 ? fixedSize : BinaryPrimitives.ReadUInt32BigEndian(sizeTable[(12 + (4 * sampleIndex))..])));
					long duration = sampleIndex < durations.Count ? durations[sampleIndex] : durations.Count > 0 ? durations[^1] : 0;
					long compositionOffset = sampleIndex < compositionOffsets.Count ? compositionOffsets[sampleIndex] : 0;

					samples.Add(new(output, decodeTime, duration, compositionOffset, syncSamples is null || syncSamples[sampleIndex])
					{
						Position = position,
						Size = size
					});

					position += size;
					decodeTime += duration;
					sampleIndex++;
				}
			}

			return samples;
		}

		/// <summary>
		/// Expands a run-length table (stts or ctts) into one value per sample.
		/// </summary>
		private static List<long> ReadRuns(byte[] data, Box box, bool signed, int sampleCount)
		{
			ReadOnlySpan<byte> table = data.AsSpan(box.PayloadStart, box.PayloadLength);
			List<long> values = new(sampleCount);
			if (table.Length < 8)
			{
				return values;
			}

			uint entryCount = BinaryPrimitives.ReadUInt32BigEndian(table[4..]);
			for (int entry = 0; entry < entryCount && 8 + (8 * (entry + 1)) <= table.Length && values.Count < sampleCount; entry++)
			{
				uint count = BinaryPrimitives.ReadUInt32BigEndian(table[(8 + (8 * entry))..]);
				long value = signed
					? BinaryPrimitives.ReadInt32BigEndian(table[(12 + (8 * entry))..])
					: BinaryPrimitives.ReadUInt32BigEndian(table[(12 + (8 * entry))..]);

				for (uint index = 0; index < count && values.Count < sampleCount; index++)
				{
					values.Add(value);
				}
			}

			return values;
		}

		/// <summary>
		/// Queues all samples of a regular MP4 file in file order, which is how its tracks are interleaved.
		/// </summary>
		private bool QueueProgressiveSamples()
		{
			List<MediaSample> samples = [];
			foreach (Mp4Track track in _tracks.Values)
			{
				if (track.ProgressiveSamples is { } trackSamples)
				{
					samples.AddRange(trackSamples);
					track.ProgressiveSamples = null;
				}
			}

			samples.Sort(static (first, second) => first.Position.CompareTo(second.Position));
			foreach (MediaSample sample in samples)
			{
				Pending.Enqueue(sample);
			}

			return samples.Count > 0;
		}

		private void ParseFragment(byte[] fragment, long fragmentStart)
		{
			long previousDataEnd = fragmentStart;
			bool isFirstTrackFragment = true;

			foreach (Box trackFragment in Box.Children(fragment, 0, fragment.Length))
			{
				if (!trackFragment.Is("traf"u8))
				{
					continue;
				}

				Box trackFragmentHeader = Box.Find(fragment, trackFragment, "tfhd"u8) ?? throw new InvalidDataException("The stream's MP4 fragment has no header.");
				ReadOnlySpan<byte> header = fragment.AsSpan(trackFragmentHeader.PayloadStart, trackFragmentHeader.PayloadLength);
				if (header.Length < 8)
				{
					throw new InvalidDataException(TruncatedMessage);
				}

				uint flags = BinaryPrimitives.ReadUInt32BigEndian(header) & 0x00FFFFFF;
				uint trackId = BinaryPrimitives.ReadUInt32BigEndian(header[4..]);
				_ = _tracks.TryGetValue(trackId, out Mp4Track? track);
				int fieldPosition = 8;
				long? baseDataOffset = null;

				uint defaultDuration = track?.DefaultDuration ?? 0;
				uint defaultSize = track?.DefaultSize ?? 0;
				uint defaultFlags = track?.DefaultFlags ?? 0;

				if ((flags & 0x000001) != 0)
				{
					baseDataOffset = (long)BinaryPrimitives.ReadUInt64BigEndian(header[fieldPosition..]);
					fieldPosition += 8;
				}

				if ((flags & 0x000002) != 0)
				{
					fieldPosition += 4;
				}

				if ((flags & 0x000008) != 0)
				{
					defaultDuration = BinaryPrimitives.ReadUInt32BigEndian(header[fieldPosition..]);
					fieldPosition += 4;
				}

				if ((flags & 0x000010) != 0)
				{
					defaultSize = BinaryPrimitives.ReadUInt32BigEndian(header[fieldPosition..]);
					fieldPosition += 4;
				}

				if ((flags & 0x000020) != 0)
				{
					defaultFlags = BinaryPrimitives.ReadUInt32BigEndian(header[fieldPosition..]);
				}

				// Data offsets count from the fragment unless the header gives a base, and later track fragments
				// without either continue after the previous one's data.
				long basePosition = baseDataOffset ?? ((flags & 0x020000) != 0 || isFirstTrackFragment ? fragmentStart : previousDataEnd);
				isFirstTrackFragment = false;

				if (track is not null && Box.Find(fragment, trackFragment, "tfdt"u8) is { } decodeTimeBox)
				{
					ReadOnlySpan<byte> decodeTimeData = fragment.AsSpan(decodeTimeBox.PayloadStart, decodeTimeBox.PayloadLength);
					long baseDecodeTime = decodeTimeData[0] == 1
						? (long)BinaryPrimitives.ReadUInt64BigEndian(decodeTimeData[4..])
						: BinaryPrimitives.ReadUInt32BigEndian(decodeTimeData[4..]);

					if (track.NextDecodeTime is not long expected)
					{
						track.NextDecodeTime = baseDecodeTime;
					}
					else if (baseDecodeTime > expected && baseDecodeTime - expected < 10L * track.Output.Timescale)
					{
						// A short gap between fragments lengthens the last sample written, so later samples keep their time.
						track.Output.ExtendLastDuration(baseDecodeTime - expected);
						track.NextDecodeTime = baseDecodeTime;
					}
				}

				track?.NextDecodeTime ??= 0;

				long dataEnd = basePosition;
				foreach (Box run in Box.Children(fragment, trackFragment.PayloadStart, trackFragment.End))
				{
					if (run.Is("trun"u8))
					{
						dataEnd = ParseRun(fragment, run, track, basePosition, dataEnd, defaultDuration, defaultSize, defaultFlags);
					}
				}

				previousDataEnd = dataEnd;
			}
		}

		private long ParseRun(byte[] fragment, Box run, Mp4Track? track, long basePosition, long dataEnd, uint defaultDuration, uint defaultSize, uint defaultFlags)
		{
			ReadOnlySpan<byte> data = fragment.AsSpan(run.PayloadStart, run.PayloadLength);
			if (data.Length < 8)
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			uint flags = BinaryPrimitives.ReadUInt32BigEndian(data) & 0x00FFFFFF;
			uint sampleCount = BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
			int fieldPosition = 8;
			long position = dataEnd;
			uint? firstSampleFlags = null;

			if ((flags & 0x000001) != 0)
			{
				position = basePosition + BinaryPrimitives.ReadInt32BigEndian(data[fieldPosition..]);
				fieldPosition += 4;
			}

			if ((flags & 0x000004) != 0)
			{
				firstSampleFlags = BinaryPrimitives.ReadUInt32BigEndian(data[fieldPosition..]);
				fieldPosition += 4;
			}

			int entrySize = 4 * (((flags & 0x100) != 0 ? 1 : 0) + ((flags & 0x200) != 0 ? 1 : 0) + ((flags & 0x400) != 0 ? 1 : 0) + ((flags & 0x800) != 0 ? 1 : 0));
			if (data.Length < fieldPosition + (entrySize * sampleCount))
			{
				throw new InvalidDataException(TruncatedMessage);
			}

			for (uint index = 0; index < sampleCount; index++)
			{
				uint duration = defaultDuration;
				uint size = defaultSize;
				uint sampleFlags = index == 0 && firstSampleFlags is uint first ? first : defaultFlags;
				long compositionOffset = 0;

				if ((flags & 0x100) != 0)
				{
					duration = BinaryPrimitives.ReadUInt32BigEndian(data[fieldPosition..]);
					fieldPosition += 4;
				}

				if ((flags & 0x200) != 0)
				{
					size = BinaryPrimitives.ReadUInt32BigEndian(data[fieldPosition..]);
					fieldPosition += 4;
				}

				if ((flags & 0x400) != 0)
				{
					sampleFlags = BinaryPrimitives.ReadUInt32BigEndian(data[fieldPosition..]);
					fieldPosition += 4;
				}

				if ((flags & 0x800) != 0)
				{
					// Version 0 offsets are unsigned by the standard, but some packagers write negative ones there too.
					compositionOffset = BinaryPrimitives.ReadInt32BigEndian(data[fieldPosition..]);
					fieldPosition += 4;
				}

				if (track is not null && track.NextDecodeTime is long decodeTime)
				{
					// Bit 16 of the sample flags marks samples that aren't sync samples.
					MediaSample sample = new(track.Output, decodeTime, duration, compositionOffset, (sampleFlags & 0x00010000) == 0)
					{
						Position = position,
						Size = checked((int)size)
					};

					Pending.Enqueue(sample);
					track.NextDecodeTime = decodeTime + duration;
				}

				position += size;
			}

			return position;
		}

		private sealed class Mp4Track(uint id, OutputTrack output)
		{
			internal uint Id => id;
			internal OutputTrack Output => output;
			internal uint DefaultDuration { get; set; }
			internal uint DefaultSize { get; set; }
			internal uint DefaultFlags { get; set; }
			internal long? NextDecodeTime { get; set; }
			internal List<MediaSample>? ProgressiveSamples { get; set; }
		}

		private sealed class TopLevelBox(uint type, long start, int headerSize, long size)
		{
			internal uint Type => type;
			internal long Start => start;
			internal int HeaderSize => headerSize;
			internal long Size => size;
		}
	}

	/// <summary>
	/// A box inside a buffer that holds a parent box's payload.
	/// </summary>
	private sealed class Box(uint type, int start, int payloadStart, int end)
	{
		internal int Start => start;
		internal int PayloadStart => payloadStart;
		internal int End => end;
		internal int PayloadLength => end - payloadStart;

		internal bool Is(ReadOnlySpan<byte> name) => type == BinaryPrimitives.ReadUInt32BigEndian(name);

		internal static List<Box> Children(byte[] data, int start, int end)
		{
			List<Box> boxes = [];
			int position = start;

			while (end - position >= 8)
			{
				long size = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(position));
				uint type = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(position + 4));
				int headerSize = 8;

				if (size == 1)
				{
					if (end - position < 16)
					{
						throw new InvalidDataException(TruncatedMessage);
					}

					ulong largeSize = BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(position + 8));
					size = largeSize > int.MaxValue ? long.MaxValue : (long)largeSize;
					headerSize = 16;
				}
				else if (size == 0)
				{
					size = end - position;
				}

				if (size < headerSize || size > end - position)
				{
					throw new InvalidDataException(TruncatedMessage);
				}

				boxes.Add(new(type, position, position + headerSize, position + (int)size));
				position += (int)size;
			}

			return boxes;
		}

		internal static Box? Find(byte[] data, Box parent, ReadOnlySpan<byte> name)
		{
			// Only plain container boxes are searched, so their children start right after the header.
			foreach (Box child in Children(data, parent.PayloadStart, parent.End))
			{
				if (child.Is(name))
				{
					return child;
				}
			}

			return null;
		}
	}

	/// <summary>
	/// MPEG-TS with H.264 video and AAC audio, the classic HLS format.
	/// </summary>
	private sealed class TransportStreamSource(RegionReader reader) : SampleSource
	{
		private const int StreamTypeAac = 0x0F;
		private const int StreamTypeH264 = 0x1B;

		private readonly AdtsBuffer _audioBuffer = new();
		private readonly ArrayBufferWriter<byte> _videoPacket = new();
		private readonly ArrayBufferWriter<byte> _audioPacket = new();
		private readonly List<VideoAccessUnit> _pendingVideo = [];
		private SequentialReader? _sequence;
		private int _programMapPid = -1;
		private int _videoPid = -1;
		private int _audioPid = -1;
		private int _videoStreamType;
		private int _audioStreamType;
		private bool _hasVideoPacket;
		private bool _hasAudioPacket;
		private bool _hasSeenSync;
		private bool _isAtEnd;
		private byte[]? _sequenceParameterSet;
		private byte[]? _pictureParameterSet;
		private long _lastVideoDuration = 3000;
		private long? _videoDecodeClock;
		private long _compositionEnd;
		private long? _nextAudioTime;
		private OutputTrack? _video;
		private OutputTrack? _audio;

		/// <summary>
		/// Whether the stream's codecs (H.264 and AAC) can be moved into MP4 here.
		/// </summary>
		internal bool CanRemux()
		{
			FindPrograms();
			return (_videoPid >= 0 || _audioPid >= 0)
				&& (_videoPid < 0 || _videoStreamType == StreamTypeH264)
				&& (_audioPid < 0 || _audioStreamType == StreamTypeAac);
		}

		internal override List<OutputTrack> Open()
		{
			if (_programMapPid < 0)
			{
				FindPrograms();
			}

			List<OutputTrack> tracks = [];
			if (_videoPid >= 0)
			{
				_video = new(true) { Timescale = 90000 };
				tracks.Add(_video);
			}

			if (_audioPid >= 0)
			{
				_audio = new(false);
				tracks.Add(_audio);
			}

			_sequence = new(reader);
			return tracks;
		}

		/// <summary>
		/// Reads the program tables, which name the video and audio streams. They repeat at the start of every segment.
		/// </summary>
		private void FindPrograms()
		{
			SequentialReader sequence = new(reader);

			for (int count = 0; count < 20_000 && TryReadPacket(sequence, out ReadOnlySpan<byte> packet); count++)
			{
				int payloadStart = GetPayloadStart(packet);
				if ((packet[1] & 0x40) == 0 || payloadStart < 0)
				{
					continue;
				}

				int pid = ((packet[1] & 0x1F) << 8) | packet[2];
				if (pid == 0 && _programMapPid < 0)
				{
					ParseProgramAssociation(packet[payloadStart..]);
				}
				else if (pid == _programMapPid)
				{
					ParseProgramMap(packet[payloadStart..]);
					if (_videoPid >= 0 || _audioPid >= 0)
					{
						return;
					}
				}
			}

			throw new InvalidDataException("The stream's MPEG-TS data has no program map.");
		}

		/// <summary>
		/// Reads the next 188-byte packet, finding the sync byte again after damaged data. The packet stays valid until the next read.
		/// </summary>
		private static bool TryReadPacket(SequentialReader sequence, out ReadOnlySpan<byte> packet)
		{
			while (sequence.Remaining >= TsPacketSize)
			{
				ReadOnlySpan<byte> head = sequence.Peek(TsPacketSize * 2);
				if (head[0] == 0x47 && (head.Length < TsPacketSize * 2 || head[TsPacketSize] == 0x47))
				{
					packet = head[..TsPacketSize];
					sequence.Skip(TsPacketSize);
					return true;
				}

				sequence.Skip(1);
			}

			packet = default;
			return false;
		}

		/// <summary>
		/// Where the packet's payload starts after its adaptation field, or -1 when it has none.
		/// </summary>
		private static int GetPayloadStart(ReadOnlySpan<byte> packet)
		{
			int adaptationFieldControl = (packet[3] >> 4) & 0x03;
			if ((adaptationFieldControl & 0x01) == 0)
			{
				return -1;
			}

			int start = (adaptationFieldControl & 0x02) != 0 ? 5 + packet[4] : 4;
			return start < TsPacketSize ? start : -1;
		}

		private void ParseProgramAssociation(ReadOnlySpan<byte> payload)
		{
			int position = 1 + payload[0];
			if (position + 8 > payload.Length)
			{
				return;
			}

			int sectionLength = ((payload[position + 1] & 0x0F) << 8) | payload[position + 2];
			int end = Math.Min(position + 3 + sectionLength - 4, payload.Length);

			for (int entry = position + 8; entry + 4 <= end; entry += 4)
			{
				int programNumber = (payload[entry] << 8) | payload[entry + 1];
				if (programNumber != 0)
				{
					_programMapPid = ((payload[entry + 2] & 0x1F) << 8) | payload[entry + 3];
					return;
				}
			}
		}

		private void ParseProgramMap(ReadOnlySpan<byte> payload)
		{
			int position = 1 + payload[0];
			if (position + 12 > payload.Length)
			{
				return;
			}

			int sectionLength = ((payload[position + 1] & 0x0F) << 8) | payload[position + 2];
			int end = Math.Min(position + 3 + sectionLength - 4, payload.Length);
			int programInfoLength = ((payload[position + 10] & 0x0F) << 8) | payload[position + 11];

			for (int entry = position + 12 + programInfoLength; entry + 5 <= end;)
			{
				int streamType = payload[entry];
				int pid = ((payload[entry + 1] & 0x1F) << 8) | payload[entry + 2];
				int descriptorsLength = ((payload[entry + 3] & 0x0F) << 8) | payload[entry + 4];

				if (_videoPid < 0 && streamType is 0x01 or 0x02 or 0x10 or StreamTypeH264 or 0x24)
				{
					_videoPid = pid;
					_videoStreamType = streamType;
				}
				else if (_audioPid < 0 && streamType is 0x03 or 0x04 or StreamTypeAac or 0x11 or 0x81 or 0x87)
				{
					_audioPid = pid;
					_audioStreamType = streamType;
				}

				entry += 5 + descriptorsLength;
			}
		}

		protected override bool Fill()
		{
			SequentialReader sequence = _sequence ?? throw new InvalidOperationException();

			while (Pending.Count == 0)
			{
				if (!TryReadPacket(sequence, out ReadOnlySpan<byte> packet))
				{
					if (_isAtEnd)
					{
						return false;
					}

					_isAtEnd = true;
					FlushPacket(isVideo: true);
					FlushPacket(isVideo: false);
					while (_pendingVideo.Count > 0)
					{
						EmitVideo(_pendingVideo.Count > 1 ? _pendingVideo[1] : null);
					}

					return Pending.Count > 0;
				}

				// Scrambled packets are encrypted, which is DRM.
				if ((packet[3] & 0xC0) != 0)
				{
					throw new NotSupportedException(MediaCaptureStreams.EncryptedMessage);
				}

				int pid = ((packet[1] & 0x1F) << 8) | packet[2];
				bool isVideo = pid == _videoPid;
				int payloadStart = GetPayloadStart(packet);
				if ((!isVideo && pid != _audioPid) || payloadStart < 0)
				{
					continue;
				}

				ReadOnlySpan<byte> payload = packet[payloadStart..];
				if ((packet[1] & 0x40) != 0)
				{
					FlushPacket(isVideo);
					(isVideo ? _videoPacket : _audioPacket).Write(payload);
					SetHasPacket(isVideo, true);
				}
				else if (isVideo ? _hasVideoPacket : _hasAudioPacket)
				{
					(isVideo ? _videoPacket : _audioPacket).Write(payload);
				}
			}

			return true;
		}

		private void SetHasPacket(bool isVideo, bool value)
		{
			if (isVideo)
			{
				_hasVideoPacket = value;
			}
			else
			{
				_hasAudioPacket = value;
			}
		}

		/// <summary>
		/// Handles a complete PES packet: its header holds the timestamps and its payload the video or audio data.
		/// </summary>
		private void FlushPacket(bool isVideo)
		{
			ArrayBufferWriter<byte> packetBuffer = isVideo ? _videoPacket : _audioPacket;
			if (!(isVideo ? _hasVideoPacket : _hasAudioPacket))
			{
				return;
			}

			SetHasPacket(isVideo, false);
			ReadOnlySpan<byte> data = packetBuffer.WrittenSpan;

			try
			{
				if (data.Length < 9 || data[0] != 0 || data[1] != 0 || data[2] != 1)
				{
					return;
				}

				int headerLength = data[8];
				if (9 + headerLength > data.Length)
				{
					return;
				}

				long? presentationTime = (data[7] & 0x80) != 0 && headerLength >= 5 ? ReadTimestamp(data[9..]) : null;
				long? decodeTime = (data[7] & 0x40) != 0 && headerLength >= 10 ? ReadTimestamp(data[14..]) : presentationTime;
				ReadOnlySpan<byte> payload = data[(9 + headerLength)..];

				if (isVideo)
				{
					AddVideo(payload, presentationTime, decodeTime);
				}
				else
				{
					AddAudio(payload, presentationTime);
				}
			}
			finally
			{
				packetBuffer.Clear();
			}
		}

		private static long ReadTimestamp(ReadOnlySpan<byte> data) =>
			((((long)data[0] >> 1) & 0x07) << 30)
			| ((long)data[1] << 22)
			| (((long)data[2] >> 1) << 15)
			| ((long)data[3] << 7)
			| ((long)data[4] >> 1);

		private void AddVideo(ReadOnlySpan<byte> payload, long? presentationTime, long? decodeTime)
		{
			List<(int Start, int Length)> units = SplitAnnexB(payload);
			if (units.Count == 0)
			{
				return;
			}

			// A packet without timestamps continues the previous access unit.
			if (presentationTime is not long pts || decodeTime is not long dts)
			{
				if (_pendingVideo.Count > 0)
				{
					_pendingVideo[^1].Append(payload, units);
				}

				return;
			}

			bool isSync = false;
			foreach ((int start, int length) in units)
			{
				int unitType = payload[start] & 0x1F;
				if (unitType == 7)
				{
					_sequenceParameterSet ??= payload.Slice(start, length).ToArray();
				}
				else if (unitType == 8)
				{
					_pictureParameterSet ??= payload.Slice(start, length).ToArray();
				}
				else if (unitType == 5)
				{
					isSync = true;
				}
			}

			// Pictures before the first IDR picture refer to pictures that aren't in the file.
			if (!_hasSeenSync)
			{
				if (!isSync)
				{
					return;
				}

				_hasSeenSync = true;
			}

			VideoAccessUnit accessUnit = new(pts, dts, isSync);
			accessUnit.Append(payload, units);
			_pendingVideo.Add(accessUnit);

			if (_video is { SampleDescription.IsEmpty: true } video && _sequenceParameterSet is not null && _pictureParameterSet is not null)
			{
				video.SampleDescription = BuildAvcSampleDescription(_sequenceParameterSet, _pictureParameterSet, out int width, out int height);
				video.Width = (uint)Math.Clamp(width, 0, ushort.MaxValue) << 16;
				video.Height = (uint)Math.Clamp(height, 0, ushort.MaxValue) << 16;
			}

			// A picture's duration is known once the next one arrives.
			while (_pendingVideo.Count >= 2 && _video is { SampleDescription.IsEmpty: false })
			{
				EmitVideo(_pendingVideo[1]);
			}
		}

		private void EmitVideo(VideoAccessUnit? next)
		{
			VideoAccessUnit accessUnit = _pendingVideo[0];
			_pendingVideo.RemoveAt(0);

			if (_video is not { SampleDescription.IsEmpty: false } video)
			{
				return;
			}

			long compositionOffset = GetCompositionOffset(accessUnit);

			// The 33-bit clock wraps and resets at discontinuities, so samples get a continuous decode time of their own.
			long decodeTime = _videoDecodeClock ?? accessUnit.DecodeTime;
			long duration = next is not null ? (next.DecodeTime - accessUnit.DecodeTime) & Mask33 : 0;

			if (duration is > 0 and <= 900_000)
			{
				_lastVideoDuration = duration;
			}
			else
			{
				// At a discontinuity the picture keeps the previous picture's duration, and the next picture moves past
				// everything already presented, because the new part's encoder delay can differ.
				duration = _lastVideoDuration;
				if (next is not null)
				{
					long presentedEnd = Math.Max(_compositionEnd, decodeTime + compositionOffset + duration);
					long nextStart = decodeTime + duration + GetCompositionOffset(next);
					if (nextStart < presentedEnd)
					{
						duration += presentedEnd - nextStart;
					}
				}
			}

			_compositionEnd = Math.Max(_compositionEnd, decodeTime + compositionOffset + duration);
			_videoDecodeClock = decodeTime + duration;
			video.StartSeconds ??= accessUnit.PresentationTime / 90000D;

			Pending.Enqueue(new(video, decodeTime, duration, compositionOffset, accessUnit.IsSync) { Data = accessUnit.ToSampleData() });
		}

		private static long GetCompositionOffset(VideoAccessUnit accessUnit)
		{
			long offset = (accessUnit.PresentationTime - accessUnit.DecodeTime) & Mask33;
			return offset > (1L << 32) ? offset - (1L << 33) : offset;
		}

		private void AddAudio(ReadOnlySpan<byte> payload, long? presentationTime)
		{
			_audioBuffer.Append(payload, presentationTime);

			while (_audioBuffer.TryReadFrame(out AdtsFrame? frame))
			{
				if (_audio is not { } audio)
				{
					continue;
				}

				if (audio.SampleDescription.IsEmpty)
				{
					audio.SampleDescription = BuildAacSampleDescription(frame.ObjectType, frame.SampleRateIndex, frame.ChannelConfiguration);
					audio.Timescale = checked((uint)AacSampleRates[frame.SampleRateIndex]);
				}

				if (_nextAudioTime is not long time)
				{
					// Audio starts with the first frame that carries a timestamp.
					if (frame.PresentationTime is not long framePts)
					{
						continue;
					}

					time = framePts * audio.Timescale / 90000;
					audio.StartSeconds = framePts / 90000D;
				}

				Pending.Enqueue(new(audio, time, frame.Duration, 0, true) { Data = frame.Data });
				_nextAudioTime = time + frame.Duration;
			}
		}

		/// <summary>
		/// Finds the NAL units of an H.264 Annex B byte stream, which are separated by 00 00 01 start codes.
		/// </summary>
		private static List<(int Start, int Length)> SplitAnnexB(ReadOnlySpan<byte> data)
		{
			List<(int Start, int Length)> units = [];
			int unitStart = -1;
			int index = 0;

			while (index + 2 < data.Length)
			{
				if (data[index] == 0 && data[index + 1] == 0 && data[index + 2] == 1)
				{
					if (unitStart >= 0)
					{
						AddUnit(units, data, unitStart, index);
					}

					index += 3;
					unitStart = index;
				}
				else
				{
					index++;
				}
			}

			if (unitStart >= 0 && unitStart < data.Length)
			{
				AddUnit(units, data, unitStart, data.Length);
			}

			return units;
		}

		private static void AddUnit(List<(int Start, int Length)> units, ReadOnlySpan<byte> data, int start, int end)
		{
			// Trailing zeros belong to the next start code.
			while (end > start && data[end - 1] == 0)
			{
				end--;
			}

			if (end > start)
			{
				units.Add((start, end - start));
			}
		}

		/// <summary>
		/// A picture's NAL units, which MP4 stores with a 4-byte length in front of each instead of start codes.
		/// </summary>
		private sealed class VideoAccessUnit(long presentationTime, long decodeTime, bool isSync)
		{
			private readonly ArrayBufferWriter<byte> _data = new();

			internal long PresentationTime => presentationTime;
			internal long DecodeTime => decodeTime;
			internal bool IsSync => isSync;

			internal void Append(ReadOnlySpan<byte> payload, List<(int Start, int Length)> units)
			{
				foreach ((int start, int length) in units)
				{
					BinaryPrimitives.WriteInt32BigEndian(_data.GetSpan(4), length);
					_data.Advance(4);
					_data.Write(payload.Slice(start, length));
				}
			}

			internal ReadOnlyMemory<byte> ToSampleData() => _data.WrittenMemory.ToArray();
		}
	}

	/// <summary>
	/// HLS packed audio: ADTS frames with an ID3 tag at the start of each segment that holds its timestamp.
	/// </summary>
	private sealed class AdtsSource(RegionReader reader) : SampleSource
	{
		private static readonly byte[] TimestampOwner = "com.apple.streaming.transportStreamTimestamp\0"u8.ToArray();

		private readonly OutputTrack _track = new(false);
		private SequentialReader? _sequence;
		private long? _firstTimestamp;
		private long _nextTime;

		internal override List<OutputTrack> Open()
		{
			_sequence = new(reader);
			return [_track];
		}

		protected override bool Fill()
		{
			SequentialReader sequence = _sequence ?? throw new InvalidOperationException();

			while (Pending.Count == 0)
			{
				ReadOnlySpan<byte> header = sequence.Peek(10);
				if (header.Length < 7)
				{
					return false;
				}

				if (header.Length == 10 && header.StartsWith("ID3"u8))
				{
					int tagSize = ((header[6] & 0x7F) << 21) | ((header[7] & 0x7F) << 14) | ((header[8] & 0x7F) << 7) | (header[9] & 0x7F);
					int totalSize = 10 + tagSize + ((header[5] & 0x10) != 0 ? 10 : 0);
					byte[] tag = sequence.Read((int)Math.Min(totalSize, sequence.Remaining));
					_firstTimestamp ??= ReadTimestamp(tag);
					continue;
				}

				if (!AdtsFrame.TryReadHeader(header, out int frameLength, out int headerLength) || frameLength > sequence.Remaining)
				{
					sequence.Skip(1);
					continue;
				}

				byte[] frameData = sequence.Read(frameLength);
				AdtsFrame frame = AdtsFrame.Create(frameData, headerLength, null);

				if (_track.SampleDescription.IsEmpty)
				{
					_track.SampleDescription = BuildAacSampleDescription(frame.ObjectType, frame.SampleRateIndex, frame.ChannelConfiguration);
					_track.Timescale = checked((uint)AacSampleRates[frame.SampleRateIndex]);
					if (_firstTimestamp is long timestamp)
					{
						_track.StartSeconds = timestamp / 90000D;
					}
					else
					{
						_track.IsStartKnown = false;
					}
				}

				Pending.Enqueue(new(_track, _nextTime, frame.Duration, 0, true) { Data = frame.Data });
				_nextTime += frame.Duration;
			}

			return true;
		}

		private static long? ReadTimestamp(byte[] tag)
		{
			int index = tag.AsSpan().IndexOf(TimestampOwner);
			return index >= 0 && index + TimestampOwner.Length + 8 <= tag.Length
				? (long)(BinaryPrimitives.ReadUInt64BigEndian(tag.AsSpan(index + TimestampOwner.Length)) & Mask33)
				: null;
		}
	}

	/// <summary>
	/// An AAC frame from an ADTS stream, without its ADTS header.
	/// </summary>
	private sealed class AdtsFrame(ReadOnlyMemory<byte> data, int objectType, int sampleRateIndex, int channelConfiguration, long duration, long? presentationTime)
	{
		internal ReadOnlyMemory<byte> Data => data;
		internal int ObjectType => objectType;
		internal int SampleRateIndex => sampleRateIndex;
		internal int ChannelConfiguration => channelConfiguration;
		internal long Duration => duration;
		internal long? PresentationTime => presentationTime;

		/// <summary>
		/// Checks an ADTS header: the sync word, layer 0, a known sample rate and a length that covers the header.
		/// </summary>
		internal static bool TryReadHeader(ReadOnlySpan<byte> header, out int frameLength, out int headerLength)
		{
			frameLength = 0;
			headerLength = 0;

			if (header.Length < 7 || header[0] != 0xFF || (header[1] & 0xF6) != 0xF0 || ((header[2] >> 2) & 0x0F) > 12)
			{
				return false;
			}

			headerLength = (header[1] & 0x01) != 0 ? 7 : 9;
			frameLength = ((header[3] & 0x03) << 11) | (header[4] << 3) | (header[5] >> 5);
			return frameLength > headerLength;
		}

		internal static AdtsFrame Create(ReadOnlySpan<byte> frame, int headerLength, long? presentationTime) =>
			new(
				frame[headerLength..].ToArray(),
				((frame[2] >> 6) & 0x03) + 1,
				(frame[2] >> 2) & 0x0F,
				((frame[2] & 0x01) << 2) | (frame[3] >> 6),
				1024L * ((frame[6] & 0x03) + 1),
				presentationTime);
	}

	/// <summary>
	/// Collects the audio payload of PES packets, whose ADTS frames can cross packet boundaries.
	/// </summary>
	private sealed class AdtsBuffer
	{
		private byte[] _data = new byte[16 * 1024];
		private int _start;
		private int _length;
		private long? _presentationTime;

		internal void Append(ReadOnlySpan<byte> payload, long? presentationTime)
		{
			if (_length == 0)
			{
				_start = 0;
			}

			// The packet's timestamp belongs to the first frame that starts in it.
			_presentationTime ??= presentationTime;

			if (_start + _length + payload.Length > _data.Length)
			{
				byte[] data = _length + payload.Length > _data.Length ? new byte[Math.Max(_data.Length * 2, _length + payload.Length)] : _data;
				_data.AsSpan(_start, _length).CopyTo(data);
				_data = data;
				_start = 0;
			}

			payload.CopyTo(_data.AsSpan(_start + _length));
			_length += payload.Length;
		}

		internal bool TryReadFrame([NotNullWhen(true)] out AdtsFrame? frame)
		{
			while (_length >= 7)
			{
				ReadOnlySpan<byte> data = _data.AsSpan(_start, _length);
				if (!AdtsFrame.TryReadHeader(data, out int frameLength, out int headerLength))
				{
					_start++;
					_length--;
					continue;
				}

				if (frameLength > _length)
				{
					break;
				}

				frame = AdtsFrame.Create(data[..frameLength], headerLength, _presentationTime);
				_presentationTime = null;
				_start += frameLength;
				_length -= frameLength;
				return true;
			}

			frame = null;
			return false;
		}
	}

	#endregion
}
