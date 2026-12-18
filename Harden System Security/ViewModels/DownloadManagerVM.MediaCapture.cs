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
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using HardenSystemSecurity.MediaCapture;

namespace HardenSystemSecurity.ViewModels;

/// <summary>
/// Downloads of adaptive streams (HLS and DASH) and of the files players stream in byte ranges, which Media Capture adds.
/// A stream arrives as many small segments or ranges, often with video and audio apart; they are downloaded several at a time
/// into one part file and then joined into a single video file.
/// </summary>
internal sealed partial class DownloadManagerVM
{
	// The part file holds segments in the order they finished, indexed by the checkpoint. Its own extension also marks the
	// download as a stream download in the history, so it resumes through the stream engine after a restart.
	private const string StreamPartSuffix = ".hssstream.part";
	private const string StreamAssemblySuffix = ".hssstream.joining";

	// Each connection holds its segment in memory until it is written, which bounds the memory a stream download uses.
	private const int MaxStreamConnections = 8;
	private const int MaxBufferedPieceBytes = 32 * 1024 * 1024;

	// An encrypted piece is decrypted whole, so it stays in memory up to this size.
	private const int MaxEncryptedPieceBytes = 256 * 1024 * 1024;
	private const int MaxStreamTextLength = 16 * 1024 * 1024;
	private const int StreamPieceAttempts = 3;

	// Streams described as one file are fetched in ranges of this size, several at a time.
	private const long StreamRangeLength = 8L * 1024 * 1024;

	/// <summary>
	/// Reads the qualities a stream offers, with the requests the browser made for it.
	/// </summary>
	/// <param name="manifest">The HLS playlist or DASH manifest the page loaded, or for one embedded in the page's data, the address of that data.</param>
	/// <param name="format">"HLS" or "DASH".</param>
	/// <param name="capturedText">The playlist or manifest as the page received it, when it can't be read again from its address; or null to download it.</param>
	/// <param name="referrer">The Referer the browser sent for the manifest.</param>
	/// <param name="userAgent">The browser's User-Agent.</param>
	/// <param name="cookies">The browser's cookies for the manifest.</param>
	/// <param name="cancellationToken">Stops the requests.</param>
	/// <returns>The stream's qualities.</returns>
	internal async Task<MediaStreamCatalog> ReadCapturedStreamAsync(Uri manifest, string format, string? capturedText, string referrer, string userAgent, List<Cookie> cookies, CancellationToken cancellationToken)
	{
		if (MediaCaptureBlockList.IsBlocked(manifest))
		{
			throw new InvalidOperationException(MediaCaptureBlockList.BlockedMessage);
		}

		ImportCapturedCookies(cookies);

		return await MediaCaptureStreams.ReadCatalogAsync(
			manifest,
			format,
			capturedText,
			(link, token) => ReadStreamTextAsync(link, referrer, userAgent, token),
			(link, token) => ReadStreamSizeAsync(link, referrer, userAgent, token),
			cancellationToken).ConfigureAwait(false);
	}

	/// <summary>
	/// Reads the files a page's player streams in byte ranges as one quality, after checking that each can be downloaded whole.
	/// </summary>
	/// <param name="file">The video file, or the audio file of a player without video.</param>
	/// <param name="audioFile">The separate audio file, or null.</param>
	/// <param name="hasVideo">Whether <paramref name="file"/> holds video.</param>
	/// <param name="width">The video's width as the player shows it, or 0.</param>
	/// <param name="height">The video's height as the player shows it, or 0.</param>
	/// <param name="durationSeconds">The video's length as the player states it, or 0.</param>
	/// <param name="referrer">The Referer the browser sends for the files.</param>
	/// <param name="userAgent">The browser's User-Agent.</param>
	/// <param name="cookies">The browser's cookies for the files.</param>
	/// <param name="cancellationToken">Stops the requests.</param>
	/// <returns>The files as one quality.</returns>
	internal async Task<MediaStreamCatalog> ReadCapturedFilesAsync(Uri file, Uri? audioFile, bool hasVideo, int width, int height, double durationSeconds, string referrer, string userAgent, List<Cookie> cookies, CancellationToken cancellationToken)
	{
		if (MediaCaptureBlockList.IsBlocked(file) || (audioFile is not null && MediaCaptureBlockList.IsBlocked(audioFile)))
		{
			throw new InvalidOperationException(MediaCaptureBlockList.BlockedMessage);
		}

		ImportCapturedCookies(cookies);

		return await MediaCaptureStreams.ReadFilesCatalogAsync(
			file,
			audioFile,
			hasVideo,
			width,
			height,
			durationSeconds,
			(link, token) => ReadStreamFileSizeAsync(link, referrer, userAgent, token),
			cancellationToken).ConfigureAwait(false);
	}

	/// <summary>
	/// Queues a stream quality found by Media Capture. The download joins its segments into one file when they are all in.
	/// </summary>
	/// <param name="choice">The quality to download.</param>
	/// <param name="fileName">The file name to save the video under.</param>
	/// <param name="referrer">The Referer the browser sends for the stream, or empty for none.</param>
	/// <param name="userAgent">The browser's User-Agent.</param>
	/// <param name="cookies">The browser's cookies for the stream's addresses.</param>
	/// <returns>The file name the download was queued under.</returns>
	internal async Task<string> QueueCapturedStreamAsync(MediaStreamChoice choice, string fileName, string referrer, string userAgent, List<Cookie> cookies)
	{
		if (MediaCaptureBlockList.IsBlocked(choice.Source)
			|| (Uri.TryCreate(choice.Audio, UriKind.Absolute, out Uri? audioLink) && MediaCaptureBlockList.IsBlocked(audioLink)))
		{
			throw new InvalidOperationException(MediaCaptureBlockList.BlockedMessage);
		}

		_ = Directory.CreateDirectory(ResolvedDownloadDirectory);
		ArmCompletionAction();
		ImportCapturedCookies(cookies);

		// Media Capture's dialog is open while it adds downloads, so a name conflict keeps both files instead of asking.
		string filePath = await ResolveInitialFilePathAsync(choice.Source, fileName)
			?? GetUniqueDestinationPath(ResolvedDownloadDirectory, fileName);
		string checkpointFilePath = GetCheckpointFilePath(filePath);

		// The stream's details are saved before the item is listed, so the download can start or resume from them at any time.
		SaveStreamCheckpoint(checkpointFilePath, new StreamCheckpointRecord
		{
			StreamFormat = choice.Format,
			StreamSource = choice.Source.AbsoluteUri,
			StreamVideo = choice.Video,
			StreamAudio = choice.Audio,
			StreamManifestText = choice.ManifestText
		});

		DownloadManagerItem item = new()
		{
			SourceUrl = choice.Source.AbsoluteUri,
			DisplayName = Path.GetFileName(filePath),
			DestinationDirectory = ResolvedDownloadDirectory,
			FilePath = filePath,
			TemporaryFilePath = string.Concat(filePath, StreamPartSuffix),
			CheckpointFilePath = checkpointFilePath,
			TotalBytes = choice.TotalBytes,
			SupportsRangeRequests = true,
			ParallelConnectionsUsed = Math.Clamp(ParallelConnectionsPerDownload, 1, MaxStreamConnections),
			State = DownloadState.Queued,
			CreatedAtUtc = DateTimeOffset.UtcNow,
			RequestReferrer = referrer,
			RequestUserAgent = userAgent
		};

		DownloadItems.Insert(0, item);
		_ = TryEnqueuePendingItem(item);
		await RefreshFilteredDownloadItemsAsync();
		await SaveHistoryAsync();
		ProcessPendingDownloads();
		MainInfoBar.WriteSuccess($"Queued '{item.DisplayName}' from Media Capture.");
		return item.DisplayName;
	}

	private static bool IsStreamDownload(DownloadManagerItem item) => item.TemporaryFilePath.EndsWith(StreamPartSuffix, StringComparison.OrdinalIgnoreCase);

	/// <summary>
	/// Runs a stream download with the same queue, pause, delete and completion handling as <see cref="DownloadAsync"/>.
	/// </summary>
	private async Task DownloadStreamAsync(DownloadManagerItem item)
	{
		using CancellationTokenSource cancellationTokenSource = new();
		ActiveDownloadOperation activeDownloadOperation = new(cancellationTokenSource);

		if (item.State is DownloadState.Deleted)
		{
			lock (_queueLock)
			{
				_activeDownloadCount = Math.Max(0, _activeDownloadCount - 1);
			}

			ProcessPendingDownloads();
			await MaybeRunCompletionActionAsync().ConfigureAwait(false);
			_ = activeDownloadOperation.CompletionSource.TrySetResult(true);
			return;
		}

		lock (_activeDownloadsLock)
		{
			_activeDownloads[item] = activeDownloadOperation;
		}

		StreamDownloadRun? run = null;
		CancellationToken cancellationToken = cancellationTokenSource.Token;

		try
		{
			// Network errors and expired segment links are retried without a limit, like other downloads. Each attempt reads the
			// manifest again for fresh segment links and keeps the segments already downloaded.
			while (true)
			{
				cancellationToken.ThrowIfCancellationRequested();

				try
				{
					run ??= new(
						LoadStreamCheckpoint(item) ?? throw new InvalidOperationException("The stream's details are missing. Add it again from Media Capture."),
						item.TotalBytes);
					await DownloadStreamAttemptAsync(item, run, cancellationToken).ConfigureAwait(false);
					break;
				}
				catch (Exception ex) when (!cancellationToken.IsCancellationRequested && ex is not (NotSupportedException or InvalidDataException or InvalidOperationException))
				{
					await Task.Delay(TimeSpan.FromSeconds(4), cancellationToken).ConfigureAwait(false);
				}
			}
		}
		catch (Exception) when (cancellationTokenSource.IsCancellationRequested)
		{
			try
			{
				if (run is not null && !activeDownloadOperation.DeleteRequested)
				{
					await PersistStreamProgressAsync(item, run, force: true).ConfigureAwait(false);
				}
			}
			catch (Exception ex)
			{
				MainInfoBar.WriteError(ex);
			}

			await UpdateItemAsync(item, current =>
			{
				current.State = activeDownloadOperation.DeleteRequested
					? DownloadState.Deleted
					: DownloadState.Paused;
				current.ErrorMessage = null;
				current.CompletedAtUtc = null;
				current.CurrentBytesPerSecond = 0;
			}).ConfigureAwait(false);

			await SaveHistoryAsync().ConfigureAwait(false);
		}
		catch (Exception ex) when (ex is NotSupportedException or InvalidDataException or InvalidOperationException)
		{
			// The stream can't be saved, for example because it is encrypted or its pieces are damaged. Retrying wouldn't change that.
			await UpdateItemAsync(item, current =>
			{
				current.State = DownloadState.Failed;
				current.ErrorMessage = ex.Message;
				current.CompletedAtUtc = null;
				current.CurrentBytesPerSecond = 0;
			}).ConfigureAwait(false);

			await SaveHistoryAsync().ConfigureAwait(false);
		}
		finally
		{
			lock (_activeDownloadsLock)
			{
				_ = _activeDownloads.Remove(item);
			}

			lock (_queueLock)
			{
				_activeDownloadCount = Math.Max(0, _activeDownloadCount - 1);
			}

			_ = activeDownloadOperation.CompletionSource.TrySetResult(true);
			ProcessPendingDownloads();
		}

		// Removal waits for the worker to finish, so automatic removal must run after its cleanup.
		if (item.State is DownloadState.Completed && RemoveCompletedDownloadsFromList)
		{
			_ = await RemoveItemFromListAsync(item, announce: false).ConfigureAwait(false);
		}

		await MaybeRunCompletionActionAsync().ConfigureAwait(false);
	}

	private async Task DownloadStreamAttemptAsync(DownloadManagerItem item, StreamDownloadRun run, CancellationToken cancellationToken)
	{
		await UpdateItemAsync(item, static current =>
		{
			current.State = DownloadState.Running;
			current.ErrorMessage = null;
			current.CompletedAtUtc = null;
			current.CurrentBytesPerSecond = 0;
		}).ConfigureAwait(false);

		_ = Directory.CreateDirectory(item.DestinationDirectory);

		StreamCheckpointRecord checkpoint = run.Checkpoint;
		List<MediaStreamTrackPlan> tracks = await MediaCaptureStreams.PlanAsync(
			checkpoint.StreamFormat,
			new Uri(checkpoint.StreamSource),
			checkpoint.StreamVideo,
			checkpoint.StreamAudio,
			checkpoint.StreamManifestText,
			(link, token) => ReadStreamTextAsync(link, item.RequestReferrer, item.RequestUserAgent, token),
			cancellationToken).ConfigureAwait(false);

		foreach (MediaStreamTrackPlan track in tracks)
		{
			if (track.SingleFile is { } singleFile)
			{
				await SplitStreamFileAsync(item, track, singleFile, cancellationToken).ConfigureAwait(false);
			}

			if ((track.Initialization is { } initialization && MediaCaptureBlockList.IsBlocked(initialization.Link))
				|| track.Pieces.Exists(static piece => MediaCaptureBlockList.IsBlocked(piece.Link)))
			{
				throw new InvalidOperationException(MediaCaptureBlockList.BlockedMessage);
			}
		}

		List<StreamJob> jobs = PrepareStreamJobs(item, run, tracks);

		if (jobs.Count > 0)
		{
			await DownloadStreamPiecesAsync(item, run, jobs, cancellationToken).ConfigureAwait(false);
		}

		await PersistStreamProgressAsync(item, run, force: true).ConfigureAwait(false);
		cancellationToken.ThrowIfCancellationRequested();
		await FinalizeStreamDownloadAsync(item, run, tracks, cancellationToken).ConfigureAwait(false);
	}

	/// <summary>
	/// Matches the checkpoint to the stream's current pieces and lists the pieces still to download, the initialization
	/// sections first and then the tracks side by side, so video and audio progress together.
	/// </summary>
	private static List<StreamJob> PrepareStreamJobs(DownloadManagerItem item, StreamDownloadRun run, List<MediaStreamTrackPlan> tracks)
	{
		StreamCheckpointRecord checkpoint = run.Checkpoint;
		List<int> pieceCounts = new(tracks.Count);
		foreach (MediaStreamTrackPlan track in tracks)
		{
			pieceCounts.Add(track.Pieces.Count + (track.Initialization is null ? 0 : 1));
		}

		long recordedBytes = 0;
		foreach (long length in checkpoint.StreamPieceLengths)
		{
			recordedBytes += length;
		}

		long partLength = File.Exists(item.TemporaryFilePath) ? new FileInfo(item.TemporaryFilePath).Length : 0;

		// A manifest with other piece counts describes another stream, and a part file shorter than its index lost data.
		// Either way the download starts over.
		lock (run.SyncRoot)
		{
			if (!checkpoint.StreamTrackPieceCounts.SequenceEqual(pieceCounts)
				|| checkpoint.StreamPieceTracks.Count != checkpoint.StreamPieceLengths.Count
				|| checkpoint.StreamPieceIndexes.Count != checkpoint.StreamPieceLengths.Count
				|| partLength < recordedBytes)
			{
				checkpoint.StreamTrackPieceCounts.Clear();
				checkpoint.StreamTrackPieceCounts.AddRange(pieceCounts);
				checkpoint.StreamPieceTracks.Clear();
				checkpoint.StreamPieceIndexes.Clear();
				checkpoint.StreamPieceLengths.Clear();
				recordedBytes = 0;
				DeleteFileIfExists(item.TemporaryFilePath);
			}

			run.Reset(tracks, recordedBytes);
		}

		HashSet<(int Track, int Index)> completed = [];
		for (int index = 0; index < checkpoint.StreamPieceTracks.Count; index++)
		{
			_ = completed.Add((checkpoint.StreamPieceTracks[index], checkpoint.StreamPieceIndexes[index]));
		}

		List<StreamJob> jobs = [];
		int longestTrack = 0;

		for (int track = 0; track < tracks.Count; track++)
		{
			longestTrack = Math.Max(longestTrack, tracks[track].Pieces.Count);
			if (tracks[track].Initialization is { } initialization && !completed.Contains((track, -1)))
			{
				jobs.Add(new(track, -1, initialization));
			}
		}

		for (int index = 0; index < longestTrack; index++)
		{
			for (int track = 0; track < tracks.Count; track++)
			{
				if (index < tracks[track].Pieces.Count && !completed.Contains((track, index)))
				{
					jobs.Add(new(track, index, tracks[track].Pieces[index]));
				}
			}
		}

		return jobs;
	}

	private async Task DownloadStreamPiecesAsync(DownloadManagerItem item, StreamDownloadRun run, List<StreamJob> jobs, CancellationToken cancellationToken)
	{
		int connections = Math.Clamp(ParallelConnectionsPerDownload, 1, MaxStreamConnections);

		await UpdateItemAsync(item, current =>
		{
			current.SupportsRangeRequests = true;
			current.ParallelConnectionsUsed = connections;
		}).ConfigureAwait(false);

		await PersistStreamProgressAsync(item, run, force: true).ConfigureAwait(false);

		await using FileStream part = new(item.TemporaryFilePath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read, bufferSize: 1, useAsync: true);

		// Bytes past the last indexed piece come from a piece that was being written when the download stopped.
		long indexedLength = run.CommittedBytes;
		if (part.Length != indexedLength)
		{
			part.SetLength(indexedLength);
		}

		part.Position = indexedLength;

		using SemaphoreSlim writeLock = new(1, 1);
		using CancellationTokenSource failure = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		int nextJob = -1;

		async Task RunWorkerAsync()
		{
			try
			{
				while (true)
				{
					int index = Interlocked.Increment(ref nextJob);
					if (index >= jobs.Count)
					{
						return;
					}

					await DownloadStreamPieceAsync(item, run, jobs[index], part, writeLock, failure.Token).ConfigureAwait(false);
				}
			}
			catch (Exception)
			{
				// One failed piece stops the others; the next attempt reads the manifest again and continues.
				await failure.CancelAsync().ConfigureAwait(false);
				throw;
			}
		}

		List<Task> workers = new(connections);
		for (int worker = 0; worker < Math.Min(connections, jobs.Count); worker++)
		{
			workers.Add(RunWorkerAsync());
		}

		await Task.WhenAll(workers).ConfigureAwait(false);
	}

	/// <summary>
	/// Downloads one piece, trying again a few times before the whole attempt starts over with a fresh manifest.
	/// </summary>
	private async Task DownloadStreamPieceAsync(DownloadManagerItem item, StreamDownloadRun run, StreamJob job, FileStream part, SemaphoreSlim writeLock, CancellationToken cancellationToken)
	{
		for (int attempt = 1; ; attempt++)
		{
			try
			{
				await DownloadStreamPieceOnceAsync(item, run, job, part, writeLock, cancellationToken).ConfigureAwait(false);
				return;
			}
			catch (Exception) when (!cancellationToken.IsCancellationRequested && attempt < StreamPieceAttempts)
			{
				await Task.Delay(TimeSpan.FromSeconds(2 * attempt), cancellationToken).ConfigureAwait(false);
			}
		}
	}

	private async Task DownloadStreamPieceOnceAsync(DownloadManagerItem item, StreamDownloadRun run, StreamJob job, FileStream part, SemaphoreSlim writeLock, CancellationToken cancellationToken)
	{
		MediaStreamPiece piece = job.Piece;
		using HttpRequestMessage request = new(HttpMethod.Get, piece.Link);
		if (piece.Offset > 0 || piece.Length > 0)
		{
			request.Headers.Range = new RangeHeaderValue(piece.Offset, piece.Length > 0 ? piece.Offset + piece.Length - 1 : null);
		}

		ApplyStreamRequestHeaders(request, item.RequestReferrer, item.RequestUserAgent);
		using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

		if (!response.IsSuccessStatusCode)
		{
			throw new HttpRequestException($"The server returned {FormatDownloadHttpStatus(response)} for a segment of the stream.", null, response.StatusCode);
		}

		// Some servers answer a refused request with a web page and a success status; it must not end up inside the video.
		if (response.Content.Headers.ContentType?.MediaType is { } mediaType
			&& mediaType.StartsWith("text/html", StringComparison.OrdinalIgnoreCase))
		{
			throw new HttpRequestException("The server returned a web page instead of a segment of the stream.");
		}

		long bytesToSkip = 0;
		if (request.Headers.Range is not null)
		{
			if (response.StatusCode == HttpStatusCode.PartialContent)
			{
				if (response.Content.Headers.ContentRange is not { HasRange: true } range || range.From != piece.Offset)
				{
					throw new HttpRequestException("The server returned a byte range that doesn't match the segment.");
				}
			}
			else
			{
				// The server ignored the range and sent the whole file, so the segment is cut out of it.
				bytesToSkip = piece.Offset;
			}
		}

		long expectedLength = piece.Length > 0 ? piece.Length : -1;
		long announcedLength = expectedLength > 0 ? expectedLength : (response.Content.Headers.ContentLength - bytesToSkip) ?? 0;

		await using Stream source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
		using CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		using MemoryStream buffer = new((int)Math.Clamp(announcedLength, 0, MaxBufferedPieceBytes));
		byte[] chunk = GC.AllocateUninitializedArray<byte>(GetBufferSize());
		long received = 0;
		long liveBytes = 0;

		// Where this piece's bytes start in the part file while it holds the write lock. A failed write is cut off there,
		// because the checkpoint finds each piece by adding up the lengths of the pieces before it.
		long writeStart = -1;
		bool holdsWriteLock = false;

		try
		{
			while (bytesToSkip > 0)
			{
				int skipped = await ReadDownloadAsync(source, chunk.AsMemory(0, (int)Math.Min(chunk.Length, bytesToSkip)), readTimeout).ConfigureAwait(false);
				if (skipped == 0)
				{
					throw new EndOfStreamException("The server ended the response before the segment.");
				}

				bytesToSkip -= skipped;
			}

			while (expectedLength < 0 || received < expectedLength)
			{
				int maxRead = GetReadChunkSize(chunk.Length);
				if (expectedLength > 0)
				{
					maxRead = (int)Math.Min(maxRead, expectedLength - received);
				}

				int bytesRead = await ReadDownloadAsync(source, chunk.AsMemory(0, maxRead), readTimeout).ConfigureAwait(false);
				if (bytesRead == 0)
				{
					break;
				}

				await _rateLimiter.WaitAsync(bytesRead, GetSpeedLimitBytesPerSecond, cancellationToken).ConfigureAwait(false);

				if (piece.KeyLink is not null && buffer.Length + bytesRead > MaxEncryptedPieceBytes)
				{
					throw new InvalidDataException("An encrypted segment of the stream is too large to decrypt.");
				}

				// Large pieces, such as a stream stored as one file on a server without byte ranges, go straight to the part file.
				// Encrypted pieces are decrypted whole before they are written.
				if (!holdsWriteLock && piece.KeyLink is null && buffer.Length + bytesRead > MaxBufferedPieceBytes)
				{
					await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
					holdsWriteLock = true;
					writeStart = part.Position;
					await part.WriteAsync(buffer.GetBuffer().AsMemory(0, (int)buffer.Length), cancellationToken).ConfigureAwait(false);
					buffer.SetLength(0);
				}

				if (holdsWriteLock)
				{
					await part.WriteAsync(chunk.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
				}
				else
				{
					await buffer.WriteAsync(chunk.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
				}

				received += bytesRead;
				liveBytes += bytesRead;
				_ = Interlocked.Add(ref run.LiveBytes, bytesRead);
				await PersistStreamProgressAsync(item, run, force: false).ConfigureAwait(false);
			}

			if (expectedLength > 0 && received < expectedLength)
			{
				throw new EndOfStreamException("The server ended the response before the segment was complete.");
			}

			long writtenLength = received;

			if (!holdsWriteLock)
			{
				ReadOnlyMemory<byte> pieceData = buffer.GetBuffer().AsMemory(0, (int)buffer.Length);

				if (piece.KeyLink is { } keyLink)
				{
					byte[] key = await GetStreamKeyAsync(item, run, keyLink, cancellationToken).ConfigureAwait(false);
					pieceData = DecryptStreamPiece(pieceData.Span, key, piece.KeyIV.Span);
					writtenLength = pieceData.Length;
				}

				await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
				holdsWriteLock = true;
				writeStart = part.Position;
				await part.WriteAsync(pieceData, cancellationToken).ConfigureAwait(false);
			}

			// Recorded while the part file is still locked, so the index lists the pieces in the order of their bytes.
			lock (run.SyncRoot)
			{
				run.Checkpoint.StreamPieceTracks.Add(job.Track);
				run.Checkpoint.StreamPieceIndexes.Add(job.Index);
				run.Checkpoint.StreamPieceLengths.Add(writtenLength);
				run.Commit(job, writtenLength);
				_ = Interlocked.Add(ref run.LiveBytes, -liveBytes);
				liveBytes = 0;
			}

			writeStart = -1;
		}
		finally
		{
			if (liveBytes > 0)
			{
				_ = Interlocked.Add(ref run.LiveBytes, -liveBytes);
			}

			if (holdsWriteLock)
			{
				if (writeStart >= 0)
				{
					part.SetLength(writeStart);
					part.Position = writeStart;
				}

				_ = writeLock.Release();
			}
		}

		await PersistStreamProgressAsync(item, run, force: false).ConfigureAwait(false);
	}

	/// <summary>
	/// The AES-128 key of an HLS stream, fetched once per download attempt and shared by the pieces that use it.
	/// </summary>
	private static async Task<byte[]> GetStreamKeyAsync(DownloadManagerItem item, StreamDownloadRun run, Uri keyLink, CancellationToken cancellationToken)
	{
		lock (run.SyncRoot)
		{
			if (run.Keys.TryGetValue(keyLink.AbsoluteUri, out byte[]? knownKey))
			{
				return knownKey;
			}
		}

		byte[] key = await ReadStreamKeyAsync(keyLink, item.RequestReferrer, item.RequestUserAgent, cancellationToken).ConfigureAwait(false);

		lock (run.SyncRoot)
		{
			run.Keys[keyLink.AbsoluteUri] = key;
		}

		return key;
	}

	/// <summary>
	/// Gets an AES-128 key: 16 bytes from the key's web address with the stream's request headers and cookies, or from the
	/// key's data address itself.
	/// </summary>
	private static async Task<byte[]> ReadStreamKeyAsync(Uri link, string referrer, string userAgent, CancellationToken cancellationToken)
	{
		byte[] key;

		if (string.Equals(link.Scheme, "data", StringComparison.OrdinalIgnoreCase))
		{
			key = ReadDataAddress(link.OriginalString);
		}
		else
		{
			using HttpRequestMessage request = new(HttpMethod.Get, link);
			ApplyStreamRequestHeaders(request, referrer, userAgent);
			using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

			if (!response.IsSuccessStatusCode)
			{
				throw new HttpRequestException($"The server returned {FormatDownloadHttpStatus(response)} for the stream's key.", null, response.StatusCode);
			}

			key = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
		}

		// Anything else, such as a sign-in page, isn't a key. A later attempt asks again, which helps once the session is valid.
		if (key.Length != 16)
		{
			throw new HttpRequestException("The server didn't return the stream's 16-byte key.");
		}

		return key;
	}

	/// <summary>
	/// The bytes of a data address, such as data:text/plain;base64,ABEiM0RVZneImaq7zN3u/w==.
	/// </summary>
	private static byte[] ReadDataAddress(string address)
	{
		int separatorIndex = address.IndexOf(',', StringComparison.Ordinal);
		if (separatorIndex < 0)
		{
			throw new InvalidDataException("The stream's key address holds no key.");
		}

		string payload = Uri.UnescapeDataString(address.AsSpan(separatorIndex + 1));

		try
		{
			return address.AsSpan(0, separatorIndex).EndsWith(";base64", StringComparison.OrdinalIgnoreCase)
				? Convert.FromBase64String(payload)
				: Encoding.Latin1.GetBytes(payload);
		}
		catch (FormatException ex)
		{
			throw new InvalidDataException("The stream's key address holds no key.", ex);
		}
	}

	/// <summary>
	/// Removes HLS AES-128 encryption: AES in CBC mode over the whole piece, with PKCS7 padding.
	/// </summary>
	private static byte[] DecryptStreamPiece(ReadOnlySpan<byte> data, byte[] key, ReadOnlySpan<byte> initializationVector)
	{
		try
		{
			using Aes aes = Aes.Create();
			aes.Key = key;
			return aes.DecryptCbc(data, initializationVector, PaddingMode.PKCS7);
		}
		catch (CryptographicException ex)
		{
			throw new InvalidDataException("The stream's key doesn't decrypt its segments.", ex);
		}
	}

	/// <summary>
	/// A representation stored as one file is fetched in byte ranges when the server supports them, several at a time like segments.
	/// </summary>
	private static async Task SplitStreamFileAsync(DownloadManagerItem item, MediaStreamTrackPlan track, Uri link, CancellationToken cancellationToken)
	{
		using HttpRequestMessage request = new(HttpMethod.Get, link);
		request.Headers.Range = new RangeHeaderValue(0, 0);
		ApplyStreamRequestHeaders(request, item.RequestReferrer, item.RequestUserAgent);
		using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

		if (!response.IsSuccessStatusCode)
		{
			throw new HttpRequestException($"The server returned {FormatDownloadHttpStatus(response)} for the stream's file.", null, response.StatusCode);
		}

		track.Pieces.Clear();

		if (response.StatusCode == HttpStatusCode.PartialContent && response.Content.Headers.ContentRange?.Length is long totalLength && totalLength > 0)
		{
			for (long offset = 0; offset < totalLength; offset += StreamRangeLength)
			{
				track.Pieces.Add(new(link, offset, Math.Min(StreamRangeLength, totalLength - offset), 0));
			}
		}
		else
		{
			track.Pieces.Add(new(link, 0, -1, 0));
		}
	}

	/// <summary>
	/// Joins the pieces into the final file, then completes the item like any other download.
	/// </summary>
	private async Task FinalizeStreamDownloadAsync(DownloadManagerItem item, StreamDownloadRun run, List<MediaStreamTrackPlan> tracks, CancellationToken cancellationToken)
	{
		List<List<MediaStreamRegion>> sources;
		lock (run.SyncRoot)
		{
			sources = BuildStreamSources(run.Checkpoint, tracks);
		}

		string assemblyPath = string.Concat(item.FilePath, StreamAssemblySuffix);
		string partPath = item.TemporaryFilePath;
		bool isMp4;

		try
		{
			DeleteFileIfExists(assemblyPath);
			isMp4 = await Task.Run(() => MediaCaptureMuxer.Assemble(partPath, sources, assemblyPath, cancellationToken), cancellationToken).ConfigureAwait(false);
		}
		catch (InvalidDataException)
		{
			DeleteFileIfExists(assemblyPath);

			// Damaged pieces, such as an error page a server sent in place of a segment, can't be joined.
			// The download starts over when it is resumed, which fetches every piece again.
			lock (run.SyncRoot)
			{
				run.Checkpoint.StreamTrackPieceCounts.Clear();
				run.Checkpoint.StreamPieceTracks.Clear();
				run.Checkpoint.StreamPieceIndexes.Clear();
				run.Checkpoint.StreamPieceLengths.Clear();
				run.Reset(tracks, 0);
			}

			DeleteFileIfExists(partPath);
			SaveStreamCheckpoint(GetCheckpointFilePath(item.FilePath), run.Checkpoint);
			throw;
		}
		catch (Exception)
		{
			DeleteFileIfExists(assemblyPath);
			throw;
		}

		string finalFilePath = item.FilePath;
		if (!isMp4 && !string.Equals(Path.GetExtension(finalFilePath), ".ts", StringComparison.OrdinalIgnoreCase))
		{
			// Codecs that MP4 can't take here keep the stream in MPEG-TS, and the file gets the matching extension.
			finalFilePath = GetUniqueDestinationPath(item.DestinationDirectory, Path.ChangeExtension(Path.GetFileName(finalFilePath), ".ts"));
		}

		File.Move(assemblyPath, finalFilePath, overwrite: true);
		DeleteFileIfExists(partPath);
		DeleteFileIfExists(GetCheckpointFilePath(item.FilePath));
		long fileLength = new FileInfo(finalFilePath).Length;

		await UpdateItemAsync(item, current =>
		{
			current.State = DownloadState.Completed;
			current.ErrorMessage = null;
			current.FilePath = finalFilePath;
			current.DisplayName = Path.GetFileName(finalFilePath);
			current.BytesReceived = fileLength;
			current.TotalBytes = fileLength;
			current.CompletedAtUtc = DateTimeOffset.UtcNow;
			current.TemporaryFilePath = string.Empty;
			current.CheckpointFilePath = string.Empty;
			current.CurrentBytesPerSecond = 0;
		}).ConfigureAwait(false);

		ShowDownloadCompletedToast(item);
		await SaveHistoryAsync().ConfigureAwait(false);
		_ = RefreshPreviewAsync(item);
	}

	/// <summary>
	/// Lists, for each track, where its pieces are in the part file, in playback order.
	/// </summary>
	private static List<List<MediaStreamRegion>> BuildStreamSources(StreamCheckpointRecord checkpoint, List<MediaStreamTrackPlan> tracks)
	{
		Dictionary<(int Track, int Index), MediaStreamRegion> regions = [];
		long offset = 0;

		for (int index = 0; index < checkpoint.StreamPieceLengths.Count; index++)
		{
			long length = checkpoint.StreamPieceLengths[index];
			regions[(checkpoint.StreamPieceTracks[index], checkpoint.StreamPieceIndexes[index])] = new(offset, length);
			offset += length;
		}

		List<List<MediaStreamRegion>> sources = new(tracks.Count);
		for (int track = 0; track < tracks.Count; track++)
		{
			List<MediaStreamRegion> source = [];
			for (int index = tracks[track].Initialization is null ? 0 : -1; index < tracks[track].Pieces.Count; index++)
			{
				source.Add(regions.TryGetValue((track, index), out MediaStreamRegion? region)
					? region
					: throw new InvalidDataException("A downloaded piece of the stream is missing."));
			}

			sources.Add(source);
		}

		return sources;
	}

	/// <summary>
	/// Updates the item, the checkpoint and the history as pieces arrive, at the same rates as other downloads.
	/// </summary>
	private async Task PersistStreamProgressAsync(DownloadManagerItem item, StreamDownloadRun run, bool force)
	{
		StreamCheckpointRecord? checkpointSnapshot = null;
		long bytesReceived;
		long? totalBytes;
		long currentBytesPerSecond;
		bool shouldRefreshUi;
		bool shouldPersistHistory;
		DateTimeOffset now = DateTimeOffset.UtcNow;

		lock (run.SyncRoot)
		{
			bytesReceived = run.CommittedBytes + Interlocked.Read(ref run.LiveBytes);
			totalBytes = run.EstimateTotalBytes(bytesReceived);

			if (run.LastSpeedSampleUtc == DateTimeOffset.MinValue)
			{
				run.LastSpeedSampleUtc = now;
				run.LastSpeedSampleBytes = bytesReceived;
			}
			else
			{
				TimeSpan elapsed = now - run.LastSpeedSampleUtc;
				if (elapsed >= TimeSpan.FromSeconds(1))
				{
					double instantaneousBytesPerSecond = Math.Max(0, bytesReceived - run.LastSpeedSampleBytes) / elapsed.TotalSeconds;
					run.SmoothedBytesPerSecond = run.SmoothedBytesPerSecond <= 0
						? instantaneousBytesPerSecond
						: (run.SmoothedBytesPerSecond * 0.6D) + (instantaneousBytesPerSecond * 0.4D);

					run.LastSpeedSampleUtc = now;
					run.LastSpeedSampleBytes = bytesReceived;
				}
			}

			currentBytesPerSecond = (long)Math.Max(0, Math.Round(run.SmoothedBytesPerSecond));

			shouldRefreshUi = force || now - run.LastUiRefreshUtc >= TimeSpan.FromMilliseconds(250);
			if (shouldRefreshUi)
			{
				run.LastUiRefreshUtc = now;
			}

			if (force || now - run.LastCheckpointPersistUtc >= TimeSpan.FromSeconds(1))
			{
				run.LastCheckpointPersistUtc = now;
				checkpointSnapshot = run.Checkpoint.Clone();
			}

			shouldPersistHistory = force || now - run.LastHistoryPersistUtc >= TimeSpan.FromSeconds(1);
			if (shouldPersistHistory)
			{
				run.LastHistoryPersistUtc = now;
			}
		}

		if (shouldRefreshUi)
		{
			await UpdateItemAsync(item, current =>
			{
				current.BytesReceived = bytesReceived;
				current.TotalBytes = totalBytes;
				current.CurrentBytesPerSecond = currentBytesPerSecond;
			}).ConfigureAwait(false);
		}

		if (checkpointSnapshot is not null)
		{
			SaveStreamCheckpoint(GetCheckpointFilePath(item.FilePath), checkpointSnapshot);
		}

		if (shouldPersistHistory)
		{
			await SaveHistoryAsync().ConfigureAwait(false);
		}
	}

	private static StreamCheckpointRecord? LoadStreamCheckpoint(DownloadManagerItem item)
	{
		string checkpointPath = GetCheckpointFilePath(item.FilePath);
		if (!File.Exists(checkpointPath))
		{
			return null;
		}

		try
		{
			StreamCheckpointRecord? record = JsonSerializer.Deserialize(File.ReadAllText(checkpointPath), StreamCheckpointJsonContext.Default.StreamCheckpointRecord);
			return record is { StreamFormat.Length: > 0 } && Uri.TryCreate(record.StreamSource, UriKind.Absolute, out _) ? record : null;
		}
		catch (JsonException)
		{
			return null;
		}
	}

	private static void SaveStreamCheckpoint(string checkpointPath, StreamCheckpointRecord record) =>
		WriteTextAtomically(checkpointPath, JsonSerializer.Serialize(record, StreamCheckpointJsonContext.Default.StreamCheckpointRecord));

	private static async Task<string> ReadStreamTextAsync(Uri link, string referrer, string userAgent, CancellationToken cancellationToken)
	{
		using HttpRequestMessage request = new(HttpMethod.Get, link);
		ApplyStreamRequestHeaders(request, referrer, userAgent);
		using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

		if (!response.IsSuccessStatusCode)
		{
			throw new HttpRequestException($"The server returned {FormatDownloadHttpStatus(response)} for the stream's playlist.", null, response.StatusCode);
		}

		if (response.Content.Headers.ContentLength > MaxStreamTextLength)
		{
			throw new InvalidDataException("The stream's playlist is too large.");
		}

		await using Stream content = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
		using MemoryStream buffer = new();
		byte[] chunk = new byte[81_920];

		while (true)
		{
			int bytesRead = await content.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
			if (bytesRead == 0)
			{
				break;
			}

			if (buffer.Length + bytesRead > MaxStreamTextLength)
			{
				throw new InvalidDataException("The stream's playlist is too large.");
			}

			await buffer.WriteAsync(chunk.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
		}

		// Playlists and manifests are UTF-8; a byte order mark in front is dropped.
		ReadOnlySpan<byte> text = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
		return Encoding.UTF8.GetString(text.StartsWith("\uFEFF"u8) ? text[3..] : text);
	}

	/// <summary>
	/// Gets a file's size from a one-byte range request, which states the full size in Content-Range and also works
	/// on servers that don't answer HEAD requests.
	/// </summary>
	private static async Task<long?> ReadStreamSizeAsync(Uri link, string referrer, string userAgent, CancellationToken cancellationToken)
	{
		using HttpRequestMessage request = new(HttpMethod.Get, link);
		request.Headers.Range = new RangeHeaderValue(0, 0);
		ApplyStreamRequestHeaders(request, referrer, userAgent);
		using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

		return response.StatusCode == HttpStatusCode.PartialContent
			? response.Content.Headers.ContentRange?.Length
			: response.IsSuccessStatusCode ? response.Content.Headers.ContentLength : null;
	}

	/// <summary>
	/// Gets the size of a file a player streams in byte ranges, the same way as <see cref="ReadStreamSizeAsync"/>, but fails
	/// when the server refuses the file or answers with a web page, because the address the player's ranges were taken
	/// from must deliver the whole file.
	/// </summary>
	private static async Task<long?> ReadStreamFileSizeAsync(Uri link, string referrer, string userAgent, CancellationToken cancellationToken)
	{
		using HttpRequestMessage request = new(HttpMethod.Get, link);
		request.Headers.Range = new RangeHeaderValue(0, 0);
		ApplyStreamRequestHeaders(request, referrer, userAgent);
		using HttpResponseMessage response = await DownloadHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

		if (!response.IsSuccessStatusCode)
		{
			throw new HttpRequestException($"The server returned {FormatDownloadHttpStatus(response)} for the player's file.", null, response.StatusCode);
		}

		if (response.Content.Headers.ContentType?.MediaType is { } mediaType && mediaType.StartsWith("text/", StringComparison.OrdinalIgnoreCase))
		{
			throw new HttpRequestException("The server returned a web page instead of the player's file.");
		}

		return response.StatusCode == HttpStatusCode.PartialContent
			? response.Content.Headers.ContentRange?.Length
			: response.Content.Headers.ContentLength;
	}

	/// <summary>
	/// Sends what the browser sent for the stream: its Referer and User-Agent, and its Origin when the request goes to another
	/// site, because players fetch streams with cross-origin requests that carry it and some servers check it.
	/// </summary>
	private static void ApplyStreamRequestHeaders(HttpRequestMessage request, string referrer, string userAgent)
	{
		if (referrer.Length > 0)
		{
			_ = request.Headers.TryAddWithoutValidation("Referer", referrer);

			if (Uri.TryCreate(referrer, UriKind.Absolute, out Uri? page)
				&& request.RequestUri is { } target
				&& !string.Equals(page.GetLeftPart(UriPartial.Authority), target.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
			{
				_ = request.Headers.TryAddWithoutValidation("Origin", page.GetLeftPart(UriPartial.Authority));
			}
		}

		if (userAgent.Length > 0)
		{
			_ = request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
		}
	}

	/// <summary>
	/// A piece to download: track, piece index (-1 for the track's initialization section) and the piece.
	/// </summary>
	private sealed class StreamJob(int track, int index, MediaStreamPiece piece)
	{
		internal int Track => track;
		internal int Index => index;
		internal MediaStreamPiece Piece => piece;
	}

	/// <summary>
	/// Saved next to the other checkpoints. The property names differ from <see cref="DownloadCheckpointRecord"/>'s, so the
	/// file reader of single-file downloads never mistakes one for its own.
	/// </summary>
	private sealed class StreamCheckpointRecord
	{
		public string StreamFormat { get; set; } = string.Empty;
		public string StreamSource { get; set; } = string.Empty;
		public string StreamVideo { get; set; } = string.Empty;
		public string StreamAudio { get; set; } = string.Empty;

		/// <summary>
		/// The playlist or manifest when it can't be read again from <see cref="StreamSource"/>, such as one embedded in the page's data.
		/// </summary>
		public string StreamManifestText { get; set; } = string.Empty;

		/// <summary>
		/// Each track's number of pieces when the download started.
		/// </summary>
		public List<int> StreamTrackPieceCounts { get; set; } = [];

		/// <summary>
		/// The downloaded pieces in the order of their bytes in the part file: track, piece index and length.
		/// </summary>
		public List<int> StreamPieceTracks { get; set; } = [];
		public List<int> StreamPieceIndexes { get; set; } = [];
		public List<long> StreamPieceLengths { get; set; } = [];

		internal StreamCheckpointRecord Clone() => new()
		{
			StreamFormat = StreamFormat,
			StreamSource = StreamSource,
			StreamVideo = StreamVideo,
			StreamAudio = StreamAudio,
			StreamManifestText = StreamManifestText,
			StreamTrackPieceCounts = StreamTrackPieceCounts.ToList(),
			StreamPieceTracks = StreamPieceTracks.ToList(),
			StreamPieceIndexes = StreamPieceIndexes.ToList(),
			StreamPieceLengths = StreamPieceLengths.ToList()
		};
	}

	/// <summary>
	/// The state of a stream download while it runs: the checkpoint, byte counts for progress and speed, and what is known
	/// about each track's size.
	/// </summary>
	private sealed class StreamDownloadRun(StreamCheckpointRecord checkpoint, long? initialEstimate)
	{
		internal readonly Lock SyncRoot = new();

		/// <summary>
		/// Bytes of pieces that are still downloading. Shown as progress right away and dropped again if the piece fails.
		/// </summary>
		internal long LiveBytes;

		private readonly List<StreamTrackProgress> _tracks = [];

		internal StreamCheckpointRecord Checkpoint => checkpoint;

		/// <summary>
		/// The AES-128 keys fetched so far, by address. Accessed under <see cref="SyncRoot"/>.
		/// </summary>
		internal Dictionary<string, byte[]> Keys { get; } = new(StringComparer.Ordinal);
		internal long CommittedBytes { get; private set; }
		internal DateTimeOffset LastCheckpointPersistUtc { get; set; } = DateTimeOffset.MinValue;
		internal DateTimeOffset LastHistoryPersistUtc { get; set; } = DateTimeOffset.MinValue;
		internal DateTimeOffset LastUiRefreshUtc { get; set; } = DateTimeOffset.MinValue;
		internal DateTimeOffset LastSpeedSampleUtc { get; set; } = DateTimeOffset.MinValue;
		internal long LastSpeedSampleBytes { get; set; }
		internal double SmoothedBytesPerSecond { get; set; }

		/// <summary>
		/// Sets up the counters for the stream's current pieces and the pieces already in the checkpoint.
		/// </summary>
		internal void Reset(List<MediaStreamTrackPlan> tracks, long committedBytes)
		{
			_tracks.Clear();
			Keys.Clear();
			CommittedBytes = committedBytes;

			foreach (MediaStreamTrackPlan track in tracks)
			{
				bool isExact = (track.Initialization is null or { Length: > 0 }) && track.Pieces.TrueForAll(static piece => piece.Length > 0);
				long exactBytes = 0;
				double seconds = 0;

				foreach (MediaStreamPiece piece in track.Pieces)
				{
					exactBytes += Math.Max(0, piece.Length);
					seconds += piece.DurationSeconds;
				}

				_tracks.Add(new(track.Pieces.Count, seconds, isExact ? exactBytes + (track.Initialization?.Length ?? 0) : null));
			}

			for (int index = 0; index < checkpoint.StreamPieceTracks.Count; index++)
			{
				int track = checkpoint.StreamPieceTracks[index];
				int pieceIndex = checkpoint.StreamPieceIndexes[index];
				if (track >= 0 && track < tracks.Count)
				{
					double seconds = pieceIndex >= 0 && pieceIndex < tracks[track].Pieces.Count ? tracks[track].Pieces[pieceIndex].DurationSeconds : 0;
					_tracks[track].Add(pieceIndex >= 0, seconds, checkpoint.StreamPieceLengths[index]);
				}
			}
		}

		internal void Commit(StreamJob job, long length)
		{
			CommittedBytes += length;
			if (job.Track < _tracks.Count)
			{
				_tracks[job.Track].Add(job.Index >= 0, job.Piece.DurationSeconds, length);
			}
		}

		/// <summary>
		/// The stream's size: exact when every piece has a known length, otherwise projected from the pieces downloaded so far
		/// over the stream's length, and the size the stream was listed with until each track has a piece in.
		/// </summary>
		/// <param name="bytesReceived">The bytes downloaded so far, which the size is never below.</param>
		/// <returns>The size, or null when nothing indicates it yet.</returns>
		internal long? EstimateTotalBytes(long bytesReceived)
		{
			long total = 0;

			foreach (StreamTrackProgress track in _tracks)
			{
				if (track.ExactBytes is long exactBytes)
				{
					total += exactBytes;
				}
				else if (track.Projection is long projected)
				{
					total += projected;
				}
				else
				{
					return initialEstimate is long initial ? Math.Max(initial, bytesReceived) : null;
				}
			}

			return Math.Max(total, bytesReceived);
		}

	}

	private sealed class StreamTrackProgress(int pieceCount, double seconds, long? exactBytes)
	{
		private int _donePieces;
		private double _doneSeconds;
		private long _doneBytes;

		internal long? ExactBytes => exactBytes;

		internal long? Projection =>
			_donePieces == 0
				? null
				: seconds > 0 && _doneSeconds > 0
					? (long)(_doneBytes * (seconds / _doneSeconds))
					: (long)(_doneBytes * (pieceCount / (double)_donePieces));

		internal void Add(bool isMediaPiece, double pieceSeconds, long length)
		{
			_doneBytes += length;
			if (isMediaPiece)
			{
				_donePieces++;
				_doneSeconds += pieceSeconds;
			}
		}
	}

	[JsonSerializable(typeof(StreamCheckpointRecord))]
	private sealed partial class StreamCheckpointJsonContext : JsonSerializerContext
	{
	}
}
