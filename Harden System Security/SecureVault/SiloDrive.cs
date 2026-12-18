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
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.IO.Enumeration;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace HardenSystemSecurity.ViewModels;

// Silo drive: an unlocked silo shown in File Explorer as a drive letter.
//
// How it works, and why it works this way.
// Everything below was proven to work with SMB 3.1.1 only, NTLM blocked, signing and encryption required and Credential Guard running.
//
// 1. The app serves the silo with its own SMB 3.1.1 server on 127.0.0.1, and Windows' own SMB client maps a drive letter to it.
//    No driver, no third-party component and no plaintext copy of any file: the server decrypts and encrypts blocks of the silo file on demand.
// 2. Windows' SMB client only signs in with Kerberos here (NTLM is blocked), so the app also runs a tiny Kerberos KDC of its own realm on a
//    127.83.83.x address. The one-time elevated setup maps the realm to that address (the same value "ksetup /addkdc" writes); Windows uses it at once, without a restart.
// 3. Windows' SMB client only connects to 127.0.0.1, and only on port 445 unless the AlternativePortMappings policy maps the server name to
//    another port. Port 445 belongs to Windows' own file server, so the setup maps the silo server names to the app's port.
// 4. A dotted UNC name is in the Internet zone, and the Windows 11 26H2 security baseline sets UNCAsIntranet to 0, so Explorer showed
//    "Open File - Security Warning" for every program on the drive. Security_HKLM_only = 1 on hardened systems ignores per-user zone entries,
//    so the setup adds an HKLM site-to-zone entry (file:// only) that puts the silo server names in Local intranet. No zone policy is loosened,
//    and files that carry their own Mark of the Web (the Zone.Identifier stream, which the drive keeps) still warn as they should.
// 5. Locking is immediate and never waits for apps: the server cuts its connections and removes the drive letter with force. During tests, it was measured
//    44 ms for the whole lock with a file open and a writer busy; the writer got error 59 within 6 ms, and every write Windows had acknowledged
//    before the lock was in the silo, whole. Handles opened before a lock stay dead after the unlock; apps open the file again by path.
//    Notepad, holding unsaved text in a file on the drive at the lock, offered Save As; after the next unlock, Save worked normally again.
// 6. Drive letters live in a logon session ("are specific for a logon session and are not shared between logon sessions", KB 3035277).
//
// 6.1 Test Results (all ran on the Windows 11 26H2 build 26300.10253 in December 15 2026):
//
//    Test number 1: a plain NetUseAdd from the elevated app put the drive only in the elevated logon session, and File Explorer, which runs in the
//    normal one, said "Z:\ is unavailable".
//
//    Test number 2: the elevated app made the same NetUseAdd on a worker thread impersonating File Explorer's own
//    token, and the drive was in Explorer's logon session: Explorer, This PC, Notepad and a normal window all used it, and NetUseDel with the same
//    token removed it at the lock in 0 ms. explorer.exe started by the elevated app still opened Documents (it looked the letter up in the elevated
//    session), while explorer.exe started by a normal process opened the drive, so an elevated app opens the drive through its unelevated relaunch.
//
// 7. Every place that relies on truncation or wraparound (the TCP frame length, n-fold, the self-test's generator) says so with unchecked or a mask.
// 8. No pipe or other channel between instances of the app. Where another instance has to act, the app starts itself with STARTUPREDIRECT
//    arguments that carry no secret, and reads the result from Windows:
//    - Setup without administrator rights: the app starts itself elevated with SILODRIVESETUP (UAC asks), that instance runs the setup and exits,
//      and this one waits until CheckSetup, which needs no rights, sees the setup complete. Then it opens the drive.
//    - Removing the setup without administrator rights works the same way with SILODRIVEREMOVESETUP, and this one
//      waits until IsAnySetupLeft, which needs no rights either, finds nothing of the setup left.
//    - Elevated: the drive's sign-in password exists only in this process, so the mapping itself stays here, with Explorer's token. Only the notices that
//      tell Explorer a letter came or went go through the unelevated relaunch (SILODRIVEOPEN, SILODRIVEREMOVED), because they must come from
//      Explorer's logon session. On the first host run, a drive the elevated app mapped worked and opened in Explorer, but This PC didn't list it
//      while the notice came from the elevated session. With the notices sent from Explorer's session, it works.
//
// The file has three parts:
// - Storage: the format 2 catalog of the silo file and the live file system (SiloVolume) the drive serves.
// - SiloDrive: the drive slots, the SMB 3.1.1 server, the KDC, the drive mapping (with File Explorer's token when elevated) and the one-time setup.
// - The silos view: Open as drive (from a silo's menu, or from the unlock dialog right after unlocking), Open drive in File Explorer and Close drive,
//   Remove silo drive setup and Run silo drive self-test in Settings, and the lock hook (partial SecureVaultSilosVM and SiloItem).

#region Silo format 2: catalog, block sealing and reading

/// <summary>
/// Format 2 of the silo catalog, written once a silo is changed through its drive.
///
/// Why a new catalog format: format 1 binds every block to the total block count of its file (chunk count in the associated data) and gives every
/// changed file a new content ID, so changing one byte of a file means encrypting the whole file again. Apps on a drive write into files all the time
/// (Notepad overwrites a document in place, editors extend files, Explorer copies 10 GB files in 1 MB pieces), so format 2 seals each block on its own:
/// associated data = kind (3) | content ID | block index | write stamp, where the write stamp is a random 64-bit session ID chosen at every mount plus a
/// counter that grows with every block write. The catalog records the stamp of every stored block, so an older copy of a block can never be put back
/// in its place: it would fail authentication. The physical position stays out of the associated data, exactly as in format 1, so shrinking a silo
/// still moves encrypted blocks without decrypting them.
///
/// Backward compatibility: the header (and with it every password and passkey wrap) does not change; format 1 entries stay readable inside a format 2
/// catalog and are converted block by block, only where they are written to. A silo that was never changed through a drive keeps format 1, so older
/// versions of the app can still open it. A format 2 catalog is only written while an entry needs it.
///
/// Entry layout: the format 1 fields in the same order (kind | path | content ID | length | creation time | last write time | extents), followed by
/// file ID (8) | attributes (4) | last access time (8) | change time (8) | chunk count of the format 1 blocks (8) | run count (4) | runs (24 each) |
/// stream count (4) | streams. Extents still list every stored block, in the order of the file, so the block map, shrinking and every format 1 code path
/// that only looks at extents keep working. A run is logical start (4) | count (4) | session (8, 0 = a format 1 block) | first counter (8).
/// Blocks of a file that are in no run are holes and read as zeros, which is how a file is extended without writing anything.
/// Named streams (Windows keeps the Mark of the Web in the Zone.Identifier stream) are small and live inside the catalog: name | length | bytes.
/// </summary>
internal sealed partial class SiloContainer
{
	private const int CatalogFormatVersionV2 = 2;

	/// <summary>
	/// Block kind of file content sealed by format 2. It is part of the content key derivation, so a format 2 block and a format 1 block of the
	/// same file never share a key.
	/// </summary>
	private const byte FileBlockKindV2 = 3;

	// Associated data of a format 2 block: kind (1) | content ID (16) | block index (8) | session (8) | counter (8)
	private const int BlockAssociatedDataV2SizeInBytes = 1 + ContentIdSizeInBytes + 8 + 8 + 8;
	private const int CatalogRunSizeInBytes = 4 + 4 + 8 + 8;

	// file ID (8) | attributes (4) | last access (8) | change (8) | format 1 chunk count (8) | run count (4) | stream count (4)
	private const int CatalogEntryV2TailFixedSizeInBytes = 8 + 4 + 8 + 8 + 8 + 4 + 4;

	/// <summary>
	/// Named streams are kept in the catalog, which is rewritten at every commit, so they are capped. Zone.Identifier is a few hundred bytes.
	/// </summary>
	internal const int MaxInlineStreamBytesPerFile = 64 * 1024;
	internal const int MaxStreamsPerFile = 32;
	internal const int MaxStreamNameLength = 255;

	/// <summary>
	/// The live file system of the drive while the silo is mounted, otherwise null.
	/// While it is set, the volume owns the catalog and the free space, and the other operations of the silo must wait until it is unmounted.
	/// </summary>
	internal SiloVolume? DriveVolume { get; private set; }

	#region Drive mounting

	/// <summary>
	/// Starts the live file system of the drive on this unlocked silo.
	/// </summary>
	/// <param name="owner">The user shown as the owner of every file and folder; the drive's files take no permissions of their own.</param>
	/// <param name="label">The volume name apps see.</param>
	/// <param name="commitAutomatically">Whether changes are committed on a timer. Only the self-test turns it off to control every commit.</param>
	internal SiloVolume MountDriveVolume(SecurityIdentifier owner, string label, bool commitAutomatically)
	{
		ThrowIfDisposed();
		if (DriveVolume is not null)
			throw new InvalidOperationException("The silo is already open as a drive.");
		ThrowIfHeaderWriteIncomplete();
		DriveVolume = new SiloVolume(this, owner, label, commitAutomatically);
		return DriveVolume;
	}

	/// <summary>
	/// Commits everything the drive changed and stops the live file system. Returns the error of the final commit, or null.
	/// The silo stays unlocked; locking it disposes the container afterwards.
	/// </summary>
	internal Exception? UnmountDriveVolume()
	{
		SiloVolume? volume = DriveVolume;
		if (volume is null)
			return null;
		try
		{
			return volume.Shutdown(commit: true);
		}
		finally
		{
			DriveVolume = null;
		}
	}

	/// <summary>
	/// Called by <see cref="Dispose"/> before the key is cleared, so whatever the drive changed is committed even when the silo is disposed directly.
	/// </summary>
	private void UnmountDriveVolumeBeforeDispose()
	{
		Exception? error = UnmountDriveVolume();
		if (error is not null)
			Logger.Write(error);
		ClearInlineStreams(CatalogForDrive);
	}

	/// <summary>
	/// The named streams are plaintext in memory; they are cleared when the silo is locked, like the volume clears its block cache.
	/// </summary>
	internal static void ClearInlineStreams(Dictionary<string, SiloCatalogEntry> catalogToClear)
	{
		foreach (SiloCatalogEntry entry in catalogToClear.Values)
		{
			if (entry.Details is null)
				continue;
			foreach (SiloInlineStream stream in entry.Details.Streams)
				stream.Clear();
		}
	}

	/// <summary>
	/// The other operations of an unlocked silo change the catalog, the free space or the file handle the drive uses, so they wait until the drive is closed.
	/// </summary>
	private void ThrowIfMountedAsDrive()
	{
		if (DriveVolume is not null)
			throw new InvalidOperationException("The silo is open as a drive. Use it in File Explorer, or close the drive first.");
	}

	/// <summary>
	/// Changing the password or the passkeys rewrites the header, and so does every commit of the drive. Running them under the drive's lock keeps a
	/// header built from an older catalog location from ever being written over a newer one.
	/// </summary>
	private void RunWithDriveGate(Action action)
	{
		SiloVolume? volume = DriveVolume;
		if (volume is null)
		{
			action();
			return;
		}
		lock (volume.Gate)
			action();
	}

	/// <summary>
	/// The size the catalog will have in format 2, which the drive keeps room for.
	/// </summary>
	internal static long EstimateDriveCatalogLength(Dictionary<string, SiloCatalogEntry> catalogToMeasure)
	{
		try
		{
			return GetCatalogSizeV2(catalogToMeasure, 0, 0);
		}
		catch (IOException)
		{
			return MaxCatalogLengthInBytes;
		}
	}

	internal Dictionary<string, SiloCatalogEntry> CatalogForDrive { get; private set; }

	internal IReadOnlyList<int> CommittedCatalogExtentsForDrive => header.CatalogExtents;

	internal SafeFileHandle FileHandleForDrive { get; private set; }

	/// <summary>
	/// The silo data key, for the volume to derive the content keys from. The caller protects and clears it.
	/// </summary>
	internal byte[] DeriveDataKeyForDrive() => DeriveCurrentDataKey();

	/// <summary>
	/// An AES-256-GCM instance with the key of one file's blocks of one kind (format 1 or format 2), derived from the data key with HKDF-SHA3-512.
	/// </summary>
	internal static AesGcm CreateContentCipher(byte[] dataKey, bool formatTwo, ReadOnlySpan<byte> contentId)
	{
		byte[] contentKey = DeriveContentKey(dataKey, formatTwo ? FileBlockKindV2 : FileBlockKind, contentId);
		try
		{
			return new AesGcm(contentKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(contentKey);
		}
	}

	internal static void WriteFormatOneAssociatedData(Span<byte> destination, ReadOnlySpan<byte> contentId, long chunkIndex, long chunkCount) =>
		WriteBlockAssociatedData(destination, FileBlockKind, contentId, chunkIndex, chunkCount);

	internal const int FormatOneAssociatedDataSize = BlockAssociatedDataSizeInBytes;

	internal const int FormatTwoAssociatedDataSize = BlockAssociatedDataV2SizeInBytes;

	internal const int BlockHeaderSize = BlockHeaderSizeInBytes;

	internal static void WriteFormatTwoAssociatedData(Span<byte> destination, ReadOnlySpan<byte> contentId, long blockIndex, ulong session, ulong counter)
	{
		destination[0] = FileBlockKindV2;
		contentId.CopyTo(destination.Slice(1, ContentIdSizeInBytes));
		BinaryPrimitives.WriteInt64LittleEndian(destination.Slice(1 + ContentIdSizeInBytes, 8), blockIndex);
		BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(1 + ContentIdSizeInBytes + 8, 8), session);
		BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(1 + ContentIdSizeInBytes + 16, 8), counter);
	}

	/// <summary>
	/// Writes a new catalog for the drive and switches the header to it, the same copy-on-write way as <see cref="CommitCatalogAsync"/>:
	/// the catalog goes into blocks that are free in both maps, everything is flushed to the disk, and only then the header points to it.
	/// Until the header is written the previous catalog stays valid, so a crash at any point leaves a complete silo.
	/// Returns the blocks of the new catalog and its length.
	/// </summary>
	/// <param name="newCatalog">The catalog to commit.</param>
	/// <param name="committedBlocks">Blocks the committed catalog still uses. They can't be overwritten until the header no longer points to it.</param>
	/// <param name="liveBlocks">Blocks the drive's files use now.</param>
	/// <param name="catalogExtents">The extents of the new catalog, set just before the header is written. When this throws without setting them,
	/// the silo file still points to the previous catalog.</param>
	internal int CommitDriveCatalog(Dictionary<string, SiloCatalogEntry> newCatalog, SiloBitmap committedBlocks, SiloBitmap liveBlocks, out int[] catalogExtents)
	{
		ThrowIfDisposed();
		byte[] plaintextCatalog = SerializeCatalog(newCatalog);
		byte[] dataKey = DeriveCurrentDataKey();
		byte[]? padded = null;
		try
		{
			int chunkCount = (int)GetChunkCount(plaintextCatalog.Length);
			int[] extents = AllocateFreeExtents(committedBlocks, liveBlocks, chunkCount)
				?? throw new SiloInsufficientSpaceException((long)chunkCount * BlockPayloadSizeInBytes);
			byte[] catalogId = RandomNumberGenerator.GetBytes(ContentIdSizeInBytes);
			padded = GC.AllocateArray<byte>(chunkCount * BlockPayloadSizeInBytes, pinned: true);
			plaintextCatalog.CopyTo(padded, 0);
			byte[] physical = GC.AllocateArray<byte>(chunkCount * BlockSizeInBytes, pinned: true);
			TransformBatch(dataKey, encrypt: true, padded, physical, chunkCount, CatalogBlockKind, catalogId, 0L, chunkCount, CancellationToken.None);
			foreach (SiloBlockSegment segment in GetSegments(extents, 0L, chunkCount))
				RandomAccess.Write(FileHandleForDrive, physical.AsSpan(segment.BatchOffset * BlockSizeInBytes, segment.Length * BlockSizeInBytes), DataRegionOffset + ((long)segment.PhysicalBlock * BlockSizeInBytes));

			// The new blocks of the files and the catalog must be on the disk before the header points to them.
			RandomAccess.FlushToDisk(FileHandleForDrive);

			// From here the header may point to the new catalog, so the caller has to keep its blocks if this fails.
			catalogExtents = extents;
			WriteHeader(header.WithCatalog(Convert.ToBase64String(catalogId), plaintextCatalog.Length, [.. extents]));
			CatalogForDrive = newCatalog;
			return plaintextCatalog.Length;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
			CryptographicOperations.ZeroMemory(plaintextCatalog);
			if (padded is not null)
				CryptographicOperations.ZeroMemory(padded);
		}
	}

	/// <summary>
	/// Free blocks for the catalog, contiguous when possible, as extents. Null when there are not enough.
	/// </summary>
	private int[]? AllocateFreeExtents(SiloBitmap first, SiloBitmap second, int count)
	{
		List<int> extents = [];
		int found = 0;
		int position = 0;
		while (found < count)
		{
			int block = first.FindClearInBoth(second, position);
			if (block < 0 || block < position)
				return null;
			int length = 1;
			while (found + length < count && block + length < TotalBlocks && !first.Get(block + length) && !second.Get(block + length))
				length++;
			extents.Add(block);
			extents.Add(length);
			found += length;
			position = block + length;
			if (position >= TotalBlocks && found < count)
				return null;
		}
		return [.. extents];
	}

	#endregion

	#region Catalog format 2

	private static bool UsesCatalogV2(Dictionary<string, SiloCatalogEntry> catalogToCheck)
	{
		foreach (SiloCatalogEntry entry in catalogToCheck.Values)
		{
			if (entry.Details is not null)
				return true;
		}
		return false;
	}

	private static long GetCatalogEntryV2Size(SiloCatalogEntry entry)
	{
		long size = CatalogEntryFixedSizeInBytes + Encoding.UTF8.GetByteCount(entry.Path) + (entry.Extents.Count * 4L) + CatalogEntryV2TailFixedSizeInBytes;
		SiloEntryDetails? details = entry.Details;
		if (details is null)
			return size + (entry.IsFolder || entry.Length == 0L ? 0L : CatalogRunSizeInBytes);

		size += (long)details.Runs.Count * CatalogRunSizeInBytes;
		foreach (SiloInlineStream stream in details.Streams)
			size += 8L + Encoding.UTF8.GetByteCount(stream.Name) + stream.Length;
		return size;
	}

	private static int GetCatalogSizeV2(Dictionary<string, SiloCatalogEntry> catalogToMeasure, int extraEntries, int extraPathBytes)
	{
		long size = CatalogFixedSizeInBytes;
		foreach (SiloCatalogEntry entry in catalogToMeasure.Values)
			size += GetCatalogEntryV2Size(entry);

		// New entries are assumed to need up to 4 extents and 2 runs each, which is more than a freshly written file normally needs.
		size += ((CatalogEntryFixedSizeInBytes + 32L + CatalogEntryV2TailFixedSizeInBytes + (2L * CatalogRunSizeInBytes)) * extraEntries) + extraPathBytes;
		return size > MaxCatalogLengthInBytes ? throw new IOException("The silo catalog would become too large. Store fewer files in this silo.") : (int)size;
	}

	private static void PutInt64(byte[] buffer, ref int offset, long value)
	{
		BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset, 8), value);
		offset += 8;
	}

	private static void PutUInt64(byte[] buffer, ref int offset, ulong value)
	{
		BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(offset, 8), value);
		offset += 8;
	}

	private static void PutUInt32(byte[] buffer, ref int offset, uint value)
	{
		BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offset, 4), value);
		offset += 4;
	}

	private static long TakeInt64(ReadOnlySpan<byte> source, ref int offset)
	{
		SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, 8);
		long value = BinaryPrimitives.ReadInt64LittleEndian(source.Slice(offset, 8));
		offset += 8;
		return value;
	}

	private static ulong TakeUInt64(ReadOnlySpan<byte> source, ref int offset)
	{
		SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, 8);
		ulong value = BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(offset, 8));
		offset += 8;
		return value;
	}

	private static uint TakeUInt32(ReadOnlySpan<byte> source, ref int offset)
	{
		SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, 4);
		uint value = BinaryPrimitives.ReadUInt32LittleEndian(source.Slice(offset, 4));
		offset += 4;
		return value;
	}

	private static byte[] SerializeCatalogV2(Dictionary<string, SiloCatalogEntry> catalogToSerialize)
	{
		int size = GetCatalogSizeV2(catalogToSerialize, 0, 0);
		byte[] buffer = GC.AllocateArray<byte>(size, pinned: true);
		BinaryPrimitives.WriteUInt32LittleEndian(buffer, CatalogMagic);
		BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(4, 4), CatalogFormatVersionV2);
		BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(8, 4), catalogToSerialize.Count);
		int offset = CatalogFixedSizeInBytes;
		foreach (SiloCatalogEntry entry in catalogToSerialize.Values)
		{
			// Never publish a catalog that the path check on unlock would refuse.
			if (entry.Path.Length > MaxPathLength)
				throw new InvalidDataException("A path is too long to store in the silo catalog.");

			// The format 1 fields, in the same order.
			buffer[offset] = entry.IsFolder ? (byte)0 : (byte)1;
			offset++;
			SecureVaultCryptography.WriteLengthPrefixedUtf8(buffer, ref offset, entry.Path, Encoding.UTF8.GetByteCount(entry.Path));
			entry.ContentId.Span.CopyTo(buffer.AsSpan(offset, ContentIdSizeInBytes));
			offset += ContentIdSizeInBytes;
			PutInt64(buffer, ref offset, entry.Length);
			PutInt64(buffer, ref offset, entry.CreationTimeUtcTicks);
			PutInt64(buffer, ref offset, entry.LastWriteTimeUtcTicks);
			SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, entry.Extents.Count / 2);
			foreach (int extentValue in entry.Extents)
				SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, extentValue);

			// The format 2 fields. An entry that only has format 1 data (added by the app, or never touched by a drive) gets the equivalent values.
			SiloEntryDetails? details = entry.Details;
			long chunkCount = entry.IsFolder ? 0L : GetChunkCount(entry.Length);
			PutUInt64(buffer, ref offset, details?.FileId ?? 0UL);
			PutUInt32(buffer, ref offset, details?.Attributes ?? 0U);
			PutInt64(buffer, ref offset, details?.LastAccessTimeUtcTicks ?? entry.LastWriteTimeUtcTicks);
			PutInt64(buffer, ref offset, details?.ChangeTimeUtcTicks ?? entry.LastWriteTimeUtcTicks);
			PutInt64(buffer, ref offset, details?.LegacyChunkCount ?? chunkCount);
			if (details is null)
			{
				SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, chunkCount > 0L ? 1 : 0);
				if (chunkCount > 0L)
				{
					PutUInt32(buffer, ref offset, 0U);
					PutUInt32(buffer, ref offset, (uint)chunkCount);
					PutUInt64(buffer, ref offset, 0UL);
					PutUInt64(buffer, ref offset, 0UL);
				}
				SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, 0);
				continue;
			}

			SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, details.Runs.Count);
			foreach (SiloBlockRun run in details.Runs)
			{
				PutUInt32(buffer, ref offset, run.LogicalStart);
				PutUInt32(buffer, ref offset, run.Count);
				PutUInt64(buffer, ref offset, run.Session);
				PutUInt64(buffer, ref offset, run.SequenceStart);
			}
			SecureVaultCryptography.WriteInt32LittleEndian(buffer, ref offset, details.Streams.Count);
			foreach (SiloInlineStream stream in details.Streams)
			{
				SecureVaultCryptography.WriteLengthPrefixedUtf8(buffer, ref offset, stream.Name, Encoding.UTF8.GetByteCount(stream.Name));
				SecureVaultCryptography.WriteLengthPrefixedBytes(buffer, ref offset, stream.Content);
			}
		}

		if (offset != buffer.Length)
			throw new InvalidOperationException("The silo catalog was not serialized completely.");
		return buffer;
	}

	private static Dictionary<string, SiloCatalogEntry> ParseCatalogV2(ReadOnlySpan<byte> source, int fileBlockCount)
	{
		int entryCount = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(8, 4));
		int offset = CatalogFixedSizeInBytes;
		if (entryCount < 0 || entryCount > (source.Length - offset) / (CatalogEntryFixedSizeInBytes + CatalogEntryV2TailFixedSizeInBytes))
			throw new InvalidDataException("The silo catalog is damaged.");

		Dictionary<string, SiloCatalogEntry> parsedCatalog = new(entryCount, StringComparer.OrdinalIgnoreCase);
		for (int entryIndex = 0; entryIndex < entryCount; entryIndex++)
		{
			SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, 1);
			byte kind = source[offset];
			offset++;
			if (kind is not (0 or 1))
				throw new InvalidDataException("The silo catalog contains an unknown entry type.");

			string path = SecureVaultCryptography.ReadLengthPrefixedUtf8(source, ref offset);
			ValidatePath(path);
			SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, ContentIdSizeInBytes);
			byte[] contentId = source.Slice(offset, ContentIdSizeInBytes).ToArray();
			offset += ContentIdSizeInBytes;
			long length = TakeInt64(source, ref offset);
			long creationTicks = TakeInt64(source, ref offset);
			long lastWriteTicks = TakeInt64(source, ref offset);
			int extentPairCount = SecureVaultCryptography.ReadInt32LittleEndian(source, ref offset);
			if (extentPairCount < 0 || extentPairCount > (source.Length - offset) / 8)
				throw new InvalidDataException("The silo catalog is damaged.");

			int[] extents = new int[extentPairCount * 2];
			for (int extentIndex = 0; extentIndex < extents.Length; extentIndex++)
				extents[extentIndex] = SecureVaultCryptography.ReadInt32LittleEndian(source, ref offset);
			for (int extentIndex = 0; extentIndex < extents.Length; extentIndex += 2)
			{
				if (extents[extentIndex] < 0 || extents[extentIndex + 1] <= 0 || (long)extents[extentIndex] + extents[extentIndex + 1] > fileBlockCount)
					throw new InvalidDataException("The silo catalog is damaged.");
			}

			ulong fileId = TakeUInt64(source, ref offset);
			uint attributes = TakeUInt32(source, ref offset);
			long lastAccessTicks = TakeInt64(source, ref offset);
			long changeTicks = TakeInt64(source, ref offset);
			long legacyChunkCount = TakeInt64(source, ref offset);
			int runCount = SecureVaultCryptography.ReadInt32LittleEndian(source, ref offset);
			if (runCount < 0 || runCount > (source.Length - offset) / CatalogRunSizeInBytes)
				throw new InvalidDataException("The silo catalog is damaged.");

			SiloBlockRun[] runs = new SiloBlockRun[runCount];
			for (int runIndex = 0; runIndex < runs.Length; runIndex++)
			{
				uint logicalStart = TakeUInt32(source, ref offset);
				uint count = TakeUInt32(source, ref offset);
				ulong session = TakeUInt64(source, ref offset);
				ulong sequenceStart = TakeUInt64(source, ref offset);
				runs[runIndex] = new(logicalStart, count, session, sequenceStart);
			}

			int streamCount = SecureVaultCryptography.ReadInt32LittleEndian(source, ref offset);
			if (streamCount is < 0 or > MaxStreamsPerFile)
				throw new InvalidDataException("The silo catalog is damaged.");

			SiloInlineStream[] streams = new SiloInlineStream[streamCount];
			int streamBytes = 0;
			for (int streamIndex = 0; streamIndex < streams.Length; streamIndex++)
			{
				string name = SecureVaultCryptography.ReadLengthPrefixedUtf8(source, ref offset);
				int dataLength = SecureVaultCryptography.ReadInt32LittleEndian(source, ref offset);
				if (!SiloInlineStream.IsValidName(name) || dataLength < 0 || dataLength > MaxInlineStreamBytesPerFile - streamBytes)
					throw new InvalidDataException("The silo catalog is damaged.");
				SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, dataLength);
				streams[streamIndex] = new(name, source.Slice(offset, dataLength));
				offset += dataLength;
				streamBytes += dataLength;
				for (int previous = 0; previous < streamIndex; previous++)
				{
					if (string.Equals(streams[previous].Name, name, StringComparison.OrdinalIgnoreCase))
						throw new InvalidDataException("The silo catalog is damaged.");
				}
			}

			bool isFolder = kind == 0;
			if (!IsConsistentV2Entry(isFolder, length, extents, legacyChunkCount, runs, streams))
				throw new InvalidDataException("The silo catalog is damaged.");

			SiloEntryDetails details = new(fileId, attributes, SanitizeTicks(lastAccessTicks), SanitizeTicks(changeTicks), legacyChunkCount, runs, streams);
			if (!parsedCatalog.TryAdd(path, new(isFolder, path, contentId, length, SanitizeTicks(creationTicks), SanitizeTicks(lastWriteTicks), extents, details)))
				throw new InvalidDataException("The silo catalog contains duplicate entries.");
		}

		if (offset != source.Length)
			throw new InvalidDataException("The silo catalog is damaged.");
		return parsedCatalog;
	}

	/// <summary>
	/// Folders have no content. For files, the runs must be in order, must not overlap, must stay inside the file and must cover exactly the blocks
	/// the extents list; format 1 blocks must lie within the format 1 chunk count, because their associated data is bound to it.
	/// </summary>
	private static bool IsConsistentV2Entry(bool isFolder, long length, int[] extents, long legacyChunkCount, SiloBlockRun[] runs, SiloInlineStream[] streams)
	{
		if (isFolder)
			return length == 0L && extents.Length == 0 && runs.Length == 0 && streams.Length == 0 && legacyChunkCount == 0L;

		if (length < 0L || legacyChunkCount is < 0L or > int.MaxValue)
			return false;

		long chunkCount = GetChunkCount(length);
		long previousEnd = 0L;
		long storedBlocks = 0L;
		foreach (SiloBlockRun run in runs)
		{
			long end = (long)run.LogicalStart + run.Count;
			if (run.Count == 0U || run.LogicalStart < previousEnd || end > chunkCount)
				return false;
			if (run.Session == 0UL ? (end > legacyChunkCount || run.SequenceStart != 0UL) : run.SequenceStart > ulong.MaxValue - run.Count)
				return false;
			previousEnd = end;
			storedBlocks += run.Count;
		}
		return storedBlocks == CountExtentBlocks(extents);
	}

	#endregion

	#region Reading entries of both formats

	/// <summary>
	/// Reads and decrypts <paramref name="chunkCount"/> blocks of a file from <paramref name="firstChunk"/> on, for any entry format.
	/// Used by extraction and the thumbnails. A format 1 entry takes exactly the path it always took.
	/// </summary>
	private async Task ReadEntryChunksAsync(SiloCatalogEntry entry, byte[] dataKey, byte[] plaintext, byte[] physical, long firstChunk, int chunkCount, CancellationToken cancellationToken)
	{
		if (entry.Details is not SiloEntryDetails details)
		{
			await ReadSegmentsAsync(physical, GetSegments(entry.Extents, firstChunk, chunkCount), cancellationToken);
			TransformBatch(dataKey, encrypt: false, plaintext, physical, chunkCount, FileBlockKind, entry.ContentId, firstChunk, GetChunkCount(entry.Length), cancellationToken);
			return;
		}

		SiloChunkSource[] plan = PlanEntryBlocks(entry, details, firstChunk, chunkCount);
		int index = 0;
		while (index < plan.Length)
		{
			if (plan[index].Physical < 0)
			{
				index++;
				continue;
			}
			int end = ContiguousRunEnd(plan, index);
			await ReadFullyAsync(FileHandleForDrive, physical.AsMemory(index * BlockSizeInBytes, (end - index) * BlockSizeInBytes), DataRegionOffset + ((long)plan[index].Physical * BlockSizeInBytes), cancellationToken);
			index = end;
		}
		DecryptPlannedBlocks(entry, details, dataKey, plaintext, physical, firstChunk, plan);
	}

	/// <summary>
	/// The synchronous version of <see cref="ReadEntryChunksAsync"/>, used by the viewer's stream.
	/// </summary>
	private void DecryptEntryChunks(SiloCatalogEntry entry, byte[] dataKey, byte[] plaintext, byte[] physical, long firstChunk, int chunkCount)
	{
		if (entry.Details is not SiloEntryDetails details)
		{
			foreach (SiloBlockSegment segment in GetSegments(entry.Extents, firstChunk, chunkCount))
			{
				Span<byte> destination = physical.AsSpan(segment.BatchOffset * BlockSizeInBytes, segment.Length * BlockSizeInBytes);
				if (ReadFully(FileHandleForDrive, destination, DataRegionOffset + ((long)segment.PhysicalBlock * BlockSizeInBytes)) != destination.Length)
					throw new EndOfStreamException("The file ended before all of its data could be read.");
			}
			TransformBatch(dataKey, encrypt: false, plaintext, physical, chunkCount, FileBlockKind, entry.ContentId, firstChunk, GetChunkCount(entry.Length), CancellationToken.None);
			return;
		}

		SiloChunkSource[] plan = PlanEntryBlocks(entry, details, firstChunk, chunkCount);
		int index = 0;
		while (index < plan.Length)
		{
			if (plan[index].Physical < 0)
			{
				index++;
				continue;
			}
			int end = ContiguousRunEnd(plan, index);
			Span<byte> destination = physical.AsSpan(index * BlockSizeInBytes, (end - index) * BlockSizeInBytes);
			if (ReadFully(FileHandleForDrive, destination, DataRegionOffset + ((long)plan[index].Physical * BlockSizeInBytes)) != destination.Length)
				throw new EndOfStreamException("The file ended before all of its data could be read.");
			index = end;
		}
		DecryptPlannedBlocks(entry, details, dataKey, plaintext, physical, firstChunk, plan);
	}

	private static int ContiguousRunEnd(SiloChunkSource[] plan, int start)
	{
		int end = start + 1;
		while (end < plan.Length && plan[end].Physical >= 0 && plan[end].Physical == plan[end - 1].Physical + 1)
			end++;
		return end;
	}

	/// <summary>
	/// For a format 2 entry, where each of the blocks [firstChunk, firstChunk + chunkCount) is stored and with which stamp it was sealed.
	/// The k-th stored block in the order of the file is the k-th block of the extents.
	/// </summary>
	private static SiloChunkSource[] PlanEntryBlocks(SiloCatalogEntry entry, SiloEntryDetails details, long firstChunk, int chunkCount)
	{
		SiloChunkSource[] plan = new SiloChunkSource[chunkCount];
		for (int index = 0; index < plan.Length; index++)
			plan[index] = new(-1, 0UL, 0UL);

		long endChunk = firstChunk + chunkCount;
		List<(int PlanIndex, long Ordinal)> stored = [];
		long ordinal = 0L;
		foreach (SiloBlockRun run in details.Runs)
		{
			long runStart = run.LogicalStart;
			long runEnd = runStart + run.Count;
			if (runEnd > firstChunk && runStart < endChunk)
			{
				long from = Math.Max(runStart, firstChunk);
				long to = Math.Min(runEnd, endChunk);
				for (long chunk = from; chunk < to; chunk++)
				{
					long offsetInRun = chunk - runStart;
					int planIndex = (int)(chunk - firstChunk);
					plan[planIndex] = new(-1, run.Session, run.Session == 0UL ? 0UL : run.SequenceStart + (ulong)offsetInRun);
					stored.Add((planIndex, ordinal + offsetInRun));
				}
			}
			ordinal += run.Count;
			if (runStart >= endChunk)
				break;
		}

		// Ordinals grow with the plan index, so one pass over the extents finds them all.
		int storedIndex = 0;
		long extentFirstOrdinal = 0L;
		IReadOnlyList<int> extents = entry.Extents;
		for (int extentIndex = 0; extentIndex + 1 < extents.Count && storedIndex < stored.Count; extentIndex += 2)
		{
			long extentEnd = extentFirstOrdinal + extents[extentIndex + 1];
			while (storedIndex < stored.Count && stored[storedIndex].Ordinal < extentEnd)
			{
				(int planIndex, long storedOrdinal) = stored[storedIndex];
				SiloChunkSource source = plan[planIndex];
				plan[planIndex] = source with { Physical = extents[extentIndex] + (int)(storedOrdinal - extentFirstOrdinal) };
				storedIndex++;
			}
			extentFirstOrdinal = extentEnd;
		}

		if (storedIndex != stored.Count)
			throw new InvalidDataException("The silo catalog references fewer blocks than the file needs.");
		return plan;
	}

	private static void DecryptPlannedBlocks(SiloCatalogEntry entry, SiloEntryDetails details, byte[] dataKey, byte[] plaintext, byte[] physical, long firstChunk, SiloChunkSource[] plan)
	{
		AesGcm? formatOneCipher = null;
		AesGcm? formatTwoCipher = null;
		Span<byte> associatedData = stackalloc byte[BlockAssociatedDataV2SizeInBytes];
		try
		{
			for (int index = 0; index < plan.Length; index++)
			{
				Span<byte> target = plaintext.AsSpan(index * BlockPayloadSizeInBytes, BlockPayloadSizeInBytes);
				SiloChunkSource source = plan[index];
				if (source.Physical < 0)
				{
					target.Clear();
					continue;
				}

				Span<byte> block = physical.AsSpan(index * BlockSizeInBytes, BlockSizeInBytes);
				ReadOnlySpan<byte> nonce = block[..SecureVaultCryptography.AesGcmNonceSizeInBytes];
				ReadOnlySpan<byte> tag = block.Slice(SecureVaultCryptography.AesGcmNonceSizeInBytes, SecureVaultCryptography.AesGcmTagSizeInBytes);
				ReadOnlySpan<byte> ciphertext = block[BlockHeaderSizeInBytes..];
				long chunk = firstChunk + index;
				if (source.Session == 0UL)
				{
					formatOneCipher ??= CreateContentCipher(dataKey, formatTwo: false, entry.ContentId.Span);
					WriteBlockAssociatedData(associatedData[..BlockAssociatedDataSizeInBytes], FileBlockKind, entry.ContentId.Span, chunk, details.LegacyChunkCount);
					formatOneCipher.Decrypt(nonce, ciphertext, tag, target, associatedData[..BlockAssociatedDataSizeInBytes]);
				}
				else
				{
					formatTwoCipher ??= CreateContentCipher(dataKey, formatTwo: true, entry.ContentId.Span);
					WriteFormatTwoAssociatedData(associatedData, entry.ContentId.Span, chunk, source.Session, source.Sequence);
					formatTwoCipher.Decrypt(nonce, ciphertext, tag, target, associatedData);
				}
			}
		}
		finally
		{
			formatOneCipher?.Dispose();
			formatTwoCipher?.Dispose();
		}
	}

	#endregion
}

/// <summary>
/// Where one block of a format 2 entry is stored (-1 for a hole) and the stamp it was sealed with (session 0 for a format 1 block).
/// </summary>
internal readonly record struct SiloChunkSource(int Physical, ulong Session, ulong Sequence);

/// <summary>
/// A run of stored blocks of a file that were sealed with consecutive counters of one session, or that are format 1 blocks (session 0).
/// </summary>
internal readonly record struct SiloBlockRun(uint LogicalStart, uint Count, ulong Session, ulong SequenceStart);

/// <summary>
/// The format 2 data of a catalog entry. Immutable, like <see cref="SiloCatalogEntry"/>.
/// </summary>
internal sealed class SiloEntryDetails(ulong fileId, uint attributes, long lastAccessTimeUtcTicks, long changeTimeUtcTicks, long legacyChunkCount, SiloBlockRun[] runs, SiloInlineStream[] streams)
{
	/// <summary>
	/// The stable ID apps see as the file's index number and object ID. 0 when it hasn't been assigned yet.
	/// </summary>
	internal ulong FileId => fileId;

	/// <summary>
	/// The Windows file attributes, 0 for the defaults (archive for files, directory for folders).
	/// </summary>
	internal uint Attributes => attributes;

	internal long LastAccessTimeUtcTicks => lastAccessTimeUtcTicks;

	internal long ChangeTimeUtcTicks => changeTimeUtcTicks;

	/// <summary>
	/// The chunk count the format 1 blocks of this file are bound to. It never changes, even when the file grows or shrinks.
	/// </summary>
	internal long LegacyChunkCount => legacyChunkCount;

	internal IReadOnlyList<SiloBlockRun> Runs => runs;

	internal IReadOnlyList<SiloInlineStream> Streams => streams;
}

/// <summary>
/// A named stream of a file, such as Zone.Identifier. The bytes are plaintext in memory and are cleared when the silo is locked.
/// </summary>
internal sealed class SiloInlineStream
{
	private readonly byte[] data;

	internal SiloInlineStream(string name, ReadOnlySpan<byte> content)
	{
		Name = name;
		data = SecureVaultCryptography.CreatePinnedByteArray(content.Length);
		content.CopyTo(data);
	}

	internal string Name { get; }

	internal int Length => data.Length;

	internal ReadOnlySpan<byte> Content => data;

	internal void Clear() => CryptographicOperations.ZeroMemory(data);

	/// <summary>
	/// NTFS allows almost any character in a stream name. Separators, colons and control characters are refused here, which also keeps names extractable.
	/// </summary>
	internal static bool IsValidName(ReadOnlySpan<char> name)
	{
		if (name.Length is 0 or > SiloContainer.MaxStreamNameLength)
			return false;
		foreach (char character in name)
		{
			if (character < ' ' || character is ':' or '\\' or '/')
				return false;
		}
		return true;
	}
}

/// <summary>
/// A bitmap of the silo's blocks.
/// </summary>
internal sealed class SiloBitmap(int count)
{
	private readonly ulong[] words = new ulong[(count + 63) / 64];

	internal int Count { get; } = count;

	internal bool Get(int index) => (words[index >> 6] & (1UL << (index & 63))) != 0UL;

	internal void Set(int index) => words[index >> 6] |= 1UL << (index & 63);

	internal void Clear(int index) => words[index >> 6] &= ~(1UL << (index & 63));

	internal void ClearAll() => Array.Clear(words);

	internal void CopyFrom(SiloBitmap other) => other.words.AsSpan().CopyTo(words);

	/// <summary>
	/// The first block from <paramref name="start"/> on, wrapping around once, that is clear in this bitmap and in <paramref name="other"/>, or -1.
	/// </summary>
	internal int FindClearInBoth(SiloBitmap other, int start)
	{
		int wordCount = words.Length;
		if (wordCount == 0)
			return -1;
		if (start < 0 || start >= Count)
			start = 0;

		int startWord = start >> 6;
		for (int step = 0; step <= wordCount; step++)
		{
			int wordIndex = (startWord + step) % wordCount;
			ulong free = ~(words[wordIndex] | other.words[wordIndex]);
			if (step == 0)
				free &= ulong.MaxValue << (start & 63);
			if (wordIndex == wordCount - 1 && (Count & 63) != 0)
				free &= (1UL << (Count & 63)) - 1UL;
			if (free != 0UL)
				return (wordIndex << 6) + BitOperations.TrailingZeroCount(free);
		}
		return -1;
	}
}

#endregion

#region NT constants

/// <summary>
/// The NTSTATUS codes, access rights and file information values the drive answers with. Windows' SMB client turns each status into the
/// Win32 error apps see, so the drive answers exactly the way a local NTFS volume would.
/// </summary>
internal static class SiloNt
{
	internal const uint StatusSuccess = 0x00000000;
	internal const uint StatusPending = 0x00000103;
	internal const uint StatusNotifyCleanup = 0x0000010B;
	internal const uint StatusNotifyEnumDir = 0x0000010C;
	internal const uint StatusBufferOverflow = 0x80000005;
	internal const uint StatusNoMoreFiles = 0x80000006;
	internal const uint StatusUnsuccessful = 0xC0000001;
	internal const uint StatusInvalidInfoClass = 0xC0000003;
	internal const uint StatusInfoLengthMismatch = 0xC0000004;
	internal const uint StatusInvalidParameter = 0xC000000D;
	internal const uint StatusNoSuchFile = 0xC000000F;
	internal const uint StatusInvalidDeviceRequest = 0xC0000010;
	internal const uint StatusEndOfFile = 0xC0000011;
	internal const uint StatusAccessDenied = 0xC0000022;
	internal const uint StatusBufferTooSmall = 0xC0000023;
	internal const uint StatusObjectNameInvalid = 0xC0000033;
	internal const uint StatusObjectNameNotFound = 0xC0000034;
	internal const uint StatusObjectNameCollision = 0xC0000035;
	internal const uint StatusObjectPathNotFound = 0xC000003A;
	internal const uint StatusSharingViolation = 0xC0000043;
	internal const uint StatusEasNotSupported = 0xC000004F;
	internal const uint StatusFileLockConflict = 0xC0000054;
	internal const uint StatusLockNotGranted = 0xC0000055;
	internal const uint StatusDeletePending = 0xC0000056;
	internal const uint StatusRangeNotLocked = 0xC000007E;
	internal const uint StatusDiskFull = 0xC000007F;
	internal const uint StatusFileIsADirectory = 0xC00000BA;
	internal const uint StatusNotSupported = 0xC00000BB;
	internal const uint StatusNetworkNameDeleted = 0xC00000C9;
	internal const uint StatusDirectoryNotEmpty = 0xC0000101;
	internal const uint StatusFileCorruptError = 0xC0000102;
	internal const uint StatusNotADirectory = 0xC0000103;
	internal const uint StatusNameTooLong = 0xC0000106;
	internal const uint StatusCannotDelete = 0xC0000121;
	internal const uint StatusFileClosed = 0xC0000128;
	internal const uint StatusIoDeviceError = 0xC0000185;
	internal const uint StatusNotFound = 0xC0000225;
	internal const uint StatusNotAReparsePoint = 0xC0000275;

	internal static bool IsError(uint status) => status >= 0xC0000000;

	internal const uint FileReadData = 0x00000001;
	internal const uint FileWriteData = 0x00000002;
	internal const uint FileAppendData = 0x00000004;
	internal const uint FileReadEa = 0x00000008;
	internal const uint FileWriteEa = 0x00000010;
	internal const uint FileExecute = 0x00000020;
	internal const uint FileDeleteChild = 0x00000040;
	internal const uint FileReadAttributes = 0x00000080;
	internal const uint FileWriteAttributes = 0x00000100;
	internal const uint Delete = 0x00010000;
	internal const uint ReadControl = 0x00020000;
	internal const uint WriteDac = 0x00040000;
	internal const uint WriteOwner = 0x00080000;
	internal const uint Synchronize = 0x00100000;
	internal const uint AccessSystemSecurity = 0x01000000;
	internal const uint MaximumAllowed = 0x02000000;
	internal const uint GenericAll = 0x10000000;
	internal const uint GenericExecute = 0x20000000;
	internal const uint GenericWrite = 0x40000000;
	internal const uint GenericRead = 0x80000000;
	internal const uint FileGenericRead = 0x00120089;
	internal const uint FileGenericWrite = 0x00120116;
	internal const uint FileGenericExecute = 0x001200A0;
	internal const uint FileAllAccess = 0x001F01FF;

	internal const uint ShareRead = 0x1;
	internal const uint ShareWrite = 0x2;
	internal const uint ShareDelete = 0x4;

	internal const uint DispositionSupersede = 0;
	internal const uint DispositionOpen = 1;
	internal const uint DispositionCreate = 2;
	internal const uint DispositionOpenIf = 3;
	internal const uint DispositionOverwrite = 4;
	internal const uint DispositionOverwriteIf = 5;

	internal const uint ActionSuperseded = 0;
	internal const uint ActionOpened = 1;
	internal const uint ActionCreated = 2;
	internal const uint ActionOverwritten = 3;

	internal const uint OptionDirectoryFile = 0x00000001;
	internal const uint OptionWriteThrough = 0x00000002;
	internal const uint OptionNonDirectoryFile = 0x00000040;
	internal const uint OptionDeleteOnClose = 0x00001000;
	internal const uint OptionOpenByFileId = 0x00002000;

	internal const uint AttributeReadOnly = 0x00000001;
	internal const uint AttributeHidden = 0x00000002;
	internal const uint AttributeSystem = 0x00000004;
	internal const uint AttributeDirectory = 0x00000010;
	internal const uint AttributeArchive = 0x00000020;
	internal const uint AttributeNormal = 0x00000080;
	internal const uint AttributeTemporary = 0x00000100;
	internal const uint AttributeOffline = 0x00001000;
	internal const uint AttributeNotContentIndexed = 0x00002000;

	/// <summary>
	/// The attributes an app can set. Compressed, encrypted, sparse and reparse point are properties of NTFS the drive doesn't have.
	/// </summary>
	internal const uint SettableFileAttributes = AttributeReadOnly | AttributeHidden | AttributeSystem | AttributeArchive | AttributeTemporary | AttributeOffline | AttributeNotContentIndexed;

	/// <summary>
	/// NTFS refuses the temporary attribute on folders.
	/// </summary>
	internal const uint SettableFolderAttributes = SettableFileAttributes & ~AttributeTemporary;

	internal const int FileDirectoryInformation = 1;
	internal const int FileFullDirectoryInformation = 2;
	internal const int FileBothDirectoryInformation = 3;
	internal const int FileBasicInformation = 4;
	internal const int FileStandardInformation = 5;
	internal const int FileInternalInformation = 6;
	internal const int FileEaInformation = 7;
	internal const int FileAccessInformation = 8;
	internal const int FileNameInformation = 9;
	internal const int FileRenameInformation = 10;
	internal const int FileLinkInformation = 11;
	internal const int FileNamesInformation = 12;
	internal const int FileDispositionInformation = 13;
	internal const int FilePositionInformation = 14;
	internal const int FileModeInformation = 16;
	internal const int FileAlignmentInformation = 17;
	internal const int FileAllInformation = 18;
	internal const int FileAllocationInformation = 19;
	internal const int FileEndOfFileInformation = 20;
	internal const int FileAlternateNameInformation = 21;
	internal const int FileStreamInformation = 22;
	internal const int FileCompressionInformation = 28;
	internal const int FileNetworkOpenInformation = 34;
	internal const int FileAttributeTagInformation = 35;
	internal const int FileIdBothDirectoryInformation = 37;
	internal const int FileIdFullDirectoryInformation = 38;
	internal const int FileNormalizedNameInformation = 48;
	internal const int FileIdInformation = 59;
	internal const int FileIdExtdDirectoryInformation = 60;
	internal const int FileIdExtdBothDirectoryInformation = 63;
	internal const int FileDispositionInformationEx = 64;

	internal const int FileFsVolumeInformation = 1;
	internal const int FileFsSizeInformation = 3;
	internal const int FileFsDeviceInformation = 4;
	internal const int FileFsAttributeInformation = 5;
	internal const int FileFsFullSizeInformation = 7;
	internal const int FileFsObjectIdInformation = 8;
	internal const int FileFsSectorSizeInformation = 11;

	internal const uint DispositionFlagDelete = 0x01;
	internal const uint DispositionFlagPosixSemantics = 0x02;
	internal const uint DispositionFlagOnClose = 0x08;
	internal const uint DispositionFlagIgnoreReadOnly = 0x10;

	/// <summary>
	/// FILETIME counts 100 ns intervals from 1601; .NET ticks count them from year 1.
	/// </summary>
	internal const long FileTimeEpochTicks = 504911232000000000L;

	internal static long ToFileTime(long utcTicks) => utcTicks <= FileTimeEpochTicks ? 0L : utcTicks - FileTimeEpochTicks;

	internal static bool TryFromFileTime(long fileTime, out long utcTicks)
	{
		utcTicks = 0L;
		if (fileTime < 0L || fileTime > DateTime.MaxValue.Ticks - FileTimeEpochTicks)
			return false;
		utcTicks = fileTime + FileTimeEpochTicks;
		return true;
	}

	/// <summary>
	/// Turns the generic rights and MAXIMUM_ALLOWED into the file rights they stand for. ACCESS_SYSTEM_SECURITY is dropped: the drive has no SACLs.
	/// </summary>
	internal static uint MapGenericAccess(uint access)
	{
		if ((access & GenericRead) != 0U)
			access |= FileGenericRead;
		if ((access & GenericWrite) != 0U)
			access |= FileGenericWrite;
		if ((access & GenericExecute) != 0U)
			access |= FileGenericExecute;
		if ((access & (GenericAll | MaximumAllowed)) != 0U)
			access |= FileAllAccess;
		return access & FileAllAccess;
	}
}

#endregion

#region Live file system

/// <summary>
/// The live file system of a silo's drive: the folders, files and named streams of the silo in memory, with the file content read from and written to
/// the encrypted blocks of the silo file on demand. Nothing is ever written to the disk unencrypted.
///
/// Writes are copy-on-write. A block that the committed catalog points to is never overwritten: the new version goes to a free block, and the old one
/// stays reserved until the next commit. A commit writes the remaining changed blocks, then a new catalog, flushes, and switches the header (see
/// <see cref="SiloContainer.CommitDriveCatalog"/>). So whatever happens (a crash, a power cut, the app being killed) the silo file holds the last
/// committed state, complete and consistent. Commits happen when an app flushes a file (Office and most editors do at every save), at most 5 seconds
/// after a change otherwise, and at lock, which commits everything Windows acknowledged.
///
/// Parts of blocks that apps write are gathered in a small cache of plaintext blocks before they are sealed, so an app writing 4 KB at a time doesn't
/// cost a 64 KB block encryption per write. Whole blocks (Explorer copies with 1 MB writes) go straight to the disk. The cache is pinned memory and
/// is cleared when the silo is locked.
///
/// Every public method takes <see cref="Gate"/>, so the SMB connections and the commit timer never run into each other.
/// The callbacks (<see cref="DirectoryChanged"/>, <see cref="CommitFailed"/>, <see cref="CommitRecovered"/>) run while it is held and must not
/// call back into the volume.
/// </summary>
internal sealed partial class SiloVolume : IDisposable
{
	private const int PayloadSize = SiloContainer.BlockPayloadSizeInBytes;
	private const int PhysicalBlockSize = SiloContainer.BlockSizeInBytes;
	private const int NonceSize = SecureVaultCryptography.AesGcmNonceSizeInBytes;
	private const int TagSize = SecureVaultCryptography.AesGcmTagSizeInBytes;

	// 16 blocks is the 1 MB Windows' SMB client reads and writes at a time.
	private const int BatchBlocks = 16;
	private const int CacheCapacity = 256;
	private const int CipherCacheCapacity = 64;
	private const ulong RootFileId = 1UL;
	private const int SectorsPerBlock = PhysicalBlockSize / 512;

	// The catalog grows with every entry; this rough size per new entry keeps room for the next catalog before the silo fills up.
	private const long CatalogBytesPerEntry = 160L;

	private static readonly long CommitQuietTicks = TimeSpan.FromSeconds(1).Ticks;
	private static readonly long CommitMaxDelayTicks = TimeSpan.FromSeconds(5).Ticks;

	private readonly SiloContainer container;
	private readonly SafeFileHandle fileHandle;
	private readonly int totalBlocks;

	// Blocks the committed catalog uses, including the catalog's own blocks. None of them is overwritten until a later commit no longer uses it.
	private readonly SiloBitmap committedBlocks;

	// Blocks the live files use now.
	private readonly SiloBitmap liveBlocks;

	// Blocks allocated since the last commit. No committed catalog has ever pointed to them, so they can be overwritten in place.
	private readonly SiloBitmap epochBlocks;
	private int liveBlockCount;
	private int unionBlockCount;
	private int committedCatalogBlockCount;
	private int allocationCursor;
	private long catalogBytesEstimate;

	// The write stamp of format 2 blocks: a random session per mount and a counter, both part of the associated data of every block.
	private readonly ulong session;
	private ulong nextSequence = 1UL;
	private ulong nextFileId;

	private readonly byte[] protectedDataKey;
	private readonly Dictionary<SiloCipherKey, AesGcm> ciphers = [];
	private readonly Queue<SiloCipherKey> cipherOrder = new();

	private readonly Dictionary<SiloCacheKey, SiloCachedBlock> cache = [];
	private readonly LinkedList<SiloCachedBlock> cacheOrder = new();
	private readonly Stack<Memory<byte>> spareBlockBuffers = new();
	private readonly byte[] physicalBatch;

	private readonly SecurityIdentifier owner;
	private readonly byte[] fileSecurityDescriptor;
	private readonly byte[] folderSecurityDescriptor;

	private readonly Timer? commitTimer;
	private bool dirty;
	private long dirtySinceTicks;
	private long lastChangeTicks;

	// CommitCount when CommitFailed was last raised, and -1 again once CommitRecovered has reported a commit that worked since. The timer tries again
	// every second, so a failure is reported once until a commit succeeds again.
	private int commitFailureReportedAt = -1;

	internal SiloVolume(SiloContainer container, SecurityIdentifier owner, string label, bool commitAutomatically)
	{
		this.container = container;
		this.owner = owner;
		fileHandle = container.FileHandleForDrive;
		totalBlocks = container.TotalBlocks;
		committedBlocks = new(totalBlocks);
		liveBlocks = new(totalBlocks);
		epochBlocks = new(totalBlocks);
		Label = label.Length > 32 ? label[..32] : label;

		// The volume ID, serial number and object IDs are derived from the silo ID, so they stay the same at every mount
		// and Explorer's shortcuts and recent items keep finding their files.
		byte[] idHash = SHA256.HashData(Encoding.UTF8.GetBytes(string.Concat("HardenSystemSecurity.Silos.Drive.VolumeId|", container.SiloId)));
		VolumeId = new Guid(idHash.AsSpan(0, 16));
		VolumeSerialNumber = BinaryPrimitives.ReadUInt32LittleEndian(idHash.AsSpan(16, 4));
		session = RandomNonZero();
		physicalBatch = GC.AllocateArray<byte>(BatchBlocks * PhysicalBlockSize, pinned: true);
		protectedDataKey = container.DeriveDataKeyForDrive();
		SecureVaultCryptography.ProtectMemoryInPlace(protectedDataKey);
		fileSecurityDescriptor = BuildSecurityDescriptor(folder: false, 0x7U);
		folderSecurityDescriptor = BuildSecurityDescriptor(folder: true, 0x7U);

		IReadOnlyList<int> catalogExtents = container.CommittedCatalogExtentsForDrive;
		for (int index = 0; index + 1 < catalogExtents.Count; index += 2)
		{
			for (int block = catalogExtents[index]; block < catalogExtents[index] + catalogExtents[index + 1]; block++)
				committedBlocks.Set(block);
			committedCatalogBlockCount += catalogExtents[index + 1];
		}
		catalogBytesEstimate = SiloContainer.EstimateDriveCatalogLength(container.CatalogForDrive);

		long nowTicks = DateTime.UtcNow.Ticks;
		Root = new SiloNode(RootFileId, string.Empty, isFolder: true)
		{
			Attributes = SiloNt.AttributeDirectory,
			CreationTicks = nowTicks,
			LastAccessTicks = nowTicks,
			LastWriteTicks = nowTicks,
			ChangeTicks = nowTicks
		};
		VolumeCreationTicks = BuildTree(container.CatalogForDrive, nowTicks);
		Root.CreationTicks = VolumeCreationTicks;
		unionBlockCount = liveBlockCount + committedCatalogBlockCount;

		if (commitAutomatically)
			commitTimer = new Timer(_ => OnCommitTimer(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
	}

	/// <summary>
	/// Taken by every method. The SMB layer can take it too, to make several calls one step (it is reentrant).
	/// </summary>
	internal Lock Gate { get; } = new();

	internal SiloNode Root { get; }

	internal string Label { get; }

	internal Guid VolumeId { get; }

	internal uint VolumeSerialNumber { get; }

	internal long VolumeCreationTicks { get; }

	/// <summary>
	/// How many commits this volume has made, for the self-test.
	/// </summary>
	internal int CommitCount { get; private set; }

	internal bool IsClosed { get; private set; }

	/// <summary>
	/// Raised for a folder whose content changed (an entry was added, removed or renamed, or a file in it changed), so the SMB layer can
	/// complete the change notifications Explorer waits on. Runs while <see cref="Gate"/> is held.
	/// </summary>
	internal Action<SiloNode>? DirectoryChanged { get; set; }

	/// <summary>
	/// Raised when a timed commit fails, once until a commit succeeds again. The changes stay in memory and the next commit tries again.
	/// </summary>
	internal Action<Exception>? CommitFailed { get; set; }

	/// <summary>
	/// Raised once when a commit has worked after <see cref="CommitFailed"/> was raised, so the user knows the changes it warned about are saved.
	/// </summary>
	internal Action? CommitRecovered { get; set; }

	private long MaxFileLength => (long)totalBlocks * PayloadSize;

	#region Mounting

	/// <summary>
	/// Builds the folder tree from the catalog. Returns the earliest creation time, which becomes the volume's creation time.
	/// Entries without a file ID (format 1 entries) get one here; they are written to the catalog at the first commit only, so a silo that is
	/// only read through its drive stays in format 1.
	/// </summary>
	private long BuildTree(Dictionary<string, SiloCatalogEntry> catalogEntries, long nowTicks)
	{
		List<SiloCatalogEntry> ordered = [.. catalogEntries.Values];

		// Parents before their children, and a fixed order otherwise so the IDs given out are the same at every mount.
		ordered.Sort(static (first, second) =>
		{
			int byLength = first.Path.Length.CompareTo(second.Path.Length);
			return byLength != 0 ? byLength : string.CompareOrdinal(first.Path, second.Path);
		});

		HashSet<ulong> usedIds = [RootFileId];
		List<SiloNode> needIds = [];
		ulong highestId = RootFileId;
		long earliest = nowTicks;
		foreach (SiloCatalogEntry entry in ordered)
		{
			SiloNode parent = EnsureFolder(SiloContainer.GetParentPath(entry.Path), nowTicks);
			string name = SiloContainer.GetName(entry.Path);
			SiloEntryDetails? details = entry.Details;
			if (parent.FolderChildren.TryGetValue(name, out SiloNode? implicitFolder))
			{
				// A folder made up for a missing parent entry; the real entry only brings its times.
				if (entry.IsFolder && implicitFolder.IsFolder)
				{
					implicitFolder.CreationTicks = entry.CreationTimeUtcTicks;
					implicitFolder.LastWriteTicks = entry.LastWriteTimeUtcTicks;
				}
				continue;
			}

			SiloNode node = new(details?.FileId ?? 0UL, name, entry.IsFolder)
			{
				Attributes = details is null ? (entry.IsFolder ? SiloNt.AttributeDirectory : SiloNt.AttributeArchive) : NormalizeAttributes(details.Attributes, entry.IsFolder),
				CreationTicks = entry.CreationTimeUtcTicks,
				LastWriteTicks = entry.LastWriteTimeUtcTicks,
				LastAccessTicks = details?.LastAccessTimeUtcTicks ?? entry.LastWriteTimeUtcTicks,
				ChangeTicks = details?.ChangeTimeUtcTicks ?? entry.LastWriteTimeUtcTicks
			};
			if (!entry.IsFolder)
			{
				node.Content = LoadContent(entry, details);
				if (details is not null && details.Streams.Count > 0)
				{
					node.Streams = [];
					foreach (SiloInlineStream stream in details.Streams)
						node.Streams.Add(new SiloStreamData(stream.Name, stream.Content));
				}
			}
			Attach(parent, node);
			if (node.Id == 0UL || !usedIds.Add(node.Id))
				needIds.Add(node);
			else if (node.Id > highestId)
				highestId = node.Id;
			if (entry.CreationTimeUtcTicks < earliest)
				earliest = entry.CreationTimeUtcTicks;
		}

		nextFileId = highestId + 1UL;
		foreach (SiloNode node in needIds)
			node.Id = nextFileId++;
		return earliest;
	}

	private SiloNode EnsureFolder(string path, long nowTicks)
	{
		SiloNode folder = Root;
		if (path.Length == 0)
			return folder;
		foreach (Range range in path.AsSpan().Split(SiloContainer.PathSeparator))
		{
			string name = path[range];
			if (folder.FolderChildren.TryGetValue(name, out SiloNode? next) && next.IsFolder)
			{
				folder = next;
				continue;
			}
			if (next is not null)
				throw new InvalidDataException(string.Concat("The silo catalog has a file where a folder is needed: ", path));

			// Format 1 always stores the parent folders; this only covers a catalog that lost one.
			SiloNode created = new(0UL, name, isFolder: true)
			{
				Attributes = SiloNt.AttributeDirectory,
				CreationTicks = nowTicks,
				LastAccessTicks = nowTicks,
				LastWriteTicks = nowTicks,
				ChangeTicks = nowTicks
			};
			Attach(folder, created);
			folder = created;
		}
		return folder;
	}

	/// <summary>
	/// The blocks of a file: the k-th stored block in the order of the file is the k-th block of the extents. A format 1 entry stores all of its blocks.
	/// </summary>
	private SiloContent LoadContent(SiloCatalogEntry entry, SiloEntryDetails? details)
	{
		long chunkCount = SiloContainer.GetChunkCount(entry.Length);
		SiloContent content = new(entry.ContentId.ToArray(), details?.LegacyChunkCount ?? chunkCount);
		content.Grow(entry.Length);
		IReadOnlyList<int> extents = entry.Extents;
		int extentIndex = 0;
		int offsetInExtent = 0;

		int NextStoredBlock()
		{
			if (extentIndex + 1 >= extents.Count)
				throw new InvalidDataException("The silo catalog references fewer blocks than the file needs.");
			int physical = extents[extentIndex] + offsetInExtent;
			offsetInExtent++;
			if (offsetInExtent == extents[extentIndex + 1])
			{
				extentIndex += 2;
				offsetInExtent = 0;
			}
			if (liveBlocks.Get(physical))
				throw new InvalidDataException("Two files of the silo use the same block. The silo file is damaged.");
			liveBlocks.Set(physical);
			committedBlocks.Set(physical);
			liveBlockCount++;
			return physical;
		}

		if (details is null)
		{
			for (int block = 0; block < chunkCount; block++)
				content.Blocks[block] = new SiloBlockRef { Location = (uint)NextStoredBlock() + 1U };
			return content;
		}

		foreach (SiloBlockRun run in details.Runs)
		{
			for (uint index = 0U; index < run.Count; index++)
			{
				// Blocks is a span, whose indexer takes an int. The run ends inside the file, which the catalog
				// check made sure of and Grow sized Blocks for, so the cast can't overflow.
				content.Blocks[(int)(run.LogicalStart + index)] = new SiloBlockRef
				{
					Location = (uint)NextStoredBlock() + 1U,
					Session = run.Session,
					Sequence = run.Session == 0UL ? 0UL : run.SequenceStart + index
				};
			}
		}
		return content;
	}

	private static uint NormalizeAttributes(uint attributes, bool isFolder) =>
		isFolder ? (attributes & SiloNt.SettableFolderAttributes) | SiloNt.AttributeDirectory : attributes & SiloNt.SettableFileAttributes;

	private static void Attach(SiloNode parent, SiloNode node)
	{
		node.Parent = parent;
		parent.FolderChildren.Add(node.Name, node);
	}

	private static ulong RandomNonZero()
	{
		Span<byte> bytes = stackalloc byte[8];
		ulong value;
		do
		{
			RandomNumberGenerator.Fill(bytes);
			value = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
		}
		while (value == 0UL);
		return value;
	}

	#endregion

	#region Blocks: allocation, sealing, cache

	private static long BlockOffset(int physical) => SiloContainer.DataRegionOffset + ((long)physical * PhysicalBlockSize);

	private int AllocateBlock()
	{
		int physical = committedBlocks.FindClearInBoth(liveBlocks, allocationCursor);
		if (physical < 0)
			throw new SiloVolumeFullException();
		liveBlocks.Set(physical);
		epochBlocks.Set(physical);
		liveBlockCount++;
		unionBlockCount++;
		allocationCursor = physical + 1;

		// A newly written block can add a run to the catalog.
		catalogBytesEstimate += 32L;
		return physical;
	}

	private void ReleasePhysical(int physical)
	{
		liveBlocks.Clear(physical);
		liveBlockCount--;
		if (epochBlocks.Get(physical))
		{
			// No committed catalog has pointed to it, so it is free again at once.
			epochBlocks.Clear(physical);
			unionBlockCount--;
		}

		// A block of the committed catalog stays reserved until the next commit stops pointing to it.
	}

	/// <summary>
	/// The blocks that may still be allocated: free in both maps, minus the room the next catalog needs.
	/// </summary>
	private long FreeBlocksNow() => (long)totalBlocks - unionBlockCount - ReserveBlocks();

	/// <summary>
	/// Blocks only the committed catalog still uses; the next commit frees them.
	/// </summary>
	private int ReleasableBlocks() => unionBlockCount - liveBlockCount - committedCatalogBlockCount;

	private long ReserveBlocks() => ((catalogBytesEstimate + (catalogBytesEstimate / 4L)) / PayloadSize) + 2L;

	/// <summary>
	/// Called before an operation changes anything: makes sure it can get the blocks it needs. When blocks released since the last commit would be
	/// enough, it commits first to free them. Returns false when the silo is full, and the operation then fails without having changed anything.
	/// </summary>
	private bool EnsureFreeBlocks(long needed)
	{
		if (FreeBlocksNow() >= needed)
			return true;
		if (ReleasableBlocks() > 0)
		{
			MarkChanged();
			CommitLocked();
		}
		return FreeBlocksNow() >= needed;
	}

	private bool ReserveCatalogRoom(long bytes)
	{
		catalogBytesEstimate += bytes;
		if (EnsureFreeBlocks(0L))
			return true;
		catalogBytesEstimate -= bytes;
		return false;
	}

	private int BlocksNeededForWrite(SiloContent content, long offset, long length)
	{
		if (length <= 0L)
			return 0;
		long first = offset / PayloadSize;
		long last = (offset + length - 1L) / PayloadSize;
		int needed = 0;
		int rewritten = 0;
		for (long block = first; block <= last; block++)
		{
			if (block >= content.BlockCount)
			{
				needed++;
				continue;
			}

			// An int index for the span. The check above keeps block below BlockCount.
			SiloBlockRef blockRef = content.Blocks[(int)block];
			if (blockRef.Location == 0U || !epochBlocks.Get((int)blockRef.Location - 1))
				needed++;
			else if (block * PayloadSize >= offset && (block + 1L) * PayloadSize <= offset + length)
				rewritten++;
		}

		// Whole blocks written since the last commit also go to free blocks, and their old places are free again only once their batch is written.
		return needed + Math.Min(rewritten, BatchBlocks);
	}

	private AesGcm Cipher(SiloContent content, bool formatTwo)
	{
		SiloCipherKey key = new(formatTwo, new Guid(content.ContentId.Span));
		if (ciphers.TryGetValue(key, out AesGcm? cipher))
			return cipher;

		if (ciphers.Count >= CipherCacheCapacity && cipherOrder.TryDequeue(out SiloCipherKey oldest) && ciphers.Remove(oldest, out AesGcm? evicted))
			evicted.Dispose();

		byte[] dataKey = SecureVaultCryptography.CreatePinnedByteArray(protectedDataKey.Length);
		try
		{
			protectedDataKey.CopyTo(dataKey, 0);
			SecureVaultCryptography.UnprotectMemoryInPlace(dataKey);
			cipher = SiloContainer.CreateContentCipher(dataKey, formatTwo, content.ContentId.Span);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
		}
		ciphers.Add(key, cipher);
		cipherOrder.Enqueue(key);
		return cipher;
	}

	/// <summary>
	/// Seals one block in format 2: [nonce][tag][ciphertext], bound to the file, the block's position in it and the write stamp.
	/// </summary>
	private void SealBlock(SiloContent content, int block, ulong sequence, ReadOnlySpan<byte> payload, Span<byte> destination)
	{
		Span<byte> nonce = destination[..NonceSize];
		Span<byte> tag = destination.Slice(NonceSize, TagSize);
		Span<byte> ciphertext = destination[SiloContainer.BlockHeaderSize..];
		Span<byte> associatedData = stackalloc byte[SiloContainer.FormatTwoAssociatedDataSize];
		SiloContainer.WriteFormatTwoAssociatedData(associatedData, content.ContentId.Span, block, session, sequence);

		// A fresh random 96-bit nonce for every block write. Every file has its own key, so a key stays far below the 2^32 random nonces
		// NIST allows per key even when a file is rewritten many times.
		RandomNumberGenerator.Fill(nonce);
		Cipher(content, formatTwo: true).Encrypt(nonce, payload, ciphertext, tag, associatedData);
	}

	/// <summary>
	/// Opens one stored block of either format into <paramref name="destination"/>. Throws when it fails authentication, which happens only when the
	/// block was changed or replaced on the disk, for example with an older copy of itself.
	/// </summary>
	private void OpenStoredBlock(SiloContent content, int block, ReadOnlySpan<byte> sealedBlock, Span<byte> destination)
	{
		SiloBlockRef blockRef = content.Blocks[block];
		ReadOnlySpan<byte> nonce = sealedBlock[..NonceSize];
		ReadOnlySpan<byte> tag = sealedBlock.Slice(NonceSize, TagSize);
		ReadOnlySpan<byte> ciphertext = sealedBlock[SiloContainer.BlockHeaderSize..];
		Span<byte> associatedData = stackalloc byte[SiloContainer.FormatTwoAssociatedDataSize];
		if (blockRef.Session == 0UL)
		{
			Span<byte> formatOne = associatedData[..SiloContainer.FormatOneAssociatedDataSize];
			SiloContainer.WriteFormatOneAssociatedData(formatOne, content.ContentId.Span, block, content.LegacyChunkCount);
			Cipher(content, formatTwo: false).Decrypt(nonce, ciphertext, tag, destination, formatOne);
			return;
		}
		SiloContainer.WriteFormatTwoAssociatedData(associatedData, content.ContentId.Span, block, blockRef.Session, blockRef.Sequence);
		Cipher(content, formatTwo: true).Decrypt(nonce, ciphertext, tag, destination, associatedData);
	}

	private void ReadPhysical(Span<byte> destination, int firstPhysical)
	{
		int total = 0;
		while (total < destination.Length)
		{
			int read = RandomAccess.Read(fileHandle, destination[total..], BlockOffset(firstPhysical) + total);
			if (read == 0)
				throw new EndOfStreamException("The silo file ended before all of a block could be read.");
			total += read;
		}
	}

	private void LoadBlock(SiloContent content, int block, Span<byte> destination)
	{
		SiloBlockRef blockRef = content.Blocks[block];
		if (blockRef.Location == 0U)
		{
			destination.Clear();
			return;
		}
		Span<byte> sealedBlock = physicalBatch.AsSpan(0, PhysicalBlockSize);
		ReadPhysical(sealedBlock, (int)blockRef.Location - 1);
		OpenStoredBlock(content, block, sealedBlock, destination);
	}

	private SiloCachedBlock? FindCached(SiloContent content, int block)
	{
		if (!cache.TryGetValue(new SiloCacheKey(content, block), out SiloCachedBlock? entry))
			return null;
		cacheOrder.Remove(entry.Node);
		cacheOrder.AddFirst(entry.Node);
		return entry;
	}

	private SiloCachedBlock AddCached(SiloContent content, int block)
	{
		// The cache and cacheOrder hold the same blocks, so a full cache always has a last one; the pattern only says so to the compiler.
		while (cache.Count >= CacheCapacity && cacheOrder.Last is LinkedListNode<SiloCachedBlock> oldest)
			EvictOne(oldest.Value);
		Memory<byte> buffer = spareBlockBuffers.Count > 0 ? spareBlockBuffers.Pop() : GC.AllocateArray<byte>(PayloadSize, pinned: true);
		SiloCachedBlock entry = new(content, block, buffer);
		cacheOrder.AddFirst(entry.Node);
		cache.Add(new SiloCacheKey(content, block), entry);
		return entry;
	}

	private void EvictOne(SiloCachedBlock victim)
	{
		if (victim.Dirty)
			WriteOutCached(victim);
		RemoveCached(victim);
	}

	private void RemoveCached(SiloCachedBlock entry)
	{
		_ = cache.Remove(new SiloCacheKey(entry.Content, entry.Block));
		cacheOrder.Remove(entry.Node);
		CryptographicOperations.ZeroMemory(entry.Data.Span);
		spareBlockBuffers.Push(entry.Data);
	}

	/// <summary>
	/// Drops the cached blocks of a file from <paramref name="firstBlock"/> on, without writing them: they are deleted or overwritten.
	/// </summary>
	private void DropCached(SiloContent content, int firstBlock, int endBlock = int.MaxValue)
	{
		List<SiloCachedBlock>? doomed = null;
		foreach (SiloCachedBlock entry in cacheOrder)
		{
			if (ReferenceEquals(entry.Content, content) && entry.Block >= firstBlock && entry.Block < endBlock)
				(doomed ??= []).Add(entry);
		}
		if (doomed is null)
			return;
		foreach (SiloCachedBlock entry in doomed)
			RemoveCached(entry);
	}

	/// <summary>
	/// Seals a changed cached block into the block it was given when it changed.
	/// </summary>
	private void WriteOutCached(SiloCachedBlock entry)
	{
		SiloContent content = entry.Content;
		int physical = (int)content.Blocks[entry.Block].Location - 1;
		ulong sequence = nextSequence++;
		Span<byte> sealedBlock = physicalBatch.AsSpan(0, PhysicalBlockSize);
		SealBlock(content, entry.Block, sequence, entry.Data.Span, sealedBlock);
		RandomAccess.Write(fileHandle, sealedBlock, BlockOffset(physical));
		ref SiloBlockRef blockRef = ref content.Blocks[entry.Block];
		blockRef.Session = session;
		blockRef.Sequence = sequence;
		entry.Dirty = false;
	}

	private void WriteOutDirtyBlocks()
	{
		List<SiloCachedBlock> changed = [];
		foreach (SiloCachedBlock entry in cacheOrder)
		{
			if (entry.Dirty)
				changed.Add(entry);
		}

		// In the order of the silo file, which keeps the writes sequential.
		changed.Sort(static (first, second) => first.Content.Blocks[first.Block].Location.CompareTo(second.Content.Blocks[second.Block].Location));
		foreach (SiloCachedBlock entry in changed)
			WriteOutCached(entry);
	}

	/// <summary>
	/// The cached copy of a block, made ready to be changed: a block the committed catalog uses gets a new place first (copy-on-write).
	/// The new place is taken now, so an app finds out that the silo is full when it writes, not later.
	/// </summary>
	private SiloCachedBlock BlockForWrite(SiloContent content, int block)
	{
		SiloCachedBlock? entry = FindCached(content, block);
		if (entry is null)
		{
			entry = AddCached(content, block);
			try
			{
				LoadBlock(content, block, entry.Data.Span);
			}
			catch
			{
				RemoveCached(entry);
				throw;
			}
		}

		if (!entry.Dirty)
		{
			ref SiloBlockRef blockRef = ref content.Blocks[block];
			if (blockRef.Location == 0U || !epochBlocks.Get((int)blockRef.Location - 1))
			{
				int physical = AllocateBlock();
				if (blockRef.Location != 0U)
					ReleasePhysical((int)blockRef.Location - 1);

				// The stamp is given when the block is sealed. Until then the cache holds the only current copy.
				blockRef = new SiloBlockRef { Location = (uint)physical + 1U };
			}
			entry.Dirty = true;
		}
		return entry;
	}

	private void ReadData(SiloContent content, long offset, Span<byte> destination)
	{
		int done = 0;
		while (done < destination.Length)
		{
			long position = offset + done;
			int block = (int)(position / PayloadSize);
			int inBlock = (int)(position % PayloadSize);
			int count = Math.Min(PayloadSize - inBlock, destination.Length - done);
			SiloCachedBlock? cached = FindCached(content, block);
			if (cached is not null)
			{
				cached.Data.Span.Slice(inBlock, count).CopyTo(destination.Slice(done, count));
				done += count;
				continue;
			}

			SiloBlockRef blockRef = content.Blocks[block];
			if (blockRef.Location == 0U)
			{
				destination.Slice(done, count).Clear();
				done += count;
				continue;
			}

			if (count == PayloadSize)
			{
				// Whole blocks: blocks that are next to each other in the silo file are read with one call and decrypted straight into the reply.
				int run = 1;
				while (run < BatchBlocks && done + ((run + 1) * PayloadSize) <= destination.Length)
				{
					SiloBlockRef next = content.Blocks[block + run];
					if (next.Location != blockRef.Location + (uint)run || cache.ContainsKey(new SiloCacheKey(content, block + run)))
						break;
					run++;
				}
				Span<byte> sealedBlocks = physicalBatch.AsSpan(0, run * PhysicalBlockSize);
				ReadPhysical(sealedBlocks, (int)blockRef.Location - 1);
				for (int index = 0; index < run; index++)
					OpenStoredBlock(content, block + index, sealedBlocks.Slice(index * PhysicalBlockSize, PhysicalBlockSize), destination.Slice(done + (index * PayloadSize), PayloadSize));
				done += run * PayloadSize;
				continue;
			}

			// Part of a block: the whole block is kept in the cache, because the next read usually starts where this one ended.
			SiloCachedBlock entry = AddCached(content, block);
			try
			{
				LoadBlock(content, block, entry.Data.Span);
			}
			catch
			{
				RemoveCached(entry);
				throw;
			}
			entry.Data.Span.Slice(inBlock, count).CopyTo(destination.Slice(done, count));
			done += count;
		}
	}

	private void WriteData(SiloContent content, long offset, ReadOnlySpan<byte> source)
	{
		long oldLength = content.Length;
		long end = offset + source.Length;
		if (end > content.Length)
		{
			// The new blocks are holes. The bytes after the old end in its last block are zeros already, because truncation clears them.
			content.Grow(end);
		}

		int done = 0;
		try
		{
			while (done < source.Length)
			{
				long position = offset + done;
				int block = (int)(position / PayloadSize);
				int inBlock = (int)(position % PayloadSize);
				int count = Math.Min(PayloadSize - inBlock, source.Length - done);
				if (count == PayloadSize)
				{
					int run = 1;
					while (run < BatchBlocks && done + ((run + 1) * PayloadSize) <= source.Length)
						run++;
					WriteWholeBlocks(content, block, run, source.Slice(done, run * PayloadSize));
					done += run * PayloadSize;
					continue;
				}
				SiloCachedBlock entry = BlockForWrite(content, block);
				source.Slice(done, count).CopyTo(entry.Data.Span.Slice(inBlock, count));
				done += count;
			}
		}
		finally
		{
			// When the write stopped part way (at a disk error, for example), the file keeps only the length its stored part reaches, so it doesn't
			// end in zeros that were never written. A stored part ends on a block boundary, and every block after it is a hole this write never
			// changed, so nothing past the kept length needs releasing or clearing.
			if (done < source.Length)
			{
				long kept = done > 0 ? Math.Max(oldLength, offset + done) : oldLength;
				if (kept < content.Length)
					content.Shrink(kept, (int)SiloContainer.GetChunkCount(kept));
			}
		}
	}

	/// <summary>
	/// Seals whole blocks and writes them straight to the disk, each to a free block, even a block written since the last commit. The blocks only
	/// point to their new places and stamps after all of them are written, so a commit can never point to a block that isn't written yet, and a write
	/// that fails or lands only partly leaves all of them pointing to their old data, which still opens with its old stamp. Overwriting a block in
	/// place would break that: if a later write of the batch failed, the block would hold data sealed with a stamp it never got, and it could never
	/// be read again.
	/// </summary>
	private void WriteWholeBlocks(SiloContent content, int firstBlock, int count, ReadOnlySpan<byte> source)
	{
		Span<int> targets = stackalloc int[BatchBlocks];
		for (int index = 0; index < count; index++)
			targets[index] = AllocateBlock();

		ulong firstSequence = nextSequence;
		nextSequence += (ulong)count;
		for (int index = 0; index < count; index++)
			SealBlock(content, firstBlock + index, firstSequence + (ulong)index, source.Slice(index * PayloadSize, PayloadSize), physicalBatch.AsSpan(index * PhysicalBlockSize, PhysicalBlockSize));

		int start = 0;
		while (start < count)
		{
			int end = start + 1;
			while (end < count && targets[end] == targets[end - 1] + 1)
				end++;
			RandomAccess.Write(fileHandle, physicalBatch.AsSpan(start * PhysicalBlockSize, (end - start) * PhysicalBlockSize), BlockOffset(targets[start]));
			start = end;
		}

		// A cached copy of these blocks is out of date now.
		DropCached(content, firstBlock, firstBlock + count);
		for (int index = 0; index < count; index++)
		{
			ref SiloBlockRef blockRef = ref content.Blocks[firstBlock + index];
			if (blockRef.Location != 0U)
				ReleasePhysical((int)blockRef.Location - 1);
			blockRef = new SiloBlockRef { Location = (uint)targets[index] + 1U, Session = session, Sequence = firstSequence + (ulong)index };
		}
	}

	/// <summary>
	/// Shortens a file. The rest of the new last block is cleared, so the file reads as zeros there if it grows again, as on NTFS, and the blocks past
	/// the new end are released. The clearing comes first because it is the only step that can fail (it may read the block, or write out another
	/// cached block to make room): when it fails, the file is still whole.
	/// </summary>
	private void TruncateContent(SiloContent content, long newLength)
	{
		int keptBlocks = (int)SiloContainer.GetChunkCount(newLength);
		int tailOffset = (int)(newLength % PayloadSize);
		if (tailOffset != 0 && content.Blocks[keptBlocks - 1].Location != 0U)
		{
			SiloCachedBlock entry = BlockForWrite(content, keptBlocks - 1);
			entry.Data.Span[tailOffset..].Clear();
		}

		DropCached(content, keptBlocks);
		for (int block = keptBlocks; block < content.BlockCount; block++)
		{
			ref SiloBlockRef blockRef = ref content.Blocks[block];
			if (blockRef.Location != 0U)
				ReleasePhysical((int)blockRef.Location - 1);
			blockRef = default;
		}
		content.Shrink(newLength, keptBlocks);
	}

	/// <summary>
	/// Releases everything a deleted file used.
	/// </summary>
	private void ReleaseNode(SiloNode node)
	{
		if (node.Content is SiloContent content)
		{
			DropCached(content, 0);
			for (int block = 0; block < content.BlockCount; block++)
			{
				ref SiloBlockRef blockRef = ref content.Blocks[block];
				if (blockRef.Location != 0U)
					ReleasePhysical((int)blockRef.Location - 1);
				blockRef = default;
			}
			content.Shrink(0L, 0);
		}
		if (node.Streams is not null)
		{
			foreach (SiloStreamData stream in node.Streams)
				stream.Clear();
			node.Streams = null;
		}
	}

	#endregion

	#region Commit

	private void MarkChanged()
	{
		long nowTicks = DateTime.UtcNow.Ticks;
		if (!dirty)
		{
			dirty = true;
			dirtySinceTicks = nowTicks;
		}
		lastChangeTicks = nowTicks;
	}

	/// <summary>
	/// Writes the changed cached blocks and a new catalog, and switches the header to it. After that, the blocks only the previous catalog used are free.
	/// </summary>
	private void CommitLocked()
	{
		if (!dirty)
			return;

		WriteOutDirtyBlocks();
		Dictionary<string, SiloCatalogEntry> previousCatalog = container.CatalogForDrive;
		Dictionary<string, SiloCatalogEntry> newCatalog = BuildCatalog();
		int[] newCatalogExtents = [];
		int catalogLength;
		try
		{
			catalogLength = container.CommitDriveCatalog(newCatalog, committedBlocks, liveBlocks, out newCatalogExtents);
		}
		catch
		{
			// No extents means it failed before the header write started, so the silo file still points to the previous catalog and nothing written
			// since has to be kept. Keeping it anyway would take free space at every failed commit, until the silo had no room left for the next catalog.
			if (newCatalogExtents.Length == 0)
				throw;

			// The header may have been half written when this failed, and the silo file may already point to the new catalog and to the blocks
			// written since the last commit. Keep all of them as committed until a later commit succeeds, so none of them is overwritten.
			for (int index = 0; index + 1 < newCatalogExtents.Length; index += 2)
			{
				for (int block = newCatalogExtents[index]; block < newCatalogExtents[index] + newCatalogExtents[index + 1]; block++)
				{
					if (!committedBlocks.Get(block) && !liveBlocks.Get(block))
						unionBlockCount++;
					committedBlocks.Set(block);
				}
			}
			for (int block = 0; block < totalBlocks; block++)
			{
				if (epochBlocks.Get(block))
					committedBlocks.Set(block);
			}
			epochBlocks.ClearAll();
			throw;
		}

		committedBlocks.CopyFrom(liveBlocks);
		committedCatalogBlockCount = 0;
		for (int index = 0; index + 1 < newCatalogExtents.Length; index += 2)
		{
			for (int block = newCatalogExtents[index]; block < newCatalogExtents[index] + newCatalogExtents[index + 1]; block++)
				committedBlocks.Set(block);
			committedCatalogBlockCount += newCatalogExtents[index + 1];
		}
		epochBlocks.ClearAll();
		unionBlockCount = liveBlockCount + committedCatalogBlockCount;
		catalogBytesEstimate = catalogLength;
		dirty = false;
		CommitCount++;

		// The previous catalog's copies of the named streams are plaintext no one uses any more.
		SiloContainer.ClearInlineStreams(previousCatalog);
	}

	private Dictionary<string, SiloCatalogEntry> BuildCatalog()
	{
		Dictionary<string, SiloCatalogEntry> result = new(StringComparer.OrdinalIgnoreCase);
		Stack<(SiloNode Node, string Path)> pending = new();
		foreach (SiloNode child in Root.FolderChildren.Values)
			pending.Push((child, child.Name));
		while (pending.Count > 0)
		{
			(SiloNode node, string path) = pending.Pop();
			result.Add(path, CreateEntry(node, path));
			if (!node.IsFolder)
				continue;
			foreach (SiloNode child in node.FolderChildren.Values)
				pending.Push((child, SiloContainer.CombinePath(path, child.Name)));
		}
		return result;
	}

	private static SiloCatalogEntry CreateEntry(SiloNode node, string path)
	{
		if (node.IsFolder)
		{
			SiloEntryDetails folderDetails = new(node.Id, node.Attributes, node.LastAccessTicks, node.ChangeTicks, 0L, [], []);
			return new SiloCatalogEntry(true, path, new byte[16], 0L, node.CreationTicks, node.LastWriteTicks, [], folderDetails);
		}

		SiloContent content = node.FileContent;
		List<int> extents = [];
		List<SiloBlockRun> runs = [];
		for (int block = 0; block < content.BlockCount; block++)
		{
			SiloBlockRef blockRef = content.Blocks[block];
			if (blockRef.Location == 0U)
				continue;
			int physical = (int)blockRef.Location - 1;
			if (extents.Count >= 2 && extents[^2] + extents[^1] == physical)
				extents[^1]++;
			else
			{
				extents.Add(physical);
				extents.Add(1);
			}

			if (runs.Count > 0)
			{
				SiloBlockRun last = runs[^1];
				bool continues = last.LogicalStart + last.Count == (uint)block && last.Session == blockRef.Session &&
					(blockRef.Session == 0UL || last.SequenceStart + last.Count == blockRef.Sequence);
				if (continues)
				{
					runs[^1] = last with { Count = last.Count + 1U };
					continue;
				}
			}
			runs.Add(new SiloBlockRun((uint)block, 1U, blockRef.Session, blockRef.Session == 0UL ? 0UL : blockRef.Sequence));
		}

		SiloInlineStream[] streams = [];
		if (node.Streams is { Count: > 0 })
		{
			streams = new SiloInlineStream[node.Streams.Count];
			for (int index = 0; index < streams.Length; index++)
				streams[index] = new SiloInlineStream(node.Streams[index].Name, node.Streams[index].Content);
		}

		SiloEntryDetails details = new(node.Id, node.Attributes, node.LastAccessTicks, node.ChangeTicks, content.LegacyChunkCount, [.. runs], streams);

		// The entry gets its own 16-byte copy of the ID: SiloContent only hands out a read-only view of its array, and LoadContent copies the ID
		// the same way in the other direction.
		return new SiloCatalogEntry(false, path, content.ContentId.ToArray(), content.Length, node.CreationTicks, node.LastWriteTicks, [.. extents], details);
	}

	private void OnCommitTimer()
	{
		Exception? failure = null;
		lock (Gate)
		{
			if (IsClosed)
				return;

			// Checked on every tick, before the dirty check: the commit that worked may have been an app's flush, which left nothing to commit.
			if (commitFailureReportedAt >= 0 && commitFailureReportedAt != CommitCount)
			{
				commitFailureReportedAt = -1;
				CommitRecovered?.Invoke();
			}
			if (!dirty)
				return;
			long nowTicks = DateTime.UtcNow.Ticks;
			if (nowTicks - lastChangeTicks < CommitQuietTicks && nowTicks - dirtySinceTicks < CommitMaxDelayTicks)
				return;
			try
			{
				CommitLocked();
			}
			catch (Exception ex)
			{
				failure = ex;
			}
			if (failure is not null && commitFailureReportedAt != CommitCount && CommitFailed is Action<Exception> report)
			{
				commitFailureReportedAt = CommitCount;
				report(failure);
			}
		}
	}

	/// <summary>
	/// Stops the volume. With <paramref name="commit"/> everything changed is committed first; the cache, the keys and the named streams are cleared
	/// either way. Every handle is dead afterwards. Returns the error of the final commit, or null.
	/// </summary>
	internal Exception? Shutdown(bool commit)
	{
		Exception? error = null;
		lock (Gate)
		{
			if (IsClosed)
				return null;
			if (commit)
			{
				try
				{
					CommitLocked();
				}
				catch (Exception ex)
				{
					error = ex;
				}
			}
			IsClosed = true;
			ReleaseResources();
		}
		commitTimer?.Dispose();
		return error;
	}

	/// <summary>
	/// Stops the volume without committing, the way a crash would. Only the self-test uses it.
	/// </summary>
	internal void Abandon()
	{
		lock (Gate)
		{
			if (IsClosed)
				return;
			IsClosed = true;
			ReleaseResources();
		}
		commitTimer?.Dispose();
	}

	public void Dispose()
	{
		_ = Shutdown(commit: true);
		commitTimer?.Dispose();
	}

	private void ReleaseResources()
	{
		foreach (SiloCachedBlock entry in cacheOrder)
			CryptographicOperations.ZeroMemory(entry.Data.Span);
		cache.Clear();
		cacheOrder.Clear();
		spareBlockBuffers.Clear();
		foreach (AesGcm cipher in ciphers.Values)
			cipher.Dispose();
		ciphers.Clear();
		cipherOrder.Clear();
		CryptographicOperations.ZeroMemory(protectedDataKey);
		Stack<SiloNode> pending = new();
		pending.Push(Root);
		while (pending.Count > 0)
		{
			SiloNode node = pending.Pop();
			if (node.Streams is not null)
			{
				foreach (SiloStreamData stream in node.Streams)
					stream.Clear();
			}
			if (node.Children is null)
				continue;
			foreach (SiloNode child in node.Children.Values)
				pending.Push(child);
		}
	}

	/// <summary>
	/// The status an app gets for an operation that threw. A block that fails authentication was changed or replaced on the disk: the app gets an error
	/// for that read and nothing else is affected.
	/// </summary>
	private uint Fail(Exception exception)
	{
		if (exception is not (SiloVolumeFullException or SiloInsufficientSpaceException or ObjectDisposedException))
			Logger.Write(exception);
		return exception switch
		{
			SiloVolumeFullException or SiloInsufficientSpaceException => SiloNt.StatusDiskFull,
			CryptographicException or InvalidDataException => SiloNt.StatusFileCorruptError,
			UnauthorizedAccessException => SiloNt.StatusAccessDenied,
			IOException => SiloNt.StatusIoDeviceError,
			ObjectDisposedException => IsClosed ? SiloNt.StatusNetworkNameDeleted : SiloNt.StatusFileClosed,
			_ => SiloNt.StatusUnsuccessful
		};
	}

	#endregion

	#region Names and lookups

	/// <summary>
	/// Splits an SMB2 CREATE name, which is relative to the share root ("folder\file.txt", "file.txt:Zone.Identifier:$DATA", "" for the root),
	/// into its folder and file names and its stream name ("" for the file's data). Every name must be one the app can extract again.
	/// </summary>
	private static uint ParseName(string name, out List<string> components, out string streamName, out int pathLength)
	{
		components = [];
		streamName = string.Empty;
		ReadOnlySpan<char> text = name.AsSpan();
		int lastSeparator = text.LastIndexOf('\\');
		int colon = text[(lastSeparator + 1)..].IndexOf(':');

		// Only the base path is stored in the catalog; the stream name is a separate field.
		pathLength = colon < 0 ? text.Length : lastSeparator + 1 + colon;
		if (pathLength > SiloContainer.MaxPathLength)
			return SiloNt.StatusNameTooLong;
		if (colon >= 0)
		{
			ReadOnlySpan<char> streamPart = text[(pathLength + 1)..];
			text = text[..pathLength];
			int typeSeparator = streamPart.IndexOf(':');
			if (typeSeparator >= 0)
			{
				// Only data streams exist on the drive.
				if (!streamPart[(typeSeparator + 1)..].Equals("$DATA", StringComparison.OrdinalIgnoreCase))
					return SiloNt.StatusObjectNameInvalid;
				streamPart = streamPart[..typeSeparator];
			}
			if (streamPart.Length > 0)
			{
				if (!SiloInlineStream.IsValidName(streamPart))
					return SiloNt.StatusObjectNameInvalid;
				streamName = streamPart.ToString();
			}
		}

		if (text.Length == 0)
			return streamName.Length == 0 ? SiloNt.StatusSuccess : SiloNt.StatusObjectNameInvalid;

		foreach (Range range in text.Split('\\'))
		{
			string component = text[range].ToString();
			if (!SiloContainer.IsValidName(component))
				return SiloNt.StatusObjectNameInvalid;
			components.Add(component);
		}
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// The folder that holds the last name, or null when a folder on the way doesn't exist (or is a file).
	/// </summary>
	private SiloNode? FindParent(List<string> components)
	{
		SiloNode folder = Root;
		for (int index = 0; index < components.Count - 1; index++)
		{
			if (!folder.FolderChildren.TryGetValue(components[index], out SiloNode? next) || !next.IsFolder)
				return null;
			folder = next;
		}
		return folder;
	}

	/// <summary>
	/// The path of a node inside the share, without a leading backslash; "" for the root.
	/// </summary>
	internal static string PathOf(SiloNode node)
	{
		if (node.Parent is null)
			return node.Name;
		List<string> names = [];
		for (SiloNode? current = node; current?.Parent is not null; current = current.Parent)
			names.Add(current.Name);
		names.Reverse();
		return string.Join(SiloContainer.PathSeparator, names);
	}

	private static SiloStreamData? FindStream(SiloNode node, string name)
	{
		if (node.Streams is null)
			return null;
		foreach (SiloStreamData stream in node.Streams)
		{
			if (string.Equals(stream.Name, name, StringComparison.OrdinalIgnoreCase))
				return stream;
		}
		return null;
	}

	private static int StreamBytesExcept(SiloNode node, SiloStreamData? except)
	{
		int total = 0;
		if (node.Streams is null)
			return total;
		foreach (SiloStreamData stream in node.Streams)
		{
			if (!ReferenceEquals(stream, except))
				total += stream.Length;
		}
		return total;
	}

	private static bool HasStreamOpens(SiloNode node, string streamName)
	{
		foreach (SiloOpen open in node.Opens)
		{
			if (string.Equals(open.StreamName, streamName, StringComparison.OrdinalIgnoreCase))
				return true;
		}
		return false;
	}

	/// <summary>
	/// A folder rename changes every descendant's path. Check those paths and open handles before removing the old name or replacing the destination.
	/// </summary>
	private static uint CheckRenameDescendants(SiloNode folder, int targetPathLength)
	{
		Stack<(SiloNode Folder, int PathLength)> pending = new();
		pending.Push((folder, targetPathLength));
		while (pending.Count > 0)
		{
			(SiloNode parent, int parentLength) = pending.Pop();
			foreach (SiloNode child in parent.FolderChildren.Values)
			{
				if (child.Opens.Count > 0)
					return SiloNt.StatusAccessDenied;
				int childLength = parentLength + 1 + child.Name.Length;
				if (childLength > SiloContainer.MaxPathLength)
					return SiloNt.StatusNameTooLong;
				if (child.IsFolder)
					pending.Push((child, childLength));
			}
		}
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// The share-mode check NTFS makes: a new handle may not ask for read, write or delete access that an open handle doesn't share, and must itself
	/// share what the open handles use. Handles that only read attributes take no part, as on NTFS. Checked per stream.
	/// </summary>
	private static bool SharingConflicts(SiloNode node, string streamName, uint access, uint shareAccess)
	{
		const uint ReadLike = SiloNt.FileReadData | SiloNt.FileExecute;
		const uint WriteLike = SiloNt.FileWriteData | SiloNt.FileAppendData;
		const uint Relevant = ReadLike | WriteLike | SiloNt.Delete;
		if ((access & Relevant) == 0U)
			return false;
		foreach (SiloOpen other in node.Opens)
		{
			if (!string.Equals(other.StreamName, streamName, StringComparison.OrdinalIgnoreCase) || (other.Access & Relevant) == 0U)
				continue;
			if (((access & ReadLike) != 0U && (other.ShareAccess & SiloNt.ShareRead) == 0U) ||
				((access & WriteLike) != 0U && (other.ShareAccess & SiloNt.ShareWrite) == 0U) ||
				((access & SiloNt.Delete) != 0U && (other.ShareAccess & SiloNt.ShareDelete) == 0U) ||
				((other.Access & ReadLike) != 0U && (shareAccess & SiloNt.ShareRead) == 0U) ||
				((other.Access & WriteLike) != 0U && (shareAccess & SiloNt.ShareWrite) == 0U) ||
				((other.Access & SiloNt.Delete) != 0U && (shareAccess & SiloNt.ShareDelete) == 0U))
				return true;
		}
		return false;
	}

	private uint CanDelete(SiloNode node, bool ignoreReadOnly)
	{
		if (ReferenceEquals(node, Root))
			return SiloNt.StatusCannotDelete;

		// NTFS refuses to delete a read-only file, but not a read-only folder: Explorer marks customized folders read-only.
		if (!ignoreReadOnly && !node.IsFolder && (node.Attributes & SiloNt.AttributeReadOnly) != 0U)
			return SiloNt.StatusCannotDelete;
		if (node.IsFolder && node.FolderChildren.Count > 0)
			return SiloNt.StatusDirectoryNotEmpty;
		return SiloNt.StatusSuccess;
	}

	private void RemoveFromParent(SiloNode node)
	{
		SiloNode? parent = node.Parent;
		if (parent is null)
			return;
		_ = parent.FolderChildren.Remove(node.Name);
		node.Parent = null;
		long nowTicks = DateTime.UtcNow.Ticks;
		parent.LastWriteTicks = nowTicks;
		parent.ChangeTicks = nowTicks;
		DirectoryChanged?.Invoke(parent);
	}

	private void NotifyChanged(SiloNode? folder)
	{
		if (folder is not null)
			DirectoryChanged?.Invoke(folder);
	}

	private static long DataLength(SiloOpen open)
	{
		if (open.StreamName.Length > 0)
			return FindStream(open.Node, open.StreamName)?.Length ?? 0L;
		return open.Node.Content?.Length ?? 0L;
	}

	/// <summary>
	/// The size on disk apps see: whole 64 KB blocks, like clusters.
	/// </summary>
	private static long AllocationSize(SiloOpen open)
	{
		if (open.StreamName.Length > 0)
			return (DataLength(open) + 7L) & ~7L;
		return AllocationSize(open.Node);
	}

	private static long AllocationSize(SiloNode node) => node.Content is null ? 0L : SiloContainer.GetChunkCount(node.Content.Length) * PhysicalBlockSize;

	private static uint ReportedAttributes(SiloNode node) =>
		node.IsFolder ? node.Attributes | SiloNt.AttributeDirectory : (node.Attributes == 0U ? SiloNt.AttributeNormal : node.Attributes);

	private static void TouchWritten(SiloNode node, SiloOpen open)
	{
		long nowTicks = DateTime.UtcNow.Ticks;
		if (!open.KeepLastWriteTime)
			node.LastWriteTicks = nowTicks;
		if (!open.KeepChangeTime)
			node.ChangeTicks = nowTicks;
		node.Attributes |= SiloNt.AttributeArchive;
	}

	private static ulong RangeEnd(ulong offset, ulong length) => length > ulong.MaxValue - offset ? ulong.MaxValue : offset + length;

	/// <summary>
	/// Byte-range locks, as on NTFS: an exclusive lock keeps other handles from reading and writing the range, and a shared lock keeps every handle,
	/// its owner included, from writing it. Only locks on the handle's own stream count (see LockRange).
	/// </summary>
	private static bool HasLockConflict(SiloNode node, SiloOpen open, long offset, long length, bool write)
	{
		if (node.Locks is null || length <= 0L)
			return false;
		ulong start = (ulong)offset;
		ulong end = RangeEnd(start, (ulong)length);
		foreach (SiloRangeLock rangeLock in node.Locks)
		{
			if (rangeLock.Length == 0UL || start >= RangeEnd(rangeLock.Offset, rangeLock.Length) || rangeLock.Offset >= end)
				continue;
			if (!string.Equals(rangeLock.Owner.StreamName, open.StreamName, StringComparison.OrdinalIgnoreCase))
				continue;
			if (rangeLock.Exclusive ? !ReferenceEquals(rangeLock.Owner, open) : write)
				return true;
		}
		return false;
	}

	#endregion

	#region Create and close

	/// <summary>
	/// Opens or creates a file, folder or named stream, with the semantics of NtCreateFile on NTFS.
	/// </summary>
	internal uint Create(string name, uint desiredAccess, uint shareAccess, uint disposition, uint createOptions, uint fileAttributes, out SiloOpen? open, out uint createAction)
	{
		open = null;
		createAction = SiloNt.ActionOpened;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			try
			{
				return CreateLocked(name, desiredAccess, shareAccess, disposition, createOptions, fileAttributes, out open, out createAction);
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private uint CreateLocked(string name, uint desiredAccess, uint shareAccess, uint disposition, uint createOptions, uint fileAttributes, out SiloOpen? open, out uint createAction)
	{
		open = null;
		createAction = SiloNt.ActionOpened;
		if (disposition > SiloNt.DispositionOverwriteIf)
			return SiloNt.StatusInvalidParameter;
		if ((createOptions & SiloNt.OptionOpenByFileId) != 0U)
			return SiloNt.StatusNotSupported;
		bool wantsFolder = (createOptions & SiloNt.OptionDirectoryFile) != 0U;
		bool wantsFile = (createOptions & SiloNt.OptionNonDirectoryFile) != 0U;
		if (wantsFolder && wantsFile)
			return SiloNt.StatusInvalidParameter;

		uint status = ParseName(name, out List<string> components, out string streamName, out _);
		if (SiloNt.IsError(status))
			return status;
		if (streamName.Length > 0 && wantsFolder)
			return SiloNt.StatusInvalidParameter;

		uint access = SiloNt.MapGenericAccess(desiredAccess);
		bool deleteOnClose = (createOptions & SiloNt.OptionDeleteOnClose) != 0U;
		if (deleteOnClose && (access & SiloNt.Delete) == 0U)
			return SiloNt.StatusInvalidParameter;
		bool overwrite = disposition is SiloNt.DispositionOverwrite or SiloNt.DispositionOverwriteIf or SiloNt.DispositionSupersede;

		SiloNode? parent = FindParent(components);
		if (parent is null)
			return SiloNt.StatusObjectPathNotFound;
		SiloNode? node = components.Count == 0 ? Root : parent.FolderChildren.GetValueOrDefault(components[^1]);
		long nowTicks = DateTime.UtcNow.Ticks;

		if (node is not null)
		{
			if (disposition == SiloNt.DispositionCreate && streamName.Length == 0)
				return SiloNt.StatusObjectNameCollision;
			if (node.DeletePending)
				return SiloNt.StatusDeletePending;
			if (node.IsFolder)
			{
				if (wantsFile)
					return SiloNt.StatusFileIsADirectory;
				if (streamName.Length > 0)
					return SiloNt.StatusInvalidParameter;
				if (overwrite)
					return SiloNt.StatusAccessDenied;
			}
			else if (wantsFolder)
			{
				return SiloNt.StatusNotADirectory;
			}
			if (deleteOnClose && ReferenceEquals(node, Root))
				return SiloNt.StatusCannotDelete;
			if (!node.IsFolder && (node.Attributes & SiloNt.AttributeReadOnly) != 0U)
			{
				if (deleteOnClose)
					return SiloNt.StatusCannotDelete;
				if (overwrite || (access & (SiloNt.FileWriteData | SiloNt.FileAppendData)) != 0U)
					return SiloNt.StatusAccessDenied;
			}

			SiloStreamData? stream = null;
			if (streamName.Length > 0)
			{
				stream = FindStream(node, streamName);
				if (stream is null)
				{
					if (disposition is SiloNt.DispositionOpen or SiloNt.DispositionOverwrite)
						return SiloNt.StatusObjectNameNotFound;
				}
				else if (disposition == SiloNt.DispositionCreate)
				{
					return SiloNt.StatusObjectNameCollision;
				}
				else if (stream.DeletePending)
				{
					return SiloNt.StatusDeletePending;
				}
			}

			if (SharingConflicts(node, streamName, access, shareAccess))
				return SiloNt.StatusSharingViolation;

			if (streamName.Length > 0 && stream is null)
			{
				status = CreateStream(node, streamName);
				if (SiloNt.IsError(status))
					return status;
				createAction = SiloNt.ActionCreated;
			}
			else if (overwrite)
			{
				if (stream is not null)
				{
					stream.SetLength(0);
				}
				else
				{
					TruncateContent(node.FileContent, 0L);

					// The new attributes replace the old ones, as NTFS does when a file is overwritten; hidden and system stay, so an app that
					// overwrites an owner file such as Office's ~$ file keeps it hidden.
					node.Attributes = (fileAttributes & SiloNt.SettableFileAttributes) | (node.Attributes & (SiloNt.AttributeHidden | SiloNt.AttributeSystem)) | SiloNt.AttributeArchive;
				}
				node.LastWriteTicks = nowTicks;
				node.ChangeTicks = nowTicks;
				node.LastAccessTicks = nowTicks;
				createAction = disposition == SiloNt.DispositionSupersede ? SiloNt.ActionSuperseded : SiloNt.ActionOverwritten;
				MarkChanged();
				NotifyChanged(node.Parent);
			}
		}
		else
		{
			if (disposition is SiloNt.DispositionOpen or SiloNt.DispositionOverwrite)
				return SiloNt.StatusObjectNameNotFound;
			if (parent.DeletePending)
				return SiloNt.StatusDeletePending;

			string leafName = components[^1];
			if (!ReserveCatalogRoom(CatalogBytesPerEntry + (Encoding.UTF8.GetByteCount(PathOf(parent)) * 2L) + (leafName.Length * 3L)))
				return SiloNt.StatusDiskFull;

			bool isFolder = wantsFolder;
			node = new SiloNode(nextFileId++, leafName, isFolder)
			{
				Attributes = isFolder
					? (fileAttributes & SiloNt.SettableFolderAttributes) | SiloNt.AttributeDirectory
					: (fileAttributes & SiloNt.SettableFileAttributes) | SiloNt.AttributeArchive,
				CreationTicks = nowTicks,
				LastAccessTicks = nowTicks,
				LastWriteTicks = nowTicks,
				ChangeTicks = nowTicks
			};
			if (!isFolder)
				node.Content = new SiloContent(RandomNumberGenerator.GetBytes(16), 0L);
			Attach(parent, node);
			parent.LastWriteTicks = nowTicks;
			parent.ChangeTicks = nowTicks;
			MarkChanged();
			NotifyChanged(parent);
			if (streamName.Length > 0)
			{
				status = CreateStream(node, streamName);
				if (SiloNt.IsError(status))
					return status;
			}
			createAction = SiloNt.ActionCreated;
		}

		open = new SiloOpen(node, streamName, access, shareAccess, createOptions) { DeleteOnClose = deleteOnClose };
		node.Opens.Add(open);
		return SiloNt.StatusSuccess;
	}

	private uint CreateStream(SiloNode node, string streamName)
	{
		if (node.IsFolder)
			return SiloNt.StatusInvalidParameter;
		node.Streams ??= [];
		if (node.Streams.Count >= SiloContainer.MaxStreamsPerFile)
			return SiloNt.StatusDiskFull;
		if (!ReserveCatalogRoom(16L + (streamName.Length * 3L)))
			return SiloNt.StatusDiskFull;
		node.Streams.Add(new SiloStreamData(streamName, []));
		MarkChanged();
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// Closes a handle. When the last handle of a file that is marked for deletion closes, the file goes; a file deleted the POSIX way (its name is
	/// already gone) releases its blocks then.
	/// </summary>
	internal uint Close(SiloOpen open)
	{
		lock (Gate)
		{
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			open.IsClosed = true;
			open.Listing = null;
			SiloNode node = open.Node;
			_ = node.Opens.Remove(open);
			_ = node.Locks?.RemoveAll(rangeLock => ReferenceEquals(rangeLock.Owner, open));
			if (IsClosed)
				return SiloNt.StatusSuccess;
			try
			{
				CloseLocked(open, node);
				return SiloNt.StatusSuccess;
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private void CloseLocked(SiloOpen open, SiloNode node)
	{
		if (open.StreamName.Length > 0)
		{
			SiloStreamData? stream = FindStream(node, open.StreamName);
			if (stream is not null)
			{
				if (open.DeleteOnClose)
					stream.DeletePending = true;
				if (stream.DeletePending && !HasStreamOpens(node, stream.Name))
				{
					stream.Clear();
					_ = node.Streams?.Remove(stream);
					MarkChanged();
					NotifyChanged(node.Parent);
				}
			}
		}
		else if (open.DeleteOnClose && !SiloNt.IsError(CanDelete(node, ignoreReadOnly: false)))
		{
			node.DeletePending = true;
		}

		// Explorer shows the new size and time once the app closes the file.
		if (open.Modified)
			NotifyChanged(node.Parent);

		if (node.Opens.Count > 0)
			return;
		if (node.Unlinked)
		{
			ReleaseNode(node);
			return;
		}
		if (!node.DeletePending || ReferenceEquals(node, Root))
			return;
		if (SiloNt.IsError(CanDelete(node, ignoreReadOnly: true)))
		{
			node.DeletePending = false;
			return;
		}
		RemoveFromParent(node);
		ReleaseNode(node);
		MarkChanged();
	}

	#endregion

	#region Read, write and flush

	internal uint Read(SiloOpen open, long offset, Span<byte> destination, out int bytesRead)
	{
		bytesRead = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			try
			{
				return ReadLocked(open, offset, destination, out bytesRead);
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private uint ReadLocked(SiloOpen open, long offset, Span<byte> destination, out int bytesRead)
	{
		bytesRead = 0;
		if (open.IsDirectory)
			return SiloNt.StatusInvalidDeviceRequest;
		if ((open.Access & (SiloNt.FileReadData | SiloNt.FileExecute)) == 0U)
			return SiloNt.StatusAccessDenied;
		if (offset < 0L)
			return SiloNt.StatusInvalidParameter;
		long length = DataLength(open);
		if (offset >= length)
			return destination.Length == 0 ? SiloNt.StatusSuccess : SiloNt.StatusEndOfFile;
		int count = (int)Math.Min(destination.Length, length - offset);
		SiloNode node = open.Node;
		if (open.StreamName.Length > 0)
		{
			// DataLength found the stream a moment ago under the same lock; a stream that's gone reads as one that isn't there.
			if (FindStream(node, open.StreamName) is not SiloStreamData stream)
				return SiloNt.StatusObjectNameNotFound;
			if (HasLockConflict(node, open, offset, count, write: false))
				return SiloNt.StatusFileLockConflict;
			stream.Content.Slice((int)offset, count).CopyTo(destination);
			bytesRead = count;
			return SiloNt.StatusSuccess;
		}
		if (HasLockConflict(node, open, offset, count, write: false))
			return SiloNt.StatusFileLockConflict;
		ReadData(node.FileContent, offset, destination[..count]);
		bytesRead = count;
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// Writes to a file or stream. An offset of -1 writes at the end, and a handle that may only append always writes at the end.
	/// With <paramref name="writeThrough"/> (or a handle opened with FILE_WRITE_THROUGH) the write is committed before it returns.
	/// </summary>
	internal uint Write(SiloOpen open, long offset, ReadOnlySpan<byte> source, bool writeThrough, out int bytesWritten)
	{
		bytesWritten = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			try
			{
				return WriteLocked(open, offset, source, writeThrough, out bytesWritten);
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private uint WriteLocked(SiloOpen open, long offset, ReadOnlySpan<byte> source, bool writeThrough, out int bytesWritten)
	{
		bytesWritten = 0;
		if (open.IsDirectory)
			return SiloNt.StatusInvalidDeviceRequest;
		bool canWrite = (open.Access & SiloNt.FileWriteData) != 0U;
		bool canAppend = (open.Access & SiloNt.FileAppendData) != 0U;
		if (!canWrite && !canAppend)
			return SiloNt.StatusAccessDenied;
		SiloNode node = open.Node;
		long length = DataLength(open);
		if (offset == -1L || !canWrite)
			offset = length;
		if (offset < 0L)
			return SiloNt.StatusInvalidParameter;
		if (source.Length == 0)
			return SiloNt.StatusSuccess;
		long end = offset + source.Length;

		if (open.StreamName.Length > 0)
		{
			SiloStreamData? stream = FindStream(node, open.StreamName);
			if (stream is null)
				return SiloNt.StatusFileClosed;
			if (end > SiloContainer.MaxInlineStreamBytesPerFile - StreamBytesExcept(node, stream))
				return SiloNt.StatusDiskFull;
			if (HasLockConflict(node, open, offset, source.Length, write: true))
				return SiloNt.StatusFileLockConflict;
			if (!ReserveCatalogRoom(Math.Max(0L, end - stream.Length)))
				return SiloNt.StatusDiskFull;
			stream.Write((int)offset, source);
			bytesWritten = source.Length;
			open.Modified = true;
			MarkChanged();
			return SiloNt.StatusSuccess;
		}

		if (end > MaxFileLength)
			return SiloNt.StatusDiskFull;
		if (HasLockConflict(node, open, offset, source.Length, write: true))
			return SiloNt.StatusFileLockConflict;

		// Counted again after EnsureFreeBlocks: a commit it makes ends the epoch, so blocks this write covers that were written since the last commit
		// need new places now as well. Using more blocks than were checked can leave a nearly full silo without room for its next catalog, and then
		// every commit fails until the silo is locked.
		if (!EnsureFreeBlocks(BlocksNeededForWrite(node.FileContent, offset, source.Length)) ||
			FreeBlocksNow() < BlocksNeededForWrite(node.FileContent, offset, source.Length))
			return SiloNt.StatusDiskFull;
		WriteData(node.FileContent, offset, source);
		bytesWritten = source.Length;
		TouchWritten(node, open);
		open.Modified = true;
		MarkChanged();
		if (writeThrough || (open.CreateOptions & SiloNt.OptionWriteThrough) != 0U)
			CommitLocked();
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// FlushFileBuffers: everything changed in the silo is committed before it returns, so what an app saved and flushed survives a crash or a
	/// power cut. Office and most editors flush at every save.
	/// </summary>
	internal uint Flush(SiloOpen open)
	{
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			try
			{
				CommitLocked();
				return SiloNt.StatusSuccess;
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	#endregion

	#region Byte-range locks

	/// <summary>
	/// Takes a byte-range lock, or fails at once with STATUS_LOCK_NOT_GRANTED when it conflicts. The drive never makes a lock request wait,
	/// so an app that waits for a lock gets ERROR_LOCK_VIOLATION instead of waiting.
	/// A lock covers only the stream its handle is on, the file's data or one named stream, because NTFS keeps a lock list per stream
	/// (ByteRangeLockList in MS-FSA 2.1.1.5 and 2.1.5.8). Windows locks a file's whole Zone.Identifier stream (offset 0, length 2^64 - 1) when it
	/// reads the file's Mark of the Web.
	/// </summary>
	internal uint LockRange(SiloOpen open, ulong offset, ulong length, bool exclusive)
	{
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			if (open.IsDirectory)
				return SiloNt.StatusInvalidDeviceRequest;
			SiloNode node = open.Node;
			node.Locks ??= [];
			if (length != 0UL)
			{
				ulong end = RangeEnd(offset, length);
				foreach (SiloRangeLock existing in node.Locks)
				{
					if (!string.Equals(existing.Owner.StreamName, open.StreamName, StringComparison.OrdinalIgnoreCase))
						continue;
					if (existing.Length != 0UL && offset < RangeEnd(existing.Offset, existing.Length) && existing.Offset < end && (exclusive || existing.Exclusive))
						return SiloNt.StatusLockNotGranted;
				}
			}
			node.Locks.Add(new SiloRangeLock(open, offset, length, exclusive));
			return SiloNt.StatusSuccess;
		}
	}

	internal uint UnlockRange(SiloOpen open, ulong offset, ulong length)
	{
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			List<SiloRangeLock>? locks = open.Node.Locks;
			if (locks is not null)
			{
				for (int index = 0; index < locks.Count; index++)
				{
					SiloRangeLock existing = locks[index];
					if (ReferenceEquals(existing.Owner, open) && existing.Offset == offset && existing.Length == length)
					{
						locks.RemoveAt(index);
						return SiloNt.StatusSuccess;
					}
				}
			}
			return SiloNt.StatusRangeNotLocked;
		}
	}

	#endregion

	#region Set information

	internal uint SetInformation(SiloOpen open, int informationClass, ReadOnlySpan<byte> data)
	{
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			try
			{
				return SetInformationLocked(open, informationClass, data);
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private uint SetInformationLocked(SiloOpen open, int informationClass, ReadOnlySpan<byte> data)
	{
		switch (informationClass)
		{
			case SiloNt.FileBasicInformation:
				return SetBasic(open, data);
			case SiloNt.FileRenameInformation:
				return Rename(open, data);
			case SiloNt.FileDispositionInformation:
				return data.Length < 1 ? SiloNt.StatusInfoLengthMismatch : SetDisposition(open, data[0] != 0 ? SiloNt.DispositionFlagDelete : 0U);
			case SiloNt.FileDispositionInformationEx:
				return data.Length < 4 ? SiloNt.StatusInfoLengthMismatch : SetDisposition(open, BinaryPrimitives.ReadUInt32LittleEndian(data));
			case SiloNt.FilePositionInformation:
			case SiloNt.FileModeInformation:
				// Windows' SMB client keeps the file position itself.
				return SiloNt.StatusSuccess;
			case SiloNt.FileAllocationInformation:
				{
					if (data.Length < 8)
						return SiloNt.StatusInfoLengthMismatch;
					long allocation = BinaryPrimitives.ReadInt64LittleEndian(data);
					if (allocation < 0L)
						return SiloNt.StatusInvalidParameter;

					// A smaller allocation cuts the file, as on NTFS; a larger one reserves nothing, because blocks are taken as they are written.
					return allocation < DataLength(open) ? SetLength(open, allocation) : SiloNt.StatusSuccess;
				}
			case SiloNt.FileEndOfFileInformation:
				return data.Length < 8 ? SiloNt.StatusInfoLengthMismatch : SetLength(open, BinaryPrimitives.ReadInt64LittleEndian(data));
			case SiloNt.FileLinkInformation:
				// Hard links would give one file several paths in the catalog.
				return SiloNt.StatusNotSupported;
			default:
				return SiloNt.StatusInvalidInfoClass;
		}
	}

	/// <summary>
	/// FILE_BASIC_INFORMATION: a time of 0 leaves it, -1 stops this handle from updating it, -2 lets it update again;
	/// attributes of 0 leave them, FILE_ATTRIBUTE_NORMAL clears them.
	/// </summary>
	private uint SetBasic(SiloOpen open, ReadOnlySpan<byte> data)
	{
		if (data.Length < 36)
			return SiloNt.StatusInfoLengthMismatch;
		if ((open.Access & SiloNt.FileWriteAttributes) == 0U)
			return SiloNt.StatusAccessDenied;
		SiloNode node = open.Node;
		long creation = BinaryPrimitives.ReadInt64LittleEndian(data);
		long lastAccess = BinaryPrimitives.ReadInt64LittleEndian(data[8..]);
		long lastWrite = BinaryPrimitives.ReadInt64LittleEndian(data[16..]);
		long change = BinaryPrimitives.ReadInt64LittleEndian(data[24..]);
		uint attributes = BinaryPrimitives.ReadUInt32LittleEndian(data[32..]);
		if (!IsTimeValue(creation) || !IsTimeValue(lastAccess) || !IsTimeValue(lastWrite) || !IsTimeValue(change))
			return SiloNt.StatusInvalidParameter;
		if (attributes != 0U && node.IsFolder && (attributes & SiloNt.AttributeTemporary) != 0U)
			return SiloNt.StatusInvalidParameter;

		bool changed = false;
		if (creation > 0L && SiloNt.TryFromFileTime(creation, out long creationTicks))
		{
			node.CreationTicks = creationTicks;
			changed = true;
		}
		if (ApplyTime(lastAccess, node.LastAccessTicks, open.KeepLastAccessTime, out long newLastAccess, out bool keepLastAccess))
		{
			node.LastAccessTicks = newLastAccess;
			changed = true;
		}
		open.KeepLastAccessTime = keepLastAccess;
		if (ApplyTime(lastWrite, node.LastWriteTicks, open.KeepLastWriteTime, out long newLastWrite, out bool keepLastWrite))
		{
			node.LastWriteTicks = newLastWrite;
			changed = true;
		}
		open.KeepLastWriteTime = keepLastWrite;
		if (ApplyTime(change, node.ChangeTicks, open.KeepChangeTime, out long newChange, out bool keepChange))
			node.ChangeTicks = newChange;
		open.KeepChangeTime = keepChange;

		if (attributes != 0U)
		{
			uint settable = node.IsFolder ? SiloNt.SettableFolderAttributes : SiloNt.SettableFileAttributes;
			uint newAttributes = attributes == SiloNt.AttributeNormal ? 0U : attributes & settable;
			node.Attributes = newAttributes | (node.IsFolder ? SiloNt.AttributeDirectory : 0U);
			changed = true;
		}

		if (changed)
		{
			if (change == 0L && !open.KeepChangeTime)
				node.ChangeTicks = DateTime.UtcNow.Ticks;
			MarkChanged();
			NotifyChanged(node.Parent ?? node);
		}
		return SiloNt.StatusSuccess;
	}

	private static bool IsTimeValue(long value) => value is >= -2L && SiloNt.TryFromFileTime(Math.Max(value, 0L), out _);

	/// <summary>
	/// Applies one time of FILE_BASIC_INFORMATION. Returns whether the stored time changed; <paramref name="keep"/> is the handle's new setting.
	/// </summary>
	private static bool ApplyTime(long value, long current, bool currentlyKept, out long newTicks, out bool keep)
	{
		newTicks = current;
		keep = currentlyKept;
		switch (value)
		{
			case 0L:
				return false;
			case -1L:
				keep = true;
				return false;
			case -2L:
				keep = false;
				return false;
			default:
				if (!SiloNt.TryFromFileTime(value, out newTicks))
				{
					newTicks = current;
					return false;
				}

				// Setting a time explicitly also stops the handle from updating it later, so a copy keeps the times of its source as on NTFS.
				keep = true;
				return true;
		}
	}

	/// <summary>
	/// Deletes on close, cancels that, or deletes now the POSIX way: the name goes at once (so a new file can take it) and handles that are still open
	/// keep working until they close. Windows' DeleteFile asks for the POSIX way.
	/// </summary>
	private uint SetDisposition(SiloOpen open, uint flags)
	{
		if ((open.Access & SiloNt.Delete) == 0U)
			return SiloNt.StatusAccessDenied;
		SiloNode node = open.Node;
		bool delete = (flags & SiloNt.DispositionFlagDelete) != 0U;
		bool ignoreReadOnly = (flags & SiloNt.DispositionFlagIgnoreReadOnly) != 0U;
		if ((flags & SiloNt.DispositionFlagOnClose) != 0U)
		{
			if (delete && open.StreamName.Length == 0)
			{
				uint check = CanDelete(node, ignoreReadOnly);
				if (SiloNt.IsError(check))
					return check;
			}
			open.DeleteOnClose = delete;
			return SiloNt.StatusSuccess;
		}

		if (open.StreamName.Length > 0)
		{
			SiloStreamData? stream = FindStream(node, open.StreamName);
			if (stream is null)
				return SiloNt.StatusObjectNameNotFound;
			stream.DeletePending = delete;
			return SiloNt.StatusSuccess;
		}

		if (!delete)
		{
			node.DeletePending = false;
			return SiloNt.StatusSuccess;
		}

		uint status = CanDelete(node, ignoreReadOnly);
		if (SiloNt.IsError(status))
			return status;
		if ((flags & SiloNt.DispositionFlagPosixSemantics) != 0U && !node.Unlinked)
		{
			RemoveFromParent(node);
			node.Unlinked = true;
			MarkChanged();
			return SiloNt.StatusSuccess;
		}
		node.DeletePending = true;
		return SiloNt.StatusSuccess;
	}

	/// <summary>
	/// FILE_RENAME_INFORMATION as SMB2 sends it: ReplaceIfExists (1 byte), reserved (7), RootDirectory (8, always 0), FileNameLength (4) and the new
	/// path relative to the share root. A folder can't be renamed while anything inside it is open, the same as on NTFS ("The action can't be
	/// completed because the folder or a file in it is open in another program").
	/// </summary>
	private uint Rename(SiloOpen open, ReadOnlySpan<byte> data)
	{
		if (data.Length < 20)
			return SiloNt.StatusInfoLengthMismatch;
		bool replace = data[0] != 0;
		uint nameLength = BinaryPrimitives.ReadUInt32LittleEndian(data[16..]);
		if (nameLength == 0U || (nameLength % 2U) != 0U || nameLength > (uint)(data.Length - 20))
			return SiloNt.StatusInvalidParameter;
		if ((open.Access & SiloNt.Delete) == 0U)
			return SiloNt.StatusAccessDenied;
		SiloNode node = open.Node;
		if (open.StreamName.Length > 0)
			return SiloNt.StatusNotSupported;
		SiloNode? oldParent = node.Parent;
		if (ReferenceEquals(node, Root) || node.Unlinked || oldParent is null)
			return SiloNt.StatusAccessDenied;

		string target = Encoding.Unicode.GetString(data.Slice(20, (int)nameLength)).TrimStart('\\');
		uint status = ParseName(target, out List<string> components, out string streamName, out int targetPathLength);
		if (SiloNt.IsError(status))
			return status;
		if (components.Count == 0 || streamName.Length > 0)
			return SiloNt.StatusObjectNameInvalid;
		SiloNode? targetParent = FindParent(components);
		if (targetParent is null)
			return SiloNt.StatusObjectPathNotFound;
		for (SiloNode? ancestor = targetParent; ancestor is not null; ancestor = ancestor.Parent)
		{
			if (ReferenceEquals(ancestor, node))
				return SiloNt.StatusInvalidParameter;
		}
		if (targetParent.DeletePending)
			return SiloNt.StatusDeletePending;

		string targetName = components[^1];
		SiloNode? existing = targetParent.FolderChildren.GetValueOrDefault(targetName);
		if (existing is not null && !ReferenceEquals(existing, node))
		{
			if (!replace)
				return SiloNt.StatusObjectNameCollision;
			if (existing.IsFolder || existing.Opens.Count > 0 || (existing.Attributes & SiloNt.AttributeReadOnly) != 0U)
				return SiloNt.StatusAccessDenied;
		}
		if (node.IsFolder)
		{
			status = CheckRenameDescendants(node, targetPathLength);
			if (SiloNt.IsError(status))
				return status;
		}
		if (!ReserveCatalogRoom(Encoding.UTF8.GetByteCount(target) * 2L))
			return SiloNt.StatusDiskFull;

		if (existing is not null && !ReferenceEquals(existing, node))
		{
			RemoveFromParent(existing);
			ReleaseNode(existing);
		}
		_ = oldParent.FolderChildren.Remove(node.Name);
		node.Name = targetName;
		Attach(targetParent, node);
		long nowTicks = DateTime.UtcNow.Ticks;
		node.ChangeTicks = nowTicks;
		oldParent.LastWriteTicks = nowTicks;
		oldParent.ChangeTicks = nowTicks;
		targetParent.LastWriteTicks = nowTicks;
		targetParent.ChangeTicks = nowTicks;
		MarkChanged();
		NotifyChanged(oldParent);
		if (!ReferenceEquals(oldParent, targetParent))
			NotifyChanged(targetParent);
		return SiloNt.StatusSuccess;
	}

	private uint SetLength(SiloOpen open, long newLength)
	{
		if (open.IsDirectory)
			return SiloNt.StatusInvalidParameter;
		if ((open.Access & SiloNt.FileWriteData) == 0U)
			return SiloNt.StatusAccessDenied;
		if (newLength < 0L)
			return SiloNt.StatusInvalidParameter;
		SiloNode node = open.Node;
		if (open.StreamName.Length > 0)
		{
			SiloStreamData? stream = FindStream(node, open.StreamName);
			if (stream is null)
				return SiloNt.StatusFileClosed;
			if (newLength > SiloContainer.MaxInlineStreamBytesPerFile - StreamBytesExcept(node, stream))
				return SiloNt.StatusDiskFull;
			if (!ReserveCatalogRoom(Math.Max(0L, newLength - stream.Length)))
				return SiloNt.StatusDiskFull;
			stream.SetLength((int)newLength);
			open.Modified = true;
			MarkChanged();
			return SiloNt.StatusSuccess;
		}

		SiloContent content = node.FileContent;
		if (newLength == content.Length)
			return SiloNt.StatusSuccess;
		if (newLength > MaxFileLength)
			return SiloNt.StatusDiskFull;
		if (HasLockConflict(node, open, Math.Min(newLength, content.Length), Math.Abs(newLength - content.Length), write: true))
			return SiloNt.StatusFileLockConflict;
		if (newLength < content.Length)
		{
			// The last kept block is counted again after EnsureFreeBlocks, as in WriteLocked: once a commit ended the epoch, clearing its end needs a new place.
			if (!EnsureFreeBlocks(newLength % PayloadSize == 0L ? 0 : BlocksNeededForWrite(content, newLength, 1L)) ||
				(newLength % PayloadSize != 0L && FreeBlocksNow() < BlocksNeededForWrite(content, newLength, 1L)))
				return SiloNt.StatusDiskFull;
			TruncateContent(content, newLength);
		}
		else
		{
			// Growing stores nothing: the new part is a hole that reads as zeros until it is written.
			content.Grow(newLength);
		}
		TouchWritten(node, open);
		open.Modified = true;
		MarkChanged();
		NotifyChanged(node.Parent);
		return SiloNt.StatusSuccess;
	}

	#endregion

	#region Query information

	internal uint QueryInformation(SiloOpen open, int informationClass, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			try
			{
				return QueryInformationLocked(open, informationClass, buffer, out bytesWritten);
			}
			catch (Exception ex)
			{
				return Fail(ex);
			}
		}
	}

	private uint QueryInformationLocked(SiloOpen open, int informationClass, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		SiloNode node = open.Node;
		int size;
		switch (informationClass)
		{
			case SiloNt.FileBasicInformation:
				size = 40;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				WriteBasic(node, buffer);
				break;
			case SiloNt.FileStandardInformation:
				size = 24;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				WriteStandard(open, buffer);
				break;
			case SiloNt.FileInternalInformation:
				size = 8;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				BinaryPrimitives.WriteUInt64LittleEndian(buffer, node.Id);
				break;
			case SiloNt.FileEaInformation:
			case SiloNt.FileModeInformation:
			case SiloNt.FileAlignmentInformation:
				size = 4;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				BinaryPrimitives.WriteUInt32LittleEndian(buffer, informationClass == SiloNt.FileModeInformation ? open.CreateOptions & 0x0000103EU : 0U);
				break;
			case SiloNt.FileAccessInformation:
				size = 4;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				BinaryPrimitives.WriteUInt32LittleEndian(buffer, open.Access);
				break;
			case SiloNt.FilePositionInformation:
				size = 8;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				break;
			case SiloNt.FileAllInformation:
				return WriteAllInformation(open, buffer, out bytesWritten);
			case SiloNt.FileNameInformation:
				// The name inside the share with a leading backslash, never the path in the silo file or on the disk.
				return WriteName(string.Concat("\\", PathOf(node)), buffer, out bytesWritten);
			case SiloNt.FileNormalizedNameInformation:
				return WriteName(PathOf(node), buffer, out bytesWritten);
			case SiloNt.FileAlternateNameInformation:
				// The drive has no 8.3 short names.
				return SiloNt.StatusObjectNameNotFound;
			case SiloNt.FileStreamInformation:
				return WriteStreamInformation(node, buffer, out bytesWritten);
			case SiloNt.FileCompressionInformation:
				size = 16;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				BinaryPrimitives.WriteInt64LittleEndian(buffer, DataLength(open));
				break;
			case SiloNt.FileNetworkOpenInformation:
				size = 56;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				WriteNetworkOpen(open, buffer);
				break;
			case SiloNt.FileAttributeTagInformation:
				size = 8;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				BinaryPrimitives.WriteUInt32LittleEndian(buffer, ReportedAttributes(node));
				break;
			case SiloNt.FileIdInformation:
				size = 24;
				if (buffer.Length < size)
					return SiloNt.StatusInfoLengthMismatch;
				buffer[..size].Clear();
				BinaryPrimitives.WriteUInt64LittleEndian(buffer, VolumeSerialNumber);
				BinaryPrimitives.WriteUInt64LittleEndian(buffer[8..], node.Id);
				break;
			default:
				return SiloNt.StatusInvalidInfoClass;
		}
		bytesWritten = size;
		return SiloNt.StatusSuccess;
	}

	private static void WriteBasic(SiloNode node, Span<byte> destination)
	{
		BinaryPrimitives.WriteInt64LittleEndian(destination, SiloNt.ToFileTime(node.CreationTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[8..], SiloNt.ToFileTime(node.LastAccessTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[16..], SiloNt.ToFileTime(node.LastWriteTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[24..], SiloNt.ToFileTime(node.ChangeTicks));
		BinaryPrimitives.WriteUInt32LittleEndian(destination[32..], ReportedAttributes(node));
	}

	private static void WriteStandard(SiloOpen open, Span<byte> destination)
	{
		SiloNode node = open.Node;
		BinaryPrimitives.WriteInt64LittleEndian(destination, AllocationSize(open));
		BinaryPrimitives.WriteInt64LittleEndian(destination[8..], DataLength(open));
		BinaryPrimitives.WriteUInt32LittleEndian(destination[16..], node.Unlinked ? 0U : 1U);
		destination[20] = node.DeletePending || node.Unlinked ? (byte)1 : (byte)0;
		destination[21] = open.IsDirectory ? (byte)1 : (byte)0;
	}

	/// <summary>
	/// FILE_NETWORK_OPEN_INFORMATION, which is also what CREATE and CLOSE replies carry: the four times, allocation size, end of file, attributes.
	/// </summary>
	private static void WriteNetworkOpen(SiloOpen open, Span<byte> destination)
	{
		SiloNode node = open.Node;
		destination[..56].Clear();
		BinaryPrimitives.WriteInt64LittleEndian(destination, SiloNt.ToFileTime(node.CreationTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[8..], SiloNt.ToFileTime(node.LastAccessTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[16..], SiloNt.ToFileTime(node.LastWriteTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[24..], SiloNt.ToFileTime(node.ChangeTicks));
		BinaryPrimitives.WriteInt64LittleEndian(destination[32..], AllocationSize(open));
		BinaryPrimitives.WriteInt64LittleEndian(destination[40..], DataLength(open));
		BinaryPrimitives.WriteUInt32LittleEndian(destination[48..], ReportedAttributes(node));
	}

	/// <summary>
	/// The 56 bytes of FILE_NETWORK_OPEN_INFORMATION for the CREATE and CLOSE replies.
	/// </summary>
	internal void WriteNetworkOpenInformation(SiloOpen open, Span<byte> destination)
	{
		lock (Gate)
			WriteNetworkOpen(open, destination);
	}

	private static uint WriteName(string name, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		if (buffer.Length < 4)
			return SiloNt.StatusInfoLengthMismatch;
		int nameBytes = name.Length * 2;
		BinaryPrimitives.WriteInt32LittleEndian(buffer, nameBytes);
		int copied = Math.Min(nameBytes, (buffer.Length - 4) & ~1);
		_ = Encoding.Unicode.GetBytes(name.AsSpan(0, copied / 2), buffer[4..]);
		bytesWritten = 4 + copied;
		return copied < nameBytes ? SiloNt.StatusBufferOverflow : SiloNt.StatusSuccess;
	}

	/// <summary>
	/// FILE_ALL_INFORMATION: basic (40), standard (24), internal (8), EA (4), access (4), position (8), mode (4), alignment (4), then the name.
	/// </summary>
	private static uint WriteAllInformation(SiloOpen open, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		if (buffer.Length < 100)
			return SiloNt.StatusInfoLengthMismatch;
		SiloNode node = open.Node;
		buffer[..96].Clear();
		WriteBasic(node, buffer);
		WriteStandard(open, buffer[40..]);
		BinaryPrimitives.WriteUInt64LittleEndian(buffer[64..], node.Id);
		BinaryPrimitives.WriteUInt32LittleEndian(buffer[76..], open.Access);
		BinaryPrimitives.WriteUInt32LittleEndian(buffer[88..], open.CreateOptions & 0x0000103EU);
		uint status = WriteName(string.Concat("\\", PathOf(node)), buffer[96..], out int nameWritten);
		bytesWritten = 96 + nameWritten;
		return status;
	}

	/// <summary>
	/// FILE_STREAM_INFORMATION: "::$DATA" for the file's data, then ":name:$DATA" for each named stream. Folders have none.
	/// </summary>
	private static uint WriteStreamInformation(SiloNode node, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		if (node.IsFolder)
			return SiloNt.StatusSuccess;
		List<(string Name, long Size)> streams = [("::$DATA", node.FileContent.Length)];
		if (node.Streams is not null)
		{
			foreach (SiloStreamData stream in node.Streams)
				streams.Add((string.Concat(":", stream.Name, ":$DATA"), stream.Length));
		}

		int offset = 0;
		int previous = -1;
		foreach ((string name, long size) in streams)
		{
			int start = (offset + 7) & ~7;
			int entrySize = 24 + (name.Length * 2);
			if (start + entrySize > buffer.Length)
			{
				bytesWritten = offset;
				return previous < 0 ? SiloNt.StatusBufferTooSmall : SiloNt.StatusBufferOverflow;
			}
			if (previous >= 0)
				BinaryPrimitives.WriteUInt32LittleEndian(buffer[previous..], (uint)(start - previous));
			buffer[offset..(start + entrySize)].Clear();
			BinaryPrimitives.WriteInt32LittleEndian(buffer[(start + 4)..], name.Length * 2);
			BinaryPrimitives.WriteInt64LittleEndian(buffer[(start + 8)..], size);
			BinaryPrimitives.WriteInt64LittleEndian(buffer[(start + 16)..], size == 0L ? 0L : SiloContainer.GetChunkCount(size) * PhysicalBlockSize);
			_ = Encoding.Unicode.GetBytes(name, buffer[(start + 24)..]);
			previous = start;
			offset = start + entrySize;
		}
		bytesWritten = offset;
		return SiloNt.StatusSuccess;
	}

	#endregion

	#region Directory listing

	/// <summary>
	/// QUERY_DIRECTORY. The pattern counts on the first query of a handle and when the scan restarts, as on NTFS, with the DOS wildcards
	/// (* ? &lt; &gt; ") Windows sends. Entries are sorted by name ignoring case, like NTFS, and folders other than the root list "." and ".." first.
	/// </summary>
	internal uint QueryDirectory(SiloOpen open, int informationClass, bool restartScan, bool returnSingleEntry, string pattern, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			if (!open.IsDirectory)
				return SiloNt.StatusInvalidParameter;
			if (DirectoryEntryFixedSize(informationClass) < 0)
				return SiloNt.StatusInvalidInfoClass;
			if ((open.Access & SiloNt.FileReadData) == 0U)
				return SiloNt.StatusAccessDenied;

			List<SiloListing>? listing = restartScan ? null : open.Listing;
			bool fresh = listing is null;
			if (listing is null)
			{
				listing = BuildListing(open.Node, pattern.Length == 0 ? "*" : pattern);
				open.Listing = listing;
				open.ListingIndex = 0;
			}

			if (open.ListingIndex >= listing.Count)
				return listing.Count == 0 && fresh ? SiloNt.StatusNoSuchFile : SiloNt.StatusNoMoreFiles;

			int offset = 0;
			int previous = -1;
			while (open.ListingIndex < listing.Count)
			{
				SiloListing item = listing[open.ListingIndex];
				int start = (offset + 7) & ~7;
				int entrySize = DirectoryEntryFixedSize(informationClass) + (item.Name.Length * 2);
				if (start + entrySize > buffer.Length)
				{
					if (previous < 0)
						return SiloNt.StatusInfoLengthMismatch;
					break;
				}
				if (previous >= 0)
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[previous..], (uint)(start - previous));
				buffer[offset..start].Clear();
				WriteDirectoryEntry(buffer.Slice(start, entrySize), informationClass, item);
				previous = start;
				offset = start + entrySize;
				open.ListingIndex++;
				if (returnSingleEntry)
					break;
			}
			bytesWritten = offset;
			return SiloNt.StatusSuccess;
		}
	}

	private static List<SiloListing> BuildListing(SiloNode folder, string pattern)
	{
		List<SiloListing> listing = [];
		if (folder.Parent is not null)
		{
			if (NameMatches(pattern, "."))
				listing.Add(new SiloListing(".", folder));
			if (NameMatches(pattern, ".."))
				listing.Add(new SiloListing("..", folder.Parent));
		}
		List<SiloNode> children = [.. folder.FolderChildren.Values];
		children.Sort(static (first, second) => string.Compare(first.Name, second.Name, StringComparison.OrdinalIgnoreCase));
		foreach (SiloNode child in children)
		{
			if (NameMatches(pattern, child.Name))
				listing.Add(new SiloListing(child.Name, child));
		}
		return listing;
	}

	private static bool NameMatches(string pattern, string name) =>
		string.Equals(pattern, "*", StringComparison.Ordinal) || FileSystemName.MatchesWin32Expression(pattern, name, ignoreCase: true);

	/// <summary>
	/// Size of the fixed part of each directory information class, or -1 for a class the drive doesn't answer.
	/// </summary>
	private static int DirectoryEntryFixedSize(int informationClass) => informationClass switch
	{
		SiloNt.FileDirectoryInformation => 64,
		SiloNt.FileFullDirectoryInformation => 68,
		SiloNt.FileBothDirectoryInformation => 94,
		SiloNt.FileNamesInformation => 12,
		SiloNt.FileIdBothDirectoryInformation => 104,
		SiloNt.FileIdFullDirectoryInformation => 80,
		SiloNt.FileIdExtdDirectoryInformation => 88,
		SiloNt.FileIdExtdBothDirectoryInformation => 114,
		_ => -1
	};

	/// <summary>
	/// One entry. All the classes but FileNamesInformation start with: next entry offset (4), file index (4), creation, last access, last write and
	/// change time (8 each), end of file (8), allocation size (8), attributes (4), name length (4). The rest differs per class ([MS-FSCC] 2.4).
	/// </summary>
	private static void WriteDirectoryEntry(Span<byte> entry, int informationClass, SiloListing item)
	{
		entry.Clear();
		SiloNode node = item.Node;
		int nameBytes = item.Name.Length * 2;
		if (informationClass == SiloNt.FileNamesInformation)
		{
			BinaryPrimitives.WriteInt32LittleEndian(entry[8..], nameBytes);
			_ = Encoding.Unicode.GetBytes(item.Name, entry[12..]);
			return;
		}

		BinaryPrimitives.WriteInt64LittleEndian(entry[8..], SiloNt.ToFileTime(node.CreationTicks));
		BinaryPrimitives.WriteInt64LittleEndian(entry[16..], SiloNt.ToFileTime(node.LastAccessTicks));
		BinaryPrimitives.WriteInt64LittleEndian(entry[24..], SiloNt.ToFileTime(node.LastWriteTicks));
		BinaryPrimitives.WriteInt64LittleEndian(entry[32..], SiloNt.ToFileTime(node.ChangeTicks));
		BinaryPrimitives.WriteInt64LittleEndian(entry[40..], node.Content?.Length ?? 0L);
		BinaryPrimitives.WriteInt64LittleEndian(entry[48..], AllocationSize(node));
		BinaryPrimitives.WriteUInt32LittleEndian(entry[56..], ReportedAttributes(node));
		BinaryPrimitives.WriteInt32LittleEndian(entry[60..], nameBytes);
		int nameOffset;
		switch (informationClass)
		{
			case SiloNt.FileDirectoryInformation:
				nameOffset = 64;
				break;
			case SiloNt.FileFullDirectoryInformation:
				nameOffset = 68;
				break;
			case SiloNt.FileBothDirectoryInformation:
				nameOffset = 94;
				break;
			case SiloNt.FileIdBothDirectoryInformation:
				BinaryPrimitives.WriteUInt64LittleEndian(entry[96..], node.Id);
				nameOffset = 104;
				break;
			case SiloNt.FileIdFullDirectoryInformation:
				BinaryPrimitives.WriteUInt64LittleEndian(entry[72..], node.Id);
				nameOffset = 80;
				break;
			case SiloNt.FileIdExtdDirectoryInformation:
				BinaryPrimitives.WriteUInt64LittleEndian(entry[72..], node.Id);
				nameOffset = 88;
				break;
			default:
				BinaryPrimitives.WriteUInt64LittleEndian(entry[72..], node.Id);
				nameOffset = 114;
				break;
		}
		_ = Encoding.Unicode.GetBytes(item.Name, entry[nameOffset..]);
	}

	#endregion

	#region Volume information, security and object IDs

	/// <summary>
	/// The volume information apps see for the drive. The file system name is NTFS, as Windows file servers report for NTFS shares, because some
	/// apps only offer features on NTFS; the attributes only claim what the drive really does (case-preserving Unicode names, named streams, object IDs).
	/// Sizes are in 64 KB units, one per silo block, and the free space keeps the room the next catalog needs.
	/// </summary>
	internal uint QueryVolumeInformation(int informationClass, Span<byte> buffer, out int bytesWritten)
	{
		bytesWritten = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			long available = Math.Max(0L, (long)totalBlocks - liveBlockCount - committedCatalogBlockCount - ReserveBlocks());
			int size;
			switch (informationClass)
			{
				case SiloNt.FileFsVolumeInformation:
					{
						if (buffer.Length < 18)
							return SiloNt.StatusInfoLengthMismatch;
						buffer[..18].Clear();
						BinaryPrimitives.WriteInt64LittleEndian(buffer, SiloNt.ToFileTime(VolumeCreationTicks));
						BinaryPrimitives.WriteUInt32LittleEndian(buffer[8..], VolumeSerialNumber);
						BinaryPrimitives.WriteInt32LittleEndian(buffer[12..], Label.Length * 2);
						buffer[16] = 1;
						int copied = Math.Min(Label.Length * 2, (buffer.Length - 18) & ~1);
						_ = Encoding.Unicode.GetBytes(Label.AsSpan(0, copied / 2), buffer[18..]);
						bytesWritten = 18 + copied;
						return copied < Label.Length * 2 ? SiloNt.StatusBufferOverflow : SiloNt.StatusSuccess;
					}
				case SiloNt.FileFsSizeInformation:
					size = 24;
					if (buffer.Length < size)
						return SiloNt.StatusInfoLengthMismatch;
					BinaryPrimitives.WriteInt64LittleEndian(buffer, totalBlocks);
					BinaryPrimitives.WriteInt64LittleEndian(buffer[8..], available);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[16..], SectorsPerBlock);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[20..], 512U);
					break;
				case SiloNt.FileFsDeviceInformation:
					size = 8;
					if (buffer.Length < size)
						return SiloNt.StatusInfoLengthMismatch;

					// FILE_DEVICE_DISK and FILE_DEVICE_IS_MOUNTED, what a Windows file server reports for a disk share.
					BinaryPrimitives.WriteUInt32LittleEndian(buffer, 0x00000007U);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[4..], 0x00000020U);
					break;
				case SiloNt.FileFsAttributeInformation:
					{
						const string FileSystemName = "NTFS";

						// FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK | FILE_SUPPORTS_OBJECT_IDS | FILE_NAMED_STREAMS
						const uint Attributes = 0x00000001U | 0x00000002U | 0x00000004U | 0x00010000U | 0x00040000U;
						size = 12 + (FileSystemName.Length * 2);
						if (buffer.Length < 12)
							return SiloNt.StatusInfoLengthMismatch;
						BinaryPrimitives.WriteUInt32LittleEndian(buffer, Attributes);
						BinaryPrimitives.WriteInt32LittleEndian(buffer[4..], 255);
						BinaryPrimitives.WriteInt32LittleEndian(buffer[8..], FileSystemName.Length * 2);
						int copied = Math.Min(FileSystemName.Length * 2, (buffer.Length - 12) & ~1);
						_ = Encoding.Unicode.GetBytes(FileSystemName.AsSpan(0, copied / 2), buffer[12..]);
						bytesWritten = 12 + copied;
						return bytesWritten < size ? SiloNt.StatusBufferOverflow : SiloNt.StatusSuccess;
					}
				case SiloNt.FileFsFullSizeInformation:
					size = 32;
					if (buffer.Length < size)
						return SiloNt.StatusInfoLengthMismatch;
					BinaryPrimitives.WriteInt64LittleEndian(buffer, totalBlocks);
					BinaryPrimitives.WriteInt64LittleEndian(buffer[8..], available);
					BinaryPrimitives.WriteInt64LittleEndian(buffer[16..], available);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[24..], SectorsPerBlock);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[28..], 512U);
					break;
				case SiloNt.FileFsObjectIdInformation:
					size = 64;
					if (buffer.Length < size)
						return SiloNt.StatusInfoLengthMismatch;
					buffer[..size].Clear();
					_ = VolumeId.TryWriteBytes(buffer);
					break;
				case SiloNt.FileFsSectorSizeInformation:
					size = 28;
					if (buffer.Length < size)
						return SiloNt.StatusInfoLengthMismatch;
					buffer[..size].Clear();
					BinaryPrimitives.WriteUInt32LittleEndian(buffer, 512U);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[4..], 4096U);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[8..], 4096U);
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[12..], 4096U);

					// SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE
					BinaryPrimitives.WriteUInt32LittleEndian(buffer[16..], 0x3U);
					break;
				default:
					return SiloNt.StatusInvalidInfoClass;
			}
			bytesWritten = size;
			return SiloNt.StatusSuccess;
		}
	}

	/// <summary>
	/// The security descriptor of a file or folder. The drive has no permissions of its own (the silo is the boundary), so every item shows the user
	/// who mounted it, SYSTEM and Administrators with full control, like a folder in the user's profile. Without an answer here, Windows' loader and
	/// SmartScreen got ACCESS_DENIED when they asked for a program's security descriptor during tests on Windows 11 26H2 build 26300.10253.
	/// </summary>
	internal uint QuerySecurity(SiloOpen open, uint securityInformation, Span<byte> buffer, out int bytesNeeded)
	{
		bytesNeeded = 0;
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			uint parts = securityInformation & 0x7U;
			byte[] descriptor = parts == 0x7U ? (open.Node.IsFolder ? folderSecurityDescriptor : fileSecurityDescriptor) : BuildSecurityDescriptor(open.Node.IsFolder, parts);
			bytesNeeded = descriptor.Length;
			if (buffer.Length < descriptor.Length)
				return SiloNt.StatusBufferTooSmall;
			descriptor.CopyTo(buffer);
			return SiloNt.StatusSuccess;
		}
	}

	/// <summary>
	/// A self-relative security descriptor with the requested parts (1 owner, 2 group, 4 DACL). Folder ACEs are inherited by what is inside them.
	/// </summary>
	private byte[] BuildSecurityDescriptor(bool folder, uint parts)
	{
		byte[] ownerSid = new byte[owner.BinaryLength];
		owner.GetBinaryForm(ownerSid, 0);
		SecurityIdentifier system = new(WellKnownSidType.LocalSystemSid, null);
		SecurityIdentifier administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
		byte[] systemSid = new byte[system.BinaryLength];
		system.GetBinaryForm(systemSid, 0);
		byte[] administratorsSid = new byte[administrators.BinaryLength];
		administrators.GetBinaryForm(administratorsSid, 0);
		byte[][] aceSids = [ownerSid, systemSid, administratorsSid];

		bool includeOwner = (parts & 0x1U) != 0U;
		bool includeGroup = (parts & 0x2U) != 0U;
		bool includeDacl = (parts & 0x4U) != 0U;
		int daclSize = 8;
		foreach (byte[] sid in aceSids)
			daclSize += 8 + sid.Length;
		int size = 20 + (includeOwner ? ownerSid.Length : 0) + (includeGroup ? ownerSid.Length : 0) + (includeDacl ? daclSize : 0);
		byte[] descriptor = new byte[size];
		Span<byte> span = descriptor;
		span[0] = 1;

		// SE_SELF_RELATIVE, and SE_DACL_PRESENT when the DACL is included.
		BinaryPrimitives.WriteUInt16LittleEndian(span[2..], (ushort)(includeDacl ? 0x8004 : 0x8000));
		int offset = 20;
		if (includeOwner)
		{
			BinaryPrimitives.WriteInt32LittleEndian(span[4..], offset);
			ownerSid.CopyTo(span[offset..]);
			offset += ownerSid.Length;
		}
		if (includeGroup)
		{
			BinaryPrimitives.WriteInt32LittleEndian(span[8..], offset);
			ownerSid.CopyTo(span[offset..]);
			offset += ownerSid.Length;
		}
		if (includeDacl)
		{
			BinaryPrimitives.WriteInt32LittleEndian(span[16..], offset);
			span[offset] = 2;
			BinaryPrimitives.WriteUInt16LittleEndian(span[(offset + 2)..], (ushort)daclSize);
			BinaryPrimitives.WriteUInt16LittleEndian(span[(offset + 4)..], (ushort)aceSids.Length);
			int aceOffset = offset + 8;
			foreach (byte[] sid in aceSids)
			{
				// ACCESS_ALLOWED_ACE with FILE_ALL_ACCESS; OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE on folders.
				span[aceOffset] = 0;
				span[aceOffset + 1] = folder ? (byte)0x03 : (byte)0;
				BinaryPrimitives.WriteUInt16LittleEndian(span[(aceOffset + 2)..], (ushort)(8 + sid.Length));
				BinaryPrimitives.WriteUInt32LittleEndian(span[(aceOffset + 4)..], SiloNt.FileAllAccess);
				sid.CopyTo(span[(aceOffset + 8)..]);
				aceOffset += 8 + sid.Length;
			}
		}
		return descriptor;
	}

	/// <summary>
	/// FILE_OBJECTID_BUFFER for FSCTL_GET_OBJECT_ID and FSCTL_CREATE_OR_GET_OBJECT_ID, made without storing anything: the object ID is the file ID
	/// followed by the first 8 bytes of the volume ID, the birth volume ID is the volume ID, the birth object ID repeats the object ID, and the domain
	/// ID is zero. Explorer asks for it to track files for shortcuts and Recent items.
	/// </summary>
	internal uint GetObjectId(SiloOpen open, Span<byte> buffer)
	{
		lock (Gate)
		{
			if (IsClosed)
				return SiloNt.StatusNetworkNameDeleted;
			if (open.IsClosed)
				return SiloNt.StatusFileClosed;
			if (buffer.Length < 64)
				return SiloNt.StatusBufferTooSmall;
			buffer[..64].Clear();
			Span<byte> volume = stackalloc byte[16];
			_ = VolumeId.TryWriteBytes(volume);
			BinaryPrimitives.WriteUInt64LittleEndian(buffer, open.Node.Id);
			volume[..8].CopyTo(buffer[8..]);
			volume.CopyTo(buffer[16..]);
			buffer[..16].CopyTo(buffer[32..]);
			return SiloNt.StatusSuccess;
		}
	}

	#endregion
}

/// <summary>
/// A folder or file of the drive.
/// </summary>
internal sealed class SiloNode
{
	internal SiloNode(ulong id, string name, bool isFolder)
	{
		Id = id;
		Name = name;
		IsFolder = isFolder;
		if (isFolder)
			Children = new(StringComparer.OrdinalIgnoreCase);
	}

	internal ulong Id { get; set; }

	internal string Name { get; set; }

	internal SiloNode? Parent { get; set; }

	internal bool IsFolder { get; }

	/// <summary>
	/// The entries of a folder, by name ignoring case like NTFS; null for a file.
	/// </summary>
	internal Dictionary<string, SiloNode>? Children { get; }

	internal uint Attributes { get; set; }

	internal long CreationTicks { get; set; }

	internal long LastAccessTicks { get; set; }

	internal long LastWriteTicks { get; set; }

	internal long ChangeTicks { get; set; }

	/// <summary>
	/// The data of a file; null for a folder.
	/// </summary>
	internal SiloContent? Content { get; set; }

	/// <summary>
	/// The entries of a node the drive already knows is a folder: the root, a parent found by walking a path, or a node checked with IsFolder.
	/// A file here is a bug in the drive, not bad input from Windows, so it throws with the name instead of hiding a null behind "!".
	/// </summary>
	internal Dictionary<string, SiloNode> FolderChildren => Children ?? throw new InvalidOperationException(string.Concat("\"", Name, "\" is a file, not a folder."));

	/// <summary>
	/// The data of a node the drive already knows is a file, under the same rule as FolderChildren.
	/// </summary>
	internal SiloContent FileContent => Content ?? throw new InvalidOperationException(string.Concat("\"", Name, "\" is a folder, not a file."));

	internal List<SiloStreamData>? Streams { get; set; }

	internal List<SiloOpen> Opens { get; } = [];

	/// <summary>
	/// The file goes when its last handle closes. New opens fail with STATUS_DELETE_PENDING until then.
	/// </summary>
	internal bool DeletePending { get; set; }

	/// <summary>
	/// Deleted the POSIX way: no longer in its folder, but still open.
	/// </summary>
	internal bool Unlinked { get; set; }

	/// <summary>
	/// The byte-range locks on the file's data and on its named streams. Each lock covers only the stream its owner handle is on.
	/// </summary>
	internal List<SiloRangeLock>? Locks { get; set; }
}

/// <summary>
/// The blocks of a file. Block i holds bytes [i * 65,508, (i + 1) * 65,508). A block with no location is a hole and reads as zeros.
/// </summary>
internal sealed class SiloContent(byte[] contentId, long legacyChunkCount)
{
	private SiloBlockRef[] blocks = [];

	/// <summary>
	/// The random 16-byte ID the file's keys are derived from. It stays the same for the file's whole life on the drive.
	/// </summary>
	internal ReadOnlyMemory<byte> ContentId => contentId;

	/// <summary>
	/// The chunk count the file's format 1 blocks are bound to, 0 for a file created by the drive.
	/// </summary>
	internal long LegacyChunkCount => legacyChunkCount;

	internal long Length { get; private set; }

	internal int BlockCount { get; private set; }

	/// <summary>
	/// Where each block is stored. The volume reads and changes entries in place, often
	/// through a ref, but only Grow can swap the array for a larger one. It can be longer than BlockCount.
	/// </summary>
	internal Span<SiloBlockRef> Blocks => blocks;

	internal void Grow(long newLength)
	{
		int blockCount = (int)SiloContainer.GetChunkCount(newLength);
		if (blockCount > blocks.Length)
		{
			SiloBlockRef[] larger = new SiloBlockRef[Math.Max(blockCount, Math.Min(blocks.Length * 2, int.MaxValue / 32))];
			blocks.AsSpan().CopyTo(larger);
			blocks = larger;
		}
		BlockCount = blockCount;
		Length = newLength;
	}

	internal void Shrink(long newLength, int blockCount)
	{
		BlockCount = blockCount;
		Length = newLength;
	}
}

/// <summary>
/// Where one block of a file is stored (Location = physical block + 1, 0 for a hole) and the stamp it was sealed with (session 0 for a format 1 block).
/// </summary>
internal struct SiloBlockRef
{
	internal uint Location;
	internal ulong Session;
	internal ulong Sequence;
}

/// <summary>
/// A named stream of a file on the drive. Pinned plaintext, cleared when it shrinks, grows or goes away.
/// </summary>
internal sealed class SiloStreamData
{
	private byte[] data;

	internal SiloStreamData(string name, ReadOnlySpan<byte> content)
	{
		Name = name;
		data = SecureVaultCryptography.CreatePinnedByteArray(Math.Max(content.Length, 64));
		content.CopyTo(data);
		data.AsSpan(content.Length).Clear();
		Length = content.Length;
	}

	internal string Name { get; }

	internal int Length { get; private set; }

	internal bool DeletePending { get; set; }

	internal ReadOnlySpan<byte> Content => data.AsSpan(0, Length);

	internal void Write(int offset, ReadOnlySpan<byte> source)
	{
		int end = offset + source.Length;
		EnsureCapacity(end);
		source.CopyTo(data.AsSpan(offset));
		if (end > Length)
			Length = end;
	}

	internal void SetLength(int newLength)
	{
		EnsureCapacity(newLength);
		if (newLength < Length)
			data.AsSpan(newLength, Length - newLength).Clear();
		Length = newLength;
	}

	internal void Clear()
	{
		CryptographicOperations.ZeroMemory(data);
		Length = 0;
	}

	private void EnsureCapacity(int capacity)
	{
		if (capacity <= data.Length)
			return;
		byte[] larger = SecureVaultCryptography.CreatePinnedByteArray(Math.Max(capacity, data.Length * 2));
		data.CopyTo(larger, 0);
		larger.AsSpan(data.Length).Clear();
		CryptographicOperations.ZeroMemory(data);
		data = larger;
	}
}

/// <summary>
/// A handle to a file, folder or named stream of the drive.
/// </summary>
internal sealed class SiloOpen(SiloNode node, string streamName, uint access, uint shareAccess, uint createOptions)
{
	internal SiloNode Node => node;

	/// <summary>
	/// "" for the file's data.
	/// </summary>
	internal string StreamName => streamName;

	internal uint Access => access;

	internal uint ShareAccess => shareAccess;

	internal uint CreateOptions => createOptions;

	internal bool IsDirectory => node.IsFolder && streamName.Length == 0;

	internal bool DeleteOnClose { get; set; }

	internal bool IsClosed { get; set; }

	internal bool Modified { get; set; }

	internal bool KeepLastWriteTime { get; set; }

	internal bool KeepLastAccessTime { get; set; }

	internal bool KeepChangeTime { get; set; }

	internal List<SiloListing>? Listing { get; set; }

	internal int ListingIndex { get; set; }
}

internal readonly record struct SiloListing(string Name, SiloNode Node);

internal readonly record struct SiloRangeLock(SiloOpen Owner, ulong Offset, ulong Length, bool Exclusive);

internal readonly record struct SiloCacheKey(SiloContent Content, int Block);

internal readonly record struct SiloCipherKey(bool FormatTwo, Guid ContentId);

/// <summary>
/// A plaintext block in the volume's cache. Dirty when it holds changes that aren't sealed yet.
/// </summary>
internal sealed class SiloCachedBlock
{
	internal SiloCachedBlock(SiloContent content, int block, Memory<byte> data)
	{
		Content = content;
		Block = block;
		Data = data;
		Node = new LinkedListNode<SiloCachedBlock>(this);
	}

	internal SiloContent Content { get; }

	internal int Block { get; }

	/// <summary>
	/// The block's plaintext: a pinned buffer that goes back to the volume's spare buffers, cleared, when the block leaves the cache.
	/// The spare buffers hold the same Memory, so the buffer is still reused without a copy.
	/// </summary>
	internal Memory<byte> Data { get; }

	internal bool Dirty { get; set; }

	internal LinkedListNode<SiloCachedBlock> Node { get; }
}

/// <summary>
/// The silo has no free block left for a write.
/// </summary>
internal sealed class SiloVolumeFullException : IOException
{
	public SiloVolumeFullException() : base("The silo is full.")
	{
	}

	public SiloVolumeFullException(string message) : base(message)
	{
	}

	public SiloVolumeFullException(string message, Exception innerException) : base(message, innerException)
	{
	}
}

#endregion

#region Self-test

/// <summary>
/// Tests the drive's storage engine against a model of what every file must contain, without the SMB server or the UI.
/// It runs from Settings in the silos view (Run silo drive self-test). It creates its temporary silos in %TEMP% and deletes them afterwards, so
/// the user's silos are never used, and writes its report to SiloDriveSelfTest.txt on the desktop.
/// Every run starts from a new random seed, so repeated runs take different random steps and together cover more than one fixed seed would. The
/// report names the seed, and a SelfTestRun started with that seed takes the same steps again, so a failed run can be reproduced.
///
/// What it covers: the NT semantics apps rely on (sharing modes, delete on close, POSIX delete, renames, read-only files, byte-range locks, holes,
/// truncation, named streams, directory listings), then a long random run of creates, writes, reads, truncations, renames, deletes and stream changes
/// with commits, clean remounts and simulated crashes (the volume is dropped without committing and the silo is reopened from the disk), checking
/// everything against the model after each of them. At the end the app's existing code paths read the result (thumbnails, the viewer's stream,
/// extraction and shrinking the silo), a silo that is only read through a drive is checked to stay in format 1, and a full silo must refuse writes
/// cleanly.
/// </summary>
internal static class SiloDriveSelfTest
{
	/// <summary>
	/// The result of a run: whether every check passed, what stopped it when one didn't, and where the report is.
	/// </summary>
	internal readonly record struct Outcome(bool Passed, string? Failure, string ReportPath);

	/// <summary>
	/// Runs every check and writes the report. Most of the run is synchronous file and cryptography work, so the silos view starts it on a
	/// thread-pool thread. While it runs, that view's other operations wait, locking a silo included, so it can be cancelled: it stops before
	/// its next step, deletes its temporary silos as it does after a failed check, and writes no report.
	/// </summary>
	internal static async Task<Outcome> RunAsync(CancellationToken cancellationToken)
	{
		string reportPath = Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "SiloDriveSelfTest.txt");
		ulong seed = BinaryPrimitives.ReadUInt64LittleEndian(RandomNumberGenerator.GetBytes(8));
		StringBuilder report = new();
		_ = report.AppendLine("Silo drive storage self-test");
		_ = report.AppendLine(CultureInfo.InvariantCulture, $"Seed {seed}: every random step of the run follows from it, so the same seed repeats them.");
		_ = report.AppendLine();
		long started = Stopwatch.GetTimestamp();
		bool passed = false;
		string? failure = null;
		try
		{
			passed = await new SelfTestRun(seed, report, cancellationToken).RunAsync();
		}
		catch (Exception ex) when (ex is not OperationCanceledException)
		{
			failure = ex.Message;
			_ = report.AppendLine().AppendLine("FAIL: " + ex);
		}
		_ = report.AppendLine();
		_ = report.AppendLine(passed ? "PASS: every check passed." : "FAIL: a check failed; the line above it says which.");
		_ = report.AppendLine(CultureInfo.InvariantCulture, $"Time: {Stopwatch.GetElapsedTime(started).TotalSeconds:F1} s");
		await File.WriteAllTextAsync(reportPath, report.ToString(), cancellationToken);
		return new Outcome(passed, failure, reportPath);
	}

	private sealed class ModelFile
	{
		internal byte[] Data = [];
		internal readonly Dictionary<string, byte[]> Streams = new(StringComparer.OrdinalIgnoreCase);

		internal ModelFile Clone()
		{
			ModelFile copy = new() { Data = (byte[])Data.Clone() };
			foreach (KeyValuePair<string, byte[]> stream in Streams)
				copy.Streams[stream.Key] = (byte[])stream.Value.Clone();
			return copy;
		}
	}

	/// <summary>
	/// splitmix64: a small deterministic generator, so a failing run can be repeated with its seed.
	/// </summary>
	private sealed class TestRandom(ulong seed)
	{
		private ulong state = seed;

		/// <remarks>
		/// Splitmix64 is defined with 64-bit wraparound.
		/// </remarks>
		internal ulong Next()
		{
			unchecked
			{
				state += 0x9E3779B97F4A7C15UL;
				ulong value = state;
				value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9UL;
				value = (value ^ (value >> 27)) * 0x94D049BB133111EBUL;
				return value ^ (value >> 31);
			}
		}

		internal int Below(int limit) => limit <= 1 ? 0 : (int)(Next() % (ulong)limit);

		internal void Fill(Span<byte> buffer)
		{
			int index = 0;
			while (index < buffer.Length)
			{
				ulong value = Next();
				for (int shift = 0; shift < 64 && index < buffer.Length; shift += 8)
					buffer[index++] = unchecked((byte)(value >> shift));
			}
		}
	}

	private sealed class SelfTestRun(ulong seed, StringBuilder report, CancellationToken cancellationToken)
	{
		private const uint AllShare = SiloNt.ShareRead | SiloNt.ShareWrite | SiloNt.ShareDelete;
		private const uint ReadWrite = SiloNt.FileReadData | SiloNt.FileWriteData | SiloNt.FileReadAttributes | SiloNt.FileWriteAttributes | SiloNt.Synchronize;
		private const uint ReadWriteDelete = ReadWrite | SiloNt.Delete;
		private const uint ListFolder = SiloNt.FileReadData | SiloNt.FileReadAttributes | SiloNt.Synchronize;
		private const int MaxFiles = 40;
		private const int MaxFileLength = 700_000;

		private readonly TestRandom random = new(seed);
		private readonly List<string> createdSilos = [];
		private Dictionary<string, ModelFile> files = new(StringComparer.OrdinalIgnoreCase);
		private HashSet<string> folders = new(StringComparer.OrdinalIgnoreCase);
		private Dictionary<string, ModelFile> committedFiles = new(StringComparer.OrdinalIgnoreCase);
		private HashSet<string> committedFolders = new(StringComparer.OrdinalIgnoreCase);
		private bool committedKnown;
		private int lastCommitCount;
		private int nameCounter;
		private SiloContainer? container;
		private SiloVolume? volume;
		private string siloPath = string.Empty;
		private string scratch = string.Empty;

		private SiloVolume Volume => volume ?? throw new InvalidOperationException("No volume is mounted.");

		private SiloContainer Container => container ?? throw new InvalidOperationException("No silo is open.");

		private SecurityIdentifier Owner { get => field ?? throw new InvalidOperationException("The self-test hasn't started."); set; }

		internal async Task<bool> RunAsync()
		{
			scratch = Path.Join(Path.GetTempPath(), string.Concat("SiloDriveSelfTest-", Guid.CreateVersion7().ToString("N")));
			_ = Directory.CreateDirectory(scratch);
			using WindowsIdentity identity = WindowsIdentity.GetCurrent();
			Owner = identity.User ?? throw new InvalidOperationException("The current user has no SID.");
			byte[] password = SecureVaultCryptography.CreatePinnedByteArray(32);
			RandomNumberGenerator.Fill(password);
			try
			{
				siloPath = NewSiloPath();
				container = await SiloContainer.CreateAsync(siloPath, 128L * 1024L * 1024L, password, CancellationToken.None);
				await AddFormatOneFilesAsync();
				Mount();
				Step("format 1 files read through the volume", VerifyAll);

				CheckSemantics();
				RandomRun(1500);
				Step("folder renames respect the catalog path limit for every descendant", CheckFolderRenamePathLimit);
				Step("final check through the volume", VerifyAll);

				Exception? unmountError = Container.UnmountDriveVolume();
				volume = null;
				Check(unmountError is null, "unmounting committed everything: " + unmountError?.Message);
				committedFiles = CloneFiles(files);
				committedFolders = new(folders, StringComparer.OrdinalIgnoreCase);

				await StepAsync("the app's thumbnail and viewer paths read every file", VerifyThroughContainerAsync);
				await StepAsync("the app's extraction writes every file out intact", VerifyExtractionAsync);
				await StepAsync("shrinking the silo moves format 2 blocks and keeps every file", () => VerifyShrinkAsync(password));
				await StepAsync("a silo only read through a drive stays in format 1, and becomes format 2 once written", () => VerifyFormatUpgradeAsync(password));
				await StepAsync("a full silo refuses writes with STATUS_DISK_FULL and keeps what was written", () => VerifyFullSiloAsync(password));
				return true;
			}
			finally
			{
				volume = null;
				container?.Dispose();
				container = null;
				CryptographicOperations.ZeroMemory(password);
				foreach (string path in createdSilos)
				{
					try
					{
						File.Delete(path);
					}
					catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
					{
						_ = report.AppendLine("Couldn't delete " + path + ": " + ex.Message);
					}
				}
				try
				{
					Directory.Delete(scratch, recursive: true);
				}
				catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
				{
					_ = report.AppendLine("Couldn't delete " + scratch + ": " + ex.Message);
				}
			}
		}

		private string NewSiloPath()
		{
			string path = Path.Join(scratch, string.Concat("silo-", createdSilos.Count.ToString(CultureInfo.InvariantCulture), SiloContainer.FileExtension));
			createdSilos.Add(path);
			return path;
		}

		#region Helpers

		private static void Check([DoesNotReturnIf(false)] bool condition, string message)
		{
			if (!condition)
				throw new InvalidOperationException(message);
		}

		private static string Hex(uint status) => string.Concat("0x", status.ToString("X8", CultureInfo.InvariantCulture));

		private void Step(string name, Action action)
		{
			cancellationToken.ThrowIfCancellationRequested();
			action();
			_ = report.AppendLine("PASS " + name);
		}

		private async Task StepAsync(string name, Func<Task> action)
		{
			cancellationToken.ThrowIfCancellationRequested();
			await action();
			_ = report.AppendLine("PASS " + name);
		}

		private void Mount()
		{
			volume = Container.MountDriveVolume(Owner, "Self-test", commitAutomatically: false);
			lastCommitCount = 0;
		}

		private uint TryOpen(string path, uint access, uint disposition, uint options, uint share, out SiloOpen? open) =>
			Volume.Create(path, access, share, disposition, options, 0U, out open, out _);

		private SiloOpen Open(string path, uint access, uint disposition, uint options = 0U, uint share = AllShare)
		{
			uint status = TryOpen(path, access, disposition, options, share, out SiloOpen? open);
			Check(status == SiloNt.StatusSuccess && open is not null, string.Concat("open \"", path, "\" (disposition ", disposition.ToString(CultureInfo.InvariantCulture), ") -> ", Hex(status)));
			return open;
		}

		private void Close(SiloOpen open) => Check(Volume.Close(open) == SiloNt.StatusSuccess, "close");

		private static void Expect(uint status, uint expected, string what) =>
			Check(status == expected, string.Concat(what, ": expected ", Hex(expected), ", got ", Hex(status)));

		private void WriteAt(SiloOpen open, long offset, ReadOnlySpan<byte> data)
		{
			// Pieces of up to 1 MB, as Windows' SMB client sends them, in random sizes so both the whole-block path and the cache are used.
			int done = 0;
			while (done < data.Length)
			{
				int piece = Math.Min(data.Length - done, random.Below(4) switch { 0 => 4096, 1 => 65508, 2 => 100_000, _ => 1 << 20 });
				Expect(Volume.Write(open, offset + done, data.Slice(done, piece), writeThrough: false, out int written), SiloNt.StatusSuccess, "write");
				Check(written == piece, "the write was short");
				done += piece;
			}
		}

		private byte[] ReadAll(SiloOpen open, long length)
		{
			byte[] data = new byte[length];
			int done = 0;
			while (done < data.Length)
			{
				int piece = Math.Min(data.Length - done, random.Below(3) switch { 0 => 3000, 1 => 65508 * 2, _ => 1 << 20 });
				Expect(Volume.Read(open, done, data.AsSpan(done, piece), out int read), SiloNt.StatusSuccess, "read");
				Check(read == piece, "the read was short");
				done += piece;
			}
			if (length > 0)
				Expect(Volume.Read(open, length, new byte[16], out _), SiloNt.StatusEndOfFile, "read past the end");
			return data;
		}

		private long EndOfFile(SiloOpen open)
		{
			Span<byte> standard = stackalloc byte[24];
			Expect(Volume.QueryInformation(open, SiloNt.FileStandardInformation, standard, out _), SiloNt.StatusSuccess, "query standard information");
			return BinaryPrimitives.ReadInt64LittleEndian(standard[8..]);
		}

		private uint Attributes(SiloOpen open)
		{
			Span<byte> basic = stackalloc byte[40];
			Expect(Volume.QueryInformation(open, SiloNt.FileBasicInformation, basic, out _), SiloNt.StatusSuccess, "query basic information");
			return BinaryPrimitives.ReadUInt32LittleEndian(basic[32..]);
		}

		private void SetAttributes(SiloOpen open, uint attributes)
		{
			byte[] basic = new byte[40];
			BinaryPrimitives.WriteUInt32LittleEndian(basic.AsSpan(32), attributes);
			Expect(Volume.SetInformation(open, SiloNt.FileBasicInformation, basic), SiloNt.StatusSuccess, "set attributes");
		}

		private uint SetLength(SiloOpen open, long length)
		{
			byte[] data = new byte[8];
			BinaryPrimitives.WriteInt64LittleEndian(data, length);
			return Volume.SetInformation(open, SiloNt.FileEndOfFileInformation, data);
		}

		private uint Delete(SiloOpen open, bool posix)
		{
			if (!posix)
				return Volume.SetInformation(open, SiloNt.FileDispositionInformation, [1]);
			byte[] flags = new byte[4];
			BinaryPrimitives.WriteUInt32LittleEndian(flags, SiloNt.DispositionFlagDelete | SiloNt.DispositionFlagPosixSemantics);
			return Volume.SetInformation(open, SiloNt.FileDispositionInformationEx, flags);
		}

		private uint Rename(SiloOpen open, string target, bool replace)
		{
			byte[] data = new byte[20 + (target.Length * 2)];
			data[0] = replace ? (byte)1 : (byte)0;
			BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(16), target.Length * 2);
			_ = Encoding.Unicode.GetBytes(target, data.AsSpan(20));
			return Volume.SetInformation(open, SiloNt.FileRenameInformation, data);
		}

		private HashSet<string> ListNames(string path, string pattern = "*")
		{
			SiloOpen folder = Open(path, ListFolder, SiloNt.DispositionOpen, SiloNt.OptionDirectoryFile);
			HashSet<string> names = new(StringComparer.Ordinal);
			byte[] buffer = new byte[65536];
			bool restart = true;
			while (true)
			{
				uint status = Volume.QueryDirectory(folder, SiloNt.FileIdBothDirectoryInformation, restart, returnSingleEntry: false, pattern, buffer, out int written);
				restart = false;
				if (status is SiloNt.StatusNoMoreFiles or SiloNt.StatusNoSuchFile)
					break;
				Expect(status, SiloNt.StatusSuccess, "list " + path);
				int offset = 0;
				while (offset < written)
				{
					int next = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset));
					int nameLength = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(offset + 60));
					Check(names.Add(Encoding.Unicode.GetString(buffer, offset + 104, nameLength)), "a name was listed twice in " + path);
					if (next == 0)
						break;
					offset += next;
				}
			}
			Close(folder);
			return names;
		}

		private string NewName(bool folder)
		{
			int number = ++nameCounter;
			string text = number.ToString(CultureInfo.InvariantCulture);
			return random.Below(5) switch
			{
				0 => string.Concat(folder ? "Folder " : "Document ", text, folder ? string.Empty : ".docx"),
				1 => string.Concat(folder ? "\u00e9t\u00e9-" : "r\u00e9sum\u00e9-", text, folder ? string.Empty : ".txt"),
				_ => string.Concat(folder ? "d" : "f", text, folder ? string.Empty : ".bin")
			};
		}

		private string RandomFolder()
		{
			int index = random.Below(folders.Count + 1);
			if (index == folders.Count)
				return string.Empty;
			foreach (string folder in folders)
			{
				if (index-- == 0)
					return folder;
			}
			return string.Empty;
		}

		private string? RandomFile()
		{
			if (files.Count == 0)
				return null;
			int index = random.Below(files.Count);
			foreach (string path in files.Keys)
			{
				if (index-- == 0)
					return path;
			}
			return null;
		}

		private static Dictionary<string, ModelFile> CloneFiles(Dictionary<string, ModelFile> source)
		{
			Dictionary<string, ModelFile> copy = new(StringComparer.OrdinalIgnoreCase);
			foreach (KeyValuePair<string, ModelFile> pair in source)
				copy[pair.Key] = pair.Value.Clone();
			return copy;
		}

		private byte[] RandomBytes(int length)
		{
			byte[] data = new byte[length];
			random.Fill(data);
			return data;
		}

		#endregion

		#region Checks

		private void VerifyAll()
		{
			foreach (KeyValuePair<string, ModelFile> pair in files)
			{
				SiloOpen open = Open(pair.Key, ReadWrite, SiloNt.DispositionOpen, SiloNt.OptionNonDirectoryFile);
				Check(EndOfFile(open) == pair.Value.Data.Length, "size of \"" + pair.Key + "\"");
				Check(ReadAll(open, pair.Value.Data.Length).AsSpan().SequenceEqual(pair.Value.Data), "content of \"" + pair.Key + "\"");
				Close(open);
				foreach (KeyValuePair<string, byte[]> stream in pair.Value.Streams)
				{
					SiloOpen streamOpen = Open(string.Concat(pair.Key, ":", stream.Key), ReadWrite, SiloNt.DispositionOpen);
					Check(ReadAll(streamOpen, stream.Value.Length).AsSpan().SequenceEqual(stream.Value), "stream " + stream.Key + " of \"" + pair.Key + "\"");
					Close(streamOpen);
				}
			}

			List<string> allFolders = [string.Empty, .. folders];
			foreach (string folder in allFolders)
			{
				HashSet<string> expected = new(StringComparer.Ordinal);
				if (folder.Length > 0)
				{
					_ = expected.Add(".");
					_ = expected.Add("..");
				}
				foreach (string path in folders)
				{
					if (string.Equals(SiloContainer.GetParentPath(path), folder, StringComparison.OrdinalIgnoreCase))
						_ = expected.Add(SiloContainer.GetName(path));
				}
				foreach (string path in files.Keys)
				{
					if (string.Equals(SiloContainer.GetParentPath(path), folder, StringComparison.OrdinalIgnoreCase))
						_ = expected.Add(SiloContainer.GetName(path));
				}
				Check(ListNames(folder).SetEquals(expected), string.Concat("listing of \"", folder, "\""));
			}
		}

		private async Task VerifyThroughContainerAsync()
		{
			foreach (KeyValuePair<string, ModelFile> pair in files)
			{
				Check(Container.TryGetEntry(pair.Key, out SiloCatalogEntry? entry) && entry is not null, "catalog entry of \"" + pair.Key + "\"");
				Check(entry.Length == pair.Value.Data.Length, "catalog length of \"" + pair.Key + "\"");
				byte[] content = await Container.ReadFileToMemoryAsync(entry, CancellationToken.None);
				try
				{
					Check(content.AsSpan(0, pair.Value.Data.Length).SequenceEqual(pair.Value.Data), "thumbnail read of \"" + pair.Key + "\"");
				}
				finally
				{
					CryptographicOperations.ZeroMemory(content);
				}

				long chunks = SiloContainer.GetChunkCount(entry.Length);
				if (chunks == 0L)
					continue;
				long first = random.Below((int)chunks);
				byte[] plaintext = new byte[2 * SiloContainer.BlockPayloadSizeInBytes];
				byte[] physical = new byte[2 * SiloContainer.BlockSizeInBytes];
				int read = Container.ReadChunks(entry, first, plaintext, physical);
				long start = first * SiloContainer.BlockPayloadSizeInBytes;
				int length = (int)Math.Min((long)read * SiloContainer.BlockPayloadSizeInBytes, entry.Length - start);
				Check(plaintext.AsSpan(0, length).SequenceEqual(pair.Value.Data.AsSpan((int)start, length)), "viewer read of \"" + pair.Key + "\"");
			}
		}

		private async Task VerifyExtractionAsync()
		{
			string target = Path.Join(scratch, "extracted");
			List<SiloExtractRequest> requests = [];
			foreach (string path in files.Keys)
			{
				Check(Container.TryGetEntry(path, out SiloCatalogEntry? entry) && entry is not null, "catalog entry of \"" + path + "\"");
				requests.Add(new SiloExtractRequest(entry, Path.Join(target, path), replaceExisting: true));
			}
			await Container.ExtractAsync(requests, null, CancellationToken.None);
			foreach (KeyValuePair<string, ModelFile> pair in files)
				Check((await File.ReadAllBytesAsync(Path.Join(target, pair.Key))).AsSpan().SequenceEqual(pair.Value.Data), "extracted \"" + pair.Key + "\"");
			Directory.Delete(target, recursive: true);
		}

		private async Task VerifyShrinkAsync(byte[] password)
		{
			long before = Container.FileLength;
			long minimum = Container.GetMinimumFileLength();
			await Container.ResizeAsync(minimum, null, CancellationToken.None);
			Container.Dispose();
			container = SiloContainer.OpenWithPassword(siloPath, password);
			_ = report.AppendLine(CultureInfo.InvariantCulture, $"     shrank from {before / 1024 / 1024} MB to {Container.FileLength / 1024 / 1024} MB and reopened with the password");
			await VerifyThroughContainerAsync();
			Mount();
			VerifyAll();
			Check(Container.UnmountDriveVolume() is null, "unmount after the shrink");
			volume = null;
		}

		private async Task VerifyFormatUpgradeAsync(byte[] password)
		{
			string path = NewSiloPath();
			string source = Path.Join(scratch, "upgrade.bin");
			byte[] original = RandomBytes(150_000);
			await File.WriteAllBytesAsync(source, original);
			using (SiloContainer created = await SiloContainer.CreateAsync(path, 8L * 1024L * 1024L, password, CancellationToken.None))
				await created.AddAsync([new SiloAddRequest(source, "upgrade.bin", isFolder: false, replaceExisting: false)], null, CancellationToken.None);

			// Mounted and only read: nothing is committed, so the catalog stays in format 1.
			using (SiloContainer opened = SiloContainer.OpenWithPassword(path, password))
			{
				SiloVolume readOnly = opened.MountDriveVolume(Owner, "Format", commitAutomatically: false);
				uint status = readOnly.Create("upgrade.bin", ReadWrite, AllShare, SiloNt.DispositionOpen, 0U, 0U, out SiloOpen? open, out _);
				Check(status == SiloNt.StatusSuccess && open is not null, "open the format 1 file");
				byte[] read = new byte[original.Length];
				Check(readOnly.Read(open, 0L, read, out int count) == SiloNt.StatusSuccess && count == read.Length && read.AsSpan().SequenceEqual(original), "read the format 1 file");
				_ = readOnly.Close(open);
				Check(opened.UnmountDriveVolume() is null, "unmount");
			}
			using (SiloContainer reopened = SiloContainer.OpenWithPassword(path, password))
			{
				Check(reopened.TryGetEntry("upgrade.bin", out SiloCatalogEntry? entry) && entry is not null && entry.Details is null, "a silo that was only read keeps format 1");

				// One byte written in the middle: that block becomes format 2, the rest stays format 1 and keeps its associated data.
				SiloVolume writable = reopened.MountDriveVolume(Owner, "Format", commitAutomatically: false);
				uint status = writable.Create("upgrade.bin", ReadWrite, AllShare, SiloNt.DispositionOpen, 0U, 0U, out SiloOpen? open, out _);
				Check(status == SiloNt.StatusSuccess && open is not null, "open for writing");
				Check(writable.Write(open, 70_000L, [0x5A], writeThrough: false, out _) == SiloNt.StatusSuccess, "write one byte");
				_ = writable.Close(open);
				Check(reopened.UnmountDriveVolume() is null, "unmount after the write");
			}
			original[70_000] = 0x5A;
			using (SiloContainer upgraded = SiloContainer.OpenWithPassword(path, password))
			{
				Check(upgraded.TryGetEntry("upgrade.bin", out SiloCatalogEntry? entry) && entry is not null && entry.Details is not null, "a written silo is in format 2");
				Check(entry.Details.Runs.Count == 3, "format 1 blocks before and after the changed block, format 2 for it");
				byte[] content = await upgraded.ReadFileToMemoryAsync(entry, CancellationToken.None);
				Check(content.AsSpan(0, original.Length).SequenceEqual(original), "the mixed file reads back");
			}
		}

		private async Task VerifyFullSiloAsync(byte[] password)
		{
			string path = NewSiloPath();
			using SiloContainer small = await SiloContainer.CreateAsync(path, SiloContainer.MinimumSiloSizeInBytes, password, CancellationToken.None);
			SiloVolume full = small.MountDriveVolume(Owner, "Full", commitAutomatically: false);
			uint status = full.Create("big.bin", ReadWrite, AllShare, SiloNt.DispositionCreate, 0U, 0U, out SiloOpen? open, out _);
			Check(status == SiloNt.StatusSuccess && open is not null, "create the file");
			byte[] piece = RandomBytes(SiloContainer.BlockPayloadSizeInBytes);
			long written = 0L;
			while (true)
			{
				status = full.Write(open, written, piece, writeThrough: false, out int count);
				if (status != SiloNt.StatusSuccess)
					break;
				written += count;
				Check(written < SiloContainer.MinimumSiloSizeInBytes, "the silo took more than it holds");
			}
			Expect(status, SiloNt.StatusDiskFull, "writing past the free space");
			Check(written > 0L, "nothing could be written");
			Expect(full.Flush(open), SiloNt.StatusSuccess, "flush a full silo");
			_ = full.Close(open);
			Check(small.UnmountDriveVolume() is null, "unmount the full silo");

			SiloVolume again = small.MountDriveVolume(Owner, "Full", commitAutomatically: false);
			status = again.Create("big.bin", ReadWrite | SiloNt.Delete, AllShare, SiloNt.DispositionOpen, 0U, 0U, out open, out _);
			Check(status == SiloNt.StatusSuccess && open is not null, "open after the remount");
			byte[] block = new byte[piece.Length];
			Check(again.Read(open, written - piece.Length, block, out _) == SiloNt.StatusSuccess && block.AsSpan().SequenceEqual(piece), "the last block written before the silo was full");
			Expect(again.SetInformation(open, SiloNt.FileDispositionInformation, [1]), SiloNt.StatusSuccess, "delete the file");
			_ = again.Close(open);
			status = again.Create("next.bin", ReadWrite, AllShare, SiloNt.DispositionCreate, 0U, 0U, out open, out _);
			Check(status == SiloNt.StatusSuccess && open is not null, "create after freeing the space");
			Expect(again.Write(open, 0L, piece, writeThrough: false, out _), SiloNt.StatusSuccess, "the freed space is usable again");
			_ = again.Close(open);
			Check(small.UnmountDriveVolume() is null, "unmount");
			_ = report.AppendLine(CultureInfo.InvariantCulture, $"     a {SiloContainer.MinimumSiloSizeInBytes / 1024 / 1024} MB silo took {written / 1024} KB before it was full");
		}

		#endregion

		#region Setup and NT semantics

		private async Task AddFormatOneFilesAsync()
		{
			List<SiloAddRequest> requests = [new SiloAddRequest(null, "Old folder", isFolder: true, replaceExisting: false)];
			_ = folders.Add("Old folder");
			int[] sizes = [0, 100, 200_000, 3 * 65508];
			for (int index = 0; index < sizes.Length; index++)
			{
				string name = string.Concat("old-", index.ToString(CultureInfo.InvariantCulture), ".bin");
				string source = Path.Join(scratch, name);
				byte[] data = RandomBytes(sizes[index]);
				await File.WriteAllBytesAsync(source, data);
				string target = index % 2 == 0 ? name : SiloContainer.CombinePath("Old folder", name);
				requests.Add(new SiloAddRequest(source, target, isFolder: false, replaceExisting: false));
				files[target] = new ModelFile { Data = data };
			}
			await Container.AddAsync(requests, null, CancellationToken.None);
			committedFiles = CloneFiles(files);
			committedFolders = new(folders, StringComparer.OrdinalIgnoreCase);
			committedKnown = true;
			_ = report.AppendLine("     4 files and a folder added the way the app adds them (format 1)");
		}

		private void CheckFolderRenamePathLimit()
		{
			const string rootName = "Path limit";
			string path = rootName;
			SiloOpen root = Open(path, ListFolder | SiloNt.Delete, SiloNt.DispositionCreate, SiloNt.OptionDirectoryFile);
			_ = folders.Add(path);
			while (path.Length < SiloContainer.MaxPathLength)
			{
				int remaining = SiloContainer.MaxPathLength - path.Length;
				path = SiloContainer.CombinePath(path, new string('d', remaining > 255 ? 200 : remaining - 1));
				Close(Open(path, ListFolder, SiloNt.DispositionCreate, SiloNt.OptionDirectoryFile));
				_ = folders.Add(path);
			}

			Expect(TryOpen(path + "x", ReadWrite, SiloNt.DispositionCreate, SiloNt.OptionNonDirectoryFile, AllShare, out _), SiloNt.StatusNameTooLong, "create one character past the path limit");
			Expect(Rename(root, "Name limit", replace: false), SiloNt.StatusSuccess, "rename with a descendant exactly at the path limit");
			Expect(Rename(root, rootName, replace: false), SiloNt.StatusSuccess, "restore the folder name");
			Expect(Rename(root, rootName + "s", replace: false), SiloNt.StatusNameTooLong, "refuse a rename that would put a descendant one character past the limit");
			Close(root);
		}

		private void CheckSemantics()
		{
			Step("a second handle that asks for access the first doesn't share gets a sharing violation", () =>
			{
				SiloOpen first = Open("share.txt", ReadWrite, SiloNt.DispositionCreate, share: SiloNt.ShareRead);
				Expect(TryOpen("share.txt", ReadWrite, SiloNt.DispositionOpen, 0U, AllShare, out _), SiloNt.StatusSharingViolation, "second writer");
				uint status = TryOpen("share.txt", SiloNt.FileReadAttributes, SiloNt.DispositionOpen, 0U, 0U, out SiloOpen? attributesOnly);
				Check(status == SiloNt.StatusSuccess && attributesOnly is not null, "an attributes-only handle takes no part: expected " + Hex(SiloNt.StatusSuccess) + ", got " + Hex(status));
				Close(attributesOnly);
				Close(first);
				files["share.txt"] = new ModelFile();
			});

			Step("delete on close: new opens get STATUS_DELETE_PENDING until the last handle closes", () =>
			{
				SiloOpen open = Open("share.txt", ReadWriteDelete, SiloNt.DispositionOpen);
				Expect(Delete(open, posix: false), SiloNt.StatusSuccess, "mark for deletion");
				Expect(TryOpen("share.txt", ReadWrite, SiloNt.DispositionOpen, 0U, AllShare, out _), SiloNt.StatusDeletePending, "open while delete pending");
				Close(open);
				Expect(TryOpen("share.txt", ReadWrite, SiloNt.DispositionOpen, 0U, AllShare, out _), SiloNt.StatusObjectNameNotFound, "open after the last close");
				_ = files.Remove("share.txt");
			});

			Step("POSIX delete frees the name at once, and the open handle still reads the old data", () =>
			{
				SiloOpen open = Open("posix.bin", ReadWriteDelete, SiloNt.DispositionCreate);
				byte[] old = RandomBytes(90_000);
				WriteAt(open, 0L, old);
				Expect(Delete(open, posix: true), SiloNt.StatusSuccess, "POSIX delete");
				Expect(TryOpen("posix.bin", ReadWrite, SiloNt.DispositionOpen, 0U, AllShare, out _), SiloNt.StatusObjectNameNotFound, "open the deleted name");
				SiloOpen replacement = Open("posix.bin", ReadWrite, SiloNt.DispositionCreate);
				byte[] fresh = RandomBytes(1000);
				WriteAt(replacement, 0L, fresh);
				Check(ReadAll(open, old.Length).AsSpan().SequenceEqual(old), "the deleted file through its open handle");
				Close(open);
				Close(replacement);
				files["posix.bin"] = new ModelFile { Data = fresh };
			});

			Step("rename refuses an existing name unless asked to replace, and replaces when asked", () =>
			{
				SiloOpen other = Open("other.bin", ReadWrite, SiloNt.DispositionCreate);
				byte[] data = RandomBytes(5000);
				WriteAt(other, 0L, data);
				Close(other);
				SiloOpen moving = Open("other.bin", ReadWriteDelete, SiloNt.DispositionOpen);
				Expect(Rename(moving, "posix.bin", replace: false), SiloNt.StatusObjectNameCollision, "rename onto an existing file");
				Expect(Rename(moving, "posix.bin", replace: true), SiloNt.StatusSuccess, "rename with replace");
				Close(moving);
				files["posix.bin"] = new ModelFile { Data = data };
			});

			Step("a folder with an open file inside can't be renamed", () =>
			{
				SiloOpen folder = Open("Busy", ListFolder | SiloNt.Delete, SiloNt.DispositionCreate, SiloNt.OptionDirectoryFile);
				SiloOpen inside = Open(@"Busy\open.txt", ReadWrite, SiloNt.DispositionCreate);
				Expect(Rename(folder, "Busy2", replace: false), SiloNt.StatusAccessDenied, "rename a folder in use");
				Close(inside);
				Expect(Rename(folder, "Busy2", replace: false), SiloNt.StatusSuccess, "rename it once the file is closed");
				Close(folder);
				_ = folders.Add("Busy2");
				files[@"Busy2\open.txt"] = new ModelFile();
			});

			Step("a read-only file can't be written or deleted", () =>
			{
				SiloOpen open = Open("readonly.txt", ReadWriteDelete, SiloNt.DispositionCreate);
				SetAttributes(open, SiloNt.AttributeReadOnly);
				Close(open);
				Expect(TryOpen("readonly.txt", ReadWrite, SiloNt.DispositionOpen, 0U, AllShare, out _), SiloNt.StatusAccessDenied, "open read-only for writing");
				SiloOpen deleter = Open("readonly.txt", SiloNt.Delete | SiloNt.FileReadAttributes | SiloNt.FileWriteAttributes, SiloNt.DispositionOpen);
				Expect(Delete(deleter, posix: false), SiloNt.StatusCannotDelete, "delete a read-only file");
				Check((Attributes(deleter) & SiloNt.AttributeReadOnly) != 0U, "the read-only attribute");
				SetAttributes(deleter, SiloNt.AttributeNormal);
				Check(Attributes(deleter) == SiloNt.AttributeNormal, "FILE_ATTRIBUTE_NORMAL clears the attributes");
				Close(deleter);
				files["readonly.txt"] = new ModelFile();
			});

			Step("byte-range locks block other handles and are released", () =>
			{
				SiloOpen first = Open("locks.bin", ReadWrite, SiloNt.DispositionCreate);
				SiloOpen second = Open("locks.bin", ReadWrite, SiloNt.DispositionOpen);
				WriteAt(first, 0L, new byte[200]);
				Expect(Volume.LockRange(first, 0UL, 100UL, exclusive: true), SiloNt.StatusSuccess, "lock");
				Expect(Volume.LockRange(second, 50UL, 10UL, exclusive: false), SiloNt.StatusLockNotGranted, "a conflicting lock");
				Expect(Volume.Write(second, 50L, [1], writeThrough: false, out _), SiloNt.StatusFileLockConflict, "write into another handle's lock");
				Expect(Volume.Read(second, 0L, new byte[10], out _), SiloNt.StatusFileLockConflict, "read inside another handle's exclusive lock");
				Expect(Volume.Write(first, 50L, [1], writeThrough: false, out _), SiloNt.StatusSuccess, "the owner writes into its own lock");
				Expect(Volume.UnlockRange(first, 0UL, 100UL), SiloNt.StatusSuccess, "unlock");
				Expect(Volume.Write(second, 50L, [2], writeThrough: false, out _), SiloNt.StatusSuccess, "write after the unlock");
				Close(first);
				Close(second);
				byte[] expected = new byte[200];
				expected[50] = 2;
				files["locks.bin"] = new ModelFile { Data = expected };
			});

			Step("byte-range locks on a named stream (Windows locks Zone.Identifier to read the Mark of the Web) cover only that stream", () =>
			{
				byte[] data = RandomBytes(300);
				byte[] mark = "[ZoneTransfer]\r\nZoneId=3\r\n"u8.ToArray();
				SiloOpen file = Open("marked.zip", ReadWrite, SiloNt.DispositionCreate);
				SiloOpen writer = Open("marked.zip:Zone.Identifier", ReadWrite, SiloNt.DispositionOverwriteIf);
				WriteAt(writer, 0L, mark);
				SiloOpen reader = Open("marked.zip:Zone.Identifier", ReadWrite, SiloNt.DispositionOpen);

				// The lock Windows asks for before it reads the mark: the whole stream, offset 0 and length 2^64 - 1.
				Expect(Volume.LockRange(reader, 0UL, ulong.MaxValue, exclusive: false), SiloNt.StatusSuccess, "lock the whole stream");
				Check(ReadAll(reader, mark.Length).AsSpan().SequenceEqual(mark), "the stream read under its own lock");
				Expect(Volume.Write(writer, 0L, [1], writeThrough: false, out _), SiloNt.StatusFileLockConflict, "write into another handle's lock on the stream");
				Expect(Volume.LockRange(writer, 0UL, 1UL, exclusive: true), SiloNt.StatusLockNotGranted, "a conflicting lock on the stream");

				// Locks on the stream and locks on the file's data don't meet.
				WriteAt(file, 0L, data);
				Expect(Volume.LockRange(file, 0UL, ulong.MaxValue, exclusive: true), SiloNt.StatusSuccess, "lock the file's data while its stream is locked");
				Check(ReadAll(reader, mark.Length).AsSpan().SequenceEqual(mark), "the stream read while the file's data is locked");
				Expect(Volume.UnlockRange(file, 0UL, ulong.MaxValue), SiloNt.StatusSuccess, "unlock the file's data");

				Expect(Volume.UnlockRange(reader, 0UL, ulong.MaxValue), SiloNt.StatusSuccess, "unlock the stream");
				Expect(Volume.LockRange(writer, 0UL, ulong.MaxValue, exclusive: true), SiloNt.StatusSuccess, "an exclusive lock on the stream");
				Expect(Volume.Read(reader, 0L, new byte[10], out _), SiloNt.StatusFileLockConflict, "read inside another handle's exclusive lock on the stream");
				byte[] newMark = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n"u8.ToArray();
				WriteAt(writer, 0L, newMark);
				Close(writer);
				Check(ReadAll(reader, newMark.Length).AsSpan().SequenceEqual(newMark), "the stream read once the locking handle closed");
				Close(reader);
				Close(file);
				files["marked.zip"] = new ModelFile { Data = data };
				files["marked.zip"].Streams["Zone.Identifier"] = newMark;
			});

			Step("holes read as zeros, and truncation clears the end of the last block", () =>
			{
				SiloOpen open = Open("holes.bin", ReadWrite, SiloNt.DispositionCreate);
				Expect(SetLength(open, 1_000_000L), SiloNt.StatusSuccess, "extend to 1 MB");
				Check(ReadAll(open, 1_000_000L).AsSpan().IndexOfAnyExcept((byte)0) < 0, "an extended file reads as zeros");
				byte[] filler = new byte[100_000];
				filler.AsSpan().Fill(0xFF);
				WriteAt(open, 400_000L, filler);
				Expect(SetLength(open, 470_000L), SiloNt.StatusSuccess, "truncate inside the written part");
				Expect(SetLength(open, 520_000L), SiloNt.StatusSuccess, "extend again");
				byte[] content = ReadAll(open, 520_000L);
				Check(content.AsSpan(400_000, 70_000).IndexOfAnyExcept((byte)0xFF) < 0 && content.AsSpan(470_000).IndexOfAnyExcept((byte)0) < 0, "the part after the truncation reads as zeros");
				Close(open);
				files["holes.bin"] = new ModelFile { Data = content };
			});

			Step("listing with a pattern, and named streams listed and kept", () =>
			{
				SiloOpen folder = Open("Pattern", ListFolder, SiloNt.DispositionCreate, SiloNt.OptionDirectoryFile);
				Close(folder);
				Close(Open(@"Pattern\a.txt", ReadWrite, SiloNt.DispositionCreate));
				Close(Open(@"Pattern\b.doc", ReadWrite, SiloNt.DispositionCreate));
				HashSet<string> listed = ListNames("Pattern", "*.txt");
				Check(listed.Count == 1 && listed.Contains("a.txt"), "listing *.txt");
				_ = folders.Add("Pattern");
				files[@"Pattern\a.txt"] = new ModelFile();
				files[@"Pattern\b.doc"] = new ModelFile();

				byte[] zone = "[ZoneTransfer]\r\nZoneId=3\r\n"u8.ToArray();
				SiloOpen stream = Open(@"Pattern\a.txt:Zone.Identifier:$DATA", ReadWrite, SiloNt.DispositionOverwriteIf);
				WriteAt(stream, 0L, zone);
				Close(stream);
				files[@"Pattern\a.txt"].Streams["Zone.Identifier"] = zone;
				SiloOpen file = Open(@"Pattern\a.txt", ReadWrite, SiloNt.DispositionOpen);
				byte[] buffer = new byte[512];
				Expect(Volume.QueryInformation(file, SiloNt.FileStreamInformation, buffer, out int written), SiloNt.StatusSuccess, "stream information");
				string text = Encoding.Unicode.GetString(buffer, 0, written);
				Check(text.Contains("::$DATA", StringComparison.Ordinal) && text.Contains(":Zone.Identifier:$DATA", StringComparison.Ordinal), "the streams are listed");
				Close(file);
			});
			VerifyAll();
		}

		#endregion

		#region Random run

		private void RandomRun(int steps)
		{
			int commits = 0;
			int remounts = 0;
			int crashes = 0;
			int containerChecks = 0;
			for (int step = 1; step <= steps; step++)
			{
				cancellationToken.ThrowIfCancellationRequested();
				bool flushed = false;
				int choice = random.Below(100);
				if (choice < 6)
					CreateFolder();
				else if (choice < 16)
					CreateFile();
				else if (choice < 41)
					WriteRandom();
				else if (choice < 54)
					ReadRandom();
				else if (choice < 62)
					ResizeRandom();
				else if (choice < 70)
					RenameRandom();
				else if (choice < 78)
					DeleteRandom();
				else if (choice < 84)
					StreamRandom();
				else if (choice < 87)
					AttributesRandom();
				else if (choice < 94)
				{
					FlushVolume();
					flushed = true;
					commits++;
				}
				else if (choice < 95)
				{
					Remount();
					remounts++;
				}
				else if (choice < 97 && committedKnown)
				{
					Crash();
					crashes++;
				}
				else if (choice < 99)
				{
					FlushVolume();
					flushed = true;
					VerifyThroughContainerAsync().GetAwaiter().GetResult();
					containerChecks++;
				}
				else
				{
					VerifyAll();
				}

				// A commit nobody asked for (to make room) commits a state between the model's snapshots; crashes are skipped until the next flush.
				if (volume is not null && volume.CommitCount != lastCommitCount)
				{
					lastCommitCount = volume.CommitCount;
					if (!flushed)
						committedKnown = false;
				}
				if (step % 100 == 0)
					VerifyAll();
			}
			_ = report.AppendLine(CultureInfo.InvariantCulture, $"PASS {steps} random steps: {commits} flushes, {remounts} remounts, {crashes} simulated crashes, {containerChecks} checks through the app's own code, {files.Count} files and {folders.Count} folders at the end");
		}

		private void CreateFolder()
		{
			string parent = RandomFolder();
			if (parent.Split('\\').Length >= 3 || folders.Count >= 12)
				return;
			string path = SiloContainer.CombinePath(parent, NewName(folder: true));
			Close(Open(path, ListFolder, SiloNt.DispositionCreate, SiloNt.OptionDirectoryFile));
			_ = folders.Add(path);
		}

		private void CreateFile()
		{
			if (files.Count >= MaxFiles)
				return;
			string path = SiloContainer.CombinePath(RandomFolder(), NewName(folder: false));
			SiloOpen open = Open(path, ReadWrite, SiloNt.DispositionOverwriteIf);
			byte[] data = RandomBytes(random.Below(4) == 0 ? 0 : random.Below(250_000));
			WriteAt(open, 0L, data);
			Close(open);
			files[path] = new ModelFile { Data = data };
		}

		private void WriteRandom()
		{
			if (RandomFile() is not string path)
				return;
			ModelFile model = files[path];
			long offset = random.Below(3) == 0 ? random.Below(10) * 65508L : random.Below(model.Data.Length + 70_000);
			int length = random.Below(3) == 0 ? (random.Below(4) + 1) * 65508 : random.Below(300_000) + 1;
			if (offset + length > MaxFileLength)
				return;
			SiloOpen open = Open(path, ReadWrite, SiloNt.DispositionOpen);
			byte[] data = RandomBytes(length);
			WriteAt(open, offset, data);
			Close(open);
			if (offset + length > model.Data.Length)
			{
				byte[] grown = new byte[offset + length];
				model.Data.CopyTo(grown, 0);
				model.Data = grown;
			}
			data.CopyTo(model.Data, offset);
		}

		private void ReadRandom()
		{
			if (RandomFile() is not string path)
				return;
			ModelFile model = files[path];
			if (model.Data.Length == 0)
				return;
			int offset = random.Below(model.Data.Length);
			int length = Math.Min(model.Data.Length - offset, random.Below(200_000) + 1);
			SiloOpen open = Open(path, SiloNt.FileReadData | SiloNt.Synchronize, SiloNt.DispositionOpen);
			byte[] data = new byte[length];
			Expect(Volume.Read(open, offset, data, out int read), SiloNt.StatusSuccess, "read " + path);
			Check(read == length && data.AsSpan().SequenceEqual(model.Data.AsSpan(offset, length)), string.Concat("read of \"", path, "\" at ", offset.ToString(CultureInfo.InvariantCulture)));
			Close(open);
		}

		private void ResizeRandom()
		{
			if (RandomFile() is not string path)
				return;
			ModelFile model = files[path];
			int length = random.Below(2) == 0 ? random.Below(model.Data.Length + 1) : Math.Min(MaxFileLength, model.Data.Length + random.Below(200_000));
			SiloOpen open = Open(path, ReadWrite, SiloNt.DispositionOpen);
			Expect(SetLength(open, length), SiloNt.StatusSuccess, "set the length of " + path);
			Close(open);
			byte[] resized = new byte[length];
			model.Data.AsSpan(0, Math.Min(length, model.Data.Length)).CopyTo(resized);
			model.Data = resized;
		}

		private void RenameRandom()
		{
			bool moveFolder = folders.Count > 0 && random.Below(4) == 0;
			string? source = moveFolder ? null : RandomFile();
			if (moveFolder)
			{
				foreach (string folder in folders)
				{
					if (random.Below(folders.Count) == 0 || source is null)
						source = folder;
				}
			}
			if (source is null)
				return;

			string targetFolder = RandomFolder();
			if (moveFolder && (string.Equals(targetFolder, source, StringComparison.OrdinalIgnoreCase) || targetFolder.StartsWith(source + "\\", StringComparison.OrdinalIgnoreCase)))
				return;
			if (moveFolder && targetFolder.Split('\\').Length + source.Split('\\').Length > 4)
				return;

			string? replaced = null;
			if (!moveFolder && random.Below(3) == 0)
			{
				foreach (string path in files.Keys)
				{
					if (!string.Equals(path, source, StringComparison.OrdinalIgnoreCase) && string.Equals(SiloContainer.GetParentPath(path), targetFolder, StringComparison.OrdinalIgnoreCase))
					{
						replaced = path;
						break;
					}
				}
			}
			string target = replaced ?? SiloContainer.CombinePath(targetFolder, NewName(moveFolder));
			SiloOpen open = Open(source, (moveFolder ? ListFolder : ReadWrite) | SiloNt.Delete, SiloNt.DispositionOpen, moveFolder ? SiloNt.OptionDirectoryFile : 0U);
			Expect(Rename(open, target, replace: replaced is not null), SiloNt.StatusSuccess, string.Concat("rename \"", source, "\" to \"", target, "\""));
			Close(open);

			if (!moveFolder)
			{
				ModelFile model = files[source];
				_ = files.Remove(source);
				files[target] = model;
				return;
			}
			List<string> movedFolders = [.. folders.Where(candidate => string.Equals(candidate, source, StringComparison.OrdinalIgnoreCase) || candidate.StartsWith(source + "\\", StringComparison.OrdinalIgnoreCase))];
			foreach (string path in movedFolders)
			{
				_ = folders.Remove(path);
				_ = folders.Add(string.Concat(target, path.AsSpan(source.Length)));
			}
			List<string> movedFiles = [.. files.Keys.Where(candidate => candidate.StartsWith(source + "\\", StringComparison.OrdinalIgnoreCase))];
			foreach (string path in movedFiles)
			{
				ModelFile model = files[path];
				_ = files.Remove(path);
				files[string.Concat(target, path.AsSpan(source.Length))] = model;
			}
		}

		private void DeleteRandom()
		{
			if (folders.Count > 0 && random.Below(4) == 0)
			{
				string folder = folders.First();
				bool empty = !folders.Any(candidate => candidate.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase)) && !files.Keys.Any(candidate => candidate.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase));
				SiloOpen open = Open(folder, ListFolder | SiloNt.Delete, SiloNt.DispositionOpen, SiloNt.OptionDirectoryFile);
				Expect(Delete(open, posix: random.Below(2) == 0), empty ? SiloNt.StatusSuccess : SiloNt.StatusDirectoryNotEmpty, "delete folder " + folder);
				Close(open);
				if (empty)
					_ = folders.Remove(folder);
				return;
			}
			if (RandomFile() is not string path)
				return;
			SiloOpen file = Open(path, ReadWriteDelete, SiloNt.DispositionOpen);
			Expect(Delete(file, posix: random.Below(2) == 0), SiloNt.StatusSuccess, "delete " + path);
			Close(file);
			_ = files.Remove(path);
		}

		private void StreamRandom()
		{
			if (RandomFile() is not string path)
				return;
			ModelFile model = files[path];
			string name = string.Concat("s", random.Below(3).ToString(CultureInfo.InvariantCulture));
			string streamPath = string.Concat(path, ":", name);
			if (random.Below(3) == 0 && model.Streams.Remove(name))
			{
				SiloOpen doomed = Open(streamPath, ReadWriteDelete, SiloNt.DispositionOpen);
				Expect(Delete(doomed, posix: false), SiloNt.StatusSuccess, "delete stream " + streamPath);
				Close(doomed);
				return;
			}
			byte[] data = RandomBytes(random.Below(3000));
			SiloOpen open = Open(streamPath, ReadWrite, SiloNt.DispositionOverwriteIf);
			WriteAt(open, 0L, data);
			Close(open);
			model.Streams[name] = data;
		}

		private void AttributesRandom()
		{
			if (RandomFile() is not string path)
				return;
			SiloOpen open = Open(path, ReadWrite, SiloNt.DispositionOpen);
			SetAttributes(open, SiloNt.AttributeHidden | SiloNt.AttributeArchive);
			Check(Attributes(open) == (SiloNt.AttributeHidden | SiloNt.AttributeArchive), "hidden attribute");
			SetAttributes(open, SiloNt.AttributeArchive);
			Close(open);
		}

		private void FlushVolume()
		{
			SiloOpen open = Open(string.Empty, ListFolder, SiloNt.DispositionOpen, SiloNt.OptionDirectoryFile);
			Expect(Volume.Flush(open), SiloNt.StatusSuccess, "flush");
			Close(open);
			committedFiles = CloneFiles(files);
			committedFolders = new(folders, StringComparer.OrdinalIgnoreCase);
			committedKnown = true;
		}

		private void Remount()
		{
			Check(Container.UnmountDriveVolume() is null, "unmount");
			volume = null;
			committedFiles = CloneFiles(files);
			committedFolders = new(folders, StringComparer.OrdinalIgnoreCase);
			committedKnown = true;
			Mount();
			VerifyAll();
		}

		/// <summary>
		/// What a crash leaves: the volume is dropped without committing, the silo is closed and opened again from the disk, and it must hold exactly
		/// what the last commit held.
		/// </summary>
		private void Crash()
		{
			string siloId = Container.SiloId;
			byte[] masterKey = Container.UseMasterKey(static key =>
			{
				byte[] copy = SecureVaultCryptography.CreatePinnedByteArray(key.Length);
				key.CopyTo(copy, 0);
				return copy;
			});
			Volume.Abandon();
			volume = null;
			Container.Dispose();
			container = SiloContainer.OpenWithMasterKey(siloPath, masterKey, siloId);
			files = CloneFiles(committedFiles);
			folders = new(committedFolders, StringComparer.OrdinalIgnoreCase);
			Mount();
			VerifyAll();
		}

		#endregion
	}
}

#endregion

// The silo drive: slots, opening, closing and showing a drive, and the KDC's lifetime.
internal static partial class SiloDrive
{
	internal const string RealmName = "HSS.INTERNAL";

	internal const string DomainSuffix = "hss.internal";

	internal const string ShareName = "Silo";

	/// <summary>
	/// How many silos can be open as drives at once. Each open drive takes one slot: a server name, a TCP port and an SMB server of its own, so locking
	/// one silo cuts only its own connections and the other drives stay open. Windows' SMB client keeps one
	/// connection per server name, which is why each slot has its own name.
	/// </summary>
	internal const int SlotCount = 8;

	/// <summary>
	/// Slot 1's port. Windows' own file server has 445.
	/// </summary>
	internal const int FirstPort = 4445;

	/// <summary>
	/// The KDC's own loopback address. Every 127.x.x.x address is loopback, so the KDC needs no network setup, and port 88 on this address is free
	/// even where something else listens on 127.0.0.1:88. The realm's KdcNames entry names it by address: the tests on Windows 11 26H2 build 26300.10253 proved Windows' Kerberos client
	/// uses a new KdcNames entry at once, without a restart.
	/// </summary>
	internal static readonly IPAddress KdcAddress = new([127, 83, 83, 1]);

	private static readonly Lock gate = new();

	// A slot's value is null while its drive is being mapped: the key alone reserves the slot.
	private static readonly Dictionary<int, OpenDrive?> drives = [];
	private static SiloRealm? realm;
	private static KdcListener? kdcListener;
	private static Kdc? kdc;

	internal static string HostName(int slot) => string.Concat("silo", slot.ToString(CultureInfo.InvariantCulture), ".", DomainSuffix);

	internal static int Port(int slot) => FirstPort + slot - 1;

	internal static string RemoteName(int slot) => string.Concat(@"\\", HostName(slot), @"\", ShareName);

	internal static string[] HostNames() => [.. Enumerable.Range(1, SlotCount).Select(HostName)];

	/// <summary>
	/// The SMB server GUID of a slot: the server's GUID with the slot number in its last byte, fixed for good. Windows drops a connection whose
	/// NEGOTIATE response names a different GUID than that server name answered with before (this was tested on Windows 11 26H2 build 26300.10253), so a slot's GUID never changes.
	/// </summary>
	internal static byte[] ServerGuid(int slot)
	{
		byte[] guid = new Guid("5d1c8e2a-7b43-4f96-a0e5-3c9b6d2f8100").ToByteArray();
		guid[15] = (byte)slot;
		return guid;
	}

	/// <summary>
	/// The trace of the drive's servers. It names the files the drive serves, so it is off unless the app was started with the environment variable
	/// HSS_SILODRIVE_TRACE set to 1; then it goes to the app's log.
	/// </summary>
	internal sealed class TraceLog
	{
		internal static TraceLog Instance { get; } = new();

		private readonly bool enabled = string.Equals(Environment.GetEnvironmentVariable("HSS_SILODRIVE_TRACE"), "1", StringComparison.Ordinal);

		internal void Line(string text, ConsoleColor? color = null)
		{
			_ = color;
			if (enabled)
				Logger.Write(string.Concat("Silo drive: ", text.Trim()));
		}

		internal void Detail(string text) => Line(text);

		internal void Message(string label, byte[] data)
		{
			if (enabled)
				Logger.Write(string.Concat("Silo drive: ", label, ", ", data.Length.ToString(CultureInfo.InvariantCulture), " bytes"));
		}
	}

	/// <summary>
	/// A drive could not be opened; the message says why in words the user can act on.
	/// </summary>
	internal sealed class DriveException : Exception
	{
		public DriveException()
		{
		}

		public DriveException(string message) : base(message)
		{
		}

		public DriveException(string message, Exception innerException) : base(message, innerException)
		{
		}
	}

	/// <summary>
	/// One open drive and everything that has to be undone when it closes.
	/// </summary>
	internal sealed class OpenDrive
	{
		private int closed;

		internal required int Slot { get; init; }

		/// <summary>
		/// The drive letter with its colon, such as "S:".
		/// </summary>
		internal required string Letter { get; init; }

		internal required SiloContainer Container { get; init; }

		internal required SmbServer Server { get; init; }

		internal required SiloRealmAccount Account { get; init; }

		/// <summary>
		/// The account the drive belongs to: File Explorer's user. An elevated app can run as another account (Administrator protection elevates into a
		/// hidden account Windows keeps for the user), so the files' owner and the drive's name in Explorer come from this account, not the app's.
		/// </summary>
		internal required SecurityIdentifier User { get; init; }

		/// <summary>
		/// File Explorer's token, held for as long as the drive is open, when the app runs elevated: the drive was mapped into Explorer's logon session with it,
		/// and it is removed with it. Null when the app's own logon session is Explorer's.
		/// </summary>
		internal required ShellSession? Shell { get; init; }

		internal string RemoteName => SiloDrive.RemoteName(Slot);

		internal bool TryClose() => Interlocked.Exchange(ref closed, 1) == 0;
	}

	/// <summary>
	/// Opens an unlocked silo as a drive and returns it. Throws a <see cref="DriveException"/> with a message for the user when it can't.
	/// The silo's own view in the app can't change it while the drive is open: the drive owns the silo's catalog until it closes.
	/// </summary>
	internal static async Task<OpenDrive> OpenAsync(SiloContainer container, string label)
	{
		SetupState setup = CheckSetup();
		if (!setup.IsComplete)
			throw new DriveException("Silo drives need a one-time setup by an administrator first: " + string.Join("; ", setup.Missing) + ".");

		Identity.Token me = Identity.Current();

		// Explorer's token (elevated only) is taken inside the try and handed to the drive at the end. The local is cleared once the drive is registered
		// and owns it, and the finally disposes whatever the local still holds.
		ShellSession? shell = null;
		SiloVolume? volume = null;
		SiloRealmAccount? account = null;
		SmbServer? server = null;
		int slot = 0;
		char[] password = new char[64];
		bool opened = false;
		try
		{
			shell = TakeExplorerToken(me);
			SecurityIdentifier driveUser = shell?.User ?? me.User;
			volume = container.MountDriveVolume(driveUser, label, commitAutomatically: true);

			// A new random account for every drive: "u-" and 8 hex digits, and a 256-bit random password that only goes to NetUseAdd.
			string userName = "u-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
			byte[] secret = RandomNumberGenerator.GetBytes(32);
			_ = Convert.TryToHexString(secret, password, out _);
			CryptographicOperations.ZeroMemory(secret);

			SiloRealm activeRealm;
			lock (gate)
			{
				activeRealm = StartKdc();
				account = activeRealm.AddAccount(userName, password);
			}

			string letter = string.Empty;
			uint error = 0;

			// Windows can refuse a server name at once without connecting to it (53, and the server sees no connection): right after an unlock it refused
			// silo1 that way while silo2 mapped (tested on Windows 11 26H2 build 26300.10253). Each slot is a name of its own, so the next free slot is tried then.
			for (int candidate = 1; candidate <= SlotCount; candidate++)
			{
				lock (gate)
				{
					if (drives.ContainsKey(candidate))
						continue;
					try
					{
						server = SmbServer.Start(activeRealm, new SiloShare(ShareName, volume, account, ServerGuid(candidate)), new IPEndPoint(IPAddress.Loopback, Port(candidate)), TraceLog.Instance);
					}
					catch (SocketException exception) when (exception.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
					{
						Logger.Write(string.Concat("Silo drive: port ", Port(candidate).ToString(CultureInfo.InvariantCulture), " is in use by another program; trying the next slot."));
						continue;
					}
					slot = candidate;

					// Reserves the slot while the drive is being mapped.
					drives[candidate] = null;
				}

				string remote = RemoteName(slot);
				letter = await InSessionAsync(shell, () =>
				{
					// A drive the app left behind when it ended without locking points to a server that's gone; it is removed before the slot is used again.
					foreach (string stale in DriveMapping.LettersConnectedTo(remote))
						_ = DriveMapping.Unmap(stale);
					return DriveMapping.FreeDriveLetter(DriveMapping.LettersInUse());
				});

				// Explorer shows the silo's name for the drive, from its user's own registry. Elevated, it's written with Explorer's token, as that user.
				_ = await InSessionAsync(shell, () => DriveMapping.SetLabel(remote, label, driveUser));

				// NetUseAdd level 5 with the realm's account, NTLM blocked and no port in the call: the AlternativePortMappings policy sends Windows to the slot's
				// port. These are the options every passing test run used. The mapping goes into the logon session of the token the calling thread runs with.
				byte[] options = DriveMapping.UseOptions(DriveMapping.Transport.Default, 0, blockNtlm: true);
				string accountName = account.UserName;
				error = await InSessionAsync(shell, () => DriveMapping.Map(letter, remote, accountName, RealmName, password, options, out _));
				if (error == 0)
					break;

				_ = await InSessionAsync(shell, () => DriveMapping.SetLabel(remote, null, driveUser));
				if (server.Counters.Read().Connections != 0)
					break;

				TraceLog.Instance.Line(string.Concat("Windows refused ", remote, " without connecting (", DriveMapping.Describe(error), "); trying the next slot."));
				await server.DisposeAsync();
				server = null;
				lock (gate)
					_ = drives.Remove(slot);
				slot = 0;
			}
			if (server is null && error == 0)
				throw new DriveException(string.Concat("All ", SlotCount.ToString(CultureInfo.InvariantCulture), " silo drive slots are in use. Close a silo drive first."));

			if (server is null || error != 0)
			{
				// How far Windows got on both servers: the SMB server's counters, and how many requests the KDC got. The first failure on the host
				// said only "no sign-in attempt", which couldn't tell a KDC that Windows never reached from one whose answers it rejected. The KDC is shared, so the count also
				// includes the requests of drives that are already open.
				int kdcRequests = kdc?.RequestCount ?? 0;
				throw new DriveException(string.Concat("Windows couldn't map the silo drive: ", DriveMapping.Describe(error), ". ", (server?.Counters.Read() ?? default).Describe(),
					"; the silo's sign-in service (KDC) got ", kdcRequests.ToString(CultureInfo.InvariantCulture), kdcRequests == 1 ? " request." : " requests."));
			}

			// Not elevated: this process is in Explorer's logon session and tells Explorer itself. Elevated: the letter doesn't exist in this session, so
			// the notice comes from the unelevated relaunch that opens the drive in Explorer right after this (Open as drive always does, through
			// OpenInExplorer and STARTUPREDIRECT SILODRIVEOPEN), from Explorer's own session. See DriveMapping.NotifyExplorer.
			if (shell is null)
				DriveMapping.NotifyExplorer(letter, added: true, wait: false);

			OpenDrive drive = new()
			{
				Slot = slot,
				Letter = letter,
				Container = container,
				Server = server,
				Account = account,
				User = driveUser,
				Shell = shell
			};
			lock (gate)
				drives[slot] = drive;
			opened = true;

			// The drive owns Explorer's token from here on; Close disposes it.
			shell = null;
			return drive;
		}
		finally
		{
			Array.Clear(password);
			if (!opened)
			{
				// CA1508 is a false positive here: the analyzer assumes "server" is never null by now because it doesn't see the failures that get here
				// with it still null: an exception before a server starts, all slots in use, or Windows refusing every free slot.
#pragma warning disable CA1508
				if (server is not null)
					await server.DisposeAsync();
#pragma warning restore CA1508
				if (volume is not null)
				{
					Exception? unmountError = container.UnmountDriveVolume();
					if (unmountError is not null)
						Logger.Write(unmountError);
				}
				lock (gate)
				{
					if (slot != 0)
						_ = drives.Remove(slot);
					if (account is not null)
						realm?.RemoveAccount(account);
					StopKdcIfIdle();
				}
			}
			shell?.Dispose();
		}
	}

	/// <summary>
	/// Closes a drive at once and never refuses: the server cuts its connections with a TCP reset, the drive letter is removed with force, and then
	/// everything the drive changed is committed to the silo file. Apps that still have files open on the drive get an error for them; Notepad then offered
	/// Save As in the tests, and saving again after the next unlock worked. Returns the error of the final commit, or null.
	/// </summary>
	internal static Exception? Close(OpenDrive drive)
	{
		if (!drive.TryClose())
			return null;

		// Cut first, so nothing new reaches the silo. Requests the volume is serving finish, because it serves one at a time under its lock.
		_ = drive.Server.Lock();

		// The letter goes in the logon session it was mapped into, with the same token. On "Windows 11 26H2 build 26300.10253", NetUseDel with force and Explorer's token removes it in 0 ms.
		uint removed = InSession(drive.Shell, () => DriveMapping.Unmap(drive.Letter));
		if (removed != 0 && removed != DriveMapping.ErrorNotConnected)
			Logger.Write(string.Concat("Silo drive: removing ", drive.Letter, " returned ", DriveMapping.Describe(removed), "."));
		// Elevated, the notice that the letter is gone has to come from Explorer's logon session too, so the unelevated relaunch sends it.
		if (drive.Shell is null)
			DriveMapping.NotifyExplorer(drive.Letter, added: false, wait: false);
		else
			AnnounceRemoval(drive.Letter);
		_ = InSession(drive.Shell, () => DriveMapping.SetLabel(drive.RemoteName, null, drive.User));

		Exception? commitError = drive.Container.UnmountDriveVolume();
		lock (gate)
		{
			_ = drives.Remove(drive.Slot);
			realm?.RemoveAccount(drive.Account);
			StopKdcIfIdle();
		}
		_ = Task.Run(() => drive.Server.DisposeAsync().AsTask());
		drive.Shell?.Dispose();
		return commitError;
	}

	/// <summary>
	/// Opens the drive in File Explorer.
	/// </summary>
	internal static void OpenInExplorer(OpenDrive drive)
	{
		if (drive.Shell is null)
		{
			StartExplorer(drive.Letter);
			return;
		}

		// During the tests on Windows 11 26H2 build 26300.10253: explorer.exe started by the elevated process opened Documents, not the drive. It looked the letter up in the elevated logon session,
		// where the drive isn't. Started from a normal process, explorer.exe opened the drive, so the app's unelevated relaunch opens it.
		_ = Relaunch.Start(Atlas.AUMID, string.Concat("STARTUPREDIRECT SILODRIVEOPEN ", drive.Letter.AsSpan(0, 1)), Relaunch.Context.Unelevated);
	}

	/// <summary>
	/// Elevated: has the unelevated relaunch tell Explorer that a drive letter is gone (STARTUPREDIRECT SILODRIVEREMOVED), as SILODRIVEOPEN tells it
	/// the letter came. Only the letter goes on the command line; nothing about the silo or its sign-in does.
	/// Queued on the UI thread at low priority: the lock has already cut the drive and removed the letter, so it never waits for this, and
	/// Relaunch.Start runs on the UI thread as it does everywhere else in the app. If the dispatcher takes no more work because the app is
	/// closing, it runs right here.
	/// </summary>
	private static void AnnounceRemoval(string letter)
	{
		string arguments = string.Concat("STARTUPREDIRECT SILODRIVEREMOVED ", letter.AsSpan(0, 1));

		void Send()
		{
			try
			{
				_ = Relaunch.Start(Atlas.AUMID, arguments, Relaunch.Context.Unelevated);
			}
			catch (InvalidOperationException exception)
			{
				// Only This PC's list is affected: the drive itself is already gone.
				Logger.Write(exception);
			}
		}

		if (!Atlas.AppDispatcher.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, Send))
			Send();
	}

	/// <summary>
	/// STARTUPREDIRECT SILODRIVEOPEN, in the unelevated relaunch: opens a silo drive in File Explorer and tells Explorer the letter came, from Explorer's
	/// logon session (see DriveMapping.NotifyExplorer). Only a letter that leads to one of the silo servers in this logon session is used, so the
	/// command can't be used to open or announce anything else. Returns the exit code.
	/// </summary>
	internal static int Startup_OpenInExplorer(string argument)
	{
		if (argument.Length != 1 || !char.IsAsciiLetter(argument[0]))
			return 1;
		string letter = string.Concat(char.ToUpperInvariant(argument[0]).ToString(CultureInfo.InvariantCulture), ":");
		string? target = DriveMapping.DosDevice(letter);
		if (target is null || !IsSiloTarget(target))
			return 2;

		// The window first, so the user doesn't wait for the broadcast; Explorer then adds the letter to This PC. Opening the drive again later
		// sends the notice again, which only refreshes what Explorer already shows.
		StartExplorer(letter);
		DriveMapping.NotifyExplorer(letter, added: true, wait: true);
		return 0;
	}

	/// <summary>
	/// STARTUPREDIRECT SILODRIVEREMOVED, in the unelevated relaunch: tells Explorer, from its own logon session, that a silo drive's letter is gone.
	/// Only a letter that is really gone from this logon session is announced. If it is in use, the drive wasn't removed or another drive took the
	/// letter in the meantime, and Explorer must keep listing it. Announcing a letter that doesn't exist changes nothing else. Returns the exit code.
	/// </summary>
	internal static int Startup_DriveRemoved(string argument)
	{
		if (argument.Length != 1 || !char.IsAsciiLetter(argument[0]))
			return 1;
		string letter = string.Concat(char.ToUpperInvariant(argument[0]).ToString(CultureInfo.InvariantCulture), ":");
		if (DriveMapping.DosDevice(letter) is not null)
			return 2;
		DriveMapping.NotifyExplorer(letter, added: false, wait: true);
		return 0;
	}

	/// <summary>
	/// Whether a DosDevices target is a silo drive: \Device\LanmanRedirector\;S:(logon session)\silo3.hss.internal\Silo.
	/// </summary>
	private static bool IsSiloTarget(string target)
	{
		if (!target.StartsWith(@"\Device\LanmanRedirector\", StringComparison.OrdinalIgnoreCase))
			return false;
		for (int slot = 1; slot <= SlotCount; slot++)
		{
			if (target.EndsWith(string.Concat(@"\", HostName(slot), @"\", ShareName), StringComparison.OrdinalIgnoreCase))
				return true;
		}
		return false;
	}

	/// <summary>
	/// explorer.exe from the Windows folder started directly.
	/// </summary>
	private static void StartExplorer(string letter)
	{
		string explorerPath = Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
		using Process? explorer = Process.Start(new ProcessStartInfo(explorerPath, letter + @"\") { UseShellExecute = false });
	}

	/// <summary>
	/// Decides whose logon session the drive goes into. Windows keeps drive letters per logon session (DosDevices links "are specific for a logon session
	/// and are not shared between logon sessions", KB 3035277), and File Explorer and every app the user starts run in Explorer's logon session.
	/// Not elevated: the app's logon session is Explorer's, and a plain NetUseAdd puts the drive there.
	/// Elevated: tests on Windows 11 26H2 build 26300.10253 proved a plain NetUseAdd from the elevated process puts the drive only in the elevated logon session, where Explorer can't see it
	/// ("Z:\ is unavailable"). Tests on Windows 11 26H2 build 26300.10253 proved that a worker thread impersonating Explorer's token for the call puts it in Explorer's logon session,
	/// where Explorer, Notepad and a normal window used it, and that NetUseDel with the same token removes it.
	/// The elevated app can run as another account than Explorer's: Administrator protection elevates into a hidden account Windows keeps for the
	/// user, and elevation with another administrator's password runs it as that administrator. The accounts aren't compared: in every case the drive
	/// goes to the File Explorer of the desktop the app runs on, which is where Open as drive shows it. Windows doesn't separate administrators from
	/// each other, and a standard user only gets a drive that an administrator opened on that user's desktop, until the silo is locked.
	/// Returns Explorer's token when it is needed, or null.
	/// </summary>
	private static ShellSession? TakeExplorerToken(Identity.Token me)
	{
		if (!me.Elevated)
			return null;

		// No UAC split (UAC turned off): Explorer runs in this same logon session, so a plain mapping is Explorer's too, and Open returns null.
		try
		{
			return ShellSession.Open(me.LogonId);
		}
		catch (Exception exception) when (exception is Win32Exception or InvalidOperationException)
		{
			// No shell window (Explorer isn't running) or its token couldn't be taken.
			throw new DriveException("The app runs as administrator and couldn't reach File Explorer's session to open the drive there. Run the app without administrator rights to open silos as drives.", exception);
		}
	}

	/// <summary>
	/// Runs a drive mapping call in the logon session the drive belongs to and waits for it: with Explorer's token on a worker thread when the app is
	/// elevated, as tests on Windows 11 26H2 build 26300.10253 proved ("a worker thread impersonating Explorer's token for this one call"), so the calling thread never impersonates.
	/// </summary>
	private static T InSession<T>(ShellSession? shell, Func<T> action) =>
		shell is null ? action() : Task.Run(() => shell.Run(action)).GetAwaiter().GetResult();

	/// <summary>
	/// The same on a worker thread in every case, for the calls that wait on the network.
	/// </summary>
	private static Task<T> InSessionAsync<T>(ShellSession? shell, Func<T> action) =>
		Task.Run(() => shell is null ? action() : shell.Run(action));

	/// <summary>
	/// Starts the KDC with the first drive. Called under <see cref="gate"/>.
	/// </summary>
	private static SiloRealm StartKdc()
	{
		if (realm is not null && kdcListener is not null)
			return realm;
		SiloRealm newRealm = new(RealmName, HostNames());
		try
		{
			Kdc newKdc = new(newRealm, TraceLog.Instance);
			kdcListener = new KdcListener(newKdc, KdcAddress);
			kdc = newKdc;
		}
		catch (SocketException exception)
		{
			throw new DriveException(string.Concat("The silo drive's sign-in service couldn't start on ", KdcAddress.ToString(), " port 88: ", exception.Message), exception);
		}
		realm = newRealm;
		return newRealm;
	}

	/// <summary>
	/// Stops the KDC with the last drive, and forgets the realm's keys. Called under <see cref="gate"/>.
	/// </summary>
	private static void StopKdcIfIdle()
	{
		if (drives.Count != 0 || realm is null || realm.AccountCount != 0)
			return;
		kdcListener?.Dispose();
		kdcListener = null;
		kdc = null;
		realm = null;
	}

	/// <summary>
	/// The NetUseEnum helper the drive needs: the letters connected to one remote name in the calling thread's logon session.
	/// </summary>
	internal static unsafe partial class DriveMapping
	{
		internal const uint ErrorNotConnected = 2250;

		internal static List<string> LettersConnectedTo(string remoteName)
		{
			List<string> letters = [];
			uint resume = 0;
			uint error = NativeMethods.NetUseEnum(null, 1, out IntPtr buffer, uint.MaxValue, out uint read, out _, ref resume);

			// Windows allocates the buffer only when the call succeeds or returns ERROR_MORE_DATA; after any other error there's nothing to free.
			if (error != 0 && error != ErrorMoreData)
				return letters;
			try
			{
				USE_INFO_1* uses = (USE_INFO_1*)buffer;
				for (uint index = 0; index < read; index++)
				{
					USE_INFO_1 use = uses[index];
					if (use.ui1_local == null || use.ui1_local[0] == '\0' || use.ui1_remote == null)
						continue;
					if (string.Equals(new string(use.ui1_remote), remoteName, StringComparison.OrdinalIgnoreCase))
						letters.Add(new string(use.ui1_local));
				}
				return letters;
			}
			finally
			{
				if (buffer != IntPtr.Zero)
					_ = NativeMethods.NetApiBufferFree(buffer);
			}
		}
	}
}

#region Silo drive in the silos view

/// <summary>
/// The silo drive commands of the silos view: Open as drive, Open drive in File Explorer and Close drive in each silo's menu, Open as drive after
/// unlocking in the unlock dialog, and Remove silo drive setup and Run silo drive self-test in Settings.
/// </summary>
internal sealed partial class SecureVaultSilosVM
{
	private bool isDriveOperationActive;

	/// <summary>
	/// Opens the silo as a drive and shows it in File Explorer. When the drive is already open, only shows it.
	/// </summary>
	internal async void SiloMenuOpenAsDrive_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem silo || !AreElementsEnabled || isDriveOperationActive)
			return;

		_ = await OpenAsDriveAsync(silo);
	}

	/// <summary>
	/// Shows a silo the unlock dialog just unlocked: in File Explorer as a drive when its "Open as drive after unlocking" box was checked, otherwise
	/// in the app. When the drive doesn't open (the user declined its setup, or a message says what failed), the silo is still unlocked, so it's
	/// shown in the app instead.
	/// </summary>
	/// <param name="silo">The silo that was unlocked.</param>
	/// <param name="openAsDrive">Whether "Open as drive after unlocking" was checked.</param>
	private async Task ShowUnlockedSiloAsync(SiloItem silo, bool openAsDrive)
	{
		if (openAsDrive && await OpenAsDriveAsync(silo))
			return;

		// The silo can be locked while its drive is being opened.
		if (silo.IsUnlocked)
			BrowseSilo(silo);
	}

	/// <summary>
	/// Opens the silo as a drive and shows it in File Explorer, after the one-time setup when it's missing. When the drive is already open, only
	/// shows it. Returns true when the silo is open as a drive.
	/// </summary>
	private async Task<bool> OpenAsDriveAsync(SiloItem silo)
	{
		if (silo.Drive is SiloDrive.OpenDrive alreadyOpen)
		{
			OpenDriveInExplorer(alreadyOpen);
			return true;
		}

		if (silo.Container is not SiloContainer container)
		{
			MainInfoBar.WriteWarning("Unlock the silo first, then open it as a drive.");
			return false;
		}

		// Only a silo unlocked with "Open as drive after unlocking" checked gets here while another drive operation runs (the menu ignores the
		// click then), so the message says why the silo opens in the app instead.
		if (isDriveOperationActive)
		{
			MainInfoBar.WriteWarning(string.Concat("Another silo drive operation is still running, so \"", silo.Name, "\" wasn't opened as a drive. Open it as a drive from its menu once that's done."));
			return false;
		}

		isDriveOperationActive = true;
		try
		{
			SiloDrive.SetupState setup = await Task.Run(SiloDrive.CheckSetup);
			if (!setup.IsComplete)
			{
				if (!await ConfirmDriveSetupAsync())
					return false;

				// Without administrator rights, the app runs the setup in an elevated relaunch of itself and carries on here once it's done.
				if (Environment.IsPrivilegedProcess)
				{
					await Task.Run(SiloDrive.RunSetup);
				}
				else if (!await SiloDrive.RunSetupElevatedAsync())
				{
					MainInfoBar.WriteWarning("The one-time setup needs administrator approval, and it wasn't given, so the silo wasn't opened as a drive.");
					return false;
				}
			}

			// While the drive is open it owns the silo's catalog, and the silo's view in the app can't change anything (SiloContainer refuses), so the
			// view closes first. Everything is done in File Explorer until the drive closes.
			if (ReferenceEquals(OpenedSilo, silo))
			{
				Pages.Extras.SiloFileViewer.Close();
				CloseBrowser();
			}

			SiloDrive.OpenDrive drive = await SiloDrive.OpenAsync(container, silo.Name);

			// The silo was locked while the drive was being opened.
			if (!ReferenceEquals(silo.Container, container))
			{
				_ = SiloDrive.Close(drive);
				return false;
			}

			silo.AttachDrive(drive);

			// When a timed commit fails, the drive's changes are only in memory until a commit works, so the user is told at once instead of finding out
			// at lock, and told again when a later commit works. The volume raises both on its timer thread while it holds its lock, so they only log
			// and hand the message to the UI thread.
			if (container.DriveVolume is SiloVolume volume)
			{
				volume.CommitFailed = error =>
				{
					Logger.Write(error);
					_ = Atlas.AppDispatcher.TryEnqueue(() => MainInfoBar.WriteWarning(string.Concat("The drive of the silo \"", silo.Name, "\" couldn't save the latest changes to the silo file: ",
						error.Message, " The app keeps trying. Until a save works, those changes are only in memory and aren't safe yet.")));
				};
				volume.CommitRecovered = () =>
				{
					Logger.Write(string.Concat("Silo drive: the silo \"", silo.Name, "\" saved its changes again."));
					_ = Atlas.AppDispatcher.TryEnqueue(() => MainInfoBar.WriteSuccess(string.Concat("The drive of the silo \"", silo.Name,
						"\" saved its changes to the silo file again. The changes that couldn't be saved before are safe now.")));
				};
			}
			OpenDriveInExplorer(drive);
			MainInfoBar.WriteSuccess(string.Concat("The silo \"", silo.Name, "\" is open as drive ", drive.Letter, ". Locking the silo closes the drive at once."));
			return true;
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
			return false;
		}
		finally
		{
			isDriveOperationActive = false;
		}
	}

	internal void SiloMenuOpenDriveInExplorer_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is SiloItem { Drive: SiloDrive.OpenDrive drive })
			OpenDriveInExplorer(drive);
	}

	/// <summary>
	/// Closes the drive and keeps the silo unlocked, so its view in the app works again.
	/// </summary>
	internal void SiloMenuCloseDrive_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
	{
		if (GetSiloFromSender(sender) is not SiloItem { Drive: not null } silo || isDriveOperationActive)
			return;

		try
		{
			Exception? commitError = silo.CloseDrive();
			if (commitError is not null)
			{
				MainInfoBar.WriteError(commitError);
				return;
			}

			MainInfoBar.WriteSuccess(string.Concat("The drive of the silo \"", silo.Name, "\" is closed. The silo is still unlocked."));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// A silo that is open as a drive is shown in File Explorer instead of in the app, whose view can't work on it while the drive owns its catalog.
	/// Returns true when it was.
	/// </summary>
	private bool OpenDriveInsteadOfBrowsing(SiloItem silo)
	{
		if (silo.Drive is not SiloDrive.OpenDrive drive)
			return false;

		OpenDriveInExplorer(drive);
		MainInfoBar.WriteInfo(string.Concat("The silo \"", silo.Name, "\" is open as drive ", drive.Letter, ". Close the drive from the silo's menu to work with it in the app."));
		return true;
	}

	private void OpenDriveInExplorer(SiloDrive.OpenDrive drive)
	{
		try
		{
			SiloDrive.OpenInExplorer(drive);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private static async Task<bool> ConfirmDriveSetupAsync()
	{
		using AppControlManager.CustomUIElements.ContentDialogV2 setupDialog = new()
		{
			Title = "Set up silo drives",
			Content = new Microsoft.UI.Xaml.Controls.TextBlock
			{
				Text = string.Concat(
					"Opening silos as drives needs a one-time setup of this computer. It adds:", Environment.NewLine, Environment.NewLine,
					"\u2022 the Kerberos realm ", SiloDrive.RealmName, " with its sign-in service at ", SiloDrive.KdcAddress.ToString(), " (the KdcNames registry value),", Environment.NewLine,
					"\u2022 the names ", SiloDrive.HostName(1), " to ", SiloDrive.HostName(SiloDrive.SlotCount), " for 127.0.0.1 in the hosts file,", Environment.NewLine,
					"\u2022 their ports ", SiloDrive.Port(1).ToString(CultureInfo.CurrentCulture), " to ", SiloDrive.Port(SiloDrive.SlotCount).ToString(CultureInfo.CurrentCulture), " in the AlternativePortMappings policy of the SMB client,", Environment.NewLine,
					"\u2022 those names in the Local intranet zone for file:// paths only, so programs on the drives run without a security warning.", Environment.NewLine, Environment.NewLine,
					Environment.IsPrivilegedProcess ? string.Empty : string.Concat(Environment.NewLine, Environment.NewLine, "Windows asks for administrator approval for the setup, because these are settings of the whole computer.")),
				TextWrapping = Microsoft.UI.Xaml.TextWrapping.Wrap
			},
			PrimaryButtonText = "Set up",
			CloseButtonText = "Cancel",
			DefaultButton = Microsoft.UI.Xaml.Controls.ContentDialogButton.Primary
		};

		return await setupDialog.ShowAsync() == Microsoft.UI.Xaml.Controls.ContentDialogResult.Primary;
	}

	/// <summary>
	/// Settings, Remove silo drive setup: removes what the one-time setup added to this computer (SiloDrive.RemoveSetup). Without administrator
	/// rights, the app's elevated relaunch removes it, the same way it runs the setup. Open drives need the setup to sign in and to reach their
	/// server, so every drive has to be closed first. Opening a silo as a drive afterwards runs the setup again.
	/// </summary>
	internal async void RemoveDriveSetup_Click()
	{
		if (!AreElementsEnabled || isDriveOperationActive)
			return;

		foreach (SiloItem silo in Silos)
		{
			if (silo.Drive is not null)
			{
				MainInfoBar.WriteWarning("Close every silo drive first. Open drives need the setup to keep working.");
				return;
			}
		}

		isDriveOperationActive = true;
		try
		{
			if (!await Task.Run(SiloDrive.IsAnySetupLeft))
			{
				MainInfoBar.WriteInfo("The silo drive setup isn't on this computer, so there is nothing to remove.");
				return;
			}

			if (!await ConfirmDriveSetupRemovalAsync())
				return;

			bool approved = true;
			bool completed = await RunOperationAsync("Removing the silo drive setup...", isCancellable: false, isIndeterminate: true, async _ =>
			{
				if (Environment.IsPrivilegedProcess)
					await Task.Run(SiloDrive.RemoveSetup, CancellationToken.None);
				else
					approved = await SiloDrive.RemoveSetupElevatedAsync();
			});
			if (!completed)
				return;

			if (approved)
				MainInfoBar.WriteSuccess("The silo drive setup was removed from this computer. Opening a silo as a drive sets it up again.");
			else
				MainInfoBar.WriteWarning("Removing the silo drive setup needs administrator approval, and it wasn't given, so nothing was removed.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			isDriveOperationActive = false;
		}
	}

	private static async Task<bool> ConfirmDriveSetupRemovalAsync()
	{
		using AppControlManager.CustomUIElements.ContentDialogV2 removalDialog = new()
		{
			Title = "Remove the silo drive setup",
			Content = new Microsoft.UI.Xaml.Controls.TextBlock
			{
				Text = string.Concat(
					"This removes what the one-time setup added to this computer for silo drives:", Environment.NewLine, Environment.NewLine,
					"\u2022 the Kerberos realm ", SiloDrive.RealmName, " and the address of its sign-in service (the KdcNames registry value),", Environment.NewLine,
					"\u2022 the lines for ", SiloDrive.HostName(1), " to ", SiloDrive.HostName(SiloDrive.SlotCount), " in the hosts file,", Environment.NewLine,
					"\u2022 their ports in the AlternativePortMappings policy of the SMB client,", Environment.NewLine,
					"\u2022 their Local intranet zone entries.", Environment.NewLine, Environment.NewLine,
					"Entries the setup didn't add stay as they are, and your silos don't change. Opening a silo as a drive runs the setup again.",
					Environment.IsPrivilegedProcess ? string.Empty : string.Concat(Environment.NewLine, Environment.NewLine, "Windows asks for administrator approval, because these are settings of the whole computer.")),
				TextWrapping = Microsoft.UI.Xaml.TextWrapping.Wrap
			},
			PrimaryButtonText = "Remove",
			CloseButtonText = "Cancel",
			DefaultButton = Microsoft.UI.Xaml.Controls.ContentDialogButton.Close
		};

		return await removalDialog.ShowAsync() == Microsoft.UI.Xaml.Controls.ContentDialogResult.Primary;
	}

	/// <summary>
	/// Settings, Run silo drive self-test: runs <see cref="SiloDriveSelfTest"/> and shows its result. It only uses temporary silos of its own, never
	/// the user's silos or drives, so it can run while silos are unlocked or open as drives.
	/// </summary>
	internal async void RunDriveSelfTest_Click()
	{
		if (!AreElementsEnabled)
			return;

		string reportPath = string.Empty;
		bool completed = await RunOperationAsync("Running the silo drive self-test...", isCancellable: true, isIndeterminate: true, async cancellationToken =>
		{
			SiloDriveSelfTest.Outcome outcome = await Task.Run(() => SiloDriveSelfTest.RunAsync(cancellationToken), cancellationToken);
			if (!outcome.Passed)
				throw new SiloDrive.DriveException(string.Concat("The silo drive self-test failed, and its report is in ", outcome.ReportPath, ". What failed: ", outcome.Failure));
			reportPath = outcome.ReportPath;
		});
		if (completed)
			MainInfoBar.WriteSuccess(string.Concat("The silo drive self-test passed every check. Its report is in ", reportPath, "."));
	}
}

/// <summary>
/// The drive of an unlocked silo.
/// </summary>
internal sealed partial class SiloItem
{
	internal SiloDrive.OpenDrive? Drive { get; private set; }

	internal bool IsDriveOpen { get; private set => SP(ref field, value); }

	/// <summary>
	/// The tile's status while the drive is open, or null.
	/// </summary>
	private string? DriveStatusText => Drive is SiloDrive.OpenDrive drive ? string.Concat("Unlocked, drive ", drive.Letter) : null;

	internal void AttachDrive(SiloDrive.OpenDrive drive)
	{
		Drive = drive;
		IsDriveOpen = true;
		Refresh();
	}

	/// <summary>
	/// Closes the drive at once and commits what it changed; the silo stays unlocked. Returns the error of the final commit, or null.
	/// </summary>
	internal Exception? CloseDrive()
	{
		SiloDrive.OpenDrive? drive = Drive;
		if (drive is null)
			return null;

		Drive = null;
		IsDriveOpen = false;
		Exception? commitError = SiloDrive.Close(drive);
		Refresh();
		return commitError;
	}

	/// <summary>
	/// Called by <see cref="Lock"/> before the container is disposed. Locking never waits and never refuses: the drive closes at once even with files
	/// open on it, as tests on Windows 11 26H2 build 26300.10253 proved. Returns the error of the final commit after logging it, or null.
	/// </summary>
	private Exception? CloseDriveBeforeLock()
	{
		Exception? commitError = CloseDrive();
		if (commitError is not null)
			Logger.Write(commitError);
		return commitError;
	}
}

#endregion

/// <summary>
/// SMB2 wire format and SMB 3.1.1 keys, signing and encryption.
/// </summary>
internal static partial class SiloDrive
{
	internal static class Smb2
	{
		internal const ushort Negotiate = 0;
		internal const ushort SessionSetup = 1;
		internal const ushort Logoff = 2;
		internal const ushort TreeConnect = 3;
		internal const ushort TreeDisconnect = 4;
		internal const ushort Create = 5;
		internal const ushort Close = 6;
		internal const ushort Flush = 7;
		internal const ushort Read = 8;
		internal const ushort Write = 9;
		internal const ushort Lock = 10;
		internal const ushort Ioctl = 11;
		internal const ushort Cancel = 12;
		internal const ushort Echo = 13;
		internal const ushort QueryDirectory = 14;
		internal const ushort ChangeNotify = 15;
		internal const ushort QueryInfo = 16;
		internal const ushort SetInfo = 17;
		internal const ushort OplockBreak = 18;

		internal const int HeaderSize = 64;
		internal const int TransformHeaderSize = 52;

		internal const uint FlagServerToRedirector = 0x00000001;
		internal const uint FlagAsync = 0x00000002;
		internal const uint FlagRelated = 0x00000004;
		internal const uint FlagSigned = 0x00000008;

		internal const ushort Dialect311 = 0x0311;

		internal const ushort ContextPreauthIntegrity = 1;
		internal const ushort ContextEncryption = 2;
		internal const ushort ContextCompression = 3;
		internal const ushort ContextNetName = 5;
		internal const ushort ContextTransport = 6;
		internal const ushort ContextRdmaTransform = 7;
		internal const ushort ContextSigning = 8;

		internal const ushort HashSha512 = 1;
		internal const ushort CipherAes256Gcm = 4;
		internal const ushort SigningAesGmac = 2;

		internal const ushort SessionFlagEncryptData = 0x0004;

		internal const byte ShareTypeDisk = 0x01;
		internal const byte ShareTypePipe = 0x02;

		internal const uint ShareFlagEncryptData = 0x00008000;
		internal const uint ShareFlagNoCaching = 0x00000030;

		internal const uint GlobalCapLargeMtu = 0x00000004;

		internal const uint FileAllAccess = 0x001F01FF;

		internal static ReadOnlySpan<byte> ProtocolId => [0xFE, (byte)'S', (byte)'M', (byte)'B'];

		internal static ReadOnlySpan<byte> TransformProtocolId => [0xFD, (byte)'S', (byte)'M', (byte)'B'];

		internal static string CommandName(ushort command) => command switch
		{
			Negotiate => "NEGOTIATE",
			SessionSetup => "SESSION_SETUP",
			Logoff => "LOGOFF",
			TreeConnect => "TREE_CONNECT",
			TreeDisconnect => "TREE_DISCONNECT",
			Create => "CREATE",
			Close => "CLOSE",
			Flush => "FLUSH",
			Read => "READ",
			Write => "WRITE",
			Lock => "LOCK",
			Ioctl => "IOCTL",
			Cancel => "CANCEL",
			Echo => "ECHO",
			QueryDirectory => "QUERY_DIRECTORY",
			ChangeNotify => "CHANGE_NOTIFY",
			QueryInfo => "QUERY_INFO",
			SetInfo => "SET_INFO",
			OplockBreak => "OPLOCK_BREAK",
			_ => "command " + command.ToString(CultureInfo.InvariantCulture)
		};

		internal static string CipherName(ushort cipher) => cipher switch
		{
			1 => "AES-128-CCM",
			2 => "AES-128-GCM",
			3 => "AES-256-CCM",
			4 => "AES-256-GCM",
			_ => "cipher " + cipher.ToString(CultureInfo.InvariantCulture)
		};

		internal static string SigningName(ushort algorithm) => algorithm switch
		{
			0 => "HMAC-SHA256",
			1 => "AES-CMAC",
			2 => "AES-GMAC",
			_ => "algorithm " + algorithm.ToString(CultureInfo.InvariantCulture)
		};

		internal static int Align8(int value) => (value + 7) & ~7;
	}

	/// <summary>
	/// The NTSTATUS values the server sends.
	/// </summary>
	internal static class NtStatus
	{
		internal const uint Success = 0x00000000;
		internal const uint Pending = 0x00000103;
		internal const uint NotifyCleanup = 0x0000010B;
		internal const uint NotifyEnumDir = 0x0000010C;
		internal const uint BufferOverflow = 0x80000005;
		internal const uint NoMoreFiles = 0x80000006;
		internal const uint Unsuccessful = 0xC0000001;
		internal const uint InvalidInfoClass = 0xC0000003;
		internal const uint InfoLengthMismatch = 0xC0000004;
		internal const uint InvalidParameter = 0xC000000D;
		internal const uint NoSuchFile = 0xC000000F;
		internal const uint InvalidDeviceRequest = 0xC0000010;
		internal const uint EndOfFile = 0xC0000011;
		internal const uint MoreProcessingRequired = 0xC0000016;
		internal const uint AccessDenied = 0xC0000022;
		internal const uint BufferTooSmall = 0xC0000023;
		internal const uint ObjectNameInvalid = 0xC0000033;
		internal const uint ObjectNameNotFound = 0xC0000034;
		internal const uint ObjectPathNotFound = 0xC000003A;
		internal const uint LockNotGranted = 0xC0000055;
		internal const uint LogonFailure = 0xC000006D;
		internal const uint NotSupported = 0xC00000BB;
		internal const uint NetworkNameDeleted = 0xC00000C9;
		internal const uint BadNetworkName = 0xC00000CC;
		internal const uint FileClosed = 0xC0000128;
		internal const uint Cancelled = 0xC0000120;
		internal const uint UserSessionDeleted = 0xC0000203;
		internal const uint NotFound = 0xC0000225;
		internal const uint NotAReparsePoint = 0xC0000275;

		internal static bool IsError(uint status) => status >= 0xC0000000;

		internal static string Name(uint status) => status switch
		{
			Success => "SUCCESS",
			Pending => "PENDING",
			NotifyCleanup => "NOTIFY_CLEANUP",
			NotifyEnumDir => "NOTIFY_ENUM_DIR",
			BufferOverflow => "BUFFER_OVERFLOW",
			NoMoreFiles => "NO_MORE_FILES",
			Unsuccessful => "UNSUCCESSFUL",
			InvalidInfoClass => "INVALID_INFO_CLASS",
			InfoLengthMismatch => "INFO_LENGTH_MISMATCH",
			InvalidParameter => "INVALID_PARAMETER",
			NoSuchFile => "NO_SUCH_FILE",
			InvalidDeviceRequest => "INVALID_DEVICE_REQUEST",
			EndOfFile => "END_OF_FILE",
			MoreProcessingRequired => "MORE_PROCESSING_REQUIRED",
			AccessDenied => "ACCESS_DENIED",
			BufferTooSmall => "BUFFER_TOO_SMALL",
			ObjectNameInvalid => "OBJECT_NAME_INVALID",
			ObjectNameNotFound => "OBJECT_NAME_NOT_FOUND",
			0xC0000035 => "OBJECT_NAME_COLLISION",
			ObjectPathNotFound => "OBJECT_PATH_NOT_FOUND",
			0xC0000043 => "SHARING_VIOLATION",
			0xC0000054 => "FILE_LOCK_CONFLICT",
			LockNotGranted => "LOCK_NOT_GRANTED",
			0xC0000056 => "DELETE_PENDING",
			LogonFailure => "LOGON_FAILURE",
			0xC00000BA => "FILE_IS_A_DIRECTORY",
			NotSupported => "NOT_SUPPORTED",
			NetworkNameDeleted => "NETWORK_NAME_DELETED",
			BadNetworkName => "BAD_NETWORK_NAME",
			0xC0000101 => "DIRECTORY_NOT_EMPTY",
			0xC0000103 => "NOT_A_DIRECTORY",
			Cancelled => "CANCELLED",
			FileClosed => "FILE_CLOSED",
			UserSessionDeleted => "USER_SESSION_DELETED",
			NotFound => "NOT_FOUND",
			NotAReparsePoint => "NOT_A_REPARSE_POINT",
			_ => "0x" + status.ToString("X8", CultureInfo.InvariantCulture)
		};
	}

	/// <summary>
	/// The fields of a 64-byte SMB2 header.
	/// </summary>
	internal sealed class SmbHeader
	{
		internal ushort CreditCharge { get; init; }

		internal ushort Command { get; init; }

		internal ushort Credits { get; init; }

		internal uint Flags { get; init; }

		internal uint NextCommand { get; init; }

		internal ulong MessageId { get; init; }

		internal ulong AsyncId { get; init; }

		internal uint TreeId { get; init; }

		internal ulong SessionId { get; init; }

		internal bool IsAsync => (Flags & Smb2.FlagAsync) != 0;

		internal bool IsRelated => (Flags & Smb2.FlagRelated) != 0;

		internal static SmbHeader Read(ReadOnlySpan<byte> message)
		{
			if (message.Length < Smb2.HeaderSize || !message[..4].SequenceEqual(Smb2.ProtocolId) || BinaryPrimitives.ReadUInt16LittleEndian(message[4..]) != Smb2.HeaderSize)
				throw new FormatException("Not an SMB2 message.");
			uint flags = BinaryPrimitives.ReadUInt32LittleEndian(message[16..]);
			bool isAsync = (flags & Smb2.FlagAsync) != 0;
			return new SmbHeader
			{
				CreditCharge = BinaryPrimitives.ReadUInt16LittleEndian(message[6..]),
				Command = BinaryPrimitives.ReadUInt16LittleEndian(message[12..]),
				Credits = BinaryPrimitives.ReadUInt16LittleEndian(message[14..]),
				Flags = flags,
				NextCommand = BinaryPrimitives.ReadUInt32LittleEndian(message[20..]),
				MessageId = BinaryPrimitives.ReadUInt64LittleEndian(message[24..]),
				AsyncId = isAsync ? BinaryPrimitives.ReadUInt64LittleEndian(message[32..]) : 0,
				TreeId = isAsync ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(message[36..]),
				SessionId = BinaryPrimitives.ReadUInt64LittleEndian(message[40..])
			};
		}
	}

	/// <summary>
	/// One request out of a possibly compounded message, with its whole bytes so that offsets measured from the header work.
	/// </summary>
	internal sealed class SmbRequest(SmbHeader header, ReadOnlyMemory<byte> message, SmbSession? encryptedBy)
	{
		internal SmbHeader Header { get; } = header;

		internal ReadOnlyMemory<byte> Message { get; } = message;

		internal SmbSession? EncryptedBy { get; } = encryptedBy;

		internal ReadOnlySpan<byte> Body => Message.Span[Smb2.HeaderSize..];

		internal ushort U16(int bodyOffset) => BinaryPrimitives.ReadUInt16LittleEndian(Body[bodyOffset..]);

		internal uint U32(int bodyOffset) => BinaryPrimitives.ReadUInt32LittleEndian(Body[bodyOffset..]);

		internal ulong U64(int bodyOffset) => BinaryPrimitives.ReadUInt64LittleEndian(Body[bodyOffset..]);

		internal byte U8(int bodyOffset) => Body[bodyOffset];

		/// <summary>
		/// A buffer given by an offset from the start of the header and a length, checked against the message size.
		/// </summary>
		internal ReadOnlySpan<byte> Slice(uint offsetFromHeader, uint length)
		{
			if (length == 0)
				return [];
			if (offsetFromHeader > Message.Length || length > Message.Length - offsetFromHeader)
				throw new FormatException("A buffer reaches past the end of the message.");
			return Message.Span.Slice((int)offsetFromHeader, (int)length);
		}
	}

	/// <summary>
	/// One response. The header is filled in when the message is put together.
	/// </summary>
	internal sealed class SmbResponse
	{
		internal required SmbHeader Request { get; init; }

		internal uint Status { get; init; }

		internal required ReadOnlyMemory<byte> Body { get; init; }

		internal uint TreeId { get; init; }

		internal ulong SessionId { get; init; }

		internal ulong AsyncId { get; init; }

		internal bool IsAsync { get; init; }

		internal ushort Credits { get; init; } = 1;

		/// <summary>
		/// The key to sign this response with when it isn't encrypted, or null to leave it unsigned.
		/// It wraps the session's key array (SmbSession.SigningKey), not a copy, so the session's Dispose still wipes the only copy.
		/// </summary>
		internal ReadOnlyMemory<byte>? SigningKey { get; set; }

		internal byte[] ToBytes(uint nextCommand, int paddedLength)
		{
			byte[] message = new byte[Math.Max(paddedLength, Smb2.HeaderSize + Body.Length)];
			Span<byte> span = message;
			Smb2.ProtocolId.CopyTo(span);
			BinaryPrimitives.WriteUInt16LittleEndian(span[4..], Smb2.HeaderSize);
			BinaryPrimitives.WriteUInt16LittleEndian(span[6..], Request.CreditCharge);
			BinaryPrimitives.WriteUInt32LittleEndian(span[8..], Status);
			BinaryPrimitives.WriteUInt16LittleEndian(span[12..], Request.Command);
			BinaryPrimitives.WriteUInt16LittleEndian(span[14..], Credits);
			uint flags = Smb2.FlagServerToRedirector | (Request.Flags & Smb2.FlagRelated);
			if (IsAsync)
				flags |= Smb2.FlagAsync;
			BinaryPrimitives.WriteUInt32LittleEndian(span[16..], flags);
			BinaryPrimitives.WriteUInt32LittleEndian(span[20..], nextCommand);
			BinaryPrimitives.WriteUInt64LittleEndian(span[24..], Request.MessageId);
			if (IsAsync)
				BinaryPrimitives.WriteUInt64LittleEndian(span[32..], AsyncId);
			else
				BinaryPrimitives.WriteUInt32LittleEndian(span[36..], TreeId);
			BinaryPrimitives.WriteUInt64LittleEndian(span[40..], SessionId);
			Body.Span.CopyTo(span[Smb2.HeaderSize..]);
			return message;
		}

		/// <summary>
		/// The SMB2 ERROR response body, optionally with error data such as the size a too-small buffer needed.
		/// </summary>
		internal static byte[] ErrorBody(ReadOnlySpan<byte> errorData = default)
		{
			byte[] body = new byte[8 + Math.Max(1, errorData.Length)];
			BinaryPrimitives.WriteUInt16LittleEndian(body, 9);
			BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4), (uint)errorData.Length);
			errorData.CopyTo(body.AsSpan(8));
			return body;
		}
	}

	/// <summary>
	/// A small little-endian buffer builder for response bodies.
	/// </summary>
	internal sealed class ByteWriter
	{
		private byte[] buffer = new byte[128];

		internal int Length { get; private set; }

		internal ReadOnlySpan<byte> Written => buffer.AsSpan(0, Length);

		private Span<byte> Take(int count)
		{
			if (Length + count > buffer.Length)
				Array.Resize(ref buffer, Math.Max(buffer.Length * 2, Length + count));
			Span<byte> span = buffer.AsSpan(Length, count);
			Length += count;
			return span;
		}

		internal ByteWriter U8(byte value)
		{
			Take(1)[0] = value;
			return this;
		}

		internal ByteWriter U16(ushort value)
		{
			BinaryPrimitives.WriteUInt16LittleEndian(Take(2), value);
			return this;
		}

		internal ByteWriter U32(uint value)
		{
			BinaryPrimitives.WriteUInt32LittleEndian(Take(4), value);
			return this;
		}

		internal ByteWriter U64(ulong value)
		{
			BinaryPrimitives.WriteUInt64LittleEndian(Take(8), value);
			return this;
		}

		internal ByteWriter Bytes(ReadOnlySpan<byte> value)
		{
			value.CopyTo(Take(value.Length));
			return this;
		}

		internal ByteWriter Zeros(int count)
		{
			Take(count).Clear();
			return this;
		}

		/// <summary>
		/// Pads to a multiple of the alignment. Bodies start right after the 64-byte header, so this also aligns offsets measured from the header.
		/// </summary>
		internal ByteWriter Align(int alignment)
		{
			int padding = (alignment - (Length % alignment)) % alignment;
			return Zeros(padding);
		}

		internal void PatchU16(int at, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(at), value);

		internal void PatchU32(int at, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(at), value);

		internal byte[] ToArray() => buffer.AsSpan(0, Length).ToArray();
	}

	internal static class SmbCrypto
	{
		/// <summary>
		/// The L of the signing key's KDF. [MS-SMB2] 3.1.4.2 sets the KDF's L to 256 for every key when the cipher is AES-256, while it defines the signing key as 128 bits, and implementations read it differently:
		/// the Linux client uses L = 256 for every key with an AES-256 cipher and keeps the first 16 bytes for signing. This server uses L = 128, the signing key's own length,
		/// which Windows' SMB client accepted in every test on Windows 11 26H2 build 26300.10253.
		/// </summary>
		internal const int SigningKeyBits = 128;

		/// <summary>
		/// SP800-108 counter mode with HMAC-SHA256. The label includes its terminating null, as [MS-SMB2] 3.1.4.2 says, and the KDF adds the 0x00 separator after it.
		/// </summary>
		internal static byte[] Derive(ReadOnlySpan<byte> key, string label, ReadOnlySpan<byte> context, int length) =>
			SP800108HmacCounterKdf.DeriveBytes(key, HashAlgorithmName.SHA256, Encoding.ASCII.GetBytes(label + "\0"), context, length);

		/// <summary>
		/// The next pre-authentication integrity hash: SHA-512 of the previous hash followed by the whole message.
		/// </summary>
		internal static byte[] Preauth(ReadOnlySpan<byte> previous, ReadOnlySpan<byte> message)
		{
			using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
			hash.AppendData(previous);
			hash.AppendData(message);
			return hash.GetHashAndReset();
		}

		/// <summary>
		/// Signs one message with AES-GMAC: AES-GCM with no plaintext over the whole message, signature field zeroed.
		/// The 12-byte nonce is the MessageId and then 4 bytes whose lowest bit is 1 for the server and whose next bit is 1 for CANCEL.
		/// </summary>
		internal static void SignGmac(ReadOnlySpan<byte> signingKey, Span<byte> message, bool fromServer)
		{
			message.Slice(48, 16).Clear();
			BinaryPrimitives.WriteUInt32LittleEndian(message[16..], BinaryPrimitives.ReadUInt32LittleEndian(message[16..]) | Smb2.FlagSigned);
			Span<byte> nonce = stackalloc byte[12];
			message.Slice(24, 8).CopyTo(nonce);
			uint role = fromServer ? 1u : 0u;
			if (BinaryPrimitives.ReadUInt16LittleEndian(message[12..]) == Smb2.Cancel)
				role |= 2;
			BinaryPrimitives.WriteUInt32LittleEndian(nonce[8..], role);
			Span<byte> tag = stackalloc byte[16];
			using AesGcm gcm = new(signingKey, 16);
			gcm.Encrypt(nonce, [], [], tag, message);
			tag.CopyTo(message.Slice(48, 16));
		}
	}

	/// <summary>
	/// One authenticated SMB session: its keys, its trees and its pre-authentication hash until it's set up.
	/// </summary>
	internal sealed partial class SmbSession : IDisposable
	{
		private readonly byte[] noncePrefix = RandomNumberGenerator.GetBytes(4);
		private readonly Lock gate = new();
		private long nonceCounter;
		private AesGcm? encryptor;
		private AesGcm? decryptor;
		private byte[]? signingKey;

		internal SmbSession(ulong id, byte[] preauth)
		{
			Id = id;
			PreauthHash = preauth;
		}

		internal ulong Id { get; }

		internal ReadOnlyMemory<byte> PreauthHash { get; set; }

		internal bool Established { get; private set; }

		/// <summary>
		/// The 16-byte signing key, empty until Establish. Read-only for everyone else; the session keeps the array so that Dispose can wipe it.
		/// </summary>
		internal ReadOnlyMemory<byte> SigningKey => signingKey;

		internal string Client { get; set; } = string.Empty;

		internal HashSet<uint> Trees { get; } = [];

		/// <summary>
		/// The trees that are IPC$, the named pipe share. They take Windows' DFS referral requests and pipe opens, never files.
		/// </summary>
		internal HashSet<uint> PipeTrees { get; } = [];

		/// <summary>
		/// Derives the session's keys from the Kerberos session key and the final pre-authentication hash ([MS-SMB2] 3.3.5.5.3).
		/// SigningKey comes from the first 16 bytes of the key and is 16 bytes (see SmbCrypto.SigningKeyBits). With an AES-256 cipher the encryption keys come from the full key and are 32 bytes.
		/// </summary>
		internal void Establish(ReadOnlySpan<byte> gssKey)
		{
			Span<byte> sessionKey = stackalloc byte[16];
			gssKey[..Math.Min(16, gssKey.Length)].CopyTo(sessionKey);
			byte[] signing = SmbCrypto.Derive(sessionKey, "SMBSigningKey", PreauthHash.Span, SmbCrypto.SigningKeyBits / 8);
			signingKey = signing.AsSpan(0, 16).ToArray();
			CryptographicOperations.ZeroMemory(signing);
			byte[] serverOut = SmbCrypto.Derive(gssKey, "SMBS2CCipherKey", PreauthHash.Span, 32);
			byte[] serverIn = SmbCrypto.Derive(gssKey, "SMBC2SCipherKey", PreauthHash.Span, 32);
			encryptor = new AesGcm(serverOut, 16);
			decryptor = new AesGcm(serverIn, 16);
			CryptographicOperations.ZeroMemory(serverOut);
			CryptographicOperations.ZeroMemory(serverIn);
			CryptographicOperations.ZeroMemory(sessionKey);
			Established = true;
		}

		/// <summary>
		/// Wraps a message, or a compounded chain, in an SMB2 TRANSFORM_HEADER with AES-256-GCM. The header from Nonce to SessionId is the additional authenticated data.
		/// </summary>
		internal byte[] Encrypt(ReadOnlySpan<byte> plaintext)
		{
			byte[] output = new byte[Smb2.TransformHeaderSize + plaintext.Length];
			Span<byte> span = output;
			Smb2.TransformProtocolId.CopyTo(span);
			Span<byte> nonce = span.Slice(20, 12);
			noncePrefix.CopyTo(nonce);
			BinaryPrimitives.WriteInt64LittleEndian(nonce[4..], Interlocked.Increment(ref nonceCounter));
			BinaryPrimitives.WriteUInt32LittleEndian(span[36..], (uint)plaintext.Length);
			BinaryPrimitives.WriteUInt16LittleEndian(span[42..], 1);
			BinaryPrimitives.WriteUInt64LittleEndian(span[44..], Id);
			lock (gate)
			{
				// Only an established session encrypts; one without keys yet is a bug in the server, not something a client can cause.
				AesGcm aes = encryptor ?? throw new InvalidOperationException("The SMB session has no keys yet.");
				aes.Encrypt(nonce, plaintext, span[Smb2.TransformHeaderSize..], span.Slice(4, 16), span.Slice(20, 32));
			}
			return output;
		}

		/// <summary>
		/// Unwraps an encrypted message. Returns null when it doesn't authenticate.
		/// </summary>
		internal byte[]? Decrypt(ReadOnlySpan<byte> message)
		{
			if (message.Length < Smb2.TransformHeaderSize + Smb2.HeaderSize || BinaryPrimitives.ReadUInt16LittleEndian(message[42..]) != 1)
				return null;
			uint size = BinaryPrimitives.ReadUInt32LittleEndian(message[36..]);
			if (size != message.Length - Smb2.TransformHeaderSize)
				return null;
			byte[] plaintext = new byte[size];
			try
			{
				lock (gate)
				{
					// A client can send an encrypted message for a session that has no keys yet; it gets the same answer as one that doesn't authenticate.
					if (decryptor is not AesGcm aes)
						return null;
					aes.Decrypt(message.Slice(20, 12), message[Smb2.TransformHeaderSize..], message.Slice(4, 16), plaintext, message.Slice(20, 32));
				}
			}
			catch (AuthenticationTagMismatchException)
			{
				return null;
			}
			return plaintext;
		}

		public void Dispose()
		{
			encryptor?.Dispose();
			decryptor?.Dispose();
			if (signingKey is not null)
				CryptographicOperations.ZeroMemory(signingKey);
		}
	}

	internal sealed class RequestTally
	{
		private readonly Lock gate = new();
		private readonly Dictionary<string, int> counts = new(StringComparer.Ordinal);

		/// <summary>
		/// Counts one request of a kind. Returns true the first time the kind comes up, so the console can show each kind once and the trace every time.
		/// </summary>
		internal bool Add(string kind)
		{
			lock (gate)
			{
				_ = counts.TryGetValue(kind, out int count);
				counts[kind] = count + 1;
				return count == 0;
			}
		}
	}
}

/// <summary>
/// The SMB 3.1.1 server side of one connection.
/// </summary>
internal static partial class SiloDrive
{
	internal sealed class SiloShare(string name, SiloVolume volume, SiloRealmAccount account, byte[] serverGuid)
	{
		internal string Name => name;

		/// <summary>
		/// The server GUID the slot's server answers NEGOTIATE with. See SmbConnection.
		/// </summary>
		internal ReadOnlyMemory<byte> ServerGuid => serverGuid;

		internal SiloVolume Volume => volume;

		internal SiloRealmAccount Account => account;
	}

	/// <summary>
	/// One file or folder the client has open.
	/// </summary>
	internal sealed class SmbOpen
	{
		internal required ulong Id { get; init; }

		internal required SiloOpen File { get; init; }

		/// <summary>
		/// The name the client opened it by, for the trace.
		/// </summary>
		internal required string Path { get; init; }

		internal required bool IsDirectory { get; init; }

		internal required ulong SessionId { get; init; }

		internal required uint TreeId { get; init; }

		internal PendingNotify? Notify { get; set; }
	}

	/// <summary>
	/// A CHANGE_NOTIFY that waits for something in a folder (or, with WATCH_TREE, below it) to change. The silo's volume reports every folder whose
	/// content changed, so no file system watcher is needed.
	/// </summary>
	internal sealed class PendingNotify
	{
		private int completed;

		internal required ulong AsyncId { get; init; }

		internal required SmbHeader Request { get; init; }

		internal required SmbSession Session { get; init; }

		internal required SmbOpen Open { get; init; }

		internal required SiloNode Folder { get; init; }

		internal required bool WatchTree { get; init; }

		internal bool TryComplete() => Interlocked.Exchange(ref completed, 1) == 0;
	}

	/// <summary>
	/// One SMB 3.1.1 connection on one TCP connection with the Direct TCP framing. Requests are handled one message at a time; CHANGE_NOTIFY answers later on its own.
	/// </summary>
	internal sealed partial class SmbConnection : IAsyncDisposable
	{
		internal const int MaxIo = 1 << 20;
		private const int MaxFrame = 4 * MaxIo;

		// The SMB1 NEGOTIATE Windows opens a connection with: protocol 0xFF 'SMB', command 0x72; and the SMB2 wildcard dialect that answers it.
		private const byte Smb1Negotiate = 0x72;
		private const int Smb1HeaderSize = 32;
		private const ushort DialectWildcard = 0x02FF;
		private const ushort TreeConnectExtensionPresent = 0x0004;

		// Windows remembers the GUID each server name answered with and drops a later connection whose NEGOTIATE response names another one ([MS-SMB2] 3.2.5.2);
		// the tests (on Windows 11 26H2 build 26300.10253) saw a second run in the same Windows session fail when it changed. So each slot's server name keeps one GUID for good (SiloDrive.ServerGuid):
		// the same across runs, and different between slots, so Windows never takes two slots for one server.

		private readonly Stream stream;
		private readonly SiloRealm realm;
		private readonly SiloShare share;
		private readonly TraceLog log;
		private readonly RequestTally tally;
		private readonly ListenerCounters? counters;
		private readonly SemaphoreSlim sendLock = new(1, 1);
		private readonly Lock gate = new();
		private readonly Dictionary<ulong, SmbSession> sessions = [];
		private readonly Dictionary<ulong, SmbOpen> opens = [];
		private readonly Dictionary<ulong, PendingNotify> notifies = [];
		private readonly List<SmbSession> retired = [];
		private byte[] connectionPreauth = new byte[64];
		private bool negotiated;
		private long nextId;
		private int nextTree;

		internal SmbConnection(Stream stream, SiloRealm realm, SiloShare share, TraceLog log, RequestTally tally, ListenerCounters? counters = null)
		{
			this.stream = stream;
			this.realm = realm;
			this.share = share;
			this.log = log;
			this.tally = tally;
			this.counters = counters;
		}

		internal async Task RunAsync(CancellationToken cancel)
		{
			byte[] head = new byte[4];
			bool first = true;
			while (!cancel.IsCancellationRequested)
			{
				int got = await stream.ReadAtLeastAsync(head, 4, throwOnEndOfStream: false, cancel);
				if (got < 4)
					return;
				if (head[0] != 0)
					throw new InvalidDataException($"The connection doesn't carry the Direct TCP framing SMB uses: first bytes {Convert.ToHexString(head)}.");
				int length = (head[1] << 16) | (head[2] << 8) | head[3];
				if (length < 4 || length > MaxFrame)
					throw new InvalidDataException($"A {length}-byte SMB message is out of range.");
				byte[] frame = new byte[length];
				await stream.ReadExactlyAsync(frame, cancel);

				// Windows starts a connection to a server it hasn't talked to with an SMB1 NEGOTIATE; anything after that is SMB2.
				if (frame[0] == 0xFF && frame.AsSpan(1, 3).SequenceEqual("SMB"u8))
				{
					if (!first)
						throw new InvalidDataException("An SMB1 message came after the connection had started.");
					await HandleSmb1NegotiateAsync(frame);
				}
				else if (length < Smb2.HeaderSize)
				{
					throw new InvalidDataException($"A {length}-byte message is too short for SMB2: {Convert.ToHexString(frame)}.");
				}
				else
				{
					await HandleFrameAsync(frame);
				}
				first = false;
			}
		}

		/// <summary>
		/// The SMB1 NEGOTIATE Windows opens a connection with when it doesn't know the server yet ([MS-SMB2] 3.3.5.3.1). Its dialects include "SMB 2.???",
		/// so the answer is an SMB2 NEGOTIATE response with the wildcard dialect 0x02FF, and Windows follows with an SMB2 NEGOTIATE (message ID 1) that picks SMB 3.1.1.
		/// Neither message goes into the pre-authentication hash, which starts with that SMB2 NEGOTIATE.
		/// </summary>
		private async Task HandleSmb1NegotiateAsync(byte[] frame)
		{
			List<string> dialects = Smb1Dialects(frame);
			string offered = string.Join(", ", dialects.Select(dialect => '"' + dialect + '"'));
			log.Line($"   SMB <- SMB1 NEGOTIATE, how Windows opens a connection to a server it doesn't know yet: dialects {offered}");
			if (!dialects.Contains("SMB 2.???"))
			{
				log.Line("   SMB -> refused: without \"SMB 2.???\" the connection can't go on to SMB 3.1.1.", ConsoleColor.Red);
				throw new InvalidDataException("The SMB1 NEGOTIATE doesn't offer SMB 2.???.");
			}
			byte[] hint = Spnego.ServerHint();
			ByteWriter body = new();
			_ = body.U16(65).U16(0x0003).U16(DialectWildcard).U16(0).Bytes(share.ServerGuid.Span).U32(Smb2.GlobalCapLargeMtu).U32(MaxIo).U32(MaxIo).U32(MaxIo);
			_ = body.U64((ulong)DateTime.UtcNow.ToFileTimeUtc()).U64(0);
			_ = body.U16(Smb2.HeaderSize + 64).U16((ushort)hint.Length).U32(0);
			_ = body.Bytes(hint);
			SmbResponse response = new()
			{
				Request = new SmbHeader { Command = Smb2.Negotiate, MessageId = 0 },
				Body = body.ToArray(),
				Credits = 1
			};
			await SendAsync(response.ToBytes(0, 0), null);
			log.Line("   SMB -> SMB2 NEGOTIATE with the wildcard dialect 0x02FF: Windows now sends an SMB2 NEGOTIATE", ConsoleColor.Green);
		}

		private async Task HandleFrameAsync(byte[] frame)
		{
			bool afterSignIn;
			lock (gate)
				afterSignIn = sessions.Values.Any(item => item.Established);
			if (afterSignIn)
				counters?.RequestAfterSignIn();
			SmbSession? encryptedBy = null;
			byte[] plain = frame;
			if (frame.AsSpan(0, 4).SequenceEqual(Smb2.TransformProtocolId))
			{
				ulong sessionId = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(44));
				SmbSession? session;
				lock (gate)
					_ = sessions.TryGetValue(sessionId, out session);
				if (session is null || !session.Established)
					throw new InvalidDataException("An encrypted message names a session that isn't set up.");
				plain = session.Decrypt(frame) ?? throw new InvalidDataException("An encrypted message didn't decrypt. The keys on both sides differ.");
				encryptedBy = session;
			}
			else if (!frame.AsSpan(0, 4).SequenceEqual(Smb2.ProtocolId))
			{
				throw new InvalidDataException($"Unexpected message type {Convert.ToHexString(frame.AsSpan(0, 4))}.");
			}

			List<SmbResponse> responses = [];
			ChainState chain = new();
			int offset = 0;
			while (true)
			{
				SmbHeader header = SmbHeader.Read(plain.AsSpan(offset));
				int length = header.NextCommand == 0 ? plain.Length - offset : (int)header.NextCommand;
				if (length < Smb2.HeaderSize || offset + length > plain.Length)
					throw new InvalidDataException("A compounded request has a bad NextCommand.");
				SmbRequest request = new(header, plain.AsMemory(offset, length), encryptedBy);
				SmbResponse? response;
				try
				{
					response = Dispatch(request, chain);
				}
				catch (Exception exception) when (exception is FormatException or ArgumentException or IOException or OverflowException or InvalidOperationException)
				{
					log.Detail($"   SMB: {Smb2.CommandName(header.Command)} failed inside the server: {exception.Message}");
					response = Error(request, NtStatus.InvalidParameter);
				}
				if (response is not null)
				{
					chain.Status = response.Status;
					responses.Add(response);
				}
				if (header.NextCommand == 0)
					break;
				offset += length;
			}
			if (responses.Count > 0)
				await SendAsync(Assemble(responses), encryptedBy);
		}

		/// <summary>
		/// What the requests in one compounded chain share: the last status, and the file, session and tree a related request means by its placeholder values.
		/// </summary>
		private sealed class ChainState
		{
			internal uint Status { get; set; }

			internal ulong FileId { get; set; } = ulong.MaxValue;

			internal ulong SessionId { get; set; }

			internal uint TreeId { get; set; }
		}

		private static byte[] Assemble(List<SmbResponse> responses)
		{
			using MemoryStream chain = new();
			for (int index = 0; index < responses.Count; index++)
			{
				SmbResponse response = responses[index];
				bool last = index == responses.Count - 1;
				int length = Smb2.HeaderSize + response.Body.Length;
				int padded = last ? length : Smb2.Align8(length);
				byte[] message = response.ToBytes(last ? 0u : (uint)padded, padded);
				if (response.SigningKey is ReadOnlyMemory<byte> signingKey)
					SmbCrypto.SignGmac(signingKey.Span, message, fromServer: true);
				chain.Write(message);
			}
			return chain.ToArray();
		}

		private async Task SendAsync(byte[] message, SmbSession? encryptFor)
		{
			byte[] payload = encryptFor is null ? message : encryptFor.Encrypt(message);
			byte[] frame = new byte[4 + payload.Length];

			// The Direct TCP header: a zero byte and the 24-bit length, big-endian. The length is below MaxFrame, so writing it as a 32-bit big-endian
			// number leaves the first byte zero.
			BinaryPrimitives.WriteInt32BigEndian(frame, payload.Length);
			payload.CopyTo(frame, 4);
			await sendLock.WaitAsync();
			try
			{
				await stream.WriteAsync(frame);
				await stream.FlushAsync();
			}
			finally
			{
				_ = sendLock.Release();
			}
		}

		private static SmbResponse Respond(SmbRequest request, ByteWriter body, uint status = NtStatus.Success, uint? treeId = null, ulong? sessionId = null) => new()
		{
			Request = request.Header,
			Status = status,
			Body = body.ToArray(),
			TreeId = treeId ?? request.Header.TreeId,
			SessionId = sessionId ?? request.Header.SessionId,
			Credits = Math.Max((ushort)1, request.Header.Credits)
		};

		private static SmbResponse Error(SmbRequest request, uint status, ReadOnlySpan<byte> errorData = default) => new()
		{
			Request = request.Header,
			Status = status,
			Body = SmbResponse.ErrorBody(errorData),
			TreeId = request.Header.TreeId,
			SessionId = request.Header.SessionId,
			Credits = Math.Max((ushort)1, request.Header.Credits)
		};

		private SmbResponse? Dispatch(SmbRequest request, ChainState chain)
		{
			SmbHeader header = request.Header;
			if (header.IsRelated && NtStatus.IsError(chain.Status))
				return Error(request, chain.Status);
			if (!negotiated && header.Command != Smb2.Negotiate)
				throw new InvalidDataException("The first request wasn't NEGOTIATE.");
			switch (header.Command)
			{
				case Smb2.Negotiate:
					return HandleNegotiate(request);
				case Smb2.SessionSetup:
					return HandleSessionSetup(request);
				case Smb2.Cancel:
					HandleCancel(request);
					return null;
				case Smb2.Echo:
					return Respond(request, new ByteWriter().U16(4).U16(0));
				default:
					break;
			}

			ulong sessionId = header.IsRelated && header.SessionId == ulong.MaxValue ? chain.SessionId : header.SessionId;
			SmbSession? session;
			lock (gate)
				_ = sessions.TryGetValue(sessionId, out session);
			if (session is null || !session.Established)
				return Error(request, NtStatus.UserSessionDeleted);

			// Every request after sign-in must arrive encrypted with this session's key, because the session requires encryption.
			if (request.EncryptedBy != session)
			{
				log.Line($"   SMB: refused an unencrypted {Smb2.CommandName(header.Command)} on an encrypted session.", ConsoleColor.Yellow);
				return Error(request, NtStatus.AccessDenied);
			}
			chain.SessionId = sessionId;

			switch (header.Command)
			{
				case Smb2.Logoff:
					CloseSession(session);
					return Respond(request, new ByteWriter().U16(4).U16(0));
				case Smb2.TreeConnect:
					return HandleTreeConnect(request, session, chain);
				default:
					break;
			}

			uint treeId = header.IsRelated && header.TreeId == uint.MaxValue ? chain.TreeId : header.TreeId;
			bool treeExists;
			bool pipeTree;
			lock (gate)
			{
				treeExists = session.Trees.Contains(treeId);
				pipeTree = session.PipeTrees.Contains(treeId);
			}
			if (!treeExists)
				return Error(request, NtStatus.NetworkNameDeleted);
			chain.TreeId = treeId;

			// IPC$ never reaches the file commands, so nothing sent to it can touch the share's folder.
			if (pipeTree)
				return HandlePipeTree(request, session, treeId);

			return header.Command switch
			{
				Smb2.TreeDisconnect => HandleTreeDisconnect(request, session, treeId),
				Smb2.Create => HandleCreate(request, session, treeId, chain),
				Smb2.Close => HandleClose(request, chain),
				Smb2.Flush => HandleFlush(request, chain),
				Smb2.Read => HandleRead(request, chain),
				Smb2.Write => HandleWrite(request, chain),
				Smb2.Lock => HandleLock(request, chain),
				Smb2.Ioctl => HandleIoctl(request, chain),
				Smb2.QueryDirectory => HandleQueryDirectory(request, chain),
				Smb2.ChangeNotify => HandleChangeNotify(request, session, chain),
				Smb2.QueryInfo => HandleQueryInfo(request, chain),
				Smb2.SetInfo => HandleSetInfo(request, chain),
				_ => Error(request, NtStatus.NotSupported)
			};
		}

		/// <summary>
		/// NEGOTIATE ([MS-SMB2] 3.3.5.4). Only SMB 3.1.1 with SHA-512 pre-authentication integrity, AES-256-GCM encryption and AES-GMAC signing is accepted; anything weaker is refused rather than used.
		/// </summary>
		private SmbResponse HandleNegotiate(SmbRequest request)
		{
			if (negotiated)
				throw new InvalidDataException("NEGOTIATE came twice on one connection.");
			ushort dialectCount = request.U16(2);
			uint contextOffset = request.U32(28);
			ushort contextCount = request.U16(32);
			List<ushort> dialects = [];
			for (int index = 0; index < dialectCount; index++)
				dialects.Add(request.U16(36 + (index * 2)));

			List<ushort> hashes = [];
			List<ushort> ciphers = [];
			List<ushort> signing = [];
			bool transportContext = false;
			uint transportFlags = 0;
			List<string> others = [];
			int position = (int)contextOffset;
			ReadOnlySpan<byte> message = request.Message.Span;
			for (int index = 0; index < contextCount && position + 8 <= message.Length; index++)
			{
				ushort type = BinaryPrimitives.ReadUInt16LittleEndian(message[position..]);
				ushort length = BinaryPrimitives.ReadUInt16LittleEndian(message[(position + 2)..]);
				ReadOnlySpan<byte> data = message.Slice(position + 8, length);
				switch (type)
				{
					case Smb2.ContextPreauthIntegrity:
						for (int item = 0; item < BinaryPrimitives.ReadUInt16LittleEndian(data); item++)
							hashes.Add(BinaryPrimitives.ReadUInt16LittleEndian(data[(4 + (item * 2))..]));
						break;
					case Smb2.ContextEncryption:
						for (int item = 0; item < BinaryPrimitives.ReadUInt16LittleEndian(data); item++)
							ciphers.Add(BinaryPrimitives.ReadUInt16LittleEndian(data[(2 + (item * 2))..]));
						break;
					case Smb2.ContextSigning:
						for (int item = 0; item < BinaryPrimitives.ReadUInt16LittleEndian(data); item++)
							signing.Add(BinaryPrimitives.ReadUInt16LittleEndian(data[(2 + (item * 2))..]));
						break;
					case Smb2.ContextTransport:
						transportContext = true;
						transportFlags = BinaryPrimitives.ReadUInt32LittleEndian(data);
						break;
					default:
						others.Add(type switch
						{
							Smb2.ContextCompression => "compression",
							Smb2.ContextNetName => "server name",
							Smb2.ContextRdmaTransform => "RDMA transform",
							_ => "context " + type
						});
						break;
				}
				position = Smb2.Align8(position + 8 + length);
			}

			log.Line($"   SMB <- NEGOTIATE: dialects {string.Join(", ", dialects.Select(dialect => "0x" + dialect.ToString("X4")))}; ciphers {string.Join(", ", ciphers.Select(Smb2.CipherName))}; signing {string.Join(", ", signing.Select(Smb2.SigningName))}{(transportContext ? $"; QUIC transport security offered (flags 0x{transportFlags:X})" : string.Empty)}{(others.Count > 0 ? "; also " + string.Join(", ", others) : string.Empty)}");
			string? missing = !dialects.Contains(Smb2.Dialect311) ? "SMB 3.1.1"
				: !hashes.Contains(Smb2.HashSha512) ? "SHA-512 pre-authentication integrity"
				: !ciphers.Contains(Smb2.CipherAes256Gcm) ? "AES-256-GCM encryption"
				: !signing.Contains(Smb2.SigningAesGmac) ? "AES-GMAC signing"
				: null;
			if (missing is not null)
			{
				log.Line($"   SMB -> refused: Windows didn't offer {missing}.", ConsoleColor.Red);
				return Error(request, NtStatus.NotSupported);
			}
			connectionPreauth = SmbCrypto.Preauth(connectionPreauth, request.Message.Span);

			ByteWriter body = new();
			_ = body.U16(65).U16(0x0003).U16(Smb2.Dialect311).U16(0).Bytes(share.ServerGuid.Span).U32(Smb2.GlobalCapLargeMtu).U32(MaxIo).U32(MaxIo).U32(MaxIo);
			_ = body.U64((ulong)DateTime.UtcNow.ToFileTimeUtc()).U64(0);
			byte[] hint = Spnego.ServerHint();
			_ = body.U16(Smb2.HeaderSize + 64).U16((ushort)hint.Length).U32(0);
			_ = body.Bytes(hint).Align(8);
			int contextsAt = body.Length;
			ushort count = 0;
			void Context(ushort type, ByteWriter data)
			{
				_ = body.Align(8).U16(type).U16((ushort)data.Length).U32(0).Bytes(data.Written);
				count++;
			}
			Context(Smb2.ContextPreauthIntegrity, new ByteWriter().U16(1).U16(32).U16(Smb2.HashSha512).Bytes(RandomNumberGenerator.GetBytes(32)));
			Context(Smb2.ContextEncryption, new ByteWriter().U16(1).U16(Smb2.CipherAes256Gcm));
			Context(Smb2.ContextSigning, new ByteWriter().U16(1).U16(Smb2.SigningAesGmac));

			// Transport security isn't accepted: SMB keeps its own AES-256-GCM encryption inside QUIC's TLS 1.3.
			if (transportContext)
				Context(Smb2.ContextTransport, new ByteWriter().U32(0));
			body.PatchU16(6, count);
			body.PatchU32(60, (uint)(Smb2.HeaderSize + contextsAt));

			SmbResponse response = Respond(request, body);
			connectionPreauth = SmbCrypto.Preauth(connectionPreauth, response.ToBytes(0, 0));
			negotiated = true;
			counters?.Negotiated();
			log.Line($"   SMB -> NEGOTIATE: SMB 3.1.1, SHA-512, AES-256-GCM, AES-GMAC, signing required, Kerberos only", ConsoleColor.Green);
			return response;
		}

		/// <summary>
		/// SESSION_SETUP ([MS-SMB2] 3.3.5.5). Kerberos finishes in one round, so the request is the last message in the session's pre-authentication hash,
		/// the keys come from that hash, and the response is signed with the new signing key and tells the client to encrypt everything.
		/// </summary>
		private SmbResponse HandleSessionSetup(SmbRequest request)
		{
			SmbHeader header = request.Header;
			byte flags = request.U8(2);
			ReadOnlySpan<byte> token = request.Slice(request.U16(12), request.U16(14));
			if ((flags & 1) != 0)
				return Error(request, NtStatus.NotSupported);

			SmbSession? session;
			bool isNew = header.SessionId == 0;
			lock (gate)
			{
				if (isNew)
				{
					ulong id;
					do
						id = BinaryPrimitives.ReadUInt64LittleEndian(RandomNumberGenerator.GetBytes(8));
					while (id == 0 || id == ulong.MaxValue || sessions.ContainsKey(id));
					session = new SmbSession(id, connectionPreauth.ToArray());
					sessions[id] = session;
				}
				else
				{
					_ = sessions.TryGetValue(header.SessionId, out session);
				}
			}
			if (session is null)
				return Error(request, NtStatus.UserSessionDeleted);
			bool reauthentication = session.Established;
			if (reauthentication && request.EncryptedBy != session)
				return Error(request, NtStatus.AccessDenied);
			if (!reauthentication)
				session.PreauthHash = SmbCrypto.Preauth(session.PreauthHash.Span, request.Message.Span);

			log.Line($"   SMB <- SESSION_SETUP{(reauthentication ? " (renewing the sign-in)" : string.Empty)}: {Spnego.Describe(token.ToArray())}");
			counters?.SignInTried();
			AcceptResult accepted;
			try
			{
				accepted = Acceptor.Accept(realm, token.ToArray());
			}
			catch (Exception exception) when (exception is InvalidDataException or CryptographicException or FormatException or OverflowException)
			{
				log.Line("   SMB -> SESSION_SETUP refused: " + exception.Message, ConsoleColor.Red);
				if (!reauthentication)
					RemoveSession(session);
				return new SmbResponse { Request = header, Status = NtStatus.LogonFailure, Body = SmbResponse.ErrorBody(), SessionId = session.Id };
			}
			string expected = $"{share.Account.UserName}@{realm.Realm}";
			if (!string.Equals(accepted.Client, expected, StringComparison.OrdinalIgnoreCase) || (reauthentication && !string.Equals(accepted.Client, session.Client, StringComparison.OrdinalIgnoreCase)))
			{
				log.Line($"   SMB -> SESSION_SETUP refused: the ticket is for {accepted.Client}, not {expected}.", ConsoleColor.Red);
				if (!reauthentication)
					RemoveSession(session);
				return new SmbResponse { Request = header, Status = NtStatus.LogonFailure, Body = SmbResponse.ErrorBody(), SessionId = session.Id };
			}

			if (!reauthentication)
			{
				session.Client = accepted.Client;
				session.Establish(accepted.SessionKey.Value.Span);
			}
			ByteWriter body = new ByteWriter().U16(9).U16(Smb2.SessionFlagEncryptData).U16(Smb2.HeaderSize + 8).U16((ushort)accepted.ResponseToken.Length).Bytes(accepted.ResponseToken.Span);
			SmbResponse response = Respond(request, body, sessionId: session.Id);
			if (!reauthentication)
				response.SigningKey = session.SigningKey;
			counters?.SignedIn();
			string reply = reauthentication ? "reply encrypted" : $"reply signed with AES-GMAC, signing key derived with L = {SmbCrypto.SigningKeyBits}";
			log.Line($"   SMB -> SESSION_SETUP: {accepted.Client} signed in with a Kerberos {KerberosCrypto.Name(accepted.TicketEType)} ticket; {reply}; everything from here is AES-256-GCM encrypted", ConsoleColor.Green);
			return response;
		}

		private SmbResponse HandleTreeConnect(SmbRequest request, SmbSession session, ChainState chain)
		{
			ushort flags = request.U16(2);
			string path = TreeConnectPath(request, flags);
			string name = path[(path.LastIndexOf('\\') + 1)..];
			bool ipc = string.Equals(name, IpcShareName, StringComparison.OrdinalIgnoreCase);
			if (!ipc && !string.Equals(name, share.Name, StringComparison.OrdinalIgnoreCase))
			{
				log.Line($"   SMB <- TREE_CONNECT {path}: no such share{((flags & TreeConnectExtensionPresent) != 0 ? " (the request carried a tree connect extension)" : string.Empty)}", ConsoleColor.Yellow);
				return Error(request, NtStatus.BadNetworkName);
			}
			if ((flags & TreeConnectExtensionPresent) != 0)
				log.Line("   SMB <- TREE_CONNECT carried a tree connect extension; its contexts are ignored.");
			uint treeId = (uint)Interlocked.Increment(ref nextTree);
			lock (gate)
			{
				_ = session.Trees.Add(treeId);
				if (ipc)
					_ = session.PipeTrees.Add(treeId);
			}
			chain.TreeId = treeId;
			if (ipc)
			{
				Note("TREE_CONNECT IPC$: connected (DFS referral requests and named pipes; no pipes are offered)", $"   SMB <- TREE_CONNECT {path}: connected. Windows asks IPC$ about DFS and opens named pipes there; the server offers no pipes.");
				return Respond(request, new ByteWriter().U16(16).U8(Smb2.ShareTypePipe).U8(0).U32(Smb2.ShareFlagEncryptData | Smb2.ShareFlagNoCaching).U32(0).U32(Smb2.FileAllAccess), treeId: treeId);
			}
			counters?.ShareConnected();
			log.Line($"   SMB <- TREE_CONNECT {path}: connected, encryption required, no offline caching", ConsoleColor.Green);
			return Respond(request, new ByteWriter().U16(16).U8(Smb2.ShareTypeDisk).U8(0).U32(Smb2.ShareFlagEncryptData | Smb2.ShareFlagNoCaching).U32(0).U32(Smb2.FileAllAccess), treeId: treeId);
		}

		/// <summary>
		/// The dialect names of an SMB1 NEGOTIATE: after the 32-byte header come a word count (0), the byte count,
		/// and the dialects, each the buffer format byte 0x02 and a null-terminated ASCII name.
		/// </summary>
		private static List<string> Smb1Dialects(byte[] frame)
		{
			if (frame.Length < Smb1HeaderSize + 3 || frame[4] != Smb1Negotiate)
				throw new InvalidDataException($"An SMB1 message that isn't NEGOTIATE: {Convert.ToHexString(frame.AsSpan(0, Math.Min(frame.Length, 40)))}.");
			int byteCountAt = Smb1HeaderSize + 1 + (frame[Smb1HeaderSize] * 2);
			if (byteCountAt + 2 > frame.Length)
				throw new InvalidDataException("The SMB1 NEGOTIATE is cut short.");
			int byteCount = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(byteCountAt)), frame.Length - byteCountAt - 2);
			ReadOnlySpan<byte> data = frame.AsSpan(byteCountAt + 2, byteCount);
			List<string> dialects = [];
			while (data.Length > 1 && data[0] == 0x02)
			{
				int end = data[1..].IndexOf((byte)0);
				if (end < 0)
					break;
				dialects.Add(Encoding.ASCII.GetString(data.Slice(1, end)));
				data = data[(end + 2)..];
			}
			return dialects;
		}

		/// <summary>
		/// The share path of a TREE_CONNECT. When the extension flag is set the path sits inside the request extension ([MS-SMB2] 2.2.9.1),
		/// so PathOffset is tried from the header first and then from the start of the request, taking whichever reads as \\server\share.
		/// </summary>
		private static string TreeConnectPath(SmbRequest request, ushort flags)
		{
			ushort offset = request.U16(4);
			ushort length = request.U16(6);
			string path = Encoding.Unicode.GetString(request.Slice(offset, length));
			if ((flags & TreeConnectExtensionPresent) == 0 || path.StartsWith(@"\\", StringComparison.Ordinal))
				return path;
			try
			{
				string fromRequest = Encoding.Unicode.GetString(request.Slice((uint)(offset + Smb2.HeaderSize), length));
				return fromRequest.StartsWith(@"\\", StringComparison.Ordinal) ? fromRequest : path;
			}
			catch (FormatException)
			{
				return path;
			}
		}

		private SmbResponse HandleTreeDisconnect(SmbRequest request, SmbSession session, uint treeId)
		{
			foreach (SmbOpen open in OpensWhere(open => open.SessionId == session.Id && open.TreeId == treeId))
				CloseOpen(open);
			lock (gate)
			{
				_ = session.Trees.Remove(treeId);
				_ = session.PipeTrees.Remove(treeId);
			}
			return Respond(request, new ByteWriter().U16(4).U16(0));
		}

		private void HandleCancel(SmbRequest request)
		{
			PendingNotify? pending;
			lock (gate)
				pending = notifies.Values.FirstOrDefault(item => request.Header.IsAsync ? item.AsyncId == request.Header.AsyncId : item.Request.MessageId == request.Header.MessageId);
			if (pending is not null)
				CompleteNotify(pending, NtStatus.Cancelled);
		}

		private List<SmbOpen> OpensWhere(Func<SmbOpen, bool> predicate)
		{
			lock (gate)
				return [.. opens.Values.Where(predicate)];
		}

		private void CloseSession(SmbSession session)
		{
			foreach (SmbOpen open in OpensWhere(open => open.SessionId == session.Id))
				CloseOpen(open);
			RemoveSession(session);
		}

		/// <summary>
		/// Forgets a session. Its keys are wiped when the connection ends, because the LOGOFF response still has to be encrypted with them.
		/// </summary>
		private void RemoveSession(SmbSession session)
		{
			lock (gate)
			{
				_ = sessions.Remove(session.Id);
				retired.Add(session);
			}
		}

		/// <summary>
		/// The signed-in sessions and the files and folders open on this connection, for the lock's report.
		/// </summary>
		internal (int Sessions, int Files, int Folders) Load()
		{
			lock (gate)
				return (sessions.Values.Count(session => session.Established), opens.Values.Count(open => !open.IsDirectory), opens.Values.Count(open => open.IsDirectory));
		}

		public async ValueTask DisposeAsync()
		{
			foreach (SmbOpen open in OpensWhere(_ => true))
				CloseOpen(open, quietly: true);
			List<SmbSession> all;
			lock (gate)
				all = [.. sessions.Values, .. retired];
			foreach (SmbSession session in all)
				session.Dispose();
			await stream.DisposeAsync();
			sendLock.Dispose();
		}
	}

	internal sealed partial class SmbConnection
	{
		private const string IpcShareName = "IPC$";
		private const uint FsctlDfsGetReferrals = 0x00060194;
		private const uint FsctlDfsGetReferralsEx = 0x000601B0;

		/// <summary>
		/// Every request on an IPC$ tree. Only TREE_DISCONNECT succeeds; nothing here reaches the share's folder.
		/// </summary>
		private SmbResponse HandlePipeTree(SmbRequest request, SmbSession session, uint treeId)
		{
			SmbHeader header = request.Header;
			switch (header.Command)
			{
				case Smb2.TreeDisconnect:
					return HandleTreeDisconnect(request, session, treeId);
				case Smb2.Create:
					{
						string name = Encoding.Unicode.GetString(request.Slice(request.U16(44), request.U16(46)));
						Note($"IPC$ open of the pipe \"{name}\" -> OBJECT_NAME_NOT_FOUND", $"   SMB <- IPC$: open of the pipe \"{name}\" -> OBJECT_NAME_NOT_FOUND, the server offers no pipes");
						return Error(request, NtStatus.ObjectNameNotFound);
					}
				case Smb2.Ioctl:
					{
						uint code = request.U32(4);
						if (code is FsctlDfsGetReferrals or FsctlDfsGetReferralsEx)
						{
							Note("IPC$ DFS referral request -> NOT_FOUND (not a DFS path)", $"   SMB <- IPC$: DFS referral request for {ReferralPath(request, code)} -> NOT_FOUND, not a DFS path");
							return Error(request, NtStatus.NotFound);
						}
						Note($"IPC$ IOCTL {IoctlName(code)} -> INVALID_DEVICE_REQUEST", $"   SMB <- IPC$: IOCTL {IoctlName(code)} -> INVALID_DEVICE_REQUEST");
						return Error(request, NtStatus.InvalidDeviceRequest);
					}
				default:
					Note($"IPC$ {Smb2.CommandName(header.Command)} -> INVALID_DEVICE_REQUEST", $"   SMB <- IPC$: {Smb2.CommandName(header.Command)} -> INVALID_DEVICE_REQUEST");
					return Error(request, NtStatus.InvalidDeviceRequest);
			}
		}

		/// <summary>
		/// The path a DFS referral request asks about ([MS-DFSC] 2.2.2 and 2.2.3). REQ_GET_DFS_REFERRAL is MaxReferralLevel (2 bytes) and the path in UTF-16 ending in a null;
		/// REQ_GET_DFS_REFERRAL_EX is MaxReferralLevel, RequestFlags (2 bytes), RequestDataLength (4 bytes), the path's length in bytes (2 bytes) and the path.
		/// </summary>
		private static string ReferralPath(SmbRequest request, uint code)
		{
			try
			{
				ReadOnlySpan<byte> input = request.Slice(request.U32(24), request.U32(28));
				if (code == FsctlDfsGetReferralsEx)
				{
					if (input.Length < 10)
						return "(no path)";
					int length = BinaryPrimitives.ReadUInt16LittleEndian(input[8..]);
					return Encoding.Unicode.GetString(input.Slice(10, Math.Min(length, input.Length - 10))).TrimEnd('\0');
				}
				if (input.Length <= 2)
					return "(no path)";
				string text = Encoding.Unicode.GetString(input[2..]);
				int end = text.IndexOf('\0', StringComparison.Ordinal);
				return end >= 0 ? text[..end] : text;
			}
			catch (FormatException)
			{
				return "(a path that doesn't fit in the request)";
			}
		}

		/// <summary>
		/// Counts a request in the tally and logs it: on the console the first time its kind comes up, in the trace every time after that.
		/// </summary>
		private void Note(string kind, string line)
		{
			if (tally.Add(kind))
				log.Line(line);
			else
				log.Detail(line);
		}

		private static string IoctlName(uint code) => code switch
		{
			FsctlDfsGetReferrals => "FSCTL_DFS_GET_REFERRALS",
			FsctlDfsGetReferralsEx => "FSCTL_DFS_GET_REFERRALS_EX",
			0x0009003C => "FSCTL_GET_COMPRESSION",
			0x0009C040 => "FSCTL_SET_COMPRESSION",
			0x00090060 => "FSCTL_FILESYSTEM_GET_STATISTICS",
			0x00090064 => "FSCTL_GET_NTFS_VOLUME_DATA",
			0x00090098 => "FSCTL_SET_OBJECT_ID",
			0x0009009C => "FSCTL_GET_OBJECT_ID",
			0x000900A0 => "FSCTL_DELETE_OBJECT_ID",
			0x000900A8 => "FSCTL_GET_REPARSE_POINT",
			0x000900BC => "FSCTL_SET_OBJECT_ID_EXTENDED",
			0x000900C0 => "FSCTL_CREATE_OR_GET_OBJECT_ID",
			0x000900C4 => "FSCTL_SET_SPARSE",
			0x0009013C => "FSCTL_QUERY_ON_DISK_VOLUME_INFO",
			0x0009027C => "FSCTL_GET_INTEGRITY_INFORMATION",
			0x0009C280 => "FSCTL_SET_INTEGRITY_INFORMATION",
			0x00090284 => "FSCTL_QUERY_FILE_REGIONS",
			0x000940CF => "FSCTL_QUERY_ALLOCATED_RANGES",
			0x00094264 => "FSCTL_OFFLOAD_READ",
			0x00098268 => "FSCTL_OFFLOAD_WRITE",
			0x000980C8 => "FSCTL_SET_ZERO_DATA",
			0x00098208 => "FSCTL_FILE_LEVEL_TRIM",
			0x00098344 => "FSCTL_DUPLICATE_EXTENTS_TO_FILE",
			0x00110018 => "FSCTL_PIPE_WAIT",
			0x0011400C => "FSCTL_PIPE_PEEK",
			0x0011C017 => "FSCTL_PIPE_TRANSCEIVE",
			0x00140078 => "FSCTL_SRV_REQUEST_RESUME_KEY",
			0x001401D4 => "FSCTL_LMR_REQUEST_RESILIENCY",
			0x001401FC => "FSCTL_QUERY_NETWORK_INTERFACE_INFO",
			0x00140204 => "FSCTL_VALIDATE_NEGOTIATE_INFO",
			0x00144064 => "FSCTL_SRV_ENUMERATE_SNAPSHOTS",
			0x001440F2 => "FSCTL_SRV_COPYCHUNK",
			0x001441BB => "FSCTL_SRV_READ_HASH",
			0x001480F2 => "FSCTL_SRV_COPYCHUNK_WRITE",
			_ => "0x" + code.ToString("X8", CultureInfo.InvariantCulture)
		};

		/// <summary>
		/// The name of a QUERY_INFO or SET_INFO information class ([MS-FSCC] 2.4 and 2.5).
		/// </summary>
		private static string InfoName(byte infoType, byte informationClass) => infoType switch
		{
			1 => informationClass switch
			{
				4 => "FileBasicInformation",
				5 => "FileStandardInformation",
				6 => "FileInternalInformation",
				7 => "FileEaInformation",
				8 => "FileAccessInformation",
				9 => "FileNameInformation",
				10 => "FileRenameInformation",
				11 => "FileLinkInformation",
				13 => "FileDispositionInformation",
				14 => "FilePositionInformation",
				15 => "FileFullEaInformation",
				16 => "FileModeInformation",
				17 => "FileAlignmentInformation",
				18 => "FileAllInformation",
				19 => "FileAllocationInformation",
				20 => "FileEndOfFileInformation",
				21 => "FileAlternateNameInformation",
				22 => "FileStreamInformation",
				23 => "FilePipeInformation",
				28 => "FileCompressionInformation",
				34 => "FileNetworkOpenInformation",
				35 => "FileAttributeTagInformation",
				39 => "FileValidDataLengthInformation",
				40 => "FileShortNameInformation",
				48 => "FileNormalizedNameInformation",
				59 => "FileIdInformation",
				64 => "FileDispositionInformationEx",
				65 => "FileRenameInformationEx",
				_ => "file information class " + informationClass.ToString(CultureInfo.InvariantCulture)
			},
			2 => informationClass switch
			{
				1 => "FileFsVolumeInformation",
				3 => "FileFsSizeInformation",
				4 => "FileFsDeviceInformation",
				5 => "FileFsAttributeInformation",
				6 => "FileFsControlInformation",
				7 => "FileFsFullSizeInformation",
				8 => "FileFsObjectIdInformation",
				11 => "FileFsSectorSizeInformation",
				_ => "volume information class " + informationClass.ToString(CultureInfo.InvariantCulture)
			},
			3 => "the security descriptor",
			4 => "quota information",
			_ => $"information type {infoType.ToString(CultureInfo.InvariantCulture)} class {informationClass.ToString(CultureInfo.InvariantCulture)}"
		};
	}

	internal sealed partial class SmbConnection
	{
		private const int ObjectIdSize = 64;

		private int securityChangesIgnored;

		private SmbOpen? FindOpen(SmbRequest request, int fileIdAt, ChainState chain)
		{
			ulong persistent = request.U64(fileIdAt);
			ulong id = request.U64(fileIdAt + 8);
			if (persistent == ulong.MaxValue && id == ulong.MaxValue && request.Header.IsRelated)
				id = chain.FileId;
			SmbOpen? open;
			lock (gate)
				_ = opens.TryGetValue(id, out open);
			if (open is null || open.SessionId != chain.SessionId)
				return null;
			chain.FileId = id;
			return open;
		}

		private SmbResponse HandleCreate(SmbRequest request, SmbSession session, uint treeId, ChainState chain)
		{
			uint desiredAccess = request.U32(24);
			uint attributes = request.U32(28);
			uint shareAccess = request.U32(32);
			uint disposition = request.U32(36);
			uint options = request.U32(40);
			string name = Encoding.Unicode.GetString(request.Slice(request.U16(44), request.U16(46)));
			HashSet<string> contexts = ContextNames(request.Slice(request.U32(48), request.U32(52)));

			// SACL access needs a privilege that nobody has on this share. Oplocks, leases and durable handles are never granted (the contexts asking for
			// them are ignored), so Windows caches nothing for the drive: every read and write reaches the silo, and a lock leaves nothing behind in a cache.
			uint status = share.Volume.Create(name, desiredAccess & ~SiloNt.AccessSystemSecurity, shareAccess, disposition, options, attributes, out SiloOpen? file, out uint action);
			if (NtStatus.IsError(status) || file is null)
			{
				string line = $"   SMB <- CREATE \"{name}\" disposition {disposition} -> {NtStatus.Name(status)}";
				if (status is NtStatus.ObjectNameNotFound or NtStatus.ObjectPathNotFound)
					log.Detail(line);
				else
					Note($"CREATE -> {NtStatus.Name(status)}", line);
				return Error(request, NtStatus.IsError(status) ? status : NtStatus.Unsuccessful);
			}

			Span<byte> info = stackalloc byte[56];
			share.Volume.WriteNetworkOpenInformation(file, info);
			uint fileAttributes = BinaryPrimitives.ReadUInt32LittleEndian(info[48..]);

			ulong id = (ulong)Interlocked.Increment(ref nextId);
			SmbOpen open = new()
			{
				Id = id,
				File = file,
				Path = name,
				IsDirectory = file.IsDirectory,
				SessionId = session.Id,
				TreeId = treeId
			};
			lock (gate)
				opens[id] = open;
			chain.FileId = id;

			ByteWriter replies = new();
			int previous = -1;
			void Reply(string tag, ReadOnlySpan<byte> data)
			{
				_ = replies.Align(8);
				if (previous >= 0)
					replies.PatchU32(previous, (uint)(replies.Length - previous));
				previous = replies.Length;
				_ = replies.U32(0).U16(16).U16(4).U16(0).U16(24).U32((uint)data.Length).Bytes(Encoding.ASCII.GetBytes(tag)).Zeros(4).Bytes(data);
			}
			if (contexts.Contains("MxAc"))
				Reply("MxAc", new ByteWriter().U32(NtStatus.Success).U32(Smb2.FileAllAccess).Written);
			if (contexts.Contains("QFid"))
			{
				// The file's ID in the silo, which stays the same for as long as the file exists; the volume ID part stays zero as in the lab.
				Span<byte> onDiskId = stackalloc byte[32];
				onDiskId.Clear();
				BinaryPrimitives.WriteUInt64LittleEndian(onDiskId, file.Node.Id);
				Reply("QFid", onDiskId);
			}

			ByteWriter body = new ByteWriter().U16(89).U8(0).U8(0).U32(action).Bytes(info[..48]).U32(fileAttributes).U32(0).U64(id).U64(id);
			_ = body.U32(replies.Length == 0 ? 0u : Smb2.HeaderSize + 88u).U32((uint)replies.Length);
			_ = replies.Length == 0 ? body.U8(0) : body.Bytes(replies.Written);
			log.Detail($"   SMB <- CREATE \"{name}\" disposition {disposition} -> {ActionName(action)}{(open.IsDirectory ? ", directory" : string.Empty)}");
			return Respond(request, body);
		}

		private static string ActionName(uint action) => action switch
		{
			0 => "superseded",
			1 => "opened",
			2 => "created",
			3 => "overwritten",
			_ => "action " + action.ToString(CultureInfo.InvariantCulture)
		};

		private static HashSet<string> ContextNames(ReadOnlySpan<byte> contexts)
		{
			HashSet<string> names = new(StringComparer.Ordinal);
			int position = 0;
			while (position + 16 <= contexts.Length)
			{
				uint next = BinaryPrimitives.ReadUInt32LittleEndian(contexts[position..]);
				ushort nameOffset = BinaryPrimitives.ReadUInt16LittleEndian(contexts[(position + 4)..]);
				ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(contexts[(position + 6)..]);
				if (position + nameOffset + nameLength <= contexts.Length)
					_ = names.Add(Encoding.ASCII.GetString(contexts.Slice(position + nameOffset, nameLength)));
				if (next == 0 || next > (uint)(contexts.Length - position))
					break;
				position += (int)next;
			}
			return names;
		}

		private SmbResponse HandleClose(SmbRequest request, ChainState chain)
		{
			ushort flags = request.U16(2);
			SmbOpen? open = FindOpen(request, 8, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			Span<byte> info = stackalloc byte[56];
			info.Clear();

			// SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB: the times, sizes and attributes as they are just before the close.
			if ((flags & 1) != 0)
				share.Volume.WriteNetworkOpenInformation(open.File, info);
			CloseOpen(open);
			return Respond(request, new ByteWriter().U16(60).U16((ushort)(flags & 1)).U32(0).Bytes(info[..48]).U32(BinaryPrimitives.ReadUInt32LittleEndian(info[48..])));
		}

		/// <summary>
		/// Forgets an open and closes it in the volume, which applies a pending delete and the last write time then.
		/// </summary>
		private void CloseOpen(SmbOpen open, bool quietly = false)
		{
			bool removed;
			lock (gate)
				removed = opens.Remove(open.Id);
			if (!removed)
				return;
			if (open.Notify is PendingNotify pending && !quietly)
				CompleteNotify(pending, NtStatus.NotifyCleanup);
			_ = share.Volume.Close(open.File);
		}

		private SmbResponse HandleFlush(SmbRequest request, ChainState chain)
		{
			SmbOpen? open = FindOpen(request, 8, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			uint status = open.IsDirectory ? NtStatus.Success : share.Volume.Flush(open.File);
			return NtStatus.IsError(status) ? Error(request, status) : Respond(request, new ByteWriter().U16(4).U16(0));
		}

		private SmbResponse HandleRead(SmbRequest request, ChainState chain)
		{
			uint length = request.U32(4);
			ulong offset = request.U64(8);
			uint minimum = request.U32(32);
			SmbOpen? open = FindOpen(request, 16, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			if (open.IsDirectory)
				return Error(request, NtStatus.InvalidDeviceRequest);
			if (offset > long.MaxValue)
				return Error(request, NtStatus.InvalidParameter);
			int size = (int)Math.Min(length, MaxIo);
			byte[] data = ArrayPool<byte>.Shared.Rent(Math.Max(size, 1));
			try
			{
				uint status = share.Volume.Read(open.File, (long)offset, data.AsSpan(0, size), out int read);
				if (status == NtStatus.EndOfFile || (size > 0 && read == 0 && !NtStatus.IsError(status)) || (read < minimum && !NtStatus.IsError(status)))
					return Error(request, NtStatus.EndOfFile);
				if (NtStatus.IsError(status))
					return Error(request, status);
				return Respond(request, new ByteWriter().U16(17).U8(Smb2.HeaderSize + 16).U8(0).U32((uint)read).U32(0).U32(0).Bytes(data.AsSpan(0, read)));
			}
			finally
			{
				// The buffer held decrypted file content.
				CryptographicOperations.ZeroMemory(data.AsSpan(0, size));
				ArrayPool<byte>.Shared.Return(data);
			}
		}

		private SmbResponse HandleWrite(SmbRequest request, ChainState chain)
		{
			ushort dataOffset = request.U16(2);
			uint length = request.U32(4);
			ulong offset = request.U64(8);
			uint flags = request.U32(44);
			SmbOpen? open = FindOpen(request, 16, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			if (open.IsDirectory)
				return Error(request, NtStatus.InvalidDeviceRequest);

			// An offset of all ones means "at the end of the file" for a handle opened for appending only.
			long position = offset == ulong.MaxValue ? -1L : offset > long.MaxValue ? long.MinValue : (long)offset;
			if (position == long.MinValue)
				return Error(request, NtStatus.InvalidParameter);

			// SMB2_WRITEFLAG_WRITE_THROUGH: the write is committed to the silo file before the answer goes out.
			uint status = share.Volume.Write(open.File, position, request.Slice(dataOffset, length), (flags & 1) != 0, out int written);
			if (NtStatus.IsError(status))
				return Error(request, status);
			return Respond(request, new ByteWriter().U16(17).U16(0).U32((uint)written).U32(0).U16(0).U16(0));
		}

		private SmbResponse HandleLock(SmbRequest request, ChainState chain)
		{
			ushort count = request.U16(2);
			SmbOpen? open = FindOpen(request, 8, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			if (count == 0 || 24 + (count * 24) > request.Body.Length)
				return Error(request, NtStatus.InvalidParameter);
			List<(ulong Offset, ulong Length)> taken = [];
			for (int index = 0; index < count; index++)
			{
				int at = 24 + (index * 24);
				ulong offset = request.U64(at);
				ulong length = request.U64(at + 8);
				uint flags = request.U32(at + 16);
				uint status;

				// SMB2_LOCKFLAG_UNLOCK 0x4, SMB2_LOCKFLAG_EXCLUSIVE_LOCK 0x2. A lock that conflicts fails at once instead of waiting.
				if ((flags & 0x4) != 0)
				{
					status = share.Volume.UnlockRange(open.File, offset, length);
				}
				else
				{
					status = share.Volume.LockRange(open.File, offset, length, (flags & 0x2) != 0);
					if (!NtStatus.IsError(status))
						taken.Add((offset, length));
				}
				if (NtStatus.IsError(status))
				{
					foreach ((ulong takenOffset, ulong takenLength) in taken)
						_ = share.Volume.UnlockRange(open.File, takenOffset, takenLength);
					log.Detail($"   SMB <- LOCK \"{open.Path}\" {offset}+{length} -> {NtStatus.Name(status)}");
					return Error(request, status);
				}
			}
			return Respond(request, new ByteWriter().U16(4).U16(0));
		}

		/// <summary>
		/// IOCTL. Sparse files and object IDs are answered. None of the server-side features (DFS, multichannel, server-side copy, snapshots, reparse points)
		/// are offered, so Windows falls back to plain reads and writes.
		/// </summary>
		private SmbResponse HandleIoctl(SmbRequest request, ChainState chain)
		{
			uint code = request.U32(4);
			const uint SetSparse = 0x000900C4;
			const uint GetReparsePoint = 0x000900A8;
			const uint GetObjectId = 0x0009009C;
			const uint CreateOrGetObjectId = 0x000900C0;
			if (code == SetSparse)
			{
				if (FindOpen(request, 8, chain) is null)
					return Error(request, NtStatus.FileClosed);
				return Respond(request, IoctlResponse(request, code, []));
			}
			if (code is GetObjectId or CreateOrGetObjectId)
			{
				// Explorer asks for an object ID to track files for shortcuts and Recent items (the tests show it for every file Notepad opened).
				SmbOpen? open = FindOpen(request, 8, chain);
				if (open is null)
					return Error(request, NtStatus.FileClosed);
				if (request.U32(44) < ObjectIdSize)
					return Error(request, NtStatus.BufferTooSmall);
				byte[] objectId = new byte[ObjectIdSize];
				uint status = share.Volume.GetObjectId(open.File, objectId);
				if (NtStatus.IsError(status))
					return Error(request, status);
				return Respond(request, IoctlResponse(request, code, objectId));
			}
			uint result = code switch
			{
				GetReparsePoint => NtStatus.NotAReparsePoint,
				FsctlDfsGetReferrals or FsctlDfsGetReferralsEx => NtStatus.NotFound,
				_ => NtStatus.InvalidDeviceRequest
			};
			Note($"IOCTL {IoctlName(code)} -> {NtStatus.Name(result)}", $"   SMB <- IOCTL {IoctlName(code)} -> {NtStatus.Name(result)}");
			return Error(request, result);
		}

		/// <summary>
		/// An IOCTL response ([MS-SMB2] 2.2.32) with no input echoed and the output right after the 48-byte structure.
		/// </summary>
		private static ByteWriter IoctlResponse(SmbRequest request, uint code, ReadOnlySpan<byte> output) =>
			new ByteWriter().U16(49).U16(0).U32(code).Bytes(request.Body.Slice(8, 16)).U32(Smb2.HeaderSize + 48).U32(0).U32(Smb2.HeaderSize + 48).U32((uint)output.Length).U32(0).U32(0).Bytes(output);

		private SmbResponse HandleQueryDirectory(SmbRequest request, ChainState chain)
		{
			byte informationClass = request.U8(2);
			byte flags = request.U8(3);
			string pattern = Encoding.Unicode.GetString(request.Slice(request.U16(24), request.U16(26)));
			uint outputLength = request.U32(28);
			SmbOpen? open = FindOpen(request, 8, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			if (!open.IsDirectory)
				return Error(request, NtStatus.InvalidParameter);

			// SMB2_RESTART_SCANS 0x01 and SMB2_REOPEN 0x10 start the listing over; SMB2_RETURN_SINGLE_ENTRY 0x02 asks for one entry.
			int capacity = (int)Math.Min(outputLength, MaxIo);
			byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Max(capacity, 1));
			try
			{
				uint status = share.Volume.QueryDirectory(open.File, informationClass, (flags & 0x11) != 0, (flags & 0x2) != 0, pattern, buffer.AsSpan(0, capacity), out int written);
				if (NtStatus.IsError(status) && status != NtStatus.NoSuchFile)
					Note($"QUERY_DIRECTORY class {informationClass} -> {NtStatus.Name(status)}", $"   SMB <- QUERY_DIRECTORY class {informationClass} on \"{open.Path}\" -> {NtStatus.Name(status)}");
				if (NtStatus.IsError(status) || status == NtStatus.NoMoreFiles)
					return Error(request, status);
				return Respond(request, new ByteWriter().U16(9).U16(Smb2.HeaderSize + 8).U32((uint)written).Bytes(buffer.AsSpan(0, written)));
			}
			finally
			{
				ArrayPool<byte>.Shared.Return(buffer);
			}
		}

		/// <summary>
		/// CHANGE_NOTIFY answers at once with STATUS_PENDING, then again when the volume reports a change in the folder (or below it, with WATCH_TREE).
		/// The final answer is STATUS_NOTIFY_ENUM_DIR, which tells Explorer to list the folder again, so no change records are needed.
		/// </summary>
		private SmbResponse HandleChangeNotify(SmbRequest request, SmbSession session, ChainState chain)
		{
			ushort flags = request.U16(2);
			SmbOpen? open = FindOpen(request, 8, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			if (!open.IsDirectory)
				return Error(request, NtStatus.InvalidParameter);

			ulong asyncId = (ulong)Interlocked.Increment(ref nextId);
			PendingNotify pending = new()
			{
				AsyncId = asyncId,
				Request = request.Header,
				Session = session,
				Open = open,
				Folder = open.File.Node,
				WatchTree = (flags & 1) != 0
			};
			lock (gate)
			{
				if (open.Notify is not null)
					return Error(request, NtStatus.AccessDenied);
				notifies[asyncId] = pending;
				open.Notify = pending;
			}
			return new SmbResponse
			{
				Request = request.Header,
				Status = NtStatus.Pending,
				Body = SmbResponse.ErrorBody(),
				IsAsync = true,
				AsyncId = asyncId,
				SessionId = session.Id,
				Credits = Math.Max((ushort)1, request.Header.Credits)
			};
		}

		/// <summary>
		/// Called by the volume, while it holds its lock, for a folder whose content changed. Completes every CHANGE_NOTIFY that waits on that folder
		/// or, with WATCH_TREE, on a folder above it. The answers are sent on other threads, so the volume is never kept waiting for the network.
		/// </summary>
		internal void FolderChanged(SiloNode folder)
		{
			List<PendingNotify> due = [];
			lock (gate)
			{
				foreach (PendingNotify pending in notifies.Values)
				{
					if (ReferenceEquals(pending.Folder, folder) || (pending.WatchTree && IsBelow(folder, pending.Folder)))
						due.Add(pending);
				}
			}
			foreach (PendingNotify pending in due)
				CompleteNotify(pending, NtStatus.NotifyEnumDir);
		}

		private static bool IsBelow(SiloNode node, SiloNode folder)
		{
			for (SiloNode? current = node.Parent; current is not null; current = current.Parent)
			{
				if (ReferenceEquals(current, folder))
					return true;
			}
			return false;
		}

		private void CompleteNotify(PendingNotify pending, uint status)
		{
			if (!pending.TryComplete())
				return;
			lock (gate)
			{
				_ = notifies.Remove(pending.AsyncId);
				if (pending.Open.Notify == pending)
					pending.Open.Notify = null;
			}
			byte[] body = status == NtStatus.Cancelled ? SmbResponse.ErrorBody() : new ByteWriter().U16(9).U16(Smb2.HeaderSize + 8).U32(0).U8(0).ToArray();
			SmbResponse response = new()
			{
				Request = pending.Request,
				Status = status,
				Body = body,
				IsAsync = true,
				AsyncId = pending.AsyncId,
				SessionId = pending.Session.Id,
				Credits = 0
			};
			_ = Task.Run(async () =>
			{
				try
				{
					await SendAsync(Assemble([response]), pending.Session);
				}
				catch (Exception exception) when (exception is IOException or ObjectDisposedException or InvalidOperationException)
				{
					log.Detail("   SMB: a change notification couldn't be sent: " + exception.Message);
				}
			});
		}

		private SmbResponse HandleQueryInfo(SmbRequest request, ChainState chain)
		{
			byte infoType = request.U8(2);
			byte informationClass = request.U8(3);
			uint outputLength = request.U32(4);
			uint additional = request.U32(16);
			SmbOpen? open = FindOpen(request, 24, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			int capacity = (int)Math.Min(outputLength, MaxIo);
			byte[] buffer = new byte[capacity];
			int written;
			uint status;
			switch (infoType)
			{
				case 1:
					status = share.Volume.QueryInformation(open.File, informationClass, buffer, out written);
					break;
				case 2:
					status = share.Volume.QueryVolumeInformation(informationClass, buffer, out written);
					break;
				case 3:
					// The SACL and backup flags need privileges; owner, group, DACL and label are what Explorer asks for.
					status = share.Volume.QuerySecurity(open.File, additional & 0x00000077 & ~0x8u, buffer, out int needed);
					if (status == NtStatus.BufferTooSmall)
					{
						byte[] size = new byte[4];
						BinaryPrimitives.WriteUInt32LittleEndian(size, (uint)needed);
						return Error(request, status, size);
					}
					written = NtStatus.IsError(status) ? 0 : needed;
					break;
				default:
					return Error(request, NtStatus.NotSupported);
			}
			if (NtStatus.IsError(status))
			{
				Note($"QUERY_INFO {InfoName(infoType, informationClass)} -> {NtStatus.Name(status)}", $"   SMB <- QUERY_INFO {InfoName(infoType, informationClass)} on \"{open.Path}\" -> {NtStatus.Name(status)}");
				return Error(request, status);
			}
			ByteWriter body = new ByteWriter().U16(9).U16(Smb2.HeaderSize + 8).U32((uint)written).Bytes(buffer.AsSpan(0, written));
			if (written == 0)
				_ = body.U8(0);
			return Respond(request, body, status);
		}

		private SmbResponse HandleSetInfo(SmbRequest request, ChainState chain)
		{
			byte infoType = request.U8(2);
			byte informationClass = request.U8(3);
			ReadOnlySpan<byte> data = request.Slice(request.U16(8), request.U32(4));
			SmbOpen? open = FindOpen(request, 16, chain);
			if (open is null)
				return Error(request, NtStatus.FileClosed);
			uint status;
			switch (infoType)
			{
				case 1:
					// SMB's FILE_RENAME_INFORMATION names the target inside the share, which is how the volume reads it too.
					status = share.Volume.SetInformation(open.File, informationClass, data);
					break;
				case 3:
					// Office copies a document's permissions onto the saved copy. The drive's files take no permissions of their own (the volume shows the
					// user as the owner with full access), so the change is accepted and not applied.
					if (Interlocked.Exchange(ref securityChangesIgnored, 1) == 0)
						log.Detail("   SMB: permission changes are accepted and ignored on this share.");
					status = NtStatus.Success;
					break;
				default:
					status = NtStatus.NotSupported;
					break;
			}
			if (NtStatus.IsError(status))
			{
				Note($"SET_INFO {InfoName(infoType, informationClass)} -> {NtStatus.Name(status)}", $"   SMB <- SET_INFO {InfoName(infoType, informationClass)} on \"{open.Path}\" -> {NtStatus.Name(status)}");
				return Error(request, status);
			}
			return Respond(request, new ByteWriter().U16(2));
		}
	}
}

// The SMB server of one open drive; the app uses TCP on the slot's port.
internal static partial class SiloDrive
{
	internal readonly record struct ListenerProgress(int Connections, int Negotiated, int SignInTries, int SignedIn, int AfterSignIn, int Shares)
	{
		internal string Describe()
		{
			string count = Connections == 1 ? "1 connection" : $"{Connections} connections";
			return Connections == 0 ? "Windows didn't connect to the silo server"
				: Shares > 0 ? $"{count}, signed in with Kerberos and connected to the share"
				: SignedIn > 0 && AfterSignIn > 0 ? $"{count}, signed in, but Windows didn't connect to the share"
				: SignedIn > 0 ? $"{count}, signed in, then Windows sent nothing more: it didn't accept the signed reply"
				: SignInTries > 0 ? $"{count}, SMB 3.1.1 negotiated, sign-in refused"
				: Negotiated > 0 ? $"{count}, SMB 3.1.1 negotiated, no sign-in attempt (Windows got no Kerberos ticket for the silo server)"
				: $"{count}, closed before NEGOTIATE";
		}
	}

	/// <summary>
	/// The counters behind ListenerProgress, which the connections of one server bump.
	/// </summary>
	internal sealed class ListenerCounters
	{
		private int connections;
		private int negotiated;
		private int signInTries;
		private int signedIn;
		private int afterSignIn;
		private int shares;

		internal void Connected() => _ = Interlocked.Increment(ref connections);

		internal void Negotiated() => _ = Interlocked.Increment(ref negotiated);

		internal void SignInTried() => _ = Interlocked.Increment(ref signInTries);

		internal void SignedIn() => _ = Interlocked.Increment(ref signedIn);

		internal void RequestAfterSignIn() => _ = Interlocked.Increment(ref afterSignIn);

		internal void ShareConnected() => _ = Interlocked.Increment(ref shares);

		internal ListenerProgress Read() => new(Volatile.Read(ref connections), Volatile.Read(ref negotiated), Volatile.Read(ref signInTries), Volatile.Read(ref signedIn), Volatile.Read(ref afterSignIn), Volatile.Read(ref shares));
	}

	/// <summary>
	/// The SMB server of one open drive: one TCP listener on 127.0.0.1 and the drive's slot port, serving the silo's share to the drive's account.
	/// Only clients on this computer are served: Windows' SMB client only connects to 127.0.0.1 here (the tests on Windows 11 26H2 build 26300.10253 showed it never uses another loopback address),
	/// and the AlternativePortMappings policy sends it to the slot's port instead of 445, which belongs to Windows' own file server.
	/// A lock cuts every connection at once with a TCP reset and turns away new ones. The tests measured the whole lock at 44 ms with a file open and a writer
	/// busy: the writer got error 59 within 6 ms, and every write Windows had acknowledged before the lock was in the silo, whole.
	/// </summary>
	internal sealed class SmbServer : IAsyncDisposable
	{
		private readonly SiloRealm realm;
		private readonly SiloShare share;
		private readonly TraceLog log;
		private readonly Socket listener;
		private readonly CancellationTokenSource stop = new();
		private readonly List<LiveConnection> connections = [];
		private readonly Lock gate = new();
		private bool locked;

		private SmbServer(SiloRealm realm, SiloShare share, Socket listener, TraceLog log)
		{
			this.realm = realm;
			this.share = share;
			this.listener = listener;
			this.log = log;
		}

		/// <summary>
		/// What Windows asked for on IPC$ and the requests the server answers specially or doesn't offer, counted across every connection.
		/// </summary>
		internal RequestTally Tally { get; } = new();

		internal ListenerCounters Counters { get; } = new();

		/// <summary>
		/// Starts the listener. Throws a SocketException when another program has the port.
		/// </summary>
		internal static SmbServer Start(SiloRealm realm, SiloShare share, IPEndPoint endPoint, TraceLog log)
		{
			Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
			try
			{
				// Exclusive, so no other program can bind the same port and take the drive's connections.
				socket.ExclusiveAddressUse = true;
				socket.Bind(endPoint);
				socket.Listen(16);
			}
			catch
			{
				socket.Dispose();
				throw;
			}
			SmbServer server = new(realm, share, socket, log);

			// The volume reports every folder whose content changed; each connection completes the CHANGE_NOTIFY requests waiting on it, so Explorer
			// shows a file another app saved without a refresh.
			share.Volume.DirectoryChanged = server.FolderChanged;
			_ = Task.Run(server.AcceptTcpAsync);
			return server;
		}

		internal static bool IsLoopback(IPAddress address) => IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);

		/// <summary>
		/// Runs while the volume holds its lock, so it only hands the change to the connections, which send their answers on other threads.
		/// </summary>
		private void FolderChanged(SiloNode folder)
		{
			List<LiveConnection> live;
			lock (gate)
				live = [.. connections];
			foreach (LiveConnection connection in live)
				connection.Smb.FolderChanged(folder);
		}

		private async Task AcceptTcpAsync()
		{
			while (!stop.IsCancellationRequested)
			{
				Socket client;
				try
				{
					client = await listener.AcceptAsync(stop.Token);
				}
				catch (OperationCanceledException)
				{
					return;
				}
				catch (ObjectDisposedException)
				{
					return;
				}
				catch (SocketException exception)
				{
					log.Line("   TCP: accepting a connection failed: " + exception.Message);
					continue;
				}
				// A TCP socket from Accept has an IP end point; one that has none (already gone) is dropped like a refused one.
				if (client.RemoteEndPoint is not IPEndPoint remote)
				{
					ResetTcp(client);
					continue;
				}
				bool refuse;
				lock (gate)
					refuse = locked;
				if (refuse)
				{
					ResetTcp(client);
					continue;
				}
				Counters.Connected();
				if (!IsLoopback(remote.Address))
				{
					log.Line($"   TCP: refused {remote}: the silo server only serves this computer.");
					ResetTcp(client);
					continue;
				}
				client.NoDelay = true;
				_ = Task.Run(() => ServeStreamAsync(new NetworkStream(client, ownsSocket: true), () => ResetTcp(client)));
			}
		}

		/// <summary>
		/// Runs SMB on one connection until the client closes it or a lock cuts it. As the connection ends it closes every file it had open and wipes its session keys.
		/// </summary>
		private async Task ServeStreamAsync(Stream stream, Action abort)
		{
			SmbConnection smb = new(stream, realm, share, log, Tally, Counters);
			LiveConnection live = new(smb, abort);
			bool refused;
			lock (gate)
			{
				refused = locked;
				if (!refused)
					connections.Add(live);
			}
			if (refused)
			{
				// The connection got in just as the silo locked.
				live.Abort();
				await smb.DisposeAsync();
				return;
			}
			try
			{
				await smb.RunAsync(stop.Token);
			}
			catch (OperationCanceledException)
			{
			}
			catch (Exception exception) when (live.Aborted)
			{
				log.Detail("   SMB: cut by the lock: " + Describe(exception));
			}
			catch (Exception exception)
			{
				log.Line("   SMB: connection ended: " + Describe(exception));
			}
			finally
			{
				try
				{
					await smb.DisposeAsync();
				}
				finally
				{
					lock (gate)
						_ = connections.Remove(live);
					_ = live.Finished.TrySetResult();
				}
			}
		}

		/// <summary>
		/// Locks: from this moment new connections are reset as they arrive, and every connection is cut with a TCP reset, which ends Windows' session on it
		/// at once. Returns without waiting for anything, so the caller can commit and close the silo right away; requests that were being served finish
		/// first, because the volume serves one request at a time under its lock, and every request after the volume closed gets STATUS_NETWORK_NAME_DELETED.
		/// The task completes once every connection has closed its files and wiped its keys.
		/// </summary>
		internal Task Lock()
		{
			List<LiveConnection> live;
			lock (gate)
			{
				locked = true;
				live = [.. connections];
			}
			foreach (LiveConnection connection in live)
				connection.Abort();
			return Task.WhenAll(live.Select(connection => connection.Finished.Task));
		}

		/// <summary>
		/// Ends a TCP connection at once with a reset: Windows learns straight away that the connection is gone, and the port keeps no TIME_WAIT entry for it.
		/// </summary>
		private static void ResetTcp(Socket client)
		{
			try
			{
				client.LingerState = new LingerOption(true, 0);
			}
			catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
			{
			}
			client.Dispose();
		}

		/// <summary>
		/// A connection the server is serving, how to cut it, and a task that completes once it has closed its files and wiped its keys.
		/// </summary>
		private sealed class LiveConnection(SmbConnection smb, Action abort)
		{
			private int aborted;

			internal SmbConnection Smb => smb;

			internal TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

			internal bool Aborted => Volatile.Read(ref aborted) != 0;

			internal void Abort()
			{
				if (Interlocked.Exchange(ref aborted, 1) == 0)
					abort();
			}
		}

		/// <summary>
		/// An exception as one line: its type, its message and the inner exceptions.
		/// </summary>
		internal static string Describe(Exception exception)
		{
			string text = $"{exception.GetType().Name}: {exception.Message}";
			if (exception.InnerException is null)
				return text;

			StringBuilder builder = new(text);
			for (Exception? inner = exception.InnerException; inner is not null; inner = inner.InnerException)
				_ = builder.Append(CultureInfo.InvariantCulture, $" <- {inner.GetType().Name}: {inner.Message} (0x{inner.HResult:X8})");
			return builder.ToString();
		}

		public async ValueTask DisposeAsync()
		{
			_ = Lock();
			share.Volume.DirectoryChanged = null;
			await stop.CancelAsync();
			listener.Dispose();
			stop.Dispose();
		}
	}
}

// Kerberos: DER, the messages and the AES encryption types (RFC 3961, 3962, 8009).
internal static partial class SiloDrive
{
	/// <summary>
	/// DER for the Kerberos and SPNEGO messages.
	/// The KDC listens on 127.83.83.1:88 and the SMB server on 127.0.0.1, so any program on this computer can send them
	/// bytes, and those bytes are parsed by Microsoft's strict DER decoder.
	/// The tests found two things it doesn't do, and those are done here: GeneralString (KerberosString) and the GSS-API token framing.
	/// </summary>
	internal static class Der
	{
		internal const AsnEncodingRules Rules = AsnEncodingRules.DER;

		internal const byte IntegerTag = 0x02;
		internal const byte BitStringTag = 0x03;
		internal const byte OctetStringTag = 0x04;
		internal const byte ObjectIdentifierTag = 0x06;
		internal const byte EnumeratedTag = 0x0A;
		internal const byte Utf8StringTag = 0x0C;
		internal const byte PrintableStringTag = 0x13;
		internal const byte IA5StringTag = 0x16;
		internal const byte GeneralizedTimeTag = 0x18;
		internal const byte GeneralStringTag = 0x1B;
		internal const byte SequenceTag = 0x30;

		// For AsnWriter.WriteEnumeratedValue, which writes an ENUMERATED only from an enum value (SPNEGO's negState).
		private enum EnumeratedValue : long
		{
		}

		/// <summary>
		/// The tag of an explicit context-specific field such as [3].
		/// </summary>
		internal static byte Context(int number) => (byte)(0xA0 | number);

		/// <summary>
		/// The tag of an application type such as [APPLICATION 10].
		/// </summary>
		internal static byte Application(int number) => (byte)(0x60 | number);

		/// <summary>
		/// The System.Formats.Asn1 tag of a one-byte tag such as 0xA3 ([3], constructed).
		/// </summary>
		internal static Asn1Tag ToTag(byte tag) => new((TagClass)(tag & 0xC0), tag & 0x1F, (tag & 0x20) != 0);

		/// <summary>
		/// The one-byte tag of a decoded tag. Kerberos and SPNEGO only use tag numbers below 31, which fit in one byte, and anything else is refused.
		/// </summary>
		internal static byte FromTag(Asn1Tag tag)
		{
			if (tag.TagValue >= 0x1F)
				throw new InvalidDataException("Multi-byte DER tags aren't used here.");
			return (byte)((int)tag.TagClass | (tag.IsConstructed ? 0x20 : 0) | tag.TagValue);
		}

		/// <summary>
		/// AsnDecoder reports bad DER with AsnContentException. Every caller of the Kerberos code (the KDC, the SMB server's SESSION_SETUP, the log's
		/// descriptions) handles InvalidDataException so that is what comes out of here.
		/// </summary>
		internal static InvalidDataException Invalid(AsnContentException exception) => new("The DER encoding isn't valid: " + exception.Message, exception);

		/// <summary>
		/// An element with a context or application tag and its content given as bytes. Only the GSS-API token framing needs it: [APPLICATION 0]
		/// holding the mechanism's OID and then the inner token, which after Kerberos' OID starts with a 2-byte TOK_ID that isn't an ASN.1 element
		/// (RFC 2743 3.1, RFC 4121 4.1). AsnWriter can't put content like that in a constructed element, so it writes it as a primitive element with
		/// the same tag, and the constructed bit is set afterwards; the length is still AsnWriter's.
		/// </summary>
		internal static byte[] Element(byte tag, ReadOnlySpan<byte> content)
		{
			if ((tag & 0xC0) == 0)
				throw new ArgumentException("Universal types are written by their own methods.", nameof(tag));
			AsnWriter writer = new(Rules);
			writer.WriteOctetString(content, ToTag(tag).AsPrimitive());
			byte[] encoded = writer.Encode();
			encoded[0] = tag;
			return encoded;
		}

		/// <summary>
		/// Joins encoded parts as they are; null parts are left out. Only the content of a GSS-API token is put together this way (see Element).
		/// </summary>
		internal static byte[] Concat(params ReadOnlySpan<byte[]?> parts)
		{
			int total = 0;
			foreach (byte[]? part in parts)
				if (part is not null)
					total += part.Length;
			byte[] result = new byte[total];
			int offset = 0;
			foreach (byte[]? part in parts)
			{
				if (part is null)
					continue;
				part.CopyTo(result, offset);
				offset += part.Length;
			}
			return result;
		}

		/// <summary>
		/// A constructed element (SEQUENCE, an explicit [n] or an [APPLICATION n]) holding the given encoded fields. Null fields are optional fields
		/// that are left out. AsnWriter.WriteEncodedValue checks that each field is exactly one DER element.
		/// </summary>
		private static byte[] Constructed(Asn1Tag tag, ReadOnlySpan<byte[]?> fields)
		{
			AsnWriter writer = new(Rules);
			using (writer.PushSequence(tag))
			{
				foreach (byte[]? field in fields)
				{
					if (field is not null)
						writer.WriteEncodedValue(field);
				}
			}
			return writer.Encode();
		}

		/// <summary>
		/// A SEQUENCE of the given fields. Null fields are optional fields that are left out.
		/// </summary>
		internal static byte[] Sequence(params ReadOnlySpan<byte[]?> fields) => Constructed(Asn1Tag.Sequence, fields);

		internal static byte[] SequenceOf(IEnumerable<byte[]> items) => Constructed(Asn1Tag.Sequence, [.. items]);

		internal static byte[] Explicit(int number, byte[] inner) => Constructed(new Asn1Tag(TagClass.ContextSpecific, number, isConstructed: true), [inner]);

		/// <summary>
		/// An optional explicit field, left out when its value is null.
		/// </summary>
		internal static byte[]? Optional(int number, byte[]? inner) => inner is null ? null : Explicit(number, inner);

		internal static byte[] App(int number, byte[] inner) => Constructed(new Asn1Tag(TagClass.Application, number, isConstructed: true), [inner]);

		internal static byte[] Integer(long value)
		{
			AsnWriter writer = new(Rules);
			writer.WriteInteger(value);
			return writer.Encode();
		}

		internal static byte[] Enumerated(int value)
		{
			AsnWriter writer = new(Rules);
			writer.WriteEnumeratedValue((EnumeratedValue)value);
			return writer.Encode();
		}

		internal static byte[] OctetString(ReadOnlySpan<byte> value)
		{
			AsnWriter writer = new(Rules);
			writer.WriteOctetString(value);
			return writer.Encode();
		}

		/// <summary>
		/// A KerberosString: a GeneralString that holds IA5 text (RFC 4120 5.2.1). AsnWriter has no GeneralString writer, and its string writers take
		/// no other universal tag, so the value is written as IA5String, whose content is the same for ASCII, and the tag byte is changed
		/// to GeneralString. Names and realms here are ASCII. Only e-text can hold other characters (an exception message), and those become '?'.
		/// </summary>
		internal static byte[] KerberosString(string value)
		{
			string text = string.Create(value.Length, value, static (characters, source) =>
			{
				for (int index = 0; index < source.Length; index++)
					characters[index] = source[index] is >= ' ' and <= '~' ? source[index] : '?';
			});
			AsnWriter writer = new(Rules);
			writer.WriteCharacterString(UniversalTagNumber.IA5String, text);
			byte[] encoded = writer.Encode();
			encoded[0] = GeneralStringTag;
			return encoded;
		}

		/// <summary>
		/// A KerberosString's text. Only printable ASCII is accepted: every name and realm the KDC and the SMB server read is ASCII, and a control
		/// character or a byte above 0x7E in one is refused.
		/// </summary>
		internal static string ReadKerberosString(ReadOnlySpan<byte> content)
		{
			foreach (byte value in content)
			{
				if (value is < 0x20 or > 0x7E)
					throw new InvalidDataException("A KerberosString holds a character outside printable ASCII.");
			}
			return Encoding.ASCII.GetString(content);
		}

		/// <summary>
		/// An OBJECT IDENTIFIER from its encoded body, which is how Oids keeps the mechanisms, as Windows sends them. AsnWriter writes an OID from its
		/// dotted form, so AsnDecoder decodes the body first, which also checks it.
		/// </summary>
		internal static byte[] ObjectIdentifier(ReadOnlySpan<byte> body)
		{
			byte[] framed = Element(0x80 | ObjectIdentifierTag, body);
			framed[0] = ObjectIdentifierTag;
			string dotted = AsnDecoder.ReadObjectIdentifier(framed, Rules, out _);
			AsnWriter writer = new(Rules);
			writer.WriteObjectIdentifier(dotted);
			return writer.Encode();
		}

		/// <summary>
		/// A KerberosTime: a GeneralizedTime in UTC without fractions of a second.
		/// </summary>
		internal static byte[] Time(DateTime value)
		{
			AsnWriter writer = new(Rules);
			writer.WriteGeneralizedTime(new DateTimeOffset(value.ToUniversalTime()), omitFractionalSeconds: true);
			return writer.Encode();
		}

		/// <summary>
		/// KerberosFlags: a 32-bit BIT STRING whose bit 0 is the most significant bit. All 32 bits are written, as RFC 4120 5.2.8 asks ("no fewer
		/// than 32"); WriteBitString doesn't drop trailing zero bits.
		/// </summary>
		internal static byte[] Flags(uint value)
		{
			Span<byte> bits = stackalloc byte[4];
			BinaryPrimitives.WriteUInt32BigEndian(bits, value);
			AsnWriter writer = new(Rules);
			writer.WriteBitString(bits);
			return writer.Encode();
		}
	}

	/// <summary>
	/// One decoded element: its tag, its content and its whole encoding. Each value is decoded from the whole encoding by AsnDecoder, which checks
	/// the DER rules for its type (the shortest INTEGER, a GeneralizedTime with Z, a primitive OCTET STRING, unused BIT STRING bits set to 0).
	/// </summary>
	internal readonly struct DerElement(byte tag, ReadOnlyMemory<byte> content, ReadOnlyMemory<byte> encoded)
	{
		internal byte Tag { get; } = tag;

		internal ReadOnlyMemory<byte> Content { get; } = content;

		internal ReadOnlyMemory<byte> Encoded { get; } = encoded;

		/// <summary>
		/// The number of an explicit context-specific tag such as [3], or -1 for any other tag.
		/// </summary>
		internal int ContextNumber => (Tag & 0xE0) == 0xA0 ? Tag & 0x1F : -1;

		/// <summary>
		/// Reads the elements inside a constructed element.
		/// </summary>
		internal DerReader Open() => new(Content);

		/// <summary>
		/// Reads the single element inside an explicit tag such as [3]. An explicit tag holds exactly one element, so anything after it is refused.
		/// </summary>
		internal DerElement Inner() => new DerReader(Content).ReadSingle();

		internal long AsInteger()
		{
			if (Tag != Der.IntegerTag && Tag != Der.EnumeratedTag)
				throw new InvalidDataException($"Expected an INTEGER but found tag 0x{Tag:X2}.");
			BigInteger value;
			try
			{
				value = Tag == Der.IntegerTag
					? AsnDecoder.ReadInteger(Encoded.Span, Der.Rules, out _)
					: new BigInteger(AsnDecoder.ReadEnumeratedBytes(Encoded.Span, Der.Rules, out _), isUnsigned: false, isBigEndian: true);
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
			if (value < long.MinValue || value > long.MaxValue)
				throw new InvalidDataException("An INTEGER is too large.");
			return (long)value;
		}

		internal byte[] AsOctets()
		{
			if (Tag != Der.OctetStringTag)
				throw new InvalidDataException($"Expected an OCTET STRING but found tag 0x{Tag:X2}.");
			try
			{
				return AsnDecoder.ReadOctetString(Encoded.Span, Der.Rules, out _);
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
		}

		internal string AsString()
		{
			try
			{
				return Tag switch
				{
					Der.GeneralStringTag => Der.ReadKerberosString(Content.Span),
					Der.Utf8StringTag => AsnDecoder.ReadCharacterString(Encoded.Span, Der.Rules, UniversalTagNumber.UTF8String, out _),
					Der.IA5StringTag => AsnDecoder.ReadCharacterString(Encoded.Span, Der.Rules, UniversalTagNumber.IA5String, out _),
					Der.PrintableStringTag => AsnDecoder.ReadCharacterString(Encoded.Span, Der.Rules, UniversalTagNumber.PrintableString, out _),
					_ => throw new InvalidDataException($"Expected a string but found tag 0x{Tag:X2}.")
				};
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
		}

		internal DateTime AsTime()
		{
			if (Tag != Der.GeneralizedTimeTag)
				throw new InvalidDataException($"Expected a GeneralizedTime but found tag 0x{Tag:X2}.");
			try
			{
				return AsnDecoder.ReadGeneralizedTime(Encoded.Span, Der.Rules, out _).UtcDateTime;
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
		}

		internal uint AsFlags()
		{
			if (Tag != Der.BitStringTag)
				throw new InvalidDataException($"Expected a BIT STRING but found tag 0x{Tag:X2}.");
			byte[] bits;
			try
			{
				bits = AsnDecoder.ReadBitString(Encoded.Span, Der.Rules, out _, out _);
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
			uint value = 0;
			for (int index = 0; index < 4; index++)
				value = (value << 8) | (index < bits.Length ? bits[index] : 0u);
			return value;
		}

		/// <summary>
		/// The body of an OBJECT IDENTIFIER, after AsnDecoder has checked it. Oids compares mechanisms by their bodies.
		/// </summary>
		internal byte[] AsOidBody()
		{
			if (Tag != Der.ObjectIdentifierTag)
				throw new InvalidDataException($"Expected an OBJECT IDENTIFIER but found tag 0x{Tag:X2}.");
			try
			{
				_ = AsnDecoder.ReadObjectIdentifier(Encoded.Span, Der.Rules, out _);
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
			return Content.ToArray();
		}
	}

	/// <summary>
	/// Reads DER elements one after another. AsnDecoder frames each one under strict DER rules: a definite length in the fewest bytes, and no longer
	/// than what contains it. Kerberos and SPNEGO only use one-byte tags, and anything else is refused. Remaining is what follows the elements read so
	/// far, which the GSS-API token needs for its inner token.
	/// </summary>
	internal sealed class DerReader(ReadOnlyMemory<byte> data)
	{
		private int position;

		internal bool HasMore => position < data.Length;

		internal ReadOnlyMemory<byte> Remaining => data[position..];

		internal DerElement Read()
		{
			ReadOnlyMemory<byte> rest = data[position..];
			Asn1Tag tag;
			int contentOffset;
			int contentLength;
			int consumed;
			try
			{
				tag = AsnDecoder.ReadEncodedValue(rest.Span, Der.Rules, out contentOffset, out contentLength, out consumed);
			}
			catch (AsnContentException exception)
			{
				throw Der.Invalid(exception);
			}
			byte tagByte = Der.FromTag(tag);
			position += consumed;
			return new DerElement(tagByte, rest.Slice(contentOffset, contentLength), rest[..consumed]);
		}

		internal DerElement Read(byte expectedTag)
		{
			DerElement element = Read();
			if (element.Tag != expectedTag)
				throw new InvalidDataException($"Expected DER tag 0x{expectedTag:X2} but found 0x{element.Tag:X2}.");
			return element;
		}

		/// <summary>
		/// Reads the one element the data holds and refuses anything after it, as AsnReader.ThrowIfNotEmpty does. Tests showed that a reader
		/// otherwise stops after the first element and ignores what follows, so every message from the network is read with this.
		/// </summary>
		internal DerElement ReadSingle()
		{
			DerElement element = Read();
			if (HasMore)
				throw new InvalidDataException("Data follows the DER element.");
			return element;
		}

		internal DerElement ReadSingle(byte expectedTag)
		{
			DerElement element = Read(expectedTag);
			if (HasMore)
				throw new InvalidDataException("Data follows the DER element.");
			return element;
		}
	}

	internal static class Krb
	{
		internal const int AsRequest = 10;
		internal const int AsReply = 11;
		internal const int TgsRequest = 12;
		internal const int TgsReply = 13;
		internal const int ApRequestType = 14;
		internal const int ApReplyType = 15;
		internal const int ErrorType = 30;

		internal const int PaTgsRequest = 1;
		internal const int PaEncryptedTimestamp = 2;
		internal const int PaETypeInfo2 = 19;

		internal const int ChecksumRsaMd5 = 7;
		internal const int ChecksumGss = 0x8003;

		internal const int NtPrincipal = 1;
		internal const int NtServiceInstance = 2;
		internal const int NtEnterprise = 10;

		internal const uint TicketInitial = 0x00400000;
		internal const uint TicketPreAuthent = 0x00200000;
		internal const uint OptionCanonicalize = 0x00010000;
		internal const uint ApMutualRequired = 0x20000000;

		internal const int ErrorClientUnknown = 6;
		internal const int ErrorServerUnknown = 7;
		internal const int ErrorETypeNotSupported = 14;
		internal const int ErrorPreAuthFailed = 24;
		internal const int ErrorPreAuthRequired = 25;
		internal const int ErrorTicketExpired = 32;
		internal const int ErrorBadMatch = 36;
		internal const int ErrorSkew = 37;
		internal const int ErrorModified = 41;
		internal const int ErrorInappropriateChecksum = 50;
		internal const int ErrorResponseTooBig = 52;
		internal const int ErrorGeneric = 60;
		internal const int ErrorWrongRealm = 68;

		internal static readonly TimeSpan AllowedSkew = TimeSpan.FromMinutes(5);

		internal static string PaName(int type) => type switch
		{
			1 => "PA-TGS-REQ",
			2 => "PA-ENC-TIMESTAMP",
			3 => "PA-PW-SALT",
			11 => "PA-ETYPE-INFO",
			16 => "PA-PK-AS-REQ",
			19 => "PA-ETYPE-INFO2",
			128 => "PA-PAC-REQUEST",
			129 => "PA-FOR-USER",
			133 => "PA-FX-COOKIE",
			136 => "PA-FX-FAST",
			138 => "PA-ENCRYPTED-CHALLENGE",
			149 => "PA-REQ-ENC-PA-REP",
			150 => "PA-AS-FRESHNESS",
			165 => "PA-SUPPORTED-ETYPES",
			167 => "PA-PAC-OPTIONS",
			_ => "PA-" + type.ToString(CultureInfo.InvariantCulture)
		};

		internal static string ErrorName(int code) => code switch
		{
			ErrorClientUnknown => "KDC_ERR_C_PRINCIPAL_UNKNOWN",
			ErrorServerUnknown => "KDC_ERR_S_PRINCIPAL_UNKNOWN",
			ErrorETypeNotSupported => "KDC_ERR_ETYPE_NOSUPP",
			ErrorPreAuthFailed => "KDC_ERR_PREAUTH_FAILED",
			ErrorPreAuthRequired => "KDC_ERR_PREAUTH_REQUIRED",
			ErrorTicketExpired => "KRB_AP_ERR_TKT_EXPIRED",
			ErrorBadMatch => "KRB_AP_ERR_BADMATCH",
			ErrorSkew => "KRB_AP_ERR_SKEW",
			ErrorModified => "KRB_AP_ERR_MODIFIED",
			ErrorInappropriateChecksum => "KRB_AP_ERR_INAPP_CKSUM",
			ErrorResponseTooBig => "KRB_ERR_RESPONSE_TOO_BIG",
			ErrorGeneric => "KRB_ERR_GENERIC",
			ErrorWrongRealm => "KDC_ERR_WRONG_REALM",
			_ => "error " + code.ToString(CultureInfo.InvariantCulture)
		};

		/// <summary>
		/// The current time without fractions of a second, as Kerberos carries it.
		/// </summary>
		internal static DateTime Now()
		{
			DateTime now = DateTime.UtcNow;
			return new DateTime(now.Ticks - (now.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);
		}
	}

	internal sealed class PrincipalName(int type, string[] names)
	{
		internal int Type { get; } = type;

		/// <summary>
		/// The name's components, such as "cifs" and a host name.
		/// </summary>
		internal IReadOnlyList<string> Names => names;

		internal static PrincipalName Parse(DerElement sequence)
		{
			int type = 0;
			List<string> names = [];
			DerReader fields = sequence.Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 0)
					type = (int)field.Inner().AsInteger();
				else if (field.ContextNumber == 1)
				{
					DerReader list = field.Inner().Open();
					while (list.HasMore)
						names.Add(list.Read().AsString());
				}
			}
			return new PrincipalName(type, [.. names]);
		}

		internal byte[] Encode() => Der.Sequence(Der.Explicit(0, Der.Integer(Type)), Der.Explicit(1, Der.SequenceOf(Names.Select(Der.KerberosString))));

		public override string ToString() => string.Join('/', Names);
	}

	internal sealed class EncryptedData(int eType, byte[] cipher)
	{
		internal int EType { get; } = eType;

		internal ReadOnlyMemory<byte> Cipher { get; } = cipher;

		internal static EncryptedData Parse(DerElement sequence)
		{
			int eType = 0;
			byte[] cipher = [];
			DerReader fields = sequence.Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 0)
					eType = (int)field.Inner().AsInteger();
				else if (field.ContextNumber == 2)
					cipher = field.Inner().AsOctets();
			}
			return new EncryptedData(eType, cipher);
		}

		internal byte[] Encode() => Der.Sequence(Der.Explicit(0, Der.Integer(EType)), Der.Explicit(2, Der.OctetString(Cipher.Span)));
	}

	internal sealed class PaData(int type, byte[] value)
	{
		internal int Type { get; } = type;

		internal ReadOnlyMemory<byte> Value { get; } = value;

		internal static List<PaData> ParseList(DerElement sequence)
		{
			List<PaData> list = [];
			DerReader items = sequence.Open();
			while (items.HasMore)
			{
				int type = 0;
				byte[] value = [];
				DerReader fields = items.Read(Der.SequenceTag).Open();
				while (fields.HasMore)
				{
					DerElement field = fields.Read();
					if (field.ContextNumber == 1)
						type = (int)field.Inner().AsInteger();
					else if (field.ContextNumber == 2)
						value = field.Inner().AsOctets();
				}
				list.Add(new PaData(type, value));
			}
			return list;
		}

		internal static byte[] Encode(int type, byte[] value) => Der.Sequence(Der.Explicit(1, Der.Integer(type)), Der.Explicit(2, Der.OctetString(value)));
	}

	/// <summary>
	/// An AS-REQ or a TGS-REQ.
	/// </summary>
	internal sealed class KdcRequest
	{
		internal List<PaData> PreAuthentication { get; private set; } = [];

		internal uint Options { get; private set; }

		internal PrincipalName? ClientName { get; private set; }

		internal string Realm { get; private set; } = string.Empty;

		internal PrincipalName? ServerName { get; private set; }

		internal DateTime? Till { get; private set; }

		internal long Nonce { get; private set; }

		internal List<int> ETypes { get; } = [];

		/// <summary>
		/// The encoded KDC-REQ-BODY, which the TGS-REQ authenticator's checksum covers.
		/// </summary>
		internal ReadOnlyMemory<byte> Body { get; private set; }

		internal PaData? Find(int type) => PreAuthentication.FirstOrDefault(item => item.Type == type);

		internal static KdcRequest Parse(ReadOnlyMemory<byte> message)
		{
			DerElement application = new DerReader(message).ReadSingle();
			if (application.Tag != Der.Application(Krb.AsRequest) && application.Tag != Der.Application(Krb.TgsRequest))
				throw new InvalidDataException("The message isn't an AS-REQ or a TGS-REQ.");
			KdcRequest request = new();
			DerReader fields = application.Inner().Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				switch (field.ContextNumber)
				{
					case 2:
						// msg-type is read so that a malformed one is refused. The outer tag already says which request this is, so the value isn't kept.
						_ = (int)field.Inner().AsInteger();
						break;
					case 3:
						request.PreAuthentication = PaData.ParseList(field.Inner());
						break;
					case 4:
						request.ParseBody(field.Inner());
						break;
					default:
						break;
				}
			}
			return request;
		}

		private void ParseBody(DerElement body)
		{
			Body = body.Encoded;
			DerReader fields = body.Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				switch (field.ContextNumber)
				{
					case 0:
						Options = field.Inner().AsFlags();
						break;
					case 1:
						ClientName = PrincipalName.Parse(field.Inner());
						break;
					case 2:
						Realm = field.Inner().AsString();
						break;
					case 3:
						ServerName = PrincipalName.Parse(field.Inner());
						break;
					case 5:
						Till = field.Inner().AsTime();
						break;
					case 7:
						Nonce = field.Inner().AsInteger();
						break;
					case 8:
						DerReader list = field.Inner().Open();
						while (list.HasMore)
							ETypes.Add((int)list.Read().AsInteger());
						break;
					default:
						break;
				}
			}
		}
	}

	internal sealed class Ticket(string realm, PrincipalName serverName, EncryptedData encryptedPart)
	{
		internal string Realm { get; } = realm;

		internal PrincipalName ServerName { get; } = serverName;

		internal EncryptedData EncryptedPart { get; } = encryptedPart;

		internal static Ticket Parse(DerElement application)
		{
			if (application.Tag != Der.Application(1))
				throw new InvalidDataException("Expected a Ticket.");
			string realm = string.Empty;
			PrincipalName? serverName = null;
			EncryptedData? encryptedPart = null;
			DerReader fields = application.Inner().Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 1)
					realm = field.Inner().AsString();
				else if (field.ContextNumber == 2)
					serverName = PrincipalName.Parse(field.Inner());
				else if (field.ContextNumber == 3)
					encryptedPart = EncryptedData.Parse(field.Inner());
			}
			if (serverName is null || encryptedPart is null)
				throw new InvalidDataException("The Ticket is incomplete.");
			return new Ticket(realm, serverName, encryptedPart);
		}

		internal byte[] Encode() => Der.App(1, Der.Sequence(
			Der.Explicit(0, Der.Integer(5)),
			Der.Explicit(1, Der.KerberosString(Realm)),
			Der.Explicit(2, ServerName.Encode()),
			Der.Explicit(3, EncryptedPart.Encode())));
	}

	/// <summary>
	/// The encrypted part of a ticket (EncTicketPart).
	/// </summary>
	internal sealed class TicketContents
	{
		internal uint Flags { get; init; }

		internal required KerberosKey Key { get; init; }

		internal required string ClientRealm { get; init; }

		internal required PrincipalName ClientName { get; init; }

		internal DateTime AuthTime { get; init; }

		internal DateTime StartTime { get; init; }

		internal DateTime EndTime { get; init; }

		internal byte[] Encode() => Der.App(3, Der.Sequence(
			Der.Explicit(0, Der.Flags(Flags)),
			Der.Explicit(1, Key.Encode()),
			Der.Explicit(2, Der.KerberosString(ClientRealm)),
			Der.Explicit(3, ClientName.Encode()),
			Der.Explicit(4, Der.Sequence(Der.Explicit(0, Der.Integer(1)), Der.Explicit(1, Der.OctetString([])))),
			Der.Explicit(5, Der.Time(AuthTime)),
			Der.Explicit(6, Der.Time(StartTime)),
			Der.Explicit(7, Der.Time(EndTime))));

		internal static TicketContents Parse(ReadOnlyMemory<byte> plaintext)
		{
			DerElement application = new DerReader(plaintext).Read(Der.Application(3));
			uint flags = 0;
			KerberosKey? key = null;
			string clientRealm = string.Empty;
			PrincipalName? clientName = null;
			DateTime authTime = default;
			DateTime? startTime = null;
			DateTime endTime = default;
			DerReader fields = application.Inner().Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				switch (field.ContextNumber)
				{
					case 0:
						flags = field.Inner().AsFlags();
						break;
					case 1:
						key = KerberosKey.Parse(field.Inner());
						break;
					case 2:
						clientRealm = field.Inner().AsString();
						break;
					case 3:
						clientName = PrincipalName.Parse(field.Inner());
						break;
					case 5:
						authTime = field.Inner().AsTime();
						break;
					case 6:
						startTime = field.Inner().AsTime();
						break;
					case 7:
						endTime = field.Inner().AsTime();
						break;
					default:
						break;
				}
			}
			if (key is null || clientName is null)
				throw new InvalidDataException("The ticket's encrypted part is incomplete.");
			return new TicketContents
			{
				Flags = flags,
				Key = key,
				ClientRealm = clientRealm,
				ClientName = clientName,
				AuthTime = authTime,
				StartTime = startTime ?? authTime,
				EndTime = endTime
			};
		}
	}

	internal sealed class Authenticator
	{
		internal string ClientRealm { get; private set; } = string.Empty;

		internal PrincipalName? ClientName { get; private set; }

		internal int ChecksumType { get; private set; }

		/// <summary>
		/// The authenticator's checksum, or null when it has none. Null stays apart from an empty checksum, which the TGS check rejects as a mismatch.
		/// </summary>
		internal ReadOnlyMemory<byte>? Checksum { get; private set; }

		internal long Microseconds { get; private set; }

		internal DateTime Time { get; private set; }

		internal KerberosKey? Subkey { get; private set; }

		internal static Authenticator Parse(ReadOnlyMemory<byte> plaintext)
		{
			DerElement application = new DerReader(plaintext).Read(Der.Application(2));
			Authenticator authenticator = new();
			DerReader fields = application.Inner().Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				switch (field.ContextNumber)
				{
					case 1:
						authenticator.ClientRealm = field.Inner().AsString();
						break;
					case 2:
						authenticator.ClientName = PrincipalName.Parse(field.Inner());
						break;
					case 3:
						DerReader checksum = field.Inner().Open();
						while (checksum.HasMore)
						{
							DerElement part = checksum.Read();
							if (part.ContextNumber == 0)
								authenticator.ChecksumType = (int)part.Inner().AsInteger();
							else if (part.ContextNumber == 1)
								authenticator.Checksum = part.Inner().AsOctets();
						}
						break;
					case 4:
						authenticator.Microseconds = field.Inner().AsInteger();
						break;
					case 5:
						authenticator.Time = field.Inner().AsTime();
						break;
					case 6:
						authenticator.Subkey = KerberosKey.Parse(field.Inner());
						break;
					default:
						break;
				}
			}
			return authenticator;
		}

		/// <summary>
		/// Whether the authenticator names the same client as the ticket, which proves the sender holds the ticket's session key for that client.
		/// </summary>
		internal bool Matches(TicketContents ticket) =>
			ClientName is not null &&
			string.Equals(ClientRealm, ticket.ClientRealm, StringComparison.OrdinalIgnoreCase) &&
			ClientName.Names.SequenceEqual(ticket.ClientName.Names, StringComparer.OrdinalIgnoreCase);
	}

	internal sealed class ApRequest(uint options, Ticket ticket, EncryptedData authenticator)
	{
		internal uint Options { get; } = options;

		internal Ticket Ticket { get; } = ticket;

		internal EncryptedData Authenticator { get; } = authenticator;

		internal static ApRequest Parse(ReadOnlyMemory<byte> message)
		{
			DerElement application = new DerReader(message).ReadSingle(Der.Application(Krb.ApRequestType));
			uint options = 0;
			Ticket? ticket = null;
			EncryptedData? authenticator = null;
			DerReader fields = application.Inner().Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 2)
					options = field.Inner().AsFlags();
				else if (field.ContextNumber == 3)
					ticket = Ticket.Parse(field.Inner());
				else if (field.ContextNumber == 4)
					authenticator = EncryptedData.Parse(field.Inner());
			}
			if (ticket is null || authenticator is null)
				throw new InvalidDataException("The AP-REQ is incomplete.");
			return new ApRequest(options, ticket, authenticator);
		}
	}

	internal static class KerberosError
	{
		internal static byte[] Encode(int code, string realm, PrincipalName serverName, string? clientRealm, PrincipalName? clientName, string? text, byte[]? data)
		{
			DateTime now = DateTime.UtcNow;
			return Der.App(Krb.ErrorType, Der.Sequence(
				Der.Explicit(0, Der.Integer(5)),
				Der.Explicit(1, Der.Integer(Krb.ErrorType)),
				Der.Explicit(4, Der.Time(now)),
				Der.Explicit(5, Der.Integer(now.Ticks / 10 % 1_000_000)),
				Der.Explicit(6, Der.Integer(code)),
				Der.Optional(7, clientRealm is null ? null : Der.KerberosString(clientRealm)),
				Der.Optional(8, clientName?.Encode()),
				Der.Explicit(9, Der.KerberosString(realm)),
				Der.Explicit(10, serverName.Encode()),
				Der.Optional(11, text is null ? null : Der.KerberosString(text)),
				Der.Optional(12, data is null ? null : Der.OctetString(data))));
		}
	}

	internal sealed class KerberosKey(int eType, byte[] value)
	{
		internal int EType { get; } = eType;

		/// <summary>
		/// The key. Read-only so whoever holds the key wipes it through Clear.
		/// </summary>
		internal ReadOnlyMemory<byte> Value => value;

		internal static KerberosKey CreateRandom(int eType) => new(eType, RandomNumberGenerator.GetBytes(KerberosCrypto.KeySize(eType)));

		/// <summary>
		/// Encodes the key as an EncryptionKey.
		/// </summary>
		internal byte[] Encode() => Der.Sequence(Der.Explicit(0, Der.Integer(EType)), Der.Explicit(1, Der.OctetString(value)));

		/// <summary>
		/// Wipes the key, for an account whose drive closed (SiloRealmAccount.Clear).
		/// </summary>
		internal void Clear() => CryptographicOperations.ZeroMemory(value);

		internal static KerberosKey Parse(DerElement sequence)
		{
			int eType = 0;
			byte[] value = [];
			DerReader fields = sequence.Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 0)
					eType = (int)field.Inner().AsInteger();
				else if (field.ContextNumber == 1)
					value = field.Inner().AsOctets();
			}
			return new KerberosKey(eType, value);
		}
	}

	/// <summary>
	/// The AES encryption types of RFC 3962 (17 and 18) and RFC 8009 (19 and 20).
	/// This is a line-by-line port of a reference that passed the RFC test vectors.
	/// </summary>
	internal static class KerberosCrypto
	{
		internal static bool IsSupported(int eType) => eType is 17 or 18 or 19 or 20;

		internal static int KeySize(int eType) => eType is 17 or 19 ? 16 : 32;

		private static int MacSize(int eType) => eType switch
		{
			17 or 18 => 12,
			19 => 16,
			_ => 24
		};

		/// <summary>
		/// The keyed checksum type that goes with an encryption type.
		/// </summary>
		internal static int ChecksumType(int eType) => eType switch
		{
			17 => 15,
			18 => 16,
			19 => 19,
			20 => 20,
			_ => 0
		};

		/// <summary>
		/// The encryption type that a keyed checksum type belongs to, or 0 when it isn't one of the AES checksums.
		/// </summary>
		internal static int ChecksumEType(int checksumType) => checksumType switch
		{
			15 => 17,
			16 => 18,
			19 => 19,
			20 => 20,
			_ => 0
		};

		internal static string ChecksumName(int checksumType) => checksumType switch
		{
			Krb.ChecksumRsaMd5 => "rsa-md5 (7), unkeyed",
			15 => "hmac-sha1-96-aes128 (15)",
			16 => "hmac-sha1-96-aes256 (16)",
			19 => "hmac-sha256-128-aes128 (19)",
			20 => "hmac-sha384-192-aes256 (20)",
			-138 => "hmac-md5 (-138)",
			Krb.ChecksumGss => "GSS (0x8003)",
			_ => "type " + checksumType.ToString(CultureInfo.InvariantCulture)
		};

		internal static string Name(int eType) => eType switch
		{
			17 => "aes128-cts-hmac-sha1-96 (17)",
			18 => "aes256-cts-hmac-sha1-96 (18)",
			19 => "aes128-cts-hmac-sha256-128 (19)",
			20 => "aes256-cts-hmac-sha384-192 (20)",
			23 => "rc4-hmac (23)",
			24 => "rc4-hmac-exp (24)",
			_ => "etype " + eType.ToString(CultureInfo.InvariantCulture)
		};

		/// <summary>
		/// Turns a password into a long-term key the way the client does, with the default iteration counts unless one is given.
		/// </summary>
		internal static KerberosKey StringToKey(int eType, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations = 0)
		{
			int size = KeySize(eType);
			if (eType is 17 or 18)
			{
				byte[] sha1Seed = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations > 0 ? iterations : 4096, HashAlgorithmName.SHA1, size);
				byte[] sha1Key = DeriveSha1(sha1Seed, "kerberos"u8);
				CryptographicOperations.ZeroMemory(sha1Seed);
				return new KerberosKey(eType, sha1Key);
			}
			ReadOnlySpan<byte> name = eType == 19 ? "aes128-cts-hmac-sha256-128"u8 : "aes256-cts-hmac-sha384-192"u8;
			byte[] namedSalt = new byte[name.Length + 1 + salt.Length];
			name.CopyTo(namedSalt);
			salt.CopyTo(namedSalt.AsSpan(name.Length + 1));
			byte[] sha2Seed = Rfc2898DeriveBytes.Pbkdf2(password, namedSalt, iterations > 0 ? iterations : 32768, eType == 19 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384, size);
			byte[] sha2Key = Kdf(eType, sha2Seed, "kerberos"u8, size * 8);
			CryptographicOperations.ZeroMemory(sha2Seed);
			return new KerberosKey(eType, sha2Key);
		}

		internal static byte[] Encrypt(KerberosKey key, int usage, ReadOnlySpan<byte> plaintext)
		{
			Span<byte> confounder = stackalloc byte[16];
			RandomNumberGenerator.Fill(confounder);
			return Encrypt(key, usage, plaintext, confounder);
		}

		/// <summary>
		/// Encrypts with the given confounder. The overload above passes a new random one for every message.
		/// </summary>
		internal static byte[] Encrypt(KerberosKey key, int usage, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> confounder)
		{
			byte[] ke = UsageKey(key, usage, 0xAA);
			byte[] ki = UsageKey(key, usage, 0x55);
			byte[] data = new byte[16 + plaintext.Length];
			confounder[..16].CopyTo(data);
			plaintext.CopyTo(data.AsSpan(16));
			byte[] cipher = CtsEncrypt(ke, data);
			byte[] mac = key.EType is 17 or 18 ? Hmac(key.EType, ki, data) : Hmac(key.EType, ki, WithZeroIv(cipher));
			int macSize = MacSize(key.EType);
			byte[] result = new byte[cipher.Length + macSize];
			cipher.CopyTo(result, 0);
			mac.AsSpan(0, macSize).CopyTo(result.AsSpan(cipher.Length));
			CryptographicOperations.ZeroMemory(data);
			return result;
		}

		/// <summary>
		/// Decrypts and checks integrity. A wrong key or key usage throws a CryptographicException.
		/// </summary>
		internal static byte[] Decrypt(KerberosKey key, int usage, ReadOnlySpan<byte> ciphertext)
		{
			if (!IsSupported(key.EType))
				throw new CryptographicException("Unsupported encryption type " + key.EType.ToString(CultureInfo.InvariantCulture) + ".");
			int macSize = MacSize(key.EType);
			if (ciphertext.Length < 16 + macSize)
				throw new CryptographicException("The ciphertext is too short.");
			byte[] ke = UsageKey(key, usage, 0xAA);
			byte[] ki = UsageKey(key, usage, 0x55);
			ReadOnlySpan<byte> cipher = ciphertext[..^macSize];
			ReadOnlySpan<byte> mac = ciphertext[^macSize..];
			if ((key.EType is 19 or 20) && !CryptographicOperations.FixedTimeEquals(Hmac(key.EType, ki, WithZeroIv(cipher)).AsSpan(0, macSize), mac))
				throw new CryptographicException("The integrity check failed, so the key or the key usage is wrong.");
			byte[] data = CtsDecrypt(ke, cipher);
			if ((key.EType is 17 or 18) && !CryptographicOperations.FixedTimeEquals(Hmac(key.EType, ki, data).AsSpan(0, macSize), mac))
				throw new CryptographicException("The integrity check failed, so the key or the key usage is wrong.");
			return data[16..];
		}

		/// <summary>
		/// The keyed checksum of the encryption type, for example of a TGS-REQ body.
		/// </summary>
		internal static byte[] Checksum(KerberosKey key, int usage, ReadOnlySpan<byte> data)
		{
			byte[] kc = UsageKey(key, usage, 0x99);
			return Hmac(key.EType, kc, data).AsSpan(0, MacSize(key.EType)).ToArray();
		}

		/// <summary>
		/// The Ke (0xAA), Ki (0x55) or Kc (0x99) key for a key usage.
		/// </summary>
		internal static byte[] UsageKey(KerberosKey key, int usage, byte kind)
		{
			Span<byte> constant = stackalloc byte[5];
			BinaryPrimitives.WriteInt32BigEndian(constant, usage);
			constant[4] = kind;
			if (key.EType is 17 or 18)
				return DeriveSha1(key.Value.Span, constant);
			int bits = kind == 0xAA ? KeySize(key.EType) * 8 : key.EType == 19 ? 128 : 192;
			return Kdf(key.EType, key.Value.Span, constant, bits);
		}

		private static byte[] WithZeroIv(ReadOnlySpan<byte> cipher)
		{
			byte[] result = new byte[16 + cipher.Length];
			cipher.CopyTo(result.AsSpan(16));
			return result;
		}

		private static byte[] Hmac(int eType, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => eType switch
		{
			17 or 18 => HMACSHA1.HashData(key, data),
			19 => HMACSHA256.HashData(key, data),
			_ => HMACSHA384.HashData(key, data)
		};

		/// <summary>
		/// DK from RFC 3961: AES-encrypts the n-folded constant, then each result again, until there are enough bytes.
		/// </summary>
		private static byte[] DeriveSha1(ReadOnlySpan<byte> key, ReadOnlySpan<byte> constant)
		{
			using Aes aes = Aes.Create();

			// The key comes as a span so SetKey takes it. Aes.Key's setter calls this same SetKey.
			aes.SetKey(key);
			byte[] block = NFold(constant, 16);
			byte[] result = new byte[key.Length];
			for (int filled = 0; filled < result.Length; filled += 16)
			{
				block = aes.EncryptEcb(block, PaddingMode.None);
				block.AsSpan(0, Math.Min(16, result.Length - filled)).CopyTo(result.AsSpan(filled));
			}
			return result;
		}

		/// <summary>
		/// KDF-HMAC-SHA2 from RFC 8009.
		/// </summary>
		private static byte[] Kdf(int eType, ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, int bits)
		{
			byte[] input = new byte[4 + label.Length + 1 + 4];
			BinaryPrimitives.WriteInt32BigEndian(input, 1);
			label.CopyTo(input.AsSpan(4));
			BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(4 + label.Length + 1), bits);
			return Hmac(eType, key, input).AsSpan(0, bits / 8).ToArray();
		}

		/// <summary>
		/// n-fold from RFC 3961, ported from MIT krb5's nfold.c.
		/// </summary>
		internal static byte[] NFold(ReadOnlySpan<byte> input, int outputBytes)
		{
			int inputBytes = input.Length;
			int a = outputBytes;
			int b = inputBytes;
			while (b != 0)
			{
				int c = b;
				b = a % b;
				a = c;
			}
			int lcm = outputBytes * inputBytes / a;
			byte[] output = new byte[outputBytes];
			int carry = 0;
			for (int index = lcm - 1; index >= 0; index--)
			{
				int msbit = ((inputBytes << 3) - 1 + (((inputBytes << 3) + 13) * (index / inputBytes)) + ((inputBytes - (index % inputBytes)) << 3)) % (inputBytes << 3);
				carry += (((input[(inputBytes - 1 - (msbit >> 3)) % inputBytes] << 8) | input[(inputBytes - (msbit >> 3)) % inputBytes]) >> ((msbit & 7) + 1)) & 0xFF;
				carry += output[index % outputBytes];

				// The byte keeps the low 8 bits and the rest carries on. Masked, because the app builds with CheckForOverflowUnderflow and "(byte)carry"
				// throws once the carry is above 255. Every AES key derivation of RFC 3961 runs through here.
				output[index % outputBytes] = (byte)(carry & 0xFF);
				carry >>= 8;
			}
			if (carry != 0)
			{
				for (int index = outputBytes - 1; index >= 0; index--)
				{
					carry += output[index];
					output[index] = (byte)(carry & 0xFF);
					carry >>= 8;
				}
			}
			return output;
		}

		/// <summary>
		/// AES in CBC mode with ciphertext stealing and a zero IV, where the last two blocks are always swapped (RFC 3962).
		/// </summary>
		internal static byte[] CtsEncrypt(byte[] key, ReadOnlySpan<byte> input)
		{
			if (input.Length < 16)
				throw new CryptographicException("AES-CTS needs at least one block.");
			using Aes aes = Aes.Create();
			aes.Key = key;
			if (input.Length == 16)
				return aes.EncryptEcb(input, PaddingMode.None);
			int blocks = (input.Length + 15) / 16;
			int lastLength = input.Length - ((blocks - 1) * 16);
			byte[] padded = new byte[blocks * 16];
			input.CopyTo(padded);
			byte[] chained = aes.EncryptCbc(padded, new byte[16], PaddingMode.None);
			byte[] output = new byte[input.Length];
			chained.AsSpan(0, (blocks - 2) * 16).CopyTo(output);
			chained.AsSpan((blocks - 1) * 16, 16).CopyTo(output.AsSpan((blocks - 2) * 16));
			chained.AsSpan((blocks - 2) * 16, lastLength).CopyTo(output.AsSpan((blocks - 1) * 16));
			return output;
		}

		internal static byte[] CtsDecrypt(byte[] key, ReadOnlySpan<byte> input)
		{
			if (input.Length < 16)
				throw new CryptographicException("AES-CTS needs at least one block.");
			using Aes aes = Aes.Create();
			aes.Key = key;
			if (input.Length == 16)
				return aes.DecryptEcb(input, PaddingMode.None);
			int blocks = (input.Length + 15) / 16;
			int lastLength = input.Length - ((blocks - 1) * 16);
			ReadOnlySpan<byte> lastFull = input.Slice((blocks - 2) * 16, 16);
			ReadOnlySpan<byte> lastPartial = input[((blocks - 1) * 16)..];
			byte[] decrypted = aes.DecryptEcb(lastFull, PaddingMode.None);
			byte[] previous = new byte[16];
			lastPartial.CopyTo(previous);
			decrypted.AsSpan(lastLength).CopyTo(previous.AsSpan(lastLength));
			byte[] output = new byte[input.Length];
			for (int index = 0; index < lastLength; index++)
				output[((blocks - 1) * 16) + index] = (byte)(decrypted[index] ^ lastPartial[index]);
			byte[] chain = new byte[(blocks - 1) * 16];
			input[..((blocks - 2) * 16)].CopyTo(chain);
			previous.CopyTo(chain, (blocks - 2) * 16);
			byte[] plain = aes.DecryptCbc(chain, new byte[16], PaddingMode.None);
			plain.CopyTo(output, 0);
			return output;
		}
	}
}

// The realm's KDC and the server side of the Kerberos sign-in.
internal static partial class SiloDrive
{
	internal sealed class SiloRealmAccount
	{
		private readonly byte[] password;
		private readonly Dictionary<int, KerberosKey> userKeys = [];
		private readonly Lock gate = new();

		internal SiloRealmAccount(string realm, string userName, ReadOnlySpan<char> passwordText)
		{
			UserName = userName;
			Salt = realm + userName;
			password = new byte[Encoding.UTF8.GetByteCount(passwordText)];
			_ = Encoding.UTF8.GetBytes(passwordText, password);
		}

		internal string UserName { get; }

		/// <summary>
		/// The default salt: the realm followed by the user name.
		/// </summary>
		internal string Salt { get; }

		internal PrincipalName Principal => new(Krb.NtPrincipal, [UserName]);

		internal KerberosKey UserKey(int eType)
		{
			lock (gate)
			{
				if (!userKeys.TryGetValue(eType, out KerberosKey? key))
				{
					key = KerberosCrypto.StringToKey(eType, password, Encoding.UTF8.GetBytes(Salt));
					userKeys[eType] = key;
				}
				return key;
			}
		}

		/// <summary>
		/// Wipes the password and the keys made from it when the drive closes.
		/// </summary>
		internal void Clear()
		{
			lock (gate)
			{
				CryptographicOperations.ZeroMemory(password);
				foreach (KerberosKey key in userKeys.Values)
					key.Clear();
				userKeys.Clear();
			}
		}
	}

	/// <summary>
	/// The realm: one account per open drive, the TGS and the silo servers. Every key is random and lives only in memory for as long as the KDC runs.
	/// </summary>
	internal sealed class SiloRealm
	{
		internal static readonly TimeSpan TicketLifetime = TimeSpan.FromHours(10);

		private readonly Dictionary<string, SiloRealmAccount> accounts = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<int, KerberosKey> krbtgtKeys = [];
		private readonly Dictionary<int, KerberosKey> serviceKeys = [];
		private readonly string[] hostNames;
		private readonly Lock gate = new();

		internal SiloRealm(string realm, string[] hostNames)
		{
			Realm = realm;
			this.hostNames = hostNames;
		}

		internal string Realm { get; }

		/// <summary>
		/// Every name a silo server answers to: one per drive slot.
		/// </summary>
		internal IReadOnlyList<string> HostNames => hostNames;

		internal PrincipalName KrbtgtName => new(Krb.NtServiceInstance, ["krbtgt", Realm]);

		internal SiloRealmAccount AddAccount(string userName, ReadOnlySpan<char> password)
		{
			SiloRealmAccount account = new(Realm, userName, password);
			lock (gate)
				accounts.Add(userName, account);
			return account;
		}

		/// <summary>
		/// Removes the account of a drive that closed and wipes its keys.
		/// </summary>
		internal void RemoveAccount(SiloRealmAccount account)
		{
			lock (gate)
				_ = accounts.Remove(account.UserName);
			account.Clear();
		}

		internal int AccountCount
		{
			get
			{
				lock (gate)
					return accounts.Count;
			}
		}

		internal KerberosKey KrbtgtKey(int eType) => RandomKey(krbtgtKeys, eType);

		internal KerberosKey ServiceKey(int eType) => RandomKey(serviceKeys, eType);

		private KerberosKey RandomKey(Dictionary<int, KerberosKey> keys, int eType)
		{
			lock (gate)
			{
				if (!keys.TryGetValue(eType, out KerberosKey? key))
				{
					key = KerberosKey.CreateRandom(eType);
					keys[eType] = key;
				}
				return key;
			}
		}

		internal bool IsRealm(string? value) => string.Equals(value, Realm, StringComparison.OrdinalIgnoreCase);

		/// <summary>
		/// The account a client name names, given as a plain name or as an enterprise name with the realm after an at sign.
		/// </summary>
		internal SiloRealmAccount? FindAccount(PrincipalName? name)
		{
			if (name is null || name.Names.Count != 1)
				return null;
			string value = name.Names[0];
			string suffix = "@" + Realm;
			if (value.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
				value = value[..^suffix.Length];
			lock (gate)
				return accounts.GetValueOrDefault(value);
		}

		internal bool IsKrbtgt(PrincipalName? name) =>
			name is not null && name.Names.Count == 2 &&
			string.Equals(name.Names[0], "krbtgt", StringComparison.OrdinalIgnoreCase) &&
			IsRealm(name.Names[1]);

		/// <summary>
		/// Any service class on one of the slot host names, such as cifs/ or host/, is a silo server.
		/// </summary>
		internal bool IsService(PrincipalName? name) =>
			name is not null && name.Names.Count == 2 &&
			!string.Equals(name.Names[0], "krbtgt", StringComparison.OrdinalIgnoreCase) &&
			Array.Exists(hostNames, host => string.Equals(name.Names[1], host, StringComparison.OrdinalIgnoreCase));
	}

	/// <summary>
	/// The KDC: the AS exchange with encrypted-timestamp pre-authentication, and the TGS exchange.
	/// It never offers armoring (PA-FX-FAST) and ignores PAC requests, so its tickets carry no PAC or claims.
	/// </summary>
	internal sealed class Kdc(SiloRealm realm, TraceLog log)
	{
		private int requestCount;

		internal int RequestCount => Volatile.Read(ref requestCount);

		internal byte[] Handle(byte[] message, string transport)
		{
			_ = Interlocked.Increment(ref requestCount);
			log.Message("KDC request over " + transport, message);
			byte[] reply;
			try
			{
				byte tag = message.Length > 0 ? message[0] : (byte)0;
				reply = tag == Der.Application(Krb.AsRequest)
					? HandleAs(KdcRequest.Parse(message), transport)
					: tag == Der.Application(Krb.TgsRequest)
					? HandleTgs(KdcRequest.Parse(message), transport)
					: Fail(Krb.ErrorGeneric, null, $"Not a KDC request (tag 0x{tag:X2}).");
			}
			catch (Exception exception)
			{
				log.Line("   KDC couldn't read the request: " + exception.Message, ConsoleColor.Red);
				reply = Fail(Krb.ErrorGeneric, null, exception.Message);
			}
			log.Message("KDC reply over " + transport, reply);
			return reply;
		}

		internal byte[] TooBig() => KerberosError.Encode(Krb.ErrorResponseTooBig, realm.Realm, realm.KrbtgtName, null, null, null, null);

		private byte[] HandleAs(KdcRequest request, string transport)
		{
			log.Line($"   KDC <- {transport} AS-REQ: {Describe(request)}");
			if (!realm.IsRealm(request.Realm))
				return Fail(Krb.ErrorWrongRealm, request, "This KDC only serves " + realm.Realm + ".");
			if (request.ClientName is not PrincipalName requestedClient || realm.FindAccount(requestedClient) is not SiloRealmAccount account)
				return Fail(Krb.ErrorClientUnknown, request, "Unknown client.");
			if (!realm.IsKrbtgt(request.ServerName))
				return Fail(Krb.ErrorServerUnknown, request, "The AS exchange here only issues TGTs.");
			List<int> eTypes = Shared(request.ETypes);
			if (eTypes.Count == 0)
				return Fail(Krb.ErrorETypeNotSupported, request, "None of the requested encryption types is supported.");

			PaData? timestamp = request.Find(Krb.PaEncryptedTimestamp);
			if (timestamp is null)
			{
				byte[] methods = Der.SequenceOf((byte[][])[PaData.Encode(Krb.PaEncryptedTimestamp, []), PaData.Encode(Krb.PaETypeInfo2, ETypeInfo2(eTypes, account.Salt))]);
				log.Line($"   KDC -> KDC_ERR_PREAUTH_REQUIRED, offering {Names(eTypes)} with salt \"{account.Salt}\"");
				return Fail(Krb.ErrorPreAuthRequired, request, null, methods);
			}

			EncryptedData encryptedTimestamp = EncryptedData.Parse(new DerReader(timestamp.Value).ReadSingle(Der.SequenceTag));
			if (!Allowed.Contains(encryptedTimestamp.EType))
				return Fail(Krb.ErrorETypeNotSupported, request, "The timestamp's encryption type isn't supported.");
			KerberosKey replyKey = account.UserKey(encryptedTimestamp.EType);
			DateTime clientTime;
			try
			{
				clientTime = ParseTimestamp(KerberosCrypto.Decrypt(replyKey, 1, encryptedTimestamp.Cipher.Span));
			}
			catch (CryptographicException)
			{
				log.Line("   KDC: the encrypted timestamp didn't decrypt, so Windows derived a different key from the password and salt.", ConsoleColor.Red);
				return Fail(Krb.ErrorPreAuthFailed, request, "Pre-authentication failed.");
			}
			DateTime now = Krb.Now();
			if ((now - clientTime).Duration() > Krb.AllowedSkew)
				return Fail(Krb.ErrorSkew, request, "The clocks differ too much.");

			int sessionEType = eTypes[0];
			PrincipalName clientName = (request.Options & Krb.OptionCanonicalize) != 0 ? account.Principal : requestedClient;
			TicketContents contents = new()
			{
				Flags = Krb.TicketInitial | Krb.TicketPreAuthent,
				Key = KerberosKey.CreateRandom(sessionEType),
				ClientRealm = realm.Realm,
				ClientName = clientName,
				AuthTime = now,
				StartTime = now,
				EndTime = EndTime(now, request.Till, null)
			};
			byte[] ticket = BuildTicket(realm.KrbtgtName, realm.KrbtgtKey(sessionEType), contents);
			byte[] encryptedPart = EncKdcRepPart(25, contents, request.Nonce, realm.KrbtgtName);
			byte[] reply = Der.App(Krb.AsReply, Der.Sequence(
				Der.Explicit(0, Der.Integer(5)),
				Der.Explicit(1, Der.Integer(Krb.AsReply)),
				Der.Explicit(2, Der.SequenceOf((byte[][])[PaData.Encode(Krb.PaETypeInfo2, ETypeInfo2((int[])[replyKey.EType], account.Salt))])),
				Der.Explicit(3, Der.KerberosString(realm.Realm)),
				Der.Explicit(4, clientName.Encode()),
				Der.Explicit(5, ticket),
				Der.Explicit(6, new EncryptedData(replyKey.EType, KerberosCrypto.Encrypt(replyKey, 3, encryptedPart)).Encode())));
			log.Line($"   KDC -> AS-REP: TGT for {clientName}@{realm.Realm}, session key {KerberosCrypto.Name(sessionEType)}, reply encrypted with {KerberosCrypto.Name(replyKey.EType)}", ConsoleColor.Green);
			return reply;
		}

		private byte[] HandleTgs(KdcRequest request, string transport)
		{
			log.Line($"   KDC <- {transport} TGS-REQ: {Describe(request)}");
			PaData? apData = request.Find(Krb.PaTgsRequest);
			if (apData is null)
				return Fail(Krb.ErrorGeneric, request, "The TGS-REQ has no PA-TGS-REQ.");
			ApRequest apRequest = ApRequest.Parse(apData.Value);
			if (!realm.IsKrbtgt(apRequest.Ticket.ServerName))
				return Fail(Krb.ErrorServerUnknown, request, "The ticket in PA-TGS-REQ isn't this realm's TGT.");
			TicketContents tgt;
			Authenticator authenticator;
			try
			{
				tgt = TicketContents.Parse(KerberosCrypto.Decrypt(realm.KrbtgtKey(apRequest.Ticket.EncryptedPart.EType), 2, apRequest.Ticket.EncryptedPart.Cipher.Span));
				authenticator = Authenticator.Parse(KerberosCrypto.Decrypt(tgt.Key, 7, apRequest.Authenticator.Cipher.Span));
			}
			catch (CryptographicException)
			{
				return Fail(Krb.ErrorModified, request, "The TGT or its authenticator didn't decrypt.");
			}
			DateTime now = Krb.Now();
			if (now > tgt.EndTime + Krb.AllowedSkew)
				return Fail(Krb.ErrorTicketExpired, request, "The TGT has expired.");
			if (!authenticator.Matches(tgt))
				return Fail(Krb.ErrorBadMatch, request, "The authenticator names a different client than the TGT.");
			if ((now - authenticator.Time).Duration() > Krb.AllowedSkew)
				return Fail(Krb.ErrorSkew, request, "The clocks differ too much.");

			// The drive of this account closed. Windows keeps its TGT in the logon session's ticket cache until it expires, but it gets no more tickets.
			if (realm.FindAccount(tgt.ClientName) is null)
				return Fail(Krb.ErrorClientUnknown, request, "The silo of this account is locked.");
			log.Line($"   KDC: the TGS-REQ authenticator has checksum {(authenticator.Checksum is null ? "none" : KerberosCrypto.ChecksumName(authenticator.ChecksumType))} and {(authenticator.Subkey is null ? "no subkey" : "a subkey " + KerberosCrypto.Name(authenticator.Subkey.EType))}");
			if (authenticator.Checksum is not ReadOnlyMemory<byte> checksum)
				return Fail(Krb.ErrorInappropriateChecksum, request, "The authenticator has no checksum of the request.");
			byte[]? expectedChecksum = RequestChecksum(authenticator.ChecksumType, tgt.Key, request.Body.Span);
			if (expectedChecksum is null)
				return Fail(Krb.ErrorInappropriateChecksum, request, $"The authenticator's checksum type {KerberosCrypto.ChecksumName(authenticator.ChecksumType)} doesn't fit a {KerberosCrypto.Name(tgt.Key.EType)} session key.");
			if (!CryptographicOperations.FixedTimeEquals(expectedChecksum, checksum.Span))
				return Fail(Krb.ErrorModified, request, "The request body doesn't match the authenticator's checksum.");
			if (!realm.IsRealm(request.Realm) || request.ServerName is not PrincipalName serverName || !realm.IsService(serverName))
			{
				log.Line($"   KDC: Windows asked for {request.ServerName}@{request.Realm}, but this realm only has services on {string.Join(", ", realm.HostNames)} in {realm.Realm}.", ConsoleColor.Yellow);
				return Fail(Krb.ErrorServerUnknown, request, "Unknown service.");
			}
			List<int> eTypes = Shared(request.ETypes);
			if (eTypes.Count == 0)
				return Fail(Krb.ErrorETypeNotSupported, request, "None of the requested encryption types is supported.");

			int sessionEType = eTypes[0];
			TicketContents contents = new()
			{
				Flags = Krb.TicketPreAuthent,
				Key = KerberosKey.CreateRandom(sessionEType),
				ClientRealm = tgt.ClientRealm,
				ClientName = tgt.ClientName,
				AuthTime = tgt.AuthTime,
				StartTime = now,
				EndTime = EndTime(now, request.Till, tgt.EndTime)
			};
			byte[] ticket = BuildTicket(serverName, realm.ServiceKey(sessionEType), contents);
			byte[] encryptedPart = EncKdcRepPart(26, contents, request.Nonce, serverName);
			KerberosKey replyKey = authenticator.Subkey ?? tgt.Key;
			int replyUsage = authenticator.Subkey is null ? 8 : 9;
			byte[] reply = Der.App(Krb.TgsReply, Der.Sequence(
				Der.Explicit(0, Der.Integer(5)),
				Der.Explicit(1, Der.Integer(Krb.TgsReply)),
				Der.Explicit(3, Der.KerberosString(tgt.ClientRealm)),
				Der.Explicit(4, tgt.ClientName.Encode()),
				Der.Explicit(5, ticket),
				Der.Explicit(6, new EncryptedData(replyKey.EType, KerberosCrypto.Encrypt(replyKey, replyUsage, encryptedPart)).Encode())));
			log.Line($"   KDC -> TGS-REP: ticket for {serverName}@{realm.Realm}, session key {KerberosCrypto.Name(sessionEType)}, reply encrypted with the {(authenticator.Subkey is null ? "TGT session key" : "authenticator subkey")}", ConsoleColor.Green);
			return reply;
		}

		/// <summary>
		/// The checksum of the TGS-REQ body that the authenticator should carry, or null when its type isn't acceptable.
		/// Windows uses the unkeyed RSA-MD5 type (7) here even with AES session keys; Heimdal and MIT KDCs accept it for that reason.
		/// It is still bound to the client: it sits inside the authenticator, which is encrypted and HMAC-protected with the TGT session key,
		/// so changing the request body would take an MD5 second preimage, not just a collision.
		/// </summary>
		private static byte[]? RequestChecksum(int checksumType, KerberosKey sessionKey, ReadOnlySpan<byte> body)
		{
			if (checksumType == Krb.ChecksumRsaMd5)
			{
#pragma warning disable CA5351 // Windows 11 26H2 build 26300.10253 chooses RSA-MD5 for this checksum. See the summary.
				return MD5.HashData(body);
#pragma warning restore CA5351
			}
			if (KerberosCrypto.ChecksumEType(checksumType) == sessionKey.EType)
				return KerberosCrypto.Checksum(sessionKey, 6, body);
			return null;
		}

		private byte[] BuildTicket(PrincipalName serverName, KerberosKey ticketKey, TicketContents contents) =>
			new Ticket(realm.Realm, serverName, new EncryptedData(ticketKey.EType, KerberosCrypto.Encrypt(ticketKey, 2, contents.Encode()))).Encode();

		/// <summary>
		/// EncASRepPart (application 25) or EncTGSRepPart (application 26).
		/// </summary>
		private byte[] EncKdcRepPart(int application, TicketContents contents, long nonce, PrincipalName serverName) => Der.App(application, Der.Sequence(
			Der.Explicit(0, contents.Key.Encode()),
			Der.Explicit(1, Der.Sequence(Der.Sequence(Der.Explicit(0, Der.Integer(0)), Der.Explicit(1, Der.Time(contents.AuthTime))))),
			Der.Explicit(2, Der.Integer(nonce)),
			Der.Explicit(4, Der.Flags(contents.Flags)),
			Der.Explicit(5, Der.Time(contents.AuthTime)),
			Der.Explicit(6, Der.Time(contents.StartTime)),
			Der.Explicit(7, Der.Time(contents.EndTime)),
			Der.Explicit(9, Der.KerberosString(realm.Realm)),
			Der.Explicit(10, serverName.Encode())));

		private static byte[] ETypeInfo2(IEnumerable<int> eTypes, string salt) =>
			Der.SequenceOf(eTypes.Select(eType => Der.Sequence(Der.Explicit(0, Der.Integer(eType)), Der.Explicit(1, Der.KerberosString(salt)))));

		private byte[] Fail(int code, KdcRequest? request, string? text, byte[]? data = null)
		{
			if (code != Krb.ErrorPreAuthRequired)
				log.Line($"   KDC -> {Krb.ErrorName(code)}{(text is null ? string.Empty : ": " + text)}", ConsoleColor.Yellow);
			PrincipalName? clientName = request?.ClientName;
			return KerberosError.Encode(code, realm.Realm, request?.ServerName ?? realm.KrbtgtName, clientName is null ? null : realm.Realm, clientName, text, data);
		}

		private static DateTime ParseTimestamp(byte[] plaintext)
		{
			DerReader fields = new DerReader(plaintext).Read(Der.SequenceTag).Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				if (field.ContextNumber == 0)
					return field.Inner().AsTime();
			}
			throw new InvalidDataException("The encrypted timestamp has no time.");
		}

		private static DateTime EndTime(DateTime now, DateTime? till, DateTime? limit)
		{
			DateTime end = now + SiloRealm.TicketLifetime;
			if (till is DateTime requested && requested > now && requested < end)
				end = requested;
			if (limit is DateTime cap && cap < end)
				end = cap;
			return end;
		}

		/// <summary>
		/// The encryption types this KDC issues, strongest first. AES-128 and RC4 are never used, even when Windows offers them.
		/// </summary>
		private static readonly int[] Allowed = [20, 19, 18];

		private static List<int> Shared(List<int> requested) => [.. Allowed.Where(requested.Contains)];

		private static string Names(IEnumerable<int> eTypes) => string.Join(", ", eTypes.Select(KerberosCrypto.Name));

		private static string Describe(KdcRequest request)
		{
			string client = request.ClientName is null ? string.Empty : $"client {request.ClientName} (name type {request.ClientName.Type}), ";
			string padata = request.PreAuthentication.Count == 0 ? "none" : string.Join(", ", request.PreAuthentication.Select(item => Krb.PaName(item.Type)));
			return $"{client}service {request.ServerName}@{request.Realm}, encryption types {Names(request.ETypes)}, pre-auth data {padata}, options 0x{request.Options.ToString("X8", CultureInfo.InvariantCulture)}";
		}
	}

	/// <summary>
	/// Serves the KDC on UDP and TCP port 88 of one loopback address. Windows sent its first request over UDP in the earlier test, so both are needed.
	/// </summary>
	internal sealed partial class KdcListener : IDisposable
	{
		// SIO_UDP_CONNRESET. Without it, a client that went away makes the next UDP receive fail.
		private const int UdpConnectionReset = unchecked((int)0x9800000C);

		private readonly Kdc kdc;
		private readonly UdpClient udp;
		private readonly TcpListener tcp;
		private readonly CancellationTokenSource stop = new();

		internal KdcListener(Kdc kdc, IPAddress address)
		{
			this.kdc = kdc;
			udp = new UdpClient(new IPEndPoint(address, 88));
			_ = udp.Client.IOControl(UdpConnectionReset, [0, 0, 0, 0], null);
			tcp = new TcpListener(address, 88);
			try
			{
				tcp.Start();
			}
			catch
			{
				// TcpListener makes its socket in its constructor, and a Start that can't bind leaves it open, so it's closed here too.
				udp.Dispose();
				tcp.Dispose();
				throw;
			}
			_ = Task.Run(ReceiveUdpAsync);
			_ = Task.Run(AcceptTcpAsync);
		}

		private async Task ReceiveUdpAsync()
		{
			while (!stop.IsCancellationRequested)
			{
				UdpReceiveResult received;
				try
				{
					received = await udp.ReceiveAsync(stop.Token);
				}
				catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException)
				{
					return;
				}
				catch (SocketException)
				{
					continue;
				}
				byte[] reply = kdc.Handle(received.Buffer, "UDP");

				// A reply that might not fit a datagram makes the client retry over TCP, as RFC 4120 describes.
				if (reply.Length > 1400)
					reply = kdc.TooBig();
				try
				{
					_ = await udp.SendAsync(reply, received.RemoteEndPoint, stop.Token);
				}
				catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
				{
				}
			}
		}

		private async Task AcceptTcpAsync()
		{
			while (!stop.IsCancellationRequested)
			{
				TcpClient client;
				try
				{
					client = await tcp.AcceptTcpClientAsync(stop.Token);
				}
				catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
				{
					return;
				}
				_ = Task.Run(() => ServeTcpAsync(client));
			}
		}

		/// <summary>
		/// Each TCP message has a 4-byte big-endian length in front of it.
		/// </summary>
		private async Task ServeTcpAsync(TcpClient client)
		{
			using (client)
			{
				try
				{
					NetworkStream stream = client.GetStream();
					byte[] header = new byte[4];
					while (!stop.IsCancellationRequested)
					{
						await stream.ReadExactlyAsync(header, stop.Token);
						int length = BinaryPrimitives.ReadInt32BigEndian(header);
						if (length is <= 0 or > 65536)
							return;
						byte[] message = new byte[length];
						await stream.ReadExactlyAsync(message, stop.Token);
						byte[] reply = kdc.Handle(message, "TCP");
						byte[] framed = new byte[4 + reply.Length];
						BinaryPrimitives.WriteInt32BigEndian(framed, reply.Length);
						reply.CopyTo(framed, 4);
						await stream.WriteAsync(framed, stop.Token);
					}
				}
				catch (Exception exception) when (exception is EndOfStreamException or IOException or OperationCanceledException or ObjectDisposedException or SocketException)
				{
				}
			}
		}

		public void Dispose()
		{
			stop.Cancel();
			udp.Dispose();

			// TcpListener.Dispose is Stop.
			tcp.Dispose();

			// Last, after the sockets are closed, as SmbServer.DisposeAsync does: the receive loops may still be finishing. They only read
			// IsCancellationRequested, which works after Dispose, and take Token inside try blocks that catch ObjectDisposedException.
			stop.Dispose();
		}
	}

	internal static class Oids
	{
		internal static readonly byte[] Spnego = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
		internal static readonly byte[] Kerberos = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
		internal static readonly byte[] MicrosoftKerberos = [0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];
		internal static readonly byte[] IAKerb = [0x2B, 0x06, 0x01, 0x05, 0x02, 0x05];
		internal static readonly byte[] NegoEx = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1E];
		internal static readonly byte[] Ntlm = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];

		internal static bool IsKerberos(ReadOnlySpan<byte> oid) => oid.SequenceEqual(Kerberos) || oid.SequenceEqual(MicrosoftKerberos);

		internal static string Name(ReadOnlySpan<byte> oid)
		{
			if (oid.SequenceEqual(Kerberos))
				return "Kerberos";
			if (oid.SequenceEqual(MicrosoftKerberos))
				return "Kerberos (Microsoft OID)";
			if (oid.SequenceEqual(IAKerb))
				return "IAKerb";
			if (oid.SequenceEqual(NegoEx))
				return "NegoEx";
			if (oid.SequenceEqual(Ntlm))
				return "NTLM";
			if (oid.SequenceEqual(Spnego))
				return "SPNEGO";
			return "OID " + Convert.ToHexString(oid);
		}
	}

	/// <summary>
	/// The parts of a SPNEGO NegTokenInit that matter here.
	/// </summary>
	internal sealed class SpnegoInit
	{
		internal List<byte[]> Mechanisms { get; } = [];

		internal ReadOnlyMemory<byte>? MechToken { get; private set; }

		internal bool HasMechListMic { get; private set; }

		/// <summary>
		/// Reads a GSS initial token that wraps SPNEGO. Returns null when the token is a raw Kerberos token instead.
		/// </summary>
		internal static SpnegoInit? TryParse(ReadOnlyMemory<byte> token)
		{
			DerElement wrapper = new DerReader(token).ReadSingle(Der.Application(0));
			DerReader inside = wrapper.Open();
			byte[] oid = inside.Read(Der.ObjectIdentifierTag).AsOidBody();
			if (!oid.AsSpan().SequenceEqual(Oids.Spnego))
				return null;
			DerElement negTokenInit = inside.Read(Der.Context(0)).Inner();
			SpnegoInit result = new();
			DerReader fields = negTokenInit.Open();
			while (fields.HasMore)
			{
				DerElement field = fields.Read();
				switch (field.ContextNumber)
				{
					case 0:
						DerReader mechanisms = field.Inner().Open();
						while (mechanisms.HasMore)
							result.Mechanisms.Add(mechanisms.Read(Der.ObjectIdentifierTag).AsOidBody());
						break;
					case 2:
						result.MechToken = field.Inner().AsOctets();
						break;
					case 3:
						result.HasMechListMic = true;
						break;
					default:
						break;
				}
			}
			return result;
		}
	}

	internal static class Spnego
	{
		/// <summary>
		/// The NegTokenInit2 an SMB server puts in its NEGOTIATE response. It offers only Kerberos, as the silo server will, so the client's first message carries a Kerberos AP-REQ.
		/// </summary>
		internal static byte[] ServerHint() => Der.Element(Der.Application(0), Der.Concat(
			Der.ObjectIdentifier(Oids.Spnego),
			Der.Explicit(0, Der.Sequence(
				Der.Explicit(0, Der.Sequence(Der.ObjectIdentifier(Oids.MicrosoftKerberos), Der.ObjectIdentifier(Oids.Kerberos))),
				Der.Explicit(3, Der.Sequence(Der.Explicit(0, Der.KerberosString("not_defined_in_RFC4178@please_ignore"))))))));

		/// <summary>
		/// A NegTokenResp that completes the exchange with the client's first mechanism.
		/// </summary>
		internal static byte[] AcceptCompleted(byte[] mechanism, byte[]? responseToken) => Der.Explicit(1, Der.Sequence(
			Der.Explicit(0, Der.Enumerated(0)),
			Der.Explicit(1, Der.ObjectIdentifier(mechanism)),
			Der.Optional(2, responseToken is null ? null : Der.OctetString(responseToken))));

		/// <summary>
		/// A one-line description of a client token, for the log.
		/// </summary>
		internal static string Describe(byte[] token)
		{
			try
			{
				SpnegoInit? init = SpnegoInit.TryParse(token);
				if (init is null)
					return "a raw Kerberos token (no SPNEGO)";
				string mechanisms = string.Join(", ", init.Mechanisms.Select(oid => Oids.Name(oid)));
				string inner = init.MechToken is ReadOnlyMemory<byte> mechToken ? DescribeKerberos(mechToken) : "no mechanism token";
				return $"SPNEGO NegTokenInit, mechanisms [{mechanisms}], {inner}{(init.HasMechListMic ? ", with a mechListMIC" : string.Empty)}";
			}
			catch (Exception exception) when (exception is InvalidDataException or ArgumentException or FormatException or OverflowException)
			{
				return "a token that couldn't be decoded: " + exception.Message;
			}
		}

		private static string DescribeKerberos(ReadOnlyMemory<byte> token)
		{
			DerElement wrapper = new DerReader(token).ReadSingle(Der.Application(0));
			DerReader inside = wrapper.Open();
			byte[] oid = inside.Read(Der.ObjectIdentifierTag).AsOidBody();
			ReadOnlyMemory<byte> rest = inside.Remaining;
			if (!Oids.IsKerberos(oid) || rest.Length < 2 || rest.Span[0] != 0x01 || rest.Span[1] != 0x00)
				return "a " + Oids.Name(oid) + " token";
			ApRequest request = ApRequest.Parse(rest[2..]);
			return $"a Kerberos AP-REQ for {request.Ticket.ServerName}@{request.Ticket.Realm} (ticket {KerberosCrypto.Name(request.Ticket.EncryptedPart.EType)})";
		}
	}

	internal sealed class AcceptResult
	{
		internal required ReadOnlyMemory<byte> ResponseToken { get; init; }

		internal required KerberosKey SessionKey { get; init; }

		internal required string Client { get; init; }

		internal required int TicketEType { get; init; }
	}

	/// <summary>
	/// What the silo's SMB server will do with SESSION_SETUP: unwrap SPNEGO, check the Kerberos AP-REQ with the service key, answer with an AP-REP and keep the session key that SMB signing and encryption start from.
	/// </summary>
	internal static class Acceptor
	{
		internal static AcceptResult Accept(SiloRealm realm, byte[] token)
		{
			SpnegoInit? init = SpnegoInit.TryParse(token);
			if (init is null)
				return AcceptKerberos(realm, token, null);
			if (init.Mechanisms.Count == 0 || !Oids.IsKerberos(init.Mechanisms[0]))
			{
				string first = init.Mechanisms.Count == 0 ? "nothing" : Oids.Name(init.Mechanisms[0]);
				throw new InvalidDataException($"Windows' first choice is {first}, not Kerberos. Accepting a later choice would need a mechListMIC exchange, which the silo server doesn't do.");
			}
			if (init.MechToken is not ReadOnlyMemory<byte> mechToken)
				throw new InvalidDataException("Windows didn't put a Kerberos token in its first message.");
			return AcceptKerberos(realm, mechToken, init.Mechanisms[0]);
		}

		private static AcceptResult AcceptKerberos(SiloRealm realm, ReadOnlyMemory<byte> gssToken, byte[]? spnegoMechanism)
		{
			DerElement wrapper = new DerReader(gssToken).ReadSingle(Der.Application(0));
			DerReader inside = wrapper.Open();
			byte[] mechanism = inside.Read(Der.ObjectIdentifierTag).AsOidBody();
			if (!Oids.IsKerberos(mechanism))
				throw new InvalidDataException("The token's mechanism is " + Oids.Name(mechanism) + ", not Kerberos.");
			ReadOnlyMemory<byte> rest = inside.Remaining;
			if (rest.Length < 2 || rest.Span[0] != 0x01 || rest.Span[1] != 0x00)
				throw new InvalidDataException("The Kerberos token isn't an AP-REQ.");
			ApRequest request = ApRequest.Parse(rest[2..]);

			Ticket ticket = request.Ticket;
			if (!realm.IsRealm(ticket.Realm) || !realm.IsService(ticket.ServerName))
				throw new InvalidDataException($"The ticket is for {ticket.ServerName}@{ticket.Realm}, not for this server.");
			TicketContents contents;
			try
			{
				contents = TicketContents.Parse(KerberosCrypto.Decrypt(realm.ServiceKey(ticket.EncryptedPart.EType), 2, ticket.EncryptedPart.Cipher.Span));
			}
			catch (CryptographicException)
			{
				throw new InvalidDataException("The ticket didn't decrypt with the server's key.");
			}
			DateTime now = DateTime.UtcNow;
			if (now + Krb.AllowedSkew < contents.StartTime || now - Krb.AllowedSkew > contents.EndTime)
				throw new InvalidDataException("The ticket isn't valid at this time.");

			Authenticator authenticator;
			try
			{
				authenticator = Authenticator.Parse(KerberosCrypto.Decrypt(contents.Key, 11, request.Authenticator.Cipher.Span));
			}
			catch (CryptographicException)
			{
				throw new InvalidDataException("The authenticator didn't decrypt with the ticket's session key.");
			}
			if (!authenticator.Matches(contents))
				throw new InvalidDataException("The authenticator names a different client than the ticket.");
			if ((now - authenticator.Time).Duration() > Krb.AllowedSkew)
				throw new InvalidDataException("The authenticator's time is too far from this computer's time.");

			// The GSS checksum (RFC 4121 section 4.1.1): 4-byte length, 16 bytes of channel bindings, then 4 bytes of flags.
			uint gssFlags = 0;
			if (authenticator.ChecksumType == Krb.ChecksumGss && authenticator.Checksum is { Length: >= 24 } gss)
				gssFlags = BinaryPrimitives.ReadUInt32LittleEndian(gss.Span.Slice(20, 4));

			bool mutual = (request.Options & Krb.ApMutualRequired) != 0 || (gssFlags & 2) != 0;
			byte[]? gssReply = null;
			if (mutual)
			{
				long sequenceNumber = RandomNumberGenerator.GetInt32(int.MaxValue);
				byte[] encryptedPart = Der.App(27, Der.Sequence(
					Der.Explicit(0, Der.Time(authenticator.Time)),
					Der.Explicit(1, Der.Integer(authenticator.Microseconds)),
					Der.Explicit(3, Der.Integer(sequenceNumber))));
				byte[] apReply = Der.App(Krb.ApReplyType, Der.Sequence(
					Der.Explicit(0, Der.Integer(5)),
					Der.Explicit(1, Der.Integer(Krb.ApReplyType)),
					Der.Explicit(2, new EncryptedData(contents.Key.EType, KerberosCrypto.Encrypt(contents.Key, 12, encryptedPart)).Encode())));
				gssReply = Der.Element(Der.Application(0), Der.Concat(Der.ObjectIdentifier(mechanism), [0x02, 0x00], apReply));
			}

			// With no subkey in the AP-REP, both sides use the client's subkey, or the ticket's session key when there is none.
			KerberosKey sessionKey = authenticator.Subkey ?? contents.Key;
			byte[] response = spnegoMechanism is null ? gssReply ?? [] : Spnego.AcceptCompleted(spnegoMechanism, gssReply);
			return new AcceptResult
			{
				ResponseToken = response,
				SessionKey = sessionKey,
				Client = $"{contents.ClientName}@{contents.ClientRealm}",
				TicketEType = ticket.EncryptedPart.EType
			};
		}
	}
}

/// <summary>
/// Drive mapping, File Explorer's token and this process's token.
/// </summary>
internal static partial class SiloDrive
{
	internal static unsafe partial class DriveMapping
	{
		// MSVC stores the multi-character constant 'ParT' as 0x50617254 and 'NolB' as 0x4E6F6C42.
		private const uint TagTransportParameters = 0x50617254;
		private const uint TagBlockNtlmParameters = 0x4E6F6C42;
		private const int TransportTypeWsk = 1;
		private const int TransportTypeQuic = 2;
		private const uint TcpPortSetFlag = 1;
		private const uint QuicPortSetFlag = 2;
		private const uint UseDiskDevice = 0;
		private const uint UseLotsOfForce = 2;
		private const uint ErrorMoreData = 234;

		// SHCNE_DRIVEREMOVED, SHCNE_DRIVEADD, SHCNF_PATHW, SHCNF_FLUSH and SHCNF_FLUSHNOWAIT from ShlObj_core.h.
		private const int ShcneDriveRemoved = 0x00000080;
		private const int ShcneDriveAdd = 0x00000100;
		private const uint ShcnfPathW = 0x0005;
		private const uint ShcnfFlush = 0x1000;
		private const uint ShcnfFlushNoWait = 0x3000;

		// WM_DEVICECHANGE (WinUser.h) with DBT_DEVICEARRIVAL or DBT_DEVICEREMOVECOMPLETE for a DBT_DEVTYP_VOLUME that is a network volume (DBTF_NET)
		// (Dbt.h), and the BroadcastSystemMessage flags BSF_IGNORECURRENTTASK, BSF_NOHANG, BSF_FORCEIFHUNG and recipient BSM_APPLICATIONS (WinUser.h).
		private const uint WmDeviceChange = 0x0219;
		private const nuint DbtDeviceArrival = 0x8000;
		private const nuint DbtDeviceRemoveComplete = 0x8004;
		private const uint DbtDevtypVolume = 2;
		private const ushort DbtfNet = 0x0002;
		private const uint BsfIgnoreCurrentTask = 0x00000002;
		private const uint BsfNoHang = 0x00000008;
		private const uint BsfForceIfHung = 0x00000020;
		private const uint BsmApplications = 0x00000008;

		/// <summary>
		/// Default leaves the transport to Windows (no 'ParT' block); Tcp and Quic force one.
		/// </summary>
		internal enum Transport
		{
			Default,
			Tcp,
			Quic
		}

		/// <summary>
		/// The use options: USE_OPTION_TRANSPORT_PARAMETERS followed by TRANSPORT_INFO, then, if asked, USE_OPTION_BLOCK_NTLM_PARAMETERS followed by BLOCK_NTLM_INFO.
		/// Each header's Length covers the header and its data, as LMUse.h says.
		/// TRANSPORT_INFO starts 8 bytes into its block: Type (4 bytes), SkipCertificateCheck (1 byte and 1 byte of padding), TcpPort, QuicPort and RdmaPort (2 bytes each), Flags (4 bytes).
		/// A port of 0 leaves the transport's default port.
		/// </summary>
		internal static byte[] UseOptions(Transport transport, ushort port, bool blockNtlm)
		{
			byte[] options = new byte[(transport == Transport.Default ? 0 : 24) + (blockNtlm ? 16 : 0)];
			Span<byte> span = options;
			int at = 0;
			if (transport != Transport.Default)
			{
				BinaryPrimitives.WriteUInt32LittleEndian(span[at..], TagTransportParameters);
				BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 4)..], 24);
				BinaryPrimitives.WriteInt32LittleEndian(span[(at + 8)..], transport == Transport.Quic ? TransportTypeQuic : TransportTypeWsk);

				// SkipCertificateCheck at offset 12 stays FALSE: Windows must trust the silo's certificate.
				if (port != 0 && transport == Transport.Quic)
				{
					BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 16)..], port);
					BinaryPrimitives.WriteUInt32LittleEndian(span[(at + 20)..], QuicPortSetFlag);
				}
				else if (port != 0)
				{
					BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 14)..], port);
					BinaryPrimitives.WriteUInt32LittleEndian(span[(at + 20)..], TcpPortSetFlag);
				}
				at += 24;
			}
			if (blockNtlm)
			{
				BinaryPrimitives.WriteUInt32LittleEndian(span[at..], TagBlockNtlmParameters);
				BinaryPrimitives.WriteUInt16LittleEndian(span[(at + 4)..], 16);
				span[at + 8] = 1;
			}
			return options;
		}

		/// <summary>
		/// The last free drive letter, skipping the ones given: an attempt still waiting on NetUseAdd hasn't taken its letter yet, but may still.
		/// </summary>
		internal static string FreeDriveLetter(ICollection<string>? avoid = null)
		{
			string[] used = [.. Environment.GetLogicalDrives().Select(drive => drive[..2].ToUpperInvariant())];
			for (char letter = 'Z'; letter >= 'D'; letter--)
			{
				string drive = letter + ":";
				if (!used.Contains(drive) && avoid?.Contains(drive) != true)
					return drive;
			}
			throw new IOException("No free drive letter.");
		}

		/// <summary>
		/// Maps the drive. With a user name, the user, domain and password are passed; without one, Windows uses the signed-in user's credentials.
		/// </summary>
		internal static uint Map(string localName, string remoteName, string? userName, string? domainName, ReadOnlySpan<char> password, byte[] useOptions, out uint parameterError)
		{
			char[]? secret = null;
			if (userName is not null)
			{
				secret = new char[password.Length + 1];
				password.CopyTo(secret);
			}
			try
			{
				fixed (char* local = localName)
				fixed (char* remote = remoteName)
				fixed (char* user = userName)
				fixed (char* domain = domainName)
				fixed (char* passwordText = secret)
				fixed (byte* options = useOptions)
				{
					USE_INFO_5 info = default;
					info.ui4_ui3.ui3_ui2.ui2_local = local;
					info.ui4_ui3.ui3_ui2.ui2_remote = remote;
					info.ui4_ui3.ui3_ui2.ui2_password = passwordText;
					info.ui4_ui3.ui3_ui2.ui2_asg_type = UseDiskDevice;
					info.ui4_ui3.ui3_ui2.ui2_username = user;
					info.ui4_ui3.ui3_ui2.ui2_domainname = domain;
					info.ui5_use_options_length = (uint)useOptions.Length;
					info.ui5_use_options = options;

					// USE_INFO_2 is the start of USE_INFO_5, so with no options the same structure goes in as level 2.
					return NativeMethods.NetUseAdd(null, useOptions.Length == 0 ? 2u : 5u, (IntPtr)(&info), out parameterError);
				}
			}
			finally
			{
				if (secret is not null)
					Array.Clear(secret);
			}
		}

		/// <summary>
		/// The name Explorer shows for a mapped share: the value _LabelFromReg in the user's MountPoints2 key for it, whose name is the UNC path with # in place of each backslash.
		/// The app would name the drive after the silo the same way. A null label removes the value. Per user, no elevation; returns whether it worked.
		/// With a user's SID it writes in that user's hive under HKEY_USERS, the one Explorer reads when the drive is in Explorer's logon session; without one,
		/// in this process's HKEY_CURRENT_USER.
		/// </summary>
		internal static bool SetLabel(string remoteName, string? label, SecurityIdentifier? user = null)
		{
			string keyPath = (user is null ? string.Empty : user.Value + @"\") + @"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\" + remoteName.Replace('\\', '#');
			RegistryKey root = user is null ? Registry.CurrentUser : Registry.Users;
			try
			{
				if (label is null)
				{
					using RegistryKey? existing = root.OpenSubKey(keyPath, writable: true);
					existing?.DeleteValue("_LabelFromReg", throwOnMissingValue: false);
					return true;
				}
				using RegistryKey key = root.CreateSubKey(keyPath, writable: true);
				key.SetValue("_LabelFromReg", label, RegistryValueKind.String);
				return true;
			}
			catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
			{
				return false;
			}
		}

		/// <summary>
		/// Removes the drive even with files open on it (USE_LOTS_OF_FORCE): Windows closes them, and an app's next use of one fails. Nothing waits for an app.
		/// </summary>
		internal static uint Unmap(string localName) => NativeMethods.NetUseDel(null, localName, UseLotsOfForce);

		/// <summary>
		/// Tells Explorer that a drive letter was added or removed, so This PC and any Explorer window on the drive update right away. It sends two
		/// notices: the shell's change notice (SHChangeNotify) and the WM_DEVICECHANGE broadcast for a network volume, which every top-level window
		/// gets when a volume comes or goes and which tools that add drive letters also send.
		/// Both notices have to come from a process in Explorer's logon session. The shell notice names the drive by its path, and a drive letter only
		/// exists in the logon session it was mapped into. When the elevated app mapped the drive into Explorer's session and sent the notices itself,
		/// the drive worked and opened in Explorer, but This PC didn't list it, because the notices came from the elevated session, where the letter
		/// doesn't exist. So when the app runs elevated, its unelevated relaunch sends them instead (Startup_OpenInExplorer and Startup_DriveRemoved),
		/// and This PC lists the drive. Tested on Windows 11 26H2 build 26300.10253.
		/// </summary>
		/// <param name="localName">The drive letter and its colon, such as "Z:".</param>
		/// <param name="added">True when the drive letter was added, false when it was removed.</param>
		/// <param name="wait">
		/// Whether to return only after both notices are delivered.
		/// True: SHChangeNotify gets SHCNF_FLUSH, which returns after the notice is delivered, and the broadcast runs on the calling thread.
		/// Startup_OpenInExplorer and Startup_DriveRemoved pass true because they run in the unelevated relaunch, whose process exits as soon as they
		/// return. A broadcast still running on a thread-pool thread at that point would end with the process.
		/// False: SHChangeNotify gets SHCNF_FLUSHNOWAIT, which returns once delivery has started, and the broadcast runs on a thread-pool thread.
		/// OpenAsync and Close pass false because the app keeps running while the notices are delivered, so opening or closing a drive never waits
		/// for Explorer or for a window that is slow to answer the broadcast.
		/// </param>
		internal static void NotifyExplorer(string localName, bool added, bool wait)
		{
			string root = localName + "\\";
			fixed (char* path = root)
				NativeMethods.SHChangeNotify(added ? ShcneDriveAdd : ShcneDriveRemoved, ShcnfPathW | (wait ? ShcnfFlush : ShcnfFlushNoWait), (IntPtr)path, IntPtr.Zero);

			if (wait)
				BroadcastDriveChange(localName, added);
			else
				_ = Task.Run(() => BroadcastDriveChange(localName, added));
		}

		/// <summary>
		/// The device-change broadcast for one drive letter. It is sent, not posted, because its lParam points to the DEV_BROADCAST_VOLUME, and a pointer
		/// can't be posted to another process. A window that doesn't answer is timed out and skipped (NOHANG with FORCEIFHUNG), so a hung app can't hold it up.
		/// </summary>
		private static void BroadcastDriveChange(string localName, bool added)
		{
			DEV_BROADCAST_VOLUME volume = new()
			{
				dbcv_size = (uint)sizeof(DEV_BROADCAST_VOLUME),
				dbcv_devicetype = DbtDevtypVolume,
				dbcv_unitmask = 1u << (char.ToUpperInvariant(localName[0]) - 'A'),
				dbcv_flags = DbtfNet
			};
			uint recipients = BsmApplications;
			int result = NativeMethods.BroadcastSystemMessageW(BsfIgnoreCurrentTask | BsfNoHang | BsfForceIfHung, ref recipients, WmDeviceChange,
				added ? DbtDeviceArrival : DbtDeviceRemoveComplete, (IntPtr)(&volume));
			if (result < 0)
				Logger.Write(string.Concat("Silo drive: the device-change broadcast for ", localName, " failed: ", new Win32Exception(Marshal.GetLastPInvokeError()).Message));
		}

		/// <summary>
		/// Where a DOS device name such as Z: points in the calling process's logon session, or null when it isn't there.
		/// Windows keeps drive letters per logon session, so two processes can get different answers for the same letter.
		/// A mapped drive points into the redirector with the owning logon session's ID in the path: \Device\LanmanRedirector\;Z:(logon ID)\server\share.
		/// </summary>
		internal static string? DosDevice(string name)
		{
			char[] buffer = new char[1024];
			uint length = NativeMethods.QueryDosDeviceW(name, buffer, buffer.Length);
			if (length == 0)
				return null;

			// The answer is a list of names, each ending in a null character; the first is where the name points now.
			ReadOnlySpan<char> targets = buffer.AsSpan(0, (int)length);
			int end = targets.IndexOf('\0');
			return new string(end < 0 ? targets : targets[..end]);
		}

		/// <summary>
		/// The drive letters that mean something in the calling thread's logon session, local disks included: each letter asked the way opening it would
		/// resolve it (QueryDosDevice). On a thread that impersonates Explorer's token, that's Explorer's logon session.
		/// </summary>
		internal static HashSet<string> LettersInUse()
		{
			HashSet<string> used = new(StringComparer.OrdinalIgnoreCase);
			for (char letter = 'A'; letter <= 'Z'; letter++)
			{
				string name = letter + ":";
				if (DosDevice(name) is not null)
					_ = used.Add(name);
			}
			return used;
		}

		internal static string Describe(uint error) => error switch
		{
			0 => "success",
			_ => $"{error} ({new Win32Exception((int)error).Message.TrimEnd('.', ' ')})"
		};
	}

	internal sealed unsafe partial class ShellSession : IDisposable
	{
		internal const int LevelImpersonation = 2;
		private const uint ProcessQueryLimitedInformation = 0x1000;
		private const uint TokenDuplicate = 0x0002;
		private const uint TokenImpersonate = 0x0004;
		private const uint TokenQuery = 0x0008;
		private const int TokenTypeImpersonation = 2;
		private const int TokenUserClass = 1;
		private const int TokenStatisticsClass = 10;

		private nint token;

		private ShellSession(nint token)
		{
			this.token = token;
			User = UserOf(token);
		}

		/// <summary>
		/// File Explorer's user, whose drive it is.
		/// </summary>
		internal SecurityIdentifier User { get; }

		/// <summary>
		/// Finds the shell's process on this desktop and takes an impersonation token from it. Each step that fails says which one it was, with Windows' error.
		/// Returns null, and keeps no token, when the shell runs in <paramref name="ownLogonId"/>, the caller's own logon session: with no UAC split
		/// (UAC turned off), Explorer's session is the caller's and its token isn't needed.
		/// </summary>
		internal static ShellSession? Open(ulong ownLogonId)
		{
			nint window = NativeMethods.GetShellWindow();
			if (window == 0)
				throw new InvalidOperationException("There's no shell window on this desktop (Explorer isn't running), so there's no Explorer session to map a drive into.");
			_ = NativeMethods.GetWindowThreadProcessId(window, out uint processId);
			if (processId == 0)
				throw new InvalidOperationException("Couldn't find the process of the shell window.");
			nint process = NativeMethods.OpenProcess(ProcessQueryLimitedInformation, false, processId);
			if (process == 0)
				throw new Win32Exception(Marshal.GetLastPInvokeError(), $"Couldn't open the shell's process ({processId.ToString(CultureInfo.InvariantCulture)})");
			nint primary = 0;
			nint duplicate = 0;
			try
			{
				if (!NativeMethods.OpenProcessToken(process, TokenQuery | TokenDuplicate, out primary))
					throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't open the shell's token");
				if (!NativeMethods.DuplicateTokenEx(primary, TokenQuery | TokenImpersonate, IntPtr.Zero, LevelImpersonation, TokenTypeImpersonation, out duplicate))
					throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't duplicate the shell's token as an impersonation token");

				// Decided while the token is a bare handle that the finally closes, so a ShellSession is only ever made to be handed over.
				if (LogonIdOf(duplicate) == ownLogonId)
					return null;
				ShellSession session = new(duplicate);
				duplicate = 0;
				return session;
			}
			finally
			{
				if (duplicate != 0)
					_ = NativeMethods.CloseHandle(duplicate);
				if (primary != 0)
					_ = NativeMethods.CloseHandle(primary);
				_ = NativeMethods.CloseHandle(process);
			}
		}

		/// <summary>
		/// Runs the function in Explorer's logon session, on this thread, and puts this process's own token back after it, also when it throws.
		/// </summary>
		internal T Run<T>(Func<T> action)
		{
			ObjectDisposedException.ThrowIf(token == 0, this);
			if (!NativeMethods.ImpersonateLoggedOnUser(token))
				throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't impersonate Explorer's token");
			try
			{
				return action();
			}
			finally
			{
				// A thread that can't drop the other token mustn't run anything else.
				if (!NativeMethods.RevertToSelf())
					Environment.FailFast("RevertToSelf failed after running with Explorer's token.");
			}
		}

		/// <summary>
		/// The token's logon session, from TOKEN_STATISTICS.
		/// </summary>
		private static ulong LogonIdOf(nint handle)
		{
			byte* statistics = stackalloc byte[64];
			if (!NativeMethods.GetTokenInformation(handle, TokenStatisticsClass, statistics, 64, out _))
				throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't read the token's logon session");
			return Identity.LogonIdAt(statistics);
		}

		/// <summary>
		/// The token's user. TOKEN_USER is one SID_AND_ATTRIBUTES whose SID is in the same buffer, after it.
		/// </summary>
		private static SecurityIdentifier UserOf(nint handle)
		{
			byte* user = stackalloc byte[256];
			if (!NativeMethods.GetTokenInformation(handle, TokenUserClass, user, 256, out _))
				throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't read the token's user");
			return new SecurityIdentifier(((SID_AND_ATTRIBUTES*)user)->Sid);
		}

		public void Dispose()
		{
			if (token == 0)
				return;
			_ = NativeMethods.CloseHandle(token);
			token = 0;
		}
	}

	internal static unsafe class Identity
	{
		private const uint TokenQuery = 0x0008;
		private const int TokenStatisticsClass = 10;
		private const int TokenElevationClass = 20;

		/// <summary>
		/// What this process's token says: its user, whether it's elevated, and its logon session.
		/// </summary>
		internal readonly record struct Token(SecurityIdentifier User, bool Elevated, ulong LogonId);

		internal static Token Current()
		{
			SecurityIdentifier user;
			using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
				user = identity.User ?? throw new InvalidOperationException("This process's token has no user SID.");
			if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), TokenQuery, out nint token))
				throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't open this process's token");
			try
			{
				// TOKEN_ELEVATION is one DWORD. It's read into stack memory through a pointer, not into a local set to 0 and passed as "&local".
				uint* elevated = stackalloc uint[1];
				if (!NativeMethods.GetTokenInformation(token, TokenElevationClass, elevated, sizeof(uint), out _))
					throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't read whether this process is elevated");

				byte* statistics = stackalloc byte[64];
				if (!NativeMethods.GetTokenInformation(token, TokenStatisticsClass, statistics, 64, out _))
					throw new Win32Exception(Marshal.GetLastPInvokeError(), "Couldn't read this process's logon session");
				return new Token(user, *elevated != 0, LogonIdAt(statistics));
			}
			finally
			{
				_ = NativeMethods.CloseHandle(token);
			}
		}

		/// <summary>
		/// The logon session in a TOKEN_STATISTICS: it starts with two LUIDs, TokenId and then AuthenticationId, the logon session's.
		/// LUID.HighPart is a LONG, so its bits are taken unchecked: the build checks arithmetic, and a negative HighPart would throw.
		/// </summary>
		internal static ulong LogonIdAt(byte* statistics)
		{
			LUID authenticationId = ((LUID*)statistics)[1];
			return ((ulong)unchecked((uint)authenticationId.HighPart) << 32) | authenticationId.LowPart;
		}
	}
}

// The one-time setup.
internal static partial class SiloDrive
{
	internal sealed class SetupState(List<string> missing)
	{
		internal IReadOnlyList<string> Missing => missing;

		internal bool IsComplete => missing.Count == 0;
	}

	private const string KerberosDomainsKey = @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains";
	private const string WorkstationPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation";
	private const string PortMappingsValue = "AlternativePortMappings";
	private const string ZoneDomainsKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains";
	private const string ZoneFileValue = "file";
	private const int LocalIntranetZone = 1;
	private const string HostsMarker = "# Harden System Security silo drive";

	private static string HostsFilePath => Path.Join(Environment.SystemDirectory, "drivers", "etc", "hosts");

	/// <summary>
	/// The AlternativePortMappings entry of a slot: its server name, the transport and the port.
	/// </summary>
	internal static string PortMapping(int slot) => string.Concat(HostName(slot), ":tcp:", Port(slot).ToString(CultureInfo.InvariantCulture));

	/// <summary>
	/// The computer's site-to-zone key for one server name: Domains\hss.internal\silo1. It covers that name and nothing else in the domain, and its value
	/// "file" holds the zone for file:// paths only; no other scheme and no zone policy is touched.
	/// </summary>
	private static string ZoneKey(string host)
	{
		int dot = host.IndexOf('.', StringComparison.Ordinal);
		return string.Concat(ZoneDomainsKey, @"\", host[(dot + 1)..], @"\", host[..dot]);
	}

	/// <summary>
	/// Checks the one-time setup. Every part of it is readable without administrator rights.
	/// </summary>
	internal static SetupState CheckSetup()
	{
		List<string> missing = [];

		// A part this account can't read counts as present; if it really is missing, the mapping fails and its error says so.
		if (!Readable(() =>
		{
			using RegistryKey? key = Registry.LocalMachine.OpenSubKey(string.Concat(KerberosDomainsKey, @"\", RealmName));
			return key?.GetValue("KdcNames") is string[] kdcNames && kdcNames.Contains(KdcAddress.ToString(), StringComparer.OrdinalIgnoreCase);
		}))
		{
			missing.Add("the realm's KDC address");
		}

		if (!Readable(() => Array.TrueForAll(HostNames(), HostsFileNames(RetryOnSharing(() => File.ReadAllLines(HostsFilePath, Encoding.Latin1))).Contains)))
			missing.Add("the server names in the hosts file");

		string[] mappings = PortMappings();
		for (int slot = 1; slot <= SlotCount; slot++)
		{
			if (!mappings.Contains(PortMapping(slot), StringComparer.OrdinalIgnoreCase))
			{
				missing.Add("the server ports in the AlternativePortMappings policy");
				break;
			}
		}

		foreach (string host in HostNames())
		{
			using RegistryKey? key = Registry.LocalMachine.OpenSubKey(ZoneKey(host));
			if (key?.GetValue(ZoneFileValue) is not int zone || zone != LocalIntranetZone)
			{
				missing.Add("the Local intranet zone entries for the server names");
				break;
			}
		}
		return new SetupState(missing);
	}

	/// <summary>
	/// Whether anything of the one-time setup is still on this computer. It looks for exactly what <see cref="RemoveSetup"/> removes and, like
	/// <see cref="CheckSetup"/>, needs no administrator rights. A part this account can't read counts as gone here, so waiting for a removal
	/// never depends on something this account can't see.
	/// </summary>
	internal static bool IsAnySetupLeft() =>
		Found(() => MachineKeyExists(string.Concat(KerberosDomainsKey, @"\", RealmName))) ||
		Found(() => Array.Exists(RetryOnSharing(() => File.ReadAllLines(HostsFilePath, Encoding.Latin1)), IsSetupHostsLine)) ||
		Found(() => Array.Exists(PortMappings(), IsSlotPortMapping)) ||
		Found(() => Array.Exists(HostNames(), host => MachineKeyExists(ZoneKey(host))));

	/// <summary>
	/// The one-time setup, which needs administrator rights. Each step is one the tests on Windows 11 26H2 build 26300.10253 proved:
	/// 1. KdcNames: Windows' Kerberos client finds the realm's KDC at 127.83.83.1 at once, without a restart.
	/// 2. hosts file: the slot server names resolve to 127.0.0.1, the only loopback address Windows' SMB client connects to.
	/// 3. AlternativePortMappings: Windows' SMB client reaches each slot name on the slot's TCP port instead of 445, at once.
	/// 4. Zone map: a dotted UNC name is in the Internet zone, and the Windows 11 26H2 security baseline sets UNCAsIntranet to 0, so Explorer showed
	///    "Open File - Security Warning" for every program on the drive. Security_HKLM_only = 1 on hardened systems ignores per-user zone entries,
	///    so each slot name gets an HKLM site-to-zone entry for file:// that puts it in Local intranet; after that, programs on the drive ran without
	///    the warning. Files that carry their own Mark of the Web (the Zone.Identifier stream, which the drive keeps) still warn as they should.
	/// </summary>
	internal static void RunSetup()
	{
		if (!Environment.IsPrivilegedProcess)
			throw new DriveException("The silo drive setup needs administrator rights.");

		using (RegistryKey key = Registry.LocalMachine.CreateSubKey(string.Concat(KerberosDomainsKey, @"\", RealmName), writable: true))
			key.SetValue("KdcNames", new[] { KdcAddress.ToString() }, RegistryValueKind.MultiString);

		AddHostsFileNames();

		using (RegistryKey key = Registry.LocalMachine.CreateSubKey(WorkstationPolicyKey, writable: true))
		{
			List<string> kept = [.. PortMappings()];
			for (int slot = 1; slot <= SlotCount; slot++)
			{
				string prefix = HostName(slot) + ":";
				_ = kept.RemoveAll(entry => entry.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
				kept.Add(PortMapping(slot));
			}
			key.SetValue(PortMappingsValue, kept.ToArray(), RegistryValueKind.MultiString);
		}

		foreach (string host in HostNames())
		{
			using RegistryKey key = Registry.LocalMachine.CreateSubKey(ZoneKey(host), writable: true);
			key.SetValue(ZoneFileValue, LocalIntranetZone, RegistryValueKind.DWord);
		}
		Logger.Write("Silo drive: the one-time setup is done.");
	}

	/// <summary>
	/// The one-time setup for an app that runs without administrator rights: the app starts itself elevated with
	/// STARTUPREDIRECT SILODRIVESETUP, Windows asks for approval (UAC), and that instance runs <see cref="RunSetup"/> and exits without a window.
	/// Nothing comes back from it and nothing has to. Every part of the setup can be read without administrator rights (<see cref="CheckSetup"/>),
	/// so this instance waits until the computer's settings show the setup complete and then carries on opening the drive. There is no pipe,
	/// file or message between the two instances; the settings are the only result.
	/// The command takes no values, so whatever starts it gets only this same fixed setup, and only after the approval prompt.
	/// The approval prompt is the only wait there. Returns false when the approval was declined.
	/// </summary>
	internal static Task<bool> RunSetupElevatedAsync() => RelaunchElevatedAndWaitAsync("SILODRIVESETUP", () => CheckSetup().IsComplete,
		"The one-time setup didn't finish within 30 seconds. If it failed, the reason is in the app's log.");

	/// <summary>
	/// Removes the one-time setup for an app that runs without administrator rights, the same way <see cref="RunSetupElevatedAsync"/> runs it: the
	/// app starts itself elevated with STARTUPREDIRECT SILODRIVEREMOVESETUP, Windows asks for approval (UAC), that instance runs
	/// <see cref="RemoveSetup"/> and exits, and this instance waits until <see cref="IsAnySetupLeft"/> finds nothing of the setup left.
	/// This command takes no values either. Returns false when the approval was declined.
	/// </summary>
	internal static Task<bool> RemoveSetupElevatedAsync() => RelaunchElevatedAndWaitAsync("SILODRIVEREMOVESETUP", () => !IsAnySetupLeft(),
		"Removing the silo drive setup didn't finish within 30 seconds. If it failed, the reason is in the app's log.");

	/// <summary>
	/// Starts the app elevated with a STARTUPREDIRECT command and waits until the computer's settings show that the elevated instance did its
	/// work (<paramref name="isDone"/>, which reads them without administrator rights). Returns false when the approval was declined.
	/// </summary>
	private static async Task<bool> RelaunchElevatedAndWaitAsync(string command, Func<bool> isDone, string timeoutMessage)
	{
		if (!Relaunch.Start(Atlas.AUMID, string.Concat("STARTUPREDIRECT ", command), Relaunch.Context.Elevated))
			return false;

		// The elevated instance needs well under a second, unless another process holds the hosts file, which it retries for up to 10 seconds
		// The wait allows three times that before it gives up.
		long deadline = Environment.TickCount64 + 30_000;
		while (Environment.TickCount64 < deadline)
		{
			await Task.Delay(250);
			if (await Task.Run(isDone))
				return true;
		}
		throw new DriveException(timeoutMessage);
	}

	/// <summary>
	/// STARTUPREDIRECT SILODRIVESETUP, in the elevated relaunch: runs the one-time setup and exits. The app that started it learns the outcome from
	/// <see cref="CheckSetup"/>, so a failure is only written to the app's log. Returns the exit code.
	/// </summary>
	internal static int Startup_RunSetup()
	{
		if (!Environment.IsPrivilegedProcess)
			return 1;
		try
		{
			RunSetup();
			return 0;
		}
		catch (Exception exception)
		{
			Logger.Write(exception);
			return 2;
		}
	}

	/// <summary>
	/// Undoes the one-time setup, leaving every entry that isn't the silo drive's as it was. Needs administrator rights.
	/// </summary>
	internal static void RemoveSetup()
	{
		if (!Environment.IsPrivilegedProcess)
			throw new DriveException("Removing the silo drive setup needs administrator rights.");

		Registry.LocalMachine.DeleteSubKeyTree(string.Concat(KerberosDomainsKey, @"\", RealmName), throwOnMissingSubKey: false);

		_ = RetryOnSharing(() =>
		{
			string[] lines = File.ReadAllLines(HostsFilePath, Encoding.Latin1);
			string[] kept = [.. lines.Where(line => !IsSetupHostsLine(line))];
			if (kept.Length != lines.Length)
				File.WriteAllText(HostsFilePath, string.Concat(string.Join("\r\n", kept), "\r\n"), Encoding.Latin1);
			return 0;
		});

		using (RegistryKey? key = Registry.LocalMachine.OpenSubKey(WorkstationPolicyKey, writable: true))
		{
			if (key is not null)
			{
				string[] current = key.GetValue(PortMappingsValue) as string[] ?? [];
				string[] kept = [.. current.Where(entry => !IsSlotPortMapping(entry))];
				if (kept.Length == 0)
					key.DeleteValue(PortMappingsValue, throwOnMissingValue: false);
				else if (kept.Length != current.Length)
					key.SetValue(PortMappingsValue, kept, RegistryValueKind.MultiString);
			}
		}

		foreach (string host in HostNames())
			Registry.LocalMachine.DeleteSubKeyTree(ZoneKey(host), throwOnMissingSubKey: false);
		string domainKey = string.Concat(ZoneDomainsKey, @"\", DomainSuffix);
		bool empty;
		using (RegistryKey? domain = Registry.LocalMachine.OpenSubKey(domainKey))
			empty = domain is not null && domain.SubKeyCount == 0 && domain.ValueCount == 0;
		if (empty)
			Registry.LocalMachine.DeleteSubKey(domainKey, throwOnMissingSubKey: false);
		Logger.Write("Silo drive: the one-time setup was removed.");
	}

	/// <summary>
	/// STARTUPREDIRECT SILODRIVEREMOVESETUP, in the elevated relaunch: removes the one-time setup and exits. The app that started it learns the
	/// outcome from <see cref="IsAnySetupLeft"/>, so a failure is only written to the app's log. Returns the exit code.
	/// </summary>
	internal static int Startup_RemoveSetup()
	{
		if (!Environment.IsPrivilegedProcess)
			return 1;
		try
		{
			RemoveSetup();
			return 0;
		}
		catch (Exception exception)
		{
			Logger.Write(exception);
			return 2;
		}
	}

	/// <summary>
	/// Runs a check of the setup; a part this account isn't allowed to read counts as present.
	/// </summary>
	private static bool Readable(Func<bool> check)
	{
		try
		{
			return check();
		}
		catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException)
		{
			return true;
		}
	}

	/// <summary>
	/// Runs a check for what is left of the setup; a part this account isn't allowed to read counts as gone.
	/// </summary>
	private static bool Found(Func<bool> check)
	{
		try
		{
			return check();
		}
		catch (Exception exception) when (exception is UnauthorizedAccessException or SecurityException)
		{
			return false;
		}
	}

	private static string[] PortMappings()
	{
		using RegistryKey? key = Registry.LocalMachine.OpenSubKey(WorkstationPolicyKey);
		return key?.GetValue(PortMappingsValue) as string[] ?? [];
	}

	private static bool MachineKeyExists(string path)
	{
		using RegistryKey? key = Registry.LocalMachine.OpenSubKey(path);
		return key is not null;
	}

	/// <summary>
	/// Whether an AlternativePortMappings entry is for one of the slot server names, whatever its transport and port.
	/// </summary>
	private static bool IsSlotPortMapping(string entry) =>
		Enumerable.Range(1, SlotCount).Any(slot => entry.StartsWith(HostName(slot) + ":", StringComparison.OrdinalIgnoreCase));

	/// <summary>
	/// Whether a hosts file line is one the setup added. Each ends with <see cref="HostsMarker"/>, and lines without it are never removed.
	/// </summary>
	private static bool IsSetupHostsLine(string line) => line.TrimEnd().EndsWith(HostsMarker, StringComparison.Ordinal);

	/// <summary>
	/// The names the hosts file maps to 127.0.0.1.
	/// </summary>
	private static HashSet<string> HostsFileNames(string[] lines)
	{
		HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
		foreach (string line in lines)
		{
			string[] parts = line.Split('#')[0].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
			if (parts.Length >= 2 && string.Equals(parts[0], "127.0.0.1", StringComparison.Ordinal))
			{
				foreach (string name in parts.AsSpan(1))
					_ = names.Add(name);
			}
		}
		return names;
	}

	/// <summary>
	/// Appends a line for every slot name the hosts file doesn't map yet. Only lines are added, so the rest of the file stays byte for byte as it was.
	/// </summary>
	private static void AddHostsFileNames() => _ = RetryOnSharing(() =>
	{
		string text = File.ReadAllText(HostsFilePath, Encoding.Latin1);
		HashSet<string> resolved = HostsFileNames(text.Split('\n'));
		StringBuilder added = new();
		foreach (string host in HostNames())
		{
			if (!resolved.Contains(host))
				_ = added.Append("127.0.0.1\t").Append(host).Append('\t').Append(HostsMarker).Append("\r\n");
		}
		if (added.Length == 0)
			return 0;
		string separator = text.Length == 0 || text.EndsWith('\n') ? string.Empty : "\r\n";
		File.AppendAllText(HostsFilePath, string.Concat(separator, added.ToString()), Encoding.ASCII);
		return 0;
	});

	/// <summary>
	/// Retries a hosts file access for up to 10 seconds while another process holds the file which can happen.
	/// </summary>
	private static T RetryOnSharing<T>(Func<T> action)
	{
		for (int attempt = 1; ; attempt++)
		{
			try
			{
				return action();
			}
			catch (IOException exception) when (attempt < 40 && (exception.HResult & 0xFFFF) is 32 or 33)
			{
				// ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION.
				Thread.Sleep(250);
			}
		}
	}
}
