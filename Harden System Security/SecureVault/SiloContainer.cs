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
using System.Collections.Generic;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using HardenSystemSecurity.Pages.Extras;
using Microsoft.Win32.SafeHandles;

namespace HardenSystemSecurity.ViewModels;

/// <summary>
/// An encrypted, fixed-size container file with the ".HSSEncryptedSilo" extension.
///
/// IMPORTANT: Any changes to the constants, logics or format must 100% guarantee backward compatibility
/// so that silo files created by an older version of the app can still be opened by the new version of the app.
///
/// File layout:
/// - [0, 64 KiB) and [64 KiB, 128 KiB): two copies of the header. Each copy holds a sequence number and a SHA3-512 checksum,
///   so a write that is interrupted by a crash or a power loss always leaves the other, complete copy usable.
///   The header is JSON and holds the password wrap and the passkey wraps of the master key, and the location of the catalog.
/// - From 128 KiB: fixed 64 KiB blocks. Each block is [12-byte nonce][16-byte tag][65,508 bytes of AES-256-GCM ciphertext].
///   Every block is bound with associated data to the file (or catalog) it belongs to, to its position inside that file and to the total
///   number of blocks of that file. The physical position of the block is deliberately not part of it, so shrinking the silo can move
///   encrypted blocks without decrypting them.
/// - The catalog (folders, files, sizes, times and the blocks of every file) is encrypted the same way and stored in data blocks.
///
/// Changes are copy-on-write: new file content and a new catalog are written into free blocks first, flushed to disk, and only then
/// the header is switched to the new catalog. Until that moment the previous catalog stays valid, so the silo is never left half-written.
/// </summary>
internal sealed partial class SiloContainer : IDisposable
{
	internal const string FileExtension = ".HSSEncryptedSilo";
	internal const string FilePickerFilter = "Harden System Security Encrypted Silo|*.HSSEncryptedSilo";
	internal const long MinimumSiloSizeInBytes = 2L * 1024L * 1024L;
	internal const long MaximumSiloSizeInBytes = 100L * 1024L * 1024L * 1024L;
	internal const int BlockSizeInBytes = 65536;
	private const int BlockHeaderSizeInBytes = SecureVaultCryptography.AesGcmNonceSizeInBytes + SecureVaultCryptography.AesGcmTagSizeInBytes;
	internal const int BlockPayloadSizeInBytes = BlockSizeInBytes - BlockHeaderSizeInBytes;
	private const int HeaderSlotSizeInBytes = 65536;
	internal const long DataRegionOffset = HeaderSlotSizeInBytes * 2L;

	// 128 blocks of 64 KiB (8 MiB) are read, transformed in parallel and written per I/O batch.
	private const int BatchBlockCount = 128;
	private const int SiloFormatVersion = 1;
	private const int SiloIdSizeInBytes = 32;
	private const int ContentIdSizeInBytes = 16;

	// PBKDF2-HMAC-SHA3-512 iterations of the silo password. Silos use more than the Tokens vault. A silo with fewer iterations is rejected.
	internal const int SiloPasswordKdfIterations = 3000000;

	private const int MinimumKdfIterations = SiloPasswordKdfIterations;
	private const int MaximumKdfIterations = 100000000;
	internal const char PathSeparator = '\\';
	internal const int MaxPathLength = 4096;
	private const int MaxNameLength = 255;

	// Upper bound of the plaintext catalog, which keeps every buffer of the catalog well within the limits of an array.
	private const long MaxCatalogLengthInBytes = 256L * 1024L * 1024L;

	private const string SiloPurpose = "HardenSystemSecurity.Silos.Silo";
	private const string SiloEncryptionAlgorithm = "AES-256-GCM";
	private const string SiloKdfAlgorithm = "PBKDF2-HMAC-SHA3-512";
	private const string SiloKeyWrapAssociatedDataDomain = "HardenSystemSecurity.Silos.Silo.KeyWrap.AAD.SHA3-512";
	private const string SiloDataKeyDomain = "HardenSystemSecurity.Silos.Silo.DataKey.HKDF-SHA3-512";
	private const string SiloContentKeyDomain = "HardenSystemSecurity.Silos.Silo.ContentKey.HKDF-SHA3-512";
	private const string SiloKeyCommitmentDomain = "HardenSystemSecurity.Silos.Silo.KeyCommitment.HMAC-SHA3-512";
	private const int KeyCommitmentSizeInBytes = 64;
	internal const string SiloPasswordUnlockFailureMessage = "The silo password is incorrect, or the silo file was modified or corrupted.";

	// Header slot layout: magic (8) | slot format version (4) | sequence (8) | JSON length (4) | SHA3-512 of bytes [0, 24) and the JSON (64) | JSON
	private const int HeaderSlotFormatVersion = 1;
	private const int HeaderSlotFixedSizeInBytes = 88;
	private static ReadOnlySpan<byte> HeaderMagic => "HSSSILO1"u8;

	// Catalog layout: magic (4) | version (4) | entry count (4) | entries
	private const uint CatalogMagic = 0x54414353U;
	private const int CatalogFormatVersion = 1;
	private const int CatalogFixedSizeInBytes = 12;

	// Entry layout: kind (1) | path (4 + UTF-8) | content ID (16) | length (8) | creation time (8) | last write time (8) | extent count (4) | extents (8 each)
	private const int CatalogEntryFixedSizeInBytes = 1 + 4 + ContentIdSizeInBytes + 8 + 8 + 8 + 4;

	// Associated data of every block: kind (1) | content ID (16) | chunk index (8) | chunk count (8)
	private const int BlockAssociatedDataSizeInBytes = 1 + ContentIdSizeInBytes + 8 + 8;
	private const byte CatalogBlockKind = 1;
	private const byte FileBlockKind = 2;

	// The relying party ID lives under the reserved .invalid top-level domain (RFC 6761), the same way the vault's does,
	// but it is separate from the vault's so silo passkeys and vault passkeys are listed separately by passkey providers.
	// Changing any of these values orphans every passkey registered for a silo.
	internal static readonly PasskeyProfile SiloPasskeyProfile = new(
		relyingPartyId: "silos.harden-system-security.invalid",
		relyingPartyName: "Harden System Security Silos",
		formatVersion: SiloFormatVersion,
		wrappingKeyDomain: "HardenSystemSecurity.Silos.Silo.PasskeyWrapKey.HKDF-SHA3-512",
		keyWrapAssociatedDataDomain: "HardenSystemSecurity.Silos.Silo.PasskeyKeyWrap.AAD.SHA3-512",
		metadataKeyDomain: "HardenSystemSecurity.Silos.Silo.PasskeyMetadataKey.HKDF-SHA3-512",
		metadataAssociatedDataDomain: "HardenSystemSecurity.Silos.Silo.PasskeyMetadata.AAD.SHA3-512",
		prfSaltDomain: "HardenSystemSecurity.Silos.Silo.PasskeyPrfSalt.SHA3-256",
		accountNamePrefix: "Silo ",
		subjectName: "silo",
		dialogTitle: "Silo passkeys",
		maxPasskeys: 5);

	// The master key, protected in place with CryptProtectMemory. It is only unprotected in a temporary copy while it is used.
	private readonly byte[] protectedMasterKey;
	private SiloHeaderDocument header;
	private ulong headerSequence;
	private bool disposed;

	// True from the start of a header write until it completes. When a write fails, one header copy on the disk may already point to the new catalog,
	// whose blocks this instance still counts as free, so nothing may take blocks until a header write completes or the silo is unlocked again.
	private bool headerWriteIncomplete;

	private SiloContainer(string path, SafeFileHandle handle, SiloHeaderDocument header, ulong headerSequence, byte[] protectedMasterKey, int blockCount, Dictionary<string, SiloCatalogEntry> catalog)
	{
		FilePath = path;
		FileHandleForDrive = handle;
		this.header = header;
		this.headerSequence = headerSequence;
		this.protectedMasterKey = protectedMasterKey;
		TotalBlocks = blockCount;
		CatalogForDrive = catalog;
	}

	internal string FilePath { get; private set; }
	internal string SiloId => header.SiloId;

	/// <summary>
	/// Whether the silo file is open and usable. It is false after the silo was disposed or when the file could not be reopened after a rename.
	/// </summary>
	internal bool IsAvailable => !disposed && !FileHandleForDrive.IsClosed;
	internal int TotalBlocks { get; private set; }
	internal long FileLength => DataRegionOffset + ((long)TotalBlocks * BlockSizeInBytes);
	internal long CapacityInBytes => (long)TotalBlocks * BlockPayloadSizeInBytes;

	internal int FileCount
	{
		get
		{
			int count = 0;
			foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
			{
				if (!entry.IsFolder)
					count++;
			}
			return count;
		}
	}

	internal int FolderCount => CatalogForDrive.Count - FileCount;

	/// <summary>
	/// Blocks used by files and by the catalog.
	/// </summary>
	internal int UsedBlocks => BuildBlockMap(TotalBlocks).UsedCount;

	internal int FreeBlocks => TotalBlocks - UsedBlocks;

	internal List<TotpVaultPasskeyRecord> GetPasskeyRecords() => header.GetPasskeyRecords();

	#region Size helpers

	/// <summary>
	/// Rounds a requested silo size down to a whole number of blocks.
	/// </summary>
	internal static long AlignSiloLength(long requestedLength)
	{
		if (requestedLength < MinimumSiloSizeInBytes || requestedLength > MaximumSiloSizeInBytes)
			throw new ArgumentOutOfRangeException(nameof(requestedLength), "The silo size must be between 2 MB and 100 GB.");
		return DataRegionOffset + ((requestedLength - DataRegionOffset) / BlockSizeInBytes * BlockSizeInBytes);
	}

	private static int GetBlockCountForLength(long fileLength) => (int)((fileLength - DataRegionOffset) / BlockSizeInBytes);

	internal static long GetChunkCount(long length) => length <= 0L ? 0L : ((length - 1L) / BlockPayloadSizeInBytes) + 1L;

	#endregion

	#region Path helpers

	/// <summary>
	/// Whether the name is a valid file or folder name inside a silo. The same rules as Windows apply, so everything can be extracted again.
	/// </summary>
	internal static bool IsValidName(string? name)
	{
		if (string.IsNullOrWhiteSpace(name) || name.Length > MaxNameLength)
			return false;
		if (string.Equals(name, ".", StringComparison.Ordinal) || string.Equals(name, "..", StringComparison.Ordinal))
			return false;
		if (name.EndsWith('.') || name.EndsWith(' ') || name.StartsWith(' '))
			return false;
		return name.AsSpan().IndexOfAny(Atlas.InvalidFileNameChars.Value) < 0;
	}

	internal static string CombinePath(string parentPath, string name) => parentPath.Length == 0 ? name : string.Concat(parentPath, "\\", name);

	internal static string GetParentPath(string path)
	{
		int separatorIndex = path.LastIndexOf(PathSeparator);
		return separatorIndex < 0 ? string.Empty : path[..separatorIndex];
	}

	internal static string GetName(string path)
	{
		int separatorIndex = path.LastIndexOf(PathSeparator);
		return separatorIndex < 0 ? path : path[(separatorIndex + 1)..];
	}

	/// <summary>
	/// Whether <paramref name="path"/> is <paramref name="folderPath"/> itself or anything inside of it.
	/// </summary>
	internal static bool IsSameOrInside(string path, string folderPath) =>
		string.Equals(path, folderPath, StringComparison.OrdinalIgnoreCase) ||
		(path.Length > folderPath.Length && path[folderPath.Length] == PathSeparator && path.StartsWith(folderPath, StringComparison.OrdinalIgnoreCase));

	private static void ValidatePath(string path)
	{
		if (path.Length == 0 || path.Length > MaxPathLength)
			throw new InvalidDataException(string.Concat("The path '", path, "' is not valid inside a silo."));
		foreach (Range segmentRange in path.AsSpan().Split(PathSeparator))
		{
			if (!IsValidName(path[segmentRange]))
				throw new InvalidDataException(string.Concat("The path '", path, "' is not valid inside a silo."));
		}
	}

	#endregion

	#region Catalog queries

	internal bool TryGetEntry(string path, out SiloCatalogEntry? entry)
	{
		bool found = CatalogForDrive.TryGetValue(path, out SiloCatalogEntry? foundEntry);
		entry = foundEntry;
		return found;
	}

	internal bool Exists(string path) => CatalogForDrive.ContainsKey(path);

	/// <summary>
	/// The folders and files directly inside the folder. An empty path is the root of the silo.
	/// </summary>
	internal List<SiloCatalogEntry> GetChildren(string folderPath)
	{
		List<SiloCatalogEntry> children = [];
		foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
		{
			if (string.Equals(GetParentPath(entry.Path), folderPath, StringComparison.OrdinalIgnoreCase))
				children.Add(entry);
		}
		return children;
	}

	/// <summary>
	/// The entry itself and everything inside it when it is a folder.
	/// </summary>
	internal List<SiloCatalogEntry> GetEntryAndDescendants(string path)
	{
		List<SiloCatalogEntry> entries = [];
		foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
		{
			if (IsSameOrInside(entry.Path, path))
				entries.Add(entry);
		}
		return entries;
	}

	/// <summary>
	/// Number of files and folders inside the folder, including nested ones.
	/// </summary>
	internal int CountDescendants(string folderPath)
	{
		int count = 0;
		foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
		{
			if (entry.Path.Length > folderPath.Length && IsSameOrInside(entry.Path, folderPath))
				count++;
		}
		return count;
	}

	#endregion

	#region Create and open

	/// <summary>
	/// Creates a new empty silo file. The file must not exist yet.
	/// </summary>
	internal static async Task<SiloContainer> CreateAsync(string path, long requestedLength, byte[] passwordBytes, CancellationToken cancellationToken)
	{
		long fileLength = AlignSiloLength(requestedLength);
		SafeFileHandle? fileHandle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, FileOptions.Asynchronous | FileOptions.RandomAccess);
		SiloContainer? container = null;
		try
		{
			// The file system reserves the space without writing it, which makes creating even a 100 GB silo fast.
			RandomAccess.SetLength(fileHandle, fileLength);
			byte[] protectedMasterKey = CreateProtectedMasterKeyAndHeader(passwordBytes, out SiloHeaderDocument newHeader);
			container = new(path, fileHandle, newHeader, 0UL, protectedMasterKey, GetBlockCountForLength(fileLength), new(StringComparer.OrdinalIgnoreCase));
			fileHandle = null;
			await container.CommitCatalogAsync(new(StringComparer.OrdinalIgnoreCase), container.BuildBlockMap(container.TotalBlocks), container.TotalBlocks, cancellationToken);
			SiloContainer createdContainer = container;
			container = null;
			return createdContainer;
		}
		finally
		{
			bool succeeded = container is null && fileHandle is null;
			container?.Dispose();
			fileHandle?.Dispose();
			if (!succeeded)
			{
				try
				{
					File.Delete(path);
				}
				catch (Exception ex)
				{
					Logger.Write(ex);
				}
			}
		}
	}

	private static byte[] CreateProtectedMasterKeyAndHeader(byte[] passwordBytes, out SiloHeaderDocument newHeader)
	{
		byte[] siloIdBytes = RandomNumberGenerator.GetBytes(SiloIdSizeInBytes);
		string siloId = Convert.ToBase64String(siloIdBytes);
		CryptographicOperations.ZeroMemory(siloIdBytes);
		byte[] masterKey = SecureVaultCryptography.CreatePinnedByteArray(SecureVaultCryptography.AesKeySizeInBytes);
		try
		{
			RandomNumberGenerator.Fill(masterKey);
			TotpVaultKeyWrap passwordWrap = CreatePasswordWrap(masterKey, passwordBytes, siloId);
			newHeader = new(
				formatVersion: SiloFormatVersion,
				siloId: siloId,
				purpose: SiloPurpose,
				encryption: SiloEncryptionAlgorithm,
				kdf: SiloKdfAlgorithm,
				kdfIterations: SiloPasswordKdfIterations,
				passwordKdfSalt: passwordWrap.KdfSalt,
				passwordWrapNonce: passwordWrap.Nonce,
				passwordWrapTag: passwordWrap.Tag,
				passwordWrappedKey: passwordWrap.WrappedVaultKey,
				keyCommitment: Convert.ToBase64String(CreateKeyCommitment(masterKey, siloId)),
				blockSize: BlockSizeInBytes,
				catalogId: string.Empty,
				catalogLength: 0L,
				catalogExtents: []);
			SecureVaultCryptography.ProtectMemoryInPlace(masterKey);
			return masterKey;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(masterKey);
			throw;
		}
	}

	private static TotpVaultKeyWrap CreatePasswordWrap(byte[] masterKey, byte[] passwordBytes, string siloId) =>
		SecureVaultCryptography.CreatePasswordKeyWrap(masterKey, passwordBytes, SiloPasswordKdfIterations, (salt, nonce) =>
			SecureVaultCryptography.CreateVaultAssociatedDataHash(SiloKeyWrapAssociatedDataDomain, SiloFormatVersion, siloId, SiloPurpose, SiloEncryptionAlgorithm, SiloKdfAlgorithm, SiloPasswordKdfIterations, salt, nonce, [], [], []));

	/// <summary>
	/// Reads the header of a silo without unlocking it, for example to find out which passkeys can unlock it.
	/// </summary>
	internal static SiloHeaderDocument ReadHeaderInfo(string path)
	{
		using SafeFileHandle fileHandle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.RandomAccess);
		SiloHeaderDocument document = ReadHeader(fileHandle, out _);
		ValidateHeader(document);
		return document;
	}

	/// <summary>
	/// Unlocks a silo with its password. Throws <see cref="CryptographicException"/> when the password is wrong.
	/// </summary>
	internal static SiloContainer OpenWithPassword(string path, byte[] passwordBytes)
	{
		SafeFileHandle fileHandle = OpenSiloHandle(path);
		try
		{
			SiloHeaderDocument document = ReadHeader(fileHandle, out ulong sequence);
			ValidateHeader(document);
			byte[] masterKey = UnwrapMasterKeyWithPassword(document, passwordBytes);
			return OpenCore(path, fileHandle, document, sequence, masterKey);
		}
		catch
		{
			fileHandle.Dispose();
			throw;
		}
	}

	/// <summary>
	/// Unlocks a silo with a master key that was unwrapped by one of its passkeys. Takes ownership of <paramref name="masterKey"/>.
	/// </summary>
	internal static SiloContainer OpenWithMasterKey(string path, byte[] masterKey, string expectedSiloId)
	{
		SafeFileHandle fileHandle;
		try
		{
			fileHandle = OpenSiloHandle(path);
		}
		catch
		{
			CryptographicOperations.ZeroMemory(masterKey);
			throw;
		}

		try
		{
			SiloHeaderDocument document = ReadHeader(fileHandle, out ulong sequence);
			ValidateHeader(document);
			if (!string.Equals(document.SiloId, expectedSiloId, StringComparison.Ordinal))
				throw new InvalidDataException("The silo file was replaced while the passkey prompt was open.");
			return OpenCore(path, fileHandle, document, sequence, masterKey);
		}
		catch
		{
			CryptographicOperations.ZeroMemory(masterKey);
			fileHandle.Dispose();
			throw;
		}
	}

	private static SafeFileHandle OpenSiloHandle(string path) => File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read, FileOptions.Asynchronous | FileOptions.RandomAccess);

	/// <summary>
	/// Takes ownership of the unprotected <paramref name="masterKey"/> and protects it.
	/// </summary>
	private static SiloContainer OpenCore(string path, SafeFileHandle fileHandle, SiloHeaderDocument document, ulong sequence, byte[] masterKey)
	{
		try
		{
			long fileLength = RandomAccess.GetLength(fileHandle);
			if (fileLength < DataRegionOffset + BlockSizeInBytes || fileLength > MaximumSiloSizeInBytes + BlockSizeInBytes)
				throw new InvalidDataException("The silo file has an invalid size.");

			// Every way to unlock the silo (the password and each passkey) must yield this exact master key.
			VerifyKeyCommitment(masterKey, document);

			int fileBlockCount = GetBlockCountForLength(fileLength);
			Dictionary<string, SiloCatalogEntry> loadedCatalog;
			byte[] dataKey = DeriveDataKey(masterKey, document.SiloId);
			try
			{
				loadedCatalog = ReadCatalog(fileHandle, dataKey, document, fileBlockCount);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(dataKey);
			}

			SecureVaultCryptography.ProtectMemoryInPlace(masterKey);
			SiloContainer container = new(path, fileHandle, document, sequence, masterKey, fileBlockCount, loadedCatalog);

			// Validates that no two entries share a block and that every block is inside the silo.
			_ = container.BuildBlockMap(fileBlockCount);
			return container;
		}
		catch (CryptographicException ex)
		{
			CryptographicOperations.ZeroMemory(masterKey);
			throw new InvalidDataException("The silo catalog could not be decrypted. The silo file is damaged or was modified.", ex);
		}
		catch
		{
			CryptographicOperations.ZeroMemory(masterKey);
			throw;
		}
	}

	private static byte[] UnwrapMasterKeyWithPassword(SiloHeaderDocument document, byte[] passwordBytes)
	{
		byte[] passwordKdfSalt = Convert.FromBase64String(document.PasswordKdfSalt);
		byte[] wrapNonce = Convert.FromBase64String(document.PasswordWrapNonce);
		byte[] wrapTag = Convert.FromBase64String(document.PasswordWrapTag);
		byte[] wrappedKey = Convert.FromBase64String(document.PasswordWrappedKey);
		byte[]? associatedDataHash = null;
		try
		{
			if (passwordKdfSalt.Length != SecureVaultCryptography.SaltSizeInBytes ||
				wrapNonce.Length != SecureVaultCryptography.AesGcmNonceSizeInBytes ||
				wrapTag.Length != SecureVaultCryptography.AesGcmTagSizeInBytes ||
				wrappedKey.Length != SecureVaultCryptography.AesKeySizeInBytes)
				throw new InvalidDataException("The silo cryptographic parameters are not supported.");

			associatedDataHash = SecureVaultCryptography.CreateVaultAssociatedDataHash(SiloKeyWrapAssociatedDataDomain, document.FormatVersion, document.SiloId, document.Purpose, SiloEncryptionAlgorithm, document.Kdf, document.KdfIterations, passwordKdfSalt, wrapNonce, [], [], []);
			return SecureVaultCryptography.UnwrapKeyWithPassword(passwordBytes, passwordKdfSalt, wrapNonce, wrapTag, wrappedKey, document.KdfIterations, associatedDataHash);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordKdfSalt);
			CryptographicOperations.ZeroMemory(wrapNonce);
			CryptographicOperations.ZeroMemory(wrapTag);
			CryptographicOperations.ZeroMemory(wrappedKey);
			if (associatedDataHash is not null)
				CryptographicOperations.ZeroMemory(associatedDataHash);
		}
	}

	private static byte[] DeriveDataKey(byte[] masterKey, string siloId) => SecureVaultCryptography.DerivePurposeKey(masterKey, SiloDataKeyDomain, siloId, SiloFormatVersion);

	/// <summary>
	/// Key commitment: AES-GCM alone does not guarantee that a wrap can only be opened by one key, and a silo's master key
	/// is wrapped by the password and by up to 5 passkeys. The header stores HMAC-SHA3-512 of the master key, and every
	/// unwrapped key must match it, so all unlock methods are guaranteed to open the exact same silo content.
	/// </summary>
	private static byte[] CreateKeyCommitment(byte[] masterKey, string siloId) =>
		HMACSHA3_512.HashData(masterKey, Encoding.UTF8.GetBytes(string.Concat(SiloKeyCommitmentDomain, "|", siloId)));

	private static void VerifyKeyCommitment(byte[] masterKey, SiloHeaderDocument document)
	{
		byte[]? storedCommitment = SecureVaultCryptography.DecodeBase64Field(document.KeyCommitment, KeyCommitmentSizeInBytes, KeyCommitmentSizeInBytes);
		byte[] actualCommitment = CreateKeyCommitment(masterKey, document.SiloId);
		if (storedCommitment is null || !CryptographicOperations.FixedTimeEquals(storedCommitment, actualCommitment))
			throw new InvalidDataException("The unlocked key does not match the key commitment of the silo. The silo file is damaged or was modified.");
	}

	/// <summary>
	/// Derives the key of one file (or of the catalog) from the silo data key and the random 16-byte ID of its content,
	/// so every file is encrypted with its own key and random nonces are never reused under one key across files.
	/// The kind is part of the derivation, so the catalog and a file can never share a key.
	/// </summary>
	private static byte[] DeriveContentKey(byte[] dataKey, byte kind, ReadOnlySpan<byte> contentId)
	{
		byte[] info = new byte[1 + contentId.Length];
		info[0] = kind;
		contentId.CopyTo(info.AsSpan(1));
		byte[] contentKey = SecureVaultCryptography.CreatePinnedByteArray(SecureVaultCryptography.AesKeySizeInBytes);
		HKDF.DeriveKey(HashAlgorithmName.SHA3_512, dataKey, contentKey, Encoding.UTF8.GetBytes(SiloContentKeyDomain), info);
		return contentKey;
	}

	private static void ValidateHeader(SiloHeaderDocument document)
	{
		ArgumentNullException.ThrowIfNull(document);
		byte[]? siloIdBytes = SecureVaultCryptography.DecodeBase64Field(document.SiloId, SiloIdSizeInBytes, SiloIdSizeInBytes);
		if (document.FormatVersion != SiloFormatVersion ||
			siloIdBytes is null ||
			!string.Equals(document.Purpose, SiloPurpose, StringComparison.OrdinalIgnoreCase) ||
			!string.Equals(document.Encryption, SiloEncryptionAlgorithm, StringComparison.OrdinalIgnoreCase) ||
			!string.Equals(document.Kdf, SiloKdfAlgorithm, StringComparison.OrdinalIgnoreCase) ||
			document.KdfIterations is < MinimumKdfIterations or > MaximumKdfIterations ||
			document.BlockSize != BlockSizeInBytes ||
			SecureVaultCryptography.DecodeBase64Field(document.KeyCommitment, KeyCommitmentSizeInBytes, KeyCommitmentSizeInBytes) is null ||
			document.CatalogExtents is null ||
			(document.CatalogExtents.Count % 2) != 0)
			throw new InvalidDataException("This file is not a supported Harden System Security silo.");
	}

	#endregion

	#region Key handling

	/// <summary>
	/// Runs <paramref name="action"/> with an unprotected copy of the master key. The copy is cleared afterwards.
	/// </summary>
	internal T UseMasterKey<T>(Func<byte[], T> action)
	{
		ThrowIfDisposed();
		byte[] masterKeyCopy = SecureVaultCryptography.CreatePinnedByteArray(protectedMasterKey.Length);
		try
		{
			protectedMasterKey.CopyTo(masterKeyCopy, 0);
			SecureVaultCryptography.UnprotectMemoryInPlace(masterKeyCopy);
			return action(masterKeyCopy);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(masterKeyCopy);
		}
	}

	private byte[] DeriveCurrentDataKey() => UseMasterKey(masterKey => DeriveDataKey(masterKey, SiloId));

	/// <summary>
	/// Returns the master key unwrapped with the password from the header on disk, or null when the password is wrong.
	/// </summary>
	internal byte[]? TryUnwrapMasterKeyWithPassword(byte[] passwordBytes)
	{
		ThrowIfDisposed();
		SiloHeaderDocument document = ReadHeader(FileHandleForDrive, out _);
		ValidateHeader(document);
		if (!string.Equals(document.SiloId, SiloId, StringComparison.Ordinal))
			throw new InvalidDataException("The silo file on disk no longer belongs to the unlocked silo. Lock the silo and unlock it again.");
		byte[] masterKey;
		try
		{
			masterKey = UnwrapMasterKeyWithPassword(document, passwordBytes);
		}
		catch (CryptographicException)
		{
			return null;
		}

		try
		{
			VerifyKeyCommitment(masterKey, document);
			return masterKey;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(masterKey);
			throw;
		}
	}

	/// <summary>
	/// Replaces the password of the silo. The master key and therefore the encrypted content stay the same.
	/// </summary>
	internal void ChangePassword(byte[] passwordBytes)
	{
		TotpVaultKeyWrap passwordWrap = UseMasterKey(masterKey => CreatePasswordWrap(masterKey, passwordBytes, SiloId));

		// The drive's commits also rewrite the header.
		RunWithDriveGate(() => WriteHeader(header.WithPasswordWrap(passwordWrap)));
	}

	/// <summary>
	/// Replaces the passkey entries of the silo.
	/// </summary>
	internal void WritePasskeyRecords(List<TotpVaultPasskeyRecord> records) => RunWithDriveGate(() => WriteHeader(header.WithPasskeys(records)));

	#endregion

	#region Header

	private static SiloHeaderDocument ReadHeader(SafeFileHandle fileHandle, out ulong sequence)
	{
		byte[] slot = new byte[HeaderSlotSizeInBytes];
		SiloHeaderDocument? bestDocument = null;
		ulong bestSequence = 0UL;
		for (int slotIndex = 0; slotIndex < 2; slotIndex++)
		{
			int bytesRead = ReadFully(fileHandle, slot, (long)slotIndex * HeaderSlotSizeInBytes);
			if (bytesRead != slot.Length)
				continue;

			if (TryParseHeaderSlot(slot, out ulong slotSequence, out SiloHeaderDocument? document) && document is not null && (bestDocument is null || slotSequence > bestSequence))
			{
				bestDocument = document;
				bestSequence = slotSequence;
			}
		}

		sequence = bestSequence;
		return bestDocument ?? throw new InvalidDataException("This file is not a Harden System Security silo, or its header is damaged.");
	}

	private static bool TryParseHeaderSlot(byte[] slot, out ulong sequence, out SiloHeaderDocument? document)
	{
		sequence = 0UL;
		document = null;
		ReadOnlySpan<byte> slotSpan = slot;
		if (!slotSpan[..8].SequenceEqual(HeaderMagic) || BinaryPrimitives.ReadInt32LittleEndian(slotSpan.Slice(8, 4)) != HeaderSlotFormatVersion)
			return false;

		sequence = BinaryPrimitives.ReadUInt64LittleEndian(slotSpan.Slice(12, 8));
		int jsonLength = BinaryPrimitives.ReadInt32LittleEndian(slotSpan.Slice(20, 4));
		if (jsonLength <= 0 || jsonLength > HeaderSlotSizeInBytes - HeaderSlotFixedSizeInBytes)
			return false;

		Span<byte> checksum = stackalloc byte[SHA3_512.HashSizeInBytes];
		ComputeHeaderChecksum(slotSpan[..24], slotSpan.Slice(HeaderSlotFixedSizeInBytes, jsonLength), checksum);
		if (!CryptographicOperations.FixedTimeEquals(checksum, slotSpan.Slice(24, SHA3_512.HashSizeInBytes)))
			return false;

		try
		{
			document = JsonSerializer.Deserialize(slotSpan.Slice(HeaderSlotFixedSizeInBytes, jsonLength), SiloHeaderJsonContext.Default.SiloHeaderDocument);
			return document is not null;
		}
		catch (JsonException)
		{
			return false;
		}
	}

	private static void ComputeHeaderChecksum(ReadOnlySpan<byte> fixedFields, ReadOnlySpan<byte> json, Span<byte> destination)
	{
		using IncrementalHash checksum = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512);
		checksum.AppendData(fixedFields);
		checksum.AppendData(json);
		_ = checksum.GetHashAndReset(destination);
	}

	/// <summary>
	/// Writes the header to both slots, one after the other, and flushes each to disk.
	/// A crash during the first write leaves the second slot with the previous header, and a crash during the second write leaves
	/// the first slot with the new header, so a complete header is always available. Writing both copies also makes sure an old
	/// password or a removed passkey does not stay usable in the other slot.
	/// </summary>
	private void WriteHeader(SiloHeaderDocument document)
	{
		ThrowIfDisposed();
		byte[] json = JsonSerializer.SerializeToUtf8Bytes(document, SiloHeaderJsonContext.Default.SiloHeaderDocument);
		if (json.Length > HeaderSlotSizeInBytes - HeaderSlotFixedSizeInBytes)
			throw new IOException("The silo header is too large. Remove a passkey or some fragmented files and try again.");

		ulong sequence = headerSequence + 1UL;
		byte[] slot = new byte[HeaderSlotSizeInBytes];
		HeaderMagic.CopyTo(slot);
		BinaryPrimitives.WriteInt32LittleEndian(slot.AsSpan(8, 4), HeaderSlotFormatVersion);
		BinaryPrimitives.WriteUInt64LittleEndian(slot.AsSpan(12, 8), sequence);
		BinaryPrimitives.WriteInt32LittleEndian(slot.AsSpan(20, 4), json.Length);
		json.CopyTo(slot.AsSpan(HeaderSlotFixedSizeInBytes));
		ComputeHeaderChecksum(slot.AsSpan(0, 24), json, slot.AsSpan(24, SHA3_512.HashSizeInBytes));

		int firstSlotIndex = (int)(sequence % 2UL);
		headerWriteIncomplete = true;
		RandomAccess.Write(FileHandleForDrive, slot, (long)firstSlotIndex * HeaderSlotSizeInBytes);
		RandomAccess.FlushToDisk(FileHandleForDrive);

		// The first slot holds this sequence now. When the second write fails, the next header write has to start with the other slot,
		// so it never overwrites the only valid copy.
		headerSequence = sequence;
		RandomAccess.Write(FileHandleForDrive, slot, (long)(1 - firstSlotIndex) * HeaderSlotSizeInBytes);
		RandomAccess.FlushToDisk(FileHandleForDrive);

		header = document;
		headerWriteIncomplete = false;
	}

	#endregion

	#region Block map

	/// <summary>
	/// Builds the map of the blocks used by the committed catalog and by the files it lists.
	/// Throws when two entries share a block or a block is outside the silo, which only happens with a damaged catalog.
	/// </summary>
	private SiloBlockMap BuildBlockMap(int mapBlockCount)
	{
		SiloBlockMap map = new(Math.Max(mapBlockCount, TotalBlocks));
		MarkExtents(map, header.CatalogExtents);
		foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
			MarkExtents(map, entry.Extents);
		return map;
	}

	private static void MarkExtents(SiloBlockMap map, IReadOnlyList<int> extents)
	{
		for (int index = 0; index + 1 < extents.Count; index += 2)
			map.MarkUsed(extents[index], extents[index + 1]);
	}

	private static long CountExtentBlocks(IReadOnlyList<int> extents)
	{
		long count = 0L;
		for (int index = 1; index < extents.Count; index += 2)
			count += extents[index];
		return count;
	}

	#endregion

	#region Block encryption

	private static void WriteBlockAssociatedData(Span<byte> destination, byte kind, ReadOnlySpan<byte> contentId, long chunkIndex, long chunkCount)
	{
		destination[0] = kind;
		contentId.CopyTo(destination.Slice(1, ContentIdSizeInBytes));
		BinaryPrimitives.WriteInt64LittleEndian(destination.Slice(1 + ContentIdSizeInBytes, 8), chunkIndex);
		BinaryPrimitives.WriteInt64LittleEndian(destination.Slice(1 + ContentIdSizeInBytes + 8, 8), chunkCount);
	}

	/// <summary>
	/// Encrypts or decrypts a batch of blocks in parallel on all CPU cores. AES-GCM uses AES-NI on x64 and the ARMv8 crypto extensions on ARM64.
	/// Every worker uses its own AesGcm instance because an instance must not be used by multiple threads at once.
	/// </summary>
	private static void TransformBatch(byte[] dataKey, bool encrypt, byte[] plaintextBuffer, byte[] physicalBuffer, int batchChunkCount, byte kind, ReadOnlyMemory<byte> contentId, long firstChunkIndex, long totalChunkCount, CancellationToken cancellationToken)
	{
		// Every file and the catalog are encrypted with their own key derived from the silo data key.
		byte[] contentKey = DeriveContentKey(dataKey, kind, contentId.Span);
		try
		{
			TransformBatchWithContentKey(contentKey, encrypt, plaintextBuffer, physicalBuffer, batchChunkCount, kind, contentId, firstChunkIndex, totalChunkCount, cancellationToken);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(contentKey);
		}
	}

	private static void TransformBatchWithContentKey(byte[] contentKey, bool encrypt, byte[] plaintextBuffer, byte[] physicalBuffer, int batchChunkCount, byte kind, ReadOnlyMemory<byte> contentId, long firstChunkIndex, long totalChunkCount, CancellationToken cancellationToken)
	{
		if (batchChunkCount == 1)
		{
			using AesGcm singleAesGcm = new(contentKey, SecureVaultCryptography.AesGcmTagSizeInBytes);
			TransformBlock(singleAesGcm, encrypt, plaintextBuffer, physicalBuffer, 0, kind, contentId.Span, firstChunkIndex, totalChunkCount);
			return;
		}

		ParallelOptions options = new() { CancellationToken = cancellationToken };
		try
		{
			_ = Parallel.For(0, batchChunkCount, options,
				() => new AesGcm(contentKey, SecureVaultCryptography.AesGcmTagSizeInBytes),
				(index, state, aesGcm) =>
				{
					TransformBlock(aesGcm, encrypt, plaintextBuffer, physicalBuffer, index, kind, contentId.Span, firstChunkIndex + index, totalChunkCount);
					return aesGcm;
				},
				aesGcm => aesGcm.Dispose());
		}
		catch (AggregateException ex) when (ex.InnerExceptions.Count > 0)
		{
			// Parallel.For wraps the exceptions of the workers. Rethrow the original one, such as the CryptographicException
			// of a block that failed authentication, so callers can tell a damaged silo apart from other errors.
			ExceptionDispatchInfo.Throw(ex.InnerExceptions[0]);
		}
	}

	private static void TransformBlock(AesGcm aesGcm, bool encrypt, byte[] plaintextBuffer, byte[] physicalBuffer, int indexInBatch, byte kind, ReadOnlySpan<byte> contentId, long chunkIndex, long totalChunkCount)
	{
		Span<byte> plaintext = plaintextBuffer.AsSpan(indexInBatch * BlockPayloadSizeInBytes, BlockPayloadSizeInBytes);
		Span<byte> physicalBlock = physicalBuffer.AsSpan(indexInBatch * BlockSizeInBytes, BlockSizeInBytes);
		Span<byte> nonce = physicalBlock[..SecureVaultCryptography.AesGcmNonceSizeInBytes];
		Span<byte> tag = physicalBlock.Slice(SecureVaultCryptography.AesGcmNonceSizeInBytes, SecureVaultCryptography.AesGcmTagSizeInBytes);
		Span<byte> ciphertext = physicalBlock[BlockHeaderSizeInBytes..];
		Span<byte> associatedData = stackalloc byte[BlockAssociatedDataSizeInBytes];
		WriteBlockAssociatedData(associatedData, kind, contentId, chunkIndex, totalChunkCount);
		if (encrypt)
		{
			// A fresh random 96-bit nonce for every block write. Each file has its own key and content is never rewritten
			// in place, so a key only ever encrypts the blocks of one file, far below the NIST limit of 2^32 random nonces per key.
			RandomNumberGenerator.Fill(nonce);
			aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
		}
		else
		{
			aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
		}
	}

	/// <summary>
	/// Maps the chunks [firstChunk, firstChunk + chunkCount) of a file to runs of physically contiguous blocks,
	/// so every run is read or written with a single I/O call.
	/// </summary>
	private static List<SiloBlockSegment> GetSegments(IReadOnlyList<int> extents, long firstChunk, int chunkCount)
	{
		List<SiloBlockSegment> segments = [];
		long extentFirstChunk = 0L;
		long remaining = chunkCount;
		long currentChunk = firstChunk;
		for (int index = 0; index + 1 < extents.Count && remaining > 0L; index += 2)
		{
			int extentStart = extents[index];
			int extentLength = extents[index + 1];
			long extentEndChunk = extentFirstChunk + extentLength;
			if (currentChunk < extentEndChunk)
			{
				int offsetInExtent = (int)(currentChunk - extentFirstChunk);
				int length = (int)Math.Min(extentLength - offsetInExtent, remaining);
				segments.Add(new(extentStart + offsetInExtent, (int)(currentChunk - firstChunk), length));
				currentChunk += length;
				remaining -= length;
			}
			extentFirstChunk = extentEndChunk;
		}

		if (remaining > 0L)
			throw new InvalidDataException("The silo catalog references fewer blocks than the file needs.");
		return segments;
	}

	private async Task WriteSegmentsAsync(byte[] physicalBuffer, List<SiloBlockSegment> segments, CancellationToken cancellationToken)
	{
		foreach (SiloBlockSegment segment in segments)
		{
			await RandomAccess.WriteAsync(
				FileHandleForDrive,
				physicalBuffer.AsMemory(segment.BatchOffset * BlockSizeInBytes, segment.Length * BlockSizeInBytes),
				DataRegionOffset + ((long)segment.PhysicalBlock * BlockSizeInBytes),
				cancellationToken);
		}
	}

	private async Task ReadSegmentsAsync(byte[] physicalBuffer, List<SiloBlockSegment> segments, CancellationToken cancellationToken)
	{
		foreach (SiloBlockSegment segment in segments)
		{
			await ReadFullyAsync(
				FileHandleForDrive,
				physicalBuffer.AsMemory(segment.BatchOffset * BlockSizeInBytes, segment.Length * BlockSizeInBytes),
				DataRegionOffset + ((long)segment.PhysicalBlock * BlockSizeInBytes),
				cancellationToken);
		}
	}

	private static async Task ReadFullyAsync(SafeFileHandle fileHandle, Memory<byte> destination, long fileOffset, CancellationToken cancellationToken)
	{
		int totalRead = 0;
		while (totalRead < destination.Length)
		{
			int bytesRead = await RandomAccess.ReadAsync(fileHandle, destination[totalRead..], fileOffset + totalRead, cancellationToken);
			if (bytesRead == 0)
				throw new EndOfStreamException("The file ended before all of its data could be read.");
			totalRead += bytesRead;
		}
	}

	private static int ReadFully(SafeFileHandle fileHandle, Span<byte> destination, long fileOffset)
	{
		int totalRead = 0;
		while (totalRead < destination.Length)
		{
			int bytesRead = RandomAccess.Read(fileHandle, destination[totalRead..], fileOffset + totalRead);
			if (bytesRead == 0)
				break;
			totalRead += bytesRead;
		}
		return totalRead;
	}

	/// <summary>
	/// The buffers of one operation. The plaintext buffers are pinned and cleared when the operation ends.
	/// Two buffers of each kind let the write of one batch overlap with reading and transforming the next one.
	/// </summary>
	private sealed partial class SiloTransferBuffers : IDisposable
	{
		internal readonly byte[][] PlaintextBuffers = [CreateBuffer(BatchBlockCount * BlockPayloadSizeInBytes), CreateBuffer(BatchBlockCount * BlockPayloadSizeInBytes)];
		internal readonly byte[][] PhysicalBuffers = [CreateBuffer(BatchBlockCount * BlockSizeInBytes), CreateBuffer(BatchBlockCount * BlockSizeInBytes)];

		private static byte[] CreateBuffer(int length) => GC.AllocateArray<byte>(length, pinned: true);

		public void Dispose()
		{
			foreach (byte[] buffer in PlaintextBuffers)
				CryptographicOperations.ZeroMemory(buffer);
		}
	}

	#endregion

	#region Catalog

	private static Dictionary<string, SiloCatalogEntry> ReadCatalog(SafeFileHandle fileHandle, byte[] dataKey, SiloHeaderDocument document, int fileBlockCount)
	{
		Dictionary<string, SiloCatalogEntry> loadedCatalog = new(StringComparer.OrdinalIgnoreCase);
		if (document.CatalogLength == 0L && document.CatalogExtents.Count == 0)
			return loadedCatalog;

		long chunkCount = CountExtentBlocks(document.CatalogExtents);
		if (document.CatalogLength <= 0L || document.CatalogLength > MaxCatalogLengthInBytes || GetChunkCount(document.CatalogLength) != chunkCount)
			throw new InvalidDataException("The silo catalog location is damaged.");

		for (int index = 0; index + 1 < document.CatalogExtents.Count; index += 2)
		{
			int start = document.CatalogExtents[index];
			int count = document.CatalogExtents[index + 1];
			if (start < 0 || count <= 0 || (long)start + count > fileBlockCount)
				throw new InvalidDataException("The silo catalog location is damaged.");
		}

		byte[]? catalogId = SecureVaultCryptography.DecodeBase64Field(document.CatalogId, ContentIdSizeInBytes, ContentIdSizeInBytes) ?? throw new InvalidDataException("The silo catalog ID is damaged.");
		byte[] plaintext = GC.AllocateArray<byte>((int)(chunkCount * BlockPayloadSizeInBytes), pinned: true);
		byte[] physical = GC.AllocateArray<byte>((int)(chunkCount * BlockSizeInBytes), pinned: true);
		try
		{
			List<SiloBlockSegment> segments = GetSegments(document.CatalogExtents, 0L, (int)chunkCount);
			foreach (SiloBlockSegment segment in segments)
			{
				Span<byte> destination = physical.AsSpan(segment.BatchOffset * BlockSizeInBytes, segment.Length * BlockSizeInBytes);
				if (ReadFully(fileHandle, destination, DataRegionOffset + ((long)segment.PhysicalBlock * BlockSizeInBytes)) != destination.Length)
					throw new InvalidDataException("The silo catalog is truncated.");
			}

			TransformBatch(dataKey, encrypt: false, plaintext, physical, (int)chunkCount, CatalogBlockKind, catalogId, 0L, chunkCount, CancellationToken.None);
			return ParseCatalog(plaintext.AsSpan(0, (int)document.CatalogLength), fileBlockCount);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(plaintext);
		}
	}

	private static Dictionary<string, SiloCatalogEntry> ParseCatalog(ReadOnlySpan<byte> source, int fileBlockCount)
	{
		if (source.Length < CatalogFixedSizeInBytes || BinaryPrimitives.ReadUInt32LittleEndian(source) != CatalogMagic)
			throw new InvalidDataException("The silo catalog format is not supported.");

		// Format 2 is written once the silo was changed through its drive.
		if (BinaryPrimitives.ReadInt32LittleEndian(source.Slice(4, 4)) == CatalogFormatVersionV2)
			return ParseCatalogV2(source, fileBlockCount);
		if (BinaryPrimitives.ReadInt32LittleEndian(source.Slice(4, 4)) != CatalogFormatVersion)
			throw new InvalidDataException("The silo catalog format is not supported.");

		int entryCount = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(8, 4));
		int offset = CatalogFixedSizeInBytes;
		if (entryCount < 0 || entryCount > (source.Length - offset) / CatalogEntryFixedSizeInBytes)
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
			SecureVaultCryptography.EnsurePayloadHasAvailableBytes(source, offset, ContentIdSizeInBytes + 24 + 4);
			byte[] contentId = source.Slice(offset, ContentIdSizeInBytes).ToArray();
			offset += ContentIdSizeInBytes;
			long length = BinaryPrimitives.ReadInt64LittleEndian(source.Slice(offset, 8));
			long creationTicks = BinaryPrimitives.ReadInt64LittleEndian(source.Slice(offset + 8, 8));
			long lastWriteTicks = BinaryPrimitives.ReadInt64LittleEndian(source.Slice(offset + 16, 8));
			offset += 24;
			int extentPairCount = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(offset, 4));
			offset += 4;
			if (extentPairCount < 0 || extentPairCount > (source.Length - offset) / 8)
				throw new InvalidDataException("The silo catalog is damaged.");

			int[] extents = new int[extentPairCount * 2];
			for (int extentIndex = 0; extentIndex < extents.Length; extentIndex++)
			{
				extents[extentIndex] = BinaryPrimitives.ReadInt32LittleEndian(source.Slice(offset, 4));
				offset += 4;
			}

			bool isFolder = kind == 0;
			if (isFolder ? (length != 0L || extents.Length != 0) : (length < 0L || GetChunkCount(length) != CountExtentBlocks(extents)))
				throw new InvalidDataException("The silo catalog is damaged.");
			for (int extentIndex = 0; extentIndex < extents.Length; extentIndex += 2)
			{
				if (extents[extentIndex] < 0 || extents[extentIndex + 1] <= 0 || (long)extents[extentIndex] + extents[extentIndex + 1] > fileBlockCount)
					throw new InvalidDataException("The silo catalog is damaged.");
			}

			if (!parsedCatalog.TryAdd(path, new(isFolder, path, contentId, length, SanitizeTicks(creationTicks), SanitizeTicks(lastWriteTicks), extents)))
				throw new InvalidDataException("The silo catalog contains duplicate entries.");
		}

		if (offset != source.Length)
			throw new InvalidDataException("The silo catalog is damaged.");
		return parsedCatalog;
	}

	private static long SanitizeTicks(long ticks) => ticks is >= 0L and <= 3155378975999999999L ? ticks : DateTime.UnixEpoch.Ticks;

	private static int GetCatalogSize(Dictionary<string, SiloCatalogEntry> catalogToMeasure, int extraEntries, int extraPathBytes)
	{
		// Entries changed through the drive carry format 2 data.
		if (UsesCatalogV2(catalogToMeasure))
			return GetCatalogSizeV2(catalogToMeasure, extraEntries, extraPathBytes);

		long size = CatalogFixedSizeInBytes;
		foreach (SiloCatalogEntry entry in catalogToMeasure.Values)
			size += CatalogEntryFixedSizeInBytes + Encoding.UTF8.GetByteCount(entry.Path) + (entry.Extents.Count * 4L);

		// New entries are assumed to need up to 4 extents each, which is more than a freshly written file normally needs.
		size += ((CatalogEntryFixedSizeInBytes + 32L) * extraEntries) + extraPathBytes;
		return size > MaxCatalogLengthInBytes ? throw new IOException("The silo catalog would become too large. Store fewer files in this silo.") : (int)size;
	}

	private static byte[] SerializeCatalog(Dictionary<string, SiloCatalogEntry> catalogToSerialize)
	{
		// A catalog only becomes format 2 while an entry needs it, so a silo never changed through a drive stays readable by older versions.
		if (UsesCatalogV2(catalogToSerialize))
			return SerializeCatalogV2(catalogToSerialize);

		int size = GetCatalogSize(catalogToSerialize, 0, 0);
		byte[] buffer = GC.AllocateArray<byte>(size, pinned: true);
		BinaryPrimitives.WriteUInt32LittleEndian(buffer, CatalogMagic);
		BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(4, 4), CatalogFormatVersion);
		BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(8, 4), catalogToSerialize.Count);
		int offset = CatalogFixedSizeInBytes;
		foreach (SiloCatalogEntry entry in catalogToSerialize.Values)
		{
			buffer[offset] = entry.IsFolder ? (byte)0 : (byte)1;
			offset++;
			int pathByteCount = Encoding.UTF8.GetByteCount(entry.Path);
			SecureVaultCryptography.WriteLengthPrefixedUtf8(buffer, ref offset, entry.Path, pathByteCount);
			entry.ContentId.Span.CopyTo(buffer.AsSpan(offset));
			offset += ContentIdSizeInBytes;
			BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset, 8), entry.Length);
			BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset + 8, 8), entry.CreationTimeUtcTicks);
			BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset + 16, 8), entry.LastWriteTimeUtcTicks);
			offset += 24;
			BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(offset, 4), entry.Extents.Count / 2);
			offset += 4;
			foreach (int extentValue in entry.Extents)
			{
				BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(offset, 4), extentValue);
				offset += 4;
			}
		}

		if (offset != buffer.Length)
			throw new InvalidOperationException("The silo catalog was not serialized completely.");
		return buffer;
	}

	/// <summary>
	/// Writes <paramref name="newCatalog"/> into free blocks below <paramref name="blockLimit"/>, flushes everything to disk
	/// and then switches the header to it. Only after that the in-memory state is replaced, so a failure leaves the silo unchanged.
	/// </summary>
	private async Task CommitCatalogAsync(Dictionary<string, SiloCatalogEntry> newCatalog, SiloBlockMap map, int blockLimit, CancellationToken cancellationToken)
	{
		byte[] plaintextCatalog = SerializeCatalog(newCatalog);
		byte[] dataKey = DeriveCurrentDataKey();
		byte[]? padded = null;
		try
		{
			long chunkCount = GetChunkCount(plaintextCatalog.Length);
			int[] extents = map.AllocateContiguousPreferred((int)chunkCount, blockLimit)
				?? throw new SiloInsufficientSpaceException(chunkCount * BlockPayloadSizeInBytes);
			byte[] catalogId = RandomNumberGenerator.GetBytes(ContentIdSizeInBytes);
			padded = GC.AllocateArray<byte>((int)(chunkCount * BlockPayloadSizeInBytes), pinned: true);
			plaintextCatalog.CopyTo(padded, 0);
			byte[] physical = GC.AllocateArray<byte>((int)(chunkCount * BlockSizeInBytes), pinned: true);
			TransformBatch(dataKey, encrypt: true, padded, physical, (int)chunkCount, CatalogBlockKind, catalogId, 0L, chunkCount, cancellationToken);
			await WriteSegmentsAsync(physical, GetSegments(extents, 0L, (int)chunkCount), cancellationToken);

			// The catalog and the content it points to must be on the disk before the header points to them.
			RandomAccess.FlushToDisk(FileHandleForDrive);
			WriteHeader(header.WithCatalog(Convert.ToBase64String(catalogId), plaintextCatalog.Length, [.. extents]));
			CatalogForDrive = newCatalog;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
			CryptographicOperations.ZeroMemory(plaintextCatalog);
			if (padded is not null)
				CryptographicOperations.ZeroMemory(padded);
		}
	}

	private Dictionary<string, SiloCatalogEntry> CopyCatalog()
	{
		// While the silo is open as a drive, the drive owns the catalog.
		ThrowIfMountedAsDrive();
		ThrowIfHeaderWriteIncomplete();
		return new(CatalogForDrive, StringComparer.OrdinalIgnoreCase);
	}

	private static void EnsureFolders(Dictionary<string, SiloCatalogEntry> targetCatalog, string folderPath, long nowTicks)
	{
		if (folderPath.Length == 0)
			return;

		if (targetCatalog.TryGetValue(folderPath, out SiloCatalogEntry? existing))
		{
			if (!existing.IsFolder)
				throw new IOException(string.Concat("A file named '", existing.Path, "' already exists where a folder is needed."));
			return;
		}

		EnsureFolders(targetCatalog, GetParentPath(folderPath), nowTicks);
		targetCatalog[folderPath] = SiloCatalogEntry.CreateFolder(folderPath, nowTicks, nowTicks);
	}

	#endregion

	#region Space planning

	/// <summary>
	/// The number of bytes that are missing to store the planned files, or 0 when they fit.
	/// </summary>
	internal long GetMissingBytes(long totalFileBytes, int fileCount, int newEntryCount, int newPathBytes)
	{
		ThrowIfDisposed();
		long requiredBlocks = 0L;
		requiredBlocks += (totalFileBytes / BlockPayloadSizeInBytes) + fileCount;
		requiredBlocks += GetChunkCount(GetCatalogSize(CatalogForDrive, newEntryCount, newPathBytes));
		long freeBlocks = FreeBlocks;
		return requiredBlocks <= freeBlocks ? 0L : (requiredBlocks - freeBlocks) * BlockPayloadSizeInBytes;
	}

	/// <summary>
	/// The smallest size this silo can be shrunk to with its current content.
	/// </summary>
	internal long GetMinimumFileLength()
	{
		ThrowIfDisposed();
		long catalogBlocks = CountExtentBlocks(header.CatalogExtents);
		long dataBlocks = UsedBlocks - catalogBlocks;

		// Room for the current catalog, the new catalog written by the shrink and one spare block.
		long neededBlocks = dataBlocks + (2L * Math.Max(1L, GetChunkCount(GetCatalogSize(CatalogForDrive, 0, 0)))) + 1L;
		return Math.Max(MinimumSiloSizeInBytes, DataRegionOffset + (neededBlocks * BlockSizeInBytes));
	}

	#endregion

	#region Content operations

	/// <summary>
	/// Adds files and folders. Nothing becomes visible in the silo unless everything was written successfully.
	/// </summary>
	internal async Task AddAsync(List<SiloAddRequest> requests, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		Dictionary<string, SiloCatalogEntry> newCatalog = CopyCatalog();
		SiloBlockMap map = BuildBlockMap(TotalBlocks);
		long nowTicks = DateTime.UtcNow.Ticks;
		byte[] dataKey = DeriveCurrentDataKey();
		try
		{
			using SiloTransferBuffers buffers = new();
			foreach (SiloAddRequest request in requests)
			{
				cancellationToken.ThrowIfCancellationRequested();
				ValidatePath(request.TargetPath);
				if (request.IsFolder)
				{
					EnsureFolders(newCatalog, request.TargetPath, nowTicks);
					continue;
				}

				if (newCatalog.TryGetValue(request.TargetPath, out SiloCatalogEntry? existing))
				{
					if (existing.IsFolder || !request.ReplaceExisting)
						throw new IOException(string.Concat("'", request.TargetPath, "' already exists in the silo."));

					// The blocks of the replaced file stay reserved until the new catalog is committed.
					_ = newCatalog.Remove(request.TargetPath);
				}

				EnsureFolders(newCatalog, GetParentPath(request.TargetPath), nowTicks);
				SiloCatalogEntry newEntry = await WriteFileAsync(request.SourcePath ?? throw new InvalidOperationException("A file request needs a source path."), request.TargetPath, map, dataKey, buffers, progress, cancellationToken);
				newCatalog[request.TargetPath] = newEntry;
			}

			await CommitCatalogAsync(newCatalog, map, TotalBlocks, cancellationToken);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
		}
	}

	private async Task<SiloCatalogEntry> WriteFileAsync(string sourcePath, string targetPath, SiloBlockMap map, byte[] dataKey, SiloTransferBuffers buffers, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		using SafeFileHandle sourceHandle = File.OpenHandle(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.Asynchronous | FileOptions.SequentialScan);
		long length = RandomAccess.GetLength(sourceHandle);
		long chunkCount = GetChunkCount(length);
		if (chunkCount > int.MaxValue)
			throw new IOException(string.Concat("The file '", sourcePath, "' is too large."));

		int[] extents = chunkCount == 0L ? [] : map.Allocate((int)chunkCount, TotalBlocks) ?? throw new SiloInsufficientSpaceException(chunkCount * BlockPayloadSizeInBytes);
		byte[] contentId = RandomNumberGenerator.GetBytes(ContentIdSizeInBytes);
		long chunkIndex = 0L;
		long sourceOffset = 0L;
		int bufferIndex = 0;
		Task pendingWrite = Task.CompletedTask;
		try
		{
			while (chunkIndex < chunkCount)
			{
				cancellationToken.ThrowIfCancellationRequested();
				int batchChunkCount = (int)Math.Min(BatchBlockCount, chunkCount - chunkIndex);
				int bytesToRead = (int)Math.Min((long)batchChunkCount * BlockPayloadSizeInBytes, length - sourceOffset);
				byte[] plaintext = buffers.PlaintextBuffers[bufferIndex];
				byte[] physical = buffers.PhysicalBuffers[bufferIndex];
				await ReadFullyAsync(sourceHandle, plaintext.AsMemory(0, bytesToRead), sourceOffset, cancellationToken);

				// The last block is padded with zeros, so every block has the same size and the exact length is only stored in the catalog.
				plaintext.AsSpan(bytesToRead, (batchChunkCount * BlockPayloadSizeInBytes) - bytesToRead).Clear();
				TransformBatch(dataKey, encrypt: true, plaintext, physical, batchChunkCount, FileBlockKind, contentId, chunkIndex, chunkCount, cancellationToken);

				// The previous batch used the other pair of buffers, so it can still be writing while this batch was read and encrypted.
				await pendingWrite;
				pendingWrite = WriteSegmentsAsync(physical, GetSegments(extents, chunkIndex, batchChunkCount), cancellationToken);
				bufferIndex ^= 1;
				chunkIndex += batchChunkCount;
				sourceOffset += bytesToRead;
				progress?.Report(bytesToRead);
			}
		}
		finally
		{
			// Never leave a write running against buffers that are about to be cleared or reused.
			try
			{
				await pendingWrite;
			}
			catch (Exception) when (cancellationToken.IsCancellationRequested)
			{
			}
		}

		return new(
			isFolder: false,
			path: targetPath,
			contentId: contentId,
			length: length,
			creationTimeUtcTicks: File.GetCreationTimeUtc(sourcePath).Ticks,
			lastWriteTimeUtcTicks: File.GetLastWriteTimeUtc(sourcePath).Ticks,
			extents: extents);
	}

	/// <summary>
	/// Decrypts files to the disk. Every file is written to a temporary file next to its destination first,
	/// and only moved into place when it was decrypted and verified completely.
	/// </summary>
	internal async Task ExtractAsync(List<SiloExtractRequest> requests, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		byte[] dataKey = DeriveCurrentDataKey();
		try
		{
			using SiloTransferBuffers buffers = new();
			foreach (SiloExtractRequest request in requests)
			{
				cancellationToken.ThrowIfCancellationRequested();
				if (request.Entry.IsFolder)
				{
					_ = Directory.CreateDirectory(request.DestinationPath);
					continue;
				}

				_ = Directory.CreateDirectory(Path.GetDirectoryName(request.DestinationPath) ?? throw new IOException("The destination path is not valid."));
				await ExtractFileAsync(request.Entry, request.DestinationPath, request.ReplaceExisting, dataKey, buffers, progress, cancellationToken);
			}
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
		}
	}

	private async Task ExtractFileAsync(SiloCatalogEntry entry, string destinationPath, bool replaceExisting, byte[] dataKey, SiloTransferBuffers buffers, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		string temporaryPath = string.Concat(destinationPath, ".", Guid.CreateVersion7().ToString("N"), ".tmp");
		bool moved = false;
		try
		{
			using (SafeFileHandle destinationHandle = File.OpenHandle(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, FileOptions.Asynchronous, preallocationSize: entry.Length))
			{
				long chunkCount = GetChunkCount(entry.Length);
				long chunkIndex = 0L;
				long destinationOffset = 0L;
				int bufferIndex = 0;
				Task pendingWrite = Task.CompletedTask;
				try
				{
					while (chunkIndex < chunkCount)
					{
						cancellationToken.ThrowIfCancellationRequested();
						int batchChunkCount = (int)Math.Min(BatchBlockCount, chunkCount - chunkIndex);
						byte[] plaintext = buffers.PlaintextBuffers[bufferIndex];
						byte[] physical = buffers.PhysicalBuffers[bufferIndex];
						await ReadEntryChunksAsync(entry, dataKey, plaintext, physical, chunkIndex, batchChunkCount, cancellationToken);
						int bytesToWrite = (int)Math.Min((long)batchChunkCount * BlockPayloadSizeInBytes, entry.Length - destinationOffset);

						await pendingWrite;
						pendingWrite = RandomAccess.WriteAsync(destinationHandle, plaintext.AsMemory(0, bytesToWrite), destinationOffset, cancellationToken).AsTask();
						bufferIndex ^= 1;
						chunkIndex += batchChunkCount;
						destinationOffset += bytesToWrite;
						progress?.Report(bytesToWrite);
					}
				}
				finally
				{
					try
					{
						await pendingWrite;
					}
					catch (Exception) when (cancellationToken.IsCancellationRequested)
					{
					}
				}
			}

			File.Move(temporaryPath, destinationPath, replaceExisting);
			moved = true;
			try
			{
				File.SetCreationTimeUtc(destinationPath, new DateTime(entry.CreationTimeUtcTicks, DateTimeKind.Utc));
				File.SetLastWriteTimeUtc(destinationPath, new DateTime(entry.LastWriteTimeUtcTicks, DateTimeKind.Utc));
			}
			catch (Exception ex)
			{
				// The content is complete, only the original times could not be restored, for example on some network shares.
				Logger.Write(ex);
			}
		}
		catch (CryptographicException ex)
		{
			throw new InvalidDataException(string.Concat("The content of '", entry.Path, "' could not be decrypted. The silo file is damaged or was modified."), ex);
		}
		finally
		{
			if (!moved)
			{
				try
				{
					File.Delete(temporaryPath);
				}
				catch (Exception ex)
				{
					Logger.Write(ex);
				}
			}
		}
	}

	/// <summary>
	/// Decrypts a whole file into a pinned buffer in memory, without writing anything to the disk. Used for the thumbnails of images.
	/// The returned buffer is padded to whole blocks, only its first <see cref="SiloCatalogEntry.Length"/> bytes are the content,
	/// and the caller must clear it with <see cref="CryptographicOperations.ZeroMemory(Span{byte})"/> when it is done.
	/// </summary>
	internal async Task<byte[]> ReadFileToMemoryAsync(SiloCatalogEntry entry, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		if (entry.IsFolder)
			throw new InvalidOperationException("A folder has no content.");

		long chunkCount = GetChunkCount(entry.Length);
		if (chunkCount * BlockPayloadSizeInBytes > Array.MaxLength)
			throw new IOException(string.Concat("'", entry.Path, "' is too large to be read into memory."));

		byte[] content = GC.AllocateArray<byte>((int)(chunkCount * BlockPayloadSizeInBytes), pinned: true);
		int batchCapacity = (int)Math.Min(BatchBlockCount, Math.Max(1L, chunkCount));
		byte[] batchPlaintext = GC.AllocateArray<byte>(batchCapacity * BlockPayloadSizeInBytes, pinned: true);
		byte[] physical = GC.AllocateArray<byte>(batchCapacity * BlockSizeInBytes, pinned: true);
		byte[] dataKey = DeriveCurrentDataKey();
		bool succeeded = false;
		try
		{
			long chunkIndex = 0L;
			while (chunkIndex < chunkCount)
			{
				cancellationToken.ThrowIfCancellationRequested();
				int batchChunkCount = (int)Math.Min(batchCapacity, chunkCount - chunkIndex);
				await ReadEntryChunksAsync(entry, dataKey, batchPlaintext, physical, chunkIndex, batchChunkCount, cancellationToken);
				batchPlaintext.AsSpan(0, batchChunkCount * BlockPayloadSizeInBytes).CopyTo(content.AsSpan((int)(chunkIndex * BlockPayloadSizeInBytes)));
				chunkIndex += batchChunkCount;
			}

			succeeded = true;
			return content;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
			CryptographicOperations.ZeroMemory(batchPlaintext);
			if (!succeeded)
				CryptographicOperations.ZeroMemory(content);
		}
	}

	/// <summary>
	/// Decrypts the blocks of a file from <paramref name="firstChunk"/> on, as many as fit into <paramref name="plaintext"/>, without writing
	/// anything to the disk. Returns the number of blocks that were decrypted. Used to stream a file to the viewer of the app.
	/// <paramref name="physical"/> is a scratch buffer with room for the same number of whole blocks.
	/// </summary>
	internal int ReadChunks(SiloCatalogEntry entry, long firstChunk, byte[] plaintext, byte[] physical)
	{
		ThrowIfDisposed();
		ArgumentOutOfRangeException.ThrowIfNegative(firstChunk);
		long totalChunkCount = GetChunkCount(entry.Length);
		int chunkCount = (int)Math.Min(plaintext.Length / BlockPayloadSizeInBytes, totalChunkCount - firstChunk);
		if (chunkCount <= 0)
			return 0;

		byte[] dataKey = DeriveCurrentDataKey();
		try
		{
			// Reads both entry formats; a format 1 entry takes exactly the path it always took.
			DecryptEntryChunks(entry, dataKey, plaintext, physical, firstChunk, chunkCount);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(dataKey);
		}
		return chunkCount;
	}

	/// <summary>
	/// Removes files and folders, including everything inside the folders.
	/// </summary>
	internal async Task RemoveAsync(List<string> paths, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		Dictionary<string, SiloCatalogEntry> newCatalog = CopyCatalog();
		foreach (string path in paths)
		{
			foreach (SiloCatalogEntry entry in GetEntryAndDescendants(path))
				_ = newCatalog.Remove(entry.Path);
		}

		await CommitCatalogAsync(newCatalog, BuildBlockMap(TotalBlocks), TotalBlocks, cancellationToken);
	}

	/// <summary>
	/// Renames a file or a folder. Renaming a folder moves everything inside it as well.
	/// </summary>
	internal async Task RenameAsync(string path, string newName, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		if (!IsValidName(newName))
			throw new IOException(string.Concat("'", newName, "' is not a valid name."));
		if (!CatalogForDrive.ContainsKey(path))
			throw new FileNotFoundException(string.Concat("'", path, "' no longer exists in the silo."));

		string newPath = CombinePath(GetParentPath(path), newName);
		if (string.Equals(newPath, path, StringComparison.Ordinal))
			return;

		// Only the letter case changes, which is allowed even though the paths are equal ignoring case.
		bool isCaseOnlyChange = string.Equals(newPath, path, StringComparison.OrdinalIgnoreCase);
		if (!isCaseOnlyChange && CatalogForDrive.ContainsKey(newPath))
			throw new IOException(string.Concat("'", newName, "' already exists in this folder."));

		Dictionary<string, SiloCatalogEntry> newCatalog = CopyCatalog();
		RelocateEntry(newCatalog, path, newPath);
		await CommitCatalogAsync(newCatalog, BuildBlockMap(TotalBlocks), TotalBlocks, cancellationToken);
	}

	/// <summary>
	/// Moves files and folders into another folder of the silo. An empty destination is the root of the silo.
	/// Only the catalog changes, so moving is instant no matter how large the files are. Nothing moves when any item conflicts.
	/// </summary>
	internal async Task MoveAsync(List<string> paths, string destinationFolder, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		if (destinationFolder.Length > 0 && !(CatalogForDrive.TryGetValue(destinationFolder, out SiloCatalogEntry? destination) && destination.IsFolder))
			throw new DirectoryNotFoundException(string.Concat("The folder '", destinationFolder, "' no longer exists in the silo."));

		Dictionary<string, SiloCatalogEntry> newCatalog = CopyCatalog();
		foreach (string path in paths)
		{
			if (!CatalogForDrive.ContainsKey(path))
				throw new FileNotFoundException(string.Concat("'", path, "' no longer exists in the silo."));
			if (IsSameOrInside(destinationFolder, path))
				throw new IOException(string.Concat("The folder '", GetName(path), "' can't be moved into itself."));

			string newPath = CombinePath(destinationFolder, GetName(path));
			if (string.Equals(newPath, path, StringComparison.OrdinalIgnoreCase))
				continue;
			if (newCatalog.ContainsKey(newPath))
				throw new IOException(string.Concat("'", GetName(path), "' already exists in the destination folder, so nothing was moved."));

			RelocateEntry(newCatalog, path, newPath);
		}

		await CommitCatalogAsync(newCatalog, BuildBlockMap(TotalBlocks), TotalBlocks, cancellationToken);
	}

	/// <summary>
	/// Gives an entry, and everything inside it when it is a folder, a new path in <paramref name="newCatalog"/>.
	/// </summary>
	private void RelocateEntry(Dictionary<string, SiloCatalogEntry> newCatalog, string path, string newPath)
	{
		foreach (SiloCatalogEntry entry in GetEntryAndDescendants(path))
		{
			_ = newCatalog.Remove(entry.Path);
			string relocatedPath = string.Concat(newPath, entry.Path.AsSpan(path.Length));
			ValidatePath(relocatedPath);
			newCatalog[relocatedPath] = entry.WithPath(relocatedPath);
		}
	}

	/// <summary>
	/// Creates an empty folder, and its parent folders when they don't exist.
	/// </summary>
	internal async Task CreateFolderAsync(string path, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		ValidatePath(path);
		if (CatalogForDrive.ContainsKey(path))
			throw new IOException(string.Concat("'", GetName(path), "' already exists in this folder."));

		Dictionary<string, SiloCatalogEntry> newCatalog = CopyCatalog();
		EnsureFolders(newCatalog, path, DateTime.UtcNow.Ticks);
		await CommitCatalogAsync(newCatalog, BuildBlockMap(TotalBlocks), TotalBlocks, cancellationToken);
	}

	#endregion

	#region Resize

	/// <summary>
	/// Grows or shrinks the silo. Shrinking moves the encrypted blocks that are beyond the new end into free blocks before it,
	/// without decrypting them, commits the catalog that points to their new location, and only then truncates the file.
	/// </summary>
	internal async Task ResizeAsync(long requestedLength, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		ThrowIfDisposed();
		ThrowIfMountedAsDrive();
		ThrowIfHeaderWriteIncomplete();
		long newLength = AlignSiloLength(requestedLength);
		int newBlockCount = GetBlockCountForLength(newLength);
		if (newBlockCount == TotalBlocks)
			return;

		if (newBlockCount > TotalBlocks)
		{
			RandomAccess.SetLength(FileHandleForDrive, newLength);
			RandomAccess.FlushToDisk(FileHandleForDrive);
			TotalBlocks = newBlockCount;
			return;
		}

		if (newLength < GetMinimumFileLength())
			throw new SiloInsufficientSpaceException(GetMinimumFileLength() - newLength);

		SiloBlockMap map = BuildBlockMap(TotalBlocks);
		Dictionary<string, SiloCatalogEntry> newCatalog = new(CatalogForDrive.Count, StringComparer.OrdinalIgnoreCase);
		byte[] copyBuffer = GC.AllocateUninitializedArray<byte>(BatchBlockCount * BlockSizeInBytes, pinned: true);
		foreach (SiloCatalogEntry entry in CatalogForDrive.Values)
		{
			cancellationToken.ThrowIfCancellationRequested();
			if (!NeedsRelocation(entry.Extents, newBlockCount))
			{
				newCatalog[entry.Path] = entry;
				continue;
			}

			List<int> newExtents = [];
			for (int index = 0; index + 1 < entry.Extents.Count; index += 2)
			{
				int start = entry.Extents[index];
				int count = entry.Extents[index + 1];
				int keptCount = Math.Clamp(newBlockCount - start, 0, count);
				if (keptCount > 0)
					AppendExtent(newExtents, start, keptCount);

				int movedCount = count - keptCount;
				if (movedCount == 0)
					continue;

				int[] destinationExtents = map.Allocate(movedCount, newBlockCount) ?? throw new SiloInsufficientSpaceException((long)movedCount * BlockPayloadSizeInBytes);
				await CopyBlocksAsync(start + keptCount, movedCount, destinationExtents, copyBuffer, progress, cancellationToken);
				for (int destinationIndex = 0; destinationIndex + 1 < destinationExtents.Length; destinationIndex += 2)
					AppendExtent(newExtents, destinationExtents[destinationIndex], destinationExtents[destinationIndex + 1]);
			}

			newCatalog[entry.Path] = entry.WithExtents([.. newExtents]);
		}

		await CommitCatalogAsync(newCatalog, map, newBlockCount, cancellationToken);

		// The committed catalog no longer uses anything beyond the new end, so truncating can't lose data even if it is interrupted.
		RandomAccess.SetLength(FileHandleForDrive, newLength);
		RandomAccess.FlushToDisk(FileHandleForDrive);
		TotalBlocks = newBlockCount;
	}

	private static bool NeedsRelocation(IReadOnlyList<int> extents, int newBlockCount)
	{
		for (int index = 0; index + 1 < extents.Count; index += 2)
		{
			if ((long)extents[index] + extents[index + 1] > newBlockCount)
				return true;
		}
		return false;
	}

	private static void AppendExtent(List<int> extents, int start, int count)
	{
		// Merge with the previous run when it continues it, which keeps the catalog small.
		if (extents.Count >= 2 && extents[^2] + extents[^1] == start)
		{
			extents[^1] += count;
			return;
		}
		extents.Add(start);
		extents.Add(count);
	}

	private async Task CopyBlocksAsync(int sourceStart, int count, int[] destinationExtents, byte[] copyBuffer, IProgress<long>? progress, CancellationToken cancellationToken)
	{
		int copied = 0;
		while (copied < count)
		{
			cancellationToken.ThrowIfCancellationRequested();
			int batchCount = Math.Min(BatchBlockCount, count - copied);
			await ReadFullyAsync(FileHandleForDrive, copyBuffer.AsMemory(0, batchCount * BlockSizeInBytes), DataRegionOffset + ((long)(sourceStart + copied) * BlockSizeInBytes), cancellationToken);
			await WriteSegmentsAsync(copyBuffer, GetSegments(destinationExtents, copied, batchCount), cancellationToken);
			copied += batchCount;
			progress?.Report((long)batchCount * BlockPayloadSizeInBytes);
		}
	}

	#endregion

	#region Rename and dispose

	/// <summary>
	/// Renames or moves the silo file while it stays unlocked.
	/// </summary>
	internal void MoveTo(string newPath)
	{
		ThrowIfDisposed();

		// The drive reads and writes through the current file handle.
		ThrowIfMountedAsDrive();
		FileHandleForDrive.Dispose();
		try
		{
			File.Move(FilePath, newPath);
			FilePath = newPath;
		}
		finally
		{
			// Reopen the file at whichever location it has now, so the silo stays unlocked either way.
			FileHandleForDrive = OpenSiloHandle(FilePath);
		}
	}

	private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(disposed, this);

	/// <summary>
	/// After a failed header write the silo file may point to blocks this instance counts as free, so changes that take blocks wait until a header
	/// write completes (changing the password or the passkeys writes one) or the silo is unlocked again, which reads the header that is on the disk.
	/// </summary>
	private void ThrowIfHeaderWriteIncomplete()
	{
		if (headerWriteIncomplete)
			throw new InvalidOperationException("A save to the silo file failed. Lock the silo and unlock it again before changing it.");
	}

	public void Dispose()
	{
		if (disposed)
			return;

		// Commits what the drive changed while the key is still there.
		UnmountDriveVolumeBeforeDispose();
		disposed = true;
		CryptographicOperations.ZeroMemory(protectedMasterKey);
		CatalogForDrive = new(StringComparer.OrdinalIgnoreCase);
		FileHandleForDrive.Dispose();
	}

	#endregion
}

/// <summary>
/// A file or a folder inside a silo. Instances are immutable, so a catalog can be copied cheaply and replaced atomically.
/// </summary>
internal sealed class SiloCatalogEntry(bool isFolder, string path, byte[] contentId, long length, long creationTimeUtcTicks, long lastWriteTimeUtcTicks, int[] extents, SiloEntryDetails? details = null)
{
	private static readonly byte[] EmptyContentId = new byte[16];

	internal bool IsFolder => isFolder;
	internal string Path => path;
	internal string Name => SiloContainer.GetName(path);

	// Random ID of the content, bound into the associated data of every block of the file.
	internal ReadOnlyMemory<byte> ContentId => contentId;
	internal long Length => length;
	internal long CreationTimeUtcTicks => creationTimeUtcTicks;
	internal long LastWriteTimeUtcTicks => lastWriteTimeUtcTicks;

	// Runs of blocks in the order of the file content, as pairs of start block and block count.
	internal IReadOnlyList<int> Extents => extents;

	internal static SiloCatalogEntry CreateFolder(string path, long creationTimeUtcTicks, long lastWriteTimeUtcTicks) => new(true, path, EmptyContentId, 0L, creationTimeUtcTicks, lastWriteTimeUtcTicks, []);

	/// <summary>
	/// The format 2 data of an entry the drive changed, or null for a format 1 entry.
	/// </summary>
	internal SiloEntryDetails? Details => details;

	internal SiloCatalogEntry WithPath(string newPath) => new(isFolder, newPath, contentId, length, creationTimeUtcTicks, lastWriteTimeUtcTicks, extents, details);

	internal SiloCatalogEntry WithExtents(int[] newExtents) => new(isFolder, path, contentId, length, creationTimeUtcTicks, lastWriteTimeUtcTicks, newExtents, details);
}

/// <summary>
/// A file or a folder to add. <see cref="SourcePath"/> is null for folders.
/// </summary>
internal sealed class SiloAddRequest(string? sourcePath, string targetPath, bool isFolder, bool replaceExisting)
{
	internal string? SourcePath => sourcePath;
	internal string TargetPath => targetPath;
	internal bool IsFolder => isFolder;
	internal bool ReplaceExisting => replaceExisting;
}

/// <summary>
/// A file or a folder to extract to <see cref="DestinationPath"/>.
/// </summary>
internal sealed class SiloExtractRequest(SiloCatalogEntry entry, string destinationPath, bool replaceExisting)
{
	internal SiloCatalogEntry Entry => entry;
	internal string DestinationPath => destinationPath;
	internal bool ReplaceExisting => replaceExisting;
}

/// <summary>
/// A run of blocks that are next to each other both in the silo and in the transfer buffer.
/// </summary>
internal readonly struct SiloBlockSegment(int physicalBlock, int batchOffset, int length)
{
	internal int PhysicalBlock => physicalBlock;
	internal int BatchOffset => batchOffset;
	internal int Length => length;
}

/// <summary>
/// Thrown when the silo does not have enough free space. Nothing was changed in the silo.
/// </summary>
internal sealed class SiloInsufficientSpaceException : IOException
{
	public SiloInsufficientSpaceException() : base("The silo does not have enough free space.")
	{
	}

	public SiloInsufficientSpaceException(string message) : base(message)
	{
	}

	public SiloInsufficientSpaceException(string message, Exception innerException) : base(message, innerException)
	{
	}

	internal SiloInsufficientSpaceException(long missingBytes) : this() => MissingBytes = missingBytes;

	internal long MissingBytes { get; }
}

/// <summary>
/// Tracks which blocks of a silo are used. Allocation is lowest-first, which keeps the content near the start of the file,
/// so the file system rarely needs to zero-fill unwritten space and shrinking needs to move as little as possible.
/// </summary>
internal sealed class SiloBlockMap(int blockCount)
{
	private readonly ulong[] bits = new ulong[(blockCount + 63) / 64];

	internal int BlockCount => blockCount;
	internal int UsedCount { get; private set; }

	private bool IsUsed(int block) => (bits[block >> 6] & (1UL << (block & 63))) != 0UL;

	internal void MarkUsed(int start, int count)
	{
		if (start < 0 || count <= 0 || (long)start + count > blockCount)
			throw new InvalidDataException("The silo catalog references blocks outside of the silo.");

		for (int block = start; block < start + count; block++)
		{
			ulong mask = 1UL << (block & 63);
			ref ulong word = ref bits[block >> 6];
			if ((word & mask) != 0UL)
				throw new InvalidDataException("The silo catalog references the same block more than once.");
			word |= mask;
		}
		UsedCount += count;
	}

	private int CountFreeBelow(int limit)
	{
		int used = 0;
		int fullWords = limit >> 6;
		for (int wordIndex = 0; wordIndex < fullWords; wordIndex++)
			used += System.Numerics.BitOperations.PopCount(bits[wordIndex]);
		for (int block = fullWords << 6; block < limit; block++)
		{
			if (IsUsed(block))
				used++;
		}
		return limit - used;
	}

	/// <summary>
	/// Allocates <paramref name="count"/> free blocks below <paramref name="limit"/>, lowest first.
	/// Returns the runs as pairs of start block and block count, or null when there are not enough free blocks.
	/// </summary>
	internal int[]? Allocate(int count, int limit)
	{
		limit = Math.Min(limit, blockCount);
		if (count <= 0)
			return [];
		if (CountFreeBelow(limit) < count)
			return null;

		List<int> runs = [];
		int remaining = count;
		int block = 0;
		while (remaining > 0 && block < limit)
		{
			// Skip fully used words quickly.
			if ((block & 63) == 0 && bits[block >> 6] == ulong.MaxValue)
			{
				block += 64;
				continue;
			}
			if (IsUsed(block))
			{
				block++;
				continue;
			}

			int start = block;
			while (block < limit && remaining > 0 && !IsUsed(block))
			{
				block++;
				remaining--;
			}
			runs.Add(start);
			runs.Add(block - start);
		}

		for (int index = 0; index + 1 < runs.Count; index += 2)
			MarkUsed(runs[index], runs[index + 1]);
		return [.. runs];
	}

	/// <summary>
	/// Allocates one contiguous run when there is one that is large enough, otherwise behaves like <see cref="Allocate"/>.
	/// </summary>
	internal int[]? AllocateContiguousPreferred(int count, int limit)
	{
		limit = Math.Min(limit, blockCount);
		int runStart = -1;
		for (int block = 0; block < limit; block++)
		{
			if (IsUsed(block))
			{
				runStart = -1;
				continue;
			}
			if (runStart < 0)
				runStart = block;
			if (block - runStart + 1 == count)
			{
				MarkUsed(runStart, count);
				return [runStart, count];
			}
		}
		return Allocate(count, limit);
	}
}

/// <summary>
/// The header of a silo file. The JSON property names are part of the persisted silo format and are pinned explicitly.
/// Constructor parameter names must still match the C# property names for System.Text.Json deserialization.
/// </summary>
internal sealed class SiloHeaderDocument(
	int formatVersion,
	string siloId,
	string purpose,
	string encryption,
	string kdf,
	int kdfIterations,
	string passwordKdfSalt,
	string passwordWrapNonce,
	string passwordWrapTag,
	string passwordWrappedKey,
	string keyCommitment,
	int blockSize,
	string catalogId,
	long catalogLength,
	List<int> catalogExtents,
	List<TotpVaultPasskeyRecord>? passkeys = null)
{
	[JsonPropertyName("FormatVersion")]
	public int FormatVersion => formatVersion;
	[JsonPropertyName("SiloId")]
	public string SiloId => siloId;
	[JsonPropertyName("Purpose")]
	public string Purpose => purpose;
	[JsonPropertyName("Encryption")]
	public string Encryption => encryption;
	[JsonPropertyName("Kdf")]
	public string Kdf => kdf;
	[JsonPropertyName("KdfIterations")]
	public int KdfIterations => kdfIterations;
	[JsonPropertyName("PasswordKdfSalt")]
	public string PasswordKdfSalt => passwordKdfSalt;
	[JsonPropertyName("PasswordWrapNonce")]
	public string PasswordWrapNonce => passwordWrapNonce;
	[JsonPropertyName("PasswordWrapTag")]
	public string PasswordWrapTag => passwordWrapTag;
	[JsonPropertyName("PasswordWrappedKey")]
	public string PasswordWrappedKey => passwordWrappedKey;
	[JsonPropertyName("KeyCommitment")]
	public string KeyCommitment => keyCommitment;
	[JsonPropertyName("BlockSize")]
	public int BlockSize => blockSize;
	[JsonPropertyName("CatalogId")]
	public string CatalogId => catalogId;
	[JsonPropertyName("CatalogLength")]
	public long CatalogLength => catalogLength;
	[JsonPropertyName("CatalogExtents")]
	public List<int> CatalogExtents => catalogExtents;

	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	[JsonPropertyName("Passkeys")]
	public List<TotpVaultPasskeyRecord>? Passkeys => passkeys is { Count: > 0 } ? passkeys : null;

	internal List<TotpVaultPasskeyRecord> GetPasskeyRecords() => passkeys ?? [];

	internal SiloHeaderDocument WithPasskeys(List<TotpVaultPasskeyRecord> updatedPasskeys) => new(formatVersion, siloId, purpose, encryption, kdf, kdfIterations, passwordKdfSalt, passwordWrapNonce, passwordWrapTag, passwordWrappedKey, keyCommitment, blockSize, catalogId, catalogLength, catalogExtents, updatedPasskeys);

	internal SiloHeaderDocument WithPasswordWrap(TotpVaultKeyWrap passwordWrap) => new(formatVersion, siloId, purpose, encryption, kdf, SiloContainer.SiloPasswordKdfIterations, passwordWrap.KdfSalt, passwordWrap.Nonce, passwordWrap.Tag, passwordWrap.WrappedVaultKey, keyCommitment, blockSize, catalogId, catalogLength, catalogExtents, passkeys);

	internal SiloHeaderDocument WithCatalog(string updatedCatalogId, long updatedCatalogLength, List<int> updatedCatalogExtents) => new(formatVersion, siloId, purpose, encryption, kdf, kdfIterations, passwordKdfSalt, passwordWrapNonce, passwordWrapTag, passwordWrappedKey, keyCommitment, blockSize, updatedCatalogId, updatedCatalogLength, updatedCatalogExtents, passkeys);
}

[JsonSerializable(typeof(SiloHeaderDocument))]
internal sealed partial class SiloHeaderJsonContext : JsonSerializerContext;
