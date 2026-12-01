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

using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Threading;

namespace HardenSystemSecurity.DNS;

/// <summary>
/// Keeps cumulative domain counts and a bounded completed-query history in one JSON file.
/// </summary>
internal sealed partial class DnsDomainLog : IDisposable
{
	internal const int DefaultMaximumEntries = 50_000;
	internal const int MinimumEntries = 1;
	internal const int MaximumEntries = 500_000;
	private const int MaximumDomains = 200_000;
	private const long MaximumFileBytes = 800L * 1024 * 1024;
	private const int FileFormatVersion = 1;
	private static readonly TimeSpan SaveInterval = TimeSpan.FromSeconds(5);

	/// <summary>
	/// Second-level labels that country code top-level domains commonly use for registrations, such as <c>co.uk</c> or <c>com.au</c>.
	/// A name under one of them keeps three labels as its root domain instead of two.
	/// </summary>
	private static readonly FrozenSet<string> CountrySecondLevelLabels = FrozenSet.Create(
		StringComparer.OrdinalIgnoreCase,
		"ac", "co", "com", "edu", "gob", "go", "gov", "govt", "ltd", "mil", "ne", "net", "nhs", "nic", "or", "org", "plc", "police", "sch");

	private static readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> CountrySecondLevelLabelsLookup = CountrySecondLevelLabels.GetAlternateLookup<ReadOnlySpan<char>>();

	private static readonly ConcurrentDictionary<string, WeakReference<DnsDomainLog>> ActiveLogs = new(StringComparer.OrdinalIgnoreCase);
	private static readonly ConcurrentDictionary<string, Lock> FileLocks = new(StringComparer.OrdinalIgnoreCase);
	private readonly ConcurrentDictionary<string, long> Counts = new(StringComparer.OrdinalIgnoreCase);
	private readonly Queue<DnsDetailedEntry> Queries;
	private readonly Action<string> WriteLine;
	private readonly Lock StateLock = new();
	private readonly Lock SaveLock;
	private readonly Timer SaveTimer;
	private readonly bool RootDomainsOnly;
	private int RetentionLimit;
	private int HasUnsavedChanges;
	private int LimitReported;
	private int Disposed;

	/// <summary>
	/// The file that the domain logs are saved to.
	/// </summary>
	internal string FilePath { get; }

	private DnsDomainLog(string filePath, bool rootDomainsOnly, Action<string> writeLine)
	{
		FilePath = filePath;
		RootDomainsOnly = rootDomainsOnly;
		WriteLine = writeLine;
		SaveLock = FileLocks.GetOrAdd(filePath, static _ => new Lock());
		DnsDomainLogSnapshot snapshot = ReadSnapshot(filePath);
		RetentionLimit = snapshot.MaximumEntries;
		Queries = new(RetentionLimit);
		foreach (KeyValuePair<string, long> count in snapshot.Counts)
			Counts[count.Key] = count.Value;
		foreach (DnsDetailedEntry query in snapshot.Queries)
			Queries.Enqueue(query);
		SaveTimer = new Timer(static state => ((DnsDomainLog)state!).Save(), this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
	}

	/// <summary>
	/// Opens the log and loads the counts of an existing file. An empty or missing file starts an empty log.
	/// A file with any other content is rejected, so a file selected by mistake is never overwritten.
	/// </summary>
	/// <param name="rootDomainsOnly">Whether every name is counted under its root domain, such as <c>microsoft.com</c> for <c>azure.homefront.microsoft.com</c>.</param>
	internal static DnsDomainLog Open(string filePath, bool rootDomainsOnly, Action<string> writeLine)
	{
		string fullPath = Path.GetFullPath(filePath);
		DnsDomainLog log = new(fullPath, rootDomainsOnly, writeLine);
		try
		{
			ActiveLogs[fullPath] = new(log);
			// Writing the file right away proves that the location is writable before the server starts.
			log.Save(force: true);
			_ = log.SaveTimer.Change(SaveInterval, SaveInterval);
			return log;
		}
		catch
		{
			_ = ActiveLogs.TryRemove(KeyValuePair.Create(fullPath, new WeakReference<DnsDomainLog>(log)));
			log.SaveTimer.Dispose();
			throw;
		}
	}

	/// <summary>
	/// Counts a query and returns the exact key used by the cumulative count table.
	/// </summary>
	internal string Record(string domain)
	{
		string name = NormalizeDomain(domain);
		string countDomain = RootDomainsOnly ? GetRootDomain(name) : name;
		if (countDomain.Length == 0) return string.Empty;
		if (!Counts.ContainsKey(countDomain) && Counts.Count >= MaximumDomains)
		{
			if (Interlocked.Exchange(ref LimitReported, 1) == 0)
			{
				WriteLine($"DOMAIN LOG LIMIT REACHED file={FilePath} domains={MaximumDomains}; new domain names are no longer counted");
			}
			return countDomain;
		}
		_ = Counts.AddOrUpdate(countDomain, 1, static (_, count) => count + 1);
		_ = Interlocked.Exchange(ref HasUnsavedChanges, 1);
		return countDomain;
	}

	/// <summary>
	/// Appends the completed-query details to the same file that owns the cumulative counts.
	/// </summary>
	internal void RecordDetails(DateTimeOffset time, ushort type, string domain, string countDomain, IPAddress? client, TimeSpan duration)
	{
		IPAddress? address = client is { IsIPv4MappedToIPv6: true } ? client.MapToIPv4() : client;
		DnsDetailedEntry entry = new(
			time,
			DnsMessage.GetTypeName(type),
			NormalizeDomain(domain),
			countDomain,
			address?.ToString() ?? "unknown",
			duration.TotalMilliseconds,
			0);
		lock (StateLock)
		{
			while (Queries.Count >= RetentionLimit) _ = Queries.Dequeue();
			Queries.Enqueue(entry);
		}
		_ = Interlocked.Exchange(ref HasUnsavedChanges, 1);
	}

	internal static DnsDomainLogSnapshot ReadSnapshot(string filePath)
	{
		string fullPath = Path.GetFullPath(filePath);
		Lock fileLock = FileLocks.GetOrAdd(fullPath, static _ => new Lock());
		lock (fileLock)
		{
			return ReadSnapshotCore(fullPath);
		}
	}

	/// <summary>
	/// Changes the limit in memory for a running log, or rewrites the selected file when it is idle.
	/// </summary>
	internal static void SetMaximumEntries(string filePath, int maximumEntries)
	{
		ValidateMaximumEntries(maximumEntries);
		string fullPath = Path.GetFullPath(filePath);
		if (ActiveLogs.TryGetValue(fullPath, out WeakReference<DnsDomainLog>? reference) && reference.TryGetTarget(out DnsDomainLog? active))
		{
			active.SetMaximumEntries(maximumEntries);
			active.Save(force: true);
			return;
		}
		Lock fileLock = FileLocks.GetOrAdd(fullPath, static _ => new Lock());
		lock (fileLock)
		{
			DnsDomainLogSnapshot snapshot = ReadSnapshotCore(fullPath);
			List<DnsDetailedEntry> retained = KeepNewest(snapshot.Queries, maximumEntries);
			WriteSnapshot(fullPath, maximumEntries, snapshot.Counts, retained);
		}
	}

	private void SetMaximumEntries(int maximumEntries)
	{
		lock (StateLock)
		{
			RetentionLimit = maximumEntries;
			while (Queries.Count > RetentionLimit) _ = Queries.Dequeue();
		}
		_ = Interlocked.Exchange(ref HasUnsavedChanges, 1);
	}

	internal static string GetRootDomain(string name)
	{
		int lastDot = name.AsSpan().LastIndexOf('.');
		if (lastDot <= 0) return name;
		int secondLastDot = name.AsSpan(0, lastDot).LastIndexOf('.');
		if (secondLastDot < 0 || IPAddress.TryParse(name, out _)) return name;
		ReadOnlySpan<char> topLevelLabel = name.AsSpan(lastDot + 1);
		ReadOnlySpan<char> secondLevelLabel = name.AsSpan(secondLastDot + 1, lastDot - secondLastDot - 1);
		if (topLevelLabel.Length == 2 && CountrySecondLevelLabelsLookup.Contains(secondLevelLabel))
		{
			int thirdLastDot = name.AsSpan(0, secondLastDot).LastIndexOf('.');
			return thirdLastDot < 0 ? name : name[(thirdLastDot + 1)..];
		}
		return name[(secondLastDot + 1)..];
	}

	private static DnsDomainLogSnapshot ReadSnapshotCore(string filePath)
	{
		Dictionary<string, long> counts = new(StringComparer.OrdinalIgnoreCase);
		List<DnsDetailedEntry> queries = [];
		if (!File.Exists(filePath)) return new(DefaultMaximumEntries, queries, counts);
		try
		{
			using FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
			if (stream.Length == 0) return new(DefaultMaximumEntries, queries, counts);
			if (stream.Length > MaximumFileBytes) throw InvalidLog(filePath);
			using JsonDocument document = JsonDocument.Parse(stream);
			JsonElement root = document.RootElement;
			if (root.ValueKind != JsonValueKind.Object) throw InvalidLog(filePath);
			if (!root.TryGetProperty("version", out JsonElement versionElement) ||
				!versionElement.TryGetInt32(out int version) || version != FileFormatVersion ||
				!root.TryGetProperty("maximumEntries", out JsonElement maximumElement) ||
				!maximumElement.TryGetInt32(out int maximumEntries)) throw InvalidLog(filePath);
			if (maximumEntries is < MinimumEntries or > MaximumEntries) throw InvalidLog(filePath);
			if (!root.TryGetProperty("counts", out JsonElement countsElement)) throw InvalidLog(filePath);
			ReadCounts(countsElement, counts, filePath);
			if (!root.TryGetProperty("queries", out JsonElement queriesElement) || queriesElement.ValueKind != JsonValueKind.Array ||
				queriesElement.GetArrayLength() > MaximumEntries) throw InvalidLog(filePath);
			int firstRetainedIndex = Math.Max(0, queriesElement.GetArrayLength() - maximumEntries);
			int index = 0;
			queries = new(Math.Min(queriesElement.GetArrayLength(), maximumEntries));
			foreach (JsonElement element in queriesElement.EnumerateArray())
			{
				if (index++ < firstRetainedIndex) continue;
				double duration = element.GetProperty("durationMs").GetDouble();
				if (!double.IsFinite(duration) || duration < 0) throw InvalidLog(filePath);
				string countDomain = ReadText(element, "countDomain", 1024, filePath);
				_ = counts.TryGetValue(countDomain, out long count);
				queries.Add(new(
					element.GetProperty("time").GetDateTimeOffset(),
					ReadText(element, "type", 32, filePath),
					ReadText(element, "domain", 1024, filePath),
					countDomain,
					ReadText(element, "client", 128, filePath),
					duration,
					count));
			}
			return new(maximumEntries, queries, counts);
		}
		catch (Exception exception) when (exception is JsonException or InvalidDataException or KeyNotFoundException or FormatException ||
			exception is InvalidOperationException and not ObjectDisposedException)
		{
			// Replace invalid or incompatible contents instead of stopping the server or failing the history view.
			// The input is closed before this catch, and the caller holds the per-file lock.
			// Discard partially read records too: this is a fresh log, not a migration or a partial recovery.
			counts.Clear();
			queries.Clear();
			// Use the existing temporary-file replacement. Access and I/O failures must still reach the caller.
			WriteSnapshot(filePath, DefaultMaximumEntries, counts, queries);
			return new(DefaultMaximumEntries, queries, counts);
		}
	}

	private static void ReadCounts(JsonElement element, Dictionary<string, long> counts, string filePath)
	{
		if (element.ValueKind != JsonValueKind.Object || element.GetPropertyCount() > MaximumDomains) throw InvalidLog(filePath);
		foreach (JsonProperty property in element.EnumerateObject())
		{
			if (property.Name.Length == 0 || property.Name.Length > 1024 || property.Value.ValueKind != JsonValueKind.Number ||
				!property.Value.TryGetInt64(out long count) || count < 0) throw InvalidLog(filePath);
			counts[property.Name] = count;
		}
	}

	private static string ReadText(JsonElement element, string property, int maximumLength, string filePath)
	{
		string? value = element.GetProperty(property).GetString();
		return value is not null && value.Length <= maximumLength ? value : throw InvalidLog(filePath);
	}

	private static InvalidDataException InvalidLog(string filePath)
		=> new($"'{filePath}' is not a DNS domain log created by the Harden System Security app.");

	private static string NormalizeDomain(string domain)
		=> DnsMessage.ToLowerCaseName(domain.TrimEnd('.'));

	private void Save() => Save(force: false);

	private void Save(bool force)
	{
		lock (SaveLock)
		{
			if (Interlocked.Exchange(ref HasUnsavedChanges, 0) == 0 && !force) return;
			try
			{
				DnsDetailedEntry[] querySnapshot;
				int maximumEntries;
				lock (StateLock)
				{
					maximumEntries = RetentionLimit;
					querySnapshot = Queries.ToArray();
				}
				Dictionary<string, long> countSnapshot = new(Counts, StringComparer.OrdinalIgnoreCase);
				WriteSnapshot(FilePath, maximumEntries, countSnapshot, querySnapshot);
			}
			catch (Exception exception)
			{
				_ = Interlocked.Exchange(ref HasUnsavedChanges, 1);
				if (force) throw;
				WriteLine($"DOMAIN LOG SAVE FAILURE file={FilePath} error:{exception.Message}");
			}
		}
	}

	private static void WriteSnapshot(string filePath, int maximumEntries, IReadOnlyDictionary<string, long> counts, IReadOnlyCollection<DnsDetailedEntry> queries)
	{
		string temporaryPath = filePath + ".tmp";
		using (FileStream stream = new(temporaryPath, FileMode.Create, FileAccess.Write, FileShare.None))
		using (Utf8JsonWriter writer = new(stream))
		{
			writer.WriteStartObject();
			writer.WriteNumber("version", FileFormatVersion);
			writer.WriteNumber("maximumEntries", maximumEntries);
			writer.WritePropertyName("counts");
			writer.WriteStartObject();
			List<KeyValuePair<string, long>> orderedCounts = [.. counts];
			orderedCounts.Sort(static (left, right) =>
			{
				int byCount = right.Value.CompareTo(left.Value);
				return byCount != 0 ? byCount : StringComparer.OrdinalIgnoreCase.Compare(left.Key, right.Key);
			});
			foreach (KeyValuePair<string, long> count in orderedCounts) writer.WriteNumber(count.Key, count.Value);
			writer.WriteEndObject();
			writer.WritePropertyName("queries");
			writer.WriteStartArray();
			foreach (DnsDetailedEntry query in queries)
			{
				writer.WriteStartObject();
				writer.WriteString("time", query.Time);
				writer.WriteString("type", query.Type);
				writer.WriteString("domain", query.Domain);
				writer.WriteString("countDomain", query.CountDomain);
				writer.WriteString("client", query.Client);
				writer.WriteNumber("durationMs", query.DurationMs);
				writer.WriteEndObject();
			}
			writer.WriteEndArray();
			writer.WriteEndObject();
		}
		File.Move(temporaryPath, filePath, true);
	}

	private static List<DnsDetailedEntry> KeepNewest(List<DnsDetailedEntry> queries, int maximumEntries)
	{
		if (queries.Count <= maximumEntries) return queries;
		return queries.GetRange(queries.Count - maximumEntries, maximumEntries);
	}

	private static void ValidateMaximumEntries(int maximumEntries)
	{
		if (maximumEntries is < MinimumEntries or > MaximumEntries)
		{
			throw new ArgumentOutOfRangeException(nameof(maximumEntries), maximumEntries,
				"The query limit must be from 1 to 500,000.");
		}
	}

	public void Dispose()
	{
		if (Interlocked.Exchange(ref Disposed, 1) != 0) return;
		SaveTimer.Dispose();
		Save(force: false);
		if (ActiveLogs.TryGetValue(FilePath, out WeakReference<DnsDomainLog>? reference) &&
			reference.TryGetTarget(out DnsDomainLog? active) && ReferenceEquals(active, this))
		{
			_ = ActiveLogs.TryRemove(KeyValuePair.Create(FilePath, reference));
		}
		WriteLine($"DOMAIN LOG SAVED file={FilePath} domains={Counts.Count} queries={Queries.Count}");
	}
}
