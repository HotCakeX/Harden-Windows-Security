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

namespace HardenSystemSecurity.DNS;

/// <summary>
/// One completed DNS query displayed by the detailed query history page.
/// Count is read from the same file's cumulative domain-count table.
/// </summary>
internal sealed partial record DnsDetailedEntry(
	DateTimeOffset Time,
	string Type,
	string Domain,
	string CountDomain,
	string Client,
	double DurationMs,
	long Count)
{
	internal string LocalTime => Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.CurrentCulture);
	internal string Duration => DurationMs < 1
		? (DurationMs * 1000).ToString("0.##", CultureInfo.CurrentCulture) + " us"
		: DurationMs.ToString("0.##", CultureInfo.CurrentCulture) + " ms";
	internal string CountText => Count.ToString("N0", CultureInfo.CurrentCulture);
}

/// <summary>
/// The complete in-memory view of one unified domain log file.
/// </summary>
internal sealed record DnsDomainLogSnapshot(
	int MaximumEntries,
	List<DnsDetailedEntry> Queries,
	Dictionary<string, long> Counts);
