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
using System.Runtime.InteropServices;
using AppControlManager.SiPolicy;

namespace AppControlManager.Others;

/// <summary>
/// Holds the FilePath rules of an App Control policy and matches file paths against them the same way App Control engine in Windows does.
/// https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create#using-wildcards-in-app-control-filepath-rules
/// Supports the documented wildcard behaviors:
/// - "*" at the end of a path, e.g. "C:\Windows\*", matches all files in that path and its subdirectories recursively.
/// - "*" at the beginning of a path, e.g. "*\bar.exe", matches the specified file name in any location.
/// - "*" and "?" in the middle of a path, e.g. "C:\*\CCMCACHE\*\7z????-x64.exe", match all files that fit the pattern.
/// "*" matches zero or more characters, including path separators, and "?" matches exactly one character.
/// </summary>
/// <param name="exactPaths">FilePath rules without any wildcards.</param>
/// <param name="wildcardPatterns">FilePath rules that contain at least one wildcard.</param>
internal sealed class FilePathRules(HashSet<string> exactPaths, List<string> wildcardPatterns)
{
	/// <summary>
	/// The total number of FilePath rules.
	/// </summary>
	internal int Count => exactPaths.Count + wildcardPatterns.Count;

	/// <summary>
	/// Determines whether the specified full file path matches any of the FilePath rules.
	/// Read-only and safe to be called concurrently from multiple threads.
	/// </summary>
	/// <param name="fullPath">The full path of the file.</param>
	internal bool IsMatch(string fullPath)
	{
		if (exactPaths.Contains(fullPath))
			return true;

		foreach (string pattern in CollectionsMarshal.AsSpan(wildcardPatterns))
		{
			if (WildcardMatch(fullPath, pattern))
				return true;
		}

		return false;
	}

	/// <summary>
	/// Case-insensitive wildcard matching where "*" matches zero or more characters and "?" matches exactly one character.
	/// Uses the greedy algorithm with single-point backtracking, which needs no allocations.
	/// </summary>
	private static bool WildcardMatch(ReadOnlySpan<char> text, ReadOnlySpan<char> pattern)
	{
		int t = 0;
		int p = 0;

		// Position of the last "*" seen in the pattern, -1 if none
		int starP = -1;

		// Position in the text where the last "*" started matching
		int starT = 0;

		while (t < text.Length)
		{
			if (p < pattern.Length && pattern[p] == '*')
			{
				// Record the "*" and initially let it match zero characters
				starP = p++;
				starT = t;
			}
			else if (p < pattern.Length && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t])))
			{
				t++;
				p++;
			}
			else if (starP != -1)
			{
				// Backtrack: let the last "*" consume one more character
				p = starP + 1;
				t = ++starT;
			}
			else
			{
				return false;
			}
		}

		// Any remaining pattern characters must all be "*"
		while (p < pattern.Length && pattern[p] == '*')
		{
			p++;
		}

		return p == pattern.Length;
	}
}

internal static class XmlFilePathExtractor
{
	/// <summary>
	/// Extracts all the file paths from the Allow and Deny rules in an App Control policy.
	/// The supported macros (%OSDRIVE%, %WINDIR% and %SYSTEM32%) are expanded.
	/// </summary>
	internal static (FilePathRules Allowed, FilePathRules Denied) GetFilePaths(SiPolicy.SiPolicy policyObj)
	{
		HashSet<string> allowedExact = new(StringComparer.OrdinalIgnoreCase);
		List<string> allowedWildcards = [];
		HashSet<string> deniedExact = new(StringComparer.OrdinalIgnoreCase);
		List<string> deniedWildcards = [];

		// Loop through the FileRules collection.
		if (policyObj.FileRules is not null)
		{
			// Values used to expand the macros supported by App Control in FilePath rules
			string windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
			string system32Directory = Environment.GetFolderPath(Environment.SpecialFolder.System);
			string osDrive = (Path.GetPathRoot(windowsDirectory) ?? string.Empty).TrimEnd(Path.DirectorySeparatorChar);

			foreach (object item in CollectionsMarshal.AsSpan(policyObj.FileRules))
			{
				if (item is Allow allowItem && !string.IsNullOrEmpty(allowItem.FilePath))
				{
					AddRule(allowItem.FilePath, allowedExact, allowedWildcards);
				}
				else if (item is Deny denyItem && !string.IsNullOrEmpty(denyItem.FilePath))
				{
					AddRule(denyItem.FilePath, deniedExact, deniedWildcards);
				}
			}

			// Expands the macros and puts the rule in the correct collection based on whether it has wildcards or not
			void AddRule(string filePath, HashSet<string> exact, List<string> wildcards)
			{
				string path = filePath
					.Replace("%OSDRIVE%", osDrive, StringComparison.OrdinalIgnoreCase)
					.Replace("%WINDIR%", windowsDirectory, StringComparison.OrdinalIgnoreCase)
					.Replace("%SYSTEM32%", system32Directory, StringComparison.OrdinalIgnoreCase);

				if (path.AsSpan().IndexOfAny('*', '?') >= 0)
					wildcards.Add(path);
				else
					_ = exact.Add(path);
			}
		}

		return (new(allowedExact, allowedWildcards), new(deniedExact, deniedWildcards));
	}
}
