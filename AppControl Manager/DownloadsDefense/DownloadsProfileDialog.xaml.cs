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
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Tasks;
using AppControlManager.CustomUIElements;
using AppControlManager.Others;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Win32.SafeHandles;
using WinRT;

namespace AppControlManager.DownloadsDefense;

internal sealed partial class DownloadsProfileDialog : ContentDialogV2
{
	private readonly UniqueStringObservableCollection folders = [];

	internal DownloadsProfileDialog()
	{
		InitializeComponent();
		folders.CollectionChanged += (_, _) =>
		{
			IsPrimaryButtonEnabled = folders.Count > 0;
			Summary.Text = $"Folders in policy: {folders.Count}";
		};
	}

	internal static async Task<List<string>> PickAsync(FrameworkElement source, bool audit, bool deploy)
	{
		bool elevated = Atlas.IsElevated;
		(string? current, string? desktop) = await Task.Run(() =>
			(GetDownloads(IntPtr.Zero), elevated ? GetDesktopDownloads() : null));
		if (!source.IsLoaded || source.XamlRoot is not XamlRoot root)
			return [];

		using DownloadsProfileDialog dialog = new() { XamlRoot = root };
		dialog.PrimaryButtonText = deploy ? "Create and deploy" : "Create policy";
		dialog.Explanation.Text = audit
			? "Audit execution in every listed folder and its subfolders for everyone on this device."
			: "Block execution in every listed folder and its subfolders for everyone on this device.";
		dialog.AddFolder(current);
		dialog.AddFolder(desktop);

		return await dialog.ShowAsync() == ContentDialogResult.Primary ? [.. dialog.folders] : [];
	}

	private void AddFolders(ContentDialog sender, ContentDialogButtonClickEventArgs args)
	{
		args.Cancel = true;
		try
		{
			foreach (string folder in FileDialogHelper.ShowMultipleDirectoryPickerDialog())
				AddFolder(folder);
		}
		catch (Exception ex)
		{
			Summary.Text = ex.Message;
		}
	}

	private void AddFolder(string? path)
	{
		if (string.IsNullOrWhiteSpace(path))
			return;

		// WildCardFolderPath appends its own trailing backslash and wildcard.
		string target = path.TrimEnd('\\');
		if (target.Length <= 3 || !char.IsAsciiLetter(target[0]) || target[1] != ':' || target[2] != '\\' ||
			target.AsSpan(2).ContainsAny(":/*?%"))
		{
			Summary.Text = "Choose a local folder below the drive root, without wildcards or variables.";
			return;
		}

		folders.Add(target);
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private void RemoveFolder(object sender, RoutedEventArgs e)
	{
		if (sender is Button { Tag: string folder })
			_ = folders.Remove(folder);
	}

	private static string? GetDownloads(nint token)
	{
		Guid downloads = new("374DE290-123F-4565-9164-39C4925E467B");
		int result = NativeMethods.SHGetKnownFolderPath(ref downloads, 0, token, out nint path);
		try
		{
			return result == 0 ? Marshal.PtrToStringUni(path) : null;
		}
		finally
		{
			// The Shell can allocate the buffer even when the lookup fails.
			Marshal.FreeCoTaskMem(path);
		}
	}

	/// <summary>
	/// In case Administrator Protection is in use so here we can get the unelevated user's downloads folder and display it in the list.
	/// https://github.com/HotCakeX/Harden-Windows-Security/issues/1270
	/// </summary>
	private static string? GetDesktopDownloads()
	{
		// The desktop shell belongs to this session's user, who may not be the administrator running ACM.
		nint shell = NativeMethods.GetShellWindow();
		if (shell == 0 || NativeMethods.GetWindowThreadProcessId(shell, out uint pid) == 0)
			return null;

		const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
		const TokenAccessLevels access = TokenAccessLevels.Query | TokenAccessLevels.Duplicate;
		using SafeProcessHandle process = new(NativeMethods.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid), true);
		if (process.IsInvalid || !NativeMethods.OpenProcessToken(process.DangerousGetHandle(), (uint)access, out nint source))
			return null;

		using SafeAccessTokenHandle original = new(source);
		unsafe
		{
			// A shell running elevated is not an unelevated fallback.
			const int TokenElevation = 20;
			uint* elevated = stackalloc uint[1];
			if (!NativeMethods.GetTokenInformation(source, TokenElevation, elevated, sizeof(uint), out _) || *elevated != 0)
				return null;
		}

		const int SecurityImpersonation = 2, TokenImpersonation = 2;
		if (!NativeMethods.DuplicateTokenEx(source, (uint)(access | TokenAccessLevels.Impersonate), 0,
			SecurityImpersonation, TokenImpersonation, out nint token))
			return null;

		using SafeAccessTokenHandle duplicate = new(token);
		return GetDownloads(token);
	}
}
