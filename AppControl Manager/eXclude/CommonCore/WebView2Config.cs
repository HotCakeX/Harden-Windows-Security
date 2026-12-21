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

using System.IO;
using System.Threading.Tasks;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Web.WebView2.Core;

namespace CommonCore;

internal static class WebView2Config
{
#if APP_CONTROL_MANAGER
	private const string AppDirectory = "AppControlManager";
#elif HARDEN_SYSTEM_SECURITY
	private const string AppDirectory = "HardenSystemSecurity";
#endif

	/// <summary>
	/// Administrator Protection can run the app and browser under different accounts. Keep the browser data
	/// outside either account's profile, with a separate user data folder for each app.
	/// https://github.com/MicrosoftEdge/WebView2Feedback/issues/5432
	/// </summary>
	private static readonly string WebView2Dir = Path.Join(
		Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppDirectory, "WebView2");

	/// <summary>
	/// Instances on the same desktop share the user data folder and can share the browser process. Closing one instance
	/// must not terminate the browser or remove its data while another instance is still using it.
	/// https://learn.microsoft.com/microsoft-edge/webview2/concepts/user-data-folder#sharing-user-data-folders
	/// </summary>
	private static readonly Lazy<CoreWebView2Environment> CoreWebView2Instance = new(static () =>
	{
		_ = Directory.CreateDirectory(WebView2Dir);

		return CoreWebView2Environment.CreateWithOptionsAsync(
			browserExecutableFolder: null,
			userDataFolder: WebView2Dir,
			options: new CoreWebView2EnvironmentOptions()).GetAwaiter().GetResult();
	});

	/// <summary>
	/// https://learn.microsoft.com/microsoft-edge/webview2/concepts/multi-profile-support
	/// https://learn.microsoft.com/microsoft-edge/webview2/reference/winrt/microsoft_web_webview2_core/corewebview2environmentoptions
	/// https://learn.microsoft.com/microsoft-edge/webview2/reference/winrt/microsoft_web_webview2_core/corewebview2controlleroptions
	/// Callers that need to attach event handlers before the first navigation pass null and navigate themselves.
	/// </summary>
	internal static async Task ConfigureWebView2(WebView2 webView, Uri? initialSource)
	{
		try
		{
			CoreWebView2ControllerOptions options = CoreWebView2Instance.Value.CreateCoreWebView2ControllerOptions();
			options.IsInPrivateModeEnabled = true;
			options.DefaultBackgroundColor = Windows.UI.Color.FromArgb(0, 0, 0, 0);
			options.ProfileName = "CORE";

			await webView.EnsureCoreWebView2Async(CoreWebView2Instance.Value, options);

			if (initialSource is not null)
			{
				webView.Source = initialSource;
			}
		}
		catch (Exception ex)
		{
			Logger.Write(ex);
		}
	}

	/// <summary>
	/// Older builds of the app named each instance's folder with a GUID. Leave the shared profile alone
	/// and try any folders still in use again on a later launch.
	/// TEMPORARY, should be removed after some time. Implemented on 12/21/2026
	/// </summary>
	internal static void RemoveLegacyProfiles()
	{
		try
		{
			if (!Path.IsPathFullyQualified(WebView2Dir))
			{
				return;
			}

			DirectoryInfo root = new(WebView2Dir);
			if (!root.Exists || root.LinkTarget is not null || root.Parent?.LinkTarget is not null)
			{
				return;
			}

			foreach (DirectoryInfo folder in root.EnumerateDirectories())
			{
				if (Guid.TryParse(folder.Name, out _) && (folder.Attributes & FileAttributes.ReparsePoint) == 0)
				{
					try
					{
						folder.Delete(recursive: true);
					}
					catch { }
				}
			}
		}
		catch { }
	}
}
