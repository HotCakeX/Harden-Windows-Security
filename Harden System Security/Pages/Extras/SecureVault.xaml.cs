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
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using AppControlManager.CustomUIElements;
using CommonCore.IncrementalCollection;
using HardenSystemSecurity.ViewModels;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics.Capture;
using Windows.Graphics.Imaging;
using Windows.Storage;
using Windows.Storage.Streams;
using Windows.System;
using Windows.UI;
using Windows.UI.Core;
using WinRT;
using static HardenSystemSecurity.ViewModels.SecureVaultCryptography;
using static HardenSystemSecurity.ViewModels.SecureVaultDialogs;
using static HardenSystemSecurity.ViewModels.SecureVaultPasswordPolicy;

namespace HardenSystemSecurity.Pages.Extras;

/// <summary>
/// IMPORTANT: Any changes to the constants, logics or code must 100% guarantee backward compatibility with older vault formats
/// so that JSON secure vault files created by an older version of the app can still be decrypted and used by the new version of the app.
/// </summary>
internal sealed partial class SecureVault : Page, CommonCore.UI.IPageHeaderProvider, INPCImplant, IPasskeyStoreHost
{
	#region INPCImplant Implementation
	public event PropertyChangedEventHandler? PropertyChanged;
	public void RaisePropertyChanged(string? propertyName) => PropertyChanged?.Invoke(this, new(propertyName));
	#endregion

	internal SecureVault()
	{
		InitializeComponent();
		refreshTimer = DispatcherQueue.CreateTimer();
		refreshTimer.Interval = TimeSpan.FromMilliseconds(RefreshIntervalMilliseconds);
		refreshTimer.Tick += RefreshTimer_Tick;
		passkeyManagementDialog = new(this, GetStyleOrNull("SubtitleTextBlockStyle"));
	}

	string CommonCore.UI.IPageHeaderProvider.HeaderTitle => Atlas.GetStr("SecureVaultNavigationViewItem/ToolTipService/ToolTip");
	Uri? CommonCore.UI.IPageHeaderProvider.HeaderGuideUri => new("https://github.com/HotCakeX/Harden-Windows-Security/wiki/Secure-Vault");

	private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	private const string VaultPurpose = "HardenSystemSecurity.TOTP.Vault";
	private const string VaultEncryptionAlgorithm = "AES-256-GCM";
	private const string VaultKdfAlgorithm = "PBKDF2-HMAC-SHA3-512";
	private const string VaultRecordAssociatedDataDomain = "HardenWindowsSecurity.TOTP.Vault.Record.AAD.SHA3-512";
	private const string VaultKeyWrapAssociatedDataDomain = "HardenWindowsSecurity.TOTP.Vault.KeyWrap.AAD.SHA3-512";
	private const string VaultRecordEncryptionKeyDomain = "HardenWindowsSecurity.TOTP.Vault.RecordKey.HKDF-SHA3-512";
	private const string VaultPasswordUnlockFailureMessage = "The vault password is incorrect, or the vault file was modified or corrupted.";
	private const string VaultPasskeyWrappingKeyDomain = "HardenWindowsSecurity.TOTP.Vault.PasskeyWrapKey.HKDF-SHA3-512";
	private const string VaultPasskeyKeyWrapAssociatedDataDomain = "HardenWindowsSecurity.TOTP.Vault.PasskeyKeyWrap.AAD.SHA3-512";
	private const string VaultPasskeyMetadataKeyDomain = "HardenWindowsSecurity.TOTP.Vault.PasskeyMetadataKey.HKDF-SHA3-512";
	private const string VaultPasskeyMetadataAssociatedDataDomain = "HardenWindowsSecurity.TOTP.Vault.PasskeyMetadata.AAD.SHA3-512";
	private const string VaultPasskeyPrfSaltDomain = "HardenWindowsSecurity.TOTP.Vault.PasskeyPrfSalt.SHA3-256";

	// The relying party ID lives under the reserved .invalid top-level domain (RFC 6761). No website can ever own it,
	// so no browser will request these passkeys or their PRF output for a phishing site. Changing it orphans every registered passkey.
	private const string VaultPasskeyRelyingPartyId = "harden-system-security.invalid";
	private const string VaultPasskeyRelyingPartyName = "Harden System Security";
	private const string VaultPasskeyUnlockFailureMessage = "This passkey could not unlock the vault. Its vault entry may have been modified, or the vault file is damaged. Unlock the vault with its password instead.";
	private const int VaultVersion = 1;
	private const int MaxVaultPasskeys = 5;
	private const int RefreshIntervalMilliseconds = 1000;
	internal const string TotpQrImagePickerFilter = "Image files|*.bmp;*.gif;*.heif;*.heic;*.ico;*.jpeg;*.jpg;*.png;*.svg;*.tif;*.tiff;*.webp";
	private const uint AutoLockIdleTimeoutMilliseconds = 60_000U;
	private const int VaultIdSizeInBytes = 32;
	private const int MaxStackAllocatedSecretNormalizationChars = 256;
	private const double LockedContentOpacityValue = 0.10D;
	private const double VaultLocationFlyoutWidth = 600D;
	private const double VaultLocationTextBoxWidth = 500D;
	private readonly Microsoft.UI.Dispatching.DispatcherQueueTimer refreshTimer;
	// Stores the vault data key protected in-place with CryptProtectMemory and only accessible to the current process while the vault remains unlocked.
	// The key is only unprotected for the shortest possible duration immediately around cryptographic operations that require it.
	private byte[]? currentVaultDataKey;

	// ID of the vault whose data key is loaded, so passkey changes are never written into a different vault file.
	private string? currentVaultId;

	// The passkey management dialog of the vault. Its implementation is shared with the Silos section.
	private readonly PasskeyManagementDialog passkeyManagementDialog;

	// The Windows Security passkey prompt that belongs to the vault. The Silos section has its own.
	private readonly PasskeyCeremonyTracker passkeyCeremony = new();

	private int vaultPasskeyCount;
	internal readonly InfoBarSettings MainInfoBar = new();
	internal readonly InfoBarSettings LockedInfoBar = new();

	// Backing list of the tokens
	internal readonly List<TotpTokenItem> Tokens = [];

	// Collection bound to the ListView's ItemsSource.
	internal readonly RangedObservableCollection<TotpTokenItem> FilteredTokens = [];

	/// <summary>
	/// Refreshes the page UI each time the page is loaded into the visual tree.
	/// One-time page instance setup is performed in the constructor to avoid stacking subscriptions.
	/// </summary>
	private void Loaded_Handler()
	{
		RaiseVaultStateProperties();
		WriteLockedStateGuidance();

		// Receive Snipping Tool capture responses while this page is loaded.
		App.SnippingToolResponseHandler = HandleSnippingToolResponse;

		_ = DispatcherQueue.TryEnqueue(FocusPrimaryVaultInput);
	}

	private bool IsQrImageScanInProgress
	{
		get; set
		{
			if (this.SP(ref field, value))
			{
				RaisePropertyChanged(nameof(IsAddButtonEnabled));
				RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
				RaisePropertyChanged(nameof(IsQrImageScanEnabled));
				RaisePropertyChanged(nameof(IsManualTotpEntryToggleEnabled));
			}
		}
	}
	private bool HasPasteInputText
	{
		get; set
		{
			if (this.SP(ref field, value))
			{
				RaisePropertyChanged(nameof(IsAddButtonEnabled));
				RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
			}
		}
	}

	private bool IsManualTotpEntryMode
	{
		get; set
		{
			if (this.SP(ref field, value))
			{
				if (value)
				{
					_ = (PasteInputTextBox?.Text = string.Empty);
				}
				else
				{
					ClearManualTotpEntryInputs();
				}
				RaisePropertyChanged(nameof(IsAddButtonEnabled));
				RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
			}
		}
	}

	private bool HasManualSecretInput
	{
		get; set
		{
			if (this.SP(ref field, value))
				RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
		}
	}

	private string ManualWebsiteText
	{
		get; set
		{
			if (this.SP(ref field, value))
				RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
		}
	} = string.Empty;

	private string ManualAccountText { get; set => this.SP(ref field, value); } = string.Empty;

	private string ManualIssuerText { get; set => this.SP(ref field, value); } = string.Empty;

	private string SearchText
	{
		get; set
		{
			if (this.SP(ref field, value))
				RefreshFilteredTokens();
		}
	} = string.Empty;

	private bool IsAutoLockAfterOneMinuteEnabled { get; set => this.SP(ref field, value); } = true;

	private double PasswordStrengthMaximum => PasswordStrengthMaximumScore;
	private Brush NewVaultPasswordStrengthBrush { get; set => this.SP(ref field, value); } = new SolidColorBrush(PasswordStrengthNeutralColor);
	private double NewVaultPasswordStrengthValue { get; set => this.SP(ref field, value); }
	private string NewVaultPasswordStrengthText { get; set => this.SP(ref field, value); } = GetDefaultPasswordStrengthText();

	private bool IsVaultUnlocked { get; set => this.SP(ref field, value); }

	private bool IsPasskeyOperationInProgress
	{
		get; set
		{
			if (this.SP(ref field, value))
			{
				RaisePropertyChanged(nameof(IsPasskeyUnlockButtonEnabled));
				passkeyManagementDialog.UpdateInteractivity();
			}
		}
	}

	// Guarded because resolving the vault folder throws when its location is unavailable (e.g., a disconnected drive), and this property is used by XAML bindings.
	// WriteLockedStateGuidance reports the problem in the InfoBar.
	private bool HasVaultFile
	{
		get
		{
			try
			{
				return File.Exists(TokenStorageFilePath);
			}
			catch (Exception)
			{
				return false;
			}
		}
	}
	private bool IsChangeVaultPasswordButtonEnabled => IsVaultUnlocked && currentVaultDataKey is not null;
	private bool IsManagePasskeysButtonEnabled => IsVaultUnlocked && currentVaultDataKey is not null && currentVaultId is not null;
	private bool IsPasskeyUnlockButtonEnabled => !IsVaultUnlocked && !IsPasskeyOperationInProgress;
	private Visibility UnlockWithPasskeyButtonVisibility => vaultPasskeyCount > 0 ? Visibility.Visible : Visibility.Collapsed;
	private bool IsAddButtonEnabled => IsVaultUnlocked && !IsQrImageScanInProgress && !IsManualTotpEntryMode && HasPasteInputText;
	private bool IsCurrentTotpInputAddEnabled => !IsQrImageScanInProgress && (IsManualTotpEntryMode
		? IsVaultUnlocked && HasManualSecretInput && !string.IsNullOrWhiteSpace(ManualWebsiteText)
		: IsAddButtonEnabled);
	private bool IsQrImageScanEnabled => IsVaultUnlocked && !IsQrImageScanInProgress;
	private bool IsManualTotpEntryToggleEnabled => !IsQrImageScanInProgress;
	private Visibility TokenListVisibility => IsVaultUnlocked ? Visibility.Visible : Visibility.Collapsed;
	private bool VaultLockedOverlayHitTestVisible => !IsVaultUnlocked;
	private bool VaultContentIsHitTestVisible => IsVaultUnlocked;
	private Visibility CreateVaultSectionVisibility => HasVaultFile ? Visibility.Collapsed : Visibility.Visible;
	private Visibility UnlockVaultSectionVisibility => HasVaultFile ? Visibility.Visible : Visibility.Collapsed;
	private Visibility DeleteVaultMenuItemVisibility => HasVaultFile ? Visibility.Visible : Visibility.Collapsed;
	private string LockedStateCardTitle => HasVaultFile ? "Unlock existing vault" : "Create or import a vault";
	private Thickness LockedBackgroundContentPadding => IsVaultUnlocked ? new(0D) : new(18D);
	private const string TokenStorageFolderName = "TOTPTokens";
	private static string DefaultTokenStorageFolder => Path.Join(Microsoft.Windows.Storage.ApplicationData.GetDefault().LocalCachePath, TokenStorageFolderName);
	private static string TokenStorageFolder => Directory.CreateDirectory(GetConfiguredTokenStorageFolder()).FullName;
	private static string TokenStorageFilePath => Path.Join(TokenStorageFolder, "tokens.json");

	private static string GetConfiguredTokenStorageFolder()
	{
		string customVaultDirectory = Atlas.Settings.CustomTotpVaultDirectory;
		return !string.IsNullOrWhiteSpace(customVaultDirectory) && Path.IsPathRooted(customVaultDirectory)
			? customVaultDirectory
			: DefaultTokenStorageFolder;
	}

	[DynamicWindowsRuntimeCast(typeof(Style))]
	private Style? GetStyleOrNull(string key) => Resources.TryGetValue(key, out object styleResource) && styleResource is Style typedStyle ? typedStyle : null;

	private static bool TryHandlePlainEnterKey(KeyRoutedEventArgs args, Action action)
	{
		if (args.Key != VirtualKey.Enter || (InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift) & CoreVirtualKeyStates.Down) == CoreVirtualKeyStates.Down)
			return false;

		args.Handled = true;
		action();
		return true;
	}

	private void Unloaded_Handler()
	{
		// Stop routing Snipping Tool responses to this page after it leaves the visual tree.
		App.SnippingToolResponseHandler = null;
		// Tear down sensitive state deterministically when the page leaves the visual tree.
		ApplyLockedState();
		ClearPasswordInputs();
	}

	private void RefreshTimer_Tick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
	{
		// Check before refreshing codes. RefreshAllTokens does nothing once the vault is locked.
		EvaluateAutoLockAfterInactivity();
		RefreshAllTokens();
	}

	private void EvaluateAutoLockAfterInactivity()
	{
		if (!IsVaultUnlocked || !IsAutoLockAfterOneMinuteEnabled)
			return;

		// Using a passkey on a phone or security key produces no input on this PC, so a passkey prompt counts as activity.
		if (IsWithinPasskeyActivityWindow())
			return;

		bool idleTimeAvailable = NativeMethods.TryGetSessionIdleMilliseconds(out uint idleMilliseconds);
		if (idleTimeAvailable && idleMilliseconds < AutoLockIdleTimeoutMilliseconds)
			return;

		// If Windows cannot report an input time, lock rather than silently disabling auto-lock.
		ApplyLockedState();
		ClearPasswordInputs();
		WriteLockedStateGuidance();
		if (idleTimeAvailable)
			LockedInfoBar.WriteInfo("Vault was automatically locked after 1 minute of inactivity.");
		else
			LockedInfoBar.WriteWarning("Vault locked because Windows could not report the last input time for this session.");
	}

	// If vault is unlocked, focus on the search box to make it easy for user to start typing for token name immediately.
	private void FocusPrimaryVaultInput() => _ = IsVaultUnlocked
		? TokenSearchBox.Focus(FocusState.Programmatic)
		: HasVaultFile ? UnlockVaultPasswordBox.Focus(FocusState.Programmatic) : NewVaultPasswordBox.Focus(FocusState.Programmatic);

	private void LockVault()
	{
		if (!IsVaultUnlocked) return;
		ApplyLockedState();
		ClearPasswordInputs();
		WriteLockedStateGuidance();
		MainInfoBar.WriteSuccess("Vault is locked.");
		FocusPrimaryVaultInput(); // Set the focus to the right element
	}

	private void LockVaultKeyboardAccelerator_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
	{
		// Ctrl+L belongs to the Tokens section, so it does nothing while the Silos section is displayed.
		if (!IsTokensSectionSelected)
			return;

		args.Handled = true;
		LockVault();
	}

	private void UnlockWithPassword()
	{
		if (!HasVaultFile)
		{
			CreateNewVault();
			return;
		}
		ReadOnlySpan<char> password = UnlockVaultPasswordBox.Password.AsSpan();
		if (password.IsEmpty)
		{
			LockedInfoBar.WriteWarning("Enter the vault password first.");
			return;
		}

		// The password wins over a passkey prompt that is still waiting for the user.
		CancelActivePasskeyOperation();

		byte[] passwordBytes = EncodePasswordToPinnedUtf8(password);
		try
		{
			UnlockVaultWithPassword(passwordBytes);
			ClearPasswordInputs();
			FocusPrimaryVaultInput();
		}
		catch (CryptographicException)
		{
			ApplyLockedState();
			LockedInfoBar.WriteWarning(VaultPasswordUnlockFailureMessage);
		}
		catch (InvalidOperationException ex) when (string.Equals(ex.Message, VaultPasswordUnlockFailureMessage, StringComparison.OrdinalIgnoreCase))
		{
			ApplyLockedState();
			LockedInfoBar.WriteWarning(VaultPasswordUnlockFailureMessage);
		}
		catch (Exception ex)
		{
			ApplyLockedState();
			LockedInfoBar.WriteError(ex);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordBytes);
		}
	}

	private void CreateNewVault()
	{
		ReadOnlySpan<char> password = NewVaultPasswordBox.Password.AsSpan();
		ReadOnlySpan<char> confirmationPassword = ConfirmNewVaultPasswordBox.Password.AsSpan();
		if (!TryValidatePasswordPair(password, confirmationPassword, message => LockedInfoBar.WriteWarning(message)))
			return;
		byte[] passwordBytes = EncodePasswordToPinnedUtf8(password);
		try
		{
			UnlockVaultWithPassword(passwordBytes);
			ClearPasswordInputs();
			MainInfoBar.WriteSuccess("Created a new encrypted portable vault. It is now unlocked and ready for tokens.");
		}
		catch (Exception ex)
		{
			ApplyLockedState();
			LockedInfoBar.WriteError(ex);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordBytes);
		}
	}

	private void NewVaultPasswordBox_PasswordChanged() => UpdateNewVaultPasswordStrengthState(NewVaultPasswordBox.Password.AsSpan());

	private void NewVaultPasswordBox_KeyDown(object sender, KeyRoutedEventArgs args) => TryHandleEnterKey(args, CreateNewVault);

	private void UnlockVaultPasswordBox_KeyDown(object sender, KeyRoutedEventArgs args) => TryHandleEnterKey(args, UnlockWithPassword);

	// Intercept Enter before TextBox handles it as a newline. Shift+Enter keeps the normal multiline behavior.
	private void PasteInputTextBox_PreviewKeyDown(object sender, KeyRoutedEventArgs args) => _ = TryHandlePlainEnterKey(args, AddPastedTotpEntries);
	private void PasteInputTextBox_TextChanged() => HasPasteInputText = !string.IsNullOrWhiteSpace(PasteInputTextBox.Text);
	private void ManualSecretTextBox_TextChanged() => HasManualSecretInput = !string.IsNullOrWhiteSpace(ManualSecretTextBox.Text);

	private async void OpenWindowsDateAndTimeSettings()
	{
		try
		{
			bool result = await Launcher.LaunchUriAsync(new Uri("ms-settings:dateandtime"));
			if (!result)
				MainInfoBar.WriteWarning("Could not open Windows Date & time settings.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private async void ShowVaultLocationDialog_UI()
	{
		try
		{
			await ShowVaultLocationDialog();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private async Task ShowVaultLocationDialog()
	{
		using ContentDialogV2 vaultLocationDialog = new()
		{
			Content = CreateVaultLocationDialogContent(),
			CloseButtonText = "Close",
			DefaultButton = ContentDialogButton.Close
		};
		_ = await vaultLocationDialog.ShowAsync();
	}

	private Grid CreateVaultLocationDialogContent()
	{
		Grid root = new()
		{
			Width = VaultLocationFlyoutWidth,
			Padding = new Thickness(0D, 4D, 0D, 0D),
			RowSpacing = 12D
		};
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
		TextBlock titleBlock = new()
		{
			Text = "Vault location",
			TextWrapping = TextWrapping.WrapWholeWords,
			Style = GetStyleOrNull("SubtitleTextBlockStyle")
		};
		Grid.SetRow(titleBlock, 0);
		root.Children.Add(titleBlock);
		TextBlock descriptionBlock = new()
		{
			Text = "The encrypted vault file is stored in this folder. Changing the location moves only that JSON file and saves the new path in app settings.",
			TextWrapping = TextWrapping.WrapWholeWords
		};
		Grid.SetRow(descriptionBlock, 1);
		root.Children.Add(descriptionBlock);
		StackPanel pathsPanel = new()
		{
			Spacing = 8D,
			HorizontalAlignment = HorizontalAlignment.Center
		};
		TextBox currentLocationTextBox = new()
		{
			Header = "Current vault location",
			IsReadOnly = true,
			Width = VaultLocationTextBoxWidth,
			// Uses the configured path without creating the folder so the dialog still opens when the location is unavailable.
			Text = GetConfiguredTokenStorageFolder()
		};
		TextBox defaultLocationTextBox = new()
		{
			Header = "Default vault location",
			IsReadOnly = true,
			Width = VaultLocationTextBoxWidth,
			Text = DefaultTokenStorageFolder
		};
		pathsPanel.Children.Add(currentLocationTextBox);
		pathsPanel.Children.Add(defaultLocationTextBox);
		Grid.SetRow(pathsPanel, 2);
		root.Children.Add(pathsPanel);
		StackPanel actionsPanel = new()
		{
			Orientation = Orientation.Horizontal,
			HorizontalAlignment = HorizontalAlignment.Center,
			Spacing = 8D
		};
		Button openButton = new() { Content = "Open" };
		Button changeButton = new() { Content = "Change..." };
		Button resetButton = new() { Content = "Reset to default" };
		openButton.Click += async (sender, args) => await OpenCurrentVaultLocationAsync();
		changeButton.Click += async (sender, args) => await ChangeVaultLocation();
		resetButton.Click += async (sender, args) => await ResetVaultLocationToDefault();
		actionsPanel.Children.Add(openButton);
		actionsPanel.Children.Add(changeButton);
		actionsPanel.Children.Add(resetButton);
		Grid.SetRow(actionsPanel, 3);
		root.Children.Add(actionsPanel);
		return root;
	}

	private async Task OpenCurrentVaultLocationAsync()
	{
		try
		{
			bool result = await Launcher.LaunchFolderPathAsync(TokenStorageFolder);
			if (!result)
				MainInfoBar.WriteWarning("Could not open the current vault location.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private async Task ChangeVaultLocation()
	{
		try
		{
			string? selectedFolder = FileDialogHelper.ShowDirectoryPickerDialog();
			if (selectedFolder is null)
				return;
			MoveVaultJsonFileToDirectory(selectedFolder);
			await ShowVaultLocationDialog();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private async Task ResetVaultLocationToDefault()
	{
		try
		{
			MoveVaultJsonFileToDirectory(DefaultTokenStorageFolder);
			await ShowVaultLocationDialog();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private static void MoveVaultJsonFileToDirectory(string destinationDirectory)
	{
		string currentDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(TokenStorageFolder));
		string targetDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(destinationDirectory));
		string defaultDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(DefaultTokenStorageFolder));
		if (string.Equals(currentDirectory, targetDirectory, StringComparison.OrdinalIgnoreCase))
		{
			Atlas.Settings.CustomTotpVaultDirectory = string.Equals(targetDirectory, defaultDirectory, StringComparison.OrdinalIgnoreCase) ? string.Empty : targetDirectory;
			return;
		}
		string sourceFilePath = TokenStorageFilePath;
		string destinationFilePath = Path.Join(targetDirectory, Path.GetFileName(TokenStorageFilePath));
		_ = Directory.CreateDirectory(targetDirectory);
		File.Move(sourceFilePath, destinationFilePath, true);
		Atlas.Settings.CustomTotpVaultDirectory = string.Equals(targetDirectory, defaultDirectory, StringComparison.OrdinalIgnoreCase) ? string.Empty : targetDirectory;
	}

	private async void ChangeVaultPassword()
	{
		if (!IsVaultUnlocked || currentVaultDataKey is null)
		{
			MainInfoBar.WriteWarning("Unlock the vault before changing its password.");
			return;
		}

		try
		{
			await ShowChangePasswordDialogAsync(
				new PasswordChangeDialogTexts(
					title: "Change vault password",
					newPasswordHeader: "New vault password",
					newPasswordPlaceholder: "Enter the new password for this portable vault",
					confirmPasswordHeader: "Confirm new vault password",
					subjectName: "vault"),
				GetStyleOrNull("CaptionTextBlockStyle"),
				MainInfoBar,
				passwordBytes => !SaveStoredTokens(passwordBytes)
					? null
					: vaultPasskeyCount > 0
						? string.Concat("Changed the vault password. Registered passkeys still unlock the vault (", vaultPasskeyCount.ToString(CultureInfo.InvariantCulture), "). Review them in Manage passkeys and remove any you don't recognize.")
						: "Changed the vault password.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private void ImportVaultJsonFile()
	{
		try
		{
			string? selectedPath = FileDialogHelper.ShowFilePickerDialog(Atlas.JSONPickerFilter);
			if (string.IsNullOrWhiteSpace(selectedPath))
				return;
			string fullSelectedPath = Path.GetFullPath(selectedPath);
			string fullTargetPath = Path.GetFullPath(TokenStorageFilePath);
			if (string.Equals(fullSelectedPath, fullTargetPath, StringComparison.OrdinalIgnoreCase))
			{
				LockedInfoBar.WriteWarning("That JSON file is already the active vault file.");
				return;
			}
			// The vault is used in place, and the app always looks for the vault file by its fixed name inside the vault directory.
			if (!string.Equals(Path.GetFileName(fullSelectedPath), Path.GetFileName(TokenStorageFilePath), StringComparison.OrdinalIgnoreCase))
			{
				LockedInfoBar.WriteWarning(string.Concat("Only vault files named ", Path.GetFileName(TokenStorageFilePath), " can be imported. Rename the selected file and import it again."));
				return;
			}
			string json = File.ReadAllText(fullSelectedPath);
			TotpVaultEnvelope vaultEnvelope = JsonSerializer.Deserialize(json, TotpButtonJsonContext.Default.TotpVaultEnvelope) ?? throw new InvalidDataException("The selected JSON file is not a valid TOTP vault.");
			ValidateVaultEnvelope(vaultEnvelope);
			// Instead of copying the selected vault file into the app's vault directory, use its own directory as the vault location.
			string selectedDirectory = Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(fullSelectedPath) ?? throw new InvalidOperationException("Could not determine the directory of the selected vault file."));
			string defaultDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(DefaultTokenStorageFolder));
			Atlas.Settings.CustomTotpVaultDirectory = string.Equals(selectedDirectory, defaultDirectory, StringComparison.OrdinalIgnoreCase) ? string.Empty : selectedDirectory;
			ApplyLockedState();
			ClearPasswordInputs();
			LockedInfoBar.WriteSuccess(vaultPasskeyCount > 0 ? "Imported the selected vault. Enter its password or use one of its passkeys to unlock it." : "Imported the selected vault. Enter its password to unlock it.");
			_ = DispatcherQueue.TryEnqueue(FocusPrimaryVaultInput);
		}
		catch (Exception ex)
		{
			LockedInfoBar.WriteError(ex);
		}
	}

	private void DeleteCurrentVault()
	{
		try
		{
			if (!HasVaultFile)
			{
				LockedInfoBar.WriteWarning("There is no current vault to delete.");
				return;
			}

			ShowDestructiveHoldConfirmationDialog(
				titleText: "Delete current vault",
				warningText: "This permanently deletes the entire TOTP vault and every saved token in it. Keep holding the circular button for five seconds to confirm.",
				holdDurationMilliseconds: LongVaultHoldDurationMilliseconds,
				confirmedAction: DeleteCurrentVaultFilesAfterHoldConfirmation);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private void DeleteCurrentVaultFilesAfterHoldConfirmation()
	{
		try
		{
			int deletedVaultPasskeyCount = ReadVaultPasskeyCount();
			File.Delete(TokenStorageFilePath);
			ApplyLockedState();
			ClearPasswordInputs();
			LockedInfoBar.WriteSuccess(deletedVaultPasskeyCount > 0
				? string.Concat("Deleted the current portable vault. Its passkeys still exist in your passkey providers under ", VaultPasskeyRelyingPartyId, ", where you can delete them.")
				: "Deleted the current portable vault.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Opens a separate confirmation dialog for destructive actions so it is not affected by the existing TOTP management flyout lifecycle.
	/// The dialog itself is shared with the Silos section.
	/// </summary>
	private void ShowDestructiveHoldConfirmationDialog(string titleText, string warningText, int holdDurationMilliseconds, Action confirmedAction) =>
		SecureVaultDialogs.ShowDestructiveHoldConfirmationDialog(titleText, warningText, holdDurationMilliseconds, confirmedAction, GetStyleOrNull("SubtitleTextBlockStyle"));

	private void UnlockVaultWithPassword(ReadOnlySpan<byte> passwordBytes)
	{
		Tokens.Clear();
		byte[] vaultDataKey;
		if (HasVaultFile)
		{
			TotpVaultEnvelope vaultEnvelope = ReadVaultEnvelope();
			vaultDataKey = UnwrapVaultDataKeyWithPassword(vaultEnvelope, passwordBytes);
		}
		else
		{
			vaultDataKey = CreatePinnedByteArray(AesKeySizeInBytes);
			RandomNumberGenerator.Fill(vaultDataKey);
			byte[] passwordBytesCopy = CreatePinnedByteArray(passwordBytes.Length);
			passwordBytes.CopyTo(passwordBytesCopy);
			try
			{
				_ = SaveStoredTokens(passwordBytesCopy, vaultDataKey);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(passwordBytesCopy);
			}
			if (!HasVaultFile)
				throw new IOException("The TOTP vault file was not created.");
		}
		UnlockVaultWithDataKey(vaultDataKey);
	}

	private void UnlockVaultWithDataKey(byte[] vaultDataKey)
	{
		currentVaultDataKey = vaultDataKey;
		try
		{
			ProtectCurrentVaultDataKey();
			if (HasVaultFile)
				LoadStoredTokens();
			LockedInfoBar.IsOpen = false;
			IsVaultUnlocked = true;
			RaiseVaultStateProperties();
			RefreshAllTokens();
			RefreshFilteredTokens();
			refreshTimer.Start();
			MainInfoBar.WriteSuccess("Vault is unlocked. Encrypted portable vault is loaded.");
		}
		catch
		{
			CryptographicOperations.ZeroMemory(vaultDataKey);
			currentVaultDataKey = null;
			currentVaultId = null;
			throw;
		}
	}

	private void ProtectCurrentVaultDataKey()
	{
		if (currentVaultDataKey is null)
			throw new InvalidOperationException("The vault data key is not loaded.");

		ProtectMemoryInPlace(currentVaultDataKey);
	}

	private void UnprotectCurrentVaultDataKey()
	{
		if (currentVaultDataKey is null)
			throw new InvalidOperationException("The vault data key is not loaded.");

		UnprotectMemoryInPlace(currentVaultDataKey);
	}

	private static byte[] CreatePaddedProtectedSecretBuffer(ReadOnlySpan<byte> secretBytes)
	{
		if (secretBytes.IsEmpty)
			throw new CryptographicException("The TOTP secret did not decode to any bytes.");
		int paddedLength = RoundUpToCryptProtectMemoryBlockSize(secretBytes.Length);
		byte[] paddedSecretBytes = CreatePinnedByteArray(paddedLength);
		try
		{
			secretBytes.CopyTo(paddedSecretBytes);
			ProtectMemoryInPlace(paddedSecretBytes);
			return paddedSecretBytes;
		}
		catch
		{
			CryptographicOperations.ZeroMemory(paddedSecretBytes);
			throw;
		}
	}

	internal static void ProtectMemoryInPlace(byte[] buffer) => SecureVaultCryptography.ProtectMemoryInPlace(buffer);

	internal static void UnprotectMemoryInPlace(byte[] buffer) => SecureVaultCryptography.UnprotectMemoryInPlace(buffer);

	private Visibility GetVisibleWhenTrue(bool value) => value ? Visibility.Visible : Visibility.Collapsed;

	private Visibility GetVisibleWhenFalse(bool value) => value ? Visibility.Collapsed : Visibility.Visible;

	private void ManualTotpInputTextBox_PreviewKeyDown(object sender, KeyRoutedEventArgs args) => _ = TryHandlePlainEnterKey(args, AddCurrentTotpInput);

	private void AddCurrentTotpInput()
	{
		if (IsManualTotpEntryMode)
		{
			AddManualTotpEntry();
			return;
		}

		AddPastedTotpEntries();
	}

	private void AddManualTotpEntry()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before adding tokens.");
			return;
		}
		ReadOnlySpan<char> secret = ManualSecretTextBox.Text.AsSpan().Trim();
		string website = ManualWebsiteText.Trim();
		string accountName = ManualAccountText.Trim();
		string issuer = ManualIssuerText.Trim();
		if (secret.IsEmpty)
		{
			MainInfoBar.WriteWarning("Enter the TOTP secret first.");
			return;
		}
		if (string.IsNullOrWhiteSpace(website))
		{
			MainInfoBar.WriteWarning("Enter the website name first.");
			return;
		}
		try
		{
			byte[] secretBytes = DecodeBase32(secret);
			try
			{
				if (ContainsEquivalentSecret(secretBytes))
				{
					MainInfoBar.WriteInfo("A token with the same secret already exists in the vault.");
					return;
				}
				string effectiveIssuer = string.IsNullOrWhiteSpace(issuer) ? website : issuer;
				string effectiveAccountName = string.IsNullOrWhiteSpace(accountName) ? website : accountName;
				string displayLabel = CreateDisplayLabel(effectiveIssuer, effectiveAccountName);
				TotpTokenItem tokenItem = CreateTokenItemFromSecretBytes(Guid.CreateVersion7().ToString("N"), displayLabel, TotpHashAlgorithm.Sha1, 6, 30, secretBytes, string.Empty, DateTimeOffset.UtcNow);
				Tokens.Add(tokenItem);
				UpdateToken(tokenItem, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
				ClearManualTotpEntryInputs();
				RefreshFilteredTokens();
				if (!SaveStoredTokens(null))
					return;
				MainInfoBar.WriteSuccess(string.Concat("Added ", tokenItem.DisplayName, "."));
			}
			finally
			{
				CryptographicOperations.ZeroMemory(secretBytes);
			}
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private void ClearManualTotpEntryInputs()
	{
		_ = (ManualSecretTextBox?.Text = string.Empty);
		ManualWebsiteText = string.Empty;
		ManualAccountText = string.Empty;
		ManualIssuerText = string.Empty;
	}

	private async void AddTotpEntriesFromQrImages()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before adding tokens.");
			return;
		}
		if (IsQrImageScanInProgress)
			return;
		try
		{
			List<string> selectedPaths = FileDialogHelper.ShowMultipleFilePickerDialog(TotpQrImagePickerFilter);
			if (selectedPaths.Count == 0)
				return;

			IsQrImageScanInProgress = true;

			MainInfoBar.WriteInfo("Scanning the selected image(s) for QR codes, please wait.");

			List<CommonCore.QR.QrResult> qrResults = await QR.Manage.DecodeAsync(selectedPaths);

			StringBuilder decodedText = new();

			foreach (CommonCore.QR.QrResult qrResult in qrResults)
			{
				if (!string.IsNullOrWhiteSpace(qrResult.Text))
					_ = decodedText.AppendLine(qrResult.Text);
			}

			if (decodedText.Length == 0)
			{
				MainInfoBar.WriteWarning("No readable QR code containing an otpauth://totp URI was found in the selected image files.");
				return;
			}

			AddTotpEntries(decodedText.ToString(), clearPasteInput: false);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsQrImageScanInProgress = false;
		}
	}

	private async void AddTotpEntryFromScreenCapture()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before adding tokens.");
			return;
		}

		if (IsQrImageScanInProgress)
		{
			return;
		}

		if (!GraphicsCaptureSession.IsSupported())
		{
			MainInfoBar.WriteWarning("Screen capture is not supported on this device.");
			return;
		}

		try
		{
			GraphicsCapturePicker picker = new();

			WinRT.Interop.InitializeWithWindow.Initialize(picker, Atlas.hWnd);

			GraphicsCaptureItem? captureItem = await picker.PickSingleItemAsync();

			if (captureItem is null) return;

			IsQrImageScanInProgress = true;

			MainInfoBar.WriteInfo("Capturing and scanning the selected screen content, please wait.");

			using SoftwareBitmap screenshot = await QR.Manage.CaptureSingleFrameAsync(captureItem);

			QR.QrResult result = await QR.Manage.DecodeAsync(screenshot, "Screen capture");

			if (string.IsNullOrWhiteSpace(result.Text))
			{
				MainInfoBar.WriteWarning("No readable QR code was found in the captured screen content.");
				return;
			}

			AddTotpEntries(result.Text, clearPasteInput: false);

			MainInfoBar.WriteSuccess("Successfully processed the captured screen content for a TOTP token.");
		}
		catch (TimeoutException)
		{
			MainInfoBar.WriteWarning("No screen capture frame became available.");
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsQrImageScanInProgress = false;
		}
	}

	/// <summary>
	/// Launches Snipping Tool protocol version 1.2 in rectangle mode to capture a QR code region.
	/// https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-snipping-tool
	/// </summary>
	private async void AddTotpEntryFromSnippingTool()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before adding tokens.");
			return;
		}
		if (IsQrImageScanInProgress) return;

		try
		{
			string correlationId = Guid.CreateVersion7().ToString("D");
			Uri requestUri = new($"ms-screenclip://capture/image?redirect-uri=harden-system-security-snipping://capture-response&user-agent=HardenSystemSecurity&api-version=1.2&x-request-correlation-id={correlationId}&auto-save&rectangle");
			IsQrImageScanInProgress = true;
			MainInfoBar.WriteInfo("Select the QR code area in Snipping Tool.");
			if (!await Launcher.LaunchUriAsync(requestUri))
			{
				IsQrImageScanInProgress = false;
				MainInfoBar.WriteWarning("Snipping Tool could not be launched.");
			}
		}
		catch (Exception ex)
		{
			IsQrImageScanInProgress = false;
			MainInfoBar.WriteError(ex);
		}
	}

	/// <summary>
	/// Redeems the returned file access token and scans the captured image for a TOTP QR code.
	/// </summary>
	private async void HandleSnippingToolResponse(Uri? responseUri)
	{
		try
		{
			if (!TryGetQueryValue(responseUri, "file-access-token", out string fileAccessToken))
			{
				if (TryGetQueryValue(responseUri, "status", out string status))
				{
					MainInfoBar.WriteInfo($"Snipping Tool returned status {status} without a file access token.");
				}
				else
				{
					MainInfoBar.WriteInfo("The Snipping Tool capture response did not contain a file access token.");
				}
				return;
			}

			StorageFile captureFile = await SharedStorageAccessManager.RedeemTokenForFileAsync(fileAccessToken);
			using IRandomAccessStream stream = await captureFile.OpenAsync(FileAccessMode.Read);
			BitmapDecoder decoder = await BitmapDecoder.CreateAsync(stream);
			using SoftwareBitmap screenshot = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
			QR.QrResult result = await QR.Manage.DecodeAsync(screenshot, "Snipping Tool capture");
			if (string.IsNullOrWhiteSpace(result.Text))
			{
				MainInfoBar.WriteWarning("No readable QR code was found in the Snipping Tool capture.");
				return;
			}

			AddTotpEntries(result.Text, clearPasteInput: false);
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
		finally
		{
			IsQrImageScanInProgress = false;
		}
	}

	// Reads and URL-decodes a named value from the Snipping Tool callback query string.
	internal static bool TryGetQueryValue(Uri? uri, string parameterName, out string value)
	{
		value = string.Empty;
		if (uri is null)
		{
			return false;
		}

		foreach (string pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
		{
			int separatorIndex = pair.IndexOf('=', StringComparison.Ordinal);
			string name = Uri.UnescapeDataString(separatorIndex < 0 ? pair : pair[..separatorIndex]);
			if (!string.Equals(name, parameterName, StringComparison.OrdinalIgnoreCase))
			{
				continue;
			}
			value = Uri.UnescapeDataString(separatorIndex < 0 ? string.Empty : pair[(separatorIndex + 1)..]);
			return !string.IsNullOrWhiteSpace(value);
		}
		return false;
	}

	private void AddPastedTotpEntries() => AddTotpEntries(PasteInputTextBox.Text, clearPasteInput: true);

	private void AddTotpEntries(string inputText, bool clearPasteInput)
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before adding tokens.");
			return;
		}
		if (string.IsNullOrWhiteSpace(inputText))
		{
			MainInfoBar.WriteWarning("No otpauth://totp URI was found in the pasted text.");
			return;
		}
		ReadOnlySpan<char> pastedTextSpan = inputText.AsSpan();
		List<TotpTokenItem> createdTokenItems = new();
		int addedCount = 0;
		int skippedCount = 0;
		int searchIndex = 0;
		bool foundAnyUri = false;
		try
		{
			while (TryGetNextTotpUriCandidate(pastedTextSpan, ref searchIndex, out Range uriRange))
			{
				foundAnyUri = true;
				try
				{
					ReadOnlySpan<char> uriCandidate = pastedTextSpan[uriRange];
					(byte[] secretBytes, TotpDefinition definition) = ParseTotpUriCandidate(uriCandidate);
					try
					{
						if (ContainsEquivalentSecret(secretBytes))
						{
							skippedCount++;
							continue;
						}
						TotpTokenItem tokenItem = CreateTokenItemFromSecretBytes(Guid.CreateVersion7().ToString("N"), definition.DisplayLabel, definition.Algorithm, definition.Digits, definition.Period, secretBytes, string.Empty, DateTimeOffset.UtcNow);
						Tokens.Add(tokenItem);
						createdTokenItems.Add(tokenItem);
						UpdateToken(tokenItem, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
						addedCount++;
					}
					finally
					{
						CryptographicOperations.ZeroMemory(secretBytes);
					}
				}
				catch (FormatException)
				{
					skippedCount++;
				}
			}
			if (!foundAnyUri)
			{
				MainInfoBar.WriteWarning("No otpauth://totp URI was found in the pasted text.");
				return;
			}

			if (clearPasteInput)
			{
				PasteInputTextBox.Text = string.Empty;
			}

			RefreshFilteredTokens();

			if (!SaveStoredTokens(null))
			{
				return;
			}

			MainInfoBar.WriteSuccess(string.Format(CultureInfo.InvariantCulture, "Added {0} token(s). Skipped {1} duplicate(s).", addedCount, skippedCount));
		}
		catch
		{
			foreach (TotpTokenItem tokenItem in CollectionsMarshal.AsSpan(createdTokenItems))
			{
				tokenItem.ClearSensitiveState();
			}
			throw;
		}
	}

	private void ClearAllTokens()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before clearing tokens.");
			return;
		}

		if (Tokens.Count == 0)
		{
			MainInfoBar.WriteWarning("There are no TOTP tokens to clear.");
			return;
		}

		ShowDestructiveHoldConfirmationDialog(
			titleText: "Clear all tokens",
			warningText: "This permanently removes every TOTP token from the encrypted vault. Keep holding the circular button for five seconds to confirm.",
			holdDurationMilliseconds: LongVaultHoldDurationMilliseconds,
			confirmedAction: ClearAllTokensAfterHoldConfirmation);
	}

	private void ClearAllTokensAfterHoldConfirmation()
	{
		ClearTokenSensitiveState(Tokens);
		Tokens.Clear();
		FilteredTokens.Clear();
		if (!SaveStoredTokens(null))
			return;
		MainInfoBar.WriteSuccess("All TOTP tokens were removed from the encrypted vault.");
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private void CopyTotpCode_Click(object sender, RoutedEventArgs args)
	{
		if (sender is not Button button || button.Tag is not TotpTokenItem tokenItem || string.IsNullOrWhiteSpace(tokenItem.Code))
			return;
		ClipboardManagement.CopyText(tokenItem.Code);
		MainInfoBar.WriteSuccess(string.Concat("Copied code for ", tokenItem.DisplayName, "."));
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private void RemoveTotpToken_Click(object sender, RoutedEventArgs args)
	{
		if (!IsVaultUnlocked || sender is not Button button || button.Tag is not TotpTokenItem tokenItem)
			return;

		if (!Tokens.Contains(tokenItem))
			return;

		string displayName = tokenItem.DisplayName;
		ShowDestructiveHoldConfirmationDialog(
			titleText: "Remove token",
			warningText: string.Concat("This permanently removes ", displayName, " from the encrypted vault. Keep holding the circular button for three seconds to confirm."),
			holdDurationMilliseconds: ShortVaultHoldDurationMilliseconds,
			confirmedAction: () => RemoveTotpTokenAfterHoldConfirmation(tokenItem, displayName));
	}

	private void RemoveTotpTokenAfterHoldConfirmation(TotpTokenItem tokenItem, string displayName)
	{
		if (!IsVaultUnlocked || !Tokens.Remove(tokenItem))
			return;

		tokenItem.ClearSensitiveState();
		RefreshFilteredTokens();
		if (!SaveStoredTokens(null))
			return;
		MainInfoBar.WriteSuccess(string.Concat("Removed ", displayName, "."));
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private async void ShowTotpTokenNotes_Click(object sender, RoutedEventArgs args)
	{
		if (sender is not Button button || button.Tag is not TotpTokenItem tokenItem || string.IsNullOrWhiteSpace(tokenItem.Notes))
			return;

		try
		{
			using ContentDialogV2 tokenNotePreviewDialog = new()
			{
				Content = CreateTokenNotePreviewContent(tokenItem),
				CloseButtonText = "Close",
				DefaultButton = ContentDialogButton.Close
			};
			_ = await tokenNotePreviewDialog.ShowAsync();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	[DynamicWindowsRuntimeCast(typeof(Button))]
	private async void EditTotpTokenNotes_Click(object sender, RoutedEventArgs args)
	{
		if (!IsVaultUnlocked || sender is not Button button || button.Tag is not TotpTokenItem tokenItem || !Tokens.Contains(tokenItem))
			return;

		try
		{
			TextBox noteTextBox = new()
			{
				Width = 360D,
				MaxHeight = 190D,
				Header = GetTokenNoteHeaderText(tokenItem.Notes),
				PlaceholderText = "Write notes for this token",
				AcceptsReturn = true,
				IsSpellCheckEnabled = true,
				Text = tokenItem.Notes,
				TextWrapping = TextWrapping.Wrap
			};
			noteTextBox.TextChanged += (sender, args) => noteTextBox.Header = GetTokenNoteHeaderText(noteTextBox.Text);
			TextBlock hintTextBlock = new()
			{
				Text = "Press Enter to save. Press Shift+Enter for a new line.",
				TextWrapping = TextWrapping.WrapWholeWords,
				Style = GetStyleOrNull("CaptionTextBlockStyle")
			};
			StackPanel editorPanel = new()
			{
				Width = 380D,
				Spacing = 10D
			};
			editorPanel.Children.Add(noteTextBox);
			editorPanel.Children.Add(hintTextBlock);
			Border editorBorder = new()
			{
				Padding = new Thickness(12D),
				CornerRadius = new CornerRadius(12D),
				Child = editorPanel
			};
			using ContentDialogV2 tokenNoteEditorDialog = new()
			{
				Content = editorBorder,
				PrimaryButtonText = "Save",
				SecondaryButtonText = "Clear",
				CloseButtonText = "Cancel",
				DefaultButton = ContentDialogButton.Primary
			};
			bool saveSucceeded = false;
			bool clearSucceeded = false;
			void SaveTokenNote()
			{
				tokenItem.ApplyNotes(noteTextBox.Text);
				if (!SaveStoredTokens(null))
					return;
				saveSucceeded = true;
				tokenNoteEditorDialog.Hide();
				MainInfoBar.WriteSuccess(string.Concat("Saved notes for ", tokenItem.DisplayName, "."));
			}
			void ClearTokenNote()
			{
				noteTextBox.Text = string.Empty;
				tokenItem.ApplyNotes(string.Empty);
				if (!SaveStoredTokens(null))
					return;
				clearSucceeded = true;
				tokenNoteEditorDialog.Hide();
				MainInfoBar.WriteSuccess(string.Concat("Cleared notes for ", tokenItem.DisplayName, "."));
			}
			tokenNoteEditorDialog.PrimaryButtonClick += (sender, args) =>
			{
				saveSucceeded = false;
				SaveTokenNote();
				args.Cancel = !saveSucceeded;
			};
			tokenNoteEditorDialog.SecondaryButtonClick += (sender, args) =>
			{
				clearSucceeded = false;
				ClearTokenNote();
				args.Cancel = !clearSucceeded;
			};
			noteTextBox.PreviewKeyDown += (sender, args) => _ = TryHandlePlainEnterKey(args, SaveTokenNote);
			tokenNoteEditorDialog.Opened += (sender, args) => _ = noteTextBox.Focus(FocusState.Programmatic);
			_ = await tokenNoteEditorDialog.ShowAsync();
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private static Border CreateTokenNotePreviewContent(TotpTokenItem tokenItem)
	{
		TextBlock titleTextBlock = new()
		{
			Text = GetTokenNoteHeaderText(tokenItem.Notes),
			Style = SecureVaultDialogs.GetStyleOrNull(Application.Current.Resources, "CaptionTextBlockStyle")
		};
		TextBlock noteTextBlock = new()
		{
			Text = tokenItem.Notes,
			TextWrapping = TextWrapping.WrapWholeWords,
			IsTextSelectionEnabled = true
		};
		ScrollViewer noteScrollViewer = new()
		{
			MaxHeight = 240D,
			Content = noteTextBlock
		};
		StackPanel contentPanel = new()
		{
			Spacing = 8D
		};
		contentPanel.Children.Add(titleTextBlock);
		contentPanel.Children.Add(noteScrollViewer);
		return new()
		{
			Width = 340D,
			Padding = new Thickness(14D),
			Background = new SolidColorBrush(Color.FromArgb(24, 128, 128, 128)),
			CornerRadius = new CornerRadius(12D),
			Child = contentPanel
		};
	}

	private static string GetTokenNoteHeaderText(string? note)
	{
		int lineCount = GetTokenNoteLineCount(note);
		int characterCount = note?.Length ?? 0;
		return string.Format(CultureInfo.InvariantCulture, "Token notes | {0} line{1}, {2} character{3}", lineCount, lineCount == 1 ? string.Empty : "s", characterCount, characterCount == 1 ? string.Empty : "s");
	}

	private static int GetTokenNoteLineCount(string? note)
	{
		if (string.IsNullOrEmpty(note))
			return 0;

		int lineCount = 1;
		for (int index = 0; index < note.Length; index++)
		{
			if (note[index] == '\n')
			{
				lineCount++;
				continue;
			}

			if (note[index] == '\r' && (index + 1 >= note.Length || note[index + 1] != '\n'))
				lineCount++;
		}

		return lineCount;
	}

	private void RefreshAllTokens()
	{
		if (!IsVaultUnlocked)
			return;
		long unixTimeSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
		foreach (TotpTokenItem tokenItem in CollectionsMarshal.AsSpan(Tokens))
			UpdateToken(tokenItem, unixTimeSeconds);
	}

	private void RefreshFilteredTokens()
	{
		FilteredTokens.Clear();
		if (Tokens.Count == 0) return;
		string searchText = SearchText.Trim();
		IEnumerable<TotpTokenItem> filteredList = string.IsNullOrWhiteSpace(searchText)
			? Tokens
			: Tokens.Where(x =>
				x.DisplayName.Contains(searchText, StringComparison.OrdinalIgnoreCase) ||
				(!string.IsNullOrWhiteSpace(x.Notes) && x.Notes.Contains(searchText, StringComparison.OrdinalIgnoreCase)));
		FilteredTokens.AddRange(filteredList);
	}

	private static void UpdateToken(TotpTokenItem tokenItem, long unixTimeSeconds)
	{
		try
		{
			int elapsedInStep = (int)(unixTimeSeconds % tokenItem.TokenPeriod);
			int remainingSeconds = tokenItem.TokenPeriod - elapsedInStep;
			if (tokenItem.IsCodeCurrentForTimestamp(unixTimeSeconds))
			{
				tokenItem.ApplyResult(tokenItem.Code, remainingSeconds);
				return;
			}

			string code = tokenItem.GenerateCode(unixTimeSeconds, out remainingSeconds);
			tokenItem.ApplyResult(code, remainingSeconds);
		}
		catch (Exception ex)
		{
			tokenItem.ApplyError(ex.Message);
		}
	}

	private static (byte[] SecretBytes, TotpDefinition Definition) ParseTotpUriCandidate(ReadOnlySpan<char> uriCandidate)
	{
		ReadOnlySpan<char> trimmedUri = uriCandidate.Trim();
		const string totpUriPrefix = "otpauth://totp/";
		if (!trimmedUri.StartsWith(totpUriPrefix, StringComparison.OrdinalIgnoreCase))
			throw new FormatException("Only otpauth://totp URIs are supported.");
		ReadOnlySpan<char> remainder = trimmedUri[totpUriPrefix.Length..];
		int querySeparatorIndex = remainder.IndexOf('?');
		if (querySeparatorIndex < 0)
			throw new FormatException("The TOTP URI does not contain a secret parameter.");
		ReadOnlySpan<char> encodedLabel = remainder[..querySeparatorIndex];
		ReadOnlySpan<char> query = remainder[(querySeparatorIndex + 1)..];
		string label = Uri.UnescapeDataString(encodedLabel.ToString());
		string issuerFromLabel = string.Empty;
		string accountName = label;
		int labelSeparatorIndex = label.IndexOf(':', StringComparison.Ordinal);
		if (labelSeparatorIndex >= 0)
		{
			issuerFromLabel = label[..labelSeparatorIndex];
			accountName = label[(labelSeparatorIndex + 1)..];
		}
		string issuer = string.Empty;
		TotpHashAlgorithm algorithm = TotpHashAlgorithm.Sha1;
		int digits = 6;
		int period = 30;
		byte[]? secretBytes = null;
		while (!query.IsEmpty)
		{
			int pairSeparatorIndex = query.IndexOf('&');
			ReadOnlySpan<char> pair = pairSeparatorIndex >= 0 ? query[..pairSeparatorIndex] : query;
			int equalsIndex = pair.IndexOf('=');
			if (equalsIndex > 0)
			{
				ReadOnlySpan<char> key = pair[..equalsIndex];
				ReadOnlySpan<char> value = pair[(equalsIndex + 1)..];
				if (key.Equals("secret".AsSpan(), StringComparison.OrdinalIgnoreCase))
					secretBytes = DecodePercentEncodedBase32Value(value);
				else if (key.Equals("issuer".AsSpan(), StringComparison.OrdinalIgnoreCase))
					issuer = Uri.UnescapeDataString(value.ToString().Replace("+", " ", StringComparison.Ordinal));
				else if (key.Equals("algorithm".AsSpan(), StringComparison.OrdinalIgnoreCase))
					algorithm = ParseAlgorithm(value);
				else if (key.Equals("digits".AsSpan(), StringComparison.OrdinalIgnoreCase))
					digits = ParsePositiveInt(value, 6, "digits");
				else if (key.Equals("period".AsSpan(), StringComparison.OrdinalIgnoreCase))
					period = ParsePositiveInt(value, 30, "period");
			}
			if (pairSeparatorIndex < 0)
				break;
			query = query[(pairSeparatorIndex + 1)..];
		}
		if (secretBytes is null)
			throw new FormatException("The TOTP URI does not contain a secret parameter.");
		if (digits is < 6 or > 8)
		{
			CryptographicOperations.ZeroMemory(secretBytes);
			throw new FormatException("Only 6, 7, or 8 digit TOTP codes are supported.");
		}
		string effectiveIssuer = string.IsNullOrWhiteSpace(issuer) ? issuerFromLabel : issuer;
		return (secretBytes, new TotpDefinition(effectiveIssuer, accountName, algorithm, digits, period));
	}

	private static bool IsUriTerminator(char character) => char.IsWhiteSpace(character) || character == '"' || character == '\'' || character == '<' || character == '>';

	private static bool TryGetNextTotpUriCandidate(ReadOnlySpan<char> source, ref int searchIndex, out Range uriRange)
	{
		const string totpUriPrefix = "otpauth://totp/";
		while (searchIndex < source.Length)
		{
			int relativeStart = source[searchIndex..].IndexOf(totpUriPrefix, StringComparison.OrdinalIgnoreCase);
			if (relativeStart < 0)
			{
				uriRange = default;
				return false;
			}
			int uriStart = searchIndex + relativeStart;
			int uriEnd = uriStart;
			while (uriEnd < source.Length && !IsUriTerminator(source[uriEnd]))
				uriEnd++;
			while (uriEnd > uriStart)
			{
				char trailingCharacter = source[uriEnd - 1];
				if (trailingCharacter is ',' or ';' or '.' or ')' or ']' or '}')
				{
					uriEnd--;
					continue;
				}
				break;
			}
			searchIndex = Math.Max(uriEnd, uriStart + 1);
			if (uriEnd <= uriStart)
				continue;
			uriRange = new Range(uriStart, uriEnd);
			return true;
		}
		uriRange = default;
		return false;
	}

	private static byte[] DecodePercentEncodedBase32Value(ReadOnlySpan<char> encodedValue)
	{
		if (encodedValue.IsEmpty)
			throw new FormatException("The TOTP URI does not contain a secret parameter.");

		char[]? rentedBuffer = null;
		Span<char> decodedBuffer = encodedValue.Length <= MaxStackAllocatedSecretNormalizationChars
			? stackalloc char[MaxStackAllocatedSecretNormalizationChars]
			: (rentedBuffer = ArrayPool<char>.Shared.Rent(encodedValue.Length)).AsSpan(0, encodedValue.Length);
		int decodedLength = 0;
		try
		{
			for (int index = 0; index < encodedValue.Length; index++)
			{
				char character = encodedValue[index];
				if (character == '+')
				{
					decodedBuffer[decodedLength] = ' ';
					decodedLength++;
					continue;
				}

				if (character == '%' && (index + 2) < encodedValue.Length)
				{
					int high = DecodeHexDigit(encodedValue[index + 1]);
					int low = DecodeHexDigit(encodedValue[index + 2]);
					if (high >= 0 && low >= 0)
					{
						decodedBuffer[decodedLength] = (char)((high << 4) | low);
						decodedLength++;
						index += 2;
						continue;
					}
				}

				decodedBuffer[decodedLength] = character;
				decodedLength++;
			}

			return DecodeBase32(decodedBuffer[..decodedLength]);
		}
		finally
		{
			if (decodedLength > 0)
				CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(decodedBuffer[..decodedLength]));

			if (rentedBuffer is not null)
				ArrayPool<char>.Shared.Return(rentedBuffer, clearArray: true);
		}
	}

	private static int DecodeHexDigit(char value) => Uri.IsHexDigit(value) ? Uri.FromHex(value) : -1;

	private static TotpHashAlgorithm ParseAlgorithm(ReadOnlySpan<char> algorithm)
	{
		if (algorithm.IsEmpty || algorithm.Equals("SHA1".AsSpan(), StringComparison.OrdinalIgnoreCase))
			return TotpHashAlgorithm.Sha1;
		if (algorithm.Equals("SHA256".AsSpan(), StringComparison.OrdinalIgnoreCase))
			return TotpHashAlgorithm.Sha256;
		if (algorithm.Equals("SHA512".AsSpan(), StringComparison.OrdinalIgnoreCase))
			return TotpHashAlgorithm.Sha512;
		throw new FormatException(string.Concat("Unsupported TOTP algorithm: ", algorithm.ToString()));
	}

	private static int ParsePositiveInt(ReadOnlySpan<char> value, int fallback, string name)
	{
		ReadOnlySpan<char> trimmedValue = value.Trim();
		if (trimmedValue.IsEmpty)
			return fallback;
		if (!int.TryParse(trimmedValue, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed <= 0)
			throw new FormatException(string.Format(CultureInfo.InvariantCulture, "The TOTP {0} value is invalid.", name));
		return parsed;
	}

	private static byte[] DecodeBase32(ReadOnlySpan<char> base32)
	{
		ReadOnlySpan<char> trimmedBase32 = base32.Trim();
		if (trimmedBase32.IsEmpty)
			throw new FormatException("The TOTP secret is empty.");
		char[]? rentedBuffer = null;
		Span<char> normalizedBuffer = trimmedBase32.Length <= MaxStackAllocatedSecretNormalizationChars
			? stackalloc char[trimmedBase32.Length]
			: (rentedBuffer = ArrayPool<char>.Shared.Rent(trimmedBase32.Length)).AsSpan(0, trimmedBase32.Length);
		int normalizedLength = 0;
		try
		{
			for (int index = 0; index < trimmedBase32.Length; index++)
			{
				char character = trimmedBase32[index];
				if (char.IsWhiteSpace(character) || character == '-' || character == '=')
					continue;
				normalizedBuffer[normalizedLength] = char.ToUpperInvariant(character);
				normalizedLength++;
			}
			if (normalizedLength == 0)
				throw new FormatException("The TOTP secret is empty after normalization.");
			byte[] decodedBytes = CreatePinnedByteArray(normalizedLength * 5 / 8);
			try
			{
				int outputOffset = 0;
				int buffer = 0;
				int bitsLeft = 0;
				for (int index = 0; index < normalizedLength; index++)
				{
					char character = normalizedBuffer[index];
					int value = Alphabet.IndexOf(character, StringComparison.Ordinal);
					if (value < 0)
						throw new FormatException(string.Format(CultureInfo.InvariantCulture, "The TOTP secret contains an invalid Base32 character: {0}", character));
					buffer = (buffer << 5) | value;
					bitsLeft += 5;
					if (bitsLeft >= 8)
					{
						bitsLeft -= 8;
						decodedBytes[outputOffset] = (byte)((buffer >> bitsLeft) & 0xFF);
						outputOffset++;
					}
				}
				if (outputOffset == 0)
					throw new FormatException("The TOTP secret did not decode to any bytes.");
				return decodedBytes;
			}
			catch
			{
				CryptographicOperations.ZeroMemory(decodedBytes);
				throw;
			}
		}
		finally
		{
			if (normalizedLength > 0)
				CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalizedBuffer[..normalizedLength]));
			if (rentedBuffer is not null)
				ArrayPool<char>.Shared.Return(rentedBuffer, clearArray: true);
		}
	}

	private void LoadStoredTokens()
	{
		try
		{
			if (currentVaultDataKey is null)
				throw new InvalidOperationException("The vault data key is not loaded.");

			bool hasCalculatedAddedDates;
			UnprotectCurrentVaultDataKey();
			try
			{
				TotpVaultEnvelope vaultEnvelope = ReadVaultEnvelope();
				List<TotpTokenItem> loadedTokens = DecryptVaultRecords(vaultEnvelope, currentVaultDataKey, out hasCalculatedAddedDates);
				ClearTokenSensitiveState(Tokens);
				Tokens.Clear();
				Tokens.AddRange(loadedTokens);
				currentVaultId = vaultEnvelope.VaultId;
			}
			finally
			{
				ProtectCurrentVaultDataKey();
			}

			// Save the added dates that were calculated from the token IDs, so it happens only once per token.
			// The vault is still usable if this fails, and it's tried again the next time the vault is unlocked.
			if (hasCalculatedAddedDates)
				_ = SaveStoredTokens(null);
		}
		catch (CryptographicException ex)
		{
			throw new InvalidOperationException(VaultPasswordUnlockFailureMessage, ex);
		}
	}

	private bool SaveStoredTokens(byte[]? passwordBytes, byte[]? vaultDataKeyOverride = null)
	{
		byte[]? vaultDataKey = vaultDataKeyOverride ?? currentVaultDataKey;
		if (vaultDataKey is null)
			return false;
		bool useProtectedFieldKey = vaultDataKeyOverride is null;
		try
		{
			if (useProtectedFieldKey)
				UnprotectCurrentVaultDataKey();
			try
			{
				TotpVaultEnvelope? existingVaultEnvelope = HasVaultFile ? ReadVaultEnvelope() : null;
				TotpVaultEnvelope vaultEnvelope = EncryptVaultRecords(Tokens, vaultDataKey, existingVaultEnvelope, passwordBytes);
				string json = JsonSerializer.Serialize(vaultEnvelope, TotpButtonJsonContext.Default.TotpVaultEnvelope);
				WriteVaultEnvelopeJsonAtomically(json);
				return true;
			}
			finally
			{
				if (useProtectedFieldKey)
					ProtectCurrentVaultDataKey();
			}
		}
		catch (Exception ex)
		{
			if (passwordBytes is not null)
				throw;
			MainInfoBar.WriteError(ex);
			return false;
		}
	}

	/// <summary>
	/// Writes the encrypted vault JSON to a temporary file in the same directory and then swaps it into place.
	/// This avoids truncating the live vault file before the replacement content exists.
	/// </summary>
	private static void WriteVaultEnvelopeJsonAtomically(string json)
	{
		_ = Directory.CreateDirectory(TokenStorageFolder);
		string temporaryFilePath = Path.Join(TokenStorageFolder, string.Concat("tokens.", Guid.CreateVersion7().ToString("N"), ".tmp"));
		try
		{
			File.WriteAllText(temporaryFilePath, json);
			if (File.Exists(TokenStorageFilePath))
			{
				File.Replace(temporaryFilePath, TokenStorageFilePath, null, false);
				return;
			}
			File.Move(temporaryFilePath, TokenStorageFilePath);
		}
		finally
		{
			File.Delete(temporaryFilePath);
		}
	}

	private static TotpVaultEnvelope EncryptVaultRecords(List<TotpTokenItem> tokenItems, byte[] vaultDataKey, TotpVaultEnvelope? existingVaultEnvelope, byte[]? passwordBytes)
	{
		string vaultId = existingVaultEnvelope?.VaultId ?? CreateNewVaultId();
		TotpVaultKeyWrap passwordKeyWrap = passwordBytes is not null
			? CreatePasswordVaultKeyWrap(vaultDataKey, passwordBytes)
			: existingVaultEnvelope is not null ? existingVaultEnvelope.GetPasswordKeyWrap() : throw new InvalidOperationException("A vault password is required to create the vault key wrap.");
		byte[]? recordEncryptionKey = null;
		try
		{
			recordEncryptionKey = DeriveVaultPurposeKey(vaultDataKey, VaultRecordEncryptionKeyDomain, vaultId);
			List<TotpVaultEncryptedRecord> tokenRecords = new(tokenItems.Count);
			for (int index = 0; index < tokenItems.Count; index++)
			{
				TotpTokenItem tokenItem = tokenItems[index];
				byte[] plaintextRecord = SerializeTokenRecordBinary(tokenItem);
				byte[] recordNonce = new byte[AesGcmNonceSizeInBytes];
				byte[] recordTag = new byte[AesGcmTagSizeInBytes];
				byte[] recordCiphertext = new byte[plaintextRecord.Length];
				byte[]? recordAssociatedDataHash = null;
				RandomNumberGenerator.Fill(recordNonce);
				try
				{
					recordAssociatedDataHash = CreateVaultRecordAssociatedDataHash(vaultId, index, recordNonce);
					using AesGcm aesGcm = new(recordEncryptionKey, AesGcmTagSizeInBytes);
					aesGcm.Encrypt(recordNonce, plaintextRecord, recordCiphertext, recordTag, recordAssociatedDataHash);
					tokenRecords.Add(new(nonce: Convert.ToBase64String(recordNonce), tag: Convert.ToBase64String(recordTag), ciphertext: Convert.ToBase64String(recordCiphertext)));
				}
				finally
				{
					CryptographicOperations.ZeroMemory(plaintextRecord);
					CryptographicOperations.ZeroMemory(recordCiphertext);
					if (recordAssociatedDataHash is not null)
						CryptographicOperations.ZeroMemory(recordAssociatedDataHash);
					CryptographicOperations.ZeroMemory(recordNonce);
					CryptographicOperations.ZeroMemory(recordTag);
				}
			}
			return new(
				version: VaultVersion,
				vaultId: vaultId,
				purpose: VaultPurpose,
				encryption: VaultEncryptionAlgorithm,
				kdf: VaultKdfAlgorithm,
				kdfIterations: PasswordKdfIterations,
				passwordKdfSalt: passwordKeyWrap.KdfSalt,
				passwordWrapNonce: passwordKeyWrap.Nonce,
				passwordWrapTag: passwordKeyWrap.Tag,
				passwordWrappedVaultKey: passwordKeyWrap.WrappedVaultKey,
				tokenRecords: tokenRecords,
				// Passkey wraps protect the same vault data key, so they stay valid across token edits and password changes.
				passkeys: existingVaultEnvelope?.Passkeys);
		}
		finally
		{
			if (recordEncryptionKey is not null)
				CryptographicOperations.ZeroMemory(recordEncryptionKey);
		}
	}

	/// <param name="hasCalculatedAddedDates">
	/// True when at least one token had no added date in the vault and it was calculated from the token's ID.
	/// </param>
	private static List<TotpTokenItem> DecryptVaultRecords(TotpVaultEnvelope vaultEnvelope, byte[] vaultDataKey, out bool hasCalculatedAddedDates)
	{
		hasCalculatedAddedDates = false;
		ValidateVaultEnvelope(vaultEnvelope);
		byte[] passwordKdfSalt = Convert.FromBase64String(vaultEnvelope.PasswordKdfSalt);
		byte[] passwordWrapNonce = Convert.FromBase64String(vaultEnvelope.PasswordWrapNonce);
		byte[] passwordWrapTag = Convert.FromBase64String(vaultEnvelope.PasswordWrapTag);
		byte[] passwordWrappedVaultKey = Convert.FromBase64String(vaultEnvelope.PasswordWrappedVaultKey);
		byte[]? recordEncryptionKey = null;
		try
		{
			ValidateVaultEnvelopeCryptographicFields(vaultEnvelope, passwordKdfSalt, passwordWrapNonce, passwordWrapTag, passwordWrappedVaultKey);
			recordEncryptionKey = DeriveVaultPurposeKey(vaultDataKey, VaultRecordEncryptionKeyDomain, vaultEnvelope.VaultId);
			List<TotpTokenItem> tokenItems = new(vaultEnvelope.TokenRecords.Count);
			for (int index = 0; index < vaultEnvelope.TokenRecords.Count; index++)
			{
				TotpVaultEncryptedRecord record = vaultEnvelope.TokenRecords[index];
				byte[] recordNonce = Convert.FromBase64String(record.Nonce);
				byte[] recordTag = Convert.FromBase64String(record.Tag);
				byte[] recordCiphertext = Convert.FromBase64String(record.Ciphertext);
				byte[] plaintextRecord = CreatePinnedByteArray(recordCiphertext.Length);
				byte[]? recordAssociatedDataHash = null;
				try
				{
					ValidateVaultRecordCryptographicFields(recordNonce, recordTag, recordCiphertext);
					recordAssociatedDataHash = CreateVaultRecordAssociatedDataHash(vaultEnvelope.VaultId, index, recordNonce);
					using AesGcm aesGcm = new(recordEncryptionKey, AesGcmTagSizeInBytes);
					aesGcm.Decrypt(recordNonce, recordCiphertext, recordTag, plaintextRecord, recordAssociatedDataHash);
					DeserializeTokenRecordBinary(
						plaintextRecord,
						out string id,
						out string displayName,
						out TotpHashAlgorithm algorithm,
						out int digits,
						out int period,
						out ReadOnlySpan<byte> secretBytes,
						out string notes,
						out DateTimeOffset? addedUtc);
					if (ContainsEquivalentSecret(tokenItems, secretBytes))
						continue;

					// Tokens added by app versions that didn't store the added date.
					if (addedUtc is null)
					{
						addedUtc = GetAddedUtcFromTokenId(id);
						hasCalculatedAddedDates |= addedUtc is not null;
					}

					tokenItems.Add(CreateTokenItemFromSecretBytes(id, displayName, algorithm, digits, period, secretBytes, notes, addedUtc));
				}
				finally
				{
					CryptographicOperations.ZeroMemory(plaintextRecord);
					CryptographicOperations.ZeroMemory(recordNonce);
					CryptographicOperations.ZeroMemory(recordTag);
					CryptographicOperations.ZeroMemory(recordCiphertext);
					if (recordAssociatedDataHash is not null)
						CryptographicOperations.ZeroMemory(recordAssociatedDataHash);
				}
			}
			return tokenItems;
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordKdfSalt);
			CryptographicOperations.ZeroMemory(passwordWrapNonce);
			CryptographicOperations.ZeroMemory(passwordWrapTag);
			CryptographicOperations.ZeroMemory(passwordWrappedVaultKey);
			if (recordEncryptionKey is not null)
				CryptographicOperations.ZeroMemory(recordEncryptionKey);
		}
	}

	private static TotpVaultKeyWrap CreatePasswordVaultKeyWrap(byte[] vaultDataKey, ReadOnlySpan<byte> passwordBytes) =>
		CreatePasswordKeyWrap(vaultDataKey, passwordBytes, PasswordKdfIterations, static (passwordKdfSalt, wrapNonce) =>
			CreateVaultAssociatedDataHash(VaultKeyWrapAssociatedDataDomain, VaultVersion, string.Empty, VaultPurpose, VaultEncryptionAlgorithm, VaultKdfAlgorithm, PasswordKdfIterations, passwordKdfSalt, wrapNonce, [], [], []));

	private static byte[] UnwrapVaultDataKeyWithPassword(TotpVaultEnvelope vaultEnvelope, ReadOnlySpan<byte> passwordBytes)
	{
		ValidateVaultEnvelope(vaultEnvelope);
		byte[] passwordKdfSalt = Convert.FromBase64String(vaultEnvelope.PasswordKdfSalt);
		byte[] wrapNonce = Convert.FromBase64String(vaultEnvelope.PasswordWrapNonce);
		byte[] wrapTag = Convert.FromBase64String(vaultEnvelope.PasswordWrapTag);
		byte[] wrappedVaultKey = Convert.FromBase64String(vaultEnvelope.PasswordWrappedVaultKey);
		byte[]? associatedDataHash = null;
		try
		{
			ValidateVaultEnvelopeCryptographicFields(vaultEnvelope, passwordKdfSalt, wrapNonce, wrapTag, wrappedVaultKey);
			associatedDataHash = CreateVaultAssociatedDataHash(VaultKeyWrapAssociatedDataDomain, vaultEnvelope.Version, string.Empty, vaultEnvelope.Purpose, VaultEncryptionAlgorithm, vaultEnvelope.Kdf, vaultEnvelope.KdfIterations, passwordKdfSalt, wrapNonce, [], [], []);
			return UnwrapKeyWithPassword(passwordBytes, passwordKdfSalt, wrapNonce, wrapTag, wrappedVaultKey, vaultEnvelope.KdfIterations, associatedDataHash);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(passwordKdfSalt);
			CryptographicOperations.ZeroMemory(wrapNonce);
			CryptographicOperations.ZeroMemory(wrapTag);
			CryptographicOperations.ZeroMemory(wrappedVaultKey);
			if (associatedDataHash is not null)
				CryptographicOperations.ZeroMemory(associatedDataHash);
		}
	}

	private static string CreateNewVaultId()
	{
		byte[] vaultIdBytes = new byte[VaultIdSizeInBytes];
		try
		{
			RandomNumberGenerator.Fill(vaultIdBytes);
			return Convert.ToBase64String(vaultIdBytes);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(vaultIdBytes);
		}
	}

	private static byte[] DeriveVaultPurposeKey(ReadOnlySpan<byte> vaultRootKey, string purposeDomain, string vaultId) => DerivePurposeKey(vaultRootKey, purposeDomain, vaultId, VaultVersion);

	private static byte[] SerializeTokenRecordBinary(TotpTokenItem tokenItem)
	{
		int payloadLength = GetTokenRecordBinaryLength(tokenItem);
		byte[] payload = CreatePinnedByteArray(payloadLength);
		int offset = 0;
		int idByteCount = Encoding.UTF8.GetByteCount(tokenItem.Id);
		WriteLengthPrefixedUtf8(payload, ref offset, tokenItem.Id, idByteCount);
		int displayNameByteCount = Encoding.UTF8.GetByteCount(tokenItem.DisplayName);
		WriteLengthPrefixedUtf8(payload, ref offset, tokenItem.DisplayName, displayNameByteCount);
		WriteInt32LittleEndian(payload, ref offset, (int)tokenItem.Algorithm);
		WriteInt32LittleEndian(payload, ref offset, tokenItem.TokenDigits);
		WriteInt32LittleEndian(payload, ref offset, tokenItem.TokenPeriod);
		WriteInt32LittleEndian(payload, ref offset, tokenItem.SecretLength);
		tokenItem.CopySecretBytesTo(payload.AsSpan(offset, tokenItem.SecretLength));
		offset += tokenItem.SecretLength;
		int notesByteCount = Encoding.UTF8.GetByteCount(tokenItem.Notes);
		WriteLengthPrefixedUtf8(payload, ref offset, tokenItem.Notes, notesByteCount);
		if (tokenItem.AddedUtc is DateTimeOffset addedUtc)
		{
			BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(offset, sizeof(long)), addedUtc.UtcTicks);
			offset += sizeof(long);
		}
		if (offset != payload.Length)
			throw new CryptographicException("The TOTP vault token record was not written completely.");
		return payload;
	}

	private static int GetTokenRecordBinaryLength(TotpTokenItem tokenItem)
	{
		int payloadLength = 0;
		payloadLength = checked(payloadLength + GetLengthPrefixedFieldSize(Encoding.UTF8.GetByteCount(tokenItem.Id)));
		payloadLength = checked(payloadLength + GetLengthPrefixedFieldSize(Encoding.UTF8.GetByteCount(tokenItem.DisplayName)));
		payloadLength = checked(payloadLength + sizeof(int) + sizeof(int) + sizeof(int));
		payloadLength = checked(payloadLength + GetLengthPrefixedFieldSize(tokenItem.SecretLength));
		payloadLength = checked(payloadLength + GetLengthPrefixedFieldSize(Encoding.UTF8.GetByteCount(tokenItem.Notes)));
		if (tokenItem.AddedUtc is not null)
			payloadLength = checked(payloadLength + sizeof(long));
		return payloadLength;
	}

	/// <summary>
	/// Deserializes the plaintext token record and returns a read-only secret span over the existing decrypted record buffer.
	/// This avoids allocating a second managed plaintext copy of the secret before it is moved into the protected pinned buffer.
	/// </summary>
	private static void DeserializeTokenRecordBinary(ReadOnlySpan<byte> plaintextRecord, out string id, out string displayName, out TotpHashAlgorithm algorithm, out int digits, out int period, out ReadOnlySpan<byte> secretBytes, out string notes, out DateTimeOffset? addedUtc)
	{
		int offset = 0;
		id = ReadLengthPrefixedUtf8(plaintextRecord, ref offset);
		displayName = ReadLengthPrefixedUtf8(plaintextRecord, ref offset);
		algorithm = ParseSerializedAlgorithm(ReadInt32LittleEndian(plaintextRecord, ref offset));
		digits = ReadInt32LittleEndian(plaintextRecord, ref offset);
		period = ReadInt32LittleEndian(plaintextRecord, ref offset);
		ReadLengthPrefixedByteRange(plaintextRecord, ref offset, out int secretOffset, out int secretLength);
		secretBytes = plaintextRecord.Slice(secretOffset, secretLength);
		notes = ReadLengthPrefixedUtf8(plaintextRecord, ref offset);
		addedUtc = null;
		// The added date is the last field. Records written by app versions that didn't store it end after the notes.
		if (offset < plaintextRecord.Length)
		{
			EnsurePayloadHasAvailableBytes(plaintextRecord, offset, sizeof(long));
			addedUtc = new(BinaryPrimitives.ReadInt64LittleEndian(plaintextRecord.Slice(offset, sizeof(long))), TimeSpan.Zero);
			offset += sizeof(long);
		}
		if (offset != plaintextRecord.Length)
			throw new InvalidDataException("The TOTP vault token record contains unexpected trailing data.");
	}

	/// <summary>
	/// Calculates the added date of a token from its UUID version 7 ID, whose first 48 bits are the creation time as Unix time in milliseconds.
	/// It returns null instead of throwing because a missing date must never prevent a vault from loading.
	/// </summary>
	private static DateTimeOffset? GetAddedUtcFromTokenId(string id)
	{
		if (!Guid.TryParseExact(id, "N", out Guid guid) || guid.Version != 7)
			return null;
		Span<byte> guidBytes = stackalloc byte[16];
		_ = guid.TryWriteBytes(guidBytes, bigEndian: true, out _);
		long unixTimeMilliseconds = BinaryPrimitives.ReadInt64BigEndian(guidBytes) >>> 16;
		return unixTimeMilliseconds <= DateTimeOffset.MaxValue.ToUnixTimeMilliseconds() ? DateTimeOffset.FromUnixTimeMilliseconds(unixTimeMilliseconds) : null;
	}

	private static byte[] CreateVaultRecordAssociatedDataHash(string vaultId, int recordIndex, ReadOnlySpan<byte> recordNonce)
	{
		int domainByteCount = Encoding.UTF8.GetByteCount(VaultRecordAssociatedDataDomain);
		int vaultIdByteCount = Encoding.UTF8.GetByteCount(vaultId);
		int metadataLength = GetLengthPrefixedFieldSize(domainByteCount) + sizeof(int) + sizeof(int) + GetLengthPrefixedFieldSize(vaultIdByteCount) + GetLengthPrefixedFieldSize(recordNonce.Length);
		byte[] metadata = new byte[metadataLength];
		int offset = 0;
		WriteLengthPrefixedUtf8(metadata, ref offset, VaultRecordAssociatedDataDomain, domainByteCount);
		WriteInt32LittleEndian(metadata, ref offset, VaultVersion);
		WriteInt32LittleEndian(metadata, ref offset, recordIndex);
		WriteLengthPrefixedUtf8(metadata, ref offset, vaultId, vaultIdByteCount);
		WriteLengthPrefixedBytes(metadata, ref offset, recordNonce);
		if (offset != metadata.Length)
			throw new CryptographicException("The TOTP vault record associated data metadata was not written completely.");
		try
		{
			return SHA3_512.HashData(metadata);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(metadata);
		}
	}

	private static void ValidateVaultRecordCryptographicFields(byte[] recordNonce, byte[] recordTag, byte[] recordCiphertext)
	{
		if (recordNonce.Length != AesGcmNonceSizeInBytes ||
			recordTag.Length != AesGcmTagSizeInBytes ||
			recordCiphertext.Length == 0)
			throw new InvalidDataException("The TOTP vault token record cryptographic parameters are not supported.");
	}

	private static TotpHashAlgorithm ParseSerializedAlgorithm(int serializedValue) => serializedValue switch
	{
		(int)TotpHashAlgorithm.Sha1 => TotpHashAlgorithm.Sha1,
		(int)TotpHashAlgorithm.Sha256 => TotpHashAlgorithm.Sha256,
		(int)TotpHashAlgorithm.Sha512 => TotpHashAlgorithm.Sha512,
		_ => throw new InvalidDataException("The TOTP vault plaintext payload contains an unsupported TOTP algorithm.")
	};

	private static void ReadLengthPrefixedByteRange(ReadOnlySpan<byte> source, ref int offset, out int valueOffset, out int valueLength)
	{
		valueLength = ReadInt32LittleEndian(source, ref offset);
		if (valueLength <= 0)
			throw new InvalidDataException("The TOTP vault plaintext payload contains an invalid secret length.");
		EnsurePayloadHasAvailableBytes(source, offset, valueLength);
		valueOffset = offset;
		offset += valueLength;
	}

	private static void ValidateVaultEnvelope(TotpVaultEnvelope vaultEnvelope)
	{
		ArgumentNullException.ThrowIfNull(vaultEnvelope);
		ArgumentNullException.ThrowIfNull(vaultEnvelope.TokenRecords);
		byte[] vaultIdBytes = Convert.FromBase64String(vaultEnvelope.VaultId);
		try
		{
			if (vaultEnvelope.Version != VaultVersion ||
				vaultIdBytes.Length != VaultIdSizeInBytes ||
				!string.Equals(vaultEnvelope.Purpose, VaultPurpose, StringComparison.OrdinalIgnoreCase) ||
				!string.Equals(vaultEnvelope.Encryption, VaultEncryptionAlgorithm, StringComparison.OrdinalIgnoreCase) ||
				!string.Equals(vaultEnvelope.Kdf, VaultKdfAlgorithm, StringComparison.OrdinalIgnoreCase))
				throw new InvalidDataException("The TOTP vault format is not supported.");
		}
		finally
		{
			CryptographicOperations.ZeroMemory(vaultIdBytes);
		}
	}

	private static void ValidateVaultEnvelopeCryptographicFields(TotpVaultEnvelope vaultEnvelope, byte[] passwordKdfSalt, byte[] passwordWrapNonce, byte[] passwordWrapTag, byte[] passwordWrappedVaultKey)
	{
		if (vaultEnvelope.KdfIterations != PasswordKdfIterations ||
			passwordKdfSalt.Length != SaltSizeInBytes ||
			passwordWrapNonce.Length != AesGcmNonceSizeInBytes ||
			passwordWrapTag.Length != AesGcmTagSizeInBytes ||
			passwordWrappedVaultKey.Length != AesKeySizeInBytes)
			throw new InvalidDataException("The TOTP vault cryptographic parameters are not supported.");
	}

	private static TotpVaultEnvelope ReadVaultEnvelope() => JsonSerializer.Deserialize(File.ReadAllText(TokenStorageFilePath), TotpButtonJsonContext.Default.TotpVaultEnvelope) ?? throw new InvalidDataException("The TOTP vault file is not valid.");

	private void UpdateNewVaultPasswordStrengthState(ReadOnlySpan<char> password)
	{
		PasswordStrengthEvaluation evaluation = EvaluatePasswordStrength(password);
		NewVaultPasswordStrengthBrush = new SolidColorBrush(evaluation.DisplayColor);
		NewVaultPasswordStrengthValue = evaluation.Score;
		NewVaultPasswordStrengthText = evaluation.SummaryText;
	}

	private void ResetNewVaultPasswordStrengthState()
	{
		NewVaultPasswordStrengthBrush = new SolidColorBrush(PasswordStrengthNeutralColor);
		NewVaultPasswordStrengthValue = 0D;
		NewVaultPasswordStrengthText = GetDefaultPasswordStrengthText();
	}

	private void ApplyLockedState()
	{
		// Close any Windows Security passkey prompt that belongs to the state being torn down.
		CancelActivePasskeyOperation();
		ClearTokenSensitiveState(Tokens);
		Tokens.Clear();
		FilteredTokens.Clear();
		if (currentVaultDataKey is not null)
		{
			CryptographicOperations.ZeroMemory(currentVaultDataKey);
			currentVaultDataKey = null;
		}
		currentVaultId = null;

		SearchText = string.Empty;
		_ = (PasteInputTextBox?.Text = string.Empty);
		IsVaultUnlocked = false;
		passkeyManagementDialog.Hide();
		RaiseVaultStateProperties();
		refreshTimer.Stop();
	}

	private void AnimateVaultVisualState()
	{
		double targetContentOpacity = IsVaultUnlocked ? 1D : LockedContentOpacityValue;
		double targetOverlayOpacity = IsVaultUnlocked ? 0D : 1D;
		AnimateElementOpacity(VaultContentPanel, targetContentOpacity);
		AnimateElementOpacity(VaultLockedOverlay, targetOverlayOpacity);
	}

	private static void AnimateElementOpacity(UIElement element, double targetOpacity)
	{
		DoubleAnimation opacityAnimation = new()
		{
			To = targetOpacity,
			Duration = new Duration(TimeSpan.FromMilliseconds(500)),
			EnableDependentAnimation = true,
			EasingFunction = new CubicEase
			{
				EasingMode = EasingMode.EaseOut
			}
		};
		Storyboard storyboard = new();
		Storyboard.SetTarget(opacityAnimation, element);
		Storyboard.SetTargetProperty(opacityAnimation, nameof(Opacity));
		storyboard.Children.Add(opacityAnimation);
		storyboard.Begin();
	}

	private void RaiseVaultStateProperties()
	{
		RefreshVaultPasskeyCount();
		RaisePropertyChanged(nameof(IsVaultUnlocked));
		RaisePropertyChanged(nameof(IsAddButtonEnabled));
		RaisePropertyChanged(nameof(IsCurrentTotpInputAddEnabled));
		RaisePropertyChanged(nameof(IsQrImageScanEnabled));
		RaisePropertyChanged(nameof(TokenListVisibility));
		RaisePropertyChanged(nameof(IsChangeVaultPasswordButtonEnabled));
		RaisePropertyChanged(nameof(HasVaultFile));
		RaisePropertyChanged(nameof(VaultLockedOverlayHitTestVisible));
		RaisePropertyChanged(nameof(VaultContentIsHitTestVisible));
		RaisePropertyChanged(nameof(CreateVaultSectionVisibility));
		RaisePropertyChanged(nameof(UnlockVaultSectionVisibility));
		RaisePropertyChanged(nameof(DeleteVaultMenuItemVisibility));
		RaisePropertyChanged(nameof(LockedStateCardTitle));
		RaisePropertyChanged(nameof(LockedBackgroundContentPadding));
		RaisePropertyChanged(nameof(IsManagePasskeysButtonEnabled));
		RaisePropertyChanged(nameof(IsPasskeyUnlockButtonEnabled));
		RaisePropertyChanged(nameof(UnlockWithPasskeyButtonVisibility));
		AnimateVaultVisualState();
	}

	private void WriteLockedStateGuidance()
	{
		// Report an unavailable vault location.
		try
		{
			_ = TokenStorageFolder;
		}
		catch (Exception ex)
		{
			LockedInfoBar.WriteWarning(string.Concat("The vault location '", GetConfiguredTokenStorageFolder(), "' is not available. Reconnect it or import a vault from another location. Details: ", ex.Message));
			return;
		}

		if (HasVaultFile)
		{
			LockedInfoBar.WriteInfo(vaultPasskeyCount > 0
				? "Unlock the existing portable TOTP vault with its password or one of its passkeys. You can also open the vault files directory or delete the current vault from the menu."
				: "Unlock the existing portable TOTP vault with its password. You can also open the vault files directory or delete the current vault from the menu.");
		}
		else
		{
			LockedInfoBar.WriteInfo("No portable TOTP vault exists yet. Create a new encrypted vault with a password, or import an existing vault JSON file.");
		}
	}

	private void ClearPasswordInputs()
	{
		NewVaultPasswordBox.Password = string.Empty;
		ConfirmNewVaultPasswordBox.Password = string.Empty;
		UnlockVaultPasswordBox.Password = string.Empty;
		ResetNewVaultPasswordStrengthState();
		ClearManualTotpEntryInputs();
	}

	private static string CreateDisplayLabel(string issuer, string accountName)
	{
		if (!string.IsNullOrWhiteSpace(issuer) && !string.IsNullOrWhiteSpace(accountName))
			return string.Concat(issuer, ": ", accountName);

		if (!string.IsNullOrWhiteSpace(accountName))
			return accountName;

		if (!string.IsNullOrWhiteSpace(issuer))
			return issuer;

		return "TOTP";
	}

	private static TotpTokenItem CreateTokenItemFromSecretBytes(string id, string displayName, TotpHashAlgorithm algorithm, int digits, int period, ReadOnlySpan<byte> secretBytes, string notes, DateTimeOffset? addedUtc)
	{
		if (secretBytes.IsEmpty)
			throw new CryptographicException("The TOTP secret did not decode to any bytes.");
		byte[] protectedSecretBytes = CreatePaddedProtectedSecretBuffer(secretBytes);
		return new(id, displayName, algorithm, digits, period, protectedSecretBytes, secretBytes.Length, notes, addedUtc);
	}

	private bool ContainsEquivalentSecret(ReadOnlySpan<byte> candidateSecretBytes) => ContainsEquivalentSecret(Tokens, candidateSecretBytes);

	private static bool ContainsEquivalentSecret(List<TotpTokenItem> tokenItems, ReadOnlySpan<byte> candidateSecretBytes)
	{
		foreach (TotpTokenItem tokenItem in CollectionsMarshal.AsSpan(tokenItems))
		{
			if (tokenItem.SecretEquals(candidateSecretBytes))
				return true;
		}
		return false;
	}

	private static void ClearTokenSensitiveState(List<TotpTokenItem> tokenItems)
	{
		foreach (TotpTokenItem tokenItem in CollectionsMarshal.AsSpan(tokenItems))
			tokenItem.ClearSensitiveState();
	}

	private sealed class TotpDefinition(string issuer, string accountName, TotpHashAlgorithm algorithm, int digits, int period)
	{
		internal string Issuer => issuer;
		internal string AccountName => accountName;
		internal TotpHashAlgorithm Algorithm => algorithm;
		internal int Digits => digits;
		internal int Period => period;
		internal string DisplayLabel => CreateDisplayLabel(Issuer, AccountName);
	}

	#region Passkey unlock implementations

	// Edge browser's Password Manager currently supports PRF on creation but not during authentication so it cannot be used by the Secure Vault: https://webauthn-passkeys-prf-demo.explore.corbado.com/

	/// <summary>
	/// The passkey format of the vault. Every value is part of the persisted vault file format, so none of them may ever change,
	/// otherwise the registered passkeys could no longer unlock existing vaults.
	/// </summary>
	private static readonly PasskeyProfile VaultPasskeyProfile = new(
		relyingPartyId: VaultPasskeyRelyingPartyId,
		relyingPartyName: VaultPasskeyRelyingPartyName,
		formatVersion: VaultVersion,
		wrappingKeyDomain: VaultPasskeyWrappingKeyDomain,
		keyWrapAssociatedDataDomain: VaultPasskeyKeyWrapAssociatedDataDomain,
		metadataKeyDomain: VaultPasskeyMetadataKeyDomain,
		metadataAssociatedDataDomain: VaultPasskeyMetadataAssociatedDataDomain,
		prfSaltDomain: VaultPasskeyPrfSaltDomain,
		accountNamePrefix: "Secure Vault ",
		subjectName: "vault",
		dialogTitle: "Vault passkeys",
		maxPasskeys: MaxVaultPasskeys);

	/// <summary>
	/// Opens the passkey management dialog of the unlocked vault.
	/// </summary>
	private async void ShowPasskeyManagementDialog()
	{
		if (!IsVaultUnlocked || currentVaultDataKey is null || currentVaultId is null)
		{
			MainInfoBar.WriteWarning("Unlock the vault before managing its passkeys.");
			return;
		}

		await passkeyManagementDialog.ShowAsync(currentVaultId, MainInfoBar);
	}

	/// <summary>
	/// Unlocks the vault with one of its registered passkeys.
	/// </summary>
	private async void UnlockWithPasskey()
	{
		if (IsVaultUnlocked || IsPasskeyOperationInProgress)
			return;

		bool vaultUnlockStarted = false;
		IsPasskeyOperationInProgress = true;
		try
		{
			if (!HasVaultFile)
			{
				LockedInfoBar.WriteWarning("There is no vault to unlock.");
				return;
			}

			// The shared implementation clears the PRF output itself and never touches the vault state.
			PasskeyUnlockOutcome outcome = await SecureVaultPasskeys.AcquireDataKeyWithPasskeyAsync(
				VaultPasskeyProfile,
				passkeyCeremony,
				ReadValidatedVaultPasskeyStore,
				() => IsVaultUnlocked,
				message => LockedInfoBar.WriteInfo(message));

			if (outcome.WarningMessage is not null)
			{
				LockedInfoBar.WriteWarning(outcome.WarningMessage);
				return;
			}

			// Another action took over while Windows was waiting: password unlock, vault import or deletion, or leaving the page.
			if (outcome.GetDataKey() is not byte[] vaultDataKey || outcome.PasskeyRecord is not DecodedPasskeyRecord passkeyRecord)
				return;

			// UnlockVaultWithDataKey owns the key from here: it zeroes it if loading fails and when the vault is locked again.
			vaultUnlockStarted = true;
			UnlockVaultWithDataKey(vaultDataKey);
			string passkeyDescription = TryGetCurrentPasskeyDescription(passkeyRecord) ?? "a registered passkey";
			ClearPasswordInputs();
			FocusPrimaryVaultInput();
			MainInfoBar.WriteSuccess(string.Concat("Vault is unlocked with ", passkeyDescription, ". Encrypted portable vault is loaded."));
		}
		catch (Exception ex)
		{
			HandlePasskeyUnlockFailure(ex, vaultUnlockStarted);
		}
		finally
		{
			IsPasskeyOperationInProgress = false;
		}
	}

	/// <summary>
	/// Reads the vault ID and the passkey entries of the vault file for passkey unlock.
	/// </summary>
	private static PasskeyStoreSnapshot ReadValidatedVaultPasskeyStore()
	{
		TotpVaultEnvelope vaultEnvelope = ReadVaultEnvelope();
		ValidateVaultEnvelope(vaultEnvelope);
		return new(vaultEnvelope.VaultId, vaultEnvelope.GetPasskeyRecords());
	}

	private void HandlePasskeyUnlockFailure(Exception exception, bool vaultUnlockStarted)
	{
		// The vault was unlocked with its password while the passkey prompt was open, so there is nothing to undo.
		if (IsVaultUnlocked && !vaultUnlockStarted)
			return;

		ApplyLockedState();
		if (exception is CryptographicException || (exception is InvalidOperationException && string.Equals(exception.Message, VaultPasswordUnlockFailureMessage, StringComparison.OrdinalIgnoreCase)))
			LockedInfoBar.WriteWarning(VaultPasskeyUnlockFailureMessage);
		else
			LockedInfoBar.WriteError(exception);
	}

	private string? TryGetCurrentPasskeyDescription(DecodedPasskeyRecord passkeyRecord) =>
		currentVaultId is null || currentVaultDataKey is null ? null : SecureVaultPasskeys.TryGetPasskeyDescription(this, currentVaultId, passkeyRecord);

	private bool IsVaultStillUnlocked(string vaultId) => IsVaultUnlocked && currentVaultDataKey is not null && string.Equals(currentVaultId, vaultId, StringComparison.Ordinal);

	private void RefreshVaultPasskeyCount()
	{
		int passkeyCount = ReadVaultPasskeyCount();
		if (vaultPasskeyCount == passkeyCount)
			return;

		vaultPasskeyCount = passkeyCount;
		RaisePropertyChanged(nameof(UnlockWithPasskeyButtonVisibility));
	}

	/// <summary>
	/// Counts the passkey entries of the vault file without decrypting anything, so the locked page knows whether to offer passkey unlock.
	/// </summary>
	private static int ReadVaultPasskeyCount()
	{
		try
		{
			return File.Exists(TokenStorageFilePath) ? ReadVaultEnvelope().GetPasskeyRecords().Count : 0;
		}
		catch (Exception)
		{
			// A missing or unreadable vault file simply offers no passkey unlock; the password path reports the actual problem.
			return 0;
		}
	}

	private static TotpVaultEnvelope ReadCurrentVaultEnvelope(string vaultId)
	{
		TotpVaultEnvelope vaultEnvelope = ReadVaultEnvelope();
		ValidateVaultEnvelope(vaultEnvelope);
		if (!string.Equals(vaultEnvelope.VaultId, vaultId, StringComparison.Ordinal))
			throw new InvalidDataException("The vault file on disk no longer belongs to the unlocked vault. Lock the vault and unlock it again.");
		return vaultEnvelope;
	}

	private static void WriteVaultEnvelope(TotpVaultEnvelope vaultEnvelope) => WriteVaultEnvelopeJsonAtomically(JsonSerializer.Serialize(vaultEnvelope, TotpButtonJsonContext.Default.TotpVaultEnvelope));

	private static byte[]? TryUnwrapVaultDataKeyWithPassword(TotpVaultEnvelope vaultEnvelope, byte[] passwordBytes)
	{
		try
		{
			return UnwrapVaultDataKeyWithPassword(vaultEnvelope, passwordBytes);
		}
		catch (CryptographicException)
		{
			return null;
		}
	}

	private void CancelActivePasskeyOperation() => passkeyCeremony.Cancel();

	/// <summary>
	/// Time spent in a Windows Security passkey prompt counts as activity for auto-lock, because the user may be using a phone
	/// or a security key without touching this PC.
	/// </summary>
	private bool IsWithinPasskeyActivityWindow() => passkeyCeremony.IsWithinActivityWindow(AutoLockIdleTimeoutMilliseconds);

	#endregion

	#region IPasskeyStoreHost implementation of the vault

	PasskeyProfile IPasskeyStoreHost.PasskeyProfile => VaultPasskeyProfile;

	PasskeyCeremonyTracker IPasskeyStoreHost.PasskeyCeremony => passkeyCeremony;

	bool IPasskeyStoreHost.IsPasskeyOperationInProgress
	{
		get => IsPasskeyOperationInProgress;
		set => IsPasskeyOperationInProgress = value;
	}

	bool IPasskeyStoreHost.IsStoreStillUnlocked(string storeId) => IsVaultStillUnlocked(storeId);

	List<TotpVaultPasskeyRecord> IPasskeyStoreHost.ReadPasskeyRecords(string storeId) => ReadCurrentVaultEnvelope(storeId).GetPasskeyRecords();

	void IPasskeyStoreHost.WritePasskeyRecords(string storeId, List<TotpVaultPasskeyRecord> records)
	{
		WriteVaultEnvelope(ReadCurrentVaultEnvelope(storeId).WithPasskeys(records));
		RefreshVaultPasskeyCount();
	}

	byte[]? IPasskeyStoreHost.TryUnwrapDataKeyWithPassword(string storeId, byte[] passwordBytes) => TryUnwrapVaultDataKeyWithPassword(ReadCurrentVaultEnvelope(storeId), passwordBytes);

	T IPasskeyStoreHost.UseDataKey<T>(Func<byte[], T> action)
	{
		byte[] vaultDataKey = currentVaultDataKey ?? throw new InvalidOperationException("The vault data key is not loaded.");
		UnprotectCurrentVaultDataKey();
		try
		{
			return action(vaultDataKey);
		}
		finally
		{
			ProtectCurrentVaultDataKey();
		}
	}

	void IPasskeyStoreHost.ReportPasskeySuccess(string message) => MainInfoBar.WriteSuccess(message);

	void IPasskeyStoreHost.ReportPasskeyStatusFallback(InfoBarSeverity severity, string message)
	{
		// The dialog was closed, so keep the result visible on whichever surface the user currently sees.
		InfoBarSettings fallbackInfoBar = IsVaultUnlocked ? MainInfoBar : LockedInfoBar;
		if (severity == InfoBarSeverity.Success)
			fallbackInfoBar.WriteSuccess(message);
		else if (severity == InfoBarSeverity.Informational)
			fallbackInfoBar.WriteInfo(message);
		else
			fallbackInfoBar.WriteWarning(message);
	}

	#endregion

	#region Decrypt and Export implementations

	private void ShowDecryptAndExportConfirmationDialog()
	{
		if (!IsVaultUnlocked)
		{
			MainInfoBar.WriteWarning("Unlock the vault before decrypting and exporting it.");
			return;
		}

		ShowDestructiveHoldConfirmationDialog(
			titleText: "Decrypt and Export",
			warningText: "This writes every decrypted TOTP secret and associated data to a plain-text JSON file at the file path you choose. Anyone with access to that file can read the entire vault. Keep holding the circular button for five seconds to confirm.",
			holdDurationMilliseconds: LongVaultHoldDurationMilliseconds,
			confirmedAction: DecryptAndExportVaultAfterHoldConfirmation);
	}

	private void DecryptAndExportVaultAfterHoldConfirmation()
	{
		try
		{
			DateTimeOffset exportTimeUtc = DateTimeOffset.UtcNow;
			string exportFileName = string.Concat("tokens.decrypted.", exportTimeUtc.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture), ".json");
			string? selectedExportFilePath = FileDialogHelper.ShowSaveFileDialog(Atlas.JSONPickerFilter, exportFileName);
			if (string.IsNullOrWhiteSpace(selectedExportFilePath))
				return;

			TotpVaultEnvelope vaultEnvelope = HasVaultFile ? ReadVaultEnvelope() : new(VaultVersion, CreateNewVaultId(), VaultPurpose, VaultEncryptionAlgorithm, VaultKdfAlgorithm, PasswordKdfIterations, string.Empty, string.Empty, string.Empty, string.Empty, []);
			List<TotpVaultExportToken> exportedTokens = CreateVaultExportTokens();
			TotpVaultExportPayload exportPayload = new(
				exportedUtc: exportTimeUtc.ToString("O", CultureInfo.InvariantCulture),
				encryption: vaultEnvelope.Encryption,
				kdf: vaultEnvelope.Kdf,
				kdfIterations: vaultEnvelope.KdfIterations,
				tokenCount: exportedTokens.Count,
				tokens: exportedTokens);
			string exportJson = JsonSerializer.Serialize(exportPayload, TotpVaultExportJsonContext.Default.TotpVaultExportPayload);
			File.WriteAllText(selectedExportFilePath, exportJson, Encoding.UTF8);
			MainInfoBar.WriteSuccess(string.Concat("Decrypted vault export saved to: ", selectedExportFilePath));
		}
		catch (Exception ex)
		{
			MainInfoBar.WriteError(ex);
		}
	}

	private List<TotpVaultExportToken> CreateVaultExportTokens()
	{
		List<TotpVaultExportToken> exportedTokens = new(Tokens.Count);
		foreach (TotpTokenItem tokenItem in CollectionsMarshal.AsSpan(Tokens))
		{
			byte[] secretBytes = CreatePinnedByteArray(tokenItem.SecretLength);
			try
			{
				tokenItem.CopySecretBytesTo(secretBytes);
				exportedTokens.Add(new(
					displayName: tokenItem.DisplayName,
					algorithm: tokenItem.Algorithm.ToString(),
					digits: tokenItem.TokenDigits,
					period: tokenItem.TokenPeriod,
					secret: EncodeBase32(secretBytes.AsSpan(0, tokenItem.SecretLength)),
					notes: tokenItem.Notes,
					addedUtc: tokenItem.AddedUtc?.ToString("O", CultureInfo.InvariantCulture)));
			}
			finally
			{
				CryptographicOperations.ZeroMemory(secretBytes);
			}
		}

		return exportedTokens;
	}

	private static string EncodeBase32(ReadOnlySpan<byte> source)
	{
		if (source.IsEmpty)
			return string.Empty;

		int outputLength = checked(((source.Length * 8) + 4) / 5);
		return string.Create(
			outputLength,
			source,
			static (destination, input) =>
			{
				int buffer = 0;
				int bitsLeft = 0;
				int outputOffset = 0;
				for (int index = 0; index < input.Length; index++)
				{
					buffer = (buffer << 8) | input[index];
					bitsLeft += 8;
					while (bitsLeft >= 5)
					{
						bitsLeft -= 5;
						destination[outputOffset++] = Alphabet[(buffer >> bitsLeft) & 0x1F];
					}
					buffer &= (1 << bitsLeft) - 1;
				}

				if (bitsLeft > 0)
					destination[outputOffset] = Alphabet[(buffer << (5 - bitsLeft)) & 0x1F];
			});
	}

	#endregion

}

// The numeric values of this enum are written into every encrypted token record of the vault file, so they are pinned explicitly.
// These values should never change or be reused, otherwise tokens of existing vaults would decrypt with the wrong TOTP algorithm.
internal enum TotpHashAlgorithm
{
	Sha1 = 0,
	Sha256 = 1,
	Sha512 = 2
}

internal sealed partial class TotpTokenItem : ViewModelBase
{
	private readonly byte[] protectedSecretBytes;
	private long? lastGeneratedCounter;

	internal TotpTokenItem(string id, string displayName, TotpHashAlgorithm algorithm, int digits, int period, byte[] protectedSecretBytes, int secretLength, string notes = "", DateTimeOffset? addedUtc = null)
	{
		Id = id;
		AddedUtc = addedUtc;
		Algorithm = algorithm;
		TokenDigits = digits;
		TokenPeriod = period;
		this.protectedSecretBytes = protectedSecretBytes;
		SecretLength = secretLength;
		DisplayName = string.IsNullOrWhiteSpace(displayName) ? "TOTP" : displayName;
		Notes = notes;
		NotesActionText = string.IsNullOrWhiteSpace(notes) ? "Add note" : "Edit note";
		NotesPreviewButtonVisibility = string.IsNullOrWhiteSpace(notes) ? Visibility.Collapsed : Visibility.Visible;
	}

	internal string Id { get; }
	// When the token was added to the vault. Null only when it's not stored and can't be calculated from the ID, in which case it's hidden.
	internal DateTimeOffset? AddedUtc { get; }
	internal string AddedDateText => AddedUtc?.ToLocalTime().ToString("d", CultureInfo.CurrentCulture) ?? string.Empty;
	internal string AddedDateToolTip => AddedUtc?.ToLocalTime().ToString("F", CultureInfo.CurrentCulture) ?? string.Empty;
	internal Visibility AddedDateVisibility => AddedUtc is null ? Visibility.Collapsed : Visibility.Visible;
	internal TotpHashAlgorithm Algorithm { get; }
	internal int SecretLength { get; }
	internal int TokenDigits { get; }
	internal int TokenPeriod { get; }
	internal string DisplayName { get; private set => SP(ref field, value); } = "TOTP";
	internal string Code { get; private set => SP(ref field, value); } = "------";
	internal string RemainingText { get; private set => SP(ref field, value); } = "Waiting for code.";
	internal string Notes { get; private set => SP(ref field, value); } = string.Empty;
	internal string NotesActionText { get; private set => SP(ref field, value); } = "Add note";
	internal Visibility NotesPreviewButtonVisibility { get; private set => SP(ref field, value); } = Visibility.Collapsed;
	internal double ElapsedSeconds { get; private set => SP(ref field, value); }
	internal double PeriodSeconds { get; private set => SP(ref field, value); } = 30D;
	internal bool IsCodeCurrentForTimestamp(long unixTimeSeconds) => lastGeneratedCounter == (unixTimeSeconds / TokenPeriod) && !string.Equals(Code, "------", StringComparison.Ordinal);

	internal string GenerateCode(long unixTimeSeconds, out int secondsRemaining)
	{
		SecureVault.UnprotectMemoryInPlace(protectedSecretBytes);
		try
		{
			long counter = unixTimeSeconds / TokenPeriod;
			Span<byte> counterBytes = stackalloc byte[8];
			BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);
			byte[] hash = ComputeHash(Algorithm, protectedSecretBytes.AsSpan(0, SecretLength), counterBytes);
			try
			{
				int offset = hash[^1] & 0x0F;
				int binaryCode = ((hash[offset] & 0x7F) << 24) |
					((hash[offset + 1] & 0xFF) << 16) |
					((hash[offset + 2] & 0xFF) << 8) |
					(hash[offset + 3] & 0xFF);
				int modulus = Pow10(TokenDigits);
				int otp = binaryCode % modulus;
				int elapsedInStep = (int)(unixTimeSeconds % TokenPeriod);
				secondsRemaining = TokenPeriod - elapsedInStep;
				lastGeneratedCounter = counter;
				return otp.ToString(new string('0', TokenDigits), CultureInfo.InvariantCulture);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(hash);
			}
		}
		finally
		{
			SecureVault.ProtectMemoryInPlace(protectedSecretBytes);
		}
	}

	internal void CopySecretBytesTo(Span<byte> destination)
	{
		if (destination.Length < SecretLength)
			throw new ArgumentException("Destination buffer is too small.", nameof(destination));
		SecureVault.UnprotectMemoryInPlace(protectedSecretBytes);
		try
		{
			protectedSecretBytes.AsSpan(0, SecretLength).CopyTo(destination);
		}
		finally
		{
			SecureVault.ProtectMemoryInPlace(protectedSecretBytes);
		}
	}

	internal bool SecretEquals(ReadOnlySpan<byte> otherSecretBytes)
	{
		if (otherSecretBytes.Length != SecretLength)
			return false;
		SecureVault.UnprotectMemoryInPlace(protectedSecretBytes);
		try
		{
			return CryptographicOperations.FixedTimeEquals(protectedSecretBytes.AsSpan(0, SecretLength), otherSecretBytes);
		}
		finally
		{
			SecureVault.ProtectMemoryInPlace(protectedSecretBytes);
		}
	}

	internal void ApplyResult(string code, int remainingSeconds)
	{
		Code = code;
		PeriodSeconds = Math.Max(1D, TokenPeriod);
		ElapsedSeconds = Math.Clamp(TokenPeriod - remainingSeconds, 0D, PeriodSeconds);
		RemainingText = string.Format(CultureInfo.InvariantCulture, "{0}s remaining", remainingSeconds);
	}

	internal void ApplyError(string error)
	{
		Code = "------";
		RemainingText = error;
		ElapsedSeconds = 0D;
		lastGeneratedCounter = null;
	}

	internal void ApplyNotes(string? notes)
	{
		Notes = notes ?? string.Empty;
		bool hasNotes = !string.IsNullOrWhiteSpace(Notes);
		NotesActionText = hasNotes ? "Edit note" : "Add note";
		NotesPreviewButtonVisibility = hasNotes ? Visibility.Visible : Visibility.Collapsed;
	}

	internal void ClearSensitiveState() => CryptographicOperations.ZeroMemory(protectedSecretBytes);

	private static byte[] ComputeHash(TotpHashAlgorithm algorithm, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> counterBytes) => algorithm switch
	{
		TotpHashAlgorithm.Sha256 => HMACSHA256.HashData(secret, counterBytes),
		TotpHashAlgorithm.Sha512 => HMACSHA512.HashData(secret, counterBytes),
		_ => HMACSHA1.HashData(secret, counterBytes)
	};

	private static int Pow10(int digits)
	{
		int value = 1;
		for (int index = 0; index < digits; index++)
			value *= 10;
		return value;
	}
}

internal sealed class TotpVaultExportPayload(string exportedUtc, string encryption, string kdf, int kdfIterations, int tokenCount, List<TotpVaultExportToken> tokens)
{
	public string ExportedUtc => exportedUtc;
	public string Encryption => encryption;
	public string Kdf => kdf;
	public int KdfIterations => kdfIterations;
	public int TokenCount => tokenCount;
	public List<TotpVaultExportToken> Tokens => tokens;
}

internal sealed class TotpVaultExportToken(string displayName, string algorithm, int digits, int period, string secret, string notes, string? addedUtc)
{
	public string DisplayName => displayName;
	public string Algorithm => algorithm;
	// Number of digits in each generated code (6, 7 or 8).
	public int Digits => digits;
	// Time step of the token in seconds.
	public int Period => period;
	public string Secret => secret;
	public string Notes => notes;
	// When the token was added to the vault, in the same format as the ExportedUtc of the payload.
	public string? AddedUtc => addedUtc;
}

internal sealed class TotpVaultKeyWrap(string kdfSalt, string nonce, string tag, string wrappedVaultKey)
{
	public string KdfSalt => kdfSalt;
	public string Nonce => nonce;
	public string Tag => tag;
	public string WrappedVaultKey => wrappedVaultKey;
}

internal sealed class TotpVaultEncryptedRecord(string nonce, string tag, string ciphertext)
{
	// The JSON property names are part of the persisted vault file format and are pinned explicitly so renaming a C# property can never change the file format.
	// Constructor parameter names must still match the C# property names for System.Text.Json deserialization.
	[JsonPropertyName("Nonce")]
	public string Nonce => nonce;
	[JsonPropertyName("Tag")]
	public string Tag => tag;
	[JsonPropertyName("Ciphertext")]
	public string Ciphertext => ciphertext;
}

/// <summary>
/// One registered passkey. The vault data key is wrapped with a key derived from the passkey's PRF output,
/// and the passkey name and details are encrypted with a key derived from the vault data key.
/// </summary>
internal sealed class TotpVaultPasskeyRecord(string credentialId, string wrapNonce, string wrapTag, string wrappedVaultKey, string metadataNonce, string metadataTag, string metadataCiphertext)
{
	// The JSON property names are part of the persisted vault file format and are pinned explicitly so renaming a C# property can never change the file format.
	// Constructor parameter names must still match the C# property names for System.Text.Json deserialization.
	[JsonPropertyName("CredentialId")]
	public string CredentialId => credentialId;
	[JsonPropertyName("WrapNonce")]
	public string WrapNonce => wrapNonce;
	[JsonPropertyName("WrapTag")]
	public string WrapTag => wrapTag;
	[JsonPropertyName("WrappedVaultKey")]
	public string WrappedVaultKey => wrappedVaultKey;
	[JsonPropertyName("MetadataNonce")]
	public string MetadataNonce => metadataNonce;
	[JsonPropertyName("MetadataTag")]
	public string MetadataTag => metadataTag;
	[JsonPropertyName("MetadataCiphertext")]
	public string MetadataCiphertext => metadataCiphertext;
	internal TotpVaultPasskeyRecord WithMetadata(string updatedMetadataNonce, string updatedMetadataTag, string updatedMetadataCiphertext) => new(CredentialId, WrapNonce, WrapTag, WrappedVaultKey, updatedMetadataNonce, updatedMetadataTag, updatedMetadataCiphertext);
}

internal sealed class TotpVaultEnvelope(int version, string vaultId, string purpose, string encryption, string kdf, int kdfIterations, string passwordKdfSalt, string passwordWrapNonce, string passwordWrapTag, string passwordWrappedVaultKey, List<TotpVaultEncryptedRecord> tokenRecords, List<TotpVaultPasskeyRecord>? passkeys = null)
{
	// The JSON property names are part of the persisted vault file format and are pinned explicitly so renaming a C# property can never change the file format.
	// Constructor parameter names must still match the C# property names for System.Text.Json deserialization.
	[JsonPropertyName("Version")]
	public int Version => version;
	[JsonPropertyName("VaultId")]
	public string VaultId => vaultId;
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
	[JsonPropertyName("PasswordWrappedVaultKey")]
	public string PasswordWrappedVaultKey => passwordWrappedVaultKey;
	[JsonPropertyName("TokenRecords")]
	public List<TotpVaultEncryptedRecord> TokenRecords => tokenRecords;

	// Optional so vaults without passkeys keep the exact same JSON shape and older vault files load unchanged.
	[JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
	[JsonPropertyName("Passkeys")]
	public List<TotpVaultPasskeyRecord>? Passkeys => passkeys is { Count: > 0 } ? passkeys : null;
	internal TotpVaultKeyWrap GetPasswordKeyWrap() => new(kdfSalt: PasswordKdfSalt, nonce: PasswordWrapNonce, tag: PasswordWrapTag, wrappedVaultKey: PasswordWrappedVaultKey);
	internal List<TotpVaultPasskeyRecord> GetPasskeyRecords() => passkeys ?? [];
	internal TotpVaultEnvelope WithPasskeys(List<TotpVaultPasskeyRecord> updatedPasskeys) => new(Version, VaultId, Purpose, Encryption, Kdf, KdfIterations, PasswordKdfSalt, PasswordWrapNonce, PasswordWrapTag, PasswordWrappedVaultKey, TokenRecords, updatedPasskeys);
}

[JsonSerializable(typeof(TotpVaultEnvelope))]
internal sealed partial class TotpButtonJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(TotpVaultExportPayload))]
internal sealed partial class TotpVaultExportJsonContext : JsonSerializerContext;
